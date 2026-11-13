import { Worker } from 'node:worker_threads';
import { KeyMaterialError, parseKeyEnrollment, snapshotKeySelection, type KeyEnrollment, type KeyFileSelection, type KeyMaterialCode } from './key-material.js';

export type KeyWorkerRequest = { version: 1; type: 'unlock'; id: number; selection: KeyFileSelection;
  enrollment: Readonly<KeyEnrollment>; passphrase: Uint8Array<ArrayBuffer> }
  | { version: 1; type: 'sign'; id: number; message: Uint8Array<ArrayBuffer> };
export interface KeySignerOptions { readonly workerUrl?: URL; readonly timeoutMs?: number; readonly startTimeoutMs?: number }
/** Structurally matches the network client's KeyLoginCredential, without owning a key. */
export interface SigningCredential {
  readonly username: string; readonly userId: string; readonly keyId: string; readonly fingerprint: string;
  sign(message: Uint8Array, signal: AbortSignal): Promise<Uint8Array>;
}
interface Pending {
  request: KeyWorkerRequest | undefined; id: number; type: 'unlock' | 'sign';
  signal: AbortSignal | undefined; abort: (() => void) | undefined; timer: ReturnType<typeof setTimeout> | undefined;
  resolve(value: Readonly<KeyEnrollment> | Uint8Array): void; reject(error: KeyMaterialError): void;
}
interface Slot {
  worker: Worker; generation: object; ready: boolean; retiring: boolean; pending: Pending | null;
  expected: Readonly<KeyEnrollment>;
  reason: KeyMaterialCode; timer: ReturnType<typeof setTimeout> | undefined;
  exited: Promise<void>; resolveExit(): void;
}
const workerErrors = new Set<KeyMaterialCode>(['KEY_BAD_INPUT', 'KEY_FILE_UNREADABLE', 'KEY_FILE_UNSAFE', 'KEY_TOO_LARGE',
  'KEY_FORMAT_INVALID', 'KEY_PARAMETERS_INVALID', 'KEY_ENROLLMENT_INVALID', 'KEY_UNLOCK_FAILED', 'KEY_TYPE_INVALID',
  'KEY_FINGERPRINT_MISMATCH', 'KEY_BUSY', 'KEY_LOCKED', 'KEY_BINDING_INVALID', 'KEY_WORKER_FAILED']);

/** One private-key Worker and one in-flight operation, with no waiting queue.
 * unlock consumes and clears the supplied byte view on every outcome. A dedicated
 * copy is transferred to the Worker. lock/close invalidate callbacks immediately,
 * but hold the slot and settle cancelled work only after the thread actually exits.
 */
export class KeySigner {
  private slot: Slot | null = null;
  private generation: object = {};
  private enrollment: Readonly<KeyEnrollment> | null = null;
  private closed = false;
  private nextId = 1;
  private readonly workerUrl: URL;
  private readonly timeoutMs: number;
  private readonly startTimeoutMs: number;

  constructor(options: KeySignerOptions = {}) {
    this.timeoutMs = options.timeoutMs ?? 30_000; this.startTimeoutMs = options.startTimeoutMs ?? 10_000;
    for (const [value, maximum] of [[this.timeoutMs, 30_000], [this.startTimeoutMs, 10_000]] as const) {
      if (!Number.isInteger(value) || value < 1 || value > maximum) throw new KeyMaterialError('KEY_BAD_INPUT');
    }
    const url = options.workerUrl ?? new URL('./key-worker.js', import.meta.url);
    if (!(url instanceof URL) || url.protocol !== 'file:') throw new KeyMaterialError('KEY_BAD_INPUT');
    this.workerUrl = new URL(url.href);
  }
  stats(): { state: 'locked' | 'unlocking' | 'unlocked' | 'locking' | 'closed'; workers: number; active: number; queued: 0 } {
    return { state: this.closed ? 'closed' : this.slot?.retiring ? 'locking' : this.enrollment ? 'unlocked' : this.slot ? 'unlocking' : 'locked',
      workers: this.slot ? 1 : 0, active: this.slot?.pending ? 1 : 0, queued: 0 };
  }

  unlock(selection: KeyFileSelection, enrollment: KeyEnrollment, passphrase: Uint8Array, options: { signal?: AbortSignal } = {}): Promise<Readonly<KeyEnrollment>> {
    let secret: Uint8Array<ArrayBuffer> | undefined;
    try {
      if (!(passphrase instanceof Uint8Array) || !(passphrase.buffer instanceof ArrayBuffer)
        || passphrase.byteLength < 1 || passphrase.byteLength > 1024) throw new KeyMaterialError('KEY_BAD_INPUT');
      if (this.closed) throw new KeyMaterialError('KEY_CLOSED');
      if (this.slot) throw new KeyMaterialError('KEY_BUSY');
      if (!options || typeof options !== 'object' || options.signal !== undefined && !(options.signal instanceof AbortSignal)) throw new KeyMaterialError('KEY_BAD_INPUT');
      if (options.signal?.aborted) throw new KeyMaterialError('KEY_ABORTED');
      const file = snapshotKeySelection(selection), receipt = parseKeyEnrollment(enrollment);
      secret = new Uint8Array(passphrase.byteLength); secret.set(passphrase);
      const slot = this.spawn(receipt);
      const pending = this.perform(slot, { version: 1, type: 'unlock', id: this.nextId++, selection: file, enrollment: receipt, passphrase: secret }, options.signal);
      secret = undefined;
      return pending as Promise<Readonly<KeyEnrollment>>;
    } catch (error) {
      secret?.fill(0);
      return Promise.reject(error instanceof KeyMaterialError ? error : new KeyMaterialError('KEY_WORKER_FAILED'));
    } finally { if (passphrase instanceof Uint8Array && passphrase.byteLength) passphrase.fill(0); }
  }

  credential(): Readonly<SigningCredential> {
    const slot = this.slot, enrollment = this.enrollment, generation = this.generation;
    if (this.closed) throw new KeyMaterialError('KEY_CLOSED');
    if (!slot || slot.retiring || !enrollment) throw new KeyMaterialError('KEY_LOCKED');
    return Object.freeze({ username: enrollment.username, userId: enrollment.userId, keyId: enrollment.keyId, fingerprint: enrollment.fingerprint,
      sign: (message: Uint8Array, signal: AbortSignal) => this.sign(slot, generation, message, signal) });
  }

  lock(): Promise<void> {
    this.generation = {}; this.enrollment = null;
    if (!this.slot) return Promise.resolve();
    this.retire(this.slot, 'KEY_ABORTED'); return this.slot.exited;
  }
  close(): Promise<void> {
    this.closed = true; this.generation = {}; this.enrollment = null;
    if (!this.slot) return Promise.resolve();
    this.retire(this.slot, 'KEY_CLOSED'); return this.slot.exited;
  }

  private sign(slot: Slot, generation: object, message: Uint8Array, signal: AbortSignal): Promise<Uint8Array> {
    if (this.closed) return Promise.reject(new KeyMaterialError('KEY_CLOSED'));
    if (this.slot !== slot || slot.retiring || generation !== this.generation || !this.enrollment) return Promise.reject(new KeyMaterialError('KEY_LOCKED'));
    if (slot.pending) return Promise.reject(new KeyMaterialError('KEY_BUSY'));
    if (this.nextId >= Number.MAX_SAFE_INTEGER) { this.retire(slot, 'KEY_CLOSED'); return slot.exited.then(() => { throw new KeyMaterialError('KEY_CLOSED'); }); }
    if (!(message instanceof Uint8Array) || message.byteLength !== 146 || !(signal instanceof AbortSignal)) return Promise.reject(new KeyMaterialError('KEY_BINDING_INVALID'));
    if (signal.aborted) { this.retire(slot, 'KEY_ABORTED'); return slot.exited.then(() => { throw new KeyMaterialError('KEY_ABORTED'); }); }
    return this.perform(slot, { version: 1, type: 'sign', id: this.nextId++, message: new Uint8Array(message) }, signal) as Promise<Uint8Array>;
  }

  private spawn(expected: Readonly<KeyEnrollment>): Slot {
    if (this.nextId >= Number.MAX_SAFE_INTEGER) throw new KeyMaterialError('KEY_CLOSED');
    const worker = new Worker(this.workerUrl, { trackUnmanagedFds: true, stdout: true, stderr: true,
      resourceLimits: { maxOldGenerationSizeMb: 32, maxYoungGenerationSizeMb: 8, stackSizeMb: 4 } });
    worker.stdout.resume(); worker.stderr.resume();
    let resolveExit!: () => void;
    const exited = new Promise<void>(resolve => { resolveExit = resolve; });
    this.generation = {};
    const slot: Slot = { worker, generation: this.generation, ready: false, retiring: false, pending: null,
      expected, reason: 'KEY_WORKER_FAILED', timer: undefined, exited, resolveExit };
    this.slot = slot;
    slot.timer = setTimeout(() => this.retire(slot, 'KEY_TIMEOUT'), this.startTimeoutMs);
    worker.on('message', value => this.receive(slot, value));
    worker.on('messageerror', () => this.retire(slot, 'KEY_WORKER_FAILED'));
    worker.on('error', () => this.retire(slot, 'KEY_WORKER_FAILED'));
    worker.once('exit', () => {
      clearTimeout(slot.timer);
      if (this.slot === slot) { this.slot = null; this.enrollment = null; this.generation = {}; }
      if (slot.pending) this.finish(slot, undefined, slot.reason);
      slot.resolveExit();
    });
    return slot;
  }

  private perform(slot: Slot, request: KeyWorkerRequest, signal?: AbortSignal): Promise<Readonly<KeyEnrollment> | Uint8Array> {
    return new Promise((resolve, reject) => {
      const pending: Pending = { request, id: request.id, type: request.type, signal, abort: undefined, timer: undefined, resolve, reject };
      slot.pending = pending;
      pending.timer = setTimeout(() => this.retire(slot, 'KEY_TIMEOUT'), this.timeoutMs);
      if (signal) { pending.abort = () => this.retire(slot, 'KEY_ABORTED'); signal.addEventListener('abort', pending.abort, { once: true }); }
      if (slot.ready) this.dispatch(slot);
    });
  }
  private dispatch(slot: Slot): void {
    const request = slot.pending?.request;
    if (!request || slot.retiring) return;
    try {
      slot.worker.postMessage(request, [request.type === 'unlock' ? request.passphrase.buffer : request.message.buffer]);
      slot.pending!.request = undefined;
    } catch { this.retire(slot, 'KEY_WORKER_FAILED'); }
  }
  private receive(slot: Slot, value: unknown): void {
    if (this.slot !== slot || slot.retiring || slot.generation !== this.generation || this.closed) return;
    if (!value || typeof value !== 'object') { this.retire(slot, 'KEY_WORKER_FAILED'); return; }
    const reply = value as Record<string, unknown>;
    if (reply.version !== 1) { this.retire(slot, 'KEY_WORKER_FAILED'); return; }
    if (reply.type === 'ready' && !slot.ready && Object.keys(reply).length === 2) {
      slot.ready = true; clearTimeout(slot.timer); this.dispatch(slot); return;
    }
    const pending = slot.pending;
    if (!slot.ready || reply.type !== 'result' || !pending || reply.id !== pending.id || Object.keys(reply).length !== 5) {
      this.retire(slot, 'KEY_WORKER_FAILED'); return;
    }
    if (reply.ok === false && typeof reply.code === 'string' && workerErrors.has(reply.code as KeyMaterialCode)) {
      this.retire(slot, reply.code as KeyMaterialCode); return;
    }
    if (reply.ok !== true) { this.retire(slot, 'KEY_WORKER_FAILED'); return; }
    if (pending.type === 'unlock') {
      try {
        const receipt = parseKeyEnrollment(reply.result);
        // The Worker only returns public identity. It cannot replace the caller's enrollment.
        if (Object.keys(receipt).some(key => receipt[key as keyof KeyEnrollment] !== slot.expected[key as keyof KeyEnrollment])) throw new KeyMaterialError('KEY_WORKER_FAILED');
        this.enrollment = receipt; this.finish(slot, receipt);
      } catch { this.retire(slot, 'KEY_WORKER_FAILED'); }
    } else if (reply.result instanceof Uint8Array && reply.result.byteLength === 64) this.finish(slot, reply.result);
    else this.retire(slot, 'KEY_WORKER_FAILED');
  }
  private finish(slot: Slot, result?: Readonly<KeyEnrollment> | Uint8Array, code?: KeyMaterialCode): void {
    const pending = slot.pending;
    if (!pending) return;
    slot.pending = null; clearTimeout(pending.timer); pending.signal?.removeEventListener('abort', pending.abort!);
    if (pending.request?.type === 'unlock') pending.request.passphrase.fill(0);
    pending.request = undefined;
    if (code || result === undefined) pending.reject(new KeyMaterialError(code ?? 'KEY_WORKER_FAILED'));
    else pending.resolve(result);
  }
  private retire(slot: Slot, code: KeyMaterialCode): void {
    if (this.slot !== slot || slot.retiring) return;
    slot.retiring = true; slot.reason = code; this.generation = {}; this.enrollment = null;
    clearTimeout(slot.timer); clearTimeout(slot.pending?.timer);
    if (slot.pending?.request?.type === 'unlock') slot.pending.request.passphrase.fill(0);
    if (slot.pending) slot.pending.request = undefined;
    void slot.worker.terminate().catch(() => undefined);
  }
}
