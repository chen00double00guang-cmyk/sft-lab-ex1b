import type { FileHandle } from 'node:fs/promises';
import { Worker } from 'node:worker_threads';
import { LIMITS } from '../../domain/src/limits.js';
import type { FileIdentity } from './server-files.js';

export type HashRequest = { readonly mode: 'full'; readonly expectedSize?: number }
  | { readonly mode: 'prefix'; readonly prefixBytes: number; readonly expectedFileSize?: number };
export interface HashResult {
  readonly mode: 'full' | 'prefix'; readonly bytesHashed: number; readonly fileSize: number;
  readonly sha256: string; readonly identity: FileIdentity;
}
export type HashErrorCode = 'HASH_BAD_INPUT' | 'HASH_QUEUE_FULL' | 'HASH_CLOSED' | 'HASH_ABORTED' | 'HASH_TIMEOUT'
  | 'HASH_WORKER_FAILED' | 'HASH_FILE_UNSAFE' | 'HASH_FILE_CHANGED' | 'HASH_SIZE_MISMATCH' | 'HASH_IO' | 'HASH_CLOSE_TIMEOUT'
  | 'HASH_CLOSE_FAILED' | 'HASH_CLOSE_UNCERTAIN';
export class HashPoolError extends Error {
  constructor(readonly code: HashErrorCode) { super(code); this.name = 'HashPoolError'; }
}
export interface HashOptions { readonly signal?: AbortSignal; readonly expectedIdentity?: FileIdentity }
export interface HashPoolOptions {
  readonly workers?: number; readonly maxQueued?: number; readonly workerUrl?: URL;
  readonly timeoutMs?: number; readonly abortGraceMs?: number; readonly startTimeoutMs?: number;
}
export interface HashWorkerRequest {
  version: 1; type: 'hash'; id: number; file: FileHandle; request: HashRequest;
  expectedIdentity: FileIdentity | undefined; cancel: SharedArrayBuffer;
}
interface Job {
  id: number; file: FileHandle | null; request: HashRequest; expectedIdentity: FileIdentity | undefined;
  cancel: Int32Array<SharedArrayBuffer>; signal: AbortSignal | undefined; onAbort: (() => void) | undefined;
  timer: ReturnType<typeof setTimeout> | undefined; stopReason: HashErrorCode | undefined; settled: boolean;
  resolve(result: HashResult): void; reject(error: HashPoolError): void;
}
interface Slot {
  worker: Worker; ready: boolean; retiring: boolean; job: Job | null; fault: HashErrorCode;
  readyTimer: ReturnType<typeof setTimeout> | undefined; abortTimer: ReturnType<typeof setTimeout> | undefined;
  exited: Promise<void>; resolveExit(): void;
}
interface ScanJob { active: boolean; done: Promise<void>; start(): void; cancel(code: HashErrorCode): void }
const knownErrors = new Set<HashErrorCode>(['HASH_BAD_INPUT', 'HASH_QUEUE_FULL', 'HASH_CLOSED', 'HASH_ABORTED', 'HASH_TIMEOUT',
  'HASH_WORKER_FAILED', 'HASH_FILE_UNSAFE', 'HASH_FILE_CHANGED', 'HASH_SIZE_MISMATCH', 'HASH_IO', 'HASH_CLOSE_TIMEOUT',
  'HASH_CLOSE_FAILED', 'HASH_CLOSE_UNCERTAIN']);
const closeFailure = (error: unknown): boolean => error instanceof HashPoolError
  && (error.code === 'HASH_CLOSE_FAILED' || error.code === 'HASH_CLOSE_UNCERTAIN');
const size = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= LIMITS.maxFileBytes;
function identity(value: unknown): value is FileIdentity {
  if (!value || typeof value !== 'object') return false;
  const item = value as Record<string, unknown>;
  return Object.keys(item).length === 5 && size(item.size) && ['dev', 'ino'].every(key => typeof item[key] === 'string' && /^[0-9]{1,40}$/.test(item[key]))
    && ['mtimeNs', 'ctimeNs'].every(key => typeof item[key] === 'string' && /^-?[0-9]{1,40}$/.test(item[key]));
}
function validRequest(value: HashRequest): boolean {
  if (!value || typeof value !== 'object') return false;
  if (value.mode === 'full') return Object.keys(value).every(key => ['mode', 'expectedSize'].includes(key))
    && (value.expectedSize === undefined || size(value.expectedSize));
  return value.mode === 'prefix' && Object.keys(value).every(key => ['mode', 'prefixBytes', 'expectedFileSize'].includes(key))
    && size(value.prefixBytes) && (value.expectedFileSize === undefined || size(value.expectedFileSize))
    && (value.expectedFileSize === undefined || value.prefixBytes <= value.expectedFileSize);
}

/**
 * Trusted-process API. Pass a dedicated read-only handle from the storage layer,
 * never a renderer path, writable staging handle, or a handle with pending I/O.
 * Calling hash transfers ownership immediately: the pool closes the handle on
 * success, rejection (including full/closed queues), cancellation, or worker exit.
 * The caller must recheck its path capability after hashing before publication.
 * Incremental transfer checkpoints stay with the coordinator's hash.copy().
 */
export class HashPool {
  private readonly slots = new Set<Slot>();
  private readonly queue: Job[] = [];
  private readonly jobs = new Set<Job>();
  private readonly owned = new WeakSet<FileHandle>();
  private readonly cleanups = new Set<Promise<void>>();
  private readonly scans = new Set<ScanJob>();
  private readonly scanQueue: ScanJob[] = [];
  private readonly workers: number;
  private readonly maxQueued: number;
  private readonly workerUrl: URL;
  private readonly timeoutMs: number;
  private readonly abortGraceMs: number;
  private readonly startTimeoutMs: number;
  private nextId = 1;
  private closing = false;
  private closeUncertain = false;
  private closePromise: Promise<void> | null = null;

  constructor(options: HashPoolOptions = {}) {
    this.workers = options.workers ?? 2; this.maxQueued = options.maxQueued ?? 8;
    this.timeoutMs = options.timeoutMs ?? 300_000; this.abortGraceMs = options.abortGraceMs ?? 1_000;
    this.startTimeoutMs = options.startTimeoutMs ?? 10_000;
    for (const [value, minimum, maximum] of [[this.workers, 1, 2], [this.maxQueued, 0, 8], [this.timeoutMs, 1, 300_000],
      [this.abortGraceMs, 1, 1_000], [this.startTimeoutMs, 1, 10_000]] as const) {
      if (!Number.isInteger(value) || value < minimum || value > maximum) throw new HashPoolError('HASH_BAD_INPUT');
    }
    this.workerUrl = options.workerUrl ?? new URL('./hash-worker.js', import.meta.url);
    if (!(this.workerUrl instanceof URL) || this.workerUrl.protocol !== 'file:') throw new HashPoolError('HASH_BAD_INPUT');
  }
  stats(): { active: number; queued: number; workers: number; pending: number; closing: boolean } {
    return { active: this.scans.size - this.scanQueue.length, queued: this.scanQueue.length,
      workers: this.slots.size, pending: this.scans.size, closing: this.closing };
  }
  assertCloseSafe(): void { if (this.closeUncertain) throw new HashPoolError('HASH_CLOSE_UNCERTAIN'); }
  private async closeOwned(file: FileHandle): Promise<void> {
    try { await file.close(); }
    catch { this.closeUncertain = true; throw new HashPoolError('HASH_CLOSE_UNCERTAIN'); }
  }
  /** Shared admission for worker hashes and rolling-prefix reconstruction.
   * The operation must drain its owned I/O and honor the supplied signal before
   * settling. A permit is held until that drain, including after cancellation.
   */
  runBounded<T>(operation: (signal: AbortSignal) => Promise<T>, options: Pick<HashOptions, 'signal'> = {}): Promise<T> {
    if (this.closing) return Promise.reject(new HashPoolError('HASH_CLOSED'));
    const signal = options.signal;
    if (typeof operation !== 'function' || (signal !== undefined && !(signal instanceof AbortSignal))) return Promise.reject(new HashPoolError('HASH_BAD_INPUT'));
    if (signal?.aborted) return Promise.reject(new HashPoolError('HASH_ABORTED'));
    if (this.scans.size >= this.workers + this.maxQueued) return Promise.reject(new HashPoolError('HASH_QUEUE_FULL'));
    return new Promise<T>((resolve, reject) => {
      const controller = new AbortController(); let ended = false, reason: HashErrorCode | undefined;
      let finishDone!: () => void;
      const done = new Promise<void>(done => { finishDone = done; });
      const finish = () => {
        ended = true; clearTimeout(timer); signal?.removeEventListener('abort', abort);
        this.scans.delete(job); const index = this.scanQueue.indexOf(job); if (index >= 0) this.scanQueue.splice(index, 1);
        finishDone(); this.pumpScans();
      };
      const job: ScanJob = { active: false, done,
        start: () => {
          job.active = true;
          let running: Promise<T>;
          try { running = operation(controller.signal); } catch (error) { running = Promise.reject(error); }
          void running.then(value => { finish(); resolve(value); }, error => { finish(); reject(reason && !closeFailure(error) ? new HashPoolError(reason) : error); });
        },
        cancel: code => {
          if (ended || reason) return;
          reason = code; controller.abort(new HashPoolError(code));
          if (!job.active) { finish(); reject(new HashPoolError(code)); }
        } };
      const abort = () => job.cancel('HASH_ABORTED');
      const timer = setTimeout(() => job.cancel('HASH_TIMEOUT'), this.timeoutMs);
      signal?.addEventListener('abort', abort, { once: true });
      this.scans.add(job); this.scanQueue.push(job); this.pumpScans();
    });
  }
  private pumpScans(): void {
    if (this.closing) return;
    while (this.scanQueue.length && this.scans.size - this.scanQueue.length < this.workers) this.scanQueue.shift()!.start();
  }
  hash(file: FileHandle, request: HashRequest, options: HashOptions = {}): Promise<HashResult> {
    if (!file || typeof file !== 'object' || typeof file.close !== 'function' || !Number.isInteger(file.fd)) return Promise.reject(new HashPoolError('HASH_BAD_INPUT'));
    // A repeated reference already belongs to its first job; never close it twice.
    if (this.owned.has(file)) return Promise.reject(new HashPoolError('HASH_BAD_INPUT'));
    this.owned.add(file);
    if (this.closing) return this.rejectOwned(file, 'HASH_CLOSED');
    if (file.fd < 0 || !validRequest(request) || !options || typeof options !== 'object'
      || (options.expectedIdentity !== undefined && !identity(options.expectedIdentity))
      || (options.signal !== undefined && !(options.signal instanceof AbortSignal))) return this.rejectOwned(file, 'HASH_BAD_INPUT');
    if (options.signal?.aborted) return this.rejectOwned(file, 'HASH_ABORTED');
    const captured = { ...request }, expectedIdentity = options.expectedIdentity ? { ...options.expectedIdentity } : undefined;
    return this.runBounded(signal => this.hashOwned(file, captured, { signal, ...(expectedIdentity ? { expectedIdentity } : {}) }),
      options.signal ? { signal: options.signal } : {}).catch(async error => { if (file.fd >= 0) await this.closeOwned(file); throw error; });
  }
  private hashOwned(file: FileHandle, request: HashRequest, options: HashOptions): Promise<HashResult> {
    const available = this.slots.size < this.workers || [...this.slots].some(slot => !slot.retiring && !slot.job);
    if (this.jobs.size >= this.workers + this.maxQueued || (!available && this.queue.length >= this.maxQueued)) return this.rejectOwned(file, 'HASH_QUEUE_FULL');
    if (this.nextId >= Number.MAX_SAFE_INTEGER) return this.rejectOwned(file, 'HASH_BAD_INPUT');
    return new Promise<HashResult>((resolve, reject) => {
      const job: Job = { id: this.nextId++, file, request: { ...request }, expectedIdentity: options.expectedIdentity ? { ...options.expectedIdentity } : undefined,
        cancel: new Int32Array(new SharedArrayBuffer(4)), signal: options.signal, onAbort: undefined, timer: undefined,
        stopReason: undefined, settled: false, resolve, reject };
      this.jobs.add(job); this.queue.push(job);
      job.timer = setTimeout(() => this.cancel(job, 'HASH_TIMEOUT'), this.timeoutMs);
      if (job.signal) { job.onAbort = () => this.cancel(job, 'HASH_ABORTED'); job.signal.addEventListener('abort', job.onAbort, { once: true }); }
      this.pump();
    });
  }
  private async rejectOwned(file: FileHandle, code: HashErrorCode): Promise<never> {
    await this.closeOwned(file);
    throw new HashPoolError(code);
  }
  private pump(): void {
    if (this.closing) return;
    while (this.queue.length) {
      let slot = [...this.slots].find(value => !value.retiring && !value.job);
      if (!slot && this.slots.size >= this.workers) return;
      const job = this.queue.shift()!;
      if (job.settled) continue;
      if (!slot) {
        try { slot = this.spawn(); }
        catch { this.finish(job, 'HASH_WORKER_FAILED'); continue; }
      }
      slot.job = job;
      if (slot.ready) this.dispatch(slot);
    }
  }
  private spawn(): Slot {
    const worker = new Worker(this.workerUrl, { trackUnmanagedFds: true, stdout: true, stderr: true,
      resourceLimits: { maxOldGenerationSizeMb: 64, maxYoungGenerationSizeMb: 16, stackSizeMb: 4 } });
    worker.stdout.resume(); worker.stderr.resume();
    let resolveExit!: () => void;
    const exited = new Promise<void>(resolve => { resolveExit = resolve; });
    const slot: Slot = { worker, ready: false, retiring: false, job: null, fault: 'HASH_WORKER_FAILED',
      readyTimer: undefined, abortTimer: undefined, exited, resolveExit };
    this.slots.add(slot);
    slot.readyTimer = setTimeout(() => this.retire(slot, 'HASH_WORKER_FAILED'), this.startTimeoutMs);
    worker.on('message', value => this.receive(slot, value));
    worker.on('messageerror', () => this.retire(slot, 'HASH_WORKER_FAILED'));
    worker.on('error', () => this.retire(slot, 'HASH_WORKER_FAILED'));
    worker.on('exit', () => {
      if (slot.readyTimer) clearTimeout(slot.readyTimer);
      if (slot.abortTimer) clearTimeout(slot.abortTimer);
      this.slots.delete(slot);
      if (slot.job) { this.finish(slot.job, slot.fault === 'HASH_CLOSE_FAILED' ? slot.fault : slot.job.stopReason ?? slot.fault); slot.job = null; }
      slot.resolveExit(); this.pump();
    });
    return slot;
  }
  private dispatch(slot: Slot): void {
    const job = slot.job;
    if (!job?.file || slot.retiring) return;
    try {
      const message: HashWorkerRequest = { version: 1, type: 'hash', id: job.id, file: job.file,
        request: job.request, expectedIdentity: job.expectedIdentity, cancel: job.cancel.buffer };
      slot.worker.postMessage(message, [job.file]);
      job.file = null; // FileHandle is now detached; worker cleanup owns the descriptor.
    } catch { this.retire(slot, 'HASH_BAD_INPUT'); }
  }
  private receive(slot: Slot, value: unknown): void {
    if (slot.retiring || !this.slots.has(slot)) return;
    if (!value || typeof value !== 'object') { this.retire(slot, 'HASH_WORKER_FAILED'); return; }
    const message = value as Record<string, unknown>;
    if (message.version !== 1) { this.retire(slot, 'HASH_WORKER_FAILED'); return; }
    if (message.type === 'ready' && !slot.ready) {
      slot.ready = true; if (slot.readyTimer) clearTimeout(slot.readyTimer); this.dispatch(slot); return;
    }
    const job = slot.job;
    if (message.type !== 'result' || !job || message.id !== job.id) { this.retire(slot, 'HASH_WORKER_FAILED'); return; }
    if (slot.abortTimer) clearTimeout(slot.abortTimer);
    if (message.ok === true && this.validResult(message.result, job.request)) {
      slot.job = null; this.finish(job, job.stopReason, message.result);
      if (this.closing) this.retire(slot, 'HASH_CLOSED'); else this.pump();
    } else if (message.ok === false && typeof message.code === 'string' && knownErrors.has(message.code as HashErrorCode)) {
      // A failed worker close is not a completed job. Worker exit closes its
      // transferred FileHandles before the promise or worker permit is released.
      if (message.code === 'HASH_CLOSE_FAILED') { this.retire(slot, 'HASH_CLOSE_FAILED'); return; }
      slot.job = null; this.finish(job, job.stopReason ?? message.code as HashErrorCode);
      if (this.closing) this.retire(slot, 'HASH_CLOSED'); else this.pump();
    } else this.retire(slot, 'HASH_WORKER_FAILED');
  }
  private validResult(value: unknown, request: HashRequest): value is HashResult {
    if (!value || typeof value !== 'object') return false;
    const result = value as Partial<HashResult>;
    return result.mode === request.mode && size(result.bytesHashed) && size(result.fileSize) && result.bytesHashed <= result.fileSize
      && typeof result.sha256 === 'string' && /^[0-9a-f]{64}$/.test(result.sha256) && identity(result.identity) && result.identity.size === result.fileSize
      && (request.mode === 'full' ? result.bytesHashed === result.fileSize && (request.expectedSize === undefined || result.fileSize === request.expectedSize)
        : result.bytesHashed === request.prefixBytes && (request.expectedFileSize === undefined || result.fileSize === request.expectedFileSize));
  }
  private cancel(job: Job, code: HashErrorCode): void {
    if (job.settled || job.stopReason) return;
    job.stopReason = code; Atomics.store(job.cancel, 0, 1);
    const index = this.queue.indexOf(job);
    if (index !== -1) { this.queue.splice(index, 1); this.finish(job, code); this.pump(); return; }
    const slot = [...this.slots].find(value => value.job === job);
    if (!slot || slot.retiring) return;
    slot.abortTimer = setTimeout(() => this.retire(slot, code), this.abortGraceMs);
  }
  private retire(slot: Slot, code: HashErrorCode): void {
    if (slot.retiring || !this.slots.has(slot)) return;
    slot.retiring = true; slot.fault = code;
    if (slot.readyTimer) clearTimeout(slot.readyTimer);
    if (slot.abortTimer) clearTimeout(slot.abortTimer);
    if (slot.job) Atomics.store(slot.job.cancel, 0, 1);
    void slot.worker.terminate().catch(() => undefined);
    // Capacity is released only by exit; replacement cannot exceed the worker cap.
  }
  private finish(job: Job, code?: HashErrorCode, result?: HashResult): void {
    if (job.settled) return;
    job.settled = true;
    if (job.timer) clearTimeout(job.timer);
    if (job.signal && job.onAbort) job.signal.removeEventListener('abort', job.onAbort);
    const cleanup = (async () => {
      if (job.file) {
        try { await this.closeOwned(job.file); } catch { code = 'HASH_CLOSE_UNCERTAIN'; }
        job.file = null;
      }
      this.jobs.delete(job);
      if (code || !result) job.reject(new HashPoolError(code ?? 'HASH_WORKER_FAILED'));
      else job.resolve(result);
    })();
    this.cleanups.add(cleanup);
    void cleanup.finally(() => { this.cleanups.delete(cleanup); });
  }
  close(): Promise<void> {
    if (this.closePromise) return this.closePromise;
    this.closing = true;
    const scans = [...this.scans];
    for (const scan of scans) scan.cancel('HASH_CLOSED');
    for (const job of [...this.jobs]) this.cancel(job, 'HASH_CLOSED');
    const slots = [...this.slots];
    for (const slot of slots) if (!slot.job) this.retire(slot, 'HASH_CLOSED');
    this.closePromise = (async () => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        await Promise.race([
          (async () => { await Promise.all([...slots.map(slot => slot.exited), ...scans.map(scan => scan.done)]); while (this.cleanups.size) await Promise.all([...this.cleanups]); })(),
          new Promise<never>((_resolve, reject) => { timer = setTimeout(() => reject(new HashPoolError('HASH_CLOSE_TIMEOUT')), 5_000); }),
        ]);
      } finally { if (timer) clearTimeout(timer); }
    })();
    return this.closePromise;
  }
}
