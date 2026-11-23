import { randomUUID } from 'node:crypto';
import { basename, isAbsolute } from 'node:path';
import { LIMITS } from '../../domain/src/limits.js';
import { EMPTY_SHA256, MessageType, ProtocolError, createErrorMetadata, createSuccessMetadata, normalizeName,
  validateG2Event, validateG2Request, validateG2Response, validateResumeResponse, type DownloadTaskSnapshot, type Frame,
  type G2Response, type JsonObject, type ResumeResponse, type ReceiptProof, type TransferFile, type TransferLease } from '../../protocol/src/index.js';
import { LocalDownload, type DownloadBinding, type DownloadSelection, type LocalFileHasher } from '../../storage/src/client-files.js';
import type { HashPool } from '../../storage/src/hash-pool.js';
import type { RequestOptions } from '../../transport/src/connection.js';
import { RemoteError, transferPayloadBytes, type AuthenticatedTransferChannel, type TransferSession, type TransferRequestType } from './session.js';

export type DownloadPhase = 'QUEUED' | 'PREPARING' | 'TRANSFERRING' | 'VERIFYING' | 'COMMITTING'
  | 'PAUSING' | 'PAUSED' | 'INTERRUPTED' | 'CANCELLING' | 'LOCAL_COMMITTED' | 'COMPLETED' | 'CANCELLED' | 'FAILED';
export interface DownloadProgress {
  readonly clientOperationId: string; readonly transferId: string | null; readonly phase: DownloadPhase;
  readonly name: string; readonly size: number; readonly receivedBytes: number; readonly durableOffset: number;
  readonly sendLimit: number; readonly code: string | null; readonly task: DownloadTaskSnapshot | null;
  readonly localCommitted: boolean; readonly receiptAcknowledged: boolean;
}
export interface DownloadResult {
  readonly task: DownloadTaskSnapshot; readonly receipt: ReceiptProof; readonly receiptAcknowledged: boolean;
}
export interface DownloadHandle {
  readonly clientOperationId: string; readonly done: Promise<DownloadResult>;
  snapshot(): DownloadProgress; cancel(): Promise<DownloadProgress>; status(): Promise<DownloadTaskSnapshot>;
  /** done rejects DOWNLOAD_PAUSED after a durable pause; it never fabricates a receipt. */
  pause(): Promise<DownloadProgress>;
}
export interface DownloadOptions {
  readonly hashPool: Pick<HashPool, 'hash'> & Partial<Pick<HashPool, 'runBounded'>>;
  readonly profileId: string; readonly serverIdentity: string;
  readonly clientOperationId?: string;
  /** Persist the trusted selection/binding index before local files or receive credit exist. */
  readonly onBinding?: (binding: Readonly<DownloadBinding>) => Promise<void>;
  /** Clear the persisted initialization intent only after a durable local manifest exists. */
  readonly onLocalReady?: () => Promise<void>;
}
export type DownloadResumeOptions = Omit<DownloadOptions, 'clientOperationId'> & { readonly resumeOperationId?: string;
  /** Trusted INITIALIZING index intent only; an existing workspace is never replaced. */
  readonly initializeMissing?: boolean };
export interface DownloadManagerOptions {
  readonly onProgress?: (progress: DownloadProgress) => void;
  readonly pollMs: number; readonly progressTimeoutMs: number; readonly finalTimeoutMs: number;
  readonly otherActive: () => number; readonly otherQueued: () => number; readonly schedule: () => void;
  readonly hasOtherRoute: (id: string) => boolean;
}
class DownloadError extends Error { constructor(readonly code: string) { super(code); this.name = 'DownloadError'; } }
interface Job {
  operationId: string; selection: DownloadSelection; options: DownloadOptions; channel: AuthenticatedTransferChannel;
  file: TransferFile | null; binding: DownloadBinding | null; recovery: boolean; name: string; size: number;
  task: DownloadTaskSnapshot | null; lease: TransferLease | null; local: LocalDownload | null;
  phase: DownloadPhase; code: string | null; received: number; written: number; durable: number; limit: number;
  receipt: ReceiptProof | null; acknowledged: boolean; finishSeen: boolean; publishing: boolean;
  failure: DownloadError | null; cancelRequested: boolean; remotePossible: boolean; preserveRemote: boolean;
  pauseRequested: boolean; localSuspended: boolean;
  resumeOperationId: string | null; localWritable: boolean; controller: AbortController;
  initializeMissing: boolean;
  cancelOnly: boolean;
  active: boolean; settling: boolean; settled: boolean; nextPollAt: number; lastProgressAt: number;
  writes: Set<Promise<unknown>>; writeTail: Promise<void>; checkpoint: Promise<void> | null; checkpointTimer: ReturnType<typeof setTimeout> | null;
  statusPending: Promise<DownloadTaskSnapshot> | null; wake: (() => void) | null;
  done: Promise<DownloadResult>; resolve(value: DownloadResult): void; reject(error: DownloadError): void;
  disconnect(): void;
}
interface Retired {
  connectionId: string; lease: TransferLease | null; file: TransferFile | null; receipt: ReceiptProof | null;
}
const terminal = (task: DownloadTaskSnapshot): boolean => ['COMPLETED', 'FAILED', 'CANCELLED', 'EXPIRED'].includes(task.state);
const interruption = (code: string): boolean => ['CONNECTION_CLOSED', 'SOCKET_CLOSED', 'SOCKET_ERROR', 'PEER_ENDED',
  'WRITE_FAILED', 'WRITE_TIMEOUT', 'READ_FAILED', 'HEARTBEAT_TIMEOUT', 'SERVER_SHUTDOWN', 'TRANSFER_STALLED', 'REQUEST_TIMEOUT'].includes(code);
const uuid = (value: unknown): value is string => typeof value === 'string'
  && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value) && value !== '00000000-0000-0000-0000-000000000000';
const hash = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const taskBytes = (id: string): Uint8Array => Buffer.from(id.replaceAll('-', ''), 'hex');
function idOf(frame: Frame): string {
  const hex = Buffer.from(frame.header.transferId).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
function fail(code: string): never { throw new DownloadError(code); }
function invalid(message: string): never { throw new ProtocolError('BAD_FRAME', message); }
function safe(error: unknown): DownloadError {
  const code = (error as { code?: unknown } | null)?.code;
  return new DownloadError(typeof code === 'string' && /^[A-Z][A-Z0-9_]{0,63}$/.test(code) ? code : 'DOWNLOAD_FAILED');
}
function fileValid(file: TransferFile): boolean {
  return !!file && [file.fileId, file.dirId, file.objectId].every(uuid) && typeof file.name === 'string'
    && normalizeName(file.name) === file.name && typeof file.size === 'string' && /^(0|[1-9][0-9]{0,9})$/.test(file.size)
    && Number(file.size) <= LIMITS.maxFileBytes && hash(file.sha256) && (file.size !== '0' || file.sha256 === EMPTY_SHA256)
    && typeof file.version === 'string' && /^[1-9][0-9]{0,19}$/.test(file.version) && BigInt(file.version) <= 0xffffffffffffffffn
    && Number.isSafeInteger(file.committedAtMs) && file.committedAtMs >= 0;
}
function sameFile(a: TransferFile, b: TransferFile): boolean {
  return a.fileId === b.fileId && a.dirId === b.dirId && a.objectId === b.objectId && a.version === b.version
    && a.name === b.name && a.size === b.size && a.sha256 === b.sha256 && a.committedAtMs === b.committedAtMs;
}

/** Internal download half of the sole TransferClient wire owner. */
export class DownloadManager {
  private readonly jobs = new Map<string, Job>();
  private readonly routes = new Map<string, Job>();
  private readonly retired = new Map<string, Retired>();
  private readonly queue: Job[] = [];
  private active = 0;
  private closing = false;
  private closePromise: Promise<void> | null = null;
  constructor(private readonly session: TransferSession, private readonly options: DownloadManagerOptions) {}
  stats(): { active: number; queued: number; routes: number } { return { active: this.active, queued: this.queue.length, routes: this.routes.size }; }
  hasOperation(id: string): boolean { return this.jobs.has(id); }
  hasRoute(id: string): boolean { return this.routes.has(id) || this.retired.has(id); }
  owns(frame: Frame): boolean { const id = idOf(frame); return this.routes.has(id) || this.retired.has(id); }
  download(file: TransferFile, selection: DownloadSelection, options: DownloadOptions): DownloadHandle {
    if (!fileValid(file)) fail('DOWNLOAD_BAD_INPUT');
    return this.admit(structuredClone(file), selection, options, null);
  }
  resume(selection: DownloadSelection, binding: DownloadBinding, options: DownloadResumeOptions): DownloadHandle {
    const operationId = options.resumeOperationId ?? randomUUID();
    if (!uuid(operationId) || typeof options.hashPool?.runBounded !== 'function') fail('DOWNLOAD_BAD_INPUT');
    return this.recover(selection, binding, options, operationId);
  }
  cancelRecovery(selection: DownloadSelection, binding: DownloadBinding, options: Omit<DownloadOptions, 'clientOperationId'>): DownloadHandle {
    if (typeof options.hashPool?.runBounded !== 'function') fail('DOWNLOAD_BAD_INPUT');
    return this.recover(selection, binding, options, null, true);
  }
  recover(selection: DownloadSelection, binding: DownloadBinding, options: Omit<DownloadOptions, 'clientOperationId'>,
    resumeOperationId: string | null = null, cancelOnly = false): DownloadHandle {
    if (!binding || ![binding.profileId, binding.userId, binding.transferId, binding.clientOperationId, binding.objectId].every(uuid)
      || binding.profileId !== options.profileId || binding.serverIdentity !== options.serverIdentity || !hash(binding.sha256)
      || !Number.isSafeInteger(binding.size) || binding.size < 0 || binding.size > LIMITS.maxFileBytes) fail('DOWNLOAD_BAD_INPUT');
    return this.admit(null, selection, { ...options, clientOperationId: binding.clientOperationId }, structuredClone(binding), resumeOperationId, cancelOnly);
  }
  private admit(file: TransferFile | null, selection: DownloadSelection, options: DownloadOptions, binding: DownloadBinding | null,
    resumeOperationId: string | null = null, cancelOnly = false): DownloadHandle {
    if (this.closing) fail('TRANSFER_CLOSED');
    if (!selection || typeof selection.destinationPath !== 'string' || !isAbsolute(selection.destinationPath)
      || selection.destinationPath.includes('\0') || selection.destinationPath.length > 4096 || !selection.parentIdentity
      || ![selection.parentIdentity.dev, selection.parentIdentity.ino].every(value => typeof value === 'string' && /^\d{1,30}$/.test(value))
      || !uuid(options?.profileId) || !hash(options?.serverIdentity) || typeof options.hashPool?.hash !== 'function'
      || (options.onBinding !== undefined && typeof options.onBinding !== 'function')
      || (options.onLocalReady !== undefined && typeof options.onLocalReady !== 'function')) fail('DOWNLOAD_BAD_INPUT');
    const operationId = options.clientOperationId ?? randomUUID();
    if (!uuid(operationId)) fail('DOWNLOAD_BAD_INPUT');
    if (this.jobs.has(operationId)) fail('TRANSFER_DUPLICATE');
    if (this.active + this.options.otherActive() >= 4 && this.queue.length + this.options.otherQueued() >= 20) fail('TRANSFER_QUEUE_FULL');
    const channel = this.session.acquireTransferChannel();
    if (channel.signal.aborted) fail('CONNECTION_CLOSED');
    if ((resumeOperationId || cancelOnly) && channel.resume !== true) fail('RESUME_DISABLED');
    if (!channel.respond) fail('DOWNLOAD_UNAVAILABLE');
    if (channel.serverIdentity !== options.serverIdentity) fail('DOWNLOAD_SCOPE');
    if (binding && binding.userId !== channel.userId) fail('DOWNLOAD_SCOPE');
    let resolve!: Job['resolve'], reject!: Job['reject'];
    const done = new Promise<DownloadResult>((yes, no) => { resolve = yes; reject = no; }); void done.catch(() => undefined);
    const job: Job = { operationId, selection: structuredClone(selection), options: { ...options }, channel, file, binding,
      recovery: binding !== null, name: file?.name ?? basename(selection.destinationPath), size: file ? Number(file.size) : binding!.size,
      task: null, lease: null, local: null, phase: 'QUEUED', code: null, received: 0, written: 0, durable: 0, limit: 0,
      receipt: null, acknowledged: false, finishSeen: false, publishing: false, failure: null, cancelRequested: false,
      pauseRequested: false, localSuspended: false,
      resumeOperationId, localWritable: false, controller: new AbortController(),
      initializeMissing: (options as DownloadResumeOptions).initializeMissing === true,
      cancelOnly,
      remotePossible: false, preserveRemote: binding !== null, active: false, settling: false, settled: false,
      nextPollAt: performance.now() + this.options.pollMs, lastProgressAt: performance.now(), writes: new Set(), writeTail: Promise.resolve(),
      checkpoint: null, checkpointTimer: null, statusPending: null, wake: null, done, resolve, reject,
      disconnect: () => {
        if (!job.finishSeen && !job.receipt && (!job.recovery || job.resumeOperationId)) {
          const reason = safe(channel.signal.reason);
          job.failure ??= new DownloadError(channel.resume === true && !interruption(reason.code) ? reason.code : 'CONNECTION_CLOSED');
        }
        this.wake(job); if (!job.active) void this.settle(job, new DownloadError('CONNECTION_CLOSED'));
      } };
    channel.signal.addEventListener('abort', job.disconnect, { once: true });
    this.jobs.set(operationId, job); this.queue.push(job); this.publish(job); this.pump();
    return Object.freeze({ clientOperationId: operationId, done, snapshot: () => this.progress(job),
      cancel: () => this.cancelJob(job), status: () => this.query(job), pause: () => this.pauseJob(job) });
  }
  pump(): void {
    while (!this.closing && this.active + this.options.otherActive() < 4 && this.queue.length) {
      const job = this.queue.shift()!; if (job.settled || job.settling) continue;
      job.active = true; this.active++; void this.run(job);
    }
  }
  cancel(id: string): Promise<DownloadProgress> {
    const job = this.jobs.get(id); return job ? this.cancelJob(job) : Promise.reject(new DownloadError('TASK_NOT_FOUND'));
  }
  status(id: string): Promise<DownloadTaskSnapshot> {
    const job = this.jobs.get(id); return job ? this.query(job) : Promise.reject(new DownloadError('TASK_NOT_FOUND'));
  }
  private progress(job: Job): DownloadProgress {
    return Object.freeze({ clientOperationId: job.operationId, transferId: job.task?.transferId ?? job.binding?.transferId ?? null,
      phase: job.phase, name: job.name, size: job.size, receivedBytes: job.received, durableOffset: job.durable,
      sendLimit: job.limit, code: job.code, task: job.task ? structuredClone(job.task) : null,
      localCommitted: job.receipt !== null, receiptAcknowledged: job.acknowledged });
  }
  private publish(job: Job, cause: 'progress' | 'cancel' = 'progress'): void {
    // In-flight writes and remote ACKs can still arrive while cancellation drains.
    if (job.phase === 'CANCELLING' && cause !== 'cancel') return;
    try { this.options.onProgress?.(this.progress(job)); } catch { /* Observer isolation. */ }
  }
  private wake(job: Job): void { job.wake?.(); }
  private sendRequest(job: Job, type: TransferRequestType, metadata: JsonObject,
    options: RequestOptions = {}): Promise<Frame> {
    const onResponse = options.onResponse;
    return job.channel.request(type, metadata, { ...options, ...(onResponse ? { onResponse: frame => {
      try { onResponse(frame); } catch (error) { job.failure ??= safe(error); throw error; }
    } } : {}) });
  }
  private wait(job: Job, ms: number): Promise<void> {
    return new Promise(resolve => {
      const done = (): void => { clearTimeout(timer); if (job.wake === done) job.wake = null; resolve(); };
      const timer = setTimeout(done, Math.max(1, ms)); job.wake = done;
    });
  }
  private check(job: Job, offline = false): void {
    if (job.receipt) return;
    if (job.failure) throw job.failure;
    if (!offline && job.channel.signal.aborted) fail('CONNECTION_CLOSED');
    if (job.cancelRequested) fail('TRANSFER_CANCELLED');
    if (job.task && terminal(job.task) && !(job.recovery && job.task.state === 'COMPLETED')) fail(job.task.error?.code ?? 'DOWNLOAD_FAILED');
  }
  private hasher(job: Job): LocalFileHasher {
    return async (reader, expectedIdentity) => {
      // Publication owns this bounded hash once started; late cancel/disconnect
      // waits for its no-overwrite transaction, then preserves a saved result.
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), this.options.finalTimeoutMs);
      try {
        const result = await job.options.hashPool.hash(reader, { mode: 'full', expectedSize: job.size }, { expectedIdentity, signal: controller.signal });
        if (controller.signal.aborted) throw (job.failure ??= new DownloadError('DOWNLOAD_FINAL_TIMEOUT'));
        if (job.publishing) { job.phase = 'COMMITTING'; this.publish(job); }
        return { size: result.fileSize, sha256: result.sha256, identity: result.identity };
      } catch (error) {
        if (controller.signal.aborted) throw (job.failure ??= new DownloadError('DOWNLOAD_FINAL_TIMEOUT'));
        throw error;
      }
      finally { clearTimeout(timeout); }
    };
  }
  private async run(job: Job): Promise<void> {
    let failure: DownloadError | undefined;
    try {
      this.check(job); job.phase = 'PREPARING'; this.publish(job);
      if (job.cancelOnly) {
        await this.prepareCancellation(job);
        if (!job.receipt) { job.cancelRequested = true; job.preserveRemote = false; fail('TRANSFER_CANCELLED'); }
      }
      else if (job.recovery) {
        if (job.resumeOperationId) await this.prepareResume(job); else await this.prepareRecovery(job);
      }
      else {
        await this.begin(job);
        while (!job.lease) {
          this.check(job); await this.pollOrWait(job, job.lastProgressAt + this.options.progressTimeoutMs);
          if (job.task?.state === 'READY' || job.task?.state === 'TRANSFERRING') await this.begin(job);
        }
        this.check(job);
        job.binding = { profileId: job.options.profileId, serverIdentity: job.options.serverIdentity, userId: job.channel.userId,
          transferId: job.task!.transferId, clientOperationId: job.operationId, objectId: job.file!.objectId,
          version: job.file!.version, size: job.size, sha256: job.file!.sha256 };
        await job.options.onBinding?.(Object.freeze({ ...job.binding })); this.check(job);
        job.local = await LocalDownload.create({ ...job.selection, binding: job.binding, hash: this.hasher(job),
          ...(job.channel.resume === true ? { resumeContext: { leaseEpoch: job.lease!.leaseEpoch,
            createdAtMs: job.task!.createdAtMs, expiresAtMs: job.task!.expiresAtMs! } } : {}) });
        job.localWritable = true;
      }
      if (job.localWritable) { await job.options.onLocalReady?.(); this.check(job); }
      if (!job.receipt) {
        this.check(job); job.phase = 'TRANSFERRING'; job.lastProgressAt = performance.now(); this.publish(job);
        await this.grant(job);
        while (!job.finishSeen) {
          this.check(job);
          if (job.pauseRequested) { await this.pauseRemote(job); break; }
          await this.pollOrWait(job, job.lastProgressAt + this.options.progressTimeoutMs);
        }
        if (job.task!.state !== 'PAUSED') {
          this.clearCheckpointTimer(job); await this.drain(job); this.check(job, true);
          job.phase = 'VERIFYING'; job.publishing = true; this.publish(job);
          job.receipt = await job.local!.publish(); job.publishing = false; job.durable = job.size;
          job.phase = 'LOCAL_COMMITTED'; this.publish(job);
        }
      }
      await this.confirm(job);
    } catch (error) {
      failure = job.failure ?? (job.cancelRequested ? new DownloadError('TRANSFER_CANCELLED') : safe(error));
      // Fence incoming DATA/checkpoints before draining and cancelling the local
      // writer. Late in-credit frames must not replace the original failure.
      // Explicit cancellation already has its own synchronous admission fence.
      if (failure.code !== 'TRANSFER_CANCELLED') job.failure ??= failure;
      this.clearCheckpointTimer(job); await this.drain(job);
      const retain = job.channel.resume === true && !job.cancelRequested && interruption(failure.code);
      if (retain) { job.preserveRemote = true; if (!job.channel.signal.aborted) job.channel.close('CONNECTION_CLOSED'); }
      if (job.local && !job.receipt && (!job.localSuspended || job.cancelRequested)) {
        try {
          const stored = job.local.snapshot();
          const keep = !job.cancelRequested && (job.recovery && !job.localWritable || job.channel.resume === true && stored.state === 'COMMITTING');
          if (!job.cancelRequested && job.channel.resume === true && stored.state === 'COMMITTING') job.preserveRemote = true;
          const local = keep ? stored : retain ? await job.local.suspend() : await job.local.cancel();
          if (retain) { job.localSuspended = true; job.durable = local.durableOffset; }
          if (local.receipt) { job.receipt = local.receipt; job.durable = job.size; job.phase = 'LOCAL_COMMITTED'; }
        } catch (cleanupError) { failure = safe(cleanupError); job.failure = failure; job.preserveRemote = true; }
      }
      if (job.receipt) { job.code = failure.code; await this.confirm(job); }
      else if (job.task && !terminal(job.task) && !job.preserveRemote && !job.channel.signal.aborted) {
        try { await this.cancelRemote(job); }
        catch { job.failure ??= new DownloadError(job.cancelRequested ? 'CANCEL_UNCONFIRMED' : failure.code); job.channel.close('CANCEL_UNCONFIRMED'); }
      } else if (!job.task && job.remotePossible && !job.channel.signal.aborted) {
        job.failure ??= new DownloadError('DOWNLOAD_BEGIN_UNCONFIRMED'); job.channel.close('DOWNLOAD_BEGIN_UNCONFIRMED');
      } else if (job.resumeOperationId && job.remotePossible && !job.lease && !job.channel.signal.aborted
        && job.task?.state !== 'AWAITING_RECEIPT' && !(job.task && terminal(job.task))) {
        job.channel.close('CONNECTION_CLOSED');
      }
    }
    await this.settle(job, failure);
  }
  private async begin(job: Job): Promise<void> {
    this.check(job); let response: G2Response | undefined; job.remotePossible = true;
    await this.sendRequest(job, MessageType.DOWNLOAD_BEGIN, { clientOperationId: job.operationId, fileId: job.file!.fileId }, {
      onResponse: frame => {
        response = validateG2Response(frame, 'server');
        if (response.type === MessageType.ERROR) { if (!job.task) job.remotePossible = false; return; }
        if (response.type !== MessageType.DOWNLOAD_BEGIN) invalid('Expected download BEGIN');
        const { task, lease } = response.metadata;
        if (lease && (lease.connectionId !== job.channel.connectionId || lease.startOffset !== '0'
          || (job.lease && lease.leaseEpoch !== job.lease.leaseEpoch))) invalid('Foreign or resumable download lease');
        const owner = this.routes.get(task.transferId);
        if ((owner && owner !== job) || this.options.hasOtherRoute(task.transferId)) invalid('Duplicate download owner');
        if (lease) job.lease = { ...lease };
        this.applyTask(job, task, true); this.routes.set(task.transferId, job); this.retired.delete(task.transferId);
      },
    });
    if (!response) invalid('Missing download BEGIN response');
    if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
    if (job.task?.state === 'COMPLETED' || job.task?.state === 'AWAITING_RECEIPT') {
      job.preserveRemote = true; fail('DOWNLOAD_RECOVERY_REQUIRED');
    }
    this.check(job);
  }
  private async prepareRecovery(job: Job): Promise<void> {
    await this.recoveryStatus(job);
    job.local = await LocalDownload.reopenCommitted(job.selection, job.binding!, { hash: this.hasher(job) });
    const local = job.local.snapshot(); job.receipt = local.receipt!;
    job.acknowledged = local.receiptAcknowledged && job.task?.state === 'COMPLETED';
    job.received = job.size; job.written = job.size; job.durable = job.size; job.phase = 'LOCAL_COMMITTED'; this.publish(job);
  }
  private async prepareCancellation(job: Job): Promise<void> {
    await this.recoveryStatus(job);
    // Opening evidence never grants receive credit or renews the remote lease.
    try {
      job.local = await job.options.hashPool.runBounded!(signal => LocalDownload.openRecovery(job.selection, job.binding!,
        { hash: this.hasher(job), signal }), { signal: job.channel.signal });
    } catch (error) {
      if (safe(error).code === 'LOCAL_NOT_FOUND') { await this.cancelRemote(job); return; }
      if (safe(error).code !== 'LOCAL_RECOVERY_REQUIRED') throw error;
      try { job.local = await LocalDownload.openPublication(job.selection, job.binding!, { hash: this.hasher(job) }); }
      catch (publicationError) {
        if (safe(publicationError).code !== 'LOCAL_RECOVERY_REQUIRED') throw publicationError;
        job.local = await LocalDownload.reopenCommitted(job.selection, job.binding!, { hash: this.hasher(job) });
      }
    }
    // A published file wins over cancellation. Otherwise confirm the remote
    // terminal state before removing an intact recoverable local checkpoint.
    const stored = job.local.snapshot();
    job.received = job.written = job.durable = stored.durableOffset; this.publish(job);
    let local = stored;
    if (stored.state === 'COMMITTING') local = await job.local.cancel();
    if (!local.receipt) { await this.cancelRemote(job); local = await job.local.cancel(); }
    if (local.receipt) {
      job.receipt = local.receipt; job.received = job.written = job.durable = job.size;
      job.acknowledged = local.receiptAcknowledged && job.task?.state === 'COMPLETED'; this.publish(job);
    }
  }
  private async recoveryStatus(job: Job): Promise<void> {
    let response: G2Response | undefined;
    await this.sendRequest(job, MessageType.TASK_STATUS, {}, { transferId: taskBytes(job.binding!.transferId), onResponse: frame => {
      response = validateG2Response(frame, 'server');
      if (response.type === MessageType.ERROR) return;
      if (response.type !== MessageType.TASK_STATUS || response.metadata.task.direction !== 'download') invalid('Invalid receipt recovery status');
      const task = response.metadata.task, binding = job.binding!;
      if (task.transferId !== binding.transferId || task.clientOperationId !== binding.clientOperationId
        || task.file.objectId !== binding.objectId || task.file.version !== binding.version || task.size !== String(binding.size)
        || task.sha256 !== binding.sha256) invalid('Changed receipt recovery binding');
      job.file = structuredClone(task.file); job.name = task.name; this.applyTask(job, task, true);
      const owner = this.routes.get(task.transferId);
      if ((owner && owner !== job) || this.options.hasOtherRoute(task.transferId)) invalid('Duplicate receipt recovery owner');
      this.routes.set(task.transferId, job); this.retired.delete(task.transferId);
    } });
    if (!response) invalid('Missing receipt recovery status');
    if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
  }
  private async prepareResume(job: Job): Promise<void> {
    await this.recoveryStatus(job); this.check(job);
    const signal = AbortSignal.any([job.controller.signal, job.channel.signal]);
    try {
      job.local = await job.options.hashPool.runBounded!(scanSignal => LocalDownload.openRecovery(job.selection, job.binding!,
        { hash: this.hasher(job), signal: scanSignal }), { signal });
    } catch (error) {
      if (safe(error).code === 'LOCAL_NOT_FOUND' && job.initializeMissing) {
        if (job.task!.durableOffset !== '0' || terminal(job.task!) || job.task!.state === 'AWAITING_RECEIPT') fail('DOWNLOAD_RECOVERY_REQUIRED');
      } else {
        if (safe(error).code !== 'LOCAL_RECOVERY_REQUIRED') throw error;
        try { job.local = await LocalDownload.openPublication(job.selection, job.binding!, { hash: this.hasher(job) }); }
        catch (publicationError) {
          if (safe(publicationError).code !== 'LOCAL_RECOVERY_REQUIRED') throw publicationError;
          job.local = await LocalDownload.reopenCommitted(job.selection, job.binding!, { hash: this.hasher(job) });
          const committed = job.local.snapshot(); job.receipt = committed.receipt!;
          job.acknowledged = committed.receiptAcknowledged && job.task?.state === 'COMPLETED';
          job.received = job.written = job.durable = job.size; this.publish(job); return;
        }
      }
    }
    const local = job.local?.snapshot() ?? null;
    job.received = job.written = job.durable = local?.durableOffset ?? 0; this.publish(job);
    this.check(job);
    if (local?.state === 'COMMITTING' && job.task!.state !== 'AWAITING_RECEIPT') fail('DOWNLOAD_RECOVERY_REQUIRED');
    if (terminal(job.task!)) fail(job.task!.error?.code ?? 'DOWNLOAD_RECOVERY_REQUIRED');
    const metadata = { direction: 'download', resumeOperationId: job.resumeOperationId!, expectedLeaseEpoch: job.task!.leaseEpoch,
      clientOperationId: job.operationId, objectId: job.binding!.objectId, version: job.binding!.version,
      size: String(job.size), sha256: job.binding!.sha256, durableOffset: String(local?.durableOffset ?? 0),
      durablePrefixSha256: local?.durablePrefixSha256 ?? EMPTY_SHA256 };
    const deadline = performance.now() + this.options.finalTimeoutMs;
    while (!job.lease) {
      this.check(job); if (performance.now() >= deadline) fail('TRANSFER_STALLED');
      let response: ResumeResponse | undefined; job.remotePossible = true;
      await this.sendRequest(job, MessageType.RESUME, metadata, { transferId: taskBytes(job.binding!.transferId), onResponse: frame => {
        response = validateResumeResponse(frame, 'server');
        if (response.type === MessageType.ERROR) { job.remotePossible = false; return; }
        if (response.type !== MessageType.RESUME || response.metadata.resumeOperationId !== job.resumeOperationId
          || response.metadata.task.direction !== 'download') invalid('Unexpected download recovery response');
        const { task, lease } = response.metadata;
        if (lease) {
          if (lease.connectionId !== job.channel.connectionId || BigInt(lease.leaseEpoch) <= BigInt(metadata.expectedLeaseEpoch)
            || Number(lease.startOffset) > (local?.durableOffset ?? 0) || job.lease) invalid('Foreign download recovery lease');
          job.lease = { ...lease };
          job.preserveRemote = false;
        }
        this.applyTask(job, task, true);
      } });
      if (!response) invalid('Missing download recovery response');
      if (response.type === MessageType.ERROR) {
        // Expiry can be committed while RESUME is being prepared. Its ERROR
        // carries no snapshot: obtain the bound terminal facts before the UI
        // may offer checkpoint cleanup. An unavailable status leaves recovery
        // evidence intact and does not replace the original resume failure.
        if (response.metadata.code === 'TASK_EXPIRED') {
          try { await this.recoveryStatus(job); } catch { /* No inferred terminal state. */ }
        }
        throw new RemoteError(response.metadata);
      }
      this.check(job);
      if (!job.lease) {
        if (job.task!.state === 'AWAITING_RECEIPT') {
          if (!local || local.durableOffset !== job.size || local.durablePrefixSha256 !== job.binding!.sha256) fail('LOCAL_SIZE_MISMATCH');
          job.phase = local.state === 'COMMITTING' ? 'COMMITTING' : 'VERIFYING'; job.publishing = true; this.publish(job);
          job.receipt = local.state === 'COMMITTING' ? await job.local!.resumePublication() : await job.local!.publishRecovered();
          job.publishing = false; job.received = job.written = job.durable = job.size; this.publish(job); return;
        }
        if (terminal(job.task!)) fail('DOWNLOAD_RECOVERY_REQUIRED');
        await this.wait(job, this.options.pollMs);
      }
    }
    if (!local) {
      if (job.lease!.startOffset !== '0' || job.task!.durablePrefixSha256 !== EMPTY_SHA256) invalid('Initialized download has nonzero credit');
      job.local = await LocalDownload.create({ ...job.selection, binding: job.binding!, hash: this.hasher(job),
        resumeContext: { leaseEpoch: job.lease!.leaseEpoch, createdAtMs: job.task!.createdAtMs, expiresAtMs: job.task!.expiresAtMs! } });
      job.localWritable = true; return;
    }
    const reset = await job.options.hashPool.runBounded!(scanSignal => job.local!.resetForLease({
      resumeOperationId: job.resumeOperationId!, oldLeaseEpoch: local.leaseEpoch!, newLeaseEpoch: job.lease!.leaseEpoch,
      targetOffset: Number(job.lease!.startOffset), targetPrefixSha256: job.task!.durablePrefixSha256,
      createdAtMs: job.task!.createdAtMs, expiresAtMs: job.task!.expiresAtMs!,
    }, { signal: scanSignal }), { signal });
    this.check(job); job.localWritable = true; job.received = job.written = job.durable = job.limit = reset.durableOffset;
  }
  private async grant(job: Job): Promise<void> {
    if (job.finishSeen || job.pauseRequested || job.cancelRequested || job.failure || job.channel.signal.aborted) return;
    const limit = Math.min(job.size, job.durable + LIMITS.taskWindowBytes);
    job.limit = limit;
    await job.channel.event(MessageType.WINDOW, { leaseEpoch: job.lease!.leaseEpoch, sendLimit: String(limit) }, { transferId: taskBytes(job.task!.transferId) });
  }
  receive(frame: Frame): void | Promise<void> {
    const message = validateG2Event(frame, 'server'), id = idOf(frame), job = this.routes.get(id);
    if (!job) {
      const retired = this.retired.get(id);
      if (retired?.connectionId === this.session.acquireTransferChannel().connectionId) return;
      invalid('Unknown download event');
    }
    if (job.settling || job.settled) return;
    if (message.type === MessageType.TASK_EVENT) {
      if (message.metadata.task.direction !== 'download') invalid('Unexpected upload event');
      this.applyTask(job, message.metadata.task); return;
    }
    if (message.type === MessageType.ERROR) { job.failure ??= new DownloadError(message.metadata.code); this.wake(job); return; }
    if (message.type !== MessageType.DATA || !job.lease || message.metadata.leaseEpoch !== job.lease.leaseEpoch
      || !job.local || job.finishSeen || job.channel.signal.aborted) invalid('Unexpected download data or lease');
    const offset = Number(message.header.offset), end = offset + message.payload.byteLength;
    if (offset !== job.received || end > job.size || end > job.limit
      || message.payload.byteLength !== Math.min(transferPayloadBytes(job.channel), job.size - offset)) invalid('Download exceeded offset, chunk boundary or credit');
    job.received = end;
    if (job.cancelRequested || job.failure) return;
    // A byte window may contain hundreds of negotiated small DATA frames.
    // Return each queued operation to the bounded wire handler pool, while
    // submitting only one write at a time to the smaller local-storage queue.
    const write = job.writeTail.then(() => {
      if (job.failure && !(job.channel.resume === true && interruption(job.failure.code))) throw job.failure;
      return job.local!.write(offset, message.payload);
    });
    job.writeTail = write.then(() => undefined, () => undefined);
    job.writes.add(write);
    return write.then(written => {
      job.written = written; job.lastProgressAt = performance.now(); this.publish(job); this.wake(job);
      if (job.finishSeen || job.pauseRequested || job.cancelRequested || job.failure) return;
      if (written - job.durable >= LIMITS.checkpointBytes || written === job.size) return this.checkpoint(job);
      this.armCheckpoint(job);
    }, error => { job.failure ??= safe(error); this.wake(job); }).finally(() => { job.writes.delete(write); });
  }
  async request(frame: Frame): Promise<void> {
    const request = validateG2Request(frame, 'server');
    if (request.type !== MessageType.FINISH || !('objectId' in request.metadata)) invalid('Unexpected server transfer request');
    const job = this.routes.get(idOf(frame)), channel = job?.channel ?? this.session.acquireTransferChannel();
    if (!channel.respond) invalid('Missing download reply capability');
    if (!job) {
      const retired = this.retired.get(idOf(frame));
      if (!retired || retired.connectionId !== channel.connectionId || !retired.lease || !retired.file) invalid('Unknown download FINISH');
      this.finishBinding(request.metadata, retired.lease, retired.file);
      if (retired.receipt) await channel.respond(frame, { ...createSuccessMetadata(), leaseEpoch: retired.lease.leaseEpoch,
        state: 'LOCAL_COMMITTED', receipt: retired.receipt });
      else await channel.respond(frame, createErrorMetadata({ code: 'DOWNLOAD_FAILED', message: '下载未完成。', retryable: false }), true);
      return;
    }
    if (!job.lease || !job.file) invalid('Download FINISH without lease');
    this.finishBinding(request.metadata, job.lease, job.file);
    if (job.received !== job.size || !job.local || job.cancelRequested || job.failure) {
      if (!job.cancelRequested) job.failure ??= new DownloadError('SIZE_MISMATCH');
      this.wake(job);
      await channel.respond(frame, createErrorMetadata({ code: 'SIZE_MISMATCH', message: '下载尚未接收完整数据。', retryable: false }), true); return;
    }
    job.finishSeen = true; this.clearCheckpointTimer(job);
    if (!job.receipt) { job.phase = job.publishing ? 'COMMITTING' : 'VERIFYING'; this.publish(job); }
    await channel.respond(frame, job.receipt
      ? { ...createSuccessMetadata(), leaseEpoch: job.lease.leaseEpoch, state: 'LOCAL_COMMITTED', receipt: job.receipt }
      : { ...createSuccessMetadata(), leaseEpoch: job.lease.leaseEpoch, state: job.phase === 'COMMITTING' ? 'COMMITTING' : 'VERIFYING' });
    this.wake(job);
  }
  private finishBinding(metadata: { leaseEpoch: string; objectId: string; version: string; size: string; sha256: string }, lease: TransferLease, file: TransferFile): void {
    if (metadata.leaseEpoch !== lease.leaseEpoch || metadata.objectId !== file.objectId || metadata.version !== file.version
      || metadata.size !== file.size || metadata.sha256 !== file.sha256) invalid('Changed download FINISH binding');
  }
  private clearCheckpointTimer(job: Job): void { if (job.checkpointTimer) clearTimeout(job.checkpointTimer); job.checkpointTimer = null; }
  private armCheckpoint(job: Job): void {
    if (job.checkpointTimer || job.checkpoint || job.finishSeen || job.pauseRequested) return;
    job.checkpointTimer = setTimeout(() => { job.checkpointTimer = null; void this.checkpoint(job); }, LIMITS.checkpointMs);
  }
  private checkpoint(job: Job): Promise<void> {
    if (job.checkpoint) return job.checkpoint;
    this.clearCheckpointTimer(job);
    const pending = (async () => {
      if (job.pauseRequested || job.cancelRequested || job.failure || !job.local) return;
      const local = await job.local.checkpoint(); job.durable = local.durableOffset; this.publish(job);
      if (job.channel.signal.aborted) return;
      try {
        await job.channel.event(MessageType.CHECKPOINT, { leaseEpoch: job.lease!.leaseEpoch, durablePrefixSha256: local.durablePrefixSha256 },
          { transferId: taskBytes(job.task!.transferId), offset: BigInt(local.durableOffset) });
        await this.grant(job);
      } catch (error) { if (!job.finishSeen) throw error; }
    })().catch(error => { job.failure ??= safe(error); this.wake(job); });
    job.checkpoint = pending;
    void pending.finally(() => { if (job.checkpoint === pending) job.checkpoint = null; });
    return pending;
  }
  private async drain(job: Job): Promise<void> { await Promise.allSettled([...job.writes]); await job.checkpoint; }
  private async confirm(job: Job): Promise<void> {
    if (!job.receipt || !job.local || !job.task) return;
    job.phase = 'LOCAL_COMMITTED'; this.publish(job);
    if (job.channel.signal.aborted) { job.code = 'CONNECTION_CLOSED'; return; }
    try {
      if (!job.recovery && job.lease) await job.channel.event(MessageType.CHECKPOINT,
        { leaseEpoch: job.lease.leaseEpoch, durablePrefixSha256: job.receipt.sha256 },
        { transferId: taskBytes(job.task.transferId), offset: BigInt(job.size) });
      let response: G2Response | undefined;
      await this.sendRequest(job, MessageType.RECEIPT, { ...job.receipt }, { transferId: taskBytes(job.task.transferId), onResponse: frame => {
        response = validateG2Response(frame, 'server');
        if (response.type === MessageType.ERROR) return;
        if (response.type !== MessageType.RECEIPT) invalid('Expected receipt confirmation');
        this.applyTask(job, response.metadata.task);
      } });
      if (!response) invalid('Missing receipt confirmation');
      if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
      await job.local.markReceiptAcknowledged(job.receipt.receiptId);
      job.acknowledged = true; job.phase = 'COMPLETED'; job.code = null;
    } catch (error) { job.code = safe(error).code; }
    this.publish(job);
  }
  private applyTask(job: Job, task: DownloadTaskSnapshot, initial = false): void {
    if (task.clientOperationId !== job.operationId || !job.file || !sameFile(task.file, job.file)
      || task.size !== String(job.size) || (job.task && task.transferId !== job.task.transferId)) invalid('Changed download binding');
    if (job.task) {
      const revision = BigInt(task.taskRevision), previous = BigInt(job.task.taskRevision);
      if (revision < previous) return;
      if (revision === previous) { if (JSON.stringify(task) !== JSON.stringify(job.task)) invalid('Conflicting download revision'); return; }
      if (terminal(job.task)) invalid('Terminal download changed');
      if (job.task.state === 'AWAITING_RECEIPT' && ['PREPARING', 'READY', 'TRANSFERRING'].includes(task.state)) invalid('Download state regressed');
    }
    if (job.lease && (terminal(task) ? BigInt(task.leaseEpoch) < BigInt(job.lease.leaseEpoch) : task.leaseEpoch !== job.lease.leaseEpoch)) invalid('Download snapshot lease mismatch');
    if (!initial && !job.cancelOnly && !(job.resumeOperationId && !job.localWritable) && Number(task.durableOffset) > job.durable) invalid('Server advanced unacknowledged download progress');
    if (!initial && task.state === 'COMPLETED' && !job.receipt) invalid('Download completed before local publication');
    if (job.channel.resume !== true && ['PAUSING', 'PAUSED', 'INTERRUPTED', 'VERIFYING', 'COMMITTING'].includes(task.state)) invalid('Unsupported download state');
    job.task = structuredClone(task); this.wake(job); this.publish(job);
  }
  private query(job: Job): Promise<DownloadTaskSnapshot> {
    if (!job.task) return Promise.reject(new DownloadError('TASK_NOT_STARTED'));
    if (job.settled && terminal(job.task)) return Promise.resolve(structuredClone(job.task));
    if (job.settled || job.settling) return Promise.reject(new DownloadError(job.code ?? 'DOWNLOAD_FINISHED'));
    if (job.statusPending) return job.statusPending;
    const pending = (async () => {
      let response: G2Response | undefined;
      await this.sendRequest(job, MessageType.TASK_STATUS, {}, { transferId: taskBytes(job.task!.transferId), onResponse: frame => {
        response = validateG2Response(frame, 'server');
        if (response.type === MessageType.ERROR) return;
        if (response.type !== MessageType.TASK_STATUS || response.metadata.task.direction !== 'download') invalid('Unexpected download status');
        if (!job.settled && !job.settling) this.applyTask(job, response.metadata.task);
      } });
      if (!response) invalid('Missing download status');
      if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
      return structuredClone(job.task!);
    })();
    job.statusPending = pending;
    void pending.finally(() => { if (job.statusPending === pending) job.statusPending = null; }).catch(() => undefined);
    return pending;
  }
  private async pollOrWait(job: Job, deadline: number): Promise<void> {
    this.check(job); if (performance.now() >= deadline) fail('TRANSFER_STALLED');
    if (performance.now() >= job.nextPollAt && job.task) {
      job.nextPollAt = performance.now() + this.options.pollMs; await this.query(job); return;
    }
    await this.wait(job, Math.min(deadline, job.nextPollAt) - performance.now());
  }
  private async cancelRemote(job: Job): Promise<void> {
    let response: G2Response | undefined;
    await this.sendRequest(job, MessageType.CANCEL, job.lease ? { leaseEpoch: job.lease.leaseEpoch } : {},
      { transferId: taskBytes(job.task!.transferId), onResponse: frame => {
        response = validateG2Response(frame, 'server');
        if (response.type === MessageType.ERROR) return;
        if (response.type !== MessageType.CANCEL || response.metadata.task.direction !== 'download') invalid('Unexpected download cancellation');
        this.applyTask(job, response.metadata.task);
      } });
    if (!response) invalid('Missing download cancellation');
    if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
  }
  private async cancelJob(job: Job): Promise<DownloadProgress> {
    if (!job.cancelRequested && !job.settled && !job.settling && !job.receipt) {
      job.cancelRequested = true; job.phase = 'CANCELLING'; job.preserveRemote = false;
      this.clearCheckpointTimer(job); job.controller.abort(); this.wake(job); this.publish(job, 'cancel');
      if (!job.active) void this.settle(job, new DownloadError('TRANSFER_CANCELLED'));
    }
    await job.done.catch(() => undefined); return this.progress(job);
  }
  private async pauseJob(job: Job): Promise<DownloadProgress> {
    if (job.channel.resume !== true) fail('RESUME_DISABLED');
    if (job.settled && job.phase === 'PAUSED') return this.progress(job);
    if (!job.channel.receiveBarrier) fail('RESUME_UNAVAILABLE');
    if (job.settled || job.settling || job.finishSeen || job.receipt || job.publishing || !job.local || !job.lease || !job.task
      || job.cancelRequested || job.task.state === 'AWAITING_RECEIPT') fail('BAD_STATE');
    job.pauseRequested = true; job.phase = 'PAUSING'; this.clearCheckpointTimer(job); this.wake(job); this.publish(job);
    try { await job.done; } catch (error) { if (safe(error).code !== 'DOWNLOAD_PAUSED') throw error; }
    const result = this.progress(job);
    if (result.phase !== 'PAUSED') fail('BAD_STATE');
    return result;
  }
  private async pauseRemote(job: Job): Promise<void> {
    this.check(job); const transferId = taskBytes(job.task!.transferId);
    let response: ResumeResponse | undefined, barrier: Promise<void> | undefined;
    await this.sendRequest(job, MessageType.PAUSE, { phase: 'request', leaseEpoch: job.lease!.leaseEpoch }, {
      transferId, onResponse: frame => {
        response = validateResumeResponse(frame, 'server');
        if (response.type === MessageType.ERROR) return;
        if (response.type !== MessageType.PAUSE || response.metadata.task.direction !== 'download') invalid('Unexpected download pause');
        barrier = job.channel.receiveBarrier!(transferId); void barrier.catch(() => undefined);
        this.applyTask(job, response.metadata.task);
      },
    });
    if (!response) invalid('Missing download pause');
    if (response.type === MessageType.ERROR) {
      if (response.metadata.code === 'BAD_STATE') {
        job.pauseRequested = false;
        const current = await this.query(job);
        if (job.finishSeen || current.state === 'AWAITING_RECEIPT') return;
      }
      throw new RemoteError(response.metadata);
    }
    await barrier; await this.drain(job); this.check(job);
    const local = await job.local!.suspend(); job.localSuspended = true; job.durable = local.durableOffset; this.publish(job);
    this.check(job); let confirmation: ResumeResponse | undefined;
    await this.sendRequest(job, MessageType.PAUSE, { phase: 'confirm', leaseEpoch: job.lease!.leaseEpoch,
      durableOffset: String(local.durableOffset), durablePrefixSha256: local.durablePrefixSha256 }, { transferId, onResponse: frame => {
      confirmation = validateResumeResponse(frame, 'server');
      if (confirmation.type === MessageType.ERROR) return;
      if (confirmation.type !== MessageType.PAUSE || confirmation.metadata.task.direction !== 'download') invalid('Unexpected download pause confirmation');
      this.applyTask(job, confirmation.metadata.task);
    } });
    if (!confirmation) invalid('Missing download pause confirmation');
    if (confirmation.type === MessageType.ERROR) throw new RemoteError(confirmation.metadata);
    this.check(job); if (job.task!.state !== 'PAUSED') fail('PAUSE_UNCONFIRMED');
  }
  private async settle(job: Job, error?: DownloadError): Promise<void> {
    if (job.settled || job.settling) return;
    job.settling = true; this.clearCheckpointTimer(job); this.wake(job);
    const index = this.queue.indexOf(job); if (index !== -1) this.queue.splice(index, 1);
    job.channel.signal.removeEventListener('abort', job.disconnect);
    try { await job.local?.close(); } catch (failure) { error ??= safe(failure); }
    if (job.task) {
      if (this.routes.get(job.task.transferId) === job) this.routes.delete(job.task.transferId);
      this.retired.delete(job.task.transferId); this.retired.set(job.task.transferId, { connectionId: job.channel.connectionId,
        lease: job.lease, file: job.file, receipt: job.receipt });
      while (this.retired.size > 64) this.retired.delete(this.retired.keys().next().value!);
    }
    this.jobs.delete(job.operationId); if (job.active) { job.active = false; this.active--; }
    job.settled = true; job.settling = false;
    if (job.receipt && job.task) {
      job.phase = job.acknowledged ? 'COMPLETED' : 'LOCAL_COMMITTED';
      job.resolve({ task: structuredClone(job.task), receipt: { ...job.receipt }, receiptAcknowledged: job.acknowledged });
    } else if (job.pauseRequested && job.task?.state === 'PAUSED' && !error && !job.failure) {
      job.phase = 'PAUSED'; job.code = null; job.reject(new DownloadError('DOWNLOAD_PAUSED'));
    } else {
      const cancelled = !job.failure && ((job.task?.state === 'CANCELLED' && (!error || error.code === 'TRANSFER_CANCELLED'))
        || (!job.task && !job.remotePossible && job.cancelRequested));
      const stoppedCode = job.cancelOnly && job.task && ['FAILED', 'EXPIRED'].includes(job.task.state) ? job.task.error?.code : undefined;
      job.code = cancelled ? 'TRANSFER_CANCELLED' : job.failure?.code ?? stoppedCode ?? error?.code ?? job.task?.error?.code ?? 'DOWNLOAD_FAILED';
      job.phase = cancelled ? 'CANCELLED' : job.channel.resume === true && interruption(job.code) ? 'INTERRUPTED' : 'FAILED';
      job.reject(new DownloadError(job.code));
    }
    this.publish(job); this.options.schedule();
  }
  close(): Promise<void> {
    if (this.closePromise) return this.closePromise;
    this.closing = true;
    this.closePromise = Promise.all([...this.jobs.values()].map(job => this.cancelJob(job))).then(() => undefined);
    return this.closePromise;
  }
}
