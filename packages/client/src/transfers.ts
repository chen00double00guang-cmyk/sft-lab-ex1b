import { createHash, randomUUID, type Hash } from 'node:crypto';
import { LIMITS } from '../../domain/src/limits.js';
import { EMPTY_SHA256, MessageType, ProtocolError, normalizeName, parseTaskSnapshot, validateG2Event, validateG2Response, validateResumeResponse,
  type Frame, type JsonObject, type G2Response, type ResumeResponse, type TransferLease, type TransferFile, type TaskSnapshot, type DownloadTaskSnapshot, type UploadTaskSnapshot } from '../../protocol/src/index.js';
import type { HashPool } from '../../storage/src/hash-pool.js';
import type { SourceFile, DownloadBinding, DownloadSelection } from '../../storage/src/client-files.js';
import type { RequestOptions } from '../../transport/src/connection.js';
import { RemoteError, transferPayloadBytes, type AuthenticatedTransferChannel, type TransferRequestType, type TransferSession } from './session.js';
import { DownloadManager, type DownloadHandle, type DownloadOptions, type DownloadProgress, type DownloadResumeOptions } from './download-manager.js';
export type { DownloadHandle, DownloadOptions, DownloadProgress, DownloadResult, DownloadPhase, DownloadResumeOptions } from './download-manager.js';

export class ClientTransferError extends Error {
  constructor(readonly code: string) { super(code); this.name = 'ClientTransferError'; }
}
export type UploadPhase = 'QUEUED' | 'HASHING' | 'PREPARING' | 'TRANSFERRING' | 'VERIFYING' | 'COMMITTING'
  | 'PAUSING' | 'PAUSED' | 'INTERRUPTED' | 'CANCELLING' | 'COMPLETED' | 'CANCELLED' | 'FAILED';
export interface UploadProgress {
  readonly clientOperationId: string;
  readonly transferId: string | null;
  readonly phase: UploadPhase;
  readonly name: string;
  readonly size: number;
  /** Bytes handed to the bounded socket writer; FINISH still waits for every write completion. */
  readonly sentBytes: number;
  readonly durableOffset: number;
  readonly sendLimit: number;
  readonly code: string | null;
  readonly task: UploadTaskSnapshot | null;
}
export interface UploadHandle {
  readonly clientOperationId: string;
  /** Settles after completion or a durable explicit pause; interruption rejects. */
  readonly done: Promise<UploadTaskSnapshot>;
  snapshot(): UploadProgress;
  cancel(): Promise<UploadProgress>;
  status(): Promise<UploadTaskSnapshot>;
  pause(): Promise<UploadProgress>;
}
export interface UploadRecovery {
  readonly userId: string;
  readonly serverIdentity: string;
  readonly task: UploadTaskSnapshot;
}
export interface UploadPrepared {
  readonly clientOperationId: string; readonly dirId: string; readonly name: string;
  readonly size: string; readonly sha256: string;
}
export interface UploadOptions {
  readonly hashPool: OwnedHashPool; readonly clientOperationId?: string;
  /** Persist the original request after hashing and before the first BEGIN. */
  readonly onPrepared?: (request: Readonly<UploadPrepared>) => Promise<void>;
  /** Persist the validated task after synchronous routing, before any DATA. */
  readonly onBinding?: (task: Readonly<UploadTaskSnapshot>) => Promise<void>;
}
export type UploadResumeOptions = Omit<UploadOptions, 'clientOperationId' | 'onPrepared'> & { readonly resumeOperationId?: string };
export interface TransferClientOptions {
  readonly onProgress?: (progress: UploadProgress) => void;
  readonly onDownloadProgress?: (progress: DownloadProgress) => void;
  readonly pollMs?: number;
  readonly progressTimeoutMs?: number;
  readonly finalTimeoutMs?: number;
}
type OwnedHashPool = Pick<HashPool, 'hash'> & Partial<Pick<HashPool, 'runBounded'>>;
interface Job {
  operationId: string; dirId: string; name: string; size: number; sha256: string | null;
  source: SourceFile; hashPool: OwnedHashPool; channel: AuthenticatedTransferChannel;
  phase: UploadPhase; code: string | null; task: UploadTaskSnapshot | null; lease: TransferLease | null;
  sent: number; durable: number; durableHash: string; sendLimit: number; rolling: Hash; prefixes: Map<number, string>;
  cancelRequested: boolean; remotePossible: boolean; controller: AbortController; failure: ClientTransferError | null;
  wake: (() => void) | null; lastProgressAt: number; nextPollAt: number;
  statusPending: Promise<UploadTaskSnapshot> | null; active: boolean; settling: boolean; settled: boolean;
  recovery: UploadRecovery | null; resumeOperationId: string; pauseRequested: boolean; finishSent: boolean;
  options: UploadOptions;
  done: Promise<UploadTaskSnapshot>; resolve(task: UploadTaskSnapshot): void; reject(error: ClientTransferError): void;
  onDisconnect(): void;
}
const activeLimit = 4, queueLimit = 20, tombstoneLimit = 64;
const terminal = new Set(['COMPLETED', 'FAILED', 'CANCELLED', 'EXPIRED']);
const interruption = (code: string): boolean => ['CONNECTION_CLOSED', 'SOCKET_CLOSED', 'SOCKET_ERROR', 'PEER_ENDED',
  'WRITE_FAILED', 'WRITE_TIMEOUT', 'READ_FAILED', 'HEARTBEAT_TIMEOUT', 'SERVER_SHUTDOWN', 'TRANSFER_STALLED', 'REQUEST_TIMEOUT'].includes(code);
function identifier(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value)
    && value !== '00000000-0000-0000-0000-000000000000';
}
function taskBytes(value: string): Uint8Array { return Buffer.from(value.replaceAll('-', ''), 'hex'); }
function taskId(frame: Frame): string {
  const hex = Buffer.from(frame.header.transferId).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
function problem(code: string): never { throw new ClientTransferError(code); }
function completed(job: Job): boolean { return job.task?.state === 'COMPLETED'; }
function invalid(reason: string): never { throw new ProtocolError('BAD_FRAME', reason); }
function safeError(error: unknown): ClientTransferError {
  const code = (error as { code?: unknown } | null)?.code;
  return new ClientTransferError(typeof code === 'string' && /^[A-Z][A-Z0-9_]{0,63}$/.test(code) ? code : 'TRANSFER_FAILED');
}
function numberOption(value: number | undefined, fallback: number, minimum: number, maximum: number): number {
  const result = value ?? fallback;
  if (!Number.isSafeInteger(result) || result < minimum || result > maximum) problem('TRANSFER_BAD_CONFIG');
  return result;
}

/**
 * Transfer coordinator for the trusted utility process. Admitted uploads
 * own and close SourceFile; rejected admissions leave ownership with the caller.
 * HashPool is shared and remains caller-owned. Four active transfers and twenty
 * queued selections are supported, with no claim of aggregate rate limiting.
 * No whole-file buffer, password or renderer path is retained. Resume is opt-in.
 */
export class TransferClient {
  private readonly jobs = new Map<string, Job>();
  private readonly routes = new Map<string, Job>();
  private readonly retired = new Map<string, string>();
  private readonly queue: Job[] = [];
  private readonly detach: () => void;
  private readonly downloads: DownloadManager;
  private readonly pollMs: number;
  private readonly progressTimeoutMs: number;
  private readonly finalTimeoutMs: number;
  private active = 0;
  private closing = false;
  private closePromise: Promise<void> | null = null;

  constructor(private readonly session: TransferSession, private readonly options: TransferClientOptions = {}) {
    this.pollMs = numberOption(options.pollMs, 1_000, 1_000, 10_000);
    this.progressTimeoutMs = numberOption(options.progressTimeoutMs, 60_000, 1, 60_000);
    this.finalTimeoutMs = numberOption(options.finalTimeoutMs, 330_000, 1, 600_000);
    this.downloads = new DownloadManager(session, { pollMs: this.pollMs, progressTimeoutMs: this.progressTimeoutMs,
      finalTimeoutMs: this.finalTimeoutMs, otherActive: () => this.active, otherQueued: () => this.queue.length,
      hasOtherRoute: id => this.routes.has(id) || this.retired.has(id),
      schedule: () => this.pump(), ...(options.onDownloadProgress ? { onProgress: options.onDownloadProgress } : {}) });
    this.detach = session.attachTransferHandler(frame => this.receive(frame), frame => this.downloads.request(frame));
  }

  stats(): { active: number; queued: number; routes: number; prefixDigests: number; closed: boolean } {
    const downloads = this.downloads.stats();
    return { active: this.active + downloads.active, queued: this.queue.length + downloads.queued, routes: this.routes.size + downloads.routes,
      prefixDigests: [...this.jobs.values()].reduce((sum, job) => sum + job.prefixes.size, 0), closed: this.closing };
  }

  /** Bounded discovery on one authenticated generation; it never installs a DATA route. */
  async listTasks(): Promise<TaskSnapshot[]> {
    if (this.closing) problem('TRANSFER_CLOSED');
    const channel = this.session.acquireTransferChannel(), tasks: TaskSnapshot[] = [], seen = new Set<string>(), cursors = new Set<string>();
    let cursor: string | undefined;
    try {
      for (let page = 0; page < 50; page++) {
        const response = validateG2Response(await channel.request(MessageType.TASK_LIST, { limit: 20, ...(cursor ? { cursor } : {}) }), 'server');
        if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
        if (response.type !== MessageType.TASK_LIST || response.metadata.tasks.length > 20) invalid('Unexpected task list');
        for (const task of response.metadata.tasks) {
          if (seen.has(task.transferId)) invalid('Duplicate discovered task');
          seen.add(task.transferId); tasks.push(task);
        }
        if (!response.metadata.nextCursor) return tasks;
        cursor = response.metadata.nextCursor;
        if (cursors.has(cursor)) invalid('Repeated task cursor');
        cursors.add(cursor);
      }
      problem('TASK_LIST_LIMIT');
    } catch (error) { if (error instanceof ProtocolError) channel.close('BAD_FRAME'); throw error; }
  }
  async taskStatus(transferId: string): Promise<TaskSnapshot> {
    if (this.closing) problem('TRANSFER_CLOSED');
    if (!identifier(transferId)) problem('TRANSFER_BAD_INPUT');
    const channel = this.session.acquireTransferChannel();
    try {
      const response = validateG2Response(await channel.request(MessageType.TASK_STATUS, {}, { transferId: taskBytes(transferId) }), 'server');
      if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
      if (response.type !== MessageType.TASK_STATUS || response.metadata.task.transferId !== transferId) invalid('Unexpected discovered task');
      return response.metadata.task;
    } catch (error) { if (error instanceof ProtocolError) channel.close('BAD_FRAME'); throw error; }
  }
  /** Explicit cancellation of a detached task; it never acquires a DATA lease. */
  async cancelStoredTask(transferId: string): Promise<TaskSnapshot> {
    if (this.closing) problem('TRANSFER_CLOSED');
    if (!identifier(transferId)) problem('TRANSFER_BAD_INPUT');
    const channel = this.session.acquireTransferChannel();
    if (channel.resume !== true) problem('RESUME_DISABLED');
    try {
      const response = validateG2Response(await channel.request(MessageType.CANCEL, {}, { transferId: taskBytes(transferId) }), 'server');
      if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
      if (response.type !== MessageType.CANCEL || response.metadata.task.transferId !== transferId) invalid('Unexpected stored cancellation');
      return response.metadata.task;
    } catch (error) { if (error instanceof ProtocolError) channel.close('BAD_FRAME'); throw error; }
  }

  upload(source: SourceFile, dirId: string, name: string,
    options: UploadOptions): UploadHandle {
    return this.admitUpload(source, dirId, name, options);
  }
  resumeUpload(source: SourceFile, recovery: UploadRecovery,
    options: UploadResumeOptions): UploadHandle {
    const task = parseTaskSnapshot(recovery?.task);
    if (task.direction !== 'upload' || !identifier(recovery.userId) || !/^[a-f0-9]{64}$/.test(recovery.serverIdentity)) problem('TRANSFER_BAD_INPUT');
    return this.admitUpload(source, task.dirId, task.name, { ...options, clientOperationId: task.clientOperationId,
      recovery: { userId: recovery.userId, serverIdentity: recovery.serverIdentity, task } });
  }
  private admitUpload(source: SourceFile, dirId: string, name: string,
    options: UploadOptions & { recovery?: UploadRecovery; resumeOperationId?: string }): UploadHandle {
    if (this.closing) problem('TRANSFER_CLOSED');
    if (!source || typeof source.openReader !== 'function' || typeof source.close !== 'function'
      || !Number.isSafeInteger(source.size) || source.size < 0 || source.size > LIMITS.maxFileBytes
      || !identifier(dirId) || !options?.hashPool || typeof options.hashPool.hash !== 'function') problem('TRANSFER_BAD_INPUT');
    const operationId = options.clientOperationId ?? randomUUID();
    if (!identifier(operationId)) problem('TRANSFER_BAD_INPUT');
    if (this.jobs.has(operationId) || this.downloads.hasOperation(operationId)) problem('TRANSFER_DUPLICATE');
    const downloads = this.downloads.stats();
    if (this.active + downloads.active >= activeLimit && this.queue.length + downloads.queued >= queueLimit) problem('TRANSFER_QUEUE_FULL');
    const normalized = normalizeName(name), channel = this.session.acquireTransferChannel();
    if (channel.signal.aborted) problem('CONNECTION_CLOSED');
    if (options.recovery && (channel.resume !== true || typeof options.hashPool.runBounded !== 'function')) problem('RESUME_DISABLED');
    if (options.recovery && (options.recovery.userId !== channel.userId || options.recovery.serverIdentity !== channel.serverIdentity)) problem('RESUME_IDENTITY_MISMATCH');
    if (options.resumeOperationId !== undefined && !identifier(options.resumeOperationId)) problem('TRANSFER_BAD_INPUT');
    let resolve!: (task: UploadTaskSnapshot) => void, reject!: (error: ClientTransferError) => void;
    const done = new Promise<UploadTaskSnapshot>((yes, no) => { resolve = yes; reject = no; });
    // The handle may be observed via callbacks before the caller attaches a catch.
    void done.catch(() => undefined);
    const job: Job = { operationId, dirId, name: normalized, size: source.size, sha256: null, source,
      hashPool: options.hashPool, channel, phase: 'QUEUED', code: null, task: null, lease: null,
      sent: 0, durable: 0, durableHash: EMPTY_SHA256, sendLimit: 0, rolling: createHash('sha256'), prefixes: new Map(),
      cancelRequested: false, remotePossible: false, controller: new AbortController(), failure: null, wake: null,
      lastProgressAt: performance.now(), nextPollAt: performance.now() + this.pollMs,
      statusPending: null, active: false, settling: false, settled: false, done, resolve, reject,
      recovery: options.recovery ? structuredClone(options.recovery) : null, resumeOperationId: options.resumeOperationId ?? randomUUID(),
      pauseRequested: false, finishSent: false, options,
      onDisconnect: () => {
        const reason = safeError(channel.signal.reason);
        job.failure ??= new ClientTransferError(channel.resume === true && !interruption(reason.code) ? reason.code : 'CONNECTION_CLOSED');
        job.controller.abort(); this.wake(job);
        if (!job.active) void this.finish(job, job.failure);
      },
    };
    channel.signal.addEventListener('abort', job.onDisconnect, { once: true });
    this.jobs.set(operationId, job); this.queue.push(job); this.publish(job); this.pump();
    return Object.freeze({ clientOperationId: operationId, done,
      snapshot: () => this.progress(job), cancel: () => this.cancelJob(job), status: () => this.query(job), pause: () => this.pauseJob(job) });
  }

  download(file: TransferFile, selection: DownloadSelection, options: DownloadOptions): DownloadHandle {
    if (this.closing) problem('TRANSFER_CLOSED');
    if (options.clientOperationId && this.jobs.has(options.clientOperationId)) problem('TRANSFER_DUPLICATE');
    return this.downloads.download(file, selection, options);
  }
  recoverDownloadReceipt(selection: DownloadSelection, binding: DownloadBinding, options: Omit<DownloadOptions, 'clientOperationId'>): DownloadHandle {
    if (this.closing) problem('TRANSFER_CLOSED');
    if (this.jobs.has(binding.clientOperationId)) problem('TRANSFER_DUPLICATE');
    return this.downloads.recover(selection, binding, options);
  }
  resumeDownload(selection: DownloadSelection, binding: DownloadBinding, options: DownloadResumeOptions): DownloadHandle {
    if (this.closing) problem('TRANSFER_CLOSED');
    if (this.jobs.has(binding.clientOperationId)) problem('TRANSFER_DUPLICATE');
    return this.downloads.resume(selection, binding, options);
  }
  cancelStoredDownload(selection: DownloadSelection, binding: DownloadBinding, options: Omit<DownloadOptions, 'clientOperationId'>): DownloadHandle {
    if (this.closing) problem('TRANSFER_CLOSED');
    if (this.jobs.has(binding.clientOperationId)) problem('TRANSFER_DUPLICATE');
    return this.downloads.cancelRecovery(selection, binding, options);
  }
  cancel(clientOperationId: string): Promise<UploadProgress | DownloadProgress> {
    const job = this.jobs.get(clientOperationId);
    return job ? this.cancelJob(job) : this.downloads.cancel(clientOperationId);
  }
  status(clientOperationId: string): Promise<UploadTaskSnapshot | DownloadTaskSnapshot> {
    const job = this.jobs.get(clientOperationId);
    return job ? this.query(job) : this.downloads.status(clientOperationId);
  }
  private progress(job: Job): UploadProgress {
    return Object.freeze({ clientOperationId: job.operationId, transferId: job.task?.transferId ?? null,
      phase: job.phase, name: job.name, size: job.size, sentBytes: job.sent, durableOffset: job.durable,
      sendLimit: job.sendLimit, code: job.code, task: job.task ? structuredClone(job.task) : null });
  }
  private publish(job: Job, cause: 'progress' | 'cancel' = 'progress'): void {
    if (job.phase === 'CANCELLING' && cause !== 'cancel') return;
    try { this.options.onProgress?.(this.progress(job)); } catch { /* Observers never own transport state. */ }
  }
  private wake(job: Job): void { job.wake?.(); }
  private request(job: Job, type: TransferRequestType, metadata: JsonObject, options: RequestOptions = {}): Promise<Frame> {
    const onResponse = options.onResponse;
    return job.channel.request(type, metadata, { ...options, ...(onResponse ? { onResponse: frame => {
      try { onResponse(frame); }
      catch (error) { job.failure ??= safeError(error); throw error; }
    } } : {}) });
  }
  private wait(job: Job, milliseconds: number): Promise<void> {
    return new Promise(resolve => {
      const done = (): void => { clearTimeout(timer); if (job.wake === done) job.wake = null; resolve(); };
      const timer = setTimeout(done, Math.max(1, milliseconds)); job.wake = done;
    });
  }
  private check(job: Job): void {
    if (job.task?.state === 'COMPLETED') return;
    if (job.failure) throw job.failure;
    if (job.channel.signal.aborted) problem('CONNECTION_CLOSED');
    if (job.cancelRequested) problem('TRANSFER_CANCELLED');
    if (job.task && terminal.has(job.task.state)) problem(job.task.error?.code ?? (job.task.state === 'CANCELLED' ? 'TRANSFER_CANCELLED' : 'TRANSFER_FAILED'));
  }
  private pump(): void {
    if (this.closing) return;
    while (this.active + this.downloads.stats().active < activeLimit && this.queue.length) {
      const job = this.queue.shift()!;
      if (job.settling || job.settled) continue;
      job.active = true; this.active++;
      void this.execute(job);
    }
    this.downloads.pump();
  }
  private async execute(job: Job): Promise<void> {
    let failure: ClientTransferError | undefined;
    try {
      this.check(job); job.phase = 'HASHING'; this.publish(job);
      const hashed = await job.hashPool.hash(await job.source.openReader(), { mode: 'full', expectedSize: job.size },
        { expectedIdentity: job.source.identity, signal: job.controller.signal });
      this.check(job); await job.source.verifyUnchanged();
      if (hashed.fileSize !== job.size || hashed.bytesHashed !== job.size || !/^[a-f0-9]{64}$/.test(hashed.sha256)) problem('SOURCE_CHANGED');
      if (job.recovery && (job.size !== Number(job.recovery.task.size) || hashed.sha256 !== job.recovery.task.sha256)) problem('SOURCE_CHANGED');
      job.sha256 = hashed.sha256; job.phase = 'PREPARING'; job.lastProgressAt = performance.now(); this.publish(job);
      if (job.recovery) await this.resume(job);
      else {
        await job.options.onPrepared?.(Object.freeze({ clientOperationId: job.operationId, dirId: job.dirId,
          name: job.name, size: String(job.size), sha256: job.sha256 }));
        this.check(job);
        await this.begin(job);
        while (!job.lease && !completed(job)) {
          this.check(job); await this.pollOrWait(job, job.lastProgressAt + this.progressTimeoutMs);
          if (job.task?.state === 'READY' || job.task?.state === 'TRANSFERRING') await this.begin(job);
        }
      }
      if (!completed(job) && job.lease) await this.send(job);
      if (!completed(job) && job.task?.state !== 'PAUSED') {
        const deadline = performance.now() + this.finalTimeoutMs;
        while (!completed(job)) { this.check(job); await this.pollOrWait(job, deadline); }
      }
    } catch (error) {
      failure = job.cancelRequested && !job.failure ? new ClientTransferError('TRANSFER_CANCELLED') : safeError(error);
      // Record the P1 root cause before cleanup can fail or close the transport.
      if (job.channel.resume === true && !job.cancelRequested) job.failure ??= failure;
      // This point is reached only after the current read/write has settled.
      // A timed-out FINISH can still have committed; CANCEL/STATUS's durable
      // COMPLETED result takes precedence over a local request/cancel race.
      const retain = job.channel.resume === true && !job.cancelRequested && interruption(failure.code);
      if (retain && !job.channel.signal.aborted) job.channel.close('CONNECTION_CLOSED');
      if (job.task && !terminal.has(job.task.state) && !job.channel.signal.aborted && (!job.recovery || job.lease)) {
        try { await this.cancelRemote(job); } catch {
          // A lost CANCEL reply cannot establish remote cancellation. Closing
          // the owning P0 connection makes server-side disconnect cleanup run.
          job.failure ??= new ClientTransferError(job.cancelRequested ? 'CANCEL_UNCONFIRMED' : failure.code);
          job.channel.close('CANCEL_UNCONFIRMED');
        }
      } else if (job.remotePossible && !job.channel.signal.aborted && (!job.task || job.recovery && !job.lease)) {
        job.failure ??= new ClientTransferError('UPLOAD_BEGIN_UNCONFIRMED');
        job.channel.close(job.recovery ? 'CONNECTION_CLOSED' : 'UPLOAD_BEGIN_UNCONFIRMED');
      }
    }
    await this.finish(job, failure);
  }
  private async begin(job: Job): Promise<void> {
    this.check(job);
    const metadata = { clientOperationId: job.operationId, dirId: job.dirId, name: job.name,
      size: String(job.size), sha256: job.sha256! };
    let response: G2Response | undefined;
    job.remotePossible = true;
    await this.request(job, MessageType.UPLOAD_BEGIN, metadata, { onResponse: frame => {
      response = validateG2Response(frame, 'server');
      if (response.type === MessageType.ERROR) { if (!job.task) job.remotePossible = false; return; }
      if (response.type !== MessageType.UPLOAD_BEGIN) invalid('Expected upload BEGIN response');
      const { task, lease } = response.metadata;
      if (job.task && job.task.transferId !== task.transferId) invalid('Changed idempotent upload identity');
      const occupied = this.routes.get(task.transferId);
      if ((occupied && occupied !== job) || this.downloads.hasRoute(task.transferId)) invalid('Duplicate active transfer identity');
      if (lease && (lease.connectionId !== job.channel.connectionId || lease.startOffset !== '0'
        || (job.lease && lease.leaseEpoch !== job.lease.leaseEpoch))) invalid('Unsupported or foreign upload lease');
      // Registration and explicit lease assignment are synchronous: a WINDOW
      // in the same socket chunk cannot overtake this BEGIN response hook.
      if (lease) job.lease = { ...lease };
      this.applyTask(job, task, !job.task);
      this.routes.set(task.transferId, job); this.retired.delete(task.transferId);
    } });
    if (!response) invalid('Missing upload BEGIN response');
    if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
    await job.options.onBinding?.(Object.freeze(structuredClone(job.task!)));
    this.check(job);
  }

  private async resume(job: Job): Promise<void> {
    const expected = job.recovery!.task;
    let snapshot: G2Response | undefined;
    await this.request(job, MessageType.TASK_STATUS, {}, { transferId: taskBytes(expected.transferId), onResponse: frame => {
      snapshot = validateG2Response(frame, 'server');
      if (snapshot.type === MessageType.ERROR) return;
      if (snapshot.type !== MessageType.TASK_STATUS || snapshot.metadata.task.direction !== 'upload') invalid('Unexpected recovery status');
      this.applyTask(job, snapshot.metadata.task, true);
    } });
    if (!snapshot) invalid('Missing recovery status');
    if (snapshot.type === MessageType.ERROR) throw new RemoteError(snapshot.metadata);
    await job.options.onBinding?.(Object.freeze(structuredClone(job.task!)));
    this.check(job);
    if (completed(job)) return;
    const occupied = this.routes.get(expected.transferId);
    if ((occupied && occupied !== job) || this.downloads.hasRoute(expected.transferId)) invalid('Duplicate recovery owner');
    this.routes.set(expected.transferId, job); this.retired.delete(expected.transferId);
    // Verification/publication already owns the task. Observe its final fact
    // without issuing another lease or replaying any source bytes.
    if (['VERIFYING', 'COMMITTING'].includes(job.task!.state)) return;
    const metadata = { direction: 'upload', resumeOperationId: job.resumeOperationId, expectedLeaseEpoch: job.task!.leaseEpoch,
      clientOperationId: job.operationId, size: String(job.size), sha256: job.sha256! };
    const deadline = performance.now() + this.finalTimeoutMs;
    while (!job.lease && !completed(job)) {
      this.check(job);
      if (performance.now() >= deadline) problem('TRANSFER_STALLED');
      let response: ResumeResponse | undefined;
      job.remotePossible = true;
      await this.request(job, MessageType.RESUME, metadata, { transferId: taskBytes(expected.transferId), onResponse: frame => {
        response = validateResumeResponse(frame, 'server');
        if (response.type === MessageType.ERROR) { job.remotePossible = false; return; }
        if (response.type !== MessageType.RESUME || response.metadata.resumeOperationId !== job.resumeOperationId
          || response.metadata.task.direction !== 'upload') invalid('Unexpected upload recovery response');
        const { task, lease } = response.metadata;
        if (lease) {
          if (lease.connectionId !== job.channel.connectionId || BigInt(lease.leaseEpoch) <= BigInt(metadata.expectedLeaseEpoch)
            || job.lease) invalid('Foreign or repeated upload recovery lease');
          // Synchronous registration precedes a coalesced WINDOW. These scalars
          // do not authorize DATA until the source prefix is rebuilt below.
          job.lease = { ...lease }; job.sent = job.durable = job.sendLimit = Number(lease.startOffset);
          job.durableHash = task.durablePrefixSha256; job.prefixes.clear();
        }
        this.applyTask(job, task, !job.task);
      } });
      if (!response) invalid('Missing upload recovery response');
      if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
      await job.options.onBinding?.(Object.freeze(structuredClone(job.task!)));
      this.check(job);
      if (!job.lease && !completed(job)) {
        if (['VERIFYING', 'COMMITTING'].includes(job.task!.state)) return;
        await this.wait(job, this.pollMs);
      }
    }
    if (job.lease) {
      const offset = Number(job.lease.startOffset), expectedSha256 = job.durableHash;
      const prefix = await job.hashPool.runBounded!(signal => job.source.rebuildPrefix({ offset, expectedSha256, signal }),
        { signal: job.controller.signal });
      this.check(job); job.rolling = prefix.hash;
    }
  }

  private async send(job: Job): Promise<void> {
    this.check(job); job.phase = 'TRANSFERRING'; this.publish(job);
    const blockBytes = transferPayloadBytes(job.channel);
    // At the server's smallest supported 4 KiB payload, one 1 MiB window
    // needs 256 digests. Even a lower foreign offer cannot grow this cache.
    const prefixLimit = Math.min(256, Math.ceil(LIMITS.taskWindowBytes / blockBytes));
    while (job.sent < job.size) {
      this.check(job);
      if (job.pauseRequested) { await this.pauseRemote(job); return; }
      const length = Math.min(blockBytes, job.size - job.sent);
      // Fixed negotiated boundaries and a separate count bound retain only
      // checkpoint proofs for the current window, never whole-file data.
      if (job.sendLimit - job.sent < length || job.prefixes.size >= prefixLimit) {
        await this.pollOrWait(job, job.lastProgressAt + this.progressTimeoutMs); continue;
      }
      const offset = job.sent;
      const bytes = await job.source.read(offset, length, { signal: job.controller.signal });
      try {
        this.check(job);
        if (job.pauseRequested) continue;
        job.rolling.update(bytes);
        const end = offset + length;
        job.prefixes.set(end, job.rolling.copy().digest('hex'));
        if (job.prefixes.size > prefixLimit) invalid('Upload prefix budget exceeded');
        // A peer may acknowledge bytes before Node's write callback/drain
        // resolves. Admit the boundary before handing it to the socket.
        job.sent = end;
        await job.channel.event(MessageType.DATA, { leaseEpoch: job.lease!.leaseEpoch },
          { transferId: taskBytes(job.task!.transferId), offset: BigInt(offset), payload: bytes });
        job.lastProgressAt = performance.now(); this.publish(job);
      } finally { bytes.fill(0); }
    }
    this.check(job); await job.source.verifyUnchanged(); this.check(job);
    if (job.pauseRequested) { await this.pauseRemote(job); return; }
    if (job.rolling.copy().digest('hex') !== job.sha256) problem('SOURCE_CHANGED');
    if (completed(job)) return;
    job.finishSent = true;
    let response: G2Response | undefined;
    await this.request(job, MessageType.FINISH,
      { leaseEpoch: job.lease!.leaseEpoch, size: String(job.size), sha256: job.sha256! },
      { transferId: taskBytes(job.task!.transferId), onResponse: frame => {
        response = validateG2Response(frame, 'server');
        if (response.type === MessageType.ERROR) return;
        if (response.type !== MessageType.FINISH || !('task' in response.metadata)
          || response.metadata.leaseEpoch !== job.lease!.leaseEpoch) invalid('Unexpected upload FINISH response');
        this.applyTask(job, response.metadata.task);
      } });
    if (!response) invalid('Missing upload FINISH response');
    if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
  }

  private async pollOrWait(job: Job, deadline: number): Promise<void> {
    this.check(job);
    if (performance.now() >= deadline) problem('TRANSFER_STALLED');
    if (performance.now() >= job.nextPollAt && job.task) {
      job.nextPollAt = performance.now() + this.pollMs;
      await this.query(job); this.check(job); return;
    }
    await this.wait(job, Math.min(deadline, job.nextPollAt) - performance.now());
  }

  private query(job: Job): Promise<UploadTaskSnapshot> {
    if (!job.task) return Promise.reject(new ClientTransferError('TASK_NOT_STARTED'));
    if (job.settled && terminal.has(job.task.state)) return Promise.resolve(structuredClone(job.task));
    if (job.settled || job.settling) return Promise.reject(new ClientTransferError(job.code ?? 'TRANSFER_FAILED'));
    if (job.statusPending) return job.statusPending;
    const pending = (async () => {
      let response: G2Response | undefined;
      await this.request(job, MessageType.TASK_STATUS, {}, { transferId: taskBytes(job.task!.transferId), onResponse: frame => {
        response = validateG2Response(frame, 'server');
        if (response.type === MessageType.ERROR) return;
        if (response.type !== MessageType.TASK_STATUS || response.metadata.task.direction !== 'upload') invalid('Unexpected upload status');
        if (!job.settled && !job.settling) this.applyTask(job, response.metadata.task);
      } });
      if (!response) invalid('Missing upload status');
      if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
      return structuredClone(job.task!);
    })();
    job.statusPending = pending;
    void pending.finally(() => { if (job.statusPending === pending) job.statusPending = null; }).catch(() => undefined);
    return pending;
  }

  private receive(frame: Frame): void | Promise<void> {
    if (this.downloads.owns(frame)) return this.downloads.receive(frame);
    const message = validateG2Event(frame, 'server'), id = taskId(frame), job = this.routes.get(id);
    if (!job) {
      const connection = this.retired.get(id);
      if (connection && connection === this.session.acquireTransferChannel().connectionId) return;
      invalid('Unknown upload event owner');
    }
    if (job.channel.signal.aborted || job.settled || job.settling) return;
    if (message.type === MessageType.TASK_EVENT) {
      if (message.metadata.task.direction !== 'upload') invalid('Unexpected download task event');
      this.applyTask(job, message.metadata.task); return;
    }
    if (message.type === MessageType.ERROR) {
      job.failure ??= new ClientTransferError(message.metadata.code); job.controller.abort(); this.wake(job); return;
    }
    if (message.type === MessageType.DATA || !job.lease || message.metadata.leaseEpoch !== job.lease.leaseEpoch) invalid('Unexpected upload stream or lease');
    if (message.type === MessageType.WINDOW) {
      const limit = BigInt(message.metadata.sendLimit);
      if (limit < BigInt(job.sendLimit) || limit > BigInt(Math.min(job.size, job.durable + LIMITS.taskWindowBytes))) invalid('Invalid upload credit');
      job.sendLimit = Number(limit); this.wake(job); this.publish(job); return;
    }
    this.checkpoint(job, Number(message.header.offset), message.metadata.durablePrefixSha256);
    this.wake(job); this.publish(job);
  }

  private checkpoint(job: Job, offset: number, hash: string): void {
    if (!Number.isSafeInteger(offset) || offset < job.durable || offset > job.sent) invalid('Invalid upload durable offset');
    const expected = offset === job.durable ? job.durableHash : job.prefixes.get(offset);
    if (!expected || hash !== expected) invalid('Upload prefix digest mismatch');
    if (offset > job.durable) job.lastProgressAt = performance.now();
    job.durable = offset; job.durableHash = hash;
    for (const boundary of job.prefixes.keys()) if (boundary <= offset) job.prefixes.delete(boundary);
  }
  private applyTask(job: Job, task: UploadTaskSnapshot, initial = false): void {
    if (task.clientOperationId !== job.operationId || task.dirId !== job.dirId || task.name !== job.name
      || task.size !== String(job.size) || task.sha256 !== job.sha256 || (job.task && task.transferId !== job.task.transferId)
      || (job.recovery && task.transferId !== job.recovery.task.transferId)) invalid('Changed upload binding');
    if (job.task) {
      const revision = BigInt(task.taskRevision), previous = BigInt(job.task.taskRevision);
      if (revision < previous) return;
      if (revision === previous) {
        if (JSON.stringify(task) !== JSON.stringify(job.task)) invalid('Conflicting upload task revision');
        return;
      }
      if (terminal.has(job.task.state)) invalid('Terminal upload changed');
      if (['VERIFYING', 'COMMITTING'].includes(job.task.state) && ['PREPARING', 'READY', 'TRANSFERRING'].includes(task.state)) invalid('Upload state regressed');
    }
    if (job.lease && (terminal.has(task.state) ? BigInt(task.leaseEpoch) < BigInt(job.lease.leaseEpoch) : task.leaseEpoch !== job.lease.leaseEpoch)) invalid('Unexpected snapshot lease epoch');
    if (job.recovery && !job.lease) {
      job.sent = job.durable = Number(task.durableOffset); job.durableHash = task.durablePrefixSha256;
    } else if (initial && task.state === 'COMPLETED') {
      // An idempotent BEGIN may discover the already-committed operation. Its
      // fixed content matches the independent full source hash; no DATA replay.
      job.sent = job.size; job.durable = job.size; job.durableHash = job.sha256!;
    } else if (!(initial && terminal.has(task.state))) {
      // A status/FINISH response may have been sampled before a CHECKPOINT
      // already received on this connection. It cannot roll verified progress
      // back; at the current or a newer boundary the digest must match exactly.
      const offset = Number(task.durableOffset);
      if (offset >= job.durable) this.checkpoint(job, offset, task.durablePrefixSha256);
    }
    if (task.state === 'AWAITING_RECEIPT' || (job.channel.resume !== true && ['PAUSING', 'PAUSED', 'INTERRUPTED'].includes(task.state))) invalid('Unsupported upload resume state');
    job.task = structuredClone(task);
    if (task.state === 'COMPLETED') job.phase = 'COMPLETED';
    else if (task.state === 'CANCELLED') job.phase = 'CANCELLED';
    else if (task.state === 'FAILED' || task.state === 'EXPIRED') job.phase = 'FAILED';
    else if (job.cancelRequested) job.phase = 'CANCELLING';
    else if (task.state === 'VERIFYING' || task.state === 'COMMITTING') job.phase = task.state;
    else if (job.pauseRequested) job.phase = task.state === 'PAUSED' ? 'PAUSED' : 'PAUSING';
    else job.phase = job.lease ? 'TRANSFERRING' : 'PREPARING';
    if (terminal.has(task.state) && task.state !== 'COMPLETED') job.controller.abort();
    this.wake(job); this.publish(job);
  }

  private async cancelRemote(job: Job): Promise<void> {
    let response: G2Response | undefined;
    await this.request(job, MessageType.CANCEL, job.lease ? { leaseEpoch: job.lease.leaseEpoch } : {},
      { transferId: taskBytes(job.task!.transferId), onResponse: frame => {
        response = validateG2Response(frame, 'server');
        if (response.type === MessageType.ERROR) return;
        if (response.type !== MessageType.CANCEL || response.metadata.task.direction !== 'upload') invalid('Unexpected upload cancellation');
        this.applyTask(job, response.metadata.task);
      } });
    if (!response) invalid('Missing upload cancellation');
    if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
  }
  private async cancelJob(job: Job): Promise<UploadProgress> {
    if (!job.cancelRequested && !job.settled && !job.settling && job.task?.state !== 'COMPLETED') {
      job.cancelRequested = true; job.phase = 'CANCELLING'; job.controller.abort(); this.wake(job); this.publish(job, 'cancel');
      if (!job.active) void this.finish(job, new ClientTransferError('TRANSFER_CANCELLED'));
    }
    await job.done.catch(() => undefined); return this.progress(job);
  }

  private async pauseJob(job: Job): Promise<UploadProgress> {
    if (job.channel.resume !== true) problem('RESUME_DISABLED');
    if (job.settled && job.task?.state === 'PAUSED') return this.progress(job);
    if (job.settling || job.settled || job.finishSent || !job.task || !job.lease || job.cancelRequested
      || ['VERIFYING', 'COMMITTING'].includes(job.task.state)) problem('BAD_STATE');
    job.pauseRequested = true; job.phase = 'PAUSING'; this.wake(job); this.publish(job);
    await job.done; return this.progress(job);
  }
  private async pauseRemote(job: Job): Promise<void> {
    this.check(job);
    let response: ResumeResponse | undefined;
    await this.request(job, MessageType.PAUSE, { phase: 'request', leaseEpoch: job.lease!.leaseEpoch },
      { transferId: taskBytes(job.task!.transferId), onResponse: frame => {
        response = validateResumeResponse(frame, 'server');
        if (response.type === MessageType.ERROR) return;
        if (response.type !== MessageType.PAUSE || response.metadata.task.direction !== 'upload') invalid('Unexpected upload pause response');
        this.applyTask(job, response.metadata.task);
      } });
    if (!response) invalid('Missing upload pause response');
    if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
    this.check(job);
    if (job.task!.state !== 'PAUSED' && !completed(job)) problem('PAUSE_UNCONFIRMED');
  }

  private async finish(job: Job, failure?: ClientTransferError): Promise<void> {
    if (job.settling || job.settled) return;
    job.settling = true; this.wake(job);
    const index = this.queue.indexOf(job); if (index !== -1) this.queue.splice(index, 1);
    job.channel.signal.removeEventListener('abort', job.onDisconnect);
    try { await job.source.close(); } catch (error) { failure ??= safeError(error); }
    if (job.task) {
      if (this.routes.get(job.task.transferId) === job) this.routes.delete(job.task.transferId);
      this.retired.delete(job.task.transferId); this.retired.set(job.task.transferId, job.channel.connectionId);
      while (this.retired.size > tombstoneLimit) this.retired.delete(this.retired.keys().next().value!);
    }
    this.jobs.delete(job.operationId); job.prefixes.clear();
    if (job.active) { job.active = false; this.active--; }
    job.settled = true; job.settling = false;
    if (job.task?.state === 'COMPLETED' || job.pauseRequested && job.task?.state === 'PAUSED' && !failure && !job.failure) {
      job.phase = job.task.state; job.code = null; job.resolve(structuredClone(job.task));
    } else {
      const cancelled = !job.failure && ((job.task?.state === 'CANCELLED' && (!failure || failure.code === 'TRANSFER_CANCELLED'))
        || (!job.task && !job.remotePossible && job.cancelRequested));
      job.code = cancelled ? 'TRANSFER_CANCELLED' : job.failure?.code ?? failure?.code ?? job.task?.error?.code ?? 'TRANSFER_FAILED';
      job.phase = cancelled ? 'CANCELLED' : job.channel.resume === true && interruption(job.code) ? 'INTERRUPTED' : 'FAILED';
      job.reject(new ClientTransferError(job.code));
    }
    this.publish(job); this.pump();
  }

  close(): Promise<void> {
    if (this.closePromise) return this.closePromise;
    this.closing = true;
    this.closePromise = (async () => {
      await Promise.all([this.downloads.close(), ...[...this.jobs.values()].map(job => this.cancelJob(job))]);
      this.detach(); this.retired.clear();
    })();
    return this.closePromise;
  }
}
