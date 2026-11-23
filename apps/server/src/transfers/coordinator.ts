import { randomUUID } from 'node:crypto';
import { statfs } from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import { DatabaseClient } from '../db/client.js';
import { DatabaseError, type TaskActor, type TaskLeaseActor, type TaskRecoveryRecord, type TaskResetCommitResult, type UploadCommitIntent } from '../db/types.js';
import { CreditLedger } from '../../../../packages/domain/src/credits.js';
import { MessageType, ProtocolError, createSuccessMetadata, validateG2Event, validateG2Request, validateResumeRequest,
  type Frame, type PauseRequestMetadata, type TaskSnapshot, type UploadBeginRequestMetadata } from '../../../../packages/protocol/src/index.js';
import { ServerFiles, StorageError, type StagingResetResult } from '../../../../packages/storage/src/server-files.js';
import { HashPool } from '../../../../packages/storage/src/hash-pool.js';
import { UploadWriter } from './upload-writer.js';
import { DownloadCoordinator } from './downloads.js';
import { StartupRecovery } from './recovery.js';
import { ResumeCoordinator } from './resume.js';
import { TransferBandwidth } from './bandwidth.js';
import type { UserRates } from '../../../../packages/domain/src/bandwidth.js';
import { LatencySamples } from '../metrics.js';
import { AccessBarriers } from '../access-barriers.js';
import { bytes, codeOf, disconnectCode, interruption, uncertain, idOf, leaseKey, terminal, transferError, type TransferPeer } from './common.js';
export type { TransferPeer } from './common.js';
export { transferError } from './common.js';

interface Upload {
  peer: TransferPeer; actor: TaskLeaseActor; task: TaskSnapshot; writer: UploadWriter;
  readonly creditId: string; admitted: boolean;
  readonly resumable: boolean; interrupted: boolean; pausing: boolean; pausePromise: Promise<TaskSnapshot> | null;
  controller: AbortController; durable: number; limit: number; lastProgressAt: number;
  stopping: boolean; publishing: Promise<void> | null; retiring: Promise<void> | null; released: Promise<void> | null;
  terminalDecision: Promise<TaskSnapshot> | null;
  announced: boolean;
  drainingOffset: number | null;
  accessFenced: boolean;
  intent: UploadCommitIntent | null; disconnect(): void;
}
interface RetiredUpload { connectionId: string; userId: string; expectedAuthVersion: number; leaseEpoch: string; offset: number; limit: number; expiresAt: number }
export interface GarbageCollection {
  examined: number; expiredTasks: number; historyPruned: number; cleanupAttempts: number; deferredTasks: number; cleanupFailures: number;
  retirementAttempts: number; retiredFiles: number; pendingFiles: number; retiredBytes: string; durationMs: number;
}
/** One owner for leases, disk lifetime, publication and bounded upload credit. */
export class TransferCoordinator {
  private readonly uploads = new Map<string, Upload>();
  private readonly preparingUploads = new Set<string>();
  private readonly cleanups = new Map<string, Promise<void>>();
  private readonly credit: CreditLedger;
  private readonly downloads: DownloadCoordinator;
  private readonly resumes: ResumeCoordinator;
  private readonly bandwidth: TransferBandwidth | null;
  private readonly retired = new Map<string, RetiredUpload>();
  private readonly pending = new Set<Promise<void>>();
  private readonly keyRequests = new Map<string, Set<Promise<void>>>();
  private readonly userRequests = new Map<string, Set<Promise<void>>>();
  private timer: ReturnType<typeof setInterval> | null = null;
  private checking = false;
  private maintenance: Promise<void> | null = null;
  private closing = false;
  private cleanupCursor: string | undefined;
  private retirementCursor: string | undefined;
  private collecting: Promise<GarbageCollection> | null = null;
  private lastCollection: GarbageCollection | null = null;
  private closePromise: Promise<void> | null = null;
  private drainPromise: Promise<void> | null = null;
  private readonly checkpointLatency = new LatencySamples();
  private recoveryResult: { finishedAt: string; durationMs: number; examined: number; status: string } | null = null;
  private constructor(private readonly db: DatabaseClient, private readonly files: ServerFiles,
    private readonly dataDir: string, private readonly hashes: HashPool,
    private readonly log: (event: string, code: string) => void, private readonly enableResume: boolean, enableBandwidth: boolean,
    private readonly access: AccessBarriers) {
    this.credit = new CreditLedger({ activeTasks: db.resources.maxActiveTasks,
      userTasks: Math.min(db.resources.maxActiveTasks, db.resources.maxUserActiveTasks) });
    this.bandwidth = enableBandwidth ? new TransferBandwidth(db, () => this.kickAll(), (error, id) => {
      this.log('BANDWIDTH_SCHEDULE_FAILED', codeOf(error));
      const upload = [...this.uploads.values()].find(value => value.creditId === id);
      if (upload) void this.fail(upload, codeOf(error)).catch(() => {});
      else this.downloads.scheduleFailed(id, error);
    }) : null;
    this.downloads = new DownloadCoordinator({ database: db, files, hashes, credit: this.credit, log, enableResume, access,
      checkpointObserved: ms => this.checkpointLatency.observe(ms),
      ...(this.bandwidth ? { bandwidth: this.bandwidth } : {}) });
    this.resumes = new ResumeCoordinator(db, files, hashes, {
      check: (actor, task) => this.access.assertTask(actor.userId, task),
      handoff: (actor, task) => this.handoff(actor, task),
      reserve: actor => { const id = randomUUID(); this.credit.admit(id, actor.connectionId, actor.userId); return id; },
      release: id => this.credit.remove(id),
      install: (peer, actor, result, state, creditId) => this.installResume(peer, actor, result, state, creditId),
      installed: (peer, result) => result.task.direction === 'download' ? this.downloads.resumeInstalled(peer, result)
        : this.uploads.get(result.task.transferId)?.actor.connectionId === peer.connectionId
          && this.uploads.get(result.task.transferId)?.actor.leaseEpoch === result.lease?.leaseEpoch,
      announce: (peer, result, response) => this.announceResume(peer, result, response),
    }, log);
  }

  static async open(options: { database: DatabaseClient; dataDir: string; hashWorkerUrl?: URL; enableResume?: boolean; enableBandwidth?: boolean; access?: AccessBarriers; log?(event: string, code: string): void }): Promise<TransferCoordinator> {
    const access = options.access ?? await AccessBarriers.open(options.database);
    const files = await ServerFiles.open(options.dataDir);
    const hashes = new HashPool(options.hashWorkerUrl ? { workerUrl: options.hashWorkerUrl } : {});
    const value = new TransferCoordinator(options.database, files, options.dataDir, hashes, options.log ?? (() => {}), options.enableResume === true, options.enableBandwidth === true, access);
    try { await value.recover(); }
    catch (error) { await hashes.close(); throw error; }
    value.timer = setInterval(() => {
      if (!value.checking) value.maintenance = value.check().catch(error => value.log('TRANSFER_CHECK_FAILED', codeOf(error)));
    }, 1000);
    value.timer.unref();
    return value;
  }

  handles(type: MessageType): boolean {
    if (type === MessageType.PAUSE || type === MessageType.RESUME) return this.enableResume;
    return [MessageType.UPLOAD_BEGIN, MessageType.DOWNLOAD_BEGIN, MessageType.RECEIPT, MessageType.FINISH,
      MessageType.TASK_STATUS, MessageType.TASK_LIST, MessageType.CANCEL].some(value => value === type);
  }
  stats() { const downloads = this.downloads.stats(); return { ...this.credit.stats(), uploads: this.uploads.size,
    downloads: downloads.downloads, pending: this.pending.size + downloads.pending + this.resumes.stats().pending,
    ...(this.bandwidth ? { bandwidth: this.bandwidth.stats() } : {}) }; }
  async setBandwidth(userId: string, rates: UserRates): Promise<void> {
    if (!this.bandwidth || this.closing) throw new DatabaseError('SERVICE_MAINTENANCE');
    await this.bandwidth.setRates(userId, rates);
  }
  operationalStats() { return { hashes: this.hashes.stats(), checkpoint: this.checkpointLatency.snapshot(),
    recovery: this.recoveryResult, users: this.bandwidth?.throughput() ?? [] }; }
  bandwidthSnapshot(userId: string) { return this.bandwidth?.snapshot(userId) ?? null; }
  private kickAll(): void {
    if (this.closing) return;
    for (const upload of this.uploads.values()) void this.grant(upload).catch(error => this.fail(upload, codeOf(error))).catch(() => {});
    this.downloads.wake();
  }
  private actor(peer: TransferPeer) {
    const principal = peer.principal();
    if (!principal || peer.wire.signal.aborted || this.closing) throw new DatabaseError('AUTH_REQUIRED');
    return { userId: principal.userId, expectedAuthVersion: principal.authVersion, connectionId: peer.connectionId,
      ...(principal.authMethod === 'ed25519' ? { authKeyId: principal.keyId } : {}) };
  }
  request(peer: TransferPeer, frame: Frame): Promise<void> {
    const principal = peer.principal(), key = principal?.authMethod === 'ed25519' ? `${principal.userId}:${principal.keyId}` : null;
    const job = this.handleRequest(peer, frame);
    this.pending.add(job);
    if (principal) { const jobs = this.userRequests.get(principal.userId) ?? new Set<Promise<void>>(); jobs.add(job); this.userRequests.set(principal.userId, jobs); }
    if (key) { const jobs = this.keyRequests.get(key) ?? new Set<Promise<void>>(); jobs.add(job); this.keyRequests.set(key, jobs); }
    void job.finally(() => {
      this.pending.delete(job);
      if (principal) { const jobs = this.userRequests.get(principal.userId); jobs?.delete(job); if (!jobs?.size) this.userRequests.delete(principal.userId); }
      if (key) { const jobs = this.keyRequests.get(key); jobs?.delete(job); if (!jobs?.size) this.keyRequests.delete(key); }
    }).catch(() => {});
    return job;
  }

  /** The AuthService has already removed principals and aborted their wire signals. */
  async revokeKey(userId: string, keyId: string): Promise<void> {
    const stop = async () => {
      const running = [...this.uploads.values()].filter(value => value.actor.userId === userId && value.actor.authKeyId === keyId);
      await Promise.all([this.downloads.revokeKey(userId, keyId), ...running.map(async value => {
        await this.fail(value, 'CREDENTIAL_REVOKED'); await this.retire(value);
      })]);
    };
    const stopping = stop();
    await this.resumes.revokeKey(userId, keyId);
    await Promise.allSettled([...(this.keyRequests.get(`${userId}:${keyId}`) ?? [])]);
    await stopping; await stop();
  }
  async revokeUser(userId: string): Promise<void> {
    const stop = async () => {
      const running = [...this.uploads.values()].filter(value => value.actor.userId === userId);
      await Promise.all([this.downloads.revokeUser(userId), ...running.map(async value => { await this.fail(value, 'AUTH_REQUIRED'); await this.retire(value); })]);
    };
    const stopping = stop(); await this.resumes.revokeUser(userId);
    await Promise.allSettled([...(this.userRequests.get(userId) ?? [])]); await stopping; await stop();
  }
  /** Install only local scheduling barriers here. Persistence and terminal
   * decisions belong to the maintenance lane, followed by this drain closure.
   */
  fenceAccess(userId: string, denied: (task: TaskSnapshot) => boolean): () => Promise<void> {
    const uploads = [...this.uploads.values()].filter(value => value.actor.userId === userId && !terminal(value.task) && denied(value.task));
    for (const upload of uploads) { upload.accessFenced = true; this.bandwidth?.park(upload.creditId); }
    const downloads = this.downloads.fenceAccess(userId, denied), preparations = this.resumes.fenceAccess(userId, denied);
    const requests = [...(this.userRequests.get(userId) ?? [])];
    return async () => {
      const stop = Promise.all(uploads.map(async value => { await this.fail(value, 'ACCESS_DENIED'); await this.retire(value); }));
      await preparations(); await Promise.allSettled(requests); await stop; await downloads();
    };
  }
  fenceFile(fileId: string): () => Promise<void> {
    const downloads = this.downloads.fenceFile(fileId), preparations = this.resumes.fenceFile(fileId);
    const sources = [...this.uploads.values()].filter(value => value.intent?.fileId === fileId || value.task.file?.fileId === fileId);
    let drained: Promise<void> | undefined;
    return () => drained ??= (async () => {
      // These are already-published sources. Wait for their local release; other
      // uploads and user sessions continue without a global transfer drain.
      await Promise.all([downloads(), preparations(), ...sources.map(async source => {
        await source.publishing; await source.retiring; await source.released; await source.writer.abort();
      })]);
      this.files.assertCloseSafe(); this.hashes.assertCloseSafe();
    })();
  }
  private retirementSafe(fileId: string): void {
    if (this.closing || this.access.fileVisible(fileId)) throw new DatabaseError('SERVICE_MAINTENANCE');
    this.files.assertCloseSafe(); this.hashes.assertCloseSafe();
  }
  async retireFile(fileId: string) {
    this.retirementSafe(fileId);
    const requested = await this.db.call('files.retire', { fileId }, { beforeDispatch: () => this.retirementSafe(fileId) });
    if (requested.file.status === 'RETIRED') return { ...requested, state: 'RETIRED' as const, releasedBytes: '0', cleanupErrorCode: null };
    const { file, stagingTransferId } = requested.file;
    try {
      if (stagingTransferId) await this.runCleanup(stagingTransferId, async () => {
        this.retirementSafe(fileId);
        await this.files.removeRetiredStaging(stagingTransferId, file.objectId);
        await this.db.call('tasks.cleanupComplete', { transferId: stagingTransferId }, { beforeDispatch: () => this.retirementSafe(fileId) });
      });
      this.retirementSafe(fileId); await this.files.removeRetiredObject(file.objectId);
    } catch (error) {
      if (!(error instanceof StorageError) || error.code === 'STORAGE_CLOSE_UNCERTAIN') throw error;
      this.log('FILE_RETIREMENT_PENDING', error.code);
      return { file: await this.db.call('files.get', { fileId }), invalidatedDownloads: requested.invalidatedDownloads,
        state: 'PENDING_CLEANUP' as const, releasedBytes: '0', cleanupErrorCode: error.code };
    }
    const completed = await this.db.call('files.retirementComplete', { fileId, objectId: file.objectId,
      version: file.version, size: file.size, sha256: file.sha256 }, { beforeDispatch: () => this.retirementSafe(fileId) });
    return { ...completed, invalidatedDownloads: requested.invalidatedDownloads, state: 'RETIRED' as const, cleanupErrorCode: null };
  }
  fileInUse(fileId:string){return this.downloads.usesFile(fileId)||this.resumes.usesFile(fileId)||[...this.uploads.values()].some(u=>u.intent?.fileId===fileId||u.task.file?.fileId===fileId);}
  cleanupStatus() { return { running: this.collecting !== null, last: this.lastCollection ? { ...this.lastCollection } : null }; }
  collectGarbage(): Promise<GarbageCollection> {
    if (this.collecting) return Promise.reject(new DatabaseError('CLEANUP_BUSY'));
    const job = this.collectGarbageOnce(); this.collecting = job;
    void job.finally(() => { if (this.collecting === job) this.collecting = null; }).catch(() => {});
    return job;
  }
  private collectionSafe(): void {
    if (this.closing) throw new DatabaseError('SERVICE_MAINTENANCE');
    this.files.assertCloseSafe(); this.hashes.assertCloseSafe();
  }
  private protectedTasks(): string[] {
    return [...new Set([...this.uploads.keys(), ...this.preparingUploads, ...this.cleanups.keys(), ...this.downloads.ownedIds(), ...this.resumes.ownedIds()])];
  }
  private async collectGarbageOnce(): Promise<GarbageCollection> {
    this.collectionSafe(); const started = performance.now();
    const report: GarbageCollection = { examined: 0, expiredTasks: 0, historyPruned: 0, cleanupAttempts: 0, deferredTasks: 0, cleanupFailures: 0,
      retirementAttempts: 0, retiredFiles: 0, pendingFiles: 0, retiredBytes: '0', durationMs: 0 };
    const tasks = async (limit: number) => {
      this.collectionSafe();
      const input = { limit, protectedTransferIds: this.protectedTasks(), ...(this.cleanupCursor ? { cursor: this.cleanupCursor } : {}) };
      const page = await this.db.call('tasks.maintenanceBatch', input, { beforeDispatch: () => {
        this.collectionSafe(); input.protectedTransferIds = this.protectedTasks();
      } });
      this.cleanupCursor = page.nextCursor ?? undefined; report.examined += page.examined; report.expiredTasks += page.expired; report.historyPruned += page.pruned.tasks;
      for (const record of page.records) {
        this.collectionSafe(); const task = record.task, upload = this.uploads.get(task.transferId);
        if (upload) {
          if (task.state === 'EXPIRED' && !terminal(upload.task)) { this.remember(upload, task); await this.fail(upload, 'TASK_EXPIRED'); }
          else report.deferredTasks++;
          continue;
        }
        if (task.direction === 'download') { if (task.state === 'EXPIRED') this.downloads.expire(task); continue; }
        if (!record.cleanupPending) continue;
        if (this.preparingUploads.has(task.transferId) || this.resumes.owns(task.transferId) || this.cleanups.has(task.transferId)) { report.deferredTasks++; continue; }
        if (task.state === 'COMPLETED' && task.file) {
          const file = await this.db.call('files.get', { fileId: task.file.fileId }, { beforeDispatch: () => this.collectionSafe() });
          // A source link covered by explicit retirement must use the same strict
          // inode/link proof as its object, never generic staging cleanup first.
          if (file.retirement?.completedAtMs === null) { report.deferredTasks++; continue; }
        }
        report.cleanupAttempts++;
        try { await this.cleanup(task, record.commitIntent); }
        catch (error) {
          if (!(error instanceof StorageError) || error.code === 'STORAGE_CLOSE_UNCERTAIN') throw error;
          report.cleanupFailures++; this.log('TRANSFER_CLEANUP_PENDING', error.code);
        }
      }
    };
    // Reserve half the first page for each family, then lend unused file slots
    // back to the next task page. Cursors advance past ordinary deletion faults.
    await tasks(50); this.collectionSafe();
    const files = await this.db.call('files.retirementBatch', { limit: 100 - report.examined,
      ...(this.retirementCursor ? { cursor: this.retirementCursor } : {}) }, { beforeDispatch: () => this.collectionSafe() });
    this.retirementCursor = files.nextCursor ?? undefined; report.examined += files.files.length;
    for (const item of files.files) {
      this.collectionSafe(); report.retirementAttempts++;
      const barrier = this.access.fenceFile(item.file.fileId), drain = this.fenceFile(item.file.fileId);
      await drain(); const result = await this.retireFile(item.file.fileId);
      // Failure deliberately retains the barrier for the maintenance owner.
      barrier.release();
      if (result.state === 'RETIRED') { report.retiredFiles++; report.retiredBytes = String(BigInt(report.retiredBytes) + BigInt(result.releasedBytes)); }
      else report.pendingFiles++;
    }
    if (report.examined < 100 && this.cleanupCursor) await tasks(100 - report.examined);
    this.collectionSafe(); report.durationMs = Math.round(performance.now() - started); this.lastCollection = { ...report }; return report;
  }
  private async handleRequest(peer: TransferPeer, frame: Frame): Promise<void> {
    if (frame.header.type === MessageType.PAUSE || frame.header.type === MessageType.RESUME) {
      const message = validateResumeRequest(frame, 'client');
      try {
        const actor = this.actor(peer);
        if (!this.enableResume || peer.resume !== true) throw new DatabaseError('UNSUPPORTED_OPERATION');
        if (message.type === MessageType.RESUME) { await this.bandwidth?.ensure(actor.userId); this.actor(peer); await this.resumes.request(peer, frame, message.metadata); return; }
        if (this.downloads.owns(idOf(frame))) await this.downloads.pause(peer, frame, message.metadata);
        else {
          const upload = this.uploads.get(idOf(frame));
          if (upload) await this.pauseUpload(peer, frame, message.metadata);
          else {
            const actor = this.actor(peer), task = await this.db.call('tasks.get', { userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion, transferId: idOf(frame) });
            if (task.direction === 'download') await this.downloads.pause(peer, frame, message.metadata);
            else await this.pauseUpload(peer, frame, message.metadata);
          }
        }
      } catch (error) {
        if (error instanceof ProtocolError) throw error;
        if (!peer.wire.signal.aborted) await peer.wire.respond(frame, transferError(codeOf(error)), { type: MessageType.ERROR });
      }
      return;
    }
    const message = validateG2Request(frame, 'client');
    try {
      const actor = this.actor(peer), transferId = idOf(frame);
      if (message.type === MessageType.UPLOAD_BEGIN || message.type === MessageType.DOWNLOAD_BEGIN) { await this.bandwidth?.ensure(actor.userId); this.actor(peer); }
      if (message.type === MessageType.UPLOAD_BEGIN) { await this.begin(peer, actor, frame, message.metadata); return; }
      if (message.type === MessageType.DOWNLOAD_BEGIN) { await this.downloads.begin(peer, frame, message.metadata); return; }
      if (message.type === MessageType.RECEIPT) { await this.downloads.receipt(peer, frame, message.metadata); return; }
      if (message.type === MessageType.TASK_LIST) {
        const page = await this.db.call('tasks.list', { userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion, ...message.metadata });
        this.actor(peer); await peer.wire.respond(frame, { ...createSuccessMetadata(), ...page }); return;
      }
      if (message.type === MessageType.TASK_STATUS) {
        const task = await this.db.call('tasks.get', { userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion, transferId });
        this.actor(peer); await peer.wire.respond(frame, { ...createSuccessMetadata(), task }); return;
      }
      if (message.type === MessageType.CANCEL) {
        // The durable DB transition arbitrates CANCEL vs the final publication transaction.
        const task = await this.db.call('tasks.cancel', { ...actor, transferId, ...message.metadata });
        const upload = this.uploads.get(transferId);
        if (upload && task.state !== 'COMPLETED') {
          upload.stopping = true; upload.controller.abort(); this.remember(upload, task);
          void this.retire(upload).catch(error => this.log('TRANSFER_CLEANUP_FAILED', codeOf(error)));
        }
        if (task.direction === 'download' && task.state !== 'COMPLETED') await this.downloads.cancel(peer, task);
        await peer.wire.respond(frame, { ...createSuccessMetadata(), task }); return;
      }
      if (message.type === MessageType.FINISH) {
        const upload = this.uploads.get(transferId);
        if (!upload) {
          const task = await this.db.call('tasks.get', { userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion, transferId });
          if (task.direction !== 'upload' || task.leaseEpoch !== message.metadata.leaseEpoch) throw new DatabaseError('STALE_LEASE');
          if (task.size !== message.metadata.size || task.sha256 !== message.metadata.sha256) throw new DatabaseError('HASH_MISMATCH');
          if (task.state !== 'COMPLETED') throw new DatabaseError(task.error?.code ?? 'BAD_STATE');
          await peer.wire.respond(frame, { ...createSuccessMetadata(), leaseEpoch: task.leaseEpoch, task }); return;
        }
        this.owned(upload, peer, message.metadata.leaseEpoch);
        if (upload.accessFenced) throw new DatabaseError('ACCESS_DENIED');
        if (upload.pausing) throw new DatabaseError('BAD_STATE');
        if (message.metadata.size !== upload.task.size || message.metadata.sha256 !== upload.task.sha256) throw new DatabaseError('HASH_MISMATCH');
        if (upload.writer.snapshot().acceptedOffset !== Number(upload.task.size)) throw new DatabaseError('SIZE_MISMATCH');
        if (!upload.publishing) {
          // Fence immediately before yielding. DATA accepted earlier remains in the writer's lane.
          const written = upload.writer.finish();
          void written.catch(() => {});
          const verifying = this.db.call('tasks.verifying', upload.actor);
          upload.publishing = this.publish(upload, written, verifying);
        }
        const task = await this.db.call('tasks.get', { userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion, transferId });
        if (!['VERIFYING', 'COMMITTING', 'COMPLETED'].includes(task.state)) throw new DatabaseError(task.error?.code ?? 'BAD_STATE');
        await peer.wire.respond(frame, { ...createSuccessMetadata(), leaseEpoch: upload.actor.leaseEpoch, task }); return;
      }
      throw new DatabaseError('UNSUPPORTED_OPERATION');
    } catch (error) {
      if (error instanceof ProtocolError) throw error;
      if (!peer.wire.signal.aborted) await peer.wire.respond(frame, transferError(codeOf(error)), { type: MessageType.ERROR });
    }
  }

  /** Admission into UploadWriter is synchronous with frame order; payload remains borrowed until resolved. */
  event(peer: TransferPeer, frame: Frame): Promise<void> {
    const message = validateG2Event(frame, 'client');
    if (message.type === MessageType.WINDOW || message.type === MessageType.CHECKPOINT) return this.downloads.event(peer, frame);
    if (message.type !== MessageType.DATA) throw new ProtocolError('BAD_FRAME', 'Unexpected client transfer event');
    const transferId = idOf(frame), upload = this.uploads.get(transferId);
    if (!upload || upload.actor.connectionId !== peer.connectionId || upload.actor.leaseEpoch !== message.metadata.leaseEpoch) {
      const retired = this.retired.get(leaseKey(transferId, peer.connectionId, message.metadata.leaseEpoch)), principal = this.actor(peer);
      if (!retired || retired.expiresAt < performance.now() || retired.connectionId !== peer.connectionId
        || retired.userId !== principal.userId || retired.expectedAuthVersion !== principal.expectedAuthVersion
        || retired.leaseEpoch !== message.metadata.leaseEpoch) throw new ProtocolError('BAD_FRAME', 'Unknown transfer lease');
      this.drainData(retired, frame); return Promise.resolve();
    }
    this.owned(upload, peer, message.metadata.leaseEpoch);
    if (upload.pausing && !upload.stopping) throw new ProtocolError('BAD_FRAME', 'Upload DATA arrived after pause fence');
    if (upload.stopping || upload.accessFenced) {
      const tail = { offset: upload.drainingOffset ?? upload.writer.snapshot().acceptedOffset, limit: upload.limit };
      this.drainData(tail, frame); upload.drainingOffset = tail.offset; return Promise.resolve();
    }
    const accepted = upload.writer.snapshot().acceptedOffset;
    const job = upload.writer.receive(Number(frame.header.offset), frame.payload);
    if (upload.writer.snapshot().acceptedOffset > accepted) this.bandwidth?.consume(upload.creditId, frame.payload.byteLength);
    return job.catch(async error => {
      if (codeOf(error) === 'FLOW_CONTROL' && this.uploads.get(upload.task.transferId) === upload) peer.wire.close('FLOW_CONTROL');
      if (upload.pausing) {
        return;
      }
      await this.fail(upload, codeOf(error));
    });
  }
  private drainData(tail: { offset: number; limit: number }, frame: Frame): void {
    if (frame.header.offset !== BigInt(tail.offset) || tail.offset + frame.payload.length > tail.limit) throw new ProtocolError('BAD_FRAME', 'Cancelled transfer exceeded prior credit');
    tail.offset += frame.payload.length;
  }
  private owned(upload: Upload, peer: TransferPeer, epoch: string): void {
    const actor = this.actor(peer);
    if (actor.userId !== upload.actor.userId || actor.expectedAuthVersion !== upload.actor.expectedAuthVersion
      || peer.connectionId !== upload.actor.connectionId || epoch !== upload.actor.leaseEpoch) {
      throw new ProtocolError('BAD_FRAME', 'Foreign or stale transfer lease');
    }
  }

  private async begin(peer: TransferPeer, actor: ReturnType<TransferCoordinator['actor']>, frame: Frame, metadata: UploadBeginRequestMetadata): Promise<void> {
    this.access.assertDirectory(actor.userId, metadata.dirId, 'WRITE');
    const resumable = this.enableResume && peer.resume === true;
    const result = await this.db.call('tasks.beginUpload', { ...actor, ...metadata, resumable });
    if (!result.created) {
      if (!terminal(result.task)) this.access.assertTask(actor.userId, result.task);
      // PREPARING replay may race file creation. The client can retry the same operation later.
      await peer.wire.respond(frame, { ...createSuccessMetadata(), task: result.task, lease: result.lease }, { transferId: bytes(result.task.transferId) });
      return;
    }
    let task = result.task; this.preparingUploads.add(task.transferId);
    const creditId = randomUUID();
    let file: Awaited<ReturnType<ServerFiles['createStaging']>> | null = null;
    let upload: Upload | null = null;
    try {
      this.actor(peer);
      const usage = await this.db.call('tasks.usage', { userId: actor.userId });
      const disk = await statfs(this.dataDir, { bigint: true });
      if (disk.bavail * disk.bsize < BigInt(this.db.resources.diskReserveBytes) + BigInt(usage.serviceRemainingBytes)) throw new DatabaseError('DISK_FULL');
      this.credit.admit(creditId, peer.connectionId, actor.userId);
      file = await this.files.createStaging(task.transferId);
      this.actor(peer); this.access.assertTask(actor.userId, task);
      const ready = await this.db.call('tasks.ready', { ...actor, transferId: task.transferId }); task = ready.task;
      this.access.assertTask(actor.userId, task);
      const leaseActor = { ...actor, transferId: task.transferId, leaseEpoch: ready.lease.leaseEpoch };
      const current = this.createUpload(peer, leaseActor, task, file, creditId, resumable);
      file = null; upload = current; this.uploads.set(task.transferId, current);
      peer.wire.signal.addEventListener('abort', current.disconnect, { once: true });
      this.actor(peer);
      current.task = await this.db.call('tasks.start', leaseActor);
      this.access.assertTask(actor.userId, current.task);
      const response = peer.wire.respond(frame, { ...createSuccessMetadata(), task: current.task, lease: ready.lease }, { transferId: bytes(task.transferId) });
      current.announced = true;
      await response;
      await this.grant(current);
    } catch (error) {
      const code = codeOf(error) === 'AUTH_REQUIRED' && (peer.wire.signal.aborted || this.closing)
        ? (peer.wire.signal.aborted ? disconnectCode(peer) : 'SERVER_SHUTDOWN') : codeOf(error);
      // PREPARING may have no runtime yet. The captured actor owns this durable
      // epoch-zero fact even after authentication disappears with the transport.
      let closed = true;
      try { if (resumable && interruption(code)) await file?.sync(); }
      catch (failure) { closed = false; this.log('TRANSFER_SUSPEND_FAILED', codeOf(failure)); }
      try { await this.files.closeOwned(file); }
      catch (failure) { closed = false; this.log('TRANSFER_CLEANUP_FAILED', codeOf(failure)); }
      finally { if (!upload) { this.credit.remove(creditId); this.bandwidth?.detach(creditId); } }
      if (upload) { await this.fail(upload, code); }
      else if (resumable && (interruption(code) || uncertain(code))) {
        if (closed && interruption(code)) {
          try { await this.db.call('tasks.suspend', { ...actor, transferId: task.transferId, leaseEpoch: task.leaseEpoch, state: 'INTERRUPTED' }); }
          catch (failure) {
            const failedCode = codeOf(failure);
            if (['AUTH_REQUIRED', 'RESOURCE_NOT_FOUND', 'TASK_EXPIRED'].includes(failedCode)) {
              const failed = await this.db.call('tasks.terminate', { transferId: task.transferId, connectionId: peer.connectionId,
                leaseEpoch: task.leaseEpoch, state: failedCode === 'TASK_EXPIRED' ? 'EXPIRED' : 'FAILED', error: transferError(failedCode) });
              if (!this.uploads.has(task.transferId)) await this.cleanup(failed, null);
            } else this.log('TRANSFER_SUSPEND_FAILED', failedCode);
          }
        }
      } else {
        const failed = await this.db.call('tasks.terminate', { transferId: task.transferId, connectionId: peer.connectionId, leaseEpoch: task.leaseEpoch,
          state: 'FAILED', error: transferError(code) });
        if (!this.uploads.has(task.transferId)) await this.cleanup(failed, null);
      }
      if (!upload?.announced) throw error;
    } finally { this.preparingUploads.delete(task.transferId); }
  }

  private createUpload(peer: TransferPeer, actor: TaskLeaseActor, task: TaskSnapshot, file: FileHandle,
    creditId: string, resumable: boolean, initial?: StagingResetResult): Upload {
    const offset = initial?.offset ?? 0;
    const current: Upload = { peer, actor, task, writer: null!, creditId, admitted: true, resumable,
      interrupted: false, pausing: false, pausePromise: null, controller: new AbortController(),
      durable: offset, limit: offset, lastProgressAt: performance.now(), stopping: false, publishing: null, retiring: null,
      released: null, terminalDecision: null, announced: false, drainingOffset: null, accessFenced: false, intent: null,
      disconnect: () => { void this.fail(current, current.accessFenced ? 'ACCESS_DENIED' : disconnectCode(peer)).catch(error => this.log('TRANSFER_FAILED', codeOf(error))); } };
    current.writer = new UploadWriter(file, Number(task.size), {
      close: file => this.files.closeOwned(file),
      checkpointObserved: ms => this.checkpointLatency.observe(ms),
      ...(initial ? { initial: { durableOffset: offset, durablePrefixSha256: initial.sha256, hash: initial.hash } } : {}),
      checkpoint: async point => {
        this.remember(current, await this.db.call('tasks.checkpoint', { ...current.actor, durableOffset: String(point.durableOffset), durablePrefixSha256: point.durablePrefixSha256 }));
      },
      committed: async point => {
        if (current.stopping || current.accessFenced || this.uploads.get(task.transferId) !== current) return;
        if (current.admitted) this.credit.release(current.creditId, point.durableOffset - current.durable);
        current.durable = point.durableOffset; current.lastProgressAt = performance.now();
        if (current.pausing || peer.wire.signal.aborted) return;
        try {
          await peer.wire.event(MessageType.CHECKPOINT, { leaseEpoch: current.actor.leaseEpoch, durablePrefixSha256: point.durablePrefixSha256 },
            { transferId: bytes(task.transferId), offset: BigInt(point.durableOffset) });
          if (!current.pausing && !current.writer.snapshot().sealed) await this.grant(current);
        } catch (error) {
          const code = codeOf(error) === 'AUTH_REQUIRED' && peer.wire.signal.aborted ? disconnectCode(peer) : codeOf(error);
          if (!current.resumable || !interruption(code)) throw error;
          // Durability succeeded. A lost ACK must not fault the writer lane that
          // the interruption barrier is draining. Never await that barrier here.
          queueMicrotask(() => {
            if (!current.stopping && !current.pausing && !terminal(current.task)) {
              void this.fail(current, code).catch(failure => this.log('TRANSFER_FAILED', codeOf(failure)));
            }
          });
        }
      },
      failed: error => { queueMicrotask(() => {
        if (!current.stopping && !current.pausing && !terminal(current.task)) void this.fail(current, codeOf(error)).catch(failure => this.log('TRANSFER_FAILED', codeOf(failure)));
      }); },
    });
    this.bandwidth?.attach(creditId, actor.userId, 'upload');
    return current;
  }
  private async handoff(actor: TaskActor, task: TaskSnapshot): Promise<void> {
    if (task.direction === 'download') { await this.downloads.handoff(actor, task); return; }
    if (this.preparingUploads.has(task.transferId)) throw new DatabaseError('RESUME_IN_PROGRESS');
    const upload = this.uploads.get(task.transferId);
    if (!upload) return;
    if (!upload.resumable || upload.actor.userId !== actor.userId || upload.actor.expectedAuthVersion !== actor.expectedAuthVersion
      || upload.actor.leaseEpoch !== task.leaseEpoch) throw new DatabaseError('STALE_LEASE');
    if (upload.publishing) throw new DatabaseError('BAD_STATE');
    // Online takeover drains already issued old credit without admitting it to
    // the writer. Waiting here never holds a DB or writer lane.
    upload.stopping = true;
    await this.fail(upload, 'CONNECTION_CLOSED'); await upload.retiring; await upload.released;
  }
  private async installResume(peer: TransferPeer, actor: TaskActor, result: TaskResetCommitResult, state: StagingResetResult, creditId: string): Promise<void> {
    if (result.task.direction === 'download') { await this.downloads.installResume(peer, actor, result, state, creditId); return; }
    this.actor(peer); this.access.assertTask(actor.userId, result.task);
    if (!result.lease || this.uploads.has(result.task.transferId)) throw new DatabaseError('STALE_LEASE');
    let upload: Upload | undefined;
    try {
      upload = this.createUpload(peer, { ...actor, transferId: result.task.transferId, leaseEpoch: result.lease.leaseEpoch },
        result.task, state.file, creditId, true, state);
      this.uploads.set(result.task.transferId, upload); peer.wire.signal.addEventListener('abort', upload.disconnect, { once: true });
      this.remember(upload, await this.db.call('tasks.start', upload.actor)); this.actor(peer); this.access.assertTask(actor.userId, upload.task);
    } catch (error) {
      if (upload) await this.fail(upload, peer.wire.signal.aborted ? disconnectCode(peer) : this.closing ? 'SERVER_SHUTDOWN' : codeOf(error));
      else { this.credit.remove(creditId); this.bandwidth?.detach(creditId); }
      throw error;
    }
  }
  private async announceResume(peer: TransferPeer, result: TaskResetCommitResult, response: Promise<void>): Promise<void> {
    if (result.task.direction === 'download') { await this.downloads.announceResume(peer, result, response); return; }
    const upload = this.uploads.get(result.task.transferId);
    if (!upload || upload.announced || upload.actor.connectionId !== peer.connectionId || upload.actor.leaseEpoch !== result.lease?.leaseEpoch) { await response; return; }
    upload.announced = true; await response;
    if (!upload.stopping && !upload.pausing) await this.grant(upload);
  }

  private async grant(upload: Upload): Promise<void> {
    if (this.closing || upload.stopping || upload.accessFenced || upload.pausing || !upload.admitted || !upload.announced
      || this.uploads.get(upload.task.transferId) !== upload || upload.writer.snapshot().sealed) return;
    if (this.bandwidth) {
      this.bandwidth.schedule(upload.actor.userId, upload.creditId, async () => this.grantQuantum(upload)); return;
    }
    this.owned(upload, upload.peer, upload.actor.leaseEpoch);
    const extra = Math.min(Number(upload.task.size) - upload.limit, this.credit.available(upload.creditId));
    if (!this.credit.reserve(upload.creditId, extra)) throw new DatabaseError('SERVER_BUSY');
    upload.limit += extra; upload.writer.grant(upload.limit);
    await upload.peer.wire.event(MessageType.WINDOW, { leaseEpoch: upload.actor.leaseEpoch, sendLimit: String(upload.limit) }, { transferId: bytes(upload.task.transferId) });
  }
  private async grantQuantum(upload: Upload): Promise<number | null> {
    if (this.closing || upload.stopping || upload.accessFenced || upload.pausing || !upload.admitted || !upload.announced || this.uploads.get(upload.task.transferId) !== upload
      || upload.writer.snapshot().sealed || !this.bandwidth!.allowed(upload.actor.userId)) { this.bandwidth!.park(upload.creditId); return null; }
    const count = Math.min(this.db.resources.maxPayloadBytes, 64 * 1024, Number(upload.task.size) - upload.limit);
    if (count === 0 || this.credit.available(upload.creditId) < count) { this.bandwidth!.park(upload.creditId); return null; }
    try {
      this.owned(upload, upload.peer, upload.actor.leaseEpoch);
      if (!this.bandwidth!.take(upload.creditId, count)) return this.bandwidth!.delay(upload.creditId, count);
      if (!this.credit.reserve(upload.creditId, count)) throw new DatabaseError('SERVER_BUSY');
      upload.limit += count; upload.writer.grant(upload.limit);
      await upload.peer.wire.event(MessageType.WINDOW, { leaseEpoch: upload.actor.leaseEpoch, sendLimit: String(upload.limit) }, { transferId: bytes(upload.task.transferId) });
      return 0;
    } catch (error) { await this.fail(upload, codeOf(error)); return null; }
  }

  private remember(upload: Upload, task: TaskSnapshot): void {
    if (BigInt(task.taskRevision) >= BigInt(upload.task.taskRevision)) upload.task = task;
  }
  private async pauseUpload(peer: TransferPeer, frame: Frame, metadata: PauseRequestMetadata): Promise<void> {
    const actor = this.actor(peer), transferId = idOf(frame), upload = this.uploads.get(transferId);
    if (metadata.phase !== 'request') throw new DatabaseError('BAD_STATE');
    let task: TaskSnapshot;
    if (!upload) {
      task = await this.db.call('tasks.get', { userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion, transferId });
      if (task.direction !== 'upload' || task.leaseEpoch !== metadata.leaseEpoch) throw new DatabaseError('STALE_LEASE');
      if (task.state !== 'PAUSED' && !terminal(task)) throw new DatabaseError('BAD_STATE');
    } else {
      this.owned(upload, peer, metadata.leaseEpoch);
      if (!upload.resumable) throw new DatabaseError('RESUME_DISABLED');
      if (upload.publishing || (upload.stopping && !upload.pausePromise)) throw new DatabaseError('BAD_STATE');
      if (!upload.pausePromise) {
        // Fence in this turn before SQLite or disk can yield. Previously accepted
        // DATA still drains through the writer; no new credit or FINISH can enter.
        upload.pausing = true;
        this.bandwidth?.park(upload.creditId);
        const begun = this.db.call('tasks.pauseBegin', upload.actor), written = upload.writer.pause();
        void written.catch(() => {});
        upload.pausePromise = this.finishUploadPause(upload, begun, written);
      }
      await upload.pausePromise;
    }
    // Re-read the authoritative snapshot after detaching. CANCEL/expiry may win
    // in the response window, and a PAUSED snapshot must never conceal that fact.
    task = await this.db.call('tasks.get', { userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion, transferId });
    this.actor(peer); await peer.wire.respond(frame, { ...createSuccessMetadata(), task });
  }
  private async finishUploadPause(upload: Upload, begun: Promise<TaskSnapshot>, written: Promise<unknown>): Promise<TaskSnapshot> {
    try {
      this.remember(upload, await begun); await written;
      this.remember(upload, await this.db.call('tasks.suspend', { ...upload.actor, state: upload.interrupted ? 'INTERRUPTED' : 'PAUSED' }));
      await this.release(upload);
      return upload.task;
    } catch (error) {
      // A failed checkpoint/close cannot be called a successful pause. Preserve
      // nonterminal disk evidence and return only an independently read terminal fact.
      await Promise.allSettled([begun, written]);
      const task = await this.db.call('tasks.get', { userId: upload.actor.userId,
        expectedAuthVersion: upload.actor.expectedAuthVersion, transferId: upload.task.transferId }).catch(() => null);
      if (task) this.remember(upload, task);
      if (['AUTH_REQUIRED', 'RESOURCE_NOT_FOUND', 'TASK_EXPIRED'].includes(codeOf(error)) && !terminal(upload.task)) {
        upload.terminalDecision ??= this.db.call('tasks.terminate', { transferId: upload.task.transferId, connectionId: upload.actor.connectionId,
          leaseEpoch: upload.actor.leaseEpoch, state: codeOf(error) === 'TASK_EXPIRED' ? 'EXPIRED' : 'FAILED', error: transferError(codeOf(error)) });
        this.remember(upload, await upload.terminalDecision);
      }
      this.log('TRANSFER_PAUSE_FAILED', codeOf(error));
      await this.release(upload);
      if (task && terminal(task)) return task;
      throw error;
    }
  }

  private async publish(upload: Upload, written: Promise<unknown>, verifying: Promise<TaskSnapshot>): Promise<void> {
    try {
      await verifying; await written;
      if (upload.stopping || upload.accessFenced) return;
      const checked = await this.hashes.hash(await this.files.openStaging(upload.task.transferId, { readOnly: true }),
        { mode: 'full', expectedSize: Number(upload.task.size) }, { signal: upload.controller.signal });
      if (checked.sha256 !== upload.task.sha256) throw new DatabaseError('HASH_MISMATCH');
      if (upload.stopping || upload.accessFenced) return;
      const result = await this.db.call('tasks.committing', { ...upload.actor, verifiedSize: String(checked.fileSize), verifiedSha256: checked.sha256 });
      upload.task = result.task; upload.intent = result.intent;
      if (upload.stopping || upload.accessFenced) return;
      await this.files.publish(upload.task.transferId, result.intent.objectId);
      if (upload.stopping || upload.accessFenced) return;
      upload.task = await this.db.call('tasks.commitUpload', { ...upload.actor, objectId: result.intent.objectId,
        verifiedSize: String(checked.fileSize), verifiedSha256: checked.sha256 }, { beforeDispatch: () => {
        if (upload.accessFenced) throw new DatabaseError('ACCESS_DENIED');
        if (upload.stopping) throw new DatabaseError('AUTH_REQUIRED');
      } });
      await this.notify(upload);
    } catch (error) { await this.fail(upload, codeOf(error), false); }
    finally { if (!upload.accessFenced) await this.release(upload); }
  }
  private async notify(upload: Upload): Promise<void> {
    if (this.uploads.get(upload.task.transferId) === upload && upload.announced
      && !upload.peer.wire.signal.aborted && upload.peer.principal()?.userId === upload.actor.userId) {
      await upload.peer.wire.event(MessageType.TASK_EVENT, { task: upload.task }, { transferId: bytes(upload.task.transferId) }).catch(() => {});
    }
  }
  private async fail(upload: Upload, code: string, retire = true): Promise<void> {
    this.bandwidth?.park(upload.creditId);
    if (upload.resumable && !upload.publishing && !upload.terminalDecision && !terminal(upload.task)
      && (interruption(code) || uncertain(code))) {
      upload.interrupted = true; upload.pausing = true;
      if (!upload.pausePromise) {
        const written = upload.writer.pause();
        void written.catch(() => {});
        upload.pausePromise = (async () => {
          try {
            await written;
            if (uncertain(code)) throw new DatabaseError(code);
            this.remember(upload, await this.db.call('tasks.suspend', { ...upload.actor, state: 'INTERRUPTED' }));
          } catch (error) {
            const failure = codeOf(error);
            if (['AUTH_REQUIRED', 'RESOURCE_NOT_FOUND', 'TASK_EXPIRED'].includes(failure)) {
              upload.terminalDecision ??= this.db.call('tasks.terminate', { transferId: upload.task.transferId,
                connectionId: upload.actor.connectionId, leaseEpoch: upload.actor.leaseEpoch,
                state: failure === 'TASK_EXPIRED' ? 'EXPIRED' : 'FAILED', error: transferError(failure) });
              this.remember(upload, await upload.terminalDecision);
            } else this.log('TRANSFER_SUSPEND_FAILED', failure);
          } finally { await this.release(upload); }
          return upload.task;
        })();
      }
      await upload.pausePromise; return;
    }

    upload.terminalDecision ??= this.db.call('tasks.terminate', { transferId: upload.task.transferId, connectionId: upload.actor.connectionId,
      leaseEpoch: upload.actor.leaseEpoch, state: code === 'TASK_EXPIRED' ? 'EXPIRED' : code === 'CREDENTIAL_REVOKED' ? 'CANCELLED' : 'FAILED', error: transferError(code) });
    upload.stopping = true; upload.controller.abort();
    try { upload.task = await upload.terminalDecision; await this.notify(upload); }
    catch (error) {
      // No durable decision: preserve files for recovery, but stop consuming memory/credit now.
      this.log('TRANSFER_TERMINATION_FAILED', codeOf(error));
      if (this.uploads.get(upload.task.transferId) === upload) upload.peer.wire.close('TRANSFER_UNAVAILABLE');
    } finally { if (retire) await this.retire(upload); }
  }
  private retire(upload: Upload): Promise<void> {
    upload.retiring ??= (async () => {
      // A close failure still leaves a drained writer. Wait for publication too
      // before releasing ownership; release records uncertainty and keeps files.
      await Promise.allSettled([upload.writer.abort(), upload.publishing]);
      await this.release(upload);
    })();
    return upload.retiring;
  }
  private release(upload: Upload): Promise<void> {
    upload.released ??= this.releaseOnce(upload);
    return upload.released;
  }
  private async releaseOnce(upload: Upload): Promise<void> {
    upload.stopping = true;
    try {
      await upload.writer.abort();
      if (upload.terminalDecision) upload.task = await upload.terminalDecision;
      // Shared paths belong to the current task owner. Online installation must
      // additionally wait for this cleanup to drain before replacing that owner.
      if (terminal(upload.task) && this.uploads.get(upload.task.transferId) === upload) await this.cleanup(upload.task, upload.intent);
    }
    catch (error) { this.log('TRANSFER_CLEANUP_FAILED', codeOf(error)); }
    finally {
      if (upload.task.state !== 'COMPLETED' && !upload.peer.wire.signal.aborted) {
        if (this.retired.size >= 64) this.retired.delete(this.retired.keys().next().value!);
        this.retired.set(leaseKey(upload.task.transferId, upload.actor.connectionId, upload.actor.leaseEpoch), {
          connectionId: upload.actor.connectionId, userId: upload.actor.userId, expectedAuthVersion: upload.actor.expectedAuthVersion,
          leaseEpoch: upload.actor.leaseEpoch, offset: upload.drainingOffset ?? upload.writer.snapshot().acceptedOffset,
          limit: upload.limit, expiresAt: performance.now() + 60_000 });
      }
      upload.peer.wire.signal.removeEventListener('abort', upload.disconnect);
      this.credit.remove(upload.creditId); upload.admitted = false;
      this.bandwidth?.detach(upload.creditId);
      if (this.uploads.get(upload.task.transferId) === upload) this.uploads.delete(upload.task.transferId);
    }
  }
  private runCleanup(transferId: string, action: () => Promise<void>): Promise<void> {
    const existing = this.cleanups.get(transferId); if (existing) return existing;
    const job = action(); this.cleanups.set(transferId, job);
    void job.finally(() => { if (this.cleanups.get(transferId) === job) this.cleanups.delete(transferId); }).catch(() => {});
    return job;
  }
  private cleanup(task: TaskSnapshot, intent: UploadCommitIntent | null): Promise<void> {
    return this.runCleanup(task.transferId, () => this.cleanupOnce(task, intent));
  }
  private async cleanupOnce(task: TaskSnapshot, intent: UploadCommitIntent | null): Promise<void> {
    this.files.assertCloseSafe(); this.hashes.assertCloseSafe();
    if (task.direction === 'upload') {
      if (task.state !== 'COMPLETED' && intent) await this.files.removeObject(intent.objectId);
      if (task.state === 'COMPLETED' && task.file && !this.access.fileVisible(task.file.fileId)) {
        await this.files.removeRetiredStaging(task.transferId, task.file.objectId);
      } else await this.files.removeStaging(task.transferId);
    }
    await this.db.call('tasks.cleanupComplete', { transferId: task.transferId }, { beforeDispatch: () => {
      this.files.assertCloseSafe(); this.hashes.assertCloseSafe();
    } });
  }

  private async recover(): Promise<void> {
    const started = performance.now(); let examined = 0;
    const recovery = new StartupRecovery(this.db, this.files, this.hashes);
    await recovery.expire();
    let cursor: string | undefined;
    do {
      const page = await this.db.call('tasks.recovery', { ...(cursor ? { cursor } : {}), limit: 20 });
      for (const record of page.tasks) {
        examined++;
        if (!terminal(record.task)) await recovery.checkExpiry(record);
        if (record.resumable && ['PREPARING', 'READY', 'TRANSFERRING', 'PAUSING', 'PAUSED', 'INTERRUPTED'].includes(record.task.state)) {
          const failed = await recovery.retain(record);
          if (failed) await this.cleanup(failed, record.commitIntent);
        } else await this.recoverTask(record);
      }
      cursor = page.nextCursor ?? undefined;
    } while (cursor);
    this.recoveryResult = { finishedAt: new Date().toISOString(), durationMs: Math.round(performance.now() - started), examined, status: 'completed' };
  }
  private async recoverTask(record: TaskRecoveryRecord): Promise<void> {
    let task = record.task;
    let intent = record.commitIntent;
    let recoveryCode = 'SERVER_RESTARTED';
    if (task.state === 'AWAITING_RECEIPT' && task.expiresAtMs! > Date.now()) return;
    if (task.direction === 'upload' && task.state === 'VERIFYING' && record.connectionId) {
      try {
        const actor = { userId: record.userId, expectedAuthVersion: record.expectedAuthVersion, connectionId: record.connectionId,
          transferId: task.transferId, leaseEpoch: task.leaseEpoch };
        const staged = await this.files.openStaging(task.transferId, { readOnly: true });
        try { await staged.sync(); } catch (error) { await this.files.closeOwned(staged); throw error; }
        const checked = await this.hashes.hash(staged, { mode: 'full', expectedSize: Number(task.size) });
        if (checked.sha256 !== task.sha256) throw new DatabaseError('HASH_MISMATCH');
        // Recovery establishes a fresh durable checkpoint from actual bytes, never a lost memory hash.
        await this.db.call('tasks.checkpoint', { ...actor, durableOffset: String(checked.fileSize), durablePrefixSha256: checked.sha256 });
        const prepared = await this.db.call('tasks.committing', { ...actor, verifiedSize: String(checked.fileSize), verifiedSha256: checked.sha256 });
        task = prepared.task; intent = prepared.intent;
      } catch (error) { recoveryCode = codeOf(error); this.log('TRANSFER_RECOVERY_REJECTED', recoveryCode); }
    }
    if (task.state === 'COMMITTING' && intent && record.connectionId) {
      try {
        let file;
        try { file = await this.files.openObject(intent.objectId); }
        catch (error) {
          if (!(error instanceof StorageError) || error.code !== 'STORAGE_NOT_FOUND') throw error;
          const staged = await this.hashes.hash(await this.files.openStaging(task.transferId, { readOnly: true }), { mode: 'full', expectedSize: Number(task.size) });
          if (staged.sha256 !== task.sha256) throw new DatabaseError('HASH_MISMATCH');
          await this.files.publish(task.transferId, intent.objectId);
          file = await this.files.openObject(intent.objectId);
        }
        const checked = await this.hashes.hash(file, { mode: 'full', expectedSize: Number(task.size) });
        task = await this.db.call('tasks.commitUpload', { userId: record.userId, expectedAuthVersion: record.expectedAuthVersion,
          connectionId: record.connectionId, transferId: task.transferId, leaseEpoch: task.leaseEpoch,
          objectId: intent.objectId, verifiedSize: String(checked.fileSize), verifiedSha256: checked.sha256 });
      } catch (error) { recoveryCode = codeOf(error); this.log('TRANSFER_RECOVERY_REJECTED', recoveryCode); }
    }
    if (!terminal(task)) {
      if (!record.connectionId) throw new DatabaseError('DB_CORRUPT');
      task = await this.db.call('tasks.terminate', { transferId: task.transferId, connectionId: record.connectionId,
        leaseEpoch: task.leaseEpoch, state: 'FAILED', error: transferError(recoveryCode) });
    }
    await this.cleanup(task, intent);
  }
  private async check(): Promise<void> {
    if (this.checking || this.closing) return;
    this.checking = true;
    try {
      for (const [id, value] of this.retired) if (value.expiresAt < performance.now()) this.retired.delete(id);
      for (const upload of this.uploads.values()) {
        if (upload.stopping) continue;
        let task: TaskSnapshot | null;
        try {
          task = await this.db.call('tasks.get', { userId: upload.actor.userId, expectedAuthVersion: upload.actor.expectedAuthVersion, transferId: upload.task.transferId });
        } catch (error) {
          const code = codeOf(error);
          if (['AUTH_REQUIRED', 'RESOURCE_NOT_FOUND', 'TASK_EXPIRED', 'TERMINAL'].includes(code)) await this.fail(upload, code);
          else this.log('TRANSFER_CHECK_FAILED', code);
          continue;
        }
        if (terminal(task)) { await this.fail(upload, task.error?.code ?? 'AUTH_REQUIRED'); continue; }
        if (task.expiresAtMs !== null && task.expiresAtMs <= Date.now()) { await this.fail(upload, 'TASK_EXPIRED'); continue; }
        if (!upload.publishing && performance.now() - upload.lastProgressAt > 120_000) await this.fail(upload, 'TRANSFER_TIMEOUT');
      }
      await this.downloads.check();
    } finally { this.checking = false; }
  }
  /** Stop admissions and fence every runtime before waiting for request handlers. */
  async reconcileForBackup(): Promise<void> {
    await this.drain(); this.assertQuiescent();
    // Closing a preparation intentionally leaves durable reset/publication
    // intents for exclusive recovery. Reconcile them only after all old owners
    // have exited, while this owner's hash/file services are still available.
    await this.recover(); this.assertQuiescent();
  }
  assertQuiescent(): void {
    this.files.assertCloseSafe(); this.hashes.assertCloseSafe();
    const state = this.stats();
    if (!this.closing || state.activeTasks || state.reservedBytes || this.uploads.size || this.preparingUploads.size || this.cleanups.size || state.downloads || state.pending
      || this.collecting || this.resumes.stats().pending) throw new DatabaseError('BACKUP_NOT_QUIESCENT');
  }
  drain(): Promise<void> {
    this.closing = true; if (this.timer) clearInterval(this.timer);
    this.drainPromise ??= (async () => {
      const uploads = Promise.allSettled([...this.uploads.values()].map(upload => this.fail(upload, 'SERVER_SHUTDOWN')));
      const downloads = this.downloads.drain();
      await this.resumes.close();
      await this.maintenance;
      await this.collecting?.catch(() => {});
      await Promise.allSettled([...this.pending]);
      await uploads;
      await Promise.allSettled([...this.uploads.values()].map(upload => this.fail(upload, 'SERVER_SHUTDOWN')));
      await downloads;
    })();
    return this.drainPromise;
  }
  close(): Promise<void> {
    this.closePromise ??= (async () => {
      await this.drain(); await this.downloads.close(); await this.bandwidth?.close(); await this.hashes.close();
    })();
    return this.closePromise;
  }
}
