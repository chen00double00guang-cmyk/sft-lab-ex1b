import { statfs } from 'node:fs/promises';
import { DatabaseClient } from '../db/client.js';
import { DatabaseError, type Principal, type TaskLeaseActor, type TaskRecoveryRecord, type UploadCommitIntent } from '../db/types.js';
import { CreditLedger } from '../../../../packages/domain/src/credits.js';
import { LIMITS } from '../../../../packages/domain/src/limits.js';
import { MessageType, ProtocolError, createErrorMetadata, createSuccessMetadata, validateG2Event, validateG2Request,
  type Frame, type TaskSnapshot, type UploadBeginRequestMetadata } from '../../../../packages/protocol/src/index.js';
import { WireConnection } from '../../../../packages/transport/src/connection.js';
import { ServerFiles, StorageError } from '../../../../packages/storage/src/server-files.js';
import { HashPool } from '../../../../packages/storage/src/hash-pool.js';
import { UploadWriter } from './upload-writer.js';

export interface TransferPeer {
  connectionId: string;
  wire: WireConnection;
  principal(): Principal | null;
}
interface Upload {
  peer: TransferPeer; actor: TaskLeaseActor; task: TaskSnapshot; writer: UploadWriter;
  controller: AbortController; durable: number; limit: number; lastProgressAt: number;
  stopping: boolean; publishing: Promise<void> | null; retiring: Promise<void> | null; released: Promise<void> | null;
  terminalDecision: Promise<TaskSnapshot> | null;
  drainingOffset: number | null;
  intent: UploadCommitIntent | null; disconnect(): void;
}
interface RetiredUpload { connectionId: string; userId: string; leaseEpoch: string; offset: number; limit: number; expiresAt: number }
const terminal = (task: TaskSnapshot): boolean => ['COMPLETED', 'FAILED', 'CANCELLED', 'EXPIRED'].includes(task.state);
const bytes = (id: string): Buffer => Buffer.from(id.replaceAll('-', ''), 'hex');
function idOf(frame: Frame): string {
  const hex = Buffer.from(frame.header.transferId).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
function codeOf(error: unknown): string {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === 'string' && /^[A-Z][A-Z0-9_]{0,63}$/.test(code) ? code : 'TRANSFER_FAILED';
}
const messages: Record<string, string> = {
  NAME_CONFLICT: '目标目录已有同名条目，请更换文件名。', QUOTA_EXCEEDED: '账号可用空间不足。',
  STORAGE_BUDGET_EXCEEDED: '服务器存储预算不足。', DISK_FULL: '服务器磁盘可用空间不足。',
  TASK_LIMIT: '进行中的任务过多，请等待任务完成。', RESOURCE_NOT_FOUND: '目标不存在或无权访问。',
  AUTH_REQUIRED: '身份已失效，请重新登录。', HASH_MISMATCH: '文件完整性检查未通过。',
  SIZE_MISMATCH: '文件长度与声明不一致。', CANCELLED: '任务已取消。',
  CONNECTION_CLOSED: '连接中断，当前阶段需要从头重试。', SERVER_RESTARTED: '服务器已重启，请从头重试。',
};
export function transferError(code: string) {
  return createErrorMetadata({ code, message: messages[code] ?? '任务未完成，请检查状态后重试。',
    retryable: ['TASK_LIMIT', 'DB_QUEUE_FULL', 'HASH_QUEUE_FULL'].includes(code) });
}

/** One owner for leases, disk lifetime, publication and bounded upload credit. */
export class TransferCoordinator {
  private readonly uploads = new Map<string, Upload>();
  private readonly credit = new CreditLedger();
  private readonly retired = new Map<string, RetiredUpload>();
  private readonly pending = new Set<Promise<void>>();
  private timer: ReturnType<typeof setInterval> | null = null;
  private checking = false;
  private maintenance: Promise<void> | null = null;
  private closing = false;
  private closePromise: Promise<void> | null = null;
  private constructor(private readonly db: DatabaseClient, private readonly files: ServerFiles,
    private readonly dataDir: string, private readonly hashes: HashPool,
    private readonly log: (event: string, code: string) => void) {}

  static async open(options: { database: DatabaseClient; dataDir: string; hashWorkerUrl?: URL; log?(event: string, code: string): void }): Promise<TransferCoordinator> {
    const files = await ServerFiles.open(options.dataDir);
    const hashes = new HashPool(options.hashWorkerUrl ? { workerUrl: options.hashWorkerUrl } : {});
    const value = new TransferCoordinator(options.database, files, options.dataDir, hashes, options.log ?? (() => {}));
    try { await value.recover(); }
    catch (error) { await hashes.close(); throw error; }
    value.timer = setInterval(() => {
      if (!value.checking) value.maintenance = value.check().catch(error => value.log('TRANSFER_CHECK_FAILED', codeOf(error)));
    }, 1000);
    value.timer.unref();
    return value;
  }

  handles(type: MessageType): boolean {
    return [MessageType.UPLOAD_BEGIN, MessageType.FINISH, MessageType.TASK_STATUS, MessageType.TASK_LIST, MessageType.CANCEL].some(value => value === type);
  }
  stats() { return { ...this.credit.stats(), uploads: this.uploads.size, pending: this.pending.size }; }
  private actor(peer: TransferPeer) {
    const principal = peer.principal();
    if (!principal || peer.wire.signal.aborted || this.closing) throw new DatabaseError('AUTH_REQUIRED');
    return { userId: principal.userId, expectedAuthVersion: principal.authVersion, connectionId: peer.connectionId };
  }
  request(peer: TransferPeer, frame: Frame): Promise<void> {
    const job = this.handleRequest(peer, frame);
    this.pending.add(job);
    void job.finally(() => this.pending.delete(job)).catch(() => {});
    return job;
  }
  private async handleRequest(peer: TransferPeer, frame: Frame): Promise<void> {
    const message = validateG2Request(frame, 'client');
    try {
      const actor = this.actor(peer), transferId = idOf(frame);
      if (message.type === MessageType.UPLOAD_BEGIN) { await this.begin(peer, actor, frame, message.metadata); return; }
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
          upload.stopping = true; upload.controller.abort(); upload.task = task;
          void this.retire(upload).catch(error => this.log('TRANSFER_CLEANUP_FAILED', codeOf(error)));
        }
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
    if (message.type !== MessageType.DATA) throw new ProtocolError('BAD_FRAME', 'Unexpected client transfer event');
    const upload = this.uploads.get(idOf(frame));
    if (!upload) {
      const retired = this.retired.get(idOf(frame)), principal = this.actor(peer);
      if (!retired || retired.expiresAt < performance.now() || retired.connectionId !== peer.connectionId
        || retired.userId !== principal.userId || retired.leaseEpoch !== message.metadata.leaseEpoch) throw new ProtocolError('BAD_FRAME', 'Unknown transfer lease');
      this.drain(retired, frame); return Promise.resolve();
    }
    this.owned(upload, peer, message.metadata.leaseEpoch);
    if (upload.stopping) {
      const tail = { offset: upload.drainingOffset ?? upload.writer.snapshot().acceptedOffset, limit: upload.limit };
      this.drain(tail, frame); upload.drainingOffset = tail.offset; return Promise.resolve();
    }
    const job = upload.writer.receive(Number(frame.header.offset), frame.payload);
    return job.catch(async error => {
      if (codeOf(error) === 'FLOW_CONTROL') peer.wire.close('FLOW_CONTROL');
      await this.fail(upload, codeOf(error));
    });
  }
  private drain(tail: { offset: number; limit: number }, frame: Frame): void {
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
    const result = await this.db.call('tasks.beginUpload', { ...actor, ...metadata });
    if (!result.created) {
      // PREPARING replay may race file creation. The client can retry the same operation later.
      await peer.wire.respond(frame, { ...createSuccessMetadata(), task: result.task, lease: result.lease }, { transferId: bytes(result.task.transferId) });
      return;
    }
    let task = result.task;
    let file: Awaited<ReturnType<ServerFiles['createStaging']>> | null = null;
    let upload: Upload | null = null;
    try {
      this.actor(peer);
      const usage = await this.db.call('tasks.usage', { userId: actor.userId });
      const disk = await statfs(this.dataDir, { bigint: true });
      if (disk.bavail * disk.bsize < BigInt(LIMITS.diskReserveBytes) + BigInt(usage.serviceRemainingBytes)) throw new DatabaseError('DISK_FULL');
      this.credit.admit(task.transferId, peer.connectionId, actor.userId);
      file = await this.files.createStaging(task.transferId);
      this.actor(peer);
      const ready = await this.db.call('tasks.ready', { ...actor, transferId: task.transferId }); task = ready.task;
      const leaseActor = { ...actor, transferId: task.transferId, leaseEpoch: ready.lease.leaseEpoch };
      const current: Upload = { peer, actor: leaseActor, task, writer: null!, controller: new AbortController(),
        durable: 0, limit: 0, lastProgressAt: performance.now(), stopping: false, publishing: null, retiring: null, released: null, terminalDecision: null, drainingOffset: null, intent: null,
        disconnect: () => { void this.fail(current, 'CONNECTION_CLOSED').catch(error => this.log('TRANSFER_FAILED', codeOf(error))); } };
      current.writer = new UploadWriter(file, Number(task.size), {
        checkpoint: async point => {
          current.task = await this.db.call('tasks.checkpoint', { ...current.actor, durableOffset: String(point.durableOffset), durablePrefixSha256: point.durablePrefixSha256 });
        },
        committed: async point => {
          if (current.stopping) return;
          this.credit.release(task.transferId, point.durableOffset - current.durable);
          current.durable = point.durableOffset; current.lastProgressAt = performance.now();
          await peer.wire.event(MessageType.CHECKPOINT, { leaseEpoch: current.actor.leaseEpoch, durablePrefixSha256: point.durablePrefixSha256 },
            { transferId: bytes(task.transferId), offset: BigInt(point.durableOffset) });
          if (!current.writer.snapshot().sealed) await this.grant(current);
        },
        failed: error => { queueMicrotask(() => {
          if (!current.stopping && !terminal(current.task)) void this.fail(current, codeOf(error)).catch(failure => this.log('TRANSFER_FAILED', codeOf(failure)));
        }); },
      });
      file = null; upload = current; this.uploads.set(task.transferId, current);
      peer.wire.signal.addEventListener('abort', current.disconnect, { once: true });
      this.actor(peer);
      current.task = await this.db.call('tasks.start', leaseActor);
      await peer.wire.respond(frame, { ...createSuccessMetadata(), task: current.task, lease: ready.lease }, { transferId: bytes(task.transferId) });
      await this.grant(current);
    } catch (error) {
      await file?.close();
      if (upload) { await this.fail(upload, codeOf(error)); }
      else {
        this.credit.remove(task.transferId);
        const failed = await this.db.call('tasks.terminate', { transferId: task.transferId, connectionId: peer.connectionId, leaseEpoch: task.leaseEpoch,
          state: 'FAILED', error: transferError(codeOf(error)) });
        await this.cleanup(failed, null);
      }
      // If BEGIN was already sent, the peer learns failure through TASK_EVENT/STATUS, never a second response.
      if (!upload) throw error;
    }
  }
  private async grant(upload: Upload): Promise<void> {
    if (upload.stopping || upload.writer.snapshot().sealed) return;
    this.owned(upload, upload.peer, upload.actor.leaseEpoch);
    const extra = Math.min(Number(upload.task.size) - upload.limit, this.credit.available(upload.task.transferId));
    if (!this.credit.reserve(upload.task.transferId, extra)) throw new DatabaseError('SERVER_BUSY');
    upload.limit += extra; upload.writer.grant(upload.limit);
    await upload.peer.wire.event(MessageType.WINDOW, { leaseEpoch: upload.actor.leaseEpoch, sendLimit: String(upload.limit) }, { transferId: bytes(upload.task.transferId) });
  }

  private async publish(upload: Upload, written: Promise<unknown>, verifying: Promise<TaskSnapshot>): Promise<void> {
    try {
      await verifying; await written;
      if (upload.stopping) return;
      const checked = await this.hashes.hash(await this.files.openStaging(upload.task.transferId, { readOnly: true }),
        { mode: 'full', expectedSize: Number(upload.task.size) }, { signal: upload.controller.signal });
      if (checked.sha256 !== upload.task.sha256) throw new DatabaseError('HASH_MISMATCH');
      if (upload.stopping) return;
      const result = await this.db.call('tasks.committing', { ...upload.actor, verifiedSize: String(checked.fileSize), verifiedSha256: checked.sha256 });
      upload.task = result.task; upload.intent = result.intent;
      if (upload.stopping) return;
      await this.files.publish(upload.task.transferId, result.intent.objectId);
      if (upload.stopping) return;
      upload.task = await this.db.call('tasks.commitUpload', { ...upload.actor, objectId: result.intent.objectId,
        verifiedSize: String(checked.fileSize), verifiedSha256: checked.sha256 });
      await this.notify(upload);
    } catch (error) { await this.fail(upload, codeOf(error), false); }
    finally { await this.release(upload); }
  }
  private async notify(upload: Upload): Promise<void> {
    if (!upload.peer.wire.signal.aborted && upload.peer.principal()?.userId === upload.actor.userId) {
      await upload.peer.wire.event(MessageType.TASK_EVENT, { task: upload.task }, { transferId: bytes(upload.task.transferId) }).catch(() => {});
    }
  }
  private async fail(upload: Upload, code: string, retire = true): Promise<void> {
    upload.terminalDecision ??= this.db.call('tasks.terminate', { transferId: upload.task.transferId, connectionId: upload.actor.connectionId,
      leaseEpoch: upload.actor.leaseEpoch, state: 'FAILED', error: transferError(code) });
    upload.stopping = true; upload.controller.abort();
    try { upload.task = await upload.terminalDecision; await this.notify(upload); }
    catch (error) {
      // No durable decision: preserve files for recovery, but stop consuming memory/credit now.
      this.log('TRANSFER_TERMINATION_FAILED', codeOf(error)); upload.peer.wire.close('TRANSFER_UNAVAILABLE');
    } finally { if (retire) await this.retire(upload); }
  }
  private retire(upload: Upload): Promise<void> {
    upload.retiring ??= (async () => {
      await upload.writer.abort();
      await upload.publishing;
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
      if (terminal(upload.task)) await this.cleanup(upload.task, upload.intent);
    }
    catch (error) { this.log('TRANSFER_CLEANUP_FAILED', codeOf(error)); }
    finally {
      if (upload.task.state !== 'COMPLETED' && !upload.peer.wire.signal.aborted) {
        if (this.retired.size >= 64) this.retired.delete(this.retired.keys().next().value!);
        this.retired.set(upload.task.transferId, { connectionId: upload.actor.connectionId, userId: upload.actor.userId,
          leaseEpoch: upload.actor.leaseEpoch, offset: upload.drainingOffset ?? upload.writer.snapshot().acceptedOffset,
          limit: upload.limit, expiresAt: performance.now() + 60_000 });
      }
      upload.peer.wire.signal.removeEventListener('abort', upload.disconnect);
      this.credit.remove(upload.task.transferId); this.uploads.delete(upload.task.transferId);
    }
  }
  private async cleanup(task: TaskSnapshot, intent: UploadCommitIntent | null): Promise<void> {
    if (task.direction === 'upload') {
      if (task.state !== 'COMPLETED' && intent) await this.files.removeObject(intent.objectId);
      await this.files.removeStaging(task.transferId);
    }
    await this.db.call('tasks.cleanupComplete', { transferId: task.transferId });
  }

  private async recover(): Promise<void> {
    let cursor: string | undefined;
    do {
      const page = await this.db.call('tasks.recovery', { ...(cursor ? { cursor } : {}), limit: 20 });
      for (const record of page.tasks) await this.recoverTask(record);
      cursor = page.nextCursor ?? undefined;
    } while (cursor);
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
        try { await staged.sync(); } catch (error) { await staged.close(); throw error; }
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
        const task = await this.db.call('tasks.get', { userId: upload.actor.userId, expectedAuthVersion: upload.actor.expectedAuthVersion, transferId: upload.task.transferId })
          .catch(() => null);
        if (!task || terminal(task)) { await this.fail(upload, task?.error?.code ?? 'AUTH_REQUIRED'); continue; }
        if (!upload.publishing && performance.now() - upload.lastProgressAt > 120_000) await this.fail(upload, 'TRANSFER_TIMEOUT');
      }
    } finally { this.checking = false; }
  }
  close(): Promise<void> {
    this.closePromise ??= (async () => {
      this.closing = true; if (this.timer) clearInterval(this.timer);
      await this.maintenance;
      await Promise.allSettled([...this.pending]);
      await Promise.allSettled([...this.uploads.values()].map(upload => this.fail(upload, 'SERVER_SHUTDOWN')));
      await this.hashes.close();
    })();
    return this.closePromise;
  }
}
