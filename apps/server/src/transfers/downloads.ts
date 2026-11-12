import { createHash, randomUUID, type Hash } from 'node:crypto';
import type { BigIntStats } from 'node:fs';
import type { FileHandle } from 'node:fs/promises';
import { DatabaseClient } from '../db/client.js';
import { DatabaseError, type TaskActor, type TaskLeaseActor } from '../db/types.js';
import { CreditLedger } from '../../../../packages/domain/src/credits.js';
import { LIMITS } from '../../../../packages/domain/src/limits.js';
import { MessageType, ProtocolError, EMPTY_SHA256, createSuccessMetadata, validateG2Event, validateG2Response,
  type DownloadBeginRequestMetadata, type DownloadTaskSnapshot, type Frame, type ReceiptProof, type TaskSnapshot } from '../../../../packages/protocol/src/index.js';
import { HashPool } from '../../../../packages/storage/src/hash-pool.js';
import { ServerFiles, type FileIdentity } from '../../../../packages/storage/src/server-files.js';
import { bytes, codeOf, idOf, leaseKey, terminal, transferError, type TransferPeer } from './common.js';

interface Point { hash: string; written: Promise<void> }
interface Download {
  peer: TransferPeer; actor: TaskLeaseActor; task: DownloadTaskSnapshot; controller: AbortController;
  readonly creditId: string;
  file: FileHandle | null; identity: FileIdentity | null; hash: Hash; points: Map<number, Point>;
  sent: number; durable: number; seenDurable: number; seenHash: string; limit: number; windowSeen: boolean;
  permitted: boolean; responseReady: boolean; announced: boolean; stopping: boolean; admitted: boolean; detached: boolean; finishSent: boolean; lastProgressAt: number;
  lane: Promise<void>; preparing: Promise<void> | null; pumping: Promise<void> | null; retiring: Promise<void> | null;
  decision: Promise<void> | null; disconnect(): void;
}
interface Retired { actor: TaskLeaseActor; sent: number; seenDurable: number; seenHash: string; limit: number; size: number;
  points: Map<number, Point>; expiresAt: number }
export interface DownloadCoordinatorOptions {
  database: DatabaseClient; files: ServerFiles; hashes: HashPool; credit: CreditLedger;
  log?(event: string, code: string): void;
}
function downloadTask(task: TaskSnapshot): DownloadTaskSnapshot {
  if (task.direction !== 'download') throw new DatabaseError('BAD_STATE');
  return task;
}
function checkIdentity(stat: BigIntStats, identity: FileIdentity): void {
  if (!stat.isFile() || String(stat.dev) !== identity.dev || String(stat.ino) !== identity.ino || Number(stat.size) !== identity.size
    || String(stat.mtimeNs) !== identity.mtimeNs || String(stat.ctimeNs) !== identity.ctimeNs) throw new DatabaseError('STORAGE_CHANGED');
}

/** Owns download read buffers and checkpoints; DB transactions decide all terminal races. */
export class DownloadCoordinator {
  private readonly downloads = new Map<string, Download>();
  private readonly retired = new Map<string, Retired>();
  private readonly pending = new Set<Promise<void>>();
  private readonly db: DatabaseClient;
  private readonly files: ServerFiles;
  private readonly hashes: HashPool;
  private readonly credit: CreditLedger;
  private readonly log: (event: string, code: string) => void;
  private readonly chunkBytes: number;
  private closing = false;
  private checking = false;
  private closePromise: Promise<void> | null = null;
  constructor(options: DownloadCoordinatorOptions) {
    this.db = options.database; this.files = options.files; this.hashes = options.hashes;
    this.chunkBytes = Math.min(64 * 1024, this.db.resources.maxPayloadBytes);
    this.credit = options.credit; this.log = options.log ?? (() => {});
  }
  owns(transferId: string): boolean {
    return this.downloads.has(transferId) || [...this.retired.values()].some(value => value.actor.transferId === transferId);
  }
  stats() { return { downloads: this.downloads.size, pending: this.pending.size }; }
  private track(job: Promise<void>): Promise<void> {
    this.pending.add(job); void job.finally(() => this.pending.delete(job)).catch(() => {}); return job;
  }
  private actor(peer: TransferPeer): TaskActor {
    const principal = peer.principal();
    if (!principal || peer.wire.signal.aborted || this.closing) throw new DatabaseError('AUTH_REQUIRED');
    return { userId: principal.userId, expectedAuthVersion: principal.authVersion, connectionId: peer.connectionId };
  }
  private catalogActor(value: TaskActor) { return { userId: value.userId, expectedAuthVersion: value.expectedAuthVersion }; }
  private owned(actor: TaskLeaseActor, peer: TransferPeer, epoch: string): void {
    const current = this.actor(peer);
    if (current.userId !== actor.userId || current.expectedAuthVersion !== actor.expectedAuthVersion
      || current.connectionId !== actor.connectionId || epoch !== actor.leaseEpoch) throw new ProtocolError('BAD_FRAME', 'Foreign or stale download lease');
  }
  private enqueue<T>(value: Download, operation: () => Promise<T>): Promise<T> {
    const result = value.lane.then(operation); value.lane = result.then(() => {}, () => {}); return result;
  }
  begin(peer: TransferPeer, frame: Frame, metadata: DownloadBeginRequestMetadata): Promise<void> {
    return this.track(this.beginOnce(peer, frame, metadata));
  }
  private async beginOnce(peer: TransferPeer, frame: Frame, metadata: DownloadBeginRequestMetadata): Promise<void> {
    const actor = this.actor(peer);
    const result = await this.db.call('tasks.beginDownload', { ...actor, ...metadata });
    const task = downloadTask(result.task);
    if (!result.created) {
      const value = this.downloads.get(task.transferId);
      const response = peer.wire.respond(frame, { ...createSuccessMetadata(), task, lease: result.lease }, { transferId: bytes(task.transferId) });
      if (value && result.lease && !value.stopping && actor.connectionId === value.actor.connectionId) {
        // Accept WINDOW as soon as the response is enqueued, including delayed write callbacks.
        // The pump still waits for that response write before emitting any DATA.
        value.permitted = true;
        await response; value.responseReady = true; this.kick(value);
      } else await response;
      return;
    }
    const value: Download = { peer, actor: { ...actor, transferId: task.transferId, leaseEpoch: '0' }, task, creditId: randomUUID(),
      controller: new AbortController(), file: null, identity: null, hash: createHash('sha256'), points: new Map(),
      sent: 0, durable: 0, seenDurable: 0, seenHash: EMPTY_SHA256, limit: 0, windowSeen: false,
      permitted: false, responseReady: false, announced: false, stopping: false, admitted: false, detached: false, finishSent: false, lastProgressAt: performance.now(),
      lane: Promise.resolve(), preparing: null, pumping: null, retiring: null, decision: null,
      disconnect: () => { void this.stop(value, 'CONNECTION_CLOSED', true).catch(error => this.log('DOWNLOAD_STOP_FAILED', codeOf(error))); } };
    this.downloads.set(task.transferId, value); peer.wire.signal.addEventListener('abort', value.disconnect, { once: true });
    try {
      this.actor(peer); this.credit.admit(value.creditId, actor.connectionId, actor.userId); value.admitted = true;
      // Register PREPARING before starting any work that could emit a task event.
      const response = peer.wire.respond(frame, { ...createSuccessMetadata(), task, lease: null }, { transferId: bytes(task.transferId) });
      value.announced = true; await response;
      if (value.stopping) return;
      value.preparing = this.track(this.prepare(value));
    } catch (error) { await this.stop(value, codeOf(error)); if (!value.announced) throw error; }
  }
  private async prepare(value: Download): Promise<void> {
    try {
      const checked = await this.hashes.hash(await this.files.openObject(value.task.file.objectId),
        { mode: 'full', expectedSize: Number(value.task.size) }, { signal: value.controller.signal });
      if (checked.sha256 !== value.task.sha256) throw new DatabaseError('HASH_MISMATCH');
      if (value.stopping) return;
      value.file = await this.files.openObject(value.task.file.objectId); value.identity = checked.identity;
      checkIdentity(await value.file.stat({ bigint: true }), checked.identity);
      await this.enqueue(value, async () => {
        if (value.stopping) return;
        this.actor(value.peer);
        const ready = await this.db.call('tasks.ready', { ...this.catalogActor(value.actor), connectionId: value.actor.connectionId, transferId: value.task.transferId });
        value.task = downloadTask(ready.task); value.actor.leaseEpoch = ready.lease.leaseEpoch;
        if (!value.stopping) value.task = downloadTask(await this.db.call('tasks.start', value.actor));
      });
      if (!value.stopping) await this.notify(value);
    } catch (error) { await this.stop(value, codeOf(error)); }
  }

  /** Validation/seenDurable advance cannot yield: the next WINDOW may arrive before SQLite commits. */
  event(peer: TransferPeer, frame: Frame): Promise<void> {
    const message = validateG2Event(frame, 'client');
    if (message.type !== MessageType.WINDOW && message.type !== MessageType.CHECKPOINT) throw new ProtocolError('BAD_FRAME', 'Unexpected download event');
    const value = this.downloads.get(idOf(frame));
    if (!value || value.actor.connectionId !== peer.connectionId || value.actor.leaseEpoch !== message.metadata.leaseEpoch) return this.retiredEvent(peer, frame);
    this.owned(value.actor, peer, message.metadata.leaseEpoch);
    if (!value.permitted) throw new ProtocolError('BAD_FRAME', 'Download lease has not been returned');
    if (message.type === MessageType.WINDOW) {
      const limit = Number(message.metadata.sendLimit);
      if (!Number.isSafeInteger(limit) || limit < value.limit || limit > Number(value.task.size)
        || limit > value.seenDurable + LIMITS.taskWindowBytes) throw new ProtocolError('BAD_FRAME', 'Invalid download window');
      value.limit = limit; value.windowSeen = true;
      if (!value.stopping) this.kick(value);
      return Promise.resolve();
    }
    const offset = Number(frame.header.offset), hash = message.metadata.durablePrefixSha256;
    if (offset === value.seenDurable && hash === value.seenHash) return Promise.resolve();
    const point = value.points.get(offset);
    if (!Number.isSafeInteger(offset) || offset <= value.seenDurable || offset > value.sent || !point || point.hash !== hash) {
      throw new ProtocolError('BAD_FRAME', 'Invalid download checkpoint');
    }
    value.seenDurable = offset; value.seenHash = hash;
    for (const key of value.points.keys()) if (key <= offset) value.points.delete(key);
    if (value.stopping) return Promise.resolve();
    const job = this.enqueue(value, async () => {
      await point.written;
      if (value.stopping || terminal(value.task)) return;
      value.task = downloadTask(await this.db.call('tasks.checkpoint', { ...value.actor, durableOffset: String(offset), durablePrefixSha256: hash }));
      if (value.admitted) this.credit.release(value.creditId, offset - value.durable);
      value.durable = offset; value.lastProgressAt = performance.now();
      this.releaseAcknowledged(value);
    }).then(() => { this.kickAll(); }, error => this.stop(value, codeOf(error)));
    return this.track(job);
  }
  private retiredEvent(peer: TransferPeer, frame: Frame): Promise<void> {
    const message = validateG2Event(frame, 'client');
    if (message.type !== MessageType.WINDOW && message.type !== MessageType.CHECKPOINT) throw new ProtocolError('BAD_FRAME', 'Unexpected download event');
    const old = this.retired.get(leaseKey(idOf(frame), peer.connectionId, message.metadata.leaseEpoch));
    if (!old || old.expiresAt < performance.now()) {
      throw new ProtocolError('BAD_FRAME', 'Unknown download lease');
    }
    this.owned(old.actor, peer, message.metadata.leaseEpoch);
    if (message.type === MessageType.CHECKPOINT) {
      const offset = Number(frame.header.offset), hash = message.metadata.durablePrefixSha256;
      if (offset < old.seenDurable || offset > old.sent
        || ((offset !== old.seenDurable || hash !== old.seenHash) && old.points.get(offset)?.hash !== hash)) throw new ProtocolError('BAD_FRAME', 'Invalid retired checkpoint');
      old.seenDurable = offset; old.seenHash = hash;
      for (const key of old.points.keys()) if (key <= offset) old.points.delete(key);
    } else {
      const limit = Number(message.metadata.sendLimit);
      if (limit < old.limit || limit > Math.min(old.size, old.seenDurable + LIMITS.taskWindowBytes)) throw new ProtocolError('BAD_FRAME', 'Invalid retired window');
      old.limit = limit;
    }
    return Promise.resolve();
  }
  private kickAll(): void { for (const value of this.downloads.values()) this.kick(value); }
  private kick(value: Download): void {
    if (this.downloads.get(value.task.transferId) !== value || value.pumping || value.stopping
      || !value.responseReady || !value.windowSeen || value.task.state !== 'TRANSFERRING') return;
    value.pumping = this.track(this.pump(value).finally(() => {
      value.pumping = null;
      if (value.stopping || value.task.state === 'AWAITING_RECEIPT') this.retire(value);
      else if (this.downloads.get(value.task.transferId) === value && value.sent < Number(value.task.size)
        && value.sent + Math.min(this.chunkBytes, Number(value.task.size) - value.sent) <= value.limit
        && value.admitted && this.credit.available(value.creditId) >= Math.min(this.chunkBytes, Number(value.task.size) - value.sent)) this.kick(value);
    }));
  }
  private async current(value: Download): Promise<void> {
    this.owned(value.actor, value.peer, value.actor.leaseEpoch);
    const actor = this.catalogActor(value.actor);
    const task = downloadTask(await this.db.call('tasks.get', { ...actor, transferId: value.task.transferId }));
    if (terminal(task)) throw new DatabaseError(task.error?.code ?? 'BAD_STATE');
    if (task.expiresAtMs !== null && task.expiresAtMs <= Date.now()) throw new DatabaseError('TASK_EXPIRED');
    await this.db.call('catalog.authorize', { ...actor, resourceKind: 'file', resourceId: value.task.file.fileId, action: 'READ' });
  }
  private async pump(value: Download): Promise<void> {
    try {
      while (!value.stopping && value.sent < Number(value.task.size)) {
        const count = Math.min(this.chunkBytes, Number(value.task.size) - value.sent);
        if (value.sent + count > value.limit || !value.admitted || !this.credit.reserve(value.creditId, count)) return;
        // Recheck on every chunk, bounding post-revocation reads to at most 64 KiB.
        await this.current(value);
        if (value.stopping) return;
        const buffer = Buffer.allocUnsafe(count);
        try {
          let read = 0;
          while (read < count) {
            const result = await value.file!.read(buffer, read, count - read, value.sent + read);
            if (!result.bytesRead) throw new DatabaseError('SIZE_MISMATCH');
            read += result.bytesRead;
          }
          if (value.stopping) return;
          const offset = value.sent; value.hash.update(buffer); value.sent += count;
          const point: Point = { hash: value.hash.copy().digest('hex'), written: Promise.resolve() };
          value.points.set(value.sent, point);
          point.written = value.peer.wire.event(MessageType.DATA, { leaseEpoch: value.actor.leaseEpoch },
            { transferId: bytes(value.task.transferId), offset: BigInt(offset), payload: buffer });
          await point.written; value.lastProgressAt = performance.now();
        } finally { buffer.fill(0); }
      }
      if (!value.stopping && value.sent === Number(value.task.size)) await this.finish(value);
    } catch (error) { await this.stop(value, codeOf(error), value.peer.wire.signal.aborted); }
  }
  private async finish(value: Download): Promise<void> {
    if (value.finishSent || value.stopping) return;
    await this.current(value);
    if (value.hash.copy().digest('hex') !== value.task.sha256) throw new DatabaseError('HASH_MISMATCH');
    checkIdentity(await value.file!.stat({ bigint: true }), value.identity!);
    const path = await this.files.openObject(value.task.file.objectId);
    try { checkIdentity(await path.stat({ bigint: true }), value.identity!); } finally { await path.close(); }
    await this.enqueue(value, async () => {
      if (!value.stopping) value.task = downloadTask(await this.db.call('tasks.awaitingReceipt', value.actor));
    });
    if (value.stopping) return;
    value.finishSent = true;
    // No DATA write remains. Keep unacknowledged credit until a durable checkpoint or receipt.
    await value.file!.close(); value.file = null;
    this.releaseAcknowledged(value);
    try {
      const response = validateG2Response(await value.peer.wire.request(MessageType.FINISH,
        { leaseEpoch: value.actor.leaseEpoch, size: value.task.size, sha256: value.task.sha256,
          objectId: value.task.file.objectId, version: value.task.file.version }, { transferId: bytes(value.task.transferId) }), 'client');
      if (response.type === MessageType.ERROR) throw new DatabaseError(response.metadata.code);
      if (response.type !== MessageType.FINISH || !('state' in response.metadata) || response.metadata.leaseEpoch !== value.actor.leaseEpoch) throw new ProtocolError('BAD_FRAME', 'Invalid download finish acknowledgement');
      if (response.metadata.state === 'LOCAL_COMMITTED') await this.complete(value.peer, value.task.transferId, response.metadata.receipt);
    } catch (error) {
      if (value.peer.wire.signal.aborted || codeOf(error) === 'REQUEST_TIMEOUT') return; // Durable receipt can arrive on a later connection.
      if (error instanceof ProtocolError && this.downloads.get(value.task.transferId) === value) value.peer.wire.close('BAD_FRAME');
      throw error;
    }
  }
  receipt(peer: TransferPeer, frame: Frame, proof: ReceiptProof): Promise<void> {
    return this.track((async () => {
      const task = await this.complete(peer, idOf(frame), proof);
      this.actor(peer); await peer.wire.respond(frame, { ...createSuccessMetadata(), task });
    })());
  }
  private async complete(peer: TransferPeer, transferId: string, proof: ReceiptProof): Promise<DownloadTaskSnapshot> {
    const actor = this.catalogActor(this.actor(peer)), value = this.downloads.get(transferId);
    const operation = async () => downloadTask(await this.db.call('tasks.receipt', { ...actor, transferId, receipt: proof }));
    const task = value ? await this.enqueue(value, operation) : await operation();
    if (value) { value.task = task; value.stopping = true; value.controller.abort(); await this.notify(value); this.retire(value); }
    return task;
  }
  async cancel(peer: TransferPeer, task: TaskSnapshot): Promise<void> {
    const value = this.downloads.get(task.transferId);
    if (!value) return;
    if (peer.principal()?.userId !== value.actor.userId) throw new DatabaseError('RESOURCE_NOT_FOUND');
    value.task = downloadTask(task); value.stopping = true; value.controller.abort(); this.retire(value);
  }
  private stop(value: Download, code: string, preserveAwaiting = false): Promise<void> {
    value.stopping = true; value.controller.abort();
    value.decision ??= this.enqueue(value, async () => {
      if (preserveAwaiting && value.task.state === 'AWAITING_RECEIPT') return;
      value.task = downloadTask(await this.db.call('tasks.terminate', { transferId: value.task.transferId,
        connectionId: value.actor.connectionId, leaseEpoch: value.actor.leaseEpoch, state: 'FAILED', error: transferError(code) }));
      await this.notify(value);
    }).catch(error => {
      this.log('DOWNLOAD_STOP_FAILED', codeOf(error));
      if (this.downloads.get(value.task.transferId) === value) value.peer.wire.close('TRANSFER_UNAVAILABLE');
    });
    this.retire(value); return value.decision;
  }
  private async notify(value: Download): Promise<void> {
    if (this.downloads.get(value.task.transferId) === value && value.announced
      && !value.peer.wire.signal.aborted && value.peer.principal()?.userId === value.actor.userId) {
      await value.peer.wire.event(MessageType.TASK_EVENT, { task: value.task }, { transferId: bytes(value.task.transferId) }).catch(() => {});
    }
  }
  private releaseAcknowledged(value: Download): void {
    if (value.admitted && value.task.state === 'AWAITING_RECEIPT' && value.durable === Number(value.task.size)) {
      this.credit.remove(value.creditId); value.admitted = false;
    }
  }
  private retire(value: Download): void {
    if (value.retiring || value.detached) return;
    value.retiring = this.track((async () => {
      await Promise.allSettled([value.preparing, value.pumping]); await value.lane;
      // Disk close failures are observable, but cannot strand a drained task's memory budget.
      try { await value.file?.close(); }
      catch (error) { this.log('DOWNLOAD_CLEANUP_FAILED', codeOf(error)); }
      finally { value.file = null; }
      if (value.admitted && (value.stopping || terminal(value.task))) { this.credit.remove(value.creditId); value.admitted = false; }
      else this.releaseAcknowledged(value);
      if (value.stopping || terminal(value.task)) {
        if (!value.peer.wire.signal.aborted && value.permitted) {
          if (this.retired.size >= 64) this.retired.delete(this.retired.keys().next().value!);
          this.retired.set(leaseKey(value.task.transferId, value.actor.connectionId, value.actor.leaseEpoch), {
            actor: { ...value.actor }, sent: value.sent, seenDurable: value.seenDurable,
            seenHash: value.seenHash, limit: value.limit, size: Number(value.task.size), points: value.points, expiresAt: performance.now() + 30_000 });
        }
        value.peer.wire.signal.removeEventListener('abort', value.disconnect);
        if (this.downloads.get(value.task.transferId) === value) this.downloads.delete(value.task.transferId);
        // A late retire must not recreate the old lease or roll back its drained ACKs.
        // AWAITING_RECEIPT keeps this false until the final receipt/abort detaches it.
        value.detached = true;
      }
    })().catch(error => this.log('DOWNLOAD_CLEANUP_FAILED', codeOf(error))).finally(() => {
      value.retiring = null;
      // A receipt/abort may arrive after the cleanup body finished but before this finally.
      if (value.stopping && this.downloads.get(value.task.transferId) === value) this.retire(value);
    }));
  }
  async check(): Promise<void> {
    if (this.checking || this.closing) return;
    this.checking = true;
    try {
      for (const [id, old] of this.retired) if (old.expiresAt < performance.now()) this.retired.delete(id);
      for (const value of this.downloads.values()) {
        if (value.stopping) continue;
        try {
          await this.current(value);
          if (value.task.state !== 'AWAITING_RECEIPT' && performance.now() - value.lastProgressAt > 120_000) throw new DatabaseError('TRANSFER_TIMEOUT');
          this.kick(value);
        } catch (error) { await this.stop(value, codeOf(error), value.peer.wire.signal.aborted); }
      }
    } finally { this.checking = false; }
  }
  close(): Promise<void> {
    this.closePromise ??= (async () => {
      this.closing = true;
      await Promise.all([...this.downloads.values()].map(value => this.stop(value, 'SERVER_SHUTDOWN', true)));
      while (this.pending.size) await Promise.allSettled([...this.pending]);
      this.retired.clear();
    })();
    return this.closePromise;
  }
}
