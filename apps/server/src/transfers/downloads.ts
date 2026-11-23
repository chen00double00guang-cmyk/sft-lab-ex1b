import { createHash, randomUUID, type Hash } from 'node:crypto';
import type { BigIntStats } from 'node:fs';
import type { FileHandle } from 'node:fs/promises';
import { DatabaseClient } from '../db/client.js';
import { DatabaseError, type TaskActor, type TaskLeaseActor, type TaskResetCommitResult } from '../db/types.js';
import { CreditLedger } from '../../../../packages/domain/src/credits.js';
import { LIMITS } from '../../../../packages/domain/src/limits.js';
import { MessageType, ProtocolError, EMPTY_SHA256, createSuccessMetadata, validateG2Event, validateG2Response,
  type PauseRequestMetadata, type DownloadBeginRequestMetadata, type DownloadTaskSnapshot, type Frame, type ReceiptProof, type TaskSnapshot } from '../../../../packages/protocol/src/index.js';
import { HashPool } from '../../../../packages/storage/src/hash-pool.js';
import { ServerFiles, type FileIdentity, type StagingResetResult } from '../../../../packages/storage/src/server-files.js';
import { bytes, codeOf, disconnectCode, interruption, uncertain, idOf, leaseKey, terminal, transferError, type TransferPeer } from './common.js';
import type { TransferBandwidth } from './bandwidth.js';
import type { AccessBarriers } from '../access-barriers.js';

interface Point { hash: string; written: Promise<void> }
interface Download {
  peer: TransferPeer; actor: TaskLeaseActor; task: DownloadTaskSnapshot; controller: AbortController;
  readonly creditId: string; readonly resumable: boolean;
  bandwidthAttached: boolean;
  pausing: boolean; pauseReady: boolean; pauseDeadline: number | null;
  pausePromise: Promise<void> | null; confirmPoint: { offset: number; hash: string } | null; confirmPromise: Promise<void> | null;
  interrupting: Promise<void> | null; persistenceFailure: unknown; fileClose: Promise<void> | null;
  file: FileHandle | null; identity: FileIdentity | null; hash: Hash; points: Map<number, Point>;
  sent: number; durable: number; seenDurable: number; seenHash: string; limit: number; windowSeen: boolean;
  permitted: boolean; responseReady: boolean; announced: boolean; stopping: boolean; admitted: boolean; detached: boolean; finishSent: boolean; lastProgressAt: number;
  lane: Promise<void>; preparing: Promise<void> | null; pumping: Promise<void> | null; retiring: Promise<void> | null;
  finishExchange: Promise<void> | null;
  decision: Promise<void> | null; disconnect(): void;
  accessFenced: boolean;
  accessFenceCode: string | null;
}
interface Retired { actor: TaskLeaseActor; sent: number; seenDurable: number; seenHash: string; limit: number; size: number;
  points: Map<number, Point>; expiresAt: number }
export interface DownloadCoordinatorOptions {
  database: DatabaseClient; files: ServerFiles; hashes: HashPool; credit: CreditLedger;
  enableResume?: boolean; log?(event: string, code: string): void;
  bandwidth?: TransferBandwidth;
  checkpointObserved?(durationMs: number): void;
  access?: AccessBarriers;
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
  private readonly beginnings = new Map<Promise<void>, string>();
  private drainPromise: Promise<void> | null = null;
  private readonly db: DatabaseClient;
  private readonly files: ServerFiles;
  private readonly hashes: HashPool;
  private readonly credit: CreditLedger;
  private readonly log: (event: string, code: string) => void;
  private readonly chunkBytes: number;
  private readonly enableResume: boolean;
  private readonly bandwidth: TransferBandwidth | undefined;
  private readonly checkpointObserved: ((durationMs: number) => void) | undefined;
  private readonly access: AccessBarriers | undefined;
  private closing = false;
  private checking = false;
  private closePromise: Promise<void> | null = null;
  constructor(options: DownloadCoordinatorOptions) {
    this.enableResume = options.enableResume === true; this.db = options.database; this.files = options.files; this.hashes = options.hashes;
    this.chunkBytes = Math.min(64 * 1024, this.db.resources.maxPayloadBytes);
    this.credit = options.credit; this.log = options.log ?? (() => {});
    this.bandwidth = options.bandwidth;
    this.checkpointObserved = options.checkpointObserved;
    this.access = options.access;
  }
  owns(transferId: string): boolean {
    return this.downloads.has(transferId) || [...this.retired.values()].some(value => value.actor.transferId === transferId);
  }
  stats() { return { downloads: this.downloads.size, pending: this.pending.size }; }
  usesFile(fileId:string){return [...this.beginnings.values()].includes(fileId)||[...this.downloads.values()].some(v=>v.task.file.fileId===fileId);}
  private track(job: Promise<void>): Promise<void> {
    this.pending.add(job); void job.finally(() => this.pending.delete(job)).catch(() => {}); return job;
  }
  private actor(peer: TransferPeer): TaskActor {
    const principal = peer.principal();
    if (!principal || peer.wire.signal.aborted || this.closing) throw new DatabaseError('AUTH_REQUIRED');
    return { userId: principal.userId, expectedAuthVersion: principal.authVersion, connectionId: peer.connectionId,
      ...(principal.authMethod === 'ed25519' ? { authKeyId: principal.keyId } : {}) };
  }
  private catalogActor(value: TaskActor) { return { userId: value.userId, expectedAuthVersion: value.expectedAuthVersion,
    ...(value.authKeyId ? { authKeyId: value.authKeyId } : {}) }; }
  private owned(actor: TaskLeaseActor, peer: TransferPeer, epoch: string): void {
    const current = this.actor(peer);
    if (current.userId !== actor.userId || current.expectedAuthVersion !== actor.expectedAuthVersion
      || current.connectionId !== actor.connectionId || epoch !== actor.leaseEpoch) throw new ProtocolError('BAD_FRAME', 'Foreign or stale download lease');
  }
  private enqueue<T>(value: Download, operation: () => Promise<T>): Promise<T> {
    const result = value.lane.then(operation); value.lane = result.then(() => {}, () => {}); return result;
  }
  begin(peer: TransferPeer, frame: Frame, metadata: DownloadBeginRequestMetadata): Promise<void> {
    const job = this.track(this.beginOnce(peer, frame, metadata));
    this.beginnings.set(job, metadata.fileId); void job.finally(() => this.beginnings.delete(job)).catch(() => {}); return job;
  }
  private async beginOnce(peer: TransferPeer, frame: Frame, metadata: DownloadBeginRequestMetadata): Promise<void> {
    const actor = this.actor(peer);
    this.access?.assertFile(metadata.fileId);
    const result = await this.db.call('tasks.beginDownload', { ...actor, ...metadata, resumable: this.enableResume && peer.resume === true },
      { beforeDispatch: () => this.access?.assertFile(metadata.fileId) });
    const task = downloadTask(result.task);
    if (!result.created) {
      if (!terminal(task)) this.access?.assertTask(actor.userId, task);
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
    const value = this.createDownload(peer, { ...actor, transferId: task.transferId, leaseEpoch: '0' }, task);
    this.downloads.set(task.transferId, value); peer.wire.signal.addEventListener('abort', value.disconnect, { once: true });
    try {
      this.actor(peer); this.access?.assertTask(actor.userId, task);
      this.credit.admit(value.creditId, actor.connectionId, actor.userId); value.admitted = true;
      // Register PREPARING before starting any work that could emit a task event.
      const response = peer.wire.respond(frame, { ...createSuccessMetadata(), task, lease: null }, { transferId: bytes(task.transferId) });
      value.announced = true; await response;
      if (value.stopping) return;
      value.preparing = this.track(this.prepare(value));
    } catch (error) { await this.stop(value, peer.wire.signal.aborted ? disconnectCode(peer) : this.closing ? 'SERVER_SHUTDOWN' : codeOf(error)); if (!value.announced) throw error; }
  }
  private createDownload(peer: TransferPeer, actor: TaskLeaseActor, task: DownloadTaskSnapshot, state?: StagingResetResult, creditId: string = randomUUID()): Download {
    const offset = state?.offset ?? 0;
    const value: Download = { peer, actor, task, creditId, resumable: this.enableResume && peer.resume === true, bandwidthAttached: false,
      pausing: false, pauseReady: false, pauseDeadline: null, pausePromise: null, confirmPoint: null, confirmPromise: null, interrupting: null, persistenceFailure: null, fileClose: null,
      controller: new AbortController(), file: state?.file ?? null, identity: state?.identity ?? null, hash: state?.hash.copy() ?? createHash('sha256'), points: new Map(),
      sent: offset, durable: offset, seenDurable: offset, seenHash: state?.sha256 ?? EMPTY_SHA256, limit: offset, windowSeen: false,
      permitted: false, responseReady: false, announced: false, stopping: false, admitted: false, detached: false, finishSent: false, lastProgressAt: performance.now(),
      lane: Promise.resolve(), preparing: null, pumping: null, retiring: null, finishExchange: null, decision: null, accessFenced: false, accessFenceCode: null,
      disconnect: () => { void this.stop(value, value.accessFenceCode ?? disconnectCode(peer), true).catch(error => this.log('DOWNLOAD_STOP_FAILED', codeOf(error))); } };
    if (this.bandwidth) { this.bandwidth.attach(creditId, actor.userId, 'download'); value.bandwidthAttached = true; }
    return value;
  }
  async handoff(actor: TaskActor, task: TaskSnapshot): Promise<void> {
    const value = this.downloads.get(task.transferId);
    if (!value) return;
    if (!value.resumable || value.actor.userId !== actor.userId || value.actor.expectedAuthVersion !== actor.expectedAuthVersion
      || value.actor.leaseEpoch !== task.leaseEpoch) throw new DatabaseError('STALE_LEASE');
    if (value.task.state === 'AWAITING_RECEIPT') throw new DatabaseError('BAD_STATE');
    this.interrupt(value, 'CONNECTION_CLOSED');
    await value.interrupting; await value.retiring;
  }
  resumeInstalled(peer: TransferPeer, result: TaskResetCommitResult): boolean {
    const value = this.downloads.get(result.task.transferId);
    return !!value && !value.detached && !value.stopping && value.actor.connectionId === peer.connectionId
      && value.actor.leaseEpoch === result.lease?.leaseEpoch;
  }
  async installResume(peer: TransferPeer, actor: TaskActor, result: TaskResetCommitResult, state: StagingResetResult, creditId: string): Promise<void> {
    this.actor(peer); this.access?.assertTask(actor.userId, result.task);
    if (!result.lease || this.downloads.has(result.task.transferId)) throw new DatabaseError('STALE_LEASE');
    const value = this.createDownload(peer, { ...actor, transferId: result.task.transferId, leaseEpoch: result.lease.leaseEpoch }, downloadTask(result.task), state, creditId);
    value.admitted = true;
    this.downloads.set(result.task.transferId, value); peer.wire.signal.addEventListener('abort', value.disconnect, { once: true });
    try {
      this.remember(value, await this.db.call('tasks.start', value.actor)); this.actor(peer); this.access?.assertTask(actor.userId, value.task);
    } catch (error) {
      await this.stop(value, peer.wire.signal.aborted ? disconnectCode(peer) : this.closing ? 'SERVER_SHUTDOWN' : codeOf(error));
      await value.interrupting; await value.retiring; throw error;
    }
  }
  async announceResume(peer: TransferPeer, result: TaskResetCommitResult, response: Promise<void>): Promise<void> {
    const value = this.downloads.get(result.task.transferId);
    if (!value || value.permitted || !this.resumeInstalled(peer, result)) { await response; return; }
    value.permitted = true; value.announced = true;
    await response;
    if (!value.stopping) { value.responseReady = true; this.kick(value); }
  }
  private async prepare(value: Download): Promise<void> {
    try {
      const checked = await this.hashes.hash(await this.files.openObject(value.task.file.objectId),
        { mode: 'full', expectedSize: Number(value.task.size) }, { signal: value.controller.signal });
      if (checked.sha256 !== value.task.sha256) throw new DatabaseError('HASH_MISMATCH');
      if (value.stopping || value.accessFenced) return;
      value.file = await this.files.openObject(value.task.file.objectId); value.identity = checked.identity;
      checkIdentity(await value.file.stat({ bigint: true }), checked.identity);
      await this.enqueue(value, async () => {
        if (value.stopping || value.accessFenced) return;
        this.actor(value.peer);
        this.access?.assertTask(value.actor.userId, value.task);
        const ready = await this.db.call('tasks.ready', { ...this.catalogActor(value.actor), connectionId: value.actor.connectionId, transferId: value.task.transferId });
        this.remember(value, ready.task); value.actor.leaseEpoch = ready.lease.leaseEpoch;
        if (!value.stopping) this.remember(value, await this.db.call('tasks.start', value.actor));
      });
      if (!value.stopping && !value.accessFenced) await this.notify(value);
    } catch (error) {
      if (!(value.stopping && codeOf(error) === 'HASH_ABORTED')) await this.stop(value, value.accessFenceCode ?? codeOf(error));
    }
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
      if (!value.stopping && !value.pausing) this.kick(value);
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
      if ((value.stopping && !value.pausing) || terminal(value.task)) return;
      const started = performance.now();
      try { this.remember(value, await this.db.call('tasks.checkpoint', { ...value.actor, durableOffset: String(offset), durablePrefixSha256: hash })); }
      finally { try { this.checkpointObserved?.(performance.now() - started); } catch { /* Metrics never alter persistence. */ } }
      if (value.admitted) this.credit.release(value.creditId, offset - value.durable);
      value.durable = offset; value.lastProgressAt = performance.now();
      this.releaseAcknowledged(value);
    }).then(() => { this.kickAll(); }, error => { value.persistenceFailure ??= error; return this.stop(value, codeOf(error)); });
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
  wake(): void { if (!this.closing) this.kickAll(); }
  scheduleFailed(id: string, error: unknown): void {
    const value = [...this.downloads.values()].find(value => value.creditId === id);
    if (value) void this.stop(value, codeOf(error)).catch(() => {});
  }
  private kick(value: Download): void {
    if (this.downloads.get(value.task.transferId) !== value || value.pumping || value.stopping || value.accessFenced || value.pausing
      || !value.responseReady || !value.windowSeen || value.task.state !== 'TRANSFERRING') return;
    if (this.bandwidth) {
      this.bandwidth.schedule(value.actor.userId, value.creditId, async () => this.pumpScheduled(value)); return;
    }
    value.pumping = this.track(this.pump(value).finally(() => {
      value.pumping = null;
      if ((value.stopping && !value.interrupting) || value.task.state === 'AWAITING_RECEIPT') this.retire(value);
      else if (!value.pausing && this.downloads.get(value.task.transferId) === value && value.admitted
        && (value.sent === Number(value.task.size) && value.durable === value.sent
          || value.sent < Number(value.task.size)
          && value.sent + Math.min(this.chunkBytes, Number(value.task.size) - value.sent) <= value.limit
          && this.credit.available(value.creditId) >= Math.min(this.chunkBytes, Number(value.task.size) - value.sent))) this.kick(value);
    }));
  }
  private async pumpScheduled(value: Download): Promise<number | null> {
    if (this.closing || value.pumping || value.stopping || value.accessFenced || value.pausing || this.downloads.get(value.task.transferId) !== value
      || !value.responseReady || !value.windowSeen || value.task.state !== 'TRANSFERRING' || !this.bandwidth!.allowed(value.actor.userId)) { this.bandwidth!.park(value.creditId); return null; }
    if (value.sent < Number(value.task.size)) {
      const count = Math.min(this.chunkBytes, Number(value.task.size) - value.sent);
      if (value.sent + count > value.limit || !value.admitted || this.credit.available(value.creditId) < count) { this.bandwidth!.park(value.creditId); return null; }
      if (!this.bandwidth!.take(value.creditId, count)) return this.bandwidth!.delay(value.creditId, count);
    }
    value.pumping = this.track(this.pump(value, true).finally(() => {
      value.pumping = null;
      if ((value.stopping && !value.interrupting) || value.task.state === 'AWAITING_RECEIPT') this.retire(value);
    }));
    await value.pumping;
    if (value.stopping || value.accessFenced || value.pausing || !value.admitted || value.task.state !== 'TRANSFERRING') return null;
    const count = Math.min(this.chunkBytes, Number(value.task.size) - value.sent);
    return count === 0 ? (value.durable === value.sent ? 0 : null)
      : value.sent + count <= value.limit && this.credit.available(value.creditId) >= count ? 0 : null;
  }
  private async current(value: Download): Promise<void> {
    this.owned(value.actor, value.peer, value.actor.leaseEpoch);
    const actor = this.catalogActor(value.actor);
    const task = downloadTask(await this.db.call('tasks.get', { ...actor, transferId: value.task.transferId }));
    if (terminal(task)) { this.remember(value, task); throw new DatabaseError('TERMINAL'); }
    if (task.expiresAtMs !== null && task.expiresAtMs <= Date.now()) throw new DatabaseError('TASK_EXPIRED');
    await this.db.call('catalog.authorize', { userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion,
      resourceKind: 'file', resourceId: value.task.file.fileId, action: 'READ' });
    this.runtimeAccess(value);
  }
  private runtimeAccess(value: Download): void {
    if (value.accessFenced) throw new DatabaseError(value.accessFenceCode ?? 'ACCESS_DENIED');
    this.owned(value.actor, value.peer, value.actor.leaseEpoch);
    this.access?.assertTask(value.actor.userId, value.task);
    if (value.task.expiresAtMs !== null && value.task.expiresAtMs <= Date.now()) throw new DatabaseError('TASK_EXPIRED');
  }
  private async pump(value: Download, oneChunk = false): Promise<void> {
    try {
      while (!value.stopping && !value.accessFenced && !value.pausing && value.sent < Number(value.task.size)) {
        const count = Math.min(this.chunkBytes, Number(value.task.size) - value.sent);
        if (value.sent + count > value.limit || !value.admitted || !this.credit.reserve(value.creditId, count)) return;
        // Production uses synchronous policy/identity checks for DATA. Durable
        // authorization is checked at prepare/finalization and the bounded scan.
        if (this.access) this.runtimeAccess(value); else await this.current(value);
        if (value.stopping || value.accessFenced || value.pausing) return;
        const buffer = Buffer.allocUnsafe(count);
        try {
          let read = 0;
          while (read < count) {
            const result = await value.file!.read(buffer, read, count - read, value.sent + read);
            if (!result.bytesRead) throw new DatabaseError('SIZE_MISMATCH');
            read += result.bytesRead;
          }
          if (value.stopping || value.accessFenced || value.pausing) return;
          const offset = value.sent; value.hash.update(buffer); value.sent += count;
          const point: Point = { hash: value.hash.copy().digest('hex'), written: Promise.resolve() };
          value.points.set(value.sent, point);
          point.written = value.peer.wire.event(MessageType.DATA, { leaseEpoch: value.actor.leaseEpoch },
            { transferId: bytes(value.task.transferId), offset: BigInt(offset), payload: buffer });
          await point.written; this.bandwidth?.sent(value.creditId, count); value.lastProgressAt = performance.now();
        } finally { buffer.fill(0); }
        if (oneChunk) break;
      }
      if (!value.stopping && !value.accessFenced && !value.pausing && value.sent === Number(value.task.size)) await this.finish(value);
    } catch (error) { await this.stop(value, codeOf(error), value.peer.wire.signal.aborted); }
  }
  private async finish(value: Download): Promise<void> {
    // P1 must remain recoverable until the client has persisted every byte.
    // A successful socket write alone cannot establish AWAITING_RECEIPT.
    if (value.finishSent || value.stopping || value.accessFenced || value.pausing || value.resumable && value.durable !== Number(value.task.size)) return;
    await this.current(value);
    if (value.hash.copy().digest('hex') !== value.task.sha256) throw new DatabaseError('HASH_MISMATCH');
    checkIdentity(await value.file!.stat({ bigint: true }), value.identity!);
    const path = await this.files.openObject(value.task.file.objectId);
    try { checkIdentity(await path.stat({ bigint: true }), value.identity!); } finally { await this.files.closeOwned(path); }
    await this.enqueue(value, async () => {
      if (!value.stopping && !value.accessFenced && !value.pausing) this.remember(value, await this.db.call('tasks.awaitingReceipt', value.actor,
        { beforeDispatch: () => this.runtimeAccess(value) }));
    });
    if (value.stopping || value.accessFenced || value.task.state !== 'AWAITING_RECEIPT') return;
    value.finishSent = true;
    // No DATA write remains. Keep unacknowledged credit until a durable checkpoint or receipt.
    await this.closeFile(value);
    this.releaseAcknowledged(value);
    // The data/local-file barrier ends here. A remote FINISH response may wait
    // for seconds and must not keep the pump (or a future pause barrier) alive.
    value.finishExchange = this.track(this.exchangeFinish(value).finally(() => { value.finishExchange = null; }));
  }
  private async exchangeFinish(value: Download): Promise<void> {
    const leaseEpoch = value.actor.leaseEpoch;
    try {
      const response = validateG2Response(await value.peer.wire.request(MessageType.FINISH,
        { leaseEpoch, size: value.task.size, sha256: value.task.sha256,
          objectId: value.task.file.objectId, version: value.task.file.version }, { transferId: bytes(value.task.transferId) }), 'client');
      if (response.type === MessageType.ERROR) throw new DatabaseError(response.metadata.code);
      if (response.type !== MessageType.FINISH || !('state' in response.metadata) || response.metadata.leaseEpoch !== leaseEpoch) throw new ProtocolError('BAD_FRAME', 'Invalid download finish acknowledgement');
      if (response.metadata.state === 'LOCAL_COMMITTED') {
        if (this.downloads.get(value.task.transferId) !== value || value.detached || value.actor.leaseEpoch !== leaseEpoch) return;
        await this.complete(value.peer, value.task.transferId, response.metadata.receipt, { value, leaseEpoch });
      }
    } catch (error) {
      if (value.peer.wire.signal.aborted || codeOf(error) === 'REQUEST_TIMEOUT') return; // Durable receipt can arrive on a later connection.
      if (codeOf(error) === 'STALE_LEASE'
        && (this.downloads.get(value.task.transferId) !== value || value.detached || value.actor.leaseEpoch !== leaseEpoch)) return;
      if (error instanceof ProtocolError && this.downloads.get(value.task.transferId) === value) value.peer.wire.close('BAD_FRAME');
      // This exchange is independent of the pump. stop returns its DB decision;
      // it schedules retirement without waiting on this network operation.
      await this.stop(value, codeOf(error), value.peer.wire.signal.aborted);
    }
  }
  private remember(value: Download, task: TaskSnapshot): void {
    if (BigInt(task.taskRevision) >= BigInt(value.task.taskRevision)) value.task = downloadTask(task);
  }
  async pause(peer: TransferPeer, frame: Frame, metadata: PauseRequestMetadata): Promise<void> {
    const actor = this.actor(peer), transferId = idOf(frame), value = this.downloads.get(transferId);
    if (!this.enableResume || peer.resume !== true) throw new DatabaseError('UNSUPPORTED_OPERATION');
    if (!value) {
      const task = await this.db.call('tasks.get', { ...this.catalogActor(actor), transferId });
      if (task.direction !== 'download' || task.leaseEpoch !== metadata.leaseEpoch) throw new DatabaseError('STALE_LEASE');
      if (task.state !== 'PAUSED' && !terminal(task)) throw new DatabaseError('BAD_STATE');
      if (metadata.phase === 'confirm' && !terminal(task) && (metadata.durableOffset !== task.durableOffset
        || metadata.durablePrefixSha256 !== task.durablePrefixSha256)) throw new DatabaseError('HASH_MISMATCH');
      await peer.wire.respond(frame, { ...createSuccessMetadata(), task }); return;
    }
    this.owned(value.actor, peer, metadata.leaseEpoch);
    if (!value.resumable) throw new DatabaseError('RESUME_DISABLED');
    if (value.stopping || value.task.state === 'AWAITING_RECEIPT') throw new DatabaseError('BAD_STATE');
    if (metadata.phase === 'request') {
      if (!value.pausePromise) {
        value.pausing = true; value.pauseDeadline = performance.now() + 120_000; this.bandwidth?.park(value.creditId);
        const begun = this.enqueue(value, async () => { this.remember(value, await this.db.call('tasks.pauseBegin', value.actor)); });
        value.pausePromise = (async () => {
          await begun;
          await value.pumping;
          await this.closeFile(value);
          value.pauseReady = true;
        })().catch(error => { value.persistenceFailure ??= error; throw error; });
      }
      try { await value.pausePromise; } catch (error) { await this.pauseFailed(value, error); throw error; }
    } else {
      if (!value.pauseReady || !value.pausing) throw new DatabaseError('BAD_STATE');
      const offset = Number(metadata.durableOffset), hash = metadata.durablePrefixSha256;
      if (!Number.isSafeInteger(offset) || offset < value.seenDurable || offset > value.sent
        || (offset === value.seenDurable ? hash !== value.seenHash : value.points.get(offset)?.hash !== hash)) throw new DatabaseError('HASH_MISMATCH');
      if (value.confirmPoint && (offset !== value.confirmPoint.offset || hash !== value.confirmPoint.hash)) throw new DatabaseError('BAD_STATE');
      if (!value.confirmPromise) {
        value.confirmPoint = { offset, hash };
        value.confirmPromise = this.enqueue(value, async () => {
          this.remember(value, await this.db.call('tasks.checkpoint', { ...value.actor, durableOffset: String(offset), durablePrefixSha256: hash }));
          this.remember(value, await this.db.call('tasks.suspend', { ...value.actor, state: value.interrupting ? 'INTERRUPTED' : 'PAUSED' }));
        }).catch(error => { value.persistenceFailure ??= error; throw error; });
      }
      try { await value.confirmPromise; } catch (error) { await this.pauseFailed(value, error); throw error; }
      value.stopping = true; this.retire(value); await value.retiring;
    }
    const task = await this.db.call('tasks.get', { ...this.catalogActor(actor), transferId });
    if (task.state === 'AWAITING_RECEIPT') throw new DatabaseError('BAD_STATE');
    this.actor(peer); await peer.wire.respond(frame, { ...createSuccessMetadata(), task });
  }
  private async pauseFailed(value: Download, error: unknown): Promise<void> {
    if (value.task.state === 'AWAITING_RECEIPT') { value.pausing = false; value.pausePromise = null; return; }
    this.log('DOWNLOAD_PAUSE_FAILED', codeOf(error));
    if (['AUTH_REQUIRED', 'RESOURCE_NOT_FOUND', 'TASK_EXPIRED'].includes(codeOf(error))) await this.stop(value, codeOf(error));
    value.stopping = true; value.controller.abort(); this.retire(value); await value.retiring;
  }
  expire(task: TaskSnapshot): void {
    const value = this.downloads.get(task.transferId);
    if (!value) return;
    this.remember(value, task); value.stopping = true; value.controller.abort(); this.retire(value);
  }
  receipt(peer: TransferPeer, frame: Frame, proof: ReceiptProof): Promise<void> {
    return this.track((async () => {
      const task = await this.complete(peer, idOf(frame), proof);
      this.actor(peer); await peer.wire.respond(frame, { ...createSuccessMetadata(), task });
    })());
  }
  private async complete(peer: TransferPeer, transferId: string, proof: ReceiptProof,
    expected?: { value: Download; leaseEpoch: string }): Promise<DownloadTaskSnapshot> {
    const actor = this.catalogActor(this.actor(peer)), value = expected?.value ?? this.downloads.get(transferId);
    const operation = async () => {
      // Independent RECEIPT requests intentionally allow a later connection.
      // A FINISH callback is instead bound to the runtime that sent the request.
      if (expected && (this.downloads.get(transferId) !== expected.value || expected.value.detached
        || expected.value.actor.leaseEpoch !== expected.leaseEpoch)) throw new DatabaseError('STALE_LEASE');
      const task = value?.task ?? await this.db.call('tasks.get', { ...actor, transferId });
      const check = () => { if (!terminal(task)) this.access?.assertTask(actor.userId, task); };
      check();
      return downloadTask(await this.db.call('tasks.receipt', { ...actor, transferId, receipt: proof }, { beforeDispatch: check }));
    };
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
  private closeFile(value: Download): Promise<void> {
    value.fileClose ??= (async () => { await this.files.closeOwned(value.file); value.file = null; })();
    return value.fileClose;
  }
  private interrupt(value: Download, code: string): void {
    value.stopping = true; value.pausing = true; value.controller.abort();
    this.bandwidth?.park(value.creditId);
    value.interrupting ??= this.track((async () => {
      // The pump/prepare caller must return before this outer owner joins it.
      await Promise.resolve();
      await Promise.allSettled([value.preparing, value.pumping, value.pausePromise, value.confirmPromise]);
      await value.lane;
      try {
        await this.closeFile(value);
        if (value.persistenceFailure) throw value.persistenceFailure;
        if (uncertain(code)) throw new DatabaseError(code);
        if (!terminal(value.task) && value.task.state !== 'PAUSED' && value.task.state !== 'AWAITING_RECEIPT') {
          this.remember(value, await this.db.call('tasks.suspend', { ...value.actor, state: 'INTERRUPTED' }));
        }
      } catch (error) {
        const failure = codeOf(error);
        if (['AUTH_REQUIRED', 'RESOURCE_NOT_FOUND', 'TASK_EXPIRED'].includes(failure)) {
          this.remember(value, await this.db.call('tasks.terminate', { transferId: value.task.transferId,
            connectionId: value.actor.connectionId, leaseEpoch: value.actor.leaseEpoch,
            state: failure === 'TASK_EXPIRED' ? 'EXPIRED' : 'FAILED', error: transferError(failure) }));
        } else this.log('DOWNLOAD_SUSPEND_FAILED', failure);
      } finally { this.retire(value); }
    })());
  }
  private stop(value: Download, code: string, preserveAwaiting = false): Promise<void> {
    if (value.interrupting && (interruption(code) || uncertain(code) || (this.closing && code === 'AUTH_REQUIRED'))) return Promise.resolve();
    if (value.resumable && !terminal(value.task) && value.task.state !== 'AWAITING_RECEIPT'
      && (interruption(code) || uncertain(code))) { this.interrupt(value, code); return Promise.resolve(); }

    value.stopping = true; value.controller.abort();
    value.decision ??= this.enqueue(value, async () => {
      if (preserveAwaiting && value.task.state === 'AWAITING_RECEIPT') return;
      this.remember(value, await this.db.call('tasks.terminate', { transferId: value.task.transferId,
        connectionId: value.actor.connectionId, leaseEpoch: value.actor.leaseEpoch,
        state: code === 'TASK_EXPIRED' ? 'EXPIRED' : code === 'CREDENTIAL_REVOKED' ? 'CANCELLED' : 'FAILED', error: transferError(code) }));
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
      this.detachBandwidth(value);
    }
  }
  private detachBandwidth(value: Download): void {
    if (!value.bandwidthAttached) return;
    value.bandwidthAttached = false; this.bandwidth?.detach(value.creditId);
  }
  private retire(value: Download): void {
    if (value.retiring || value.detached) return;
    value.retiring = this.track((async () => {
      await Promise.allSettled([value.preparing, value.pumping]); await value.lane;
      // Disk close failures are observable, but cannot strand a drained task's memory budget.
      try { await this.closeFile(value); }
      catch (error) { this.log('DOWNLOAD_CLEANUP_FAILED', codeOf(error)); }
      finally { value.file = null; }
      if (value.admitted && (value.stopping || terminal(value.task))) { this.credit.remove(value.creditId); value.admitted = false; }
      else this.releaseAcknowledged(value);
      if (value.stopping || terminal(value.task)) {
        this.detachBandwidth(value);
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
          if ((value.pausing && value.pauseDeadline !== null && performance.now() >= value.pauseDeadline)
            || (!value.pausing && value.task.state !== 'AWAITING_RECEIPT' && performance.now() - value.lastProgressAt > 120_000)) throw new DatabaseError('TRANSFER_TIMEOUT');
          this.kick(value);
        } catch (error) {
          const code = codeOf(error);
          if (['AUTH_REQUIRED', 'RESOURCE_NOT_FOUND', 'TASK_EXPIRED', 'TERMINAL', 'TRANSFER_TIMEOUT', 'STORAGE_CHANGED', 'HASH_MISMATCH'].includes(code)) {
            await this.stop(value, code, value.peer.wire.signal.aborted);
          } else this.log('DOWNLOAD_CHECK_FAILED', code);
        }
      }
    } finally { this.checking = false; }
  }
  /** Fence synchronously; join local work without joining remote FINISH replies. */
  async revokeKey(userId: string, keyId: string): Promise<void> {
    await this.revoke(value => value.actor.userId === userId && value.actor.authKeyId === keyId, 'CREDENTIAL_REVOKED');
  }
  async revokeUser(userId: string): Promise<void> { await this.revoke(value => value.actor.userId === userId, 'AUTH_REQUIRED'); }
  ownedIds(): string[] { return [...this.downloads.keys()]; }
  fenceAccess(userId: string, denied: (task: TaskSnapshot) => boolean): () => Promise<void> {
    const running = new Set([...this.downloads.values()].filter(value => value.actor.userId === userId && !terminal(value.task) && denied(value.task)));
    for (const value of running) { value.accessFenced = true; value.accessFenceCode ??= 'ACCESS_DENIED'; this.bandwidth?.park(value.creditId); }
    return () => this.revoke(value => running.has(value), 'ACCESS_DENIED');
  }
  fenceFile(fileId: string): () => Promise<void> {
    const matches = (value: Download) => value.task.file.fileId === fileId;
    for (const value of this.downloads.values()) if (matches(value)) {
      value.accessFenced = true; value.accessFenceCode = 'FILE_RETIRED'; this.bandwidth?.park(value.creditId);
    }
    const beginnings = [...this.beginnings].filter(([, id]) => id === fileId).map(([job]) => job);
    let drained: Promise<void> | undefined;
    return () => drained ??= (async () => {
      const running = this.revoke(matches, 'FILE_RETIRED');
      await Promise.allSettled(beginnings); await running;
      await this.revoke(matches, 'FILE_RETIRED');
      this.files.assertCloseSafe(); this.hashes.assertCloseSafe();
    })();
  }
  private async revoke(matches: (value: Download) => boolean, code: string): Promise<void> {
    const running = [...this.downloads.values()].filter(matches);
    await Promise.all(running.map(value => this.stop(value, code)));
    await Promise.all(running.map(async value => {
      await Promise.allSettled([value.preparing, value.pumping, value.interrupting, value.pausePromise, value.confirmPromise]);
      await value.lane; await value.retiring;
    }));
  }

  /** Fence synchronously; join local work without joining remote FINISH replies. */
  drain(): Promise<void> {
    this.closing = true;
    this.drainPromise ??= (async () => {
      const stop = async (values: Download[]) => {
        await Promise.all(values.map(value => this.stop(value, 'SERVER_SHUTDOWN', true)));
        await Promise.allSettled(values.map(async value => {
          await Promise.allSettled([value.preparing, value.pumping, value.interrupting, value.pausePromise, value.confirmPromise]);
          await value.lane; await value.retiring;
        }));
      };
      const running = stop([...this.downloads.values()]);
      await Promise.allSettled([...this.beginnings.keys()]); await running;
      await stop([...this.downloads.values()]);
    })();
    return this.drainPromise;
  }
  close(): Promise<void> {
    this.closePromise ??= (async () => {
      await this.drain();
      while (this.pending.size) await Promise.allSettled([...this.pending]);
      this.retired.clear();
    })();
    return this.closePromise;
  }
}
