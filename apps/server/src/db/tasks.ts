import type Database from 'better-sqlite3';
import { createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { LIMITS } from '../../../../packages/domain/src/limits.js';
import { DEFAULT_RESOURCES, type ResourceLimits } from '../../../../packages/domain/src/resources.js';
import { createErrorMetadata, createSuccessMetadata, type ErrorMetadata } from '../../../../packages/protocol/src/messages.js';
import { EMPTY_SHA256, normalizeName, type DownloadTaskSnapshot, type TaskSnapshot, type TaskState, type TransferFile, type TransferLease } from '../../../../packages/protocol/src/transfer-messages.js';
import { CatalogStore } from './catalog.js';
import { DatabaseError, type CatalogActor, type TaskBeginResult, type TaskCommittingResult, type TaskPage, type TaskReadyResult, type TaskRecoveryPage, type TaskRecoveryRecord, type TaskUsage, type UploadCommitIntent } from './types.js';
import { identifier, integer, object } from './validation.js';

const TERMINAL = ['COMPLETED', 'FAILED', 'CANCELLED', 'EXPIRED'];
const DAY = 86_400_000;
const terminalSql = "'COMPLETED','FAILED','CANCELLED','EXPIRED'";
type Actor = CatalogActor & { aclVersion: number; quotaBytes: number };
type TaskRow = {
  id: string; user_id: string; client_operation_id: string; direction: 'upload' | 'download';
  connection_id: string | null; auth_version: number; lease_epoch: number; task_revision: number; state: TaskState;
  dir_id: string; name: string; name_key: string; expected_size: number; sha256: string; file_id: string | null; file_snapshot: string | null;
  durable_offset: number; durable_prefix_sha256: string; created_at_ms: number; updated_at_ms: number; expires_at_ms: number;
  error_json: string | null; reservation: 'HELD' | 'CONVERTED' | 'RELEASED'; cleanup_pending: number; storage_charge_bytes: number;
};
type Position = { time: number; id: string };
type IntentRow = { transfer_id: string; file_id: string; object_id: string; version: string; size: number; sha256: string;
  auth_version: number; acl_version: number; created_at_ms: number };

function decimal(value: unknown, maximum: number, minimum = 0): number {
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]*)$/.test(value) || value.length > 20) throw new DatabaseError('DB_BAD_REQUEST');
  const result = BigInt(value);
  if (result < BigInt(minimum) || result > BigInt(maximum)) throw new DatabaseError('DB_BAD_REQUEST');
  return Number(result);
}
function digest(value: unknown): string {
  if (typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value)) throw new DatabaseError('DB_BAD_REQUEST');
  return value;
}
function version(value: unknown): string {
  if (typeof value !== 'string' || !/^[1-9][0-9]*$/.test(value) || value.length > 20 || BigInt(value) > (1n << 64n) - 1n) throw new DatabaseError('DB_BAD_REQUEST');
  return value;
}
function logicalName(value: unknown): string { try { return normalizeName(value); } catch { throw new DatabaseError('DB_BAD_REQUEST'); } }
function failure(code: string, message: string): ErrorMetadata { return createErrorMetadata({ code, message, retryable: false }); }
function snapshot(row: TaskRow): TaskSnapshot {
  const common = { transferId: row.id, clientOperationId: row.client_operation_id, state: row.state, taskRevision: String(row.task_revision),
    name: row.name, size: String(row.expected_size), sha256: row.sha256, durableOffset: String(row.durable_offset),
    durablePrefixSha256: row.durable_prefix_sha256, leaseEpoch: String(row.lease_epoch), createdAtMs: row.created_at_ms,
    updatedAtMs: row.updated_at_ms, expiresAtMs: row.expires_at_ms, error: row.error_json === null ? null : JSON.parse(row.error_json) as ErrorMetadata };
  const file = row.file_snapshot === null ? null : JSON.parse(row.file_snapshot) as TransferFile;
  if (row.direction === 'download') {
    if (!file) throw new DatabaseError('DB_CORRUPT');
    return { ...common, direction: 'download', file };
  }
  return { ...common, direction: 'upload', dirId: row.dir_id, file, reservation: row.reservation };
}

/** Persistent state and quotas; file I/O, sync and scheduling remain coordinator responsibilities. */
export class TaskStore {
  private readonly cursorKey = randomBytes(32);
  constructor(private readonly db: Database.Database, private readonly catalog: CatalogStore,
    private readonly audit: (event: string, userId: string | null, code: string) => void,
    private readonly resources: Readonly<ResourceLimits> = DEFAULT_RESOURCES) {}

  private actor(data: Record<string, unknown>): Actor {
    const userId = identifier(data.userId), expectedAuthVersion = integer(data.expectedAuthVersion, 1, Number.MAX_SAFE_INTEGER);
    const row = this.db.prepare('SELECT enabled,auth_version,acl_version,quota_bytes FROM users WHERE id=?').get(userId) as {
      enabled: number; auth_version: number; acl_version: number; quota_bytes: number;
    } | undefined;
    if (!row || row.enabled !== 1 || row.auth_version !== expectedAuthVersion) throw new DatabaseError('AUTH_REQUIRED');
    return { userId, expectedAuthVersion, aclVersion: row.acl_version, quotaBytes: row.quota_bytes };
  }

  private get(id: string): TaskRow {
    const row = this.db.prepare('SELECT * FROM transfers WHERE id=?').get(id) as TaskRow | undefined;
    if (!row) throw new DatabaseError('RESOURCE_NOT_FOUND');
    return row;
  }
  private owned(data: Record<string, unknown>): { actor: Actor; row: TaskRow } {
    const actor = this.actor(data), row = this.get(identifier(data.transferId));
    if (row.user_id !== actor.userId) throw new DatabaseError('RESOURCE_NOT_FOUND');
    return { actor, row };
  }
  private authorize(actor: CatalogActor, row: TaskRow): void {
    this.catalog.authorize({ ...actor, resourceKind: row.direction === 'upload' ? 'directory' : 'file',
      resourceId: row.direction === 'upload' ? row.dir_id : row.file_id, action: row.direction === 'upload' ? 'WRITE' : 'READ' });
  }
  private active(actor: Actor, row: TaskRow): void {
    if (row.auth_version !== actor.expectedAuthVersion) throw new DatabaseError('AUTH_REQUIRED');
    if (row.expires_at_ms <= Date.now()) throw new DatabaseError('TASK_EXPIRED');
    this.authorize({ userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion }, row);
  }
  private lease(row: TaskRow, connectionId: string, epoch: number): void {
    if (row.connection_id !== connectionId || row.lease_epoch !== epoch) throw new DatabaseError('STALE_LEASE');
  }
  private grant(row: TaskRow, connectionId: string): TransferLease | null {
    return row.connection_id === connectionId && row.lease_epoch > 0 && ['READY', 'TRANSFERRING', 'VERIFYING', 'COMMITTING'].includes(row.state)
      ? { leaseEpoch: String(row.lease_epoch), connectionId, startOffset: String(row.durable_offset) } : null;
  }
  private nextRevision(row: TaskRow): number {
    if (row.task_revision >= Number.MAX_SAFE_INTEGER) throw new DatabaseError('DB_VERSION_EXHAUSTED');
    return row.task_revision + 1;
  }
  private now(row: TaskRow): number { return Math.max(Date.now(), row.created_at_ms, row.updated_at_ms); }

  private intent(transferId: string): UploadCommitIntent | null {
    const row = this.db.prepare('SELECT * FROM upload_commit_intents WHERE transfer_id=?').get(transferId) as IntentRow | undefined;
    return row ? { transferId: row.transfer_id, fileId: row.file_id, objectId: row.object_id, version: row.version, size: String(row.size),
      sha256: row.sha256, authVersion: row.auth_version, aclVersion: row.acl_version, createdAtMs: row.created_at_ms } : null;
  }

  private reservation(row: TaskRow): void {
    const held = this.db.prepare('SELECT transfer_id FROM name_reservations WHERE dir_id=? AND name_key=?').get(row.dir_id, row.name_key) as { transfer_id: string } | undefined;
    if (row.reservation !== 'HELD' || held?.transfer_id !== row.id) throw new DatabaseError('RESERVATION_LOST');
    if (this.db.prepare(`SELECT 1 FROM files WHERE dir_id=? AND name_key=? AND status='AVAILABLE'
      UNION ALL SELECT 1 FROM directories WHERE parent_id=? AND name_key=? LIMIT 1`).get(row.dir_id, row.name_key, row.dir_id, row.name_key)) throw new DatabaseError('NAME_CONFLICT');
  }

  private verified(row: TaskRow, size: number, sha256: string): void {
    if (size !== row.expected_size || row.durable_offset !== row.expected_size) throw new DatabaseError('LENGTH_MISMATCH');
    if (sha256 !== row.sha256 || row.durable_prefix_sha256 !== row.sha256) throw new DatabaseError('HASH_MISMATCH');
  }

  usage(input: unknown): TaskUsage {
    const data = object(input, ['userId']), userId = identifier(data.userId);
    if (!this.db.prepare('SELECT 1 FROM users WHERE id=?').get(userId)) throw new DatabaseError('DB_NOT_FOUND');
    const values = this.db.prepare(`SELECT
      (SELECT COALESCE(SUM(CAST(size AS INTEGER)),0) FROM files WHERE owner_id=? AND status<>'RETIRED') AS usedBytes,
      (SELECT COALESCE(SUM(expected_size),0) FROM transfers WHERE user_id=? AND direction='upload' AND reservation='HELD') AS reservedBytes,
      (SELECT COALESCE(SUM(CAST(size AS INTEGER)),0) FROM files WHERE status<>'RETIRED') AS serviceCommittedBytes,
      (SELECT COALESCE(SUM(expected_size),0) FROM transfers WHERE direction='upload' AND reservation='HELD') AS serviceReservedBytes,
      (SELECT COALESCE(SUM(storage_charge_bytes),0) FROM transfers WHERE cleanup_pending=1 AND reservation='RELEASED') AS serviceCleanupBytes,
      (SELECT COALESCE(SUM(expected_size-durable_offset),0) FROM transfers WHERE direction='upload' AND reservation='HELD') AS serviceRemainingBytes
    `).get(userId, userId) as Record<keyof TaskUsage, number>;
    for (const value of Object.values(values)) if (!Number.isSafeInteger(value) || value < 0) throw new DatabaseError('DB_CORRUPT');
    return Object.fromEntries(Object.entries(values).map(([key, value]) => [key, String(value)])) as unknown as TaskUsage;
  }

  private admission(actor: Actor): void {
    // A terminal upload still occupies an unfinished slot until physical cleanup is confirmed.
    // Otherwise repeatedly cancelling empty uploads could accumulate unbounded cleanup debt.
    const counts = this.db.prepare(`SELECT
      SUM(CASE WHEN state NOT IN (${terminalSql}) OR cleanup_pending=1 THEN 1 ELSE 0 END) AS unfinished,
      SUM(CASE WHEN user_id=? AND (state NOT IN (${terminalSql}) OR cleanup_pending=1) THEN 1 ELSE 0 END) AS userUnfinished,
      SUM(CASE WHEN connection_id IS NOT NULL AND state NOT IN (${terminalSql},'AWAITING_RECEIPT') THEN 1 ELSE 0 END) AS active,
      SUM(CASE WHEN user_id=? AND connection_id IS NOT NULL AND state NOT IN (${terminalSql},'AWAITING_RECEIPT') THEN 1 ELSE 0 END) AS userActive
      FROM transfers`).get(actor.userId, actor.userId) as { unfinished: number | null; userUnfinished: number | null; active: number | null; userActive: number | null };
    if ((counts.active ?? 0) >= this.resources.maxActiveTasks || (counts.userActive ?? 0) >= this.resources.maxUserActiveTasks
      || (counts.unfinished ?? 0) >= this.resources.maxUnfinishedTasks
      || (counts.userUnfinished ?? 0) >= this.resources.maxUserUnfinishedTasks) throw new DatabaseError('TASK_LIMIT');
  }

  begin(input: unknown, direction: 'upload' | 'download'): TaskBeginResult {
    const data = object(input, ['userId', 'expectedAuthVersion', 'connectionId', 'clientOperationId', ...(direction === 'upload' ? ['dirId', 'name', 'size', 'sha256'] : ['fileId'])]);
    const connectionId = identifier(data.connectionId), operation = identifier(data.clientOperationId);
    const requested = direction === 'upload' ? { dirId: identifier(data.dirId), name: logicalName(data.name),
      size: decimal(data.size, LIMITS.maxFileBytes), sha256: digest(data.sha256) } : { fileId: identifier(data.fileId) };
    if ('size' in requested && requested.size === 0 && requested.sha256 !== EMPTY_SHA256) throw new DatabaseError('DB_BAD_REQUEST');
    return this.db.transaction(() => {
      const actor = this.actor(data);
      const previous = this.db.prepare('SELECT * FROM transfers WHERE user_id=? AND client_operation_id=?').get(actor.userId, operation) as TaskRow | undefined;
      if (previous) {
        const same = direction === previous.direction && ('fileId' in requested ? requested.fileId === previous.file_id
          : requested.dirId === previous.dir_id && requested.name === previous.name && requested.size === previous.expected_size && requested.sha256 === previous.sha256);
        if (!same) throw new DatabaseError('IDEMPOTENCY_CONFLICT');
        if (!TERMINAL.includes(previous.state)) this.active(actor, previous);
        return { task: snapshot(previous), lease: this.grant(previous, connectionId), created: false };
      }
      let file: TransferFile | null = null;
      if ('fileId' in requested) {
        file = this.catalog.authorize({ userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion,
          resourceKind: 'file', resourceId: requested.fileId, action: 'READ' }).file!;
        if (BigInt(file.size) > BigInt(LIMITS.maxFileBytes)) throw new DatabaseError('FILE_TOO_LARGE');
      } else {
        this.catalog.authorize({ userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion,
          resourceKind: 'directory', resourceId: requested.dirId, action: 'WRITE' });
        // Lowering the new-upload budget does not invalidate prior idempotent
        // operations, commit evidence, or already published downloadable files.
        if (requested.size > this.resources.maxFileBytes) throw new DatabaseError('FILE_TOO_LARGE');
        const conflict = this.db.prepare(`SELECT 1 FROM directories WHERE parent_id=? AND name_key=?
          UNION ALL SELECT 1 FROM files WHERE dir_id=? AND name_key=? AND status='AVAILABLE'
          UNION ALL SELECT 1 FROM name_reservations WHERE dir_id=? AND name_key=? LIMIT 1`)
          .get(requested.dirId, requested.name, requested.dirId, requested.name, requested.dirId, requested.name);
        if (conflict) throw new DatabaseError('NAME_CONFLICT');
        const used = this.usage({ userId: actor.userId });
        if (BigInt(used.usedBytes) + BigInt(used.reservedBytes) + BigInt(requested.size) > BigInt(actor.quotaBytes)) throw new DatabaseError('QUOTA_EXCEEDED');
        if (BigInt(used.serviceCommittedBytes) + BigInt(used.serviceReservedBytes) + BigInt(used.serviceCleanupBytes) + BigInt(requested.size) > BigInt(this.resources.dataBudgetBytes)) throw new DatabaseError('STORAGE_BUDGET_EXCEEDED');
      }
      this.admission(actor);
      const id = randomUUID(), now = Date.now();
      const dirId = file?.dirId ?? ('dirId' in requested ? requested.dirId : '');
      const name = file?.name ?? ('name' in requested ? requested.name : '');
      const size = file ? Number(file.size) : 'size' in requested ? requested.size : 0;
      const sha256 = file?.sha256 ?? ('sha256' in requested ? requested.sha256 : '');
      this.db.prepare(`INSERT INTO transfers(id,user_id,client_operation_id,direction,connection_id,auth_version,lease_epoch,task_revision,state,
        dir_id,name,name_key,expected_size,sha256,file_id,file_snapshot,durable_offset,durable_prefix_sha256,created_at_ms,updated_at_ms,expires_at_ms,
        error_json,reservation,cleanup_pending,storage_charge_bytes) VALUES(?,?,?,?,?,?,0,1,'PREPARING',?,?,?,?,?,?,?,0,?,?,?,?,NULL,?,0,?)`)
        .run(id, actor.userId, operation, direction, connectionId, actor.expectedAuthVersion, dirId, name, name, size, sha256,
          file?.fileId ?? null, file ? JSON.stringify(file) : null, EMPTY_SHA256, now, now, now + DAY, direction === 'upload' ? 'HELD' : 'RELEASED', direction === 'upload' ? size : 0);
      if (direction === 'upload') this.db.prepare('INSERT INTO name_reservations(dir_id,name_key,transfer_id) VALUES(?,?,?)').run(dirId, name, id);
      this.audit('TASK_CREATED', actor.userId, 'OK');
      return { task: snapshot(this.get(id)), lease: null, created: true };
    }).immediate();
  }

  read(input: unknown): TaskSnapshot {
    const data = object(input, ['userId', 'expectedAuthVersion', 'transferId']);
    return this.db.transaction(() => snapshot(this.owned(data).row))();
  }

  ready(input: unknown): TaskReadyResult {
    const data = object(input, ['userId', 'expectedAuthVersion', 'transferId', 'connectionId']), connectionId = identifier(data.connectionId);
    return this.db.transaction(() => {
      const { actor, row } = this.owned(data); this.active(actor, row);
      if (row.connection_id !== connectionId) throw new DatabaseError('STALE_LEASE');
      if (row.state !== 'PREPARING' && row.state !== 'READY') throw new DatabaseError('BAD_STATE');
      if (row.state === 'PREPARING') {
        if (row.lease_epoch !== 0) throw new DatabaseError('BAD_STATE');
        this.db.prepare("UPDATE transfers SET state='READY',lease_epoch=1,task_revision=?,updated_at_ms=? WHERE id=?")
          .run(this.nextRevision(row), this.now(row), row.id);
      }
      const current = this.get(row.id);
      return { task: snapshot(current), lease: this.grant(current, connectionId)! };
    }).immediate();
  }

  start(input: unknown): TaskSnapshot {
    const data = object(input, ['userId', 'expectedAuthVersion', 'transferId', 'connectionId', 'leaseEpoch']);
    const connectionId = identifier(data.connectionId), epoch = decimal(data.leaseEpoch, Number.MAX_SAFE_INTEGER, 1);
    return this.db.transaction(() => {
      const { actor, row } = this.owned(data); this.active(actor, row); this.lease(row, connectionId, epoch);
      if (row.state !== 'READY' && row.state !== 'TRANSFERRING') throw new DatabaseError('BAD_STATE');
      if (row.state === 'READY') this.db.prepare("UPDATE transfers SET state='TRANSFERRING',task_revision=?,updated_at_ms=? WHERE id=?")
        .run(this.nextRevision(row), this.now(row), row.id);
      return snapshot(this.get(row.id));
    }).immediate();
  }

  checkpoint(input: unknown): TaskSnapshot {
    const data = object(input, ['userId', 'expectedAuthVersion', 'transferId', 'connectionId', 'leaseEpoch', 'durableOffset', 'durablePrefixSha256']);
    const connectionId = identifier(data.connectionId), epoch = decimal(data.leaseEpoch, Number.MAX_SAFE_INTEGER, 1);
    const offset = decimal(data.durableOffset, LIMITS.maxFileBytes), sha256 = digest(data.durablePrefixSha256);
    if (offset === 0 && sha256 !== EMPTY_SHA256) throw new DatabaseError('DB_BAD_REQUEST');
    return this.db.transaction(() => {
      const { actor, row } = this.owned(data); this.active(actor, row); this.lease(row, connectionId, epoch);
      if (row.state !== 'TRANSFERRING' && !(row.direction === 'upload' && row.state === 'VERIFYING')
        && !(row.direction === 'download' && row.state === 'AWAITING_RECEIPT')) throw new DatabaseError('BAD_STATE');
      if (offset < row.durable_offset || offset > row.expected_size) throw new DatabaseError('OFFSET_MISMATCH');
      if (offset === row.durable_offset) {
        if (sha256 !== row.durable_prefix_sha256) throw new DatabaseError('HASH_MISMATCH');
        return snapshot(row);
      }
      const now = this.now(row);
      this.db.prepare('UPDATE transfers SET durable_offset=?,durable_prefix_sha256=?,task_revision=?,updated_at_ms=?,expires_at_ms=? WHERE id=?')
        .run(offset, sha256, this.nextRevision(row), now, Math.min(now + DAY, row.created_at_ms + 7 * DAY), row.id);
      return snapshot(this.get(row.id));
    }).immediate();
  }

  verifying(input: unknown): TaskSnapshot {
    const data = object(input, ['userId', 'expectedAuthVersion', 'transferId', 'connectionId', 'leaseEpoch']);
    const connectionId = identifier(data.connectionId), epoch = decimal(data.leaseEpoch, Number.MAX_SAFE_INTEGER, 1);
    return this.db.transaction(() => {
      const { actor, row } = this.owned(data); this.active(actor, row); this.lease(row, connectionId, epoch);
      if (row.direction !== 'upload' || !['TRANSFERRING', 'VERIFYING'].includes(row.state)) throw new DatabaseError('BAD_STATE');
      if (row.state === 'TRANSFERRING') this.db.prepare("UPDATE transfers SET state='VERIFYING',task_revision=?,updated_at_ms=? WHERE id=?")
        .run(this.nextRevision(row), this.now(row), row.id);
      return snapshot(this.get(row.id));
    }).immediate();
  }

  committing(input: unknown): TaskCommittingResult {
    const data = object(input, ['userId', 'expectedAuthVersion', 'transferId', 'connectionId', 'leaseEpoch', 'verifiedSize', 'verifiedSha256']);
    const connectionId = identifier(data.connectionId), epoch = decimal(data.leaseEpoch, Number.MAX_SAFE_INTEGER, 1);
    const size = decimal(data.verifiedSize, LIMITS.maxFileBytes), sha256 = digest(data.verifiedSha256);
    return this.db.transaction(() => {
      const { actor, row } = this.owned(data); this.active(actor, row); this.lease(row, connectionId, epoch);
      if (row.direction !== 'upload' || !['VERIFYING', 'COMMITTING'].includes(row.state)) throw new DatabaseError('BAD_STATE');
      this.verified(row, size, sha256); this.reservation(row);
      if (row.state === 'VERIFYING') {
        const now = this.now(row);
        this.db.prepare(`INSERT INTO upload_commit_intents(transfer_id,file_id,object_id,version,size,sha256,auth_version,acl_version,created_at_ms)
          VALUES(?,?,?,'1',?,?,?,?,?)`).run(row.id, randomUUID(), randomUUID(), size, sha256, actor.expectedAuthVersion, actor.aclVersion, now);
        this.db.prepare("UPDATE transfers SET state='COMMITTING',task_revision=?,updated_at_ms=? WHERE id=?")
          .run(this.nextRevision(row), now, row.id);
        this.audit('UPLOAD_COMMIT_PREPARED', actor.userId, 'OK');
      }
      const intent = this.intent(row.id);
      if (!intent) throw new DatabaseError('DB_CORRUPT');
      return { task: snapshot(this.get(row.id)), intent };
    }).immediate();
  }

  commitUpload(input: unknown): TaskSnapshot {
    const data = object(input, ['userId', 'expectedAuthVersion', 'transferId', 'connectionId', 'leaseEpoch', 'objectId', 'verifiedSize', 'verifiedSha256']);
    const connectionId = identifier(data.connectionId), epoch = decimal(data.leaseEpoch, Number.MAX_SAFE_INTEGER, 1), objectId = identifier(data.objectId);
    const size = decimal(data.verifiedSize, LIMITS.maxFileBytes), sha256 = digest(data.verifiedSha256);
    return this.db.transaction(() => {
      const { actor, row } = this.owned(data);
      if (row.direction !== 'upload' || !['COMMITTING', 'COMPLETED'].includes(row.state)) throw new DatabaseError('BAD_STATE');
      const intent = this.intent(row.id);
      if (!intent) throw new DatabaseError('DB_CORRUPT');
      if (intent.objectId !== objectId || intent.size !== String(size) || intent.sha256 !== sha256) throw new DatabaseError('COMMIT_MISMATCH');
      this.verified(row, size, sha256);
      if (row.state === 'COMPLETED') return snapshot(row);
      this.active(actor, row); this.lease(row, connectionId, epoch); this.reservation(row);
      const now = this.now(row);
      const file: TransferFile = { fileId: intent.fileId, dirId: row.dir_id, objectId, version: intent.version,
        name: row.name, size: String(size), sha256, committedAtMs: now };
      this.db.prepare(`INSERT INTO files(id,dir_id,name,name_key,object_id,version,size,sha256,owner_id,committed_at_ms,status)
        VALUES(?,?,?,?,?,?,?,?,?,?,'AVAILABLE')`).run(file.fileId, row.dir_id, row.name, row.name_key, objectId, file.version, file.size, sha256, actor.userId, now);
      this.db.prepare(`UPDATE transfers SET state='COMPLETED',connection_id=NULL,task_revision=?,updated_at_ms=?,expires_at_ms=?,
        file_id=?,file_snapshot=?,reservation='CONVERTED',cleanup_pending=1,storage_charge_bytes=0,error_json=NULL WHERE id=?`)
        .run(this.nextRevision(row), now, now + 7 * DAY, file.fileId, JSON.stringify(file), row.id);
      this.db.prepare('DELETE FROM name_reservations WHERE transfer_id=?').run(row.id);
      this.audit('TASK_COMPLETED', actor.userId, 'OK');
      return snapshot(this.get(row.id));
    }).immediate();
  }

  awaitingReceipt(input: unknown): TaskSnapshot {
    const data = object(input, ['userId', 'expectedAuthVersion', 'transferId', 'connectionId', 'leaseEpoch']);
    const connectionId = identifier(data.connectionId), epoch = decimal(data.leaseEpoch, Number.MAX_SAFE_INTEGER, 1);
    return this.db.transaction(() => {
      const { actor, row } = this.owned(data); this.active(actor, row); this.lease(row, connectionId, epoch);
      if (row.direction !== 'download' || !['TRANSFERRING', 'AWAITING_RECEIPT'].includes(row.state)) throw new DatabaseError('BAD_STATE');
      if (row.state === 'TRANSFERRING') {
        const now = this.now(row);
        this.db.prepare("UPDATE transfers SET state='AWAITING_RECEIPT',task_revision=?,updated_at_ms=?,expires_at_ms=? WHERE id=?")
          .run(this.nextRevision(row), now, Math.min(now + DAY, row.created_at_ms + 7 * DAY), row.id);
      }
      return snapshot(this.get(row.id));
    }).immediate();
  }

  receipt(input: unknown): TaskSnapshot {
    const data = object(input, ['userId', 'expectedAuthVersion', 'transferId', 'receipt']);
    const proof = object(data.receipt, ['receiptId', 'objectId', 'version', 'size', 'sha256']);
    const receiptId = identifier(proof.receiptId), objectId = identifier(proof.objectId), fileVersion = version(proof.version);
    const size = decimal(proof.size, LIMITS.maxFileBytes), sha256 = digest(proof.sha256);
    return this.db.transaction(() => {
      const { actor, row } = this.owned(data);
      if (row.direction !== 'download') throw new DatabaseError('BAD_STATE');
      const existing = this.db.prepare('SELECT * FROM download_receipts WHERE user_id=? AND receipt_id=?').get(actor.userId, receiptId) as {
        transfer_id: string; object_id: string; version: string; size: number; sha256: string;
      } | undefined;
      if (existing && (existing.transfer_id !== row.id || existing.object_id !== objectId || existing.version !== fileVersion
        || existing.size !== size || existing.sha256 !== sha256)) throw new DatabaseError('IDEMPOTENCY_CONFLICT');
      const file = JSON.parse(row.file_snapshot!) as TransferFile;
      if (file.objectId !== objectId || file.version !== fileVersion || file.size !== String(size) || file.sha256 !== sha256) throw new DatabaseError('RECEIPT_MISMATCH');
      if (row.state === 'COMPLETED') return snapshot(row);
      if (row.state !== 'AWAITING_RECEIPT') throw new DatabaseError('BAD_STATE');
      this.active(actor, row);
      if (row.durable_offset === row.expected_size && row.durable_prefix_sha256 !== row.sha256) throw new DatabaseError('HASH_MISMATCH');
      const now = this.now(row);
      this.db.prepare(`INSERT INTO download_receipts(user_id,receipt_id,transfer_id,object_id,version,size,sha256,received_at_ms)
        VALUES(?,?,?,?,?,?,?,?)`).run(actor.userId, receiptId, row.id, objectId, fileVersion, size, sha256, now);
      this.db.prepare(`UPDATE transfers SET state='COMPLETED',connection_id=NULL,task_revision=?,updated_at_ms=?,expires_at_ms=?,
        durable_offset=expected_size,durable_prefix_sha256=sha256,error_json=NULL WHERE id=?`)
        .run(this.nextRevision(row), now, now + 7 * DAY, row.id);
      this.audit('TASK_COMPLETED', actor.userId, 'OK');
      return snapshot(this.get(row.id));
    }).immediate();
  }

  expireAwaitingReceipts(input: unknown): { tasks: DownloadTaskSnapshot[] } {
    const data = object(input, [], ['limit']), limit = integer(data.limit === undefined ? 20 : data.limit, 1, 20);
    return this.db.transaction(() => {
      // Selection and terminal/audit writes share one transaction with receipt arbitration.
      const rows = this.db.prepare(`SELECT * FROM transfers WHERE direction='download' AND state='AWAITING_RECEIPT'
        AND expires_at_ms<=? ORDER BY expires_at_ms,id LIMIT ?`).all(Date.now(), limit) as TaskRow[];
      const tasks = rows.map(row => {
        const task = this.terminateRow(row, 'EXPIRED', failure('TASK_EXPIRED', '下载完成回执已超时，任务已过期。'));
        if (task.direction !== 'download') throw new DatabaseError('DB_CORRUPT');
        return task;
      });
      return { tasks };
    }).immediate();
  }

  private terminateRow(row: TaskRow, state: 'FAILED' | 'CANCELLED' | 'EXPIRED', error: ErrorMetadata): TaskSnapshot {
    if (TERMINAL.includes(row.state)) return snapshot(row);
    const now = this.now(row);
    this.db.prepare(`UPDATE transfers SET state=?,connection_id=NULL,task_revision=?,updated_at_ms=?,expires_at_ms=?,error_json=?,
      reservation='RELEASED',cleanup_pending=? WHERE id=?`)
      .run(state, this.nextRevision(row), now, now + 7 * DAY, JSON.stringify(error), row.direction === 'upload' ? 1 : 0, row.id);
    this.db.prepare('DELETE FROM name_reservations WHERE transfer_id=?').run(row.id);
    this.audit('TASK_TERMINATED', row.user_id, error.code);
    return snapshot(this.get(row.id));
  }

  cancel(input: unknown): TaskSnapshot {
    const data = object(input, ['userId', 'expectedAuthVersion', 'transferId', 'connectionId'], ['leaseEpoch']);
    const connectionId = identifier(data.connectionId), epoch = data.leaseEpoch === undefined ? undefined : decimal(data.leaseEpoch, Number.MAX_SAFE_INTEGER, 1);
    return this.db.transaction(() => {
      const { row } = this.owned(data);
      if (TERMINAL.includes(row.state)) return snapshot(row);
      if (row.connection_id !== null) {
        if (row.state === 'PREPARING' && row.lease_epoch === 0) this.lease(row, connectionId, 0);
        else { if (epoch === undefined) throw new DatabaseError('STALE_LEASE'); this.lease(row, connectionId, epoch); }
      }
      return this.terminateRow(row, 'CANCELLED', failure('CANCELLED', '任务已取消。'));
    }).immediate();
  }

  terminate(input: unknown): TaskSnapshot {
    const data = object(input, ['transferId', 'connectionId', 'leaseEpoch', 'state', 'error']);
    const id = identifier(data.transferId), connectionId = identifier(data.connectionId), epoch = decimal(data.leaseEpoch, Number.MAX_SAFE_INTEGER);
    if (!['FAILED', 'CANCELLED', 'EXPIRED'].includes(data.state as string)) throw new DatabaseError('DB_BAD_REQUEST');
    const details = object(data.error, ['ok', 'code', 'message', 'retryable'], ['retryAfterMs']);
    if (details.ok !== false) throw new DatabaseError('DB_BAD_REQUEST');
    let error: ErrorMetadata;
    try { error = createErrorMetadata({ code: details.code as string, message: details.message as string, retryable: details.retryable as boolean,
      ...(details.retryAfterMs === undefined ? {} : { retryAfterMs: details.retryAfterMs as number }) }); } catch { throw new DatabaseError('DB_BAD_REQUEST'); }
    return this.db.transaction(() => {
      const row = this.get(id);
      if (!TERMINAL.includes(row.state)) this.lease(row, connectionId, epoch);
      return this.terminateRow(row, data.state as 'FAILED' | 'CANCELLED' | 'EXPIRED', error);
    }).immediate();
  }

  cleanupComplete(input: unknown): { releasedBytes: string } {
    const data = object(input, ['transferId']), id = identifier(data.transferId);
    return this.db.transaction(() => {
      const row = this.get(id);
      if (!TERMINAL.includes(row.state)) throw new DatabaseError('BAD_STATE');
      if (row.cleanup_pending === 0) return { releasedBytes: '0' };
      const releasedBytes = String(row.storage_charge_bytes);
      this.db.prepare('UPDATE transfers SET cleanup_pending=0,storage_charge_bytes=0 WHERE id=?').run(id);
      this.audit('TASK_STORAGE_RELEASED', row.user_id, 'OK');
      return { releasedBytes };
    }).immediate();
  }

  /** Called inside the enclosing account/ACL mutation transaction. */
  invalidateUser(userId: string, code: string, recheckPermissions = false): void {
    const rows = this.db.prepare(`SELECT * FROM transfers WHERE user_id=? AND state NOT IN (${terminalSql})`).all(userId) as TaskRow[];
    for (const row of rows) {
      if (recheckPermissions) {
        try { this.authorize({ userId, expectedAuthVersion: row.auth_version }, row); continue; }
        catch (error) { if (!(error instanceof DatabaseError) || !['RESOURCE_NOT_FOUND', 'AUTH_REQUIRED'].includes(error.code)) throw error; }
      }
      this.terminateRow(row, 'FAILED', failure(code, '当前授权已失效，任务已停止。'));
    }
  }

  private encodeCursor(scope: string, actor: Actor | null, position: Position): string {
    const payload = Buffer.from(JSON.stringify({ scope, userId: actor?.userId ?? null, authVersion: actor?.expectedAuthVersion ?? null,
      aclVersion: actor?.aclVersion ?? null, expiresAt: Date.now() + 300_000, position }));
    const mac = createHmac('sha256', this.cursorKey).update(payload).digest();
    return Buffer.concat([mac, payload]).toString('base64url');
  }
  private decodeCursor(value: unknown, scope: string, actor: Actor | null): Position {
    if (typeof value !== 'string' || value.length > 2048 || !/^[A-Za-z0-9_-]+$/.test(value)) throw new DatabaseError('CURSOR_INVALID');
    let decoded: unknown;
    try {
      const bytes = Buffer.from(value, 'base64url'), payload = bytes.subarray(32);
      if (bytes.length < 33 || bytes.toString('base64url') !== value || !timingSafeEqual(bytes.subarray(0, 32), createHmac('sha256', this.cursorKey).update(payload).digest())) throw new Error('Invalid cursor');
      decoded = JSON.parse(payload.toString('utf8'));
    } catch { throw new DatabaseError('CURSOR_INVALID'); }
    const data = object(decoded, ['scope', 'userId', 'authVersion', 'aclVersion', 'expiresAt', 'position']);
    if (data.scope !== scope || data.userId !== (actor?.userId ?? null)) throw new DatabaseError('CURSOR_INVALID');
    if (data.authVersion !== (actor?.expectedAuthVersion ?? null) || data.aclVersion !== (actor?.aclVersion ?? null)
      || typeof data.expiresAt !== 'number' || data.expiresAt <= Date.now()) throw new DatabaseError('CURSOR_EXPIRED');
    const position = object(data.position, ['time', 'id']);
    return { time: integer(position.time, 0, Number.MAX_SAFE_INTEGER), id: identifier(position.id) };
  }

  list(input: unknown): TaskPage {
    const data = object(input, ['userId', 'expectedAuthVersion'], ['cursor', 'limit']);
    return this.db.transaction(() => this.page(data, this.actor(data), false) as TaskPage)();
  }
  recovery(input: unknown): TaskRecoveryPage {
    const data = object(input, [], ['cursor', 'limit']);
    return this.db.transaction(() => this.page(data, null, true) as TaskRecoveryPage)();
  }
  private page(data: Record<string, unknown>, actor: Actor | null, recovery: boolean): TaskPage | TaskRecoveryPage {
    const limit = integer(data.limit === undefined ? 20 : data.limit, 1, 20), scope = recovery ? 'recovery' : 'tasks';
    const position = data.cursor === undefined ? { time: 0, id: '' } : this.decodeCursor(data.cursor, scope, actor);
    const rows = recovery
      ? this.db.prepare(`SELECT * FROM transfers WHERE (state NOT IN (${terminalSql}) OR cleanup_pending=1)
        AND (created_at_ms,id)>(?,?) ORDER BY created_at_ms,id LIMIT 21`).all(position.time, position.id) as TaskRow[]
      : this.db.prepare('SELECT * FROM transfers WHERE user_id=? AND (created_at_ms,id)>(?,?) ORDER BY created_at_ms,id LIMIT 21')
        .all(actor!.userId, position.time, position.id) as TaskRow[];
    const tasks: Array<TaskSnapshot | TaskRecoveryRecord> = [];
    let last: TaskRow | undefined;
    for (const row of rows) {
      if (tasks.length >= limit) break;
      const item = recovery ? { task: snapshot(row), userId: row.user_id, connectionId: row.connection_id, expectedAuthVersion: row.auth_version,
        cleanupPending: row.cleanup_pending === 1, storageChargeBytes: String(row.storage_charge_bytes), commitIntent: this.intent(row.id) } : snapshot(row);
      const wire = { ...createSuccessMetadata(), tasks: [...tasks, item], nextCursor: 'A'.repeat(2048) };
      if (Buffer.byteLength(JSON.stringify(wire)) + 6 * 512 > 16 * 1024) {
        if (!tasks.length) throw new DatabaseError('METADATA_TOO_LARGE');
        break;
      }
      tasks.push(item); last = row;
    }
    const nextCursor = last && tasks.length < rows.length ? this.encodeCursor(scope, actor, { time: last.created_at_ms, id: last.id }) : null;
    return { tasks, nextCursor } as TaskPage | TaskRecoveryPage;
  }
}
