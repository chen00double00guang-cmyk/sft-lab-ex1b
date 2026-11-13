import type Database from 'better-sqlite3';
import { createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { LIMITS } from '../../../../packages/domain/src/limits.js';
import { DEFAULT_RESOURCES, type ResourceLimits } from '../../../../packages/domain/src/resources.js';
import { createErrorMetadata, createSuccessMetadata, type ErrorMetadata } from '../../../../packages/protocol/src/messages.js';
import { EMPTY_SHA256, normalizeName, parseResumeRequestMetadata, type DownloadTaskSnapshot, type ResumeRequestMetadata, type TaskSnapshot, type TaskState, type TransferFile, type TransferLease } from '../../../../packages/protocol/src/transfer-messages.js';
import { CatalogStore } from './catalog.js';
import { DatabaseError, type CatalogActor, type TaskIdentity, type ResumeEvidence, type ResumeLookupResult, type ResumePrepareResult, type TaskBeginResult, type TaskCommittingResult, type TaskHistoryPruned, type TaskInspection, type TaskInspectionPage, type TaskMaintenancePage, type TaskPage, type TaskReadyResult, type TaskRecoveryPage, type TaskRecoveryRecord, type TaskResetCommitResult, type TaskResetIntent, type TaskUsage, type UploadCommitIntent } from './types.js';
import { identifier, integer, object as strictObject } from './validation.js';
import { InspectionCursor } from './inspection-cursor.js';

const TERMINAL = ['COMPLETED', 'FAILED', 'CANCELLED', 'EXPIRED'];
const DAY = 86_400_000;
const terminalSql = "'COMPLETED','FAILED','CANCELLED','EXPIRED'";
const historySql = `t.state IN (${terminalSql}) AND t.cleanup_pending=0 AND t.storage_charge_bytes=0
  AND t.reservation<>'HELD' AND t.connection_id IS NULL AND t.updated_at_ms<=? AND t.expires_at_ms<=?
  AND NOT EXISTS(SELECT 1 FROM name_reservations n WHERE n.transfer_id=t.id)
  AND NOT EXISTS(SELECT 1 FROM transfer_reset_intents r WHERE r.transfer_id=t.id)`;
type Actor = TaskIdentity & { aclVersion: number; quotaBytes: number };
type TaskRow = {
  id: string; user_id: string; client_operation_id: string; direction: 'upload' | 'download';
  connection_id: string | null; auth_version: number; lease_epoch: number; task_revision: number; state: TaskState;
  dir_id: string; name: string; name_key: string; expected_size: number; sha256: string; file_id: string | null; file_snapshot: string | null;
  durable_offset: number; durable_prefix_sha256: string; created_at_ms: number; updated_at_ms: number; expires_at_ms: number;
  error_json: string | null; reservation: 'HELD' | 'CONVERTED' | 'RELEASED'; cleanup_pending: number; storage_charge_bytes: number; resume_enabled: number; auth_key_id: string | null;
};
type Position = { time: number; id: string };
type IntentRow = { transfer_id: string; file_id: string; object_id: string; version: string; size: number; sha256: string;
  auth_version: number; acl_version: number; created_at_ms: number };
type ResetRow = { transfer_id: string; resume_operation_id: string; direction: 'upload' | 'download'; old_lease_epoch: number;
  new_lease_epoch: number; old_durable_offset: number; old_durable_prefix_sha256: string; target_offset: number; target_prefix_sha256: string;
  connection_id: string; auth_version: number; task_revision: number; created_at_ms: number };
type ResumeOperationRow = { transfer_id: string; connection_id: string; request_fingerprint: string; old_lease_epoch: number;
  prepared_revision: number; result_json: string | null };

/** Only actor-bearing internal commands accept the coordinator's credential binding. */
function object(input: unknown, required: readonly string[], optional: readonly string[] = []): Record<string, unknown> {
  return strictObject(input, required, required.includes('expectedAuthVersion') ? [...optional, 'authKeyId'] : optional);
}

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
function failureMetadata(value: unknown): ErrorMetadata {
  const details = object(value, ['ok', 'code', 'message', 'retryable'], ['retryAfterMs']);
  if (details.ok !== false) throw new DatabaseError('DB_BAD_REQUEST');
  try { return createErrorMetadata({ code: details.code as string, message: details.message as string, retryable: details.retryable as boolean,
    ...(details.retryAfterMs === undefined ? {} : { retryAfterMs: details.retryAfterMs as number }) }); }
  catch { throw new DatabaseError('DB_BAD_REQUEST'); }
}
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
  private readonly inspectionCursors = new InspectionCursor();
  constructor(private readonly db: Database.Database, private readonly catalog: CatalogStore,
    private readonly audit: (event: string, userId: string | null, code: string) => void,
    private readonly resources: Readonly<ResourceLimits> = DEFAULT_RESOURCES, private readonly admitUpload: () => void = () => {},
    private readonly admitOrdinary: () => void = () => {}) {}

  private actor(data: Record<string, unknown>): Actor {
    const userId = identifier(data.userId), expectedAuthVersion = integer(data.expectedAuthVersion, 1, Number.MAX_SAFE_INTEGER);
    const row = this.db.prepare('SELECT enabled,auth_version,acl_version,quota_bytes FROM users WHERE id=?').get(userId) as {
      enabled: number; auth_version: number; acl_version: number; quota_bytes: number;
    } | undefined;
    if (!row || row.enabled !== 1 || row.auth_version !== expectedAuthVersion) throw new DatabaseError('AUTH_REQUIRED');
    const authKeyId = data.authKeyId === undefined ? undefined : identifier(data.authKeyId);
    if (authKeyId) this.keyActive(userId, authKeyId);
    return { userId, expectedAuthVersion, aclVersion: row.acl_version, quotaBytes: row.quota_bytes,
      ...(authKeyId ? { authKeyId } : {}) };
  }

  private keyActive(userId: string, keyId: string): void {
    const key = this.db.prepare("SELECT 1 FROM user_keys WHERE id=? AND user_id=? AND status='ACTIVE'").get(keyId, userId);
    if (!key) throw new DatabaseError('CREDENTIAL_REVOKED');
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
    if (row.auth_key_id) this.keyActive(row.user_id, row.auth_key_id);
    if (row.expires_at_ms <= Date.now()) throw new DatabaseError('TASK_EXPIRED');
    this.authorize({ userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion }, row);
  }
  private lease(row: TaskRow, connectionId: string, epoch: number, resetOperationId?: string): void {
    if (row.connection_id !== connectionId || row.lease_epoch !== epoch) throw new DatabaseError('STALE_LEASE');
    const intent = this.resetIntent(row.id);
    if (intent ? intent.resumeOperationId !== resetOperationId : resetOperationId !== undefined) throw new DatabaseError('STALE_LEASE');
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

  private resetIntent(transferId: string): TaskResetIntent | null {
    const row = this.db.prepare('SELECT * FROM transfer_reset_intents WHERE transfer_id=?').get(transferId) as ResetRow | undefined;
    return row ? { transferId: row.transfer_id, resumeOperationId: row.resume_operation_id, direction: row.direction,
      oldLeaseEpoch: String(row.old_lease_epoch), newLeaseEpoch: String(row.new_lease_epoch), oldDurableOffset: String(row.old_durable_offset),
      oldDurablePrefixSha256: row.old_durable_prefix_sha256, targetOffset: String(row.target_offset), targetPrefixSha256: row.target_prefix_sha256,
      connectionId: row.connection_id, authVersion: row.auth_version, taskRevision: String(row.task_revision), createdAtMs: row.created_at_ms } : null;
  }

  private resumeOperation(userId: string, operationId: string): ResumeOperationRow | undefined {
    return this.db.prepare('SELECT * FROM transfer_resume_operations WHERE user_id=? AND resume_operation_id=?')
      .get(userId, operationId) as ResumeOperationRow | undefined;
  }

  private resumable(row: TaskRow): void {
    if (row.resume_enabled !== 1) throw new DatabaseError('RESUME_DISABLED');
    if (TERMINAL.includes(row.state)) throw new DatabaseError('BAD_STATE');
  }

  private storedResume(operation: ResumeOperationRow, operationId: string): { request: ResumeRequestMetadata; evidence: ResumeEvidence } {
    try {
      if (typeof operation.request_fingerprint !== 'string' || Buffer.byteLength(operation.request_fingerprint) > 16 * 1024) throw new Error();
      const data = object(JSON.parse(operation.request_fingerprint), ['request', 'targetOffset', 'targetPrefixSha256', 'verifiedSize', 'verifiedSha256']);
      const request = parseResumeRequestMetadata(data.request);
      const size = decimal(data.verifiedSize, LIMITS.maxFileBytes), offset = decimal(data.targetOffset, size);
      const evidence = { targetOffset: String(offset), targetPrefixSha256: digest(data.targetPrefixSha256),
        verifiedSize: String(size), verifiedSha256: digest(data.verifiedSha256) };
      const epoch = integer(operation.old_lease_epoch, 0, Number.MAX_SAFE_INTEGER - 1);
      integer(operation.prepared_revision, 1, Number.MAX_SAFE_INTEGER); identifier(operation.connection_id); identifier(operation.transfer_id);
      if (request.resumeOperationId !== operationId || request.expectedLeaseEpoch !== String(epoch)
        || request.size !== evidence.verifiedSize || request.sha256 !== evidence.verifiedSha256
        || (offset === 0 && evidence.targetPrefixSha256 !== EMPTY_SHA256)
        || (request.direction === 'download' && offset > decimal(request.durableOffset, size))
        || JSON.stringify({ request, ...evidence }) !== operation.request_fingerprint) throw new Error();
      return { request, evidence };
    } catch { throw new DatabaseError('DB_CORRUPT'); }
  }

  private storedResult(row: TaskRow, operation: ResumeOperationRow, operationId: string): TaskResetCommitResult {
    const { request, evidence } = this.storedResume(operation, operationId);
    try {
      integer(operation.prepared_revision, 1, Number.MAX_SAFE_INTEGER - 1);
      this.resumeBinding(row, request);
      if (typeof operation.result_json !== 'string' || Buffer.byteLength(operation.result_json) > 16 * 1024) throw new Error();
      const data = object(JSON.parse(operation.result_json), ['task', 'lease']);
      const current = snapshot(row), saved = object(data.task, Object.keys(current));
      const updatedAtMs = integer(saved.updatedAtMs, row.created_at_ms, row.updated_at_ms);
      const expiresAtMs = integer(saved.expiresAtMs, row.created_at_ms, Number.MAX_SAFE_INTEGER);
      const task: TaskSnapshot = { ...current, state: data.lease === null ? 'INTERRUPTED' : 'READY',
        taskRevision: String(operation.prepared_revision + 1), leaseEpoch: String(operation.old_lease_epoch + 1),
        durableOffset: evidence.targetOffset, durablePrefixSha256: evidence.targetPrefixSha256, updatedAtMs, expiresAtMs, error: null };
      const lease = data.lease === null ? null : { leaseEpoch: task.leaseEpoch, connectionId: operation.connection_id, startOffset: evidence.targetOffset };
      const result = { task, lease };
      // Every saved field is either immutable task identity, fixed reset evidence, or a validated original timestamp.
      if (operation.transfer_id !== row.id || !isDeepStrictEqual(data, result)) throw new Error();
      return result;
    } catch { throw new DatabaseError('DB_CORRUPT'); }
  }

  private replayResult(row: TaskRow, operation: ResumeOperationRow, operationId: string): TaskResetCommitResult {
    const result = this.storedResult(row, operation, operationId);
    // An old result is evidence of a prior reset, never authority to reinstall its runtime.
    if (row.lease_epoch !== Number(result.task.leaseEpoch)
      || (result.lease ? row.connection_id !== operation.connection_id || !['READY', 'TRANSFERRING'].includes(row.state)
        : row.connection_id !== null || row.state !== 'INTERRUPTED' || row.task_revision !== Number(result.task.taskRevision))) {
      throw new DatabaseError('STALE_LEASE');
    }
    return result;
  }

  private resumeBinding(row: TaskRow, request: ResumeRequestMetadata): void {
    if (request.direction !== row.direction || request.clientOperationId !== row.client_operation_id) throw new DatabaseError('RESUME_MISMATCH');
    if (request.size !== String(row.expected_size) || request.sha256 !== row.sha256) throw new DatabaseError('SOURCE_CHANGED');
    if (request.direction === 'download') {
      const file = snapshot(row).file!;
      if (request.objectId !== file.objectId || request.version !== file.version) throw new DatabaseError('SOURCE_CHANGED');
    }
  }

  private resumeContent(actor: Actor, row: TaskRow): void {
    if (row.direction === 'upload') { this.reservation(row); return; }
    const file = snapshot(row).file!;
    const current = this.catalog.authorize({ userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion,
      resourceKind: 'file', resourceId: row.file_id, action: 'READ' }).file!;
    if (current.objectId !== file.objectId || current.version !== file.version || current.size !== file.size
      || current.sha256 !== file.sha256) throw new DatabaseError('SOURCE_CHANGED');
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

  private admission(actor: Actor, resuming = false): void {
    // A terminal upload still occupies an unfinished slot until physical cleanup is confirmed.
    // Otherwise repeatedly cancelling empty uploads could accumulate unbounded cleanup debt.
    const counts = this.db.prepare(`SELECT
      SUM(CASE WHEN state NOT IN (${terminalSql}) OR cleanup_pending=1 THEN 1 ELSE 0 END) AS unfinished,
      SUM(CASE WHEN user_id=? AND (state NOT IN (${terminalSql}) OR cleanup_pending=1) THEN 1 ELSE 0 END) AS userUnfinished,
      SUM(CASE WHEN connection_id IS NOT NULL AND state NOT IN (${terminalSql},'AWAITING_RECEIPT') THEN 1 ELSE 0 END) AS active,
      SUM(CASE WHEN user_id=? AND connection_id IS NOT NULL AND state NOT IN (${terminalSql},'AWAITING_RECEIPT') THEN 1 ELSE 0 END) AS userActive
      FROM transfers`).get(actor.userId, actor.userId) as { unfinished: number | null; userUnfinished: number | null; active: number | null; userActive: number | null };
    if ((counts.active ?? 0) >= this.resources.maxActiveTasks || (counts.userActive ?? 0) >= this.resources.maxUserActiveTasks
      || (!resuming && ((counts.unfinished ?? 0) >= this.resources.maxUnfinishedTasks
      || (counts.userUnfinished ?? 0) >= this.resources.maxUserUnfinishedTasks))) throw new DatabaseError('TASK_LIMIT');
  }

  begin(input: unknown, direction: 'upload' | 'download'): TaskBeginResult {
    const data = object(input, ['userId', 'expectedAuthVersion', 'connectionId', 'clientOperationId', ...(direction === 'upload' ? ['dirId', 'name', 'size', 'sha256'] : ['fileId'])], ['resumable']);
    if (data.resumable !== undefined && typeof data.resumable !== 'boolean') throw new DatabaseError('DB_BAD_REQUEST');
    const resumable = data.resumable === true;
    const connectionId = identifier(data.connectionId), operation = identifier(data.clientOperationId);
    const requested = direction === 'upload' ? { dirId: identifier(data.dirId), name: logicalName(data.name),
      size: decimal(data.size, LIMITS.maxFileBytes), sha256: digest(data.sha256) } : { fileId: identifier(data.fileId) };
    if ('size' in requested && requested.size === 0 && requested.sha256 !== EMPTY_SHA256) throw new DatabaseError('DB_BAD_REQUEST');
    return this.db.transaction(() => {
      const actor = this.actor(data);
      const previous = this.db.prepare('SELECT * FROM transfers WHERE user_id=? AND client_operation_id=?').get(actor.userId, operation) as TaskRow | undefined;
      if (previous) {
        const same = direction === previous.direction && previous.resume_enabled === Number(resumable) && ('fileId' in requested ? requested.fileId === previous.file_id
          : requested.dirId === previous.dir_id && requested.name === previous.name && requested.size === previous.expected_size && requested.sha256 === previous.sha256);
        if (!same) throw new DatabaseError('IDEMPOTENCY_CONFLICT');
        if (!TERMINAL.includes(previous.state)) this.active(actor, previous);
        return { task: snapshot(previous), lease: this.grant(previous, connectionId), created: false };
      }
      this.admitOrdinary();
      let file: TransferFile | null = null;
      if ('fileId' in requested) {
        file = this.catalog.authorize({ userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion,
          resourceKind: 'file', resourceId: requested.fileId, action: 'READ' }).file!;
        if (BigInt(file.size) > BigInt(LIMITS.maxFileBytes)) throw new DatabaseError('FILE_TOO_LARGE');
      } else {
        this.catalog.authorize({ userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion,
          resourceKind: 'directory', resourceId: requested.dirId, action: 'WRITE' });
        this.admitUpload();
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
        error_json,reservation,cleanup_pending,storage_charge_bytes,resume_enabled,auth_key_id) VALUES(?,?,?,?,?,?,0,1,'PREPARING',?,?,?,?,?,?,?,0,?,?,?,?,NULL,?,0,?,?,?)`)
        .run(id, actor.userId, operation, direction, connectionId, actor.expectedAuthVersion, dirId, name, name, size, sha256,
          file?.fileId ?? null, file ? JSON.stringify(file) : null, EMPTY_SHA256, now, now, now + DAY, direction === 'upload' ? 'HELD' : 'RELEASED', direction === 'upload' ? size : 0, Number(resumable), actor.authKeyId ?? null);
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
      if (this.resetIntent(row.id)) throw new DatabaseError('BAD_STATE');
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
      if (row.state !== 'TRANSFERRING' && !(row.resume_enabled === 1 && row.state === 'PAUSING') && !(row.direction === 'upload' && row.state === 'VERIFYING')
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

  pauseBegin(input: unknown): TaskSnapshot {
    const data = object(input, ['userId', 'expectedAuthVersion', 'transferId', 'connectionId', 'leaseEpoch']);
    const connectionId = identifier(data.connectionId), epoch = decimal(data.leaseEpoch, Number.MAX_SAFE_INTEGER, 1);
    return this.db.transaction(() => {
      const { actor, row } = this.owned(data); this.resumable(row); this.active(actor, row); this.lease(row, connectionId, epoch);
      if (!['READY', 'TRANSFERRING', 'PAUSING'].includes(row.state)) throw new DatabaseError('BAD_STATE');
      if (row.state !== 'PAUSING') {
        this.db.prepare("UPDATE transfers SET state='PAUSING',task_revision=?,updated_at_ms=? WHERE id=?")
          .run(this.nextRevision(row), this.now(row), row.id);
        this.audit('TASK_PAUSING', actor.userId, 'OK');
      }
      return snapshot(this.get(row.id));
    }).immediate();
  }

  suspend(input: unknown): TaskSnapshot {
    const data = object(input, ['userId', 'expectedAuthVersion', 'transferId', 'connectionId', 'leaseEpoch', 'state']);
    const connectionId = identifier(data.connectionId), epoch = decimal(data.leaseEpoch, Number.MAX_SAFE_INTEGER);
    if (data.state !== 'PAUSED' && data.state !== 'INTERRUPTED') throw new DatabaseError('DB_BAD_REQUEST');
    const state = data.state;
    return this.db.transaction(() => {
      const { actor, row } = this.owned(data); this.resumable(row); this.active(actor, row);
      if (row.connection_id === null && row.state === data.state && row.lease_epoch === epoch) return snapshot(row);
      this.lease(row, connectionId, epoch);
      if (this.resetIntent(row.id) || (data.state === 'PAUSED' ? row.state !== 'PAUSING'
        : !['PREPARING', 'READY', 'TRANSFERRING', 'PAUSING'].includes(row.state))) throw new DatabaseError('BAD_STATE');
      this.db.prepare('UPDATE transfers SET state=?,connection_id=NULL,task_revision=?,updated_at_ms=? WHERE id=?')
        .run(data.state, this.nextRevision(row), this.now(row), row.id);
      this.audit('TASK_SUSPENDED', actor.userId, state);
      return snapshot(this.get(row.id));
    }).immediate();
  }

  resumeLookup(input: unknown): ResumeLookupResult {
    const data = object(input, ['userId', 'expectedAuthVersion', 'transferId', 'connectionId', 'request']);
    const connectionId = identifier(data.connectionId);
    let request: ResumeRequestMetadata;
    try { request = parseResumeRequestMetadata(data.request); } catch { throw new DatabaseError('DB_BAD_REQUEST'); }
    const epoch = decimal(request.expectedLeaseEpoch, Number.MAX_SAFE_INTEGER);
    return this.db.transaction((): ResumeLookupResult => {
      const { actor, row } = this.owned(data), terminal = TERMINAL.includes(row.state);
      if (!terminal) { this.resumable(row); this.active(actor, row); }
      const operation = this.resumeOperation(actor.userId, request.resumeOperationId);
      const stored = operation ? this.storedResume(operation, request.resumeOperationId) : null;
      if (operation && (operation.transfer_id !== row.id || !isDeepStrictEqual(stored!.request, request))) throw new DatabaseError('IDEMPOTENCY_CONFLICT');
      this.resumeBinding(row, request);
      // A tombstone is an owned fact, even after ACL/auth-version/lease changes; it never supplies a lease.
      if (terminal) return { kind: 'terminal', task: snapshot(row), lease: null };
      this.resumeContent(actor, row);
      if (!operation) {
        if (row.lease_epoch !== epoch) throw new DatabaseError('STALE_LEASE');
        return { kind: 'absent', task: snapshot(row) };
      }
      if (operation.connection_id !== connectionId) throw new DatabaseError('STALE_LEASE');
      if (operation.result_json !== null) return { kind: 'completed', result: this.replayResult(row, operation, request.resumeOperationId) };
      const intent = this.resetIntent(row.id);
      if (!intent || intent.resumeOperationId !== request.resumeOperationId || row.state !== 'PREPARING'
        || row.connection_id !== connectionId || row.lease_epoch !== epoch || row.task_revision !== operation.prepared_revision) throw new DatabaseError('STALE_LEASE');
      const target = decimal(stored!.evidence.targetOffset, LIMITS.maxFileBytes);
      if (target !== (request.direction === 'upload' ? row.durable_offset : Math.min(row.durable_offset, Number(request.durableOffset)))
        || (target === row.durable_offset && stored!.evidence.targetPrefixSha256 !== row.durable_prefix_sha256)
        || (request.direction === 'download' && String(target) === request.durableOffset
          && stored!.evidence.targetPrefixSha256 !== request.durablePrefixSha256)) throw new DatabaseError('DB_CORRUPT');
      const expected: TaskResetIntent = { transferId: row.id, resumeOperationId: request.resumeOperationId, direction: row.direction,
        oldLeaseEpoch: String(epoch), newLeaseEpoch: String(epoch + 1), oldDurableOffset: String(row.durable_offset),
        oldDurablePrefixSha256: row.durable_prefix_sha256, targetOffset: stored!.evidence.targetOffset,
        targetPrefixSha256: stored!.evidence.targetPrefixSha256, connectionId, authVersion: actor.expectedAuthVersion,
        taskRevision: String(row.task_revision), createdAtMs: row.updated_at_ms };
      if (!isDeepStrictEqual(intent, expected)) throw new DatabaseError('DB_CORRUPT');
      return { kind: 'prepared', task: snapshot(row), intent, evidence: stored!.evidence };
    })();
  }

  resumePrepare(input: unknown): ResumePrepareResult {
    const data = object(input, ['userId', 'expectedAuthVersion', 'transferId', 'connectionId', 'request',
      'targetOffset', 'targetPrefixSha256', 'verifiedSize', 'verifiedSha256']);
    const connectionId = identifier(data.connectionId);
    let request: ReturnType<typeof parseResumeRequestMetadata>;
    try { request = parseResumeRequestMetadata(data.request); } catch { throw new DatabaseError('DB_BAD_REQUEST'); }
    const epoch = decimal(request.expectedLeaseEpoch, Number.MAX_SAFE_INTEGER), operationId = identifier(request.resumeOperationId);
    const offset = decimal(data.targetOffset, LIMITS.maxFileBytes), sha256 = digest(data.targetPrefixSha256);
    const size = decimal(data.verifiedSize, LIMITS.maxFileBytes), fullHash = digest(data.verifiedSha256);
    if (offset === 0 && sha256 !== EMPTY_SHA256) throw new DatabaseError('DB_BAD_REQUEST');
    // parseResumeRequestMetadata returns fields in canonical order and normalizes UUIDs.
    const fingerprint = JSON.stringify({ request, targetOffset: String(offset), targetPrefixSha256: sha256,
      verifiedSize: String(size), verifiedSha256: fullHash });
    return this.db.transaction(() => {
      const { actor, row } = this.owned(data); this.resumable(row); this.active(actor, row);
      const previous = this.resumeOperation(actor.userId, operationId);
      if (previous) {
        if (previous.transfer_id !== row.id || previous.request_fingerprint !== fingerprint) throw new DatabaseError('IDEMPOTENCY_CONFLICT');
        if (previous.connection_id !== connectionId) throw new DatabaseError('STALE_LEASE');
        if (previous.result_json !== null) {
          const completed = this.replayResult(row, previous, operationId);
          return { task: completed.task, intent: null, completed };
        }
        const intent = this.resetIntent(row.id);
        if (!intent || intent.resumeOperationId !== operationId || row.state !== 'PREPARING'
          || row.lease_epoch !== epoch || row.task_revision !== previous.prepared_revision || row.connection_id !== connectionId) throw new DatabaseError('STALE_LEASE');
        return { task: snapshot(row), intent, completed: null };
      }
      if (row.lease_epoch !== epoch) throw new DatabaseError('STALE_LEASE');
      if (this.resetIntent(row.id)) throw new DatabaseError('RESUME_IN_PROGRESS');
      if (!['PAUSED', 'INTERRUPTED'].includes(row.state) || row.connection_id !== null) throw new DatabaseError('BAD_STATE');
      if (request.direction !== row.direction || request.clientOperationId !== row.client_operation_id) throw new DatabaseError('RESUME_MISMATCH');
      if (size !== row.expected_size || request.size !== String(row.expected_size) || fullHash !== row.sha256 || request.sha256 !== row.sha256) throw new DatabaseError('SOURCE_CHANGED');
      this.admitOrdinary();
      if (row.direction === 'upload') {
        this.admitUpload();
        this.reservation(row);
        if (offset !== row.durable_offset) throw new DatabaseError('OFFSET_MISMATCH');
      } else {
        if (request.direction !== 'download') throw new DatabaseError('RESUME_MISMATCH');
        const file = JSON.parse(row.file_snapshot!) as TransferFile;
        const current = this.catalog.authorize({ userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion,
          resourceKind: 'file', resourceId: row.file_id, action: 'READ' }).file!;
        if (request.objectId !== file.objectId || request.version !== file.version || current.objectId !== file.objectId
          || current.version !== file.version || current.size !== file.size || current.sha256 !== file.sha256) throw new DatabaseError('SOURCE_CHANGED');
        const localOffset = decimal(request.durableOffset, row.expected_size);
        if (offset !== Math.min(row.durable_offset, localOffset)) throw new DatabaseError('OFFSET_MISMATCH');
        if (offset === localOffset && sha256 !== request.durablePrefixSha256) throw new DatabaseError('HASH_MISMATCH');
      }
      if (offset === row.durable_offset && sha256 !== row.durable_prefix_sha256) throw new DatabaseError('HASH_MISMATCH');
      if (epoch >= Number.MAX_SAFE_INTEGER) throw new DatabaseError('DB_VERSION_EXHAUSTED');
      const count = this.db.prepare('SELECT COUNT(*) AS n FROM transfer_resume_operations WHERE transfer_id=?').get(row.id) as { n: number };
      if (count.n >= 256) throw new DatabaseError('RESUME_LIMIT');
      this.admission(actor, true);
      const revision = this.nextRevision(row), now = this.now(row);
      this.db.prepare(`INSERT INTO transfer_resume_operations(user_id,resume_operation_id,transfer_id,connection_id,request_fingerprint,
        old_lease_epoch,prepared_revision,result_json,created_at_ms) VALUES(?,?,?,?,?,?,?,NULL,?)`)
        .run(actor.userId, operationId, row.id, connectionId, fingerprint, epoch, revision, now);
      this.db.prepare(`INSERT INTO transfer_reset_intents(transfer_id,resume_operation_id,direction,old_lease_epoch,new_lease_epoch,
        old_durable_offset,old_durable_prefix_sha256,target_offset,target_prefix_sha256,connection_id,auth_version,task_revision,created_at_ms)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(row.id, operationId, row.direction, epoch, epoch + 1, row.durable_offset,
        row.durable_prefix_sha256, offset, sha256, connectionId, actor.expectedAuthVersion, revision, now);
      this.db.prepare("UPDATE transfers SET state='PREPARING',connection_id=?,task_revision=?,updated_at_ms=?,auth_key_id=? WHERE id=?")
        .run(connectionId, revision, now, actor.authKeyId ?? null, row.id);
      this.audit('TASK_RESET_PREPARED', actor.userId, 'OK');
      return { task: snapshot(this.get(row.id)), intent: this.resetIntent(row.id), completed: null };
    }).immediate();
  }

  resetCommit(input: unknown): TaskResetCommitResult {
    const data = object(input, ['userId', 'expectedAuthVersion', 'transferId', 'connectionId', 'expectedLeaseEpoch', 'resumeOperationId',
      'taskRevision', 'verifiedOffset', 'verifiedPrefixSha256', 'mode']);
    const connectionId = identifier(data.connectionId), operationId = identifier(data.resumeOperationId);
    const epoch = decimal(data.expectedLeaseEpoch, Number.MAX_SAFE_INTEGER), revision = decimal(data.taskRevision, Number.MAX_SAFE_INTEGER, 1);
    const offset = decimal(data.verifiedOffset, LIMITS.maxFileBytes), sha256 = digest(data.verifiedPrefixSha256);
    if (data.mode !== 'online' && data.mode !== 'recovery') throw new DatabaseError('DB_BAD_REQUEST');
    return this.db.transaction(() => {
      const { actor, row } = this.owned(data); this.resumable(row); this.active(actor, row);
      const operation = this.resumeOperation(actor.userId, operationId);
      if (!operation || operation.transfer_id !== row.id || operation.connection_id !== connectionId) throw new DatabaseError('STALE_LEASE');
      if (operation.old_lease_epoch !== epoch || operation.prepared_revision !== revision) throw new DatabaseError('STALE_LEASE');
      if (operation.result_json !== null) {
        const result = this.replayResult(row, operation, operationId);
        if (result.task.durableOffset !== String(offset) || result.task.durablePrefixSha256 !== sha256
          || (result.lease !== null) !== (data.mode === 'online')) throw new DatabaseError('IDEMPOTENCY_CONFLICT');
        return result;
      }
      const intent = this.resetIntent(row.id);
      if (!intent || row.state !== 'PREPARING' || row.task_revision !== revision || intent.taskRevision !== String(revision)
        || intent.resumeOperationId !== operationId || intent.oldLeaseEpoch !== String(epoch) || intent.newLeaseEpoch !== String(epoch + 1)
        || intent.connectionId !== connectionId || intent.authVersion !== actor.expectedAuthVersion
        || intent.oldDurableOffset !== String(row.durable_offset) || intent.oldDurablePrefixSha256 !== row.durable_prefix_sha256) throw new DatabaseError('STALE_LEASE');
      this.lease(row, connectionId, epoch, operationId);
      if (intent.targetOffset !== String(offset)) throw new DatabaseError('OFFSET_MISMATCH');
      if (intent.targetPrefixSha256 !== sha256) throw new DatabaseError('HASH_MISMATCH');
      if (row.direction === 'upload') this.reservation(row);
      else {
        const file = JSON.parse(row.file_snapshot!) as TransferFile;
        const current = this.catalog.authorize({ userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion,
          resourceKind: 'file', resourceId: row.file_id, action: 'READ' }).file!;
        if (current.objectId !== file.objectId || current.version !== file.version || current.size !== file.size
          || current.sha256 !== file.sha256) throw new DatabaseError('SOURCE_CHANGED');
      }
      this.db.prepare(`UPDATE transfers SET state=?,connection_id=?,lease_epoch=?,durable_offset=?,durable_prefix_sha256=?,
        task_revision=?,updated_at_ms=? WHERE id=?`).run(data.mode === 'online' ? 'READY' : 'INTERRUPTED',
        data.mode === 'online' ? connectionId : null, epoch + 1, offset, sha256, this.nextRevision(row), this.now(row), row.id);
      const current = this.get(row.id), result = { task: snapshot(current), lease: this.grant(current, connectionId) };
      this.db.prepare('UPDATE transfer_resume_operations SET result_json=? WHERE user_id=? AND resume_operation_id=?')
        .run(JSON.stringify(result), actor.userId, operationId);
      this.db.prepare('DELETE FROM transfer_reset_intents WHERE transfer_id=?').run(row.id);
      this.audit('TASK_RESET_COMMITTED', actor.userId, 'OK');
      return result;
    }).immediate();
  }

  expireUnfinished(input: unknown): { tasks: TaskSnapshot[] } {
    const data = object(input, [], ['limit']), limit = integer(data.limit === undefined ? 20 : data.limit, 1, 20);
    return this.db.transaction(() => {
      const rows = this.db.prepare(`SELECT * FROM transfers WHERE state NOT IN (${terminalSql})
        AND expires_at_ms<=? ORDER BY expires_at_ms,id LIMIT ?`).all(Date.now(), limit) as TaskRow[];
      return { tasks: rows.map(row => this.terminateRow(row, 'EXPIRED', failure('TASK_EXPIRED', '未完成任务已过期，请重新创建任务。'))) };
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
          .run(this.nextRevision(row), now, row.resume_enabled === 1 ? row.expires_at_ms : Math.min(now + DAY, row.created_at_ms + 7 * DAY), row.id);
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
    this.db.prepare('DELETE FROM transfer_reset_intents WHERE transfer_id=?').run(row.id);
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
        const reset = this.resetIntent(row.id);
        if (row.state === 'PREPARING' && row.lease_epoch === 0) this.lease(row, connectionId, 0, reset?.resumeOperationId);
        else { if (epoch === undefined) throw new DatabaseError('STALE_LEASE'); this.lease(row, connectionId, epoch, reset?.resumeOperationId); }
      }
      return this.terminateRow(row, 'CANCELLED', failure('CANCELLED', '任务已取消。'));
    }).immediate();
  }

  terminate(input: unknown): TaskSnapshot {
    const data = object(input, ['transferId', 'connectionId', 'leaseEpoch', 'state', 'error'], ['expectedResetOperationId']);
    const id = identifier(data.transferId), connectionId = identifier(data.connectionId), epoch = decimal(data.leaseEpoch, Number.MAX_SAFE_INTEGER);
    const resetOperationId = data.expectedResetOperationId === undefined ? undefined : identifier(data.expectedResetOperationId);
    if (!['FAILED', 'CANCELLED', 'EXPIRED'].includes(data.state as string)) throw new DatabaseError('DB_BAD_REQUEST');
    const error = failureMetadata(data.error);
    return this.db.transaction(() => {
      const row = this.get(id);
      if (!TERMINAL.includes(row.state)) this.lease(row, connectionId, epoch, resetOperationId);
      return this.terminateRow(row, data.state as 'FAILED' | 'CANCELLED' | 'EXPIRED', error);
    }).immediate();
  }

  recoveryFail(input: unknown): TaskSnapshot {
    const data = object(input, ['transferId', 'expectedTaskRevision', 'expectedLeaseEpoch', 'expectedConnectionId', 'expectedResetOperationId', 'error']);
    const id = identifier(data.transferId), revision = decimal(data.expectedTaskRevision, Number.MAX_SAFE_INTEGER, 1);
    const epoch = decimal(data.expectedLeaseEpoch, Number.MAX_SAFE_INTEGER);
    const connectionId = data.expectedConnectionId === null ? null : identifier(data.expectedConnectionId);
    const operationId = data.expectedResetOperationId === null ? null : identifier(data.expectedResetOperationId);
    const error = failureMetadata(data.error);
    return this.db.transaction(() => {
      const row = this.get(id), intent = this.resetIntent(id);
      // Do not exempt terminal rows: old evidence must not authorize cleanup after any intervening transition.
      if (row.task_revision !== revision || row.lease_epoch !== epoch || row.connection_id !== connectionId
        || (intent?.resumeOperationId ?? null) !== operationId) throw new DatabaseError('STALE_LEASE');
      return this.terminateRow(row, 'FAILED', error);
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

  /** Same transaction as the key tombstone, including paused and resetting leases. */
  invalidateKey(userId: string, keyId: string): void {
    const rows = this.db.prepare(`SELECT * FROM transfers WHERE user_id=? AND auth_key_id=? AND state NOT IN (${terminalSql})`).all(userId, keyId) as TaskRow[];
    for (const row of rows) this.terminateRow(row, 'CANCELLED', failure('CREDENTIAL_REVOKED', '任务所用公钥已撤销。'));
  }

  /** Same transaction as explicit file retirement; uploads and terminal history survive. */
  invalidateFile(fileId: string): number {
    const rows = this.db.prepare(`SELECT * FROM transfers WHERE direction='download' AND file_id=? AND state NOT IN (${terminalSql})`).all(fileId) as TaskRow[];
    for (const row of rows) this.terminateRow(row, 'FAILED', failure('FILE_RETIRED', '文件已由维护者退役。'));
    return rows.length;
  }

  inspect(input: unknown): TaskInspectionPage {
    const data = object(input, [], ['cursor', 'limit']), limit = integer(data.limit ?? 10, 1, 10);
    const position = this.inspectionCursors.decode(data.cursor, 'tasks');
    return this.db.transaction(() => {
      const rows = this.db.prepare('SELECT * FROM transfers WHERE (created_at_ms,id)>(?,?) ORDER BY created_at_ms,id LIMIT ?')
        .all(position.time, position.id, limit + 1) as TaskRow[];
      const tasks: TaskInspection[] = rows.slice(0, limit).map(row => ({ transferId: row.id, userId: row.user_id,
        direction: row.direction, state: row.state, fileId: row.file_id, dirId: row.dir_id, size: String(row.expected_size),
        durableOffset: String(row.durable_offset), createdAtMs: row.created_at_ms, updatedAtMs: row.updated_at_ms,
        expiresAtMs: row.expires_at_ms, cleanupPending: row.cleanup_pending === 1, storageChargeBytes: String(row.storage_charge_bytes),
        errorCode: row.error_json === null ? null : failureMetadata(JSON.parse(row.error_json)).code }));
      const last = rows[Math.min(rows.length, limit) - 1];
      return { tasks, nextCursor: last && rows.length > limit
        ? this.inspectionCursors.encode('tasks', { time: last.created_at_ms, id: last.id }) : null };
    })();
  }

  pruneHistory(input: unknown): TaskHistoryPruned {
    const data = object(input, [], ['limit', 'protectedTransferIds']), limit = integer(data.limit === undefined ? 100 : data.limit, 1, 100);
    const protectedIds = data.protectedTransferIds === undefined ? [] : data.protectedTransferIds;
    if (!Array.isArray(protectedIds) || protectedIds.length > 128) throw new DatabaseError('DB_BAD_REQUEST');
    const ids = protectedIds.map(identifier);
    if (new Set(ids).size !== ids.length) throw new DatabaseError('DB_BAD_REQUEST');
    return this.db.transaction(() => {
      const now = integer(Date.now(), 0, Number.MAX_SAFE_INTEGER), retentionMs = 7 * DAY;
      // Expiry alone is insufficient: preserve seven full days after the last
      // terminal transition even if an old/corrupt deadline was shortened.
      const rows = this.db.prepare(`SELECT t.id,t.user_id FROM transfers t WHERE ${historySql}
        ${ids.length ? `AND t.id NOT IN (${ids.map(() => '?').join(',')})` : ''}
        ORDER BY expires_at_ms,id LIMIT ?`).all(now - retentionMs, now, ...ids, limit) as { id: string; user_id: string }[];
      return this.pruneRows(rows);
    }).immediate();
  }

  private pruneRows(rows: readonly { id: string; user_id: string }[]): TaskHistoryPruned {
    const result: TaskHistoryPruned = { tasks: 0, resumeOperations: 0, receipts: 0, commitIntents: 0, retentionMs: 7 * DAY };
    for (const row of rows) {
      result.resumeOperations += this.db.prepare('DELETE FROM transfer_resume_operations WHERE transfer_id=?').run(row.id).changes;
      result.receipts += this.db.prepare('DELETE FROM download_receipts WHERE transfer_id=?').run(row.id).changes;
      result.commitIntents += this.db.prepare('DELETE FROM upload_commit_intents WHERE transfer_id=?').run(row.id).changes;
      if (this.db.prepare('DELETE FROM transfers WHERE id=?').run(row.id).changes !== 1) throw new DatabaseError('DB_CORRUPT');
      this.audit('TASK_HISTORY_PRUNED', row.user_id, 'OK'); result.tasks++;
    }
    return result;
  }

  private recoveryRecord(row: TaskRow): TaskRecoveryRecord {
    return { task: snapshot(row), userId: row.user_id, connectionId: row.connection_id, expectedAuthVersion: row.auth_version,
      cleanupPending: row.cleanup_pending === 1, storageChargeBytes: String(row.storage_charge_bytes), commitIntent: this.intent(row.id),
      resumable: row.resume_enabled === 1, resetIntent: this.resetIntent(row.id) };
  }

  maintenanceBatch(input: unknown): TaskMaintenancePage {
    const data = object(input, [], ['cursor', 'limit', 'protectedTransferIds']), limit = integer(data.limit === undefined ? 100 : data.limit, 1, 100);
    const protectedIds = data.protectedTransferIds === undefined ? [] : data.protectedTransferIds;
    if (!Array.isArray(protectedIds) || protectedIds.length > 256) throw new DatabaseError('DB_BAD_REQUEST');
    const ids = protectedIds.map(identifier); if (new Set(ids).size !== ids.length) throw new DatabaseError('DB_BAD_REQUEST');
    const position = data.cursor === undefined ? { time: 0, id: '' } : this.decodeCursor(data.cursor, 'maintenance', null);
    return this.db.transaction(() => {
      const now = integer(Date.now(), 0, Number.MAX_SAFE_INTEGER);
      const rows = this.db.prepare(`SELECT t.* FROM transfers t WHERE
        ((t.state NOT IN (${terminalSql}) AND t.expires_at_ms<=?) OR (t.state IN (${terminalSql}) AND t.cleanup_pending=1)
        OR (${historySql} ${ids.length ? `AND t.id NOT IN (${ids.map(() => '?').join(',')})` : ''}))
        AND (t.created_at_ms,t.id)>(?,?) ORDER BY t.created_at_ms,t.id LIMIT ?`)
        .all(now, now - 7 * DAY, now, ...ids, position.time, position.id, limit) as TaskRow[];
      const records: TaskRecoveryRecord[] = [], prune: TaskRow[] = []; let expired = 0;
      for (const row of rows) {
        if (!TERMINAL.includes(row.state)) {
          this.terminateRow(row, 'EXPIRED', failure('TASK_EXPIRED', '未完成任务已过期，请重新创建任务。')); expired++;
          records.push(this.recoveryRecord(this.get(row.id)));
        } else if (row.cleanup_pending === 1) records.push(this.recoveryRecord(row));
        else prune.push(row);
      }
      const last = rows.at(-1);
      return { examined: rows.length, expired, records, pruned: this.pruneRows(prune),
        nextCursor: last && rows.length === limit ? this.encodeCursor('maintenance', null, { time: last.created_at_ms, id: last.id }) : null };
    }).immediate();
  }

  private encodeCursor(scope: string, actor: Actor | null, position: Position): string {
    const payload = Buffer.from(JSON.stringify({ scope, userId: actor?.userId ?? null, authVersion: actor?.expectedAuthVersion ?? null,
      aclVersion: actor?.aclVersion ?? null, expiresAt: ['recovery', 'maintenance'].includes(scope) && actor === null ? null : Date.now() + 300_000, position }));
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
    if (data.authVersion !== (actor?.expectedAuthVersion ?? null) || data.aclVersion !== (actor?.aclVersion ?? null)) throw new DatabaseError('CURSOR_EXPIRED');
    if (['recovery', 'maintenance'].includes(scope) && actor === null) {
      if (data.expiresAt !== null) throw new DatabaseError('CURSOR_INVALID');
    } else if (typeof data.expiresAt !== 'number' || !Number.isSafeInteger(data.expiresAt) || data.expiresAt <= Date.now()) throw new DatabaseError('CURSOR_EXPIRED');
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
      const item = recovery ? this.recoveryRecord(row) : snapshot(row);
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
