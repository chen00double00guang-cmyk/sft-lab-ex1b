import type { BigIntStats } from 'node:fs';
import type { FileHandle } from 'node:fs/promises';
import type { DatabaseClient } from '../db/client.js';
import { DatabaseError, type TaskRecoveryRecord } from '../db/types.js';
import { StorageError, type FileIdentity, type ServerFiles } from '../../../../packages/storage/src/server-files.js';
import type { HashPool } from '../../../../packages/storage/src/hash-pool.js';
import { EMPTY_SHA256, type TaskSnapshot } from '../../../../packages/protocol/src/transfer-messages.js';
import { transferError } from './common.js';

/** The exclusive task owner may supply these persisted facts during startup or
 * while draining an interrupted online reset. No runtime may access that task.
 */
export type RetainedTaskRecord = Pick<TaskRecoveryRecord, 'task' | 'userId' | 'connectionId' | 'expectedAuthVersion'
  | 'resumable' | 'commitIntent' | 'resetIntent'>;

// Only successful read-only observations produce this marker. Storage, worker,
// close and DB failures cannot become permission to discard recovery evidence.
class RecoveryDamage extends Error {
  constructor(readonly code: string) { super(code); }
}

function identity(stat: BigIntStats): FileIdentity {
  return { dev: String(stat.dev), ino: String(stat.ino), size: Number(stat.size),
    mtimeNs: String(stat.mtimeNs), ctimeNs: String(stat.ctimeNs) };
}
function unchanged(actual: FileIdentity, expected: FileIdentity): void {
  for (const key of ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs'] as const) {
    if (actual[key] !== expected[key]) throw new DatabaseError('STORAGE_CHANGED');
  }
}

/** Exclusive retained-task verification. No runtime or network lease is created. */
export class StartupRecovery {
  constructor(private readonly db: DatabaseClient, private readonly files: ServerFiles, private readonly hashes: HashPool,
    private readonly check?: () => void) {}

  async expire(): Promise<void> {
    while ((await this.db.call('tasks.expireUnfinished', { limit: 20 })).tasks.length) { /* Bounded transactions; no retained result list. */ }
  }
  async checkExpiry(record: RetainedTaskRecord): Promise<void> {
    if (record.task.expiresAtMs === null) throw new DatabaseError('DB_CORRUPT');
    if (record.task.expiresAtMs <= Date.now()) {
      await this.expire();
      // Expiration changed the row revision. A later startup reads its terminal
      // facts; this stale record must never authorize physical cleanup.
      throw new DatabaseError('TASK_EXPIRED');
    }
  }
  private async mutationFailed(error: unknown): Promise<never> {
    // The deadline can pass between the last preflight and the DB transaction.
    // Persist expiry, but leave physical cleanup to a fresh recovery record.
    if (error instanceof DatabaseError && error.code === 'TASK_EXPIRED') await this.expire();
    throw error;
  }
  private async current(record: RetainedTaskRecord): Promise<void> {
    this.check?.();
    try { await this.authorizedCurrent(record); }
    catch (error) {
      if (error instanceof DatabaseError && ['AUTH_REQUIRED', 'RESOURCE_NOT_FOUND'].includes(error.code)) throw new RecoveryDamage(error.code);
      throw error;
    }
    this.check?.();
  }
  private async authorizedCurrent(record: RetainedTaskRecord): Promise<void> {
    await this.checkExpiry(record);
    const actor = { userId: record.userId, expectedAuthVersion: record.expectedAuthVersion }, task = record.task;
    const actual = await this.db.call('tasks.get', { ...actor, transferId: task.transferId });
    if (actual.taskRevision !== task.taskRevision || actual.leaseEpoch !== task.leaseEpoch || actual.state !== task.state) {
      throw new DatabaseError('STALE_LEASE');
    }
    const authorized = await this.db.call('catalog.authorize', { ...actor,
      resourceKind: task.direction === 'upload' ? 'directory' : 'file',
      resourceId: task.direction === 'upload' ? task.dirId : task.file.fileId, action: task.direction === 'upload' ? 'WRITE' : 'READ' });
    if (task.direction === 'download') {
      if (!authorized.file) throw new RecoveryDamage('SOURCE_CHANGED');
      for (const key of ['fileId', 'dirId', 'objectId', 'version', 'name', 'size', 'sha256', 'committedAtMs'] as const) {
        if (authorized.file[key] !== task.file[key]) throw new RecoveryDamage('SOURCE_CHANGED');
      }
    }
    await this.checkExpiry(record);
  }
  private async recheck(open: () => Promise<FileHandle>, expected: FileIdentity, singleLink: boolean): Promise<void> {
    const file = await open();
    try {
      const stat = await file.stat({ bigint: true });
      if (singleLink && stat.nlink !== 1n) throw new DatabaseError('STORAGE_UNSAFE_PATH');
      unchanged(identity(stat), expected);
    } finally { await this.files.closeOwned(file); }
  }
  private async upload(record: RetainedTaskRecord, offset: number, sha256: string): Promise<void> {
    const task = record.task, open = () => this.files.openStaging(task.transferId, { readOnly: true });
    let file: FileHandle | undefined;
    try { file = await open(); }
    catch (error) {
      if (!(error instanceof StorageError) || error.code !== 'STORAGE_NOT_FOUND') throw error;
      if (await this.files.stagingPresence(task.transferId) !== 'absent') throw new DatabaseError('STORAGE_CHANGED');
      // BEGIN may have committed before the exclusive staging create. Epoch 0
      // proves no READY lease existed; retain that same fact on later restarts.
      if (task.leaseEpoch === '0'
        && offset === 0 && task.durablePrefixSha256 === EMPTY_SHA256 && !record.commitIntent && !record.resetIntent
        && ['PREPARING', 'INTERRUPTED'].includes(task.state)) return;
      throw new RecoveryDamage('STORAGE_NOT_FOUND');
    }
    try {
      const stat = await file.stat({ bigint: true });
      if (stat.nlink !== 1n) throw new DatabaseError('STORAGE_UNSAFE_PATH');
      if (stat.size < BigInt(offset) || stat.size > BigInt(task.size)) {
        await this.recheck(open, identity(stat), true);
        throw new RecoveryDamage('SIZE_MISMATCH');
      }
      const owned = file; file = undefined;
      const checked = await this.hashes.hash(owned, { mode: 'prefix', prefixBytes: offset }, { expectedIdentity: identity(stat) });
      await this.recheck(open, checked.identity, true);
      if (checked.sha256 !== sha256) throw new RecoveryDamage('HASH_MISMATCH');
    } finally { await this.files.closeOwned(file); }
  }
  private async download(record: RetainedTaskRecord, offset: number, sha256: string): Promise<void> {
    const task = record.task; if (task.direction !== 'download') throw new DatabaseError('DB_CORRUPT');
    const open = () => this.files.openObject(task.file.objectId);
    let file: FileHandle | undefined;
    try { file = await open(); }
    catch (error) {
      if (!(error instanceof StorageError) || error.code !== 'STORAGE_NOT_FOUND') throw error;
      if (await this.files.objectPresence(task.file.objectId) !== 'absent') throw new DatabaseError('STORAGE_CHANGED');
      throw new RecoveryDamage('STORAGE_NOT_FOUND');
    }
    let full;
    try {
      const stat = await file.stat({ bigint: true });
      if (stat.size !== BigInt(task.size)) {
        await this.recheck(open, identity(stat), false);
        throw new RecoveryDamage('SIZE_MISMATCH');
      }
      const owned = file; file = undefined;
      full = await this.hashes.hash(owned, { mode: 'full', expectedSize: Number(task.size) }, { expectedIdentity: identity(stat) });
    } finally { await this.files.closeOwned(file); }
    await this.recheck(open, full.identity, false);
    if (full.sha256 !== task.sha256) throw new RecoveryDamage('HASH_MISMATCH');
    const prefix = await this.hashes.hash(await open(), { mode: 'prefix', prefixBytes: offset, expectedFileSize: Number(task.size) },
      { expectedIdentity: full.identity });
    await this.recheck(open, full.identity, false);
    if (prefix.sha256 !== sha256) throw new RecoveryDamage('HASH_MISMATCH');
  }
  async retain(record: RetainedTaskRecord): Promise<TaskSnapshot | null> {
    if (!record.resumable) throw new DatabaseError('DB_CORRUPT');
    const task = record.task, intent = record.resetIntent;
    if (intent && (task.state !== 'PREPARING' || record.commitIntent || intent.transferId !== task.transferId
      || intent.direction !== task.direction || intent.connectionId !== record.connectionId || intent.authVersion !== record.expectedAuthVersion
      || intent.taskRevision !== task.taskRevision || intent.oldLeaseEpoch !== task.leaseEpoch
      || BigInt(intent.newLeaseEpoch) !== BigInt(task.leaseEpoch) + 1n || intent.oldDurableOffset !== task.durableOffset
      || intent.oldDurablePrefixSha256 !== task.durablePrefixSha256 || BigInt(intent.targetOffset) > BigInt(task.durableOffset))) {
      throw new DatabaseError('DB_CORRUPT');
    }
    const offset = Number(intent?.targetOffset ?? task.durableOffset), sha256 = intent?.targetPrefixSha256 ?? task.durablePrefixSha256;
    try {
      await this.current(record);
      if (task.direction === 'upload') await this.upload(record, offset, sha256); else await this.download(record, offset, sha256);
      await this.current(record);
    } catch (error) {
      if (!(error instanceof RecoveryDamage)) throw error;
      await this.checkExpiry(record);
      return await this.db.call('tasks.recoveryFail', { transferId: task.transferId, expectedTaskRevision: task.taskRevision,
        expectedLeaseEpoch: task.leaseEpoch, expectedConnectionId: record.connectionId,
        expectedResetOperationId: intent?.resumeOperationId ?? null, error: transferError(error.code) }, { beforeDispatch: () => this.check?.() });
    }
    if (intent) {
      // After entering the mutation primitive every error is uncertain. Never
      // terminalize or clean up this intent based on an exception's code.
      if (task.direction === 'upload') {
        const reset = await this.hashes.runBounded(signal => this.files.resetStaging(task.transferId,
          { offset, expectedPrefixSha256: sha256, expectedSize: Number(task.size), signal }));
        await this.files.closeOwned(reset.file);
        await this.recheck(() => this.files.openStaging(task.transferId, { readOnly: true }), reset.identity, true);
      }
      await this.current(record);
      await this.db.call('tasks.resetCommit', { userId: record.userId, expectedAuthVersion: record.expectedAuthVersion,
        connectionId: intent.connectionId, transferId: task.transferId, expectedLeaseEpoch: intent.oldLeaseEpoch,
        resumeOperationId: intent.resumeOperationId, taskRevision: intent.taskRevision,
        verifiedOffset: String(offset), verifiedPrefixSha256: sha256, mode: 'recovery' }, { beforeDispatch: () => this.check?.() }).catch(error => this.mutationFailed(error));
      return null;
    }
    if (['PAUSED', 'INTERRUPTED'].includes(record.task.state)) {
      if (record.connectionId !== null) throw new DatabaseError('DB_CORRUPT');
      return null;
    }
    if (!record.connectionId) throw new DatabaseError('DB_CORRUPT');
    await this.db.call('tasks.suspend', { userId: record.userId, expectedAuthVersion: record.expectedAuthVersion,
      connectionId: record.connectionId, transferId: record.task.transferId, leaseEpoch: record.task.leaseEpoch, state: 'INTERRUPTED' }, { beforeDispatch: () => this.check?.() })
      .catch(error => this.mutationFailed(error));
    return null;
  }
}
