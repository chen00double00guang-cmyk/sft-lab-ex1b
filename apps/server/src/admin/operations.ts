import type { DatabaseClient } from '../db/client.js';
import { DatabaseError } from '../db/types.js';
import type { SftServer } from '../server.js';
import { PasswordError } from '../../../../packages/security/src/password.js';
import { readEd25519PublicKey } from '../../../../packages/security/src/key-auth.js';
import type { JsonObject } from '../../../../packages/protocol/src/types.js';
import { MaintenanceCoordinator, MaintenanceRefusal } from './coordinator.js';
import { AdminError, type AdminRequest } from './protocol.js';
import { fields, id, inspectionPage, name, number, page, username } from './input.js';
import type { SecurityReceipts, SecurityChange } from './receipts.js';
import type { WriteFence } from './coordinator.js';
import { validateRule, type AccessRule } from '../../../../packages/domain/src/access.js';
import { CleanupSchedule } from './cleanup-schedule.js';
import { WalSchedule } from './wal-schedule.js';
import type { WalCheckpoint } from '../db/types.js';
import { auditRefusal } from '../db/audit-budget.js';
import { AuditSchedule } from './audit-schedule.js';
import { OnlineBackup } from '../backup/online.js';
import type { ServerConfig } from '../../../../packages/config/src/config.js';
import type { SnapshotRepository } from '../backup/repository.js';

const ordinaryRefusals = new Set(['DB_NOT_FOUND', 'DB_CONFLICT', 'QUOTA_IN_USE', 'CATALOG_LIMIT', 'DIRECTORY_DEPTH_LIMIT', 'KEY_LIMIT', 'WAL_RECOVERY_BUSY', 'AUDIT_RECOVERY_BUSY']);
/** Explicit business allowlist, never a generic database-command proxy. */
export class MaintenanceOperations {
  readonly writes: MaintenanceCoordinator;
  private readonly cleanupSchedule: CleanupSchedule;
  private readonly walSchedule: WalSchedule;
  private readonly auditSchedule: AuditSchedule;
  private lastWalCheckpoint: WalCheckpoint | null = null;
  private readonly backup: OnlineBackup | null;
  constructor(private readonly database: DatabaseClient, private readonly server: SftServer,
    private readonly health: () => Promise<JsonObject>, private readonly receipts?: SecurityReceipts, logCleanup?: (code: string) => void,
    logWal?: (code: string) => void, logAudit?: (code: string) => void,
    backup?: { config: ServerConfig; repository?: SnapshotRepository; timeoutMs?: number }) {
    this.writes = new MaintenanceCoordinator({ onMaintenance: () => server.enterMaintenance() });
    if (receipts?.stats().maintenanceRequired) this.writes.failClosed();
    this.backup = backup && receipts ? new OnlineBackup(backup.config, server, this.writes, receipts, backup) : null;
    this.cleanupSchedule = new CleanupSchedule(() => this.collect(), logCleanup);
    this.walSchedule = new WalSchedule(async () => {
      const result = await this.checkpoint();
      if (result.blocked || result.warning) logWal?.(result.blocked ? 'WAL_LIMIT' : 'WAL_WARNING');
    }, logWal);
    this.auditSchedule = new AuditSchedule(async () => {
      const result = await this.collectAudit();
      const status = result.status as { blocked: boolean; measurement: { warning: boolean } | null };
      if (status.blocked || status.measurement?.warning) logAudit?.(status.blocked ? 'AUDIT_RECOVERY_REQUIRED' : 'AUDIT_WARNING');
    }, logAudit);
  }
  startCleanup(): void { this.cleanupSchedule.start(); }
  startWal(): void { this.walSchedule.start(); }
  startAudit(): void { this.auditSchedule.start(); }
  private collectAudit(signal?: AbortSignal): Promise<JsonObject> {
    return this.write(async () => {
      const result = await this.database.call('maintenance.auditCollect', {});
      return { ...result, pruned: { ...result.pruned }, exported: { ...result.exported },
        status: { ...result.status, measurement: result.status.measurement ? { ...result.status.measurement } : null } };
    }, signal);
  }
  private checkpoint(signal?: AbortSignal): Promise<JsonObject> {
    return this.write(async () => {
      const result = await this.database.call('maintenance.walCheckpoint', {}); this.lastWalCheckpoint = result;
      return { ...result, checkpoint: { ...result.checkpoint } };
    }, signal);
  }
  private collect(signal?: AbortSignal): Promise<JsonObject> { return this.write(async () => ({ ...(await this.server.collectGarbage()) }), signal); }
  async dispatch(request: AdminRequest, signal: AbortSignal): Promise<JsonObject> {
    const input = request.input;
    if (!this.receipts && ['users.setEnabled', 'users.resetPassword', 'keys.register', 'keys.revoke', 'security.status', 'acl.replace'].includes(request.command)) throw new AdminError('ADMIN_UNKNOWN_COMMAND');
    switch (request.command) {
      case 'health': case 'status': fields(input, []); return this.health();
      case 'maintenance.status': fields(input, []); return { ...this.writes.stats() };
      case 'backup.start': fields(input, []); if (!this.backup) throw new AdminError('ADMIN_UNKNOWN_COMMAND'); return this.backup.start(signal);
      case 'backup.status': {
        const data = fields(input, [], ['jobId']); if (!this.backup) throw new AdminError('ADMIN_UNKNOWN_COMMAND');
        return this.backup.status(data.jobId === undefined ? undefined : id(data.jobId));
      }
      case 'audit.status': {
        fields(input, []); const result = await this.database.call('maintenance.auditStatus', {});
        return { ...result, measurement: result.measurement ? { ...result.measurement } : null, schedule: { ...this.auditSchedule.stats() } };
      }
      case 'audit.collect': fields(input, []); return this.collectAudit(signal);
      case 'audit.recover': fields(input, []); return this.write(async () => {
        const result = await this.database.call('maintenance.auditRecover', {});
        return { ...result, measurement: result.measurement ? { ...result.measurement } : null };
      }, signal);
      case 'wal.status': {
        fields(input, []); const status = await this.database.call('maintenance.walStatus', {});
        return { ...status, schedule: { ...this.walSchedule.stats() }, lastCheckpoint: this.lastWalCheckpoint
          ? { ...this.lastWalCheckpoint, checkpoint: { ...this.lastWalCheckpoint.checkpoint } } : null };
      }
      case 'wal.checkpoint': fields(input, []); return this.checkpoint(signal);
      case 'wal.recover': fields(input, []); return this.write(async () => {
        const result = await this.database.call('maintenance.walRecover', {}); this.lastWalCheckpoint = result;
        return { ...result, checkpoint: { ...result.checkpoint } };
      }, signal);
      case 'cleanup.run': fields(input, []); return this.collect(signal);
      case 'cleanup.status': {
        fields(input, []); const collector = this.server.cleanupStatus();
        return { schedule: { ...this.cleanupSchedule.stats() }, collector: { running: collector.running, last: collector.last ? { ...collector.last } : null } };
      }
      case 'security.status': fields(input, []); return { ...this.receipts!.stats() };
      case 'acl.replace': {
        const data = fields(input, ['userId', 'rules'], ['expectedAclVersion']), userId = id(data.userId);
        if (!Array.isArray(data.rules) || data.rules.length > 256 || Buffer.byteLength(JSON.stringify(data.rules)) > 12 * 1024) throw new AdminError('ADMIN_BAD_INPUT');
        const rules: AccessRule[] = data.rules.map(value => {
          const item = fields(value, ['userId', 'resourceKind', 'resourceId', 'actions', 'effect', 'inherit']);
          const rule = { ...item } as unknown as AccessRule;
          try { validateRule(rule); if (rule.userId !== userId) throw new Error('Foreign rule'); }
          catch { throw new AdminError('ADMIN_BAD_INPUT'); }
          return { ...rule, actions: [...rule.actions] };
        });
        const expected = data.expectedAclVersion === undefined ? {} : { expectedAclVersion: number(data.expectedAclVersion, 1, Number.MAX_SAFE_INTEGER) };
        return this.secure({ kind: 'ACL_REPLACED', userId, rules }, () => this.server.fenceAcl(userId, rules),
          async () => ({ user: { ...(await this.database.call('acl.replace', { userId, rules, ...expected })) } }), signal,
          async () => { await this.database.call('acl.checkReplacement', { userId, rules, ...expected }); });
      }
      case 'users.setEnabled': {
        const data = fields(input, ['userId', 'enabled']), userId = id(data.userId);
        if (typeof data.enabled !== 'boolean') throw new AdminError('ADMIN_BAD_INPUT'); const enabled = data.enabled;
        return this.secure({ kind: enabled ? 'USER_ENABLED' : 'USER_DISABLED', userId }, () => this.server.fenceUser(userId),
          async () => ({ user: { ...(await this.server.auth.setEnabled(userId, enabled)) } }), signal,
          enabled ? async () => { await this.database.call('maintenance.auditAdmit', {}); } : undefined);
      }
      case 'users.resetPassword': {
        const data = fields(input, ['userId', 'password']), userId = id(data.userId);
        if (typeof data.password !== 'string' || Buffer.byteLength(data.password) < 1 || Buffer.byteLength(data.password) > 1024) throw new AdminError('ADMIN_BAD_INPUT');
        const password = Buffer.from(data.password, 'utf8'); input.password = '';
        try { return await this.secure({ kind: 'PASSWORD_RESET', userId }, () => this.server.fenceUser(userId),
          async () => ({ user: { ...(await this.server.resetPassword(userId, password)) } }), signal); }
        finally { password.fill(0); }
      }
      case 'keys.register': {
        const data = fields(input, ['userId', 'publicKey']), userId = id(data.userId); let key: ReturnType<typeof readEd25519PublicKey>;
        try { key = readEd25519PublicKey(data.publicKey); } catch { throw new AdminError('ADMIN_BAD_INPUT'); }
        return this.write(async () => ({ key: { ...(await this.database.call('keys.register', { userId, publicKey: key.pem })) } }), signal);
      }
      case 'keys.revoke': {
        const data = fields(input, ['userId', 'keyId']), userId = id(data.userId), keyId = id(data.keyId);
        return this.secure({ kind: 'KEY_REVOKED', userId, keyId }, () => this.server.fenceKey(userId, keyId),
          async () => ({ key: { ...(await this.server.auth.revokeKey(userId, keyId)) } }), signal);
      }
      case 'users.get': {
        const data = fields(input, ['userId']), user = await this.database.call('users.get', { userId: id(data.userId) });
        if (!user) throw new AdminError('DB_NOT_FOUND'); return { user: { ...user } };
      }
      case 'users.list': {
        const result = await this.database.call('users.list', page(input));
        return { users: result.users.map(user => ({ ...user })), nextId: result.nextId };
      }
      case 'users.usage': {
        const data = fields(input, ['userId']); return { ...(await this.database.call('tasks.usage', { userId: id(data.userId) })) };
      }
      case 'keys.list': {
        const data = fields(input, ['userId']); return { keys: (await this.database.call('keys.list', { userId: id(data.userId) })).map(key => ({ ...key })) };
      }
      case 'directories.list': {
        const result = await this.database.call('directories.list', page(input));
        return { directories: result.directories.map(directory => ({ ...directory })), nextId: result.nextId };
      }
      case 'tasks.inspect': {
        const result = await this.database.call('tasks.inspect', inspectionPage(input));
        return { tasks: result.tasks.map(record => ({ ...record })), nextCursor: result.nextCursor };
      }
      case 'files.inspect': {
        const result = await this.database.call('files.inspect', inspectionPage(input));
        return { files: result.files.map(record => ({ ...record, file: { ...record.file },
          retirement: record.retirement ? { ...record.retirement } : null })), nextCursor: result.nextCursor };
      }
      case 'files.retire': {
        const data = fields(input, ['fileId']), fileId = id(data.fileId);
        // Ordinary absence is rejected before installing a fail-closed fence.
        try { await this.database.call('files.get', { fileId }); }
        catch (error) { if (error instanceof DatabaseError && error.code === 'DB_NOT_FOUND') throw new AdminError(error.code); throw error; }
        let fence!: WriteFence;
        return this.writes.submit({ durability: 'database', fence: () => fence = this.server.fenceFile(fileId), execute: async () => {
          await fence.drain(); const result = await this.server.retireFile(fileId);
          return { ...result, file: { ...result.file, file: { ...result.file.file },
            retirement: result.file.retirement ? { ...result.file.retirement } : null } };
        } }, { signal });
      }
      case 'storage.inspect': {
        fields(input, []); const result = await this.database.call('maintenance.inspect', {});
        return { tasks: { ...result.tasks }, storage: { ...result.storage }, files: { ...result.files } };
      }
      case 'users.create': {
        const data = fields(input, ['username', 'password'], ['quotaBytes', 'uploadBps', 'downloadBps']);
        const publicInput = { username: username(data.username),
          ...(data.quotaBytes === undefined ? {} : { quotaBytes: number(data.quotaBytes, 0, 32 * 1024 ** 3) }),
          ...(data.uploadBps === undefined ? {} : { uploadBps: number(data.uploadBps, 65536, 64 * 1024 ** 2) }),
          ...(data.downloadBps === undefined ? {} : { downloadBps: number(data.downloadBps, 65536, 64 * 1024 ** 2) }) };
        if (typeof data.password !== 'string' || Buffer.byteLength(data.password) < 1 || Buffer.byteLength(data.password) > 1024) throw new AdminError('ADMIN_BAD_INPUT');
        const password = Buffer.from(data.password, 'utf8'); input.password = '';
        try { return await this.write(async () => ({ user: { ...(await this.server.createUser({ ...publicInput, password })) } }), signal); }
        finally { password.fill(0); }
      }
      case 'directories.create': {
        const data = fields(input, ['parentId', 'name']), value = { parentId: data.parentId === null ? null : id(data.parentId), name: name(data.name) };
        return this.write(async () => ({ directory: { ...(await this.server.createDirectory(value)) } }), signal);
      }
      case 'users.setQuota': {
        const data = fields(input, ['userId', 'quotaBytes']), value = { userId: id(data.userId), quotaBytes: number(data.quotaBytes, 0, 32 * 1024 ** 3) };
        return this.write(async () => ({ user: { ...(await this.database.call('users.setQuota', value)) } }), signal);
      }
      case 'users.setBandwidth': {
        const data = fields(input, ['userId', 'uploadBps', 'downloadBps']), userId = id(data.userId);
        const rates = { uploadBps: number(data.uploadBps, 65536, 64 * 1024 ** 2), downloadBps: number(data.downloadBps, 65536, 64 * 1024 ** 2) };
        return this.write(async () => {
          const user = await this.database.call('users.get', { userId });
          if (!user) throw new MaintenanceRefusal('DB_NOT_FOUND');
          if (!user.enabled) throw new MaintenanceRefusal('USER_DISABLED');
          await this.server.setBandwidth(userId, rates); return { userId, ...rates };
        }, signal);
      }
      default: throw new AdminError('ADMIN_UNKNOWN_COMMAND');
    }
  }
  private write(action: () => Promise<JsonObject>, signal?: AbortSignal): Promise<JsonObject> {
    return this.writes.submit({ execute: async () => {
      try { return await action(); }
      catch (error) {
        if (auditRefusal(error) || error instanceof DatabaseError && ordinaryRefusals.has(error.code)) throw new MaintenanceRefusal(error.code);
        if (error instanceof PasswordError && error.code === 'KDF_BUSY') throw new MaintenanceRefusal('SERVER_BUSY');
        throw error;
      }
    } }, signal ? { signal } : {});
  }
  private secure(change: SecurityChange, fence: () => WriteFence, action: () => Promise<JsonObject>, signal: AbortSignal,
    preflight?: () => Promise<void>): Promise<JsonObject> {
    if (!this.receipts) return Promise.reject(new AdminError('ADMIN_UNKNOWN_COMMAND'));
    let operationId: string | undefined;
    return this.writes.submit({ fence, ...(preflight ? { preflight: async () => {
      try { await preflight(); } catch (error) { if (auditRefusal(error)) throw new MaintenanceRefusal(error.code); throw error; }
    } } : {}), execute: async () => { operationId = await this.receipts!.begin(change); return action(); },
      record: async () => { if (!operationId) throw new AdminError('RECEIPT_BAD_STATE'); await this.receipts!.complete(operationId); } }, { signal });
  }
  close(): Promise<void> {
    this.cleanupSchedule.stop(); this.walSchedule.stop(); this.auditSchedule.stop();
    return Promise.all([this.writes.close(), this.cleanupSchedule.close(), this.walSchedule.close(), this.auditSchedule.close(), this.backup?.close()]).then(() => undefined);
  }
}
