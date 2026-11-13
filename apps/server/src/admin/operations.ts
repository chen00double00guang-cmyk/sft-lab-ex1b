import type { DatabaseClient } from '../db/client.js';
import { DatabaseError } from '../db/types.js';
import type { SftServer } from '../server.js';
import { PasswordError } from '../../../../packages/security/src/password.js';
import type { JsonObject } from '../../../../packages/protocol/src/types.js';
import { MaintenanceCoordinator, MaintenanceRefusal } from './coordinator.js';
import { AdminError, type AdminRequest } from './protocol.js';
import { fields, id, name, number, page, username } from './input.js';

const ordinaryRefusals = new Set(['DB_NOT_FOUND', 'DB_CONFLICT', 'QUOTA_IN_USE', 'CATALOG_LIMIT', 'DIRECTORY_DEPTH_LIMIT']);
/** Explicit business allowlist, never a generic database-command proxy. */
export class MaintenanceOperations {
  readonly writes: MaintenanceCoordinator;
  constructor(private readonly database: DatabaseClient, private readonly server: SftServer,
    private readonly health: () => Promise<JsonObject>) {
    this.writes = new MaintenanceCoordinator({ onMaintenance: () => server.enterMaintenance() });
  }
  async dispatch(request: AdminRequest, signal: AbortSignal): Promise<JsonObject> {
    const input = request.input;
    switch (request.command) {
      case 'health': case 'status': fields(input, []); return this.health();
      case 'maintenance.status': fields(input, []); return { ...this.writes.stats() };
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
        const data = fields(input, [], ['cursor', 'limit']);
        if (data.cursor !== undefined && (typeof data.cursor !== 'string' || data.cursor.length > 512)) throw new AdminError('ADMIN_BAD_INPUT');
        const result = await this.database.call('tasks.recovery', { limit: number(data.limit ?? 10, 1, 10),
          ...(data.cursor === undefined ? {} : { cursor: data.cursor as string }) });
        return { tasks: result.tasks.map(record => ({ transferId: record.task.transferId, userId: record.userId,
          direction: record.task.direction, state: record.task.state, durableOffset: record.task.durableOffset,
          size: record.task.size, cleanupPending: record.cleanupPending, errorCode: record.task.error?.code ?? null })), nextCursor: result.nextCursor };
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
        return this.write(async () => ({ directory: { ...(await this.database.call('directories.create', value)) } }), signal);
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
  private write(action: () => Promise<JsonObject>, signal: AbortSignal): Promise<JsonObject> {
    return this.writes.submit({ execute: async () => {
      try { return await action(); }
      catch (error) {
        if (error instanceof DatabaseError && ordinaryRefusals.has(error.code)) throw new MaintenanceRefusal(error.code);
        if (error instanceof PasswordError && error.code === 'KDF_BUSY') throw new MaintenanceRefusal('SERVER_BUSY');
        throw error;
      }
    } }, { signal });
  }
  close(): Promise<void> { return this.writes.close(); }
}
