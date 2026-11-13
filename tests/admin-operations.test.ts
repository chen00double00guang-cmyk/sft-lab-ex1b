import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import Sqlite from 'better-sqlite3';
import { MaintenanceOperations } from '../apps/server/src/admin/operations.js';
import { RuntimeHealth } from '../apps/server/src/admin/health.js';
import { AdminSocket } from '../apps/server/src/admin/socket.js';
import { callAdmin } from '../apps/server/src/admin/client.js';
import { adminRequest, encodeAdminMessage } from '../apps/server/src/admin/protocol.js';
import { createBandwidthFixture } from './helpers/bandwidth-fixture.js';
import { createDummyCredential } from '../packages/security/src/password.js';
import type { JsonObject } from '../packages/protocol/src/types.js';
import type { PublicUser } from '../apps/server/src/db/types.js';
import { SessionClient } from '../packages/client/src/session.js';
import { createClientTrust } from '../packages/security/src/tls.js';

async function fixture() {
  const f = await createBandwidthFixture(), health = new RuntimeHealth(f.db, f.dataDir, f.server);
  const operations = new MaintenanceOperations(f.db, f.server, () => health.sample());
  const root = await fs.mkdtemp(join(await fs.realpath('/tmp'), 'sft-admin-ops-')), path = join(root, 'admin.sock');
  const socket = new AdminSocket((request, signal) => operations.dispatch(request, signal)); await socket.start(path);
  return { ...f, operations, call: (command: string, input: JsonObject = {}) => callAdmin(path, command, input),
    close: async () => { await Promise.all([socket.close(), operations.close()]); health.close(); await f.close(); await fs.rm(root, { recursive: true, force: true }); } };
}
test('real maintenance socket creates a login-capable account with shared KDF and safe public inspection', async t => {
  const f = await fixture(); t.after(() => f.close()); const password = randomBytes(24).toString('base64url');
  const creating = f.call('users.create', { username: '维护创建用户', password, quotaBytes: 1048576 });
  const end = performance.now() + 2000;
  while (!f.server.operationalStats().kdf.running && performance.now() < end) await delay(2);
  assert.equal(f.server.operationalStats().kdf.running, 1);
  const result = await creating, user = result.user as unknown as PublicUser;
  assert.equal(user.username, '维护创建用户'); assert.equal(user.quotaBytes, 1048576);
  const login = new SessionClient(); t.after(() => login.disconnect());
  await login.connect({ host: f.serverConfig.host, port: f.serverConfig.port, servername: 'localhost', trust: createClientTrust({
    ca: await fs.readFile(join(dirname(f.serverConfig.certFile), 'ca.pem')), crl: await fs.readFile(join(dirname(f.serverConfig.certFile), 'valid-crl.pem')) }) });
  await login.loginPassword(user.username, password); assert.equal(login.snapshot().user?.userId, user.userId);
  assert.deepEqual(await f.call('users.get', { userId: user.userId }), result);
  const directory = (await f.call('directories.create', { parentId: null, name: '维护目录' })).directory as { dirId: string };
  assert((await f.call('directories.list')).directories instanceof Array); assert(directory.dirId);
  assert((await f.call('storage.inspect')).storage); assert(Array.isArray((await f.call('tasks.inspect')).tasks));
  assert.deepEqual((await f.call('keys.list', { userId: user.userId })).keys, []);
  const publicResults = JSON.stringify([result, await f.call('users.list'), await f.call('health'), await f.call('maintenance.status')]);
  assert(!publicResults.includes(password)); assert(!/credential|password_hash|"salt"|"hash"/.test(publicResults));
  assert.equal(f.server.operationalStats().kdf.running, 0); assert.equal(f.operations.writes.stats().pending, 0);
});
test('strict business fields reject unknown paths, credentials and unsafe values before admission', async t => {
  const f = await fixture(); t.after(() => f.close());
  const bad: [string, JsonObject][] = [
    ['health', { extra: true }], ['users.list', { limit: 21 }], ['directories.list', { afterId: '../escape' }],
    ['users.create', { username: 'x', password: 'p', credential: {} }], ['users.create', { username: ' x', password: 'p' }],
    ['users.create', { username: 'x', password: '' }], ['directories.create', { parentId: null, name: '../bad' }],
    ['users.setQuota', { userId: f.users[0]!.userId, quotaBytes: -1 }],
    ['users.setBandwidth', { userId: f.users[0]!.userId, uploadBps: 65535, downloadBps: 65536 }],
    ['tasks.inspect', { limit: 11 }], ['tasks.inspect', { cursor: 2 }], ['files.inspect', { limit: 11 }],
    ['files.inspect', { cursor: 2 }], ['files.inspect', { path: '/objects' }], ['storage.inspect', { dataDir: '/' }],
    ['files.retire', {}], ['files.retire', { fileId: '../escape' }], ['files.retire', { fileId: f.seed.file!.fileId, durability: 'database' }],
    ...['wal.status', 'wal.checkpoint', 'wal.recover'].flatMap(command => [
      [command, { mode: 'TRUNCATE' }], [command, { path: '/metadata/other.db' }], [command, { warningBytes: 1 }]
    ] as [string, JsonObject][])
  ];
  for (const [command, input] of bad) await assert.rejects(f.call(command, input), { code: 'ADMIN_BAD_INPUT' });
  for (const command of ['close', 'auth.lookupPassword', 'tasks.commitUpload', 'users.setEnabled', 'files.get', 'files.retirementComplete', 'files.retirementDebts', 'files.retirementBatch', 'tasks.pruneHistory', 'tasks.maintenanceBatch', 'maintenance.walStatus', 'maintenance.walCheckpoint', 'maintenance.walRecover']) await assert.rejects(f.call(command), { code: 'ADMIN_UNKNOWN_COMMAND' });
  await assert.rejects(f.call('files.retire', { fileId: randomUUID() }), { code: 'DB_NOT_FOUND' });
  assert.equal((await f.db.call('health', {})).users, 1); assert.equal(f.operations.writes.stats().maintenance, false);
});
test('maintenance inspection includes clean completed history and bounded file/debt summaries over the real socket', async t => {
  const f = await fixture(); t.after(() => f.close());
  const history = await f.call('tasks.inspect'), tasks = history.tasks as { transferId: string; state: string; cleanupPending: boolean }[];
  assert(tasks.some(task => task.transferId === f.seed.transferId && task.state === 'COMPLETED' && !task.cleanupPending));
  assert.equal((await f.db.call('tasks.recovery', {})).tasks.length, 0);
  const files = (await f.call('files.inspect')).files as { file: { fileId: string }; status: string; retirement: unknown }[];
  assert.equal(files.length, 1); assert.equal(files[0]!.file.fileId, f.seed.file!.fileId); assert.equal(files[0]!.status, 'AVAILABLE'); assert.equal(files[0]!.retirement, null);
  assert.equal(((await f.call('storage.inspect')).files as { retirementPending: number }).retirementPending, 0);
  assert.equal(f.operations.writes.stats().pending, 0); assert.equal(f.operations.writes.stats().maintenance, false);
});
test('public lists have stable bounded pages and never include stored password material', async t => {
  const f = await fixture(); t.after(() => f.close()); const credential = createDummyCredential();
  for (let i = 0; i < 24; i++) await f.db.call('users.create', { username: '用'.repeat(20) + String(i).padStart(2, '0'), credential });
  const seen = new Set<string>(); let afterId: string | null = null;
  do {
    const result = await f.call('users.list', afterId ? { afterId } : {}), users = result.users as { userId: string }[];
    assert(users.length <= 20); for (const user of users) { assert(!seen.has(user.userId)); seen.add(user.userId); }
    const encoded = encodeAdminMessage({ version: 1, requestId: randomUUID(), ok: true, result }); assert(encoded.length <= 16388);
    assert(!JSON.stringify(result).includes(Buffer.from(credential.hash).toString('base64'))); afterId = result.nextId as string | null;
  } while (afterId);
  assert.equal(seen.size, 25);
});
test('quota adjustment atomically preserves committed and reserved occupancy; ordinary refusals keep writes usable', async t => {
  const f = await fixture(); t.after(() => f.close()); const userId = f.users[0]!.userId;
  const pending = await f.db.call('tasks.beginUpload', { userId, expectedAuthVersion: 1, connectionId: randomUUID(), clientOperationId: randomUUID(),
    dirId: f.root.dirId, name: '预留配额.bin', size: '100', sha256: '1'.repeat(64), resumable: true });
  await assert.rejects(f.call('users.setQuota', { userId, quotaBytes: f.size + 99 }), { code: 'QUOTA_IN_USE' });
  const value = (await f.call('users.setQuota', { userId, quotaBytes: f.size + 100 })).user as { quotaBytes: number };
  assert.equal(value.quotaBytes, f.size + 100);
  const usage = await f.call('users.usage', { userId }); assert.equal(usage.usedBytes, String(f.size)); assert.equal(usage.reservedBytes, '100');
  await assert.rejects(f.call('users.setQuota', { userId: randomUUID(), quotaBytes: 100 }), { code: 'DB_NOT_FOUND' });
  await assert.rejects(f.call('directories.create', { parentId: null, name: f.root.name }), { code: 'DB_CONFLICT' });
  assert.equal(f.operations.writes.stats().maintenance, false); assert.equal((await f.call('health')).healthy, true);
  const sqlite = new Sqlite(join(f.dataDir, 'metadata/metadata.db'), { readonly: true });
  try { assert.equal((sqlite.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event='QUOTA_CHANGED'").get() as { n: number }).n, 1); } finally { sqlite.close(); }
  assert(pending.task.transferId);
});
test('real ordinary audit failure rolls back, durably blocks new writes and preserves authorized sessions', async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), userId = f.users[0]!.userId;
  const sqlite = new Sqlite(join(f.dataDir, 'metadata/metadata.db')); t.after(() => sqlite.close());
  sqlite.exec("CREATE TRIGGER quota_audit_failure BEFORE INSERT ON audit_events WHEN NEW.event='QUOTA_CHANGED' BEGIN SELECT RAISE(ABORT,'controlled audit failure'); END;");
  await assert.rejects(f.call('users.setQuota', { userId, quotaBytes: f.size }), { code: 'AUDIT_WRITE_FAILED' });
  assert.equal((await f.db.call('users.get', { userId }))!.quotaBytes, f.users[0]!.quotaBytes);
  assert.equal(client.session.snapshot().state, 'authenticated');
  const health = await f.call('health'); assert.equal(health.healthy, false); assert.equal(health.phase, 'READY');
  assert.equal((health.database as { integrity: string }).integrity, 'ok');
  assert.equal((health.audit as { blocked: boolean }).blocked, true);
  await assert.rejects(f.call('directories.create', { parentId: null, name: '禁止后续写' }), { code: 'AUDIT_RECOVERY_REQUIRED' });
  assert.equal((await f.call('maintenance.status')).maintenance, false);
  sqlite.exec('DROP TRIGGER quota_audit_failure'); assert.equal((await f.call('audit.recover')).blocked, false);
  assert.equal((await f.call('health')).healthy, true); assert.equal(client.session.snapshot().state, 'authenticated');
});
test('bandwidth maintenance reaches the shared live scheduler and abort before admission leaves no side effect', async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), userId = f.users[0]!.userId;
  const handle = await f.upload(client); void handle.done.catch(() => {});
  const changed = await f.call('users.setBandwidth', { userId, uploadBps: 65536, downloadBps: 131072 });
  assert.equal(changed.uploadBps, 65536); assert.equal(f.server.bandwidthSnapshot(userId)?.downloadBps, 131072);
  assert.equal((await f.db.call('users.get', { userId }))!.uploadBps, 65536);
  const controller = new AbortController(); controller.abort();
  await assert.rejects(f.operations.dispatch(adminRequest('directories.create', { parentId: null, name: '未接收' }), controller.signal), { code: 'ADMIN_ABORTED' });
  assert(!(await f.db.call('directories.list', {})).directories.some(directory => directory.name === '未接收'));
  await handle.cancel();
});
