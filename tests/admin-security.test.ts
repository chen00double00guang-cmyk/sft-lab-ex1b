import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import fs from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import Sqlite from 'better-sqlite3';
import { MaintenanceOperations } from '../apps/server/src/admin/operations.js';
import { SecurityReceipts } from '../apps/server/src/admin/receipts.js';
import { RuntimeHealth } from '../apps/server/src/admin/health.js';
import { AdminSocket } from '../apps/server/src/admin/socket.js';
import { callAdmin } from '../apps/server/src/admin/client.js';
import { adminRequest } from '../apps/server/src/admin/protocol.js';
import { SessionClient } from '../packages/client/src/session.js';
import { TransferClient } from '../packages/client/src/transfers.js';
import { createClientTrust } from '../packages/security/src/tls.js';
import { createBandwidthFixture } from './helpers/bandwidth-fixture.js';
import type { JsonObject } from '../packages/protocol/src/types.js';

function gate() { let resolve!: () => void; const promise = new Promise<void>(done => { resolve = done; }); return { promise, resolve }; }
async function until(probe: () => boolean | Promise<boolean>, limit = 5000) {
  const end = performance.now() + limit; while (!await probe()) { assert(performance.now() < end, 'security boundary deadline exceeded'); await delay(5); }
}
async function fixture(options: { timeoutMs?: number } = {}) {
  const f = await createBandwidthFixture({ bytes: 1048699, rates: [65536, 65536] });
  const ledger = await SecurityReceipts.forData(f.dataDir, join(f.directory, 'security'));
  const health = new RuntimeHealth(f.db, f.dataDir, f.server), operations = new MaintenanceOperations(f.db, f.server, () => health.sample(), ledger);
  const root = await fs.mkdtemp(join(await fs.realpath('/tmp'), 'sft-safety-')), path = join(root, 'admin.sock');
  const socket = new AdminSocket((request, signal) => operations.dispatch(request, signal), options);
  await socket.start(path); const sessions: SessionClient[] = [], engines: TransferClient[] = [];
  async function connect() {
    const session = new SessionClient(undefined, { enableKeyAuth: true, enableResume: true }); sessions.push(session);
    await session.connect({ host: f.serverConfig.host, port: f.serverConfig.port, servername: 'localhost', trust: createClientTrust({
      ca: await fs.readFile(join(dirname(f.serverConfig.certFile), 'ca.pem')), crl: await fs.readFile(join(dirname(f.serverConfig.certFile), 'valid-crl.pem')) }) });
    return session;
  }
  function engine(session: SessionClient) { const engine = new TransferClient(session); engines.push(engine); return engine; }
  return { ...f, ledger, operations, health, connectUnbound: connect, engine,
    call: (command: string, input: JsonObject = {}) => callAdmin(path, command, input, 5000),
    close: async () => { await Promise.all([socket.close(), operations.close()]);
      sessions.forEach(session => session.disconnect()); await Promise.all(engines.map(engine => engine.close()));
      health.close(); await ledger.close(); await f.close(); await fs.rm(root, { recursive: true, force: true }); } };
}
test('queued disable synchronously fences identity, then drains four real tasks before its independent applied receipt', async t => {
  const f = await fixture(); t.after(() => f.close()); const origin = f.ledger.checkpoint(), client = await f.connect(), other = await f.connect(1);
  const uploads = await Promise.all([f.upload(client), f.upload(client)]), downloads = [f.download(client), f.download(client)];
  const others = [await f.upload(other), f.download(other).handle], handles = [...uploads, ...downloads.map(value => value.handle)];
  for (const handle of [...handles, ...others]) void handle.done.catch(() => {});
  await until(() => handles.every(handle => handle.snapshot().durableOffset > 0), 10000);
  const ids = new Set(handles.map(handle => handle.snapshot().transferId!)); assert.equal(ids.size, 4);
  const inspect = () => {
    const sqlite = new Sqlite(join(f.dataDir, 'metadata/metadata.db'), { readonly: true });
    try { return (sqlite.prepare('SELECT id AS transferId,state,CAST(durable_offset AS TEXT) AS durableOffset FROM transfers WHERE user_id=? ORDER BY id')
      .all(client.user.userId) as { transferId: string; state: string; durableOffset: string }[]).filter(record => ids.has(record.transferId)); }
    finally { sqlite.close(); }
  };
  const wait = gate(), earlier = f.operations.writes.submit({ execute: () => wait.promise });
  const disabling = f.call('users.setEnabled', { userId: client.user.userId, enabled: false });
  try {
    await until(() => f.server.auth.principal(client.connectionId) === null);
    assert.equal((await f.db.call('users.get', { userId: client.user.userId }))!.enabled, true);
    assert.equal(f.ledger.checkpoint().sequence, 0); assert.equal(f.operations.writes.stats().pending, 2);
    wait.resolve(); await earlier; const result = await disabling;
    assert.equal((result.user as { enabled: boolean }).enabled, false); assert.equal(client.session.snapshot().state, 'disconnected');
    const records = inspect();
    assert.equal(records.length, 4); assert(records.every(record => ['FAILED', 'CANCELLED'].includes(record.state)));
    assert.equal(f.server.stats().transfers!.uploads, 1); assert.equal(f.server.stats().transfers!.downloads, 1);
    const after = f.snapshot(), savedOffsets = records.map(record => record.durableOffset); await delay(100);
    const later = f.snapshot();
    for (const value of later.traffic.filter(value => ids.has(value.transferId))) assert.equal(value.bytes, after.traffic.find(old => old.transferId === value.transferId)?.bytes);
    assert.deepEqual(inspect().map(record => record.durableOffset), savedOffsets);
    const receipts = f.ledger.since(origin); assert.deepEqual(receipts.map(value => value.phase), ['INTENT', 'APPLIED']);
    assert(receipts.every(value => value.change.kind === 'USER_DISABLED')); assert.equal(f.ledger.stats().pendingIntents, 0);
    assert.equal(other.session.snapshot().state, 'authenticated'); assert.equal((await f.call('health')).healthy, true);
    for (const handle of others) await handle.cancel();
    t.diagnostic(`MAINTENANCE_SECURITY_EVIDENCE ${JSON.stringify({ scenario: 'queued-disable-four-live-tasks', tasks: 4, relatedDrainedBeforeReply: true,
      durableOffsets: savedOffsets, unrelatedTasksPreserved: 2, intentAndAppliedSynced: true, dataAfterSuccess: 0 })}`);
  } finally { wait.resolve(); await earlier; await disabling.catch(() => {}); }
});
test('reset uses the shared KDF, invalidates old authentication and permits only the new password after receipt', async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), userId = client.user.userId, password = randomBytes(24).toString('base64url');
  const resetting = f.call('users.resetPassword', { userId, password });
  await until(() => f.server.operationalStats().kdf.running === 1); assert.equal(f.server.auth.principal(client.connectionId), null);
  const result = await resetting; assert.equal((result.user as { authVersion: number }).authVersion, 2);
  await assert.rejects(f.connect(), { code: 'AUTH_FAILED' });
  const fresh = await f.connectUnbound(); await fresh.loginPassword(client.user.username, password); assert.equal(fresh.snapshot().user?.userId, userId);
  assert.equal((await f.call('security.status')).pendingIntents, 0); assert.equal(f.ledger.checkpoint().sequence, 2);
  assert(!JSON.stringify(f.ledger.since({ ...f.ledger.checkpoint(), sequence: 0, hash: '0'.repeat(64) })).includes(password));
});
test('registered key authenticates TLS and revocation drains only its key tasks while same-user password session survives', async t => {
  const f = await fixture(); t.after(() => f.close()); const user = f.users[0]!, pair = generateKeyPairSync('ed25519');
  const key = (await f.call('keys.register', { userId: user.userId, publicKey: pair.publicKey.export({ type: 'spki', format: 'pem' }).toString() })).key as { keyId: string; fingerprint: string };
  const session = await f.connectUnbound(); await session.loginKey({ username: user.username, userId: user.userId, ...key, sign: async message => sign(null, message, pair.privateKey) });
  const client = { session, engine: f.engine(session), user, connectionId: session.snapshot().connectionId! }, passwordClient = await f.connect();
  const upload = await f.upload(client), download = f.download(client).handle, unaffected = await f.upload(passwordClient);
  for (const handle of [upload, download, unaffected]) void handle.done.catch(() => {});
  await until(() => upload.snapshot().durableOffset > 0 && download.snapshot().durableOffset > 0, 10000);
  const result = await f.call('keys.revoke', { userId: user.userId, keyId: key.keyId }); assert.equal((result.key as { status: string }).status, 'REVOKED');
  assert.equal(session.snapshot().state, 'disconnected'); assert.equal(passwordClient.session.snapshot().state, 'authenticated');
  assert.equal(f.server.stats().transfers!.uploads, 1); assert.equal(f.server.stats().transfers!.downloads, 0);
  const retry = await f.connectUnbound(); await assert.rejects(retry.loginKey({ username: user.username, userId: user.userId, ...key, sign: async message => sign(null, message, pair.privateKey) }), { code: 'AUTH_FAILED' });
  assert.equal(f.ledger.checkpoint().sequence, 2); assert.equal(f.ledger.stats().pendingIntents, 0); await unaffected.cancel();
});
test('disable audit failure keeps the synchronous fence and independent intent without a fake applied receipt', async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), userId = client.user.userId;
  const sqlite = new Sqlite(join(f.dataDir, 'metadata/metadata.db')); t.after(() => sqlite.close());
  sqlite.exec("CREATE TRIGGER safety_audit_failure BEFORE INSERT ON audit_events WHEN NEW.event='USER_DISABLED' BEGIN SELECT RAISE(ABORT,'controlled audit failure'); END;");
  await assert.rejects(f.call('users.setEnabled', { userId, enabled: false }), { code: 'ADMIN_MAINTENANCE_REQUIRED' });
  assert.equal((await f.db.call('users.get', { userId }))!.enabled, true); assert.equal(f.server.auth.principal(client.connectionId), null);
  assert.equal(f.ledger.stats().pendingIntents, 1); assert.equal(f.ledger.checkpoint().sequence, 1);
  assert.equal((await f.call('health')).phase, 'MAINTENANCE');
  await assert.rejects(f.call('users.setEnabled', { userId, enabled: true }), { code: 'ADMIN_MAINTENANCE_REQUIRED' });
});
test('real receipt head storage failure after committed disable keeps denial, reports maintenance and never claims success', async t => {
  const f = await fixture(); t.after(async () => { await fs.chmod(join(f.ledger.directory, 'head.json'), 0o600); await f.close(); });
  const client = await f.connect(), complete = f.ledger.complete.bind(f.ledger);
  f.ledger.complete = async operationId => { await fs.chmod(join(f.ledger.directory, 'head.json'), 0o400); return complete(operationId); };
  await assert.rejects(f.call('users.setEnabled', { userId: client.user.userId, enabled: false }), { code: 'ADMIN_MAINTENANCE_REQUIRED' });
  assert.equal((await f.db.call('users.get', { userId: client.user.userId }))!.enabled, false);
  assert.equal(f.server.auth.principal(client.connectionId), null); assert.equal(f.ledger.stats().failed, true);
  assert.equal((await f.call('health')).phase, 'MAINTENANCE');
  assert.equal(f.operations.writes.stats().pending, 0); assert.equal(f.operations.writes.stats().maintenance, true);
});
test('local safety timeout cannot release a queued fence or cancel its later durable disable', async t => {
  const f = await fixture({ timeoutMs: 100 }); t.after(() => f.close()); const client = await f.connect(), wait = gate();
  const first = f.operations.writes.submit({ execute: () => wait.promise }), action = f.call('users.setEnabled', { userId: client.user.userId, enabled: false });
  const refused = assert.rejects(action, { code: 'ADMIN_CONNECTION_CLOSED' });
  try {
    await refused; assert.equal(f.operations.writes.stats().pending, 2); assert.equal(f.server.auth.principal(client.connectionId), null);
    wait.resolve(); await first; await until(() => f.operations.writes.stats().pending === 0);
    assert.equal((await f.db.call('users.get', { userId: client.user.userId }))!.enabled, false);
    assert.equal(f.ledger.checkpoint().sequence, 2); assert.equal(f.ledger.stats().pendingIntents, 0);
  } finally { wait.resolve(); await first; }
});
test('invalid safety input and abort before acceptance create no intent and leave existing sessions valid', async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect();
  for (const [command, input] of [
    ['users.setEnabled', { userId: client.user.userId, enabled: 0 }], ['users.resetPassword', { userId: client.user.userId, password: '' }],
    ['keys.register', { userId: client.user.userId, publicKey: 'bad' }], ['keys.revoke', { userId: client.user.userId, keyId: '../invalid' }]
  ] as [string, JsonObject][]) await assert.rejects(f.call(command, input), { code: 'ADMIN_BAD_INPUT' });
  const controller = new AbortController(); controller.abort();
  await assert.rejects(f.operations.dispatch(adminRequest('users.setEnabled', { userId: client.user.userId, enabled: false }), controller.signal), { code: 'ADMIN_ABORTED' });
  assert(f.server.auth.principal(client.connectionId)); assert.equal(f.ledger.checkpoint().sequence, 0); assert.equal((await f.call('health')).healthy, true);
});
