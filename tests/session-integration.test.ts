import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { after, before, test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { SftServer } from '../apps/server/src/server.js';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { SessionClient } from '../packages/client/src/session.js';
import { PasswordService, createClientTrust, connectVerifiedTls } from '../packages/security/src/index.js';
import { WireConnection } from '../packages/transport/src/connection.js';
import { MessageType, validateG1Response, type Frame, createSuccessMetadata } from '../packages/protocol/src/index.js';
import { createTlsFixture, type TlsFixture } from './helpers/tls-fixture.js';

let tlsFixture: TlsFixture;
let workerUrl: URL;
let credential: Awaited<ReturnType<PasswordService['hash']>>;
const password = 'session-test-local-password';
before(async () => {
  tlsFixture = await createTlsFixture();
  const filename = join(tlsFixture.directory, 'worker.mjs');
  await build({ entryPoints: ['apps/server/src/db/worker.ts'], outfile: filename, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(filename);
  const kdf = new PasswordService();
  credential = await kdf.hash(Buffer.from(password)); kdf.close();
});
after(async () => { await tlsFixture?.cleanup(); });

async function setup(context: TestContext) {
  const db = new DatabaseClient(join(tlsFixture.directory, randomUUID(), 'metadata.db'), { workerUrl });
  const user = await db.call('users.create', { username: 'alice', credential });
  const logs: unknown[] = [];
  const server = new SftServer({ database: db, identity: tlsFixture, port: 0, log: entry => logs.push(entry) });
  const clients: SessionClient[] = [];
  context.after(async () => { for (const client of clients) client.disconnect(); await server.stop(); await db.close(); });
  try {
    const address = await server.start();
    const options = { ...address, servername: 'localhost', trust: createClientTrust({ ca: tlsFixture.ca, crl: tlsFixture.validCrl }) };
    return { db, user, server, logs, options, client: () => { const client = new SessionClient(); clients.push(client); return client; } };
  } catch (error) {
    if (['EPERM', 'EACCES'].includes((error as NodeJS.ErrnoException).code ?? '')) { context.skip('Loopback listen not permitted; integration NOT executed'); return null; }
    throw error;
  }
}

async function until(predicate: () => boolean, timeout = 3000): Promise<void> {
  const deadline = performance.now() + timeout;
  while (!predicate() && performance.now() < deadline) await delay(10);
  assert(predicate(), 'Expected state was not reached before the deadline');
}

test('real TLS+SFT/1 authenticates, rejects bad passwords uniformly, reuses the connection and logs out cleanly', { timeout: 10000 }, async context => {
  const fixture = await setup(context); if (!fixture) return;
  const client = fixture.client();
  const hello = await client.connect(fixture.options);
  assert.equal(hello.state, 'awaiting-auth'); assert(hello.connectionId);
  await assert.rejects(client.loginPassword('alice', 'wrong'), { code: 'AUTH_FAILED' });
  assert.equal(client.snapshot().state, 'awaiting-auth');
  const session = await client.loginPassword('alice', password);
  assert.equal(session.state, 'authenticated');
  assert.equal(session.connectionId, hello.connectionId);
  assert.equal(session.user?.userId, fixture.user.userId);
  assert.equal(fixture.server.stats().authentication.authenticated, 1);
  await client.logout();
  assert.equal(client.snapshot().state, 'disconnected');
  await until(() => fixture.server.stats().admission.connected === 0);
  assert.equal(fixture.server.stats().authentication.connections, 0);
  assert(!JSON.stringify(fixture.logs).includes(password));
});

test('wrong trust fails before HELLO/password, and malformed input isolates only its connection', { timeout: 10000 }, async context => {
  const fixture = await setup(context); if (!fixture) return;
  const bad = fixture.client();
  await assert.rejects(bad.connect({ ...fixture.options, trust: createClientTrust({ ca: tlsFixture.wrongCa, crl: tlsFixture.validCrl }) }));
  assert.equal(bad.snapshot().state, 'disconnected');
  assert.equal(fixture.server.stats().authentication.authenticated, 0);
  const good = fixture.client(); await good.connect(fixture.options); await good.loginPassword('alice', password);
  const attacker = await connectVerifiedTls(fixture.options);
  attacker.on('error', () => {});
  const closed = new Promise<void>(resolve => attacker.once('close', () => resolve()));
  attacker.write(Buffer.alloc(48, 255));
  await closed;
  assert.equal(good.snapshot().state, 'authenticated');
  await good.logout();
});

test('disabled account invalidates live sessions and cannot authenticate after reconnect', { timeout: 10000 }, async context => {
  const fixture = await setup(context); if (!fixture) return;
  const client = fixture.client(); await client.connect(fixture.options); await client.loginPassword('alice', password);
  await fixture.server.auth.setEnabled(fixture.user.userId, false);
  await until(() => client.snapshot().state === 'disconnected');
  await client.connect(fixture.options);
  await assert.rejects(client.loginPassword('alice', password), { code: 'AUTH_FAILED' });
  assert.equal(fixture.server.stats().authentication.authenticated, 0);
});

test('real directory requests return authorized roots, paginate, isolate users and enforce live ACL changes', { timeout: 10000 }, async context => {
  const fixture = await setup(context); if (!fixture) return;
  const root = await fixture.db.call('directories.create', { parentId: null, name: '中文实验 空间' });
  for (const name of ['01 空文件', '02 文本', '03 二进制']) await fixture.db.call('directories.create', { parentId: root.dirId, name });
  const rule = { userId: fixture.user.userId, resourceKind: 'directory' as const, resourceId: root.dirId,
    actions: ['LIST', 'READ', 'WRITE'] as const, effect: 'ALLOW' as const, inherit: true };
  await fixture.db.call('acl.replace', { userId: fixture.user.userId, rules: [rule] });
  const bob = await fixture.db.call('users.create', { username: 'bob', credential });
  const other = await fixture.db.call('directories.create', { parentId: null, name: 'Bob 私有目录' });
  await fixture.db.call('acl.replace', { userId: bob.userId, rules: [{ ...rule, userId: bob.userId, resourceId: other.dirId, actions: ['LIST', 'READ'] }] });
  const aliceClient = fixture.client(); const bobClient = fixture.client();
  await aliceClient.connect(fixture.options); await bobClient.connect(fixture.options);
  const alice = await aliceClient.loginPassword('alice', password);
  const bobs = await bobClient.loginPassword('bob', password);
  assert.deepEqual(alice.roots, [{ dirId: root.dirId, name: root.name }]);
  assert.deepEqual(bobs.roots, [{ dirId: other.dirId, name: other.name }]);
  const first = await aliceClient.listDirectory({ dirId: root.dirId, limit: 1 });
  assert.equal(first.entries.length, 1); assert.ok(first.nextCursor);
  const second = await aliceClient.listDirectory({ dirId: root.dirId, limit: 1, cursor: first.nextCursor });
  assert.notDeepEqual(first.entries, second.entries);
  assert.equal(aliceClient.snapshot().connectionId, alice.connectionId);
  await assert.rejects(bobClient.listDirectory({ dirId: root.dirId }), { code: 'RESOURCE_NOT_FOUND' });
  await assert.rejects(aliceClient.listDirectory({ dirId: other.dirId }), { code: 'RESOURCE_NOT_FOUND' });
  assert.equal(bobClient.snapshot().state, 'authenticated', 'Business denial must not close another task/session');
  await fixture.db.call('acl.replace', { userId: fixture.user.userId, rules: [{ ...rule, actions: ['LIST', 'READ'] }] });
  await assert.rejects(aliceClient.listDirectory({ dirId: root.dirId, cursor: first.nextCursor }), { code: 'CURSOR_EXPIRED' });
  const refreshed = await aliceClient.listDirectory({ dirId: root.dirId });
  assert.deepEqual(refreshed.actions, ['LIST', 'READ']);
  await fixture.db.call('acl.replace', { userId: fixture.user.userId, rules: [] });
  await assert.rejects(aliceClient.listDirectory({ dirId: root.dirId }), { code: 'RESOURCE_NOT_FOUND' });
  assert.deepEqual((await bobClient.listDirectory({ dirId: other.dirId })).entries, []);
});

test('directory input rejects forged identity and paths while unauthenticated requests disclose nothing', { timeout: 10000 }, async context => {
  const fixture = await setup(context); if (!fixture) return;
  const socket = await connectVerifiedTls(fixture.options);
  const wire = new WireConnection(socket, 'client', { onRequest: async (frame, connection) => {
    await connection.respond(frame, { ...createSuccessMetadata(), nonce: frame.metadata.nonce! });
  } });
  context.after(() => wire.close());
  const before = validateG1Response(await wire.request(MessageType.LIST, { dirId: randomUUID() }), 'server');
  assert.equal(before.metadata.code, 'AUTH_REQUIRED');
  await wire.request(MessageType.HELLO, { version: 1, clientName: 'directory test', capabilities: ['password', 'directory_listing'] });
  await wire.request(MessageType.AUTH_PASSWORD, { username: 'alice', password });
  await assert.rejects(wire.request(MessageType.LIST, { dirId: randomUUID(), userId: randomUUID() }));
  const client = fixture.client(); await client.connect(fixture.options); await client.loginPassword('alice', password);
  await assert.rejects(client.listDirectory({ dirId: '../../etc' }));
  assert.equal(fixture.server.stats().ready, true);
});

test('AUTH before HELLO is rejected and unsupported operations do not become fake success', { timeout: 10000 }, async context => {
  const fixture = await setup(context); if (!fixture) return;
  const socket = await connectVerifiedTls(fixture.options);
  const wire = new WireConnection(socket, 'client', { onRequest: async (frame: Frame, connection: WireConnection) => {
    if (frame.header.type === MessageType.PING) await connection.respond(frame, { ...createSuccessMetadata(), nonce: frame.metadata.nonce! });
    else await connection.respond(frame, createSuccessMetadata());
  } });
  context.after(() => wire.close());
  const badState = validateG1Response(await wire.request(MessageType.AUTH_PASSWORD, { username: 'alice', password }), 'server');
  assert.equal(badState.type, MessageType.ERROR);
  assert.equal(badState.metadata.code, 'BAD_STATE');
  await wire.request(MessageType.HELLO, { version: 1, clientName: 'test', capabilities: ['password'] });
  await wire.request(MessageType.AUTH_PASSWORD, { username: 'alice', password });
  const unsupported = validateG1Response(await wire.request(MessageType.UPLOAD_BEGIN, {}), 'server');
  assert.equal(unsupported.metadata.code, 'UNSUPPORTED_OPERATION');
});

test('real idle authenticated connection exchanges bidirectional heartbeats and survives an idle interval', { timeout: 25000 }, async context => {
  const fixture = await setup(context); if (!fixture) return;
  const client = fixture.client(); await client.connect(fixture.options); const session = await client.loginPassword('alice', password);
  await delay(16_100);
  assert.equal(client.snapshot().state, 'authenticated');
  assert.equal(client.snapshot().connectionId, session.connectionId);
  assert((client.snapshot().heartbeat?.received ?? 0) >= 1);
  assert((fixture.server.stats().peers[0]?.heartbeat?.received ?? 0) >= 1);
  await fixture.server.stop();
  await until(() => client.snapshot().state === 'disconnected');
  assert.equal(fixture.server.stats().admission.connected, 0);
});

test('an old logout cannot cancel a newly initiated connection', { timeout: 10000 }, async context => {
  const fixture = await setup(context); if (!fixture) return;
  const client = fixture.client();
  await client.connect(fixture.options);
  const logout = client.logout();
  client.disconnect();
  const reconnected = client.connect(fixture.options);
  await assert.rejects(logout);
  assert.equal((await reconnected).state, 'awaiting-auth');
  await client.loginPassword('alice', password);
  assert.equal(client.snapshot().state, 'authenticated');
});

test('concurrent start calls share startup and stop during health cannot reopen admission', { timeout: 10000 }, async context => {
  const db = new DatabaseClient(join(tlsFixture.directory, randomUUID(), 'metadata.db'), { workerUrl });
  await db.call('health', {});
  let release!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  const database = new Proxy(db, { get(target, key) {
    if (key === 'call') return (...args: Parameters<DatabaseClient['call']>) =>
      args[0] === 'health' ? gate.then(() => Reflect.apply(target.call, target, args)) : Reflect.apply(target.call, target, args);
    return Reflect.get(target, key);
  } });
  const server = new SftServer({ database, identity: tlsFixture, port: 0 });
  context.after(async () => { release(); await server.stop(); await db.close(); });
  const starting = server.start();
  assert.equal(server.start(), starting);
  const rejected = assert.rejects(starting, /cancelled/);
  const stopping = server.stop();
  assert.equal(server.stop(), stopping);
  release();
  await Promise.all([rejected, stopping]);
  assert.equal(server.stats().ready, false);
  assert.equal(server.stats().admission.connected, 0);
  assert.equal(server.stats().peers.length, 0);
  await assert.rejects(server.start(), /lifecycle/);
});
