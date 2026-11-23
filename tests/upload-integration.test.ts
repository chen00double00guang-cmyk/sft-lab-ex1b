import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { after, before, test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { DatabaseError, type DbCommand, type DbCommands } from '../apps/server/src/db/types.js';
import { SftServer } from '../apps/server/src/server.js';
import { SessionClient } from '../packages/client/src/session.js';
import { TransferClient, type UploadProgress } from '../packages/client/src/transfers.js';
import { SourceFile } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { PasswordService, createClientTrust } from '../packages/security/src/index.js';
import { MessageType, validateG2Response, type Frame } from '../packages/protocol/src/index.js';
import { createTlsFixture, type TlsFixture } from './helpers/tls-fixture.js';

let tls: TlsFixture, workerUrl: URL, hashWorkerUrl: URL;
let credential: Awaited<ReturnType<PasswordService['hash']>>;
const password = 'local-upload-integration-only';
before(async () => {
  tls = await createTlsFixture();
  await build({ entryPoints: { database: 'apps/server/src/db/worker.ts', hash: 'packages/storage/src/hash-worker.ts' },
    outdir: tls.directory, outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(join(tls.directory, 'database.mjs')); hashWorkerUrl = pathToFileURL(join(tls.directory, 'hash.mjs'));
  const kdf = new PasswordService();
  credential = await kdf.hash(Buffer.from(password)); kdf.close();
});
after(async () => { await tls?.cleanup(); });
const digest = (content: Uint8Array) => createHash('sha256').update(content).digest('hex');
async function until(predicate: () => boolean | Promise<boolean>, timeout = 5000) {
  const end = performance.now() + timeout;
  while (performance.now() < end) { if (await predicate()) return; await delay(10); }
  assert.fail('Expected transfer condition before deadline');
}
async function setup(t: TestContext, onProgress?: (value: UploadProgress) => void) {
  const directory = await fs.mkdtemp(join(tls.directory, 'uploads-')), dataDir = join(directory, 'data');
  const db = new DatabaseClient(join(dataDir, 'metadata/metadata.db'), { workerUrl });
  const user = await db.call('users.create', { username: 'alice', credential });
  const root = await db.call('directories.create', { parentId: null, name: '上传实验' });
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory',
    resourceId: root.dirId, actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  const logs: unknown[] = [];
  const server = new SftServer({ identity: tls, database: db, dataDir, hashWorkerUrl, port: 0, log: entry => logs.push(entry) });
  const session = new SessionClient(), hashes = new HashPool({ workerUrl: hashWorkerUrl });
  const transfers = new TransferClient(session, { ...(onProgress ? { onProgress } : {}), pollMs: 1000 });
  t.after(async () => { await transfers.close(); session.disconnect(); await server.stop(); await hashes.close(); await db.close(); });
  const address = await server.start(); // Listener permission failure is a real failure, never a passing skip.
  await session.connect({ ...address, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) });
  await session.loginPassword('alice', password);
  async function source(content: Uint8Array) {
    const path = join(directory, randomUUID()); await fs.writeFile(path, content);
    const stat = await fs.lstat(path, { bigint: true });
    return SourceFile.open(path, { dev: String(stat.dev), ino: String(stat.ino) });
  }
  return { db, user, root, logs, dataDir, server, session, hashes, transfers, source };
}

test('real TLS uploads empty, text and multi-window binary files, durably publishes and lists exact contents', { timeout: 20000 }, async t => {
  const f = await setup(t);
  for (const [name, content] of [['空 文件.txt', Buffer.alloc(0)], ['中文 文本.txt', Buffer.from('实验1B：完整性验证\n')],
    ['二进制 file.bin', randomBytes(2 * 1024 ** 2 + 123)]] as const) {
    const handle = f.transfers.upload(await f.source(content), f.root.dirId, name, { hashPool: f.hashes });
    const task = await handle.done;
    assert.equal(task.state, 'COMPLETED'); assert(task.file);
    assert.equal(task.file.sha256, digest(content)); assert.equal(task.durableOffset, String(content.length));
    assert.equal(task.reservation, 'CONVERTED');
    const stored = await fs.readFile(join(f.dataDir, 'objects', task.file.objectId.slice(0, 2), task.file.objectId));
    assert.deepEqual(stored, content);
    await until(async () => (await fs.readdir(join(f.dataDir, 'staging'))).length === 0);
  }
  const page = await f.session.listDirectory({ dirId: f.root.dirId });
  assert.equal(page.entries.filter(value => value.kind === 'file').length, 3);
  assert.equal(f.session.snapshot().state, 'authenticated');
  await until(() => f.server.stats().transfers?.activeTasks === 0);
  assert.equal(f.server.stats().transfers?.reservedBytes, 0);
  const usage = await f.db.call('tasks.usage', { userId: f.user.userId });
  assert.equal(usage.reservedBytes, '0'); assert.equal(usage.serviceCleanupBytes, '0');
  assert(!JSON.stringify(f.logs).includes(password));
});

test('real upload conflicts and readonly authorization fail without corrupting the existing file or closing the session', { timeout: 15000 }, async t => {
  const f = await setup(t), content = Buffer.from('keep original');
  const first = await f.transfers.upload(await f.source(content), f.root.dirId, 'original.txt', { hashPool: f.hashes }).done;
  await assert.rejects(f.transfers.upload(await f.source(Buffer.from('replace')), f.root.dirId, 'original.txt', { hashPool: f.hashes }).done, { code: 'NAME_CONFLICT' });
  await f.db.call('acl.replace', { userId: f.user.userId, rules: [{ userId: f.user.userId, resourceKind: 'directory',
    resourceId: f.root.dirId, actions: ['LIST', 'READ'], effect: 'ALLOW', inherit: true }] });
  await assert.rejects(f.transfers.upload(await f.source(content), f.root.dirId, 'denied.txt', { hashPool: f.hashes }).done, { code: 'RESOURCE_NOT_FOUND' });
  assert.equal(f.session.snapshot().state, 'authenticated'); assert(first.file);
  assert.deepEqual(await fs.readFile(join(f.dataDir, 'objects', first.file.objectId.slice(0, 2), first.file.objectId)), content);
  assert.equal((await f.session.listDirectory({ dirId: f.root.dirId })).entries.length, 1);
});

test('failure before the first upload BEGIN response returns its error without emitting an unknown task event', { timeout: 15000 }, async t => {
  const f = await setup(t), call = f.db.call.bind(f.db);
  f.db.call = async function<K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> {
    if (command === 'tasks.start') throw new DatabaseError('SERVER_BUSY');
    return call(command, input);
  };
  const handle = f.transfers.upload(await f.source(Buffer.from('pre-response failure')), f.root.dirId, 'begin-error.txt', { hashPool: f.hashes });
  await assert.rejects(handle.done, { code: 'SERVER_BUSY' });
  assert.equal(f.session.snapshot().state, 'authenticated');
  assert.deepEqual((await f.session.listDirectory({ dirId: f.root.dirId })).entries, []);
  await until(() => f.server.stats().transfers?.activeTasks === 0);
  assert.deepEqual(await fs.readdir(join(f.dataDir, 'staging')), []);
  const usage = await f.db.call('tasks.usage', { userId: f.user.userId });
  assert.equal(usage.reservedBytes, '0'); assert.equal(usage.serviceCleanupBytes, '0');
});

test('disconnect during a real upload fails P0, cleans staging and releases reservations', { timeout: 15000 }, async t => {
  let disconnect: (() => void) | undefined;
  let transferId: string | null = null;
  const f = await setup(t, progress => {
    if (progress.sentBytes >= 65536 && progress.transferId) { transferId = progress.transferId; disconnect?.(); disconnect = undefined; }
  });
  disconnect = () => f.session.disconnect();
  const handle = f.transfers.upload(await f.source(randomBytes(4 * 1024 ** 2)), f.root.dirId, 'interrupted.bin', { hashPool: f.hashes });
  await assert.rejects(handle.done, { code: 'CONNECTION_CLOSED' });
  assert(transferId);
  await until(async () => (await f.db.call('tasks.get', { userId: f.user.userId, expectedAuthVersion: f.user.authVersion, transferId: transferId! })).state === 'FAILED');
  await until(() => f.server.stats().transfers?.activeTasks === 0);
  assert.deepEqual(await fs.readdir(join(f.dataDir, 'staging')), []);
  const usage = await f.db.call('tasks.usage', { userId: f.user.userId });
  assert.equal(usage.reservedBytes, '0'); assert.equal(usage.serviceCleanupBytes, '0');
});

test('cancel competes through the authoritative DB state and keeps the connection usable', { timeout: 15000 }, async t => {
  const cancellations: Promise<UploadProgress>[] = [];
  let started = false, cancellingNotifications = 0;
  const f = await setup(t, progress => {
    if (progress.phase === 'CANCELLING') {
      if (++cancellingNotifications === 1) cancellations.push(handle.cancel());
    } else if (!started && progress.sentBytes >= 65536) {
      started = true; cancellations.push(handle.cancel());
    }
  });
  const handle = f.transfers.upload(await f.source(randomBytes(8 * 1024 ** 2)), f.root.dirId, 'cancel.bin', { hashPool: f.hashes });
  await assert.rejects(handle.done, error => error instanceof Error && 'code' in error && ['CANCELLED', 'TRANSFER_CANCELLED'].includes(String(error.code)));
  assert.equal(cancellations.length, 2);
  const final = await handle.cancel();
  assert.equal(final.phase, 'CANCELLED'); assert.deepEqual(await Promise.all(cancellations), [final, final]);
  assert.equal(cancellingNotifications, 1);
  await until(() => f.server.stats().transfers?.activeTasks === 0);
  assert.deepEqual(await fs.readdir(join(f.dataDir, 'staging')), []);
  assert.equal(f.session.snapshot().state, 'authenticated');
});

test('failure during publication waits for delayed terminal arbitration before deleting files or releasing credit', { timeout: 15000 }, async t => {
  const f = await setup(t), call = f.db.call.bind(f.db);
  let releaseCommit!: () => void, releaseTermination!: () => void;
  const commitGate = new Promise<void>(resolve => { releaseCommit = resolve; });
  const terminalGate = new Promise<void>(resolve => { releaseTermination = resolve; });
  let committing = false, terminating = false;
  f.db.call = async function<K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> {
    if (command === 'tasks.terminate') { terminating = true; await terminalGate; }
    const result = await call(command, input);
    if (command === 'tasks.committing') { committing = true; await commitGate; }
    return result;
  };
  t.after(() => { releaseCommit(); releaseTermination(); });
  const handle = f.transfers.upload(await f.source(randomBytes(1024)), f.root.dirId, 'race.bin', { hashPool: f.hashes });
  await until(() => committing);
  f.session.disconnect(); await until(() => terminating); releaseCommit();
  await assert.rejects(handle.done, { code: 'CONNECTION_CLOSED' });
  await delay(30);
  assert.equal(f.server.stats().transfers?.activeTasks, 1);
  assert.equal((await fs.readdir(join(f.dataDir, 'staging'))).length, 1);
  releaseTermination();
  await until(() => f.server.stats().transfers?.activeTasks === 0);
  assert.deepEqual(await fs.readdir(join(f.dataDir, 'staging')), []);
  const task = await call('tasks.get', { userId: f.user.userId, expectedAuthVersion: f.user.authVersion, transferId: handle.snapshot().transferId! });
  assert.equal(task.state, 'FAILED');
  assert.equal((await call('tasks.usage', { userId: f.user.userId })).serviceCleanupBytes, '0');
});

async function rawUpload(t: TestContext, content: Buffer, sha256 = digest(content)) {
  const f = await setup(t); await f.transfers.close();
  const events: Frame[] = [];
  const detach = f.session.attachTransferHandler(frame => { events.push(frame); if (events.length > 64) events.shift(); });
  t.after(detach);
  const channel = f.session.acquireTransferChannel();
  const response = validateG2Response(await channel.request(MessageType.UPLOAD_BEGIN,
    { clientOperationId: randomUUID(), dirId: f.root.dirId, name: 'raw.bin', size: String(content.length), sha256 }), 'server');
  if (response.type !== MessageType.UPLOAD_BEGIN || !response.metadata.lease) assert.fail('Expected upload lease');
  const { task, lease } = response.metadata, id = Buffer.from(task.transferId.replaceAll('-', ''), 'hex');
  return { ...f, events, channel, task, lease, id };
}

test('empty upload may send FINISH immediately after BEGIN without waiting for WINDOW', { timeout: 15000 }, async t => {
  const f = await rawUpload(t, Buffer.alloc(0));
  const reply = validateG2Response(await f.channel.request(MessageType.FINISH,
    { leaseEpoch: f.lease.leaseEpoch, size: '0', sha256: f.task.sha256 }, { transferId: f.id }), 'server');
  assert.equal(reply.type, MessageType.FINISH);
  await until(async () => (await f.db.call('tasks.get', { userId: f.user.userId, expectedAuthVersion: f.user.authVersion, transferId: f.task.transferId })).state === 'COMPLETED');
  assert.equal(f.session.snapshot().state, 'authenticated');
});

test('a mismatched disk digest cannot publish and FINISH for failed or cancelled tasks returns a legal error', { timeout: 15000 }, async t => {
  const content = Buffer.from('changed content'), f = await rawUpload(t, content, 'a'.repeat(64));
  await until(() => f.events.some(frame => frame.header.type === MessageType.WINDOW));
  await f.channel.event(MessageType.DATA, { leaseEpoch: f.lease.leaseEpoch }, { transferId: f.id, offset: 0n, payload: content });
  const metadata = { leaseEpoch: f.lease.leaseEpoch, size: String(content.length), sha256: f.task.sha256 };
  await f.channel.request(MessageType.FINISH, metadata, { transferId: f.id });
  await until(async () => (await f.db.call('tasks.get', { userId: f.user.userId, expectedAuthVersion: f.user.authVersion, transferId: f.task.transferId })).state === 'FAILED');
  await until(() => f.server.stats().transfers?.activeTasks === 0);
  const again = validateG2Response(await f.channel.request(MessageType.FINISH, metadata, { transferId: f.id }), 'server');
  assert.equal(again.type, MessageType.ERROR);
  assert.equal(f.session.snapshot().state, 'authenticated');
  assert.deepEqual(await fs.readdir(join(f.dataDir, 'staging')), []);
  assert.deepEqual((await f.session.listDirectory({ dirId: f.root.dirId })).entries, []);
});

test('cancelled upload drains only its already granted bytes and rejects FINISH without breaking another task', { timeout: 15000 }, async t => {
  const content = Buffer.alloc(100), f = await rawUpload(t, content);
  await until(() => f.events.some(frame => frame.header.type === MessageType.WINDOW));
  const reply = validateG2Response(await f.channel.request(MessageType.CANCEL, { leaseEpoch: f.lease.leaseEpoch }, { transferId: f.id }), 'server');
  assert.equal(reply.type, MessageType.CANCEL);
  await until(() => f.server.stats().transfers?.activeTasks === 0);
  await f.channel.event(MessageType.DATA, { leaseEpoch: f.lease.leaseEpoch }, { transferId: f.id, offset: 0n, payload: content });
  const finish = validateG2Response(await f.channel.request(MessageType.FINISH,
    { leaseEpoch: f.lease.leaseEpoch, size: '100', sha256: f.task.sha256 }, { transferId: f.id }), 'server');
  assert.equal(finish.type, MessageType.ERROR);
  assert.equal(f.session.snapshot().state, 'authenticated');
  assert.deepEqual((await f.session.listDirectory({ dirId: f.root.dirId })).entries, []);
  assert.deepEqual(await fs.readdir(join(f.dataDir, 'staging')), []);
});
