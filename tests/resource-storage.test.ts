import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { Worker } from 'node:worker_threads';
import { after, before, test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { MetadataStore } from '../apps/server/src/db/store.js';
import type { TaskActor } from '../apps/server/src/db/types.js';
import { SftServer } from '../apps/server/src/server.js';
import { TransferCoordinator } from '../apps/server/src/transfers/coordinator.js';
import { SessionClient, type TransferSession } from '../packages/client/src/session.js';
import { TransferClient } from '../packages/client/src/transfers.js';
import { DEFAULT_RESOURCES, type ResourceOverrides } from '../packages/domain/src/resources.js';
import { EMPTY_SHA256, MessageType } from '../packages/protocol/src/index.js';
import { PasswordService, createClientTrust } from '../packages/security/src/index.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { ServerFiles } from '../packages/storage/src/server-files.js';
import { createTlsFixture, type TlsFixture } from './helpers/tls-fixture.js';

let tls: TlsFixture, workerUrl: URL, hashWorkerUrl: URL;
let credential: Awaited<ReturnType<PasswordService['hash']>>;
const password = 'resource-boundary-local-only';
const digest = (content: Uint8Array): string => createHash('sha256').update(content).digest('hex');
before(async () => {
  tls = await createTlsFixture();
  await build({ entryPoints: { database: 'apps/server/src/db/worker.ts', hash: 'packages/storage/src/hash-worker.ts' }, outdir: tls.directory,
    outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(join(tls.directory, 'database.mjs')); hashWorkerUrl = pathToFileURL(join(tls.directory, 'hash.mjs'));
  const kdf = new PasswordService(); credential = await kdf.hash(Buffer.from(password)); kdf.close();
});
after(async () => { await tls?.cleanup(); });
async function until(predicate: () => boolean | Promise<boolean>): Promise<void> {
  const deadline = performance.now() + 5000;
  while (performance.now() < deadline) { if (await predicate()) return; await delay(10); }
  assert.fail('Expected configured resource condition');
}
async function fixture(t: TestContext, resources: ResourceOverrides = {}) {
  const directory = await fs.mkdtemp(join(tls.directory, 'resources-')), dataDir = join(directory, 'data');
  const filename = join(dataDir, 'metadata', 'metadata.db');
  let db = new DatabaseClient(filename, { workerUrl, resources });
  const cleanup: Array<() => Promise<void>> = [];
  const users: Array<{ actor: TaskActor; dirId: string }> = [];
  for (const username of ['alice', 'bob', 'carol']) {
    const user = await db.call('users.create', { username, credential });
    const dir = await db.call('directories.create', { parentId: null, name: username });
    await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: dir.dirId,
      actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
    users.push({ actor: { userId: user.userId, expectedAuthVersion: 1, connectionId: randomUUID() }, dirId: dir.dirId });
  }
  t.after(async () => {
    try { for (const close of cleanup.reverse()) await close(); }
    finally { await db.close(); }
  });
  async function reopen(limits: ResourceOverrides): Promise<void> { await db.close(); db = new DatabaseClient(filename, { workerUrl, resources: limits }); await db.call('health', {}); }
  const input = (user = 0, size = 1, name = randomUUID()) => ({ ...users[user]!.actor, dirId: users[user]!.dirId,
    clientOperationId: randomUUID(), name, size: String(size), sha256: size === 0 ? EMPTY_SHA256 : 'a'.repeat(64) });
  async function publish(content: Buffer, completed = true) {
    const request = { ...input(0, content.length), sha256: digest(content) };
    const begun = await db.call('tasks.beginUpload', request), transferId = begun.task.transferId;
    const files = await ServerFiles.open(dataDir), staging = await files.createStaging(transferId);
    try { await staging.writeFile(content); await staging.sync(); } finally { await staging.close(); }
    const ready = await db.call('tasks.ready', { ...users[0]!.actor, transferId });
    const lease = { ...users[0]!.actor, transferId, leaseEpoch: ready.lease.leaseEpoch };
    await db.call('tasks.start', lease); await db.call('tasks.checkpoint', { ...lease, durableOffset: request.size, durablePrefixSha256: request.sha256 });
    await db.call('tasks.verifying', lease);
    const evidence = { verifiedSize: request.size, verifiedSha256: request.sha256 };
    const prepared = await db.call('tasks.committing', { ...lease, ...evidence });
    await files.publish(transferId, prepared.intent.objectId);
    if (completed) {
      await db.call('tasks.commitUpload', { ...lease, ...evidence, objectId: prepared.intent.objectId });
      await files.removeStaging(transferId); await db.call('tasks.cleanupComplete', { transferId });
    }
    return { request, transferId, objectPath: join(dataDir, 'objects', prepared.intent.objectId.slice(0, 2), prepared.intent.objectId) };
  }
  return { get db() { return db; }, filename, directory, dataDir, users, input, reopen, publish,
    addCleanup: (close: () => Promise<void>) => { cleanup.push(close); } };
}

test('resource values are captured once and rejected again at the raw Worker and direct store boundaries before opening a database', { timeout: 10_000 }, async t => {
  const options = { maxActiveTasks: 2 }, f = await fixture(t, options); options.maxActiveTasks = 10;
  assert.equal(f.db.resources.maxActiveTasks, 2); assert(Object.isFrozen(f.db.resources));
  assert.throws(() => new DatabaseClient(join(f.directory, 'invalid/db'), { workerUrl, resources: { maxActiveTasks: 0 } }));
  await assert.rejects(fs.access(join(f.directory, 'invalid')));
  const direct = join(f.directory, 'direct/db'); await assert.rejects(MetadataStore.open(direct, { dataBudgetBytes: -1 }));
  await assert.rejects(fs.access(join(f.directory, 'direct')));
  const rawPath = join(f.directory, 'worker-invalid/db');
  const worker = new Worker(workerUrl, { workerData: { path: rawPath, resources: { maxFileBytes: DEFAULT_RESOURCES.maxFileBytes + 1 } } });
  t.after(async () => { await worker.terminate(); });
  const messages: unknown[] = []; worker.on('message', message => messages.push(message));
  await new Promise<void>((resolve, reject) => { worker.once('exit', () => resolve()); worker.once('error', reject); });
  assert.deepEqual(messages, [{ fatal: 'DB_UNAVAILABLE' }]); await assert.rejects(fs.access(join(f.directory, 'worker-invalid')));
});

test('configured active L+1 limits apply globally and per user across connection IDs, with cancellation freeing slots', async t => {
  const f = await fixture(t, { maxActiveTasks: 3, maxUserActiveTasks: 2 });
  const first = await f.db.call('tasks.beginUpload', f.input());
  await f.db.call('tasks.beginUpload', { ...f.input(), connectionId: randomUUID() });
  await assert.rejects(f.db.call('tasks.beginUpload', { ...f.input(), connectionId: randomUUID() }), { code: 'TASK_LIMIT' });
  await f.db.call('tasks.beginUpload', f.input(1));
  await assert.rejects(f.db.call('tasks.beginUpload', f.input(1)), { code: 'TASK_LIMIT' });
  await f.db.call('tasks.cancel', { ...f.users[0]!.actor, transferId: first.task.transferId });
  await f.db.call('tasks.cleanupComplete', { transferId: first.task.transferId });
  assert.equal((await f.db.call('tasks.beginUpload', f.input(1))).created, true);
});

test('configured unfinished limits include cancelled cleanup debt until physical cleanup confirmation', async t => {
  const f = await fixture(t, { maxUnfinishedTasks: 2, maxUserUnfinishedTasks: 1 });
  const first = await f.db.call('tasks.beginUpload', f.input());
  await f.db.call('tasks.cancel', { ...f.users[0]!.actor, transferId: first.task.transferId });
  await assert.rejects(f.db.call('tasks.beginUpload', f.input()), { code: 'TASK_LIMIT' });
  const second = await f.db.call('tasks.beginUpload', f.input(1));
  await f.db.call('tasks.cancel', { ...f.users[1]!.actor, transferId: second.task.transferId });
  await assert.rejects(f.db.call('tasks.beginUpload', f.input(2)), { code: 'TASK_LIMIT' });
  await f.db.call('tasks.cleanupComplete', { transferId: first.task.transferId });
  assert.equal((await f.db.call('tasks.beginUpload', f.input(2))).created, true);
});

test('new-upload file and aggregate storage limits reject L+1 without releasing cancelled bytes early', async t => {
  const f = await fixture(t, { maxFileBytes: 16, dataBudgetBytes: 16 });
  await assert.rejects(f.db.call('tasks.beginUpload', f.input(0, 17)), { code: 'FILE_TOO_LARGE' });
  const first = await f.db.call('tasks.beginUpload', f.input(0, 10));
  await assert.rejects(f.db.call('tasks.beginUpload', f.input(1, 7)), { code: 'STORAGE_BUDGET_EXCEEDED' });
  await f.db.call('tasks.cancel', { ...f.users[0]!.actor, transferId: first.task.transferId });
  assert.equal((await f.db.call('tasks.usage', { userId: f.users[0]!.actor.userId })).serviceCleanupBytes, '10');
  await assert.rejects(f.db.call('tasks.beginUpload', f.input(1, 7)), { code: 'STORAGE_BUDGET_EXCEEDED' });
  await f.db.call('tasks.cleanupComplete', { transferId: first.task.transferId });
  assert.equal((await f.db.call('tasks.beginUpload', f.input(1, 16))).created, true);
  await assert.rejects(f.db.call('tasks.beginUpload', f.input(2, 1)), { code: 'STORAGE_BUDGET_EXCEEDED' });
});

test('lowering upload/storage budgets preserves historical idempotency, recovery commit and independently verified published content', { timeout: 15_000 }, async t => {
  const f = await fixture(t), content = randomBytes(128 * 1024 + 13), prior = await f.publish(content, false);
  await f.reopen({ maxFileBytes: 1, dataBudgetBytes: 1, maxActiveTasks: 1 });
  assert.equal((await f.db.call('tasks.beginUpload', prior.request)).created, false);
  const coordinator = await TransferCoordinator.open({ database: f.db, dataDir: f.dataDir, hashWorkerUrl });
  f.addCleanup(async () => { await coordinator.close(); });
  const task = await f.db.call('tasks.get', { userId: f.users[0]!.actor.userId, expectedAuthVersion: 1, transferId: prior.transferId });
  assert.equal(task.state, 'COMPLETED'); assert(task.file); assert.equal(task.file.sha256, digest(content));
  assert.equal(digest(await fs.readFile(prior.objectPath)), digest(content));
  assert.equal((await f.db.call('tasks.beginUpload', prior.request)).task.state, 'COMPLETED');
  await assert.rejects(f.db.call('tasks.beginUpload', f.input(0, 2)), { code: 'FILE_TOO_LARGE' });
  await assert.rejects(f.db.call('tasks.beginUpload', f.input(0, 1)), { code: 'STORAGE_BUDGET_EXCEEDED' });
  const download = await f.db.call('tasks.beginDownload', { ...f.users[0]!.actor, fileId: task.file.fileId, clientOperationId: randomUUID() });
  assert.equal(download.created, true); assert.equal(download.task.size, String(content.length));
  const usage = await f.db.call('tasks.usage', { userId: f.users[0]!.actor.userId });
  assert.equal(usage.serviceCommittedBytes, String(content.length)); assert.equal(usage.serviceReservedBytes, '0');
  await coordinator.close();
});

test('restarted TLS service downloads an existing larger file with negotiated 4KiB DATA despite tighter new-upload budgets', { timeout: 20_000 }, async t => {
  const f = await fixture(t), content = randomBytes(96 * 1024 + 13), prior = await f.publish(content);
  await f.reopen({ maxFileBytes: 1, dataBudgetBytes: 1, maxPayloadBytes: 4096, maxActiveTasks: 1 });
  const server = new SftServer({ database: f.db, dataDir: f.dataDir, identity: tls, hashWorkerUrl, port: 0 });
  const session = new SessionClient(), hashes = new HashPool({ workerUrl: hashWorkerUrl }), chunks: number[] = [];
  const observed: TransferSession = { acquireTransferChannel: () => session.acquireTransferChannel(),
    attachTransferHandler: (event, request) => session.attachTransferHandler(frame => {
      if (frame.header.type === MessageType.DATA) chunks.push(frame.payload.length); return event(frame);
    }, request) };
  const transfer = new TransferClient(observed);
  f.addCleanup(async () => { await transfer.close(); session.disconnect(); await server.stop(); await hashes.close(); });
  const address = await server.start();
  await session.connect({ ...address, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) });
  await session.loginPassword('alice', password);
  const listed = await session.listDirectory({ dirId: f.users[0]!.dirId });
  const file = listed.entries.find(entry => entry.kind === 'file'); assert(file?.kind === 'file');
  const stat = await fs.stat(f.directory, { bigint: true }), destinationPath = join(f.directory, 'saved.bin');
  const serverIdentity = session.acquireTransferChannel().serverIdentity; assert(serverIdentity);
  const result = await transfer.download(file.file, { destinationPath, parentIdentity: { dev: String(stat.dev), ino: String(stat.ino) } },
    { hashPool: hashes, profileId: randomUUID(), serverIdentity }).done;
  assert.equal(result.receiptAcknowledged, true); assert.equal(result.task.state, 'COMPLETED');
  assert.deepEqual(chunks, [...Array.from({ length: 24 }, () => 4096), 13]);
  assert.equal(digest(await fs.readFile(destinationPath)), digest(content)); assert.equal(digest(await fs.readFile(prior.objectPath)), digest(content));
  await until(() => server.stats().transfers?.activeTasks === 0 && server.stats().transfers?.reservedBytes === 0);
  await transfer.close(); session.disconnect(); await server.stop(); await hashes.close();
});
