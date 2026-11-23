import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { after, before, test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import type { DbCommand, DbCommands } from '../apps/server/src/db/types.js';
import { SftServer } from '../apps/server/src/server.js';
import { SessionClient } from '../packages/client/src/session.js';
import { TransferClient, type DownloadProgress, type TransferClientOptions } from '../packages/client/src/transfers.js';
import { SourceFile, type DownloadSelection, type DownloadBinding } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { PasswordService, createClientTrust } from '../packages/security/src/index.js';
import type { TransferFile } from '../packages/protocol/src/index.js';
import { createTlsFixture, type TlsFixture } from './helpers/tls-fixture.js';

let tls: TlsFixture, workerUrl: URL, hashWorkerUrl: URL;
let credential: Awaited<ReturnType<PasswordService['hash']>>;
const password = 'local-download-integration-only';
before(async () => {
  tls = await createTlsFixture();
  await build({ entryPoints: { database: 'apps/server/src/db/worker.ts', hash: 'packages/storage/src/hash-worker.ts' },
    outdir: tls.directory, outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(join(tls.directory, 'database.mjs')); hashWorkerUrl = pathToFileURL(join(tls.directory, 'hash.mjs'));
  const kdf = new PasswordService(); credential = await kdf.hash(Buffer.from(password)); kdf.close();
});
after(async () => { await tls?.cleanup(); });
const digest = (content: Uint8Array): string => createHash('sha256').update(content).digest('hex');
async function until(predicate: () => boolean | Promise<boolean>, timeout = 5000): Promise<void> {
  const end = performance.now() + timeout;
  while (performance.now() < end) { if (await predicate()) return; await delay(10); }
  assert.fail('Expected download condition before deadline');
}
async function setup(t: TestContext, options: TransferClientOptions = {}) {
  const directory = await fs.mkdtemp(join(tls.directory, 'downloads-')), dataDir = join(directory, 'data');
  const db = new DatabaseClient(join(dataDir, 'metadata/metadata.db'), { workerUrl });
  const user = await db.call('users.create', { username: 'alice', credential });
  const root = await db.call('directories.create', { parentId: null, name: '下载实验' });
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory',
    resourceId: root.dirId, actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  const logs: unknown[] = [];
  const server = new SftServer({ identity: tls, database: db, dataDir, hashWorkerUrl, port: 0, log: entry => logs.push(entry) });
  const session = new SessionClient(), hashes = new HashPool({ workerUrl: hashWorkerUrl });
  const transfers = new TransferClient(session, options), profileId = randomUUID();
  t.after(async () => { await transfers.close(); session.disconnect(); await server.stop(); await hashes.close(); await db.close(); });
  const address = await server.start(); // Listener failure must fail this integration, never silently skip.
  const connection = { ...address, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) };
  async function login(): Promise<void> { await session.connect(connection); await session.loginPassword('alice', password); }
  await login();
  async function source(content: Uint8Array) {
    const path = join(directory, randomUUID()); await fs.writeFile(path, content);
    const stat = await fs.lstat(path, { bigint: true });
    return SourceFile.open(path, { dev: String(stat.dev), ino: String(stat.ino) });
  }
  async function upload(content: Buffer, name = '源 文件.bin'): Promise<TransferFile> {
    const result = await transfers.upload(await source(content), root.dirId, name, { hashPool: hashes }).done;
    assert(result.file); return result.file;
  }
  async function selection(): Promise<DownloadSelection> {
    const parent = await fs.mkdtemp(join(directory, 'saved-')), stat = await fs.stat(parent, { bigint: true });
    return { destinationPath: join(parent, '保存 文件.bin'), parentIdentity: { dev: String(stat.dev), ino: String(stat.ino) } };
  }
  function downloadOptions() {
    const serverIdentity = session.acquireTransferChannel().serverIdentity;
    assert(serverIdentity); return { hashPool: hashes, profileId, serverIdentity };
  }
  const task = (transferId: string) => db.call('tasks.get', { userId: user.userId, expectedAuthVersion: user.authVersion, transferId });
  return { db, user, root, logs, dataDir, server, session, hashes, transfers, source, upload, selection, downloadOptions, login, task, directory };
}

test('real TLS downloads empty, Chinese text and binary data from listed uploaded files with durable receipts', { timeout: 25000 }, async t => {
  const f = await setup(t), connectionId = f.session.snapshot().connectionId;
  for (const [name, content] of [['空 文件.txt', Buffer.alloc(0)], ['中文 文本.txt', Buffer.from('实验 1B：下载完整性\n')],
    ['二进制 file.bin', randomBytes(2 * 1024 ** 2 + 123)]] as const) {
    const uploaded = await f.upload(content, name), page = await f.session.listDirectory({ dirId: f.root.dirId });
    const entry = page.entries.find(item => item.kind === 'file' && item.file.fileId === uploaded.fileId);
    assert(entry?.kind === 'file'); assert.deepEqual(entry.file, uploaded);
    const target = await f.selection(); let savedBinding: DownloadBinding | null = null;
    const handle = f.transfers.download(entry.file, target, { ...f.downloadOptions(), onBinding: async binding => {
      savedBinding = binding;
      const file = await fs.open(join(f.directory, `${binding.transferId}.json`), 'wx', 0o600);
      try { await file.writeFile(JSON.stringify({ selection: target, binding })); await file.sync(); } finally { await file.close(); }
    } });
    const result = await handle.done;
    assert.equal(result.task.state, 'COMPLETED'); assert.equal(result.receiptAcknowledged, true); assert(savedBinding);
    const saved = await fs.readFile(target.destinationPath);
    assert.deepEqual(saved, content); assert.equal(digest(saved), uploaded.sha256);
    const manifest = JSON.parse(await fs.readFile(join(target.destinationPath, '..', `.sft-${result.task.transferId}`, 'state.json'), 'utf8'));
    assert.equal(manifest.state, 'LOCAL_COMMITTED'); assert.equal(manifest.receiptAcknowledged, true);
    assert.equal(manifest.receiptId, result.receipt.receiptId); assert.equal((await f.task(result.task.transferId)).state, 'COMPLETED');
    assert.equal(handle.snapshot().phase, 'COMPLETED'); assert.equal(handle.snapshot().durableOffset, content.length);
    assert.equal(f.session.snapshot().connectionId, connectionId);
  }
  await until(() => f.server.stats().transfers?.activeTasks === 0 && f.server.stats().transfers?.downloads === 0);
  assert.equal(f.server.stats().transfers?.reservedBytes, 0);
  assert.deepEqual(f.transfers.stats(), { active: 0, queued: 0, routes: 0, prefixDigests: 0, closed: false });
  assert(!JSON.stringify(f.logs).includes(password));
});

test('real download cancellation drains a partial file and leaves its session usable', { timeout: 20000 }, async t => {
  const cancellations: Promise<DownloadProgress>[] = [];
  let started = false, cancellingNotifications = 0;
  const f = await setup(t, { onDownloadProgress: progress => {
    if (progress.phase === 'CANCELLING') {
      // Re-enter once, before the original cancel() returns to the observer.
      if (++cancellingNotifications === 1) cancellations.push(handle.cancel());
    } else if (!started && progress.receivedBytes >= 65536) {
      started = true; cancellations.push(handle.cancel());
    }
  } });
  const file = await f.upload(randomBytes(4 * 1024 ** 2)), target = await f.selection();
  const handle = f.transfers.download(file, target, f.downloadOptions());
  await assert.rejects(handle.done, error => error instanceof Error && 'code' in error && ['CANCELLED', 'TRANSFER_CANCELLED'].includes(String(error.code)));
  assert.equal(cancellations.length, 2);
  const final = await handle.cancel();
  assert.equal(final.phase, 'CANCELLED'); assert.deepEqual(await Promise.all(cancellations), [final, final]);
  assert.equal(cancellingNotifications, 1); await assert.rejects(fs.access(target.destinationPath));
  assert.equal((await f.task(handle.snapshot().transferId!)).state, 'CANCELLED');
  await until(() => f.server.stats().transfers?.activeTasks === 0 && f.server.stats().transfers?.downloads === 0);
  assert.equal(f.server.stats().transfers?.reservedBytes, 0); assert.equal(f.session.snapshot().state, 'authenticated');
  assert.equal((await f.session.listDirectory({ dirId: f.root.dirId })).entries.length, 1);
});

test('real download disconnect before FINISH removes partial data and releases server credit', { timeout: 20000 }, async t => {
  let disconnected = false;
  const f = await setup(t, { onDownloadProgress: progress => {
    if (progress.receivedBytes >= 65536 && !disconnected) { disconnected = true; f.session.disconnect(); }
  } });
  const file = await f.upload(randomBytes(4 * 1024 ** 2)), target = await f.selection();
  const handle = f.transfers.download(file, target, f.downloadOptions());
  await assert.rejects(handle.done, { code: 'CONNECTION_CLOSED' }); await assert.rejects(fs.access(target.destinationPath));
  await until(async () => (await f.task(handle.snapshot().transferId!)).state === 'FAILED');
  await until(() => f.server.stats().transfers?.activeTasks === 0 && f.server.stats().transfers?.downloads === 0);
  assert.equal(f.server.stats().transfers?.reservedBytes, 0);
  await f.login(); assert.equal((await f.session.listDirectory({ dirId: f.root.dirId })).entries.length, 1);
});

test('real download destination conflict preserves the existing local file and confirms cancellation', { timeout: 15000 }, async t => {
  const f = await setup(t), file = await f.upload(Buffer.from('new data')), target = await f.selection();
  await fs.writeFile(target.destinationPath, 'keep local data');
  const handle = f.transfers.download(file, target, f.downloadOptions());
  await assert.rejects(handle.done, { code: 'LOCAL_CONFLICT' }); assert.equal(await fs.readFile(target.destinationPath, 'utf8'), 'keep local data');
  assert.equal((await f.task(handle.snapshot().transferId!)).state, 'CANCELLED');
  await until(() => f.server.stats().transfers?.activeTasks === 0 && f.server.stats().transfers?.downloads === 0);
  assert.equal(f.session.snapshot().state, 'authenticated');
});

test('a lost receipt reply recovers the saved file after reauthentication using only status and receipt', { timeout: 20000 }, async t => {
  const f = await setup(t), content = Buffer.from('saved file survives lost receipt reply');
  const file = await f.upload(content), target = await f.selection(), call = f.db.call.bind(f.db);
  let dropped = false, receiptCalls = 0, beginCalls = 0, savedBinding: DownloadBinding | null = null;
  f.db.call = async function<K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> {
    if (command === 'tasks.beginDownload') beginCalls++;
    const result = await call(command, input);
    if (command === 'tasks.receipt') {
      receiptCalls++;
      if (!dropped) { dropped = true; f.session.disconnect('TEST_LOST_RECEIPT_REPLY'); }
    }
    return result;
  };
  const initial = f.transfers.download(file, target, { ...f.downloadOptions(), onBinding: async value => { savedBinding = value; } });
  const result = await initial.done;
  assert.equal(result.receiptAcknowledged, false); assert.equal(initial.snapshot().phase, 'LOCAL_COMMITTED'); assert(savedBinding);
  assert.equal((await f.task(result.task.transferId)).state, 'COMPLETED'); assert.deepEqual(await fs.readFile(target.destinationPath), content);
  await until(() => f.server.stats().transfers?.downloads === 0); const beforeBegins = beginCalls;
  await f.login();
  const recovered = await f.transfers.recoverDownloadReceipt(target, savedBinding, f.downloadOptions()).done;
  assert.equal(recovered.receiptAcknowledged, true); assert.equal(recovered.receipt.receiptId, result.receipt.receiptId);
  assert.equal(beginCalls, beforeBegins); assert.equal(receiptCalls, 2); assert.deepEqual(await fs.readFile(target.destinationPath), content);
  assert.equal(f.session.snapshot().state, 'authenticated');
});

test('disconnect while final local hash runs still publishes and later confirms the saved receipt', { timeout: 20000 }, async t => {
  const f = await setup(t), content = randomBytes(1024 * 1024 + 25), file = await f.upload(content), target = await f.selection();
  let savedBinding: DownloadBinding | null = null, disconnected = false;
  const pool: Pick<HashPool, 'hash'> = { hash: async (...args) => {
    if (!disconnected) { disconnected = true; f.session.disconnect('TEST_AFTER_FINISH'); }
    return f.hashes.hash(...args);
  } };
  const initial = f.transfers.download(file, target, { ...f.downloadOptions(), hashPool: pool, onBinding: async value => { savedBinding = value; } });
  const result = await initial.done;
  assert.equal(result.receiptAcknowledged, false); assert(savedBinding); assert.deepEqual(await fs.readFile(target.destinationPath), content);
  await until(() => f.server.stats().transfers?.downloads === 0);
  assert.equal((await f.task(result.task.transferId)).state, 'AWAITING_RECEIPT');
  await f.login(); const recovered = await f.transfers.recoverDownloadReceipt(target, savedBinding, f.downloadOptions()).done;
  assert.equal(recovered.receiptAcknowledged, true); assert.equal(recovered.receipt.receiptId, result.receipt.receiptId);
  assert.equal((await f.task(result.task.transferId)).state, 'COMPLETED');
});

test('two uploads and two downloads share one real TLS connection without cross-routing results', { timeout: 25000 }, async t => {
  const f = await setup(t), content = randomBytes(1024 * 1024 + 17), remote = await f.upload(content);
  const [first, second] = await Promise.all([f.selection(), f.selection()]);
  const [left, right] = await Promise.all([f.source(content), f.source(Buffer.from('second upload'))]);
  const operations = [f.transfers.upload(left, f.root.dirId, 'parallel-one.bin', { hashPool: f.hashes }),
    f.transfers.download(remote, first, f.downloadOptions()),
    f.transfers.upload(right, f.root.dirId, 'parallel-two.txt', { hashPool: f.hashes }),
    f.transfers.download(remote, second, f.downloadOptions())];
  assert.equal(f.transfers.stats().active, 4); await Promise.all(operations.map(operation => operation.done));
  assert.deepEqual(await fs.readFile(first.destinationPath), content); assert.deepEqual(await fs.readFile(second.destinationPath), content);
  assert.equal(new Set(operations.map(operation => operation.snapshot().transferId)).size, 4);
  assert(operations.every(operation => operation.snapshot().phase === 'COMPLETED'));
  await until(() => f.server.stats().transfers?.activeTasks === 0 && f.server.stats().transfers?.downloads === 0);
  assert.equal(f.server.stats().transfers?.reservedBytes, 0); assert.equal(f.session.snapshot().state, 'authenticated');
});
