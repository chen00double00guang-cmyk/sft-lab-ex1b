import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { after, before, test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { build } from 'esbuild';
import Database from 'better-sqlite3';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import type { DbCommand, DbCommands } from '../apps/server/src/db/types.js';
import { SftServer } from '../apps/server/src/server.js';
import { SessionClient } from '../packages/client/src/session.js';
import { TransferClient } from '../packages/client/src/transfers.js';
import type { ReceiptProof, TransferFile } from '../packages/protocol/src/index.js';
import { PasswordService, createClientTrust } from '../packages/security/src/index.js';
import { SourceFile, LocalDownload, type DownloadBinding, type DownloadSelection } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { createTlsFixture, type TlsFixture } from './helpers/tls-fixture.js';

let tls: TlsFixture, workerUrl: URL, hashWorkerUrl: URL;
let credential: Awaited<ReturnType<PasswordService['hash']>>;
const password = 'isolated-client-crash-test-only';
const digest = (value: Uint8Array): string => createHash('sha256').update(value).digest('hex');
before(async () => {
  tls = await createTlsFixture();
  await build({ entryPoints: { 'crash-download-client': 'tests/helpers/crash-download-client.ts',
    'database-worker': 'apps/server/src/db/worker.ts', 'hash-worker': 'packages/storage/src/hash-worker.ts' },
    outdir: tls.directory, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(join(tls.directory, 'database-worker.js'));
  hashWorkerUrl = pathToFileURL(join(tls.directory, 'hash-worker.js'));
  const passwords = new PasswordService();
  try { credential = await passwords.hash(Buffer.from(password)); } finally { passwords.close(); }
});
after(async () => { await tls?.cleanup(); });
interface Counts { dataFrames: number; dataBytes: number; begins: number; receipts: number }
interface Boundary { kind: 'boundary'; boundary: string; pid: number; counts: Counts }
type Result = { kind: 'result'; ok: false; code: string; counts: Counts }
  | { kind: 'result'; ok: true; task: { state: string; transferId: string; file: TransferFile }; receipt: ReceiptProof;
    receiptAcknowledged: boolean; counts: Counts; cleaned: boolean };
function run(config: string, mode: string, point = 'none') {
  const child = spawn(process.execPath, [join(tls.directory, 'crash-download-client.js'), config, mode, point], { stdio: ['ignore', 'pipe', 'pipe', 'ipc'] });
  let output = '', finished = false;
  const messages: unknown[] = [];
  for (const stream of [child.stdout!, child.stderr!]) stream.on('data', data => {
    output += String(data); if (output.length > 64 * 1024) child.kill('SIGKILL');
  });
  child.on('message', message => messages.push(message));
  const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve, reject) => {
    child.once('error', reject);
    child.once('exit', (code, signal) => { finished = true; resolve({ code, signal }); });
  });
  async function message<K extends 'boundary' | 'result'>(kind: K): Promise<K extends 'boundary' ? Boundary : Result> {
    const end = performance.now() + 12000;
    while (performance.now() < end) {
      const result = messages.find(value => value && typeof value === 'object' && 'kind' in value && value.kind === kind);
      if (result) return result as K extends 'boundary' ? Boundary : Result;
      assert(!finished, `Child exited before ${kind}; output=${output}; messages=${JSON.stringify(messages)}`);
      await delay(10);
    }
    assert.fail(`Child did not reach ${kind}; bounded diagnostics: ${output}`);
  }
  return { child, exited, message, output: () => output };
}
async function until(predicate: () => boolean | Promise<boolean>) {
  const end = performance.now() + 5000;
  while (performance.now() < end) { if (await predicate()) return; await delay(10); }
  assert.fail('Expected crash recovery condition before deadline');
}
async function setup(t: TestContext) {
  const directory = await fs.mkdtemp(join(tls.directory, 'client-killed-')), dataDir = join(directory, 'data');
  const databaseFile = join(dataDir, 'metadata/metadata.db'), db = new DatabaseClient(databaseFile, { workerUrl });
  const user = await db.call('users.create', { username: 'client-crash-owner', credential });
  const root = await db.call('directories.create', { parentId: null, name: '客户端进程故障' });
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: root.dirId,
    actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  const counts = { begins: 0, receipts: 0 }, call = db.call.bind(db);
  db.call = async function<K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> {
    if (command === 'tasks.beginDownload') counts.begins++;
    if (command === 'tasks.receipt') counts.receipts++;
    return call(command, input);
  };
  const server = new SftServer({ identity: tls, database: db, dataDir, hashWorkerUrl, port: 0 });
  const address = await server.start(); // No listener skip: this is an actual network acceptance test.
  const session = new SessionClient(), hashes = new HashPool({ workerUrl: hashWorkerUrl }), transfers = new TransferClient(session);
  const children: ReturnType<typeof run>[] = [];
  t.after(async () => {
    for (const process of children) {
      if (process.child.exitCode === null && process.child.signalCode === null) process.child.kill('SIGKILL');
      await process.exited; assert(!process.output().includes(password));
    }
    session.disconnect(); await transfers.close(); await server.stop(); await hashes.close(); await db.close();
  });
  await session.connect({ ...address, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) });
  await session.loginPassword('client-crash-owner', password);
  const content = randomBytes(2 * 1024 ** 2 + 111), sourcePath = join(directory, 'source.bin');
  await fs.writeFile(sourcePath, content, { mode: 0o600 });
  const stat = await fs.lstat(sourcePath, { bigint: true });
  const uploaded = await transfers.upload(await SourceFile.open(sourcePath, { dev: String(stat.dev), ino: String(stat.ino) }),
    root.dirId, '源 文件.bin', { hashPool: hashes }).done;
  assert(uploaded.file); const file = uploaded.file;
  const parent = join(directory, 'saved'); await fs.mkdir(parent, { mode: 0o700 });
  const parentStat = await fs.lstat(parent, { bigint: true });
  const selection: DownloadSelection = { destinationPath: join(parent, '已下载 文件.bin'), parentIdentity: { dev: String(parentStat.dev), ino: String(parentStat.ino) } };
  const locatorFile = join(directory, 'locator.json'), config = join(directory, 'client.json');
  await fs.writeFile(config, JSON.stringify({ ...address, username: 'client-crash-owner', password,
    caFile: join(tls.directory, 'ca.pem'), crlFile: join(tls.directory, 'valid-crl.pem'), profileId: randomUUID(), file, selection, locatorFile }), { mode: 0o600 });
  function child(mode: string, point?: string) { const process = run(config, mode, point); children.push(process); return process; }
  async function kill(point: string) {
    const first = child('download', point), boundary = await first.message('boundary');
    assert.equal(boundary.boundary, point); assert.equal(boundary.pid, first.child.pid);
    const locator = JSON.parse(await fs.readFile(locatorFile, 'utf8')) as { selection: DownloadSelection; binding: DownloadBinding };
    assert.deepEqual(locator.selection, selection); assert.equal(locator.binding.objectId, file.objectId);
    assert(first.child.kill('SIGKILL')); assert.deepEqual(await first.exited, { code: null, signal: 'SIGKILL' });
    await until(() => server.stats().admission.connected === 1 && server.stats().transfers?.downloads === 0);
    return { boundary, locator, workspace: join(parent, `.sft-${locator.binding.transferId}`) };
  }
  async function recover(cleanup = false) {
    const process = child(cleanup ? 'recover-cleanup' : 'recover'), result = await process.message('result');
    assert.deepEqual(await process.exited, { code: 0, signal: null });
    assert.equal(result.counts.dataBytes, 0); assert.equal(result.counts.dataFrames, 0); assert.equal(result.counts.begins, 0);
    return result;
  }
  const task = (transferId: string) => db.call('tasks.get', { userId: user.userId, expectedAuthVersion: user.authVersion, transferId });
  return { directory, content, selection, file, counts, kill, recover, task, db, databaseFile, server };
}

for (const point of ['checkpoint', 'before-link', 'after-link', 'after-local-commit', 'receipt-confirmed', 'after-receipt-ack']) {
  test(`actual client SIGKILL at ${point} preserves honest download recovery and receipt identity`, { timeout: 30000 }, async t => {
    const f = await setup(t), { boundary, locator, workspace } = await f.kill(point);
    const statePath = join(workspace, 'state.json'), originalManifest = await fs.readFile(statePath, 'utf8');
    const manifest = JSON.parse(originalManifest) as { state: string; receiptId: string | null; receiptAcknowledged: boolean; durableOffset: number };
    const expectedState = point === 'checkpoint' ? 'RECEIVING' : ['before-link', 'after-link'].includes(point) ? 'COMMITTING' : 'LOCAL_COMMITTED';
    assert.equal(manifest.state, expectedState); assert.equal(manifest.receiptAcknowledged, point === 'after-receipt-ack');
    assert(boundary.counts.begins >= 1);
    const begins = f.counts.begins, receipts = f.counts.receipts;
    if (point === 'checkpoint' || point === 'before-link') {
      await assert.rejects(fs.lstat(f.selection.destinationPath), { code: 'ENOENT' });
      if (point === 'checkpoint') assert(manifest.durableOffset > 0 && manifest.durableOffset < f.content.length);
      else assert.equal(manifest.durableOffset, f.content.length);
      const recovered = await f.recover(); assert.equal(recovered.ok, false);
      if (!recovered.ok) assert.equal(recovered.code, 'LOCAL_RECOVERY_REQUIRED');
      assert.equal(f.counts.receipts, receipts); assert.equal(f.counts.begins, begins);
      assert.notEqual((await f.task(locator.binding.transferId)).state, 'COMPLETED');
      assert.equal(await fs.readFile(statePath, 'utf8'), originalManifest);
      await assert.rejects(LocalDownload.cleanupTerminal(locator.selection, locator.binding), { code: 'LOCAL_RECOVERY_REQUIRED' });
      // Unfinished local evidence is deliberately preserved; safe abandonment is a separate operation.
      await assert.rejects(fs.lstat(f.selection.destinationPath), { code: 'ENOENT' });
    } else {
      const before = await fs.lstat(f.selection.destinationPath, { bigint: true });
      assert.equal(before.size, BigInt(f.content.length)); assert.equal(before.nlink, 2n);
      assert.equal(digest(await fs.readFile(f.selection.destinationPath)), digest(f.content));
      const expectedServer = ['receipt-confirmed', 'after-receipt-ack'].includes(point) ? 'COMPLETED' : 'AWAITING_RECEIPT';
      assert.equal((await f.task(locator.binding.transferId)).state, expectedServer);
      // Once ack is durable, cleanup is allowed; defer it until the second independent recovery.
      if (point !== 'after-receipt-ack') await assert.rejects(LocalDownload.cleanupTerminal(locator.selection, locator.binding), { code: 'LOCAL_RECOVERY_REQUIRED' });
      const first = await f.recover(); assert(first.ok); assert.equal(first.receiptAcknowledged, true);
      assert.equal(first.task.state, 'COMPLETED'); assert.equal(first.receipt.receiptId, manifest.receiptId);
      assert.equal(first.task.transferId, locator.binding.transferId); assert.deepEqual(first.task.file, f.file);
      const second = await f.recover(true); assert(second.ok); assert.equal(second.cleaned, true);
      assert.equal(second.receipt.receiptId, manifest.receiptId); assert.equal(f.counts.begins, begins);
      await assert.rejects(fs.lstat(workspace), { code: 'ENOENT' });
      const after = await fs.lstat(f.selection.destinationPath, { bigint: true });
      assert.equal(after.ino, before.ino); assert.equal(after.dev, before.dev); assert.equal(after.nlink, 1n);
      assert.equal(after.mtimeNs, before.mtimeNs); assert.equal(digest(await fs.readFile(f.selection.destinationPath)), digest(f.content));
      await LocalDownload.cleanupTerminal(locator.selection, locator.binding);
      const raw = new Database(f.databaseFile, { readonly: true });
      try {
        assert.deepEqual(raw.pragma('quick_check'), [{ quick_check: 'ok' }]);
        const receiptRows = raw.prepare('SELECT receipt_id FROM download_receipts WHERE transfer_id=?').all(locator.binding.transferId);
        assert.deepEqual(receiptRows, [{ receipt_id: manifest.receiptId }]);
      } finally { raw.close(); }
    }
    await until(() => f.server.stats().transfers?.activeTasks === 0);
    assert.equal(f.server.stats().transfers?.reservedBytes, 0);
  });
}

for (const variant of ['changed-content', 'conflicting-destination']) {
  test(`client restart rejects ${variant} without a receipt, overwrite or unsafe cleanup`, { timeout: 30000 }, async t => {
    const f = await setup(t), point = variant === 'changed-content' ? 'after-local-commit' : 'before-link';
    const { locator, workspace } = await f.kill(point), receipts = f.counts.receipts, begins = f.counts.begins;
    const replacement = variant === 'changed-content' ? Buffer.from(f.content) : Buffer.from('preserve this unrelated destination');
    replacement[0] = replacement[0]! ^ 1;
    await fs.writeFile(f.selection.destinationPath, replacement, { mode: 0o600 });
    const before = await fs.lstat(f.selection.destinationPath, { bigint: true });
    const result = await f.recover(); assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.code, variant === 'changed-content' ? 'LOCAL_HASH_MISMATCH' : 'LOCAL_RECOVERY_REQUIRED');
    assert.equal(f.counts.receipts, receipts); assert.equal(f.counts.begins, begins);
    assert.notEqual((await f.task(locator.binding.transferId)).state, 'COMPLETED');
    assert.deepEqual(await fs.readFile(f.selection.destinationPath), replacement);
    const after = await fs.lstat(f.selection.destinationPath, { bigint: true });
    assert.equal(after.ino, before.ino); assert.equal(after.mtimeNs, before.mtimeNs);
    await assert.rejects(LocalDownload.cleanupTerminal(locator.selection, locator.binding), { code: 'LOCAL_RECOVERY_REQUIRED' });
    assert((await fs.lstat(workspace)).isDirectory());
  });
}
