import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { after, before, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { build } from 'esbuild';
import Database from 'better-sqlite3';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { SessionClient } from '../packages/client/src/session.js';
import { TransferClient } from '../packages/client/src/transfers.js';
import { MessageType, validateG2Response } from '../packages/protocol/src/index.js';
import { PasswordService, createClientTrust } from '../packages/security/src/index.js';
import { SourceFile } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { createTlsFixture, type TlsFixture } from './helpers/tls-fixture.js';

let tls: TlsFixture, workerUrl: URL, hashWorkerUrl: URL;
let credential: Awaited<ReturnType<PasswordService['hash']>>;
const password = 'isolated-real-process-crash-test-only';
const digest = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
before(async () => {
  tls = await createTlsFixture();
  await build({ entryPoints: { 'crash-server': 'tests/helpers/crash-server.ts', 'database-worker': 'apps/server/src/db/worker.ts',
    'hash-worker': 'packages/storage/src/hash-worker.ts' }, outdir: tls.directory, bundle: true,
    platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(join(tls.directory, 'database-worker.js'));
  hashWorkerUrl = pathToFileURL(join(tls.directory, 'hash-worker.js'));
  const passwords = new PasswordService();
  try { credential = await passwords.hash(Buffer.from(password)); } finally { passwords.close(); }
});
after(async () => { await tls?.cleanup(); });

interface Ready { kind: 'ready'; host: string; port: number; pid: number }
interface Boundary { kind: 'boundary'; boundary: string; transferId: string; pid: number }
function run(config: string, point: string) {
  const child = spawn(process.execPath, [join(tls.directory, 'crash-server.js'), config, point], { stdio: ['ignore', 'pipe', 'pipe', 'ipc'] });
  let output = '';
  const messages: unknown[] = [];
  for (const stream of [child.stdout!, child.stderr!]) stream.on('data', data => {
    output += String(data); if (output.length > 64 * 1024) child.kill('SIGKILL');
  });
  child.on('message', message => messages.push(message));
  let finished = false;
  const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve, reject) => {
    child.once('error', reject);
    child.once('exit', (code, signal) => { finished = true; resolve({ code, signal }); });
  });
  async function message<K extends 'ready' | 'boundary'>(kind: K): Promise<K extends 'ready' ? Ready : Boundary> {
    const end = performance.now() + 10000;
    while (performance.now() < end) {
      const result = messages.find(value => value && typeof value === 'object' && 'kind' in value && value.kind === kind);
      if (result) return result as K extends 'ready' ? Ready : Boundary;
      assert(!finished, `Child exited before ${kind}: ${output}`);
      await delay(10);
    }
    assert.fail(`Child did not reach ${kind}; bounded diagnostics: ${output}`);
  }
  return { child, exited, message, output: () => output };
}

for (const point of ['checkpoint', 'before-intent', 'after-intent', 'after-object', 'after-metadata', 'after-cleanup']) {
  test(`real SIGKILL at ${point} recovers upload without false success, duplicate publication or quota`, { timeout: 25000 }, async t => {
    const directory = await fs.mkdtemp(join(tls.directory, 'killed-')), dataDir = join(directory, 'data');
    const databaseFile = join(dataDir, 'metadata/metadata.db');
    const db = new DatabaseClient(databaseFile, { workerUrl });
    const user = await db.call('users.create', { username: 'crash-owner', credential });
    const root = await db.call('directories.create', { parentId: null, name: '进程故障核验' });
    await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: root.dirId,
      actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
    await db.close();
    const config = join(directory, 'server.json');
    await fs.writeFile(config, JSON.stringify({ schemaVersion: 1, host: '127.0.0.1', port: 7443, dataDir,
      certFile: join(tls.directory, 'server.pem'), keyFile: join(tls.directory, 'server.key') }), { mode: 0o600 });
    const children: ReturnType<typeof run>[] = [];
    const session = new SessionClient(), hashes = new HashPool({ workerUrl: hashWorkerUrl }), transfers = new TransferClient(session);
    t.after(async () => {
      session.disconnect(); await transfers.close(); await hashes.close();
      for (const process of children) {
        if (process.child.exitCode === null && process.child.signalCode === null) process.child.kill('SIGKILL');
        await process.exited;
        assert(!process.output().includes(password));
      }
    });
    const content = randomBytes(2 * 1024 ** 2 + 111), sourcePath = join(directory, '源 文件.bin');
    await fs.writeFile(sourcePath, content, { mode: 0o600 });
    const sourceStat = await fs.lstat(sourcePath, { bigint: true });
    const start = async (boundary: string) => {
      const process = run(config, boundary); children.push(process);
      const address = await process.message('ready'); assert.equal(address.pid, process.child.pid);
      await session.connect({ host: address.host, port: address.port, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) });
      await session.loginPassword('crash-owner', password);
      return process;
    };
    const first = await start(point), operationId = randomUUID();
    const upload = transfers.upload(await SourceFile.open(sourcePath, { dev: String(sourceStat.dev), ino: String(sourceStat.ino) }),
      root.dirId, '崩溃 边界.bin', { hashPool: hashes, clientOperationId: operationId });
    const uploadOutcome = upload.done.then(value => ({ ok: true as const, value }), error => ({ ok: false as const, error }));
    const boundary = await first.message('boundary');
    assert.equal(boundary.boundary, point); assert.equal(boundary.pid, first.child.pid);
    assert.equal(boundary.transferId, upload.snapshot().transferId);
    const atBoundary = new Database(databaseFile, { readonly: true });
    try {
      const state = atBoundary.prepare('SELECT state,durable_offset FROM transfers WHERE id=?').get(boundary.transferId) as { state: string; durable_offset: number };
      const expectedState = point === 'checkpoint' ? 'TRANSFERRING' : point === 'before-intent' ? 'VERIFYING'
        : ['after-intent', 'after-object'].includes(point) ? 'COMMITTING' : 'COMPLETED';
      assert.equal(state.state, expectedState);
      assert(state.durable_offset > 0);
      if (point === 'checkpoint') assert(state.durable_offset < content.length);
      else assert.equal(state.durable_offset, content.length);
    } finally { atBoundary.close(); }
    assert(first.child.kill('SIGKILL'));
    assert.deepEqual(await first.exited, { code: null, signal: 'SIGKILL' });
    const outcome = await uploadOutcome;
    // Once the metadata commits, an independent STATUS poll may legitimately observe success.
    if (!['after-metadata', 'after-cleanup'].includes(point)) {
      assert.equal(outcome.ok, false); assert.notEqual(upload.snapshot().phase, 'COMPLETED');
    }
    session.disconnect();

    let second = await start('none');
    for (let restart = 0; restart < 2; restart++) {
      const channel = session.acquireTransferChannel();
      const status = validateG2Response(await channel.request(MessageType.TASK_STATUS, {}, {
        transferId: Buffer.from(boundary.transferId.replaceAll('-', ''), 'hex') }), 'server');
      assert(status.type === MessageType.TASK_STATUS);
      const task = status.metadata.task;
      assert.equal(task.clientOperationId, operationId);
      const page = await session.listDirectory({ dirId: root.dirId });
      const objects = (await Promise.all((await fs.readdir(join(dataDir, 'objects'))).map(async shard => {
        const shardPath = join(dataDir, 'objects', shard), stat = await fs.lstat(shardPath);
        assert(stat.isDirectory() && !stat.isSymbolicLink());
        return fs.readdir(shardPath);
      }))).flat();
      const raw = new Database(databaseFile, { readonly: true });
      try {
        assert.deepEqual(raw.pragma('quick_check'), [{ quick_check: 'ok' }]);
        const records = raw.prepare('SELECT count(*) AS count FROM transfers WHERE client_operation_id=?').get(operationId) as { count: number };
        assert.equal(records.count, 1);
        const audit = raw.prepare("SELECT count(*) AS count FROM audit_events WHERE event='TASK_COMPLETED'").get() as { count: number };
        if (point === 'checkpoint') {
          assert.equal(task.state, 'FAILED'); assert.equal(task.error?.code, 'SERVER_RESTARTED');
          assert.equal(page.entries.length, 0); assert.equal(audit.count, 0);
          assert.deepEqual(objects, []);
        } else {
          assert.equal(task.state, 'COMPLETED'); assert.equal(task.direction, 'upload');
          if (task.direction !== 'upload' || !task.file) assert.fail('Recovered upload lacks a visible object');
          if (outcome.ok) assert.deepEqual(outcome.value.file, task.file);
          assert.deepEqual(objects, [task.file.objectId]);
          assert.equal(page.entries.length, 1); assert.equal(audit.count, 1);
          assert.equal(task.durableOffset, String(content.length));
          const object = join(dataDir, 'objects', task.file.objectId.slice(0, 2), task.file.objectId);
          const saved = await fs.readFile(object); assert.equal(saved.length, content.length); assert.equal(digest(saved), digest(content));
          assert.equal((await fs.lstat(object)).nlink, 1);
        }
      } finally { raw.close(); }
      assert.deepEqual(await fs.readdir(join(dataDir, 'staging')), []);
      assert(second.child.kill('SIGTERM')); assert.deepEqual(await second.exited, { code: 0, signal: null });
      session.disconnect();
      const check = new DatabaseClient(databaseFile, { workerUrl });
      try {
        const usage = await check.call('tasks.usage', { userId: user.userId });
        const expected = point === 'checkpoint' ? '0' : String(content.length);
        assert.equal(usage.usedBytes, expected); assert.equal(usage.serviceCommittedBytes, expected);
        assert.equal(usage.reservedBytes, '0'); assert.equal(usage.serviceReservedBytes, '0');
        assert.equal(usage.serviceRemainingBytes, '0'); assert.equal(usage.serviceCleanupBytes, '0');
      } finally { await check.close(); }
      if (restart === 0) second = await start('none');
    }
  });
}
