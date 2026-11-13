import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { after, before, test, type TestContext } from 'node:test';
import { build } from 'esbuild';
import Database from 'better-sqlite3';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { DatabaseError, type DbCommand, type DbCommands, type TaskLeaseActor } from '../apps/server/src/db/types.js';
import { SftServer } from '../apps/server/src/server.js';
import type { TaskSnapshot } from '../packages/protocol/src/transfer-messages.js';
import { ServerFiles, StorageError, writeAll } from '../packages/storage/src/server-files.js';
import { HashPool, HashPoolError } from '../packages/storage/src/hash-pool.js';
import { createTlsFixture, type TlsFixture } from './helpers/tls-fixture.js';

let tls: TlsFixture, workerUrl: URL, hashWorkerUrl: URL;
const digest = (content: Uint8Array): string => createHash('sha256').update(content).digest('hex');
const contentSize = 196719, durableOffset = 65539, tailBytes = 4096;
before(async () => {
  tls = await createTlsFixture();
  await build({ entryPoints: { database: 'apps/server/src/db/worker.ts', hash: 'packages/storage/src/hash-worker.ts' },
    outdir: tls.directory, outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(join(tls.directory, 'database.mjs')); hashWorkerUrl = pathToFileURL(join(tls.directory, 'hash.mjs'));
});
after(async () => { await tls?.cleanup(); });

async function setup(t: TestContext, databaseWorkerUrl = workerUrl) {
  const directory = await fs.mkdtemp(join(tls.directory, 'resume-startup-')), dataDir = join(directory, 'data');
  const databasePath = join(dataDir, 'metadata/metadata.db');
  let db = new DatabaseClient(databasePath, { workerUrl: databaseWorkerUrl }), server: SftServer | undefined;
  t.after(async () => { await server?.stop(); await db.close(); await fs.rm(directory, { recursive: true, force: true }); });
  const user = await db.call('users.create', { username: 'resume-owner',
    credential: { algorithm: 'scrypt-v1', salt: randomBytes(16), hash: randomBytes(32) } });
  const root = await db.call('directories.create', { parentId: null, name: '启动恢复目录' });
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: root.dirId,
    actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  const actor = { userId: user.userId, expectedAuthVersion: user.authVersion, connectionId: randomUUID() };
  const files = await ServerFiles.open(dataDir);
  const content = Buffer.alloc(contentSize); for (let i = 0; i < content.length; i++) content[i] = (i * 31 + Math.floor(i / 257)) & 0xff;

  async function upload(complete = false, owner = actor) {
    const begun = await db.call('tasks.beginUpload', { ...owner, clientOperationId: randomUUID(), dirId: root.dirId,
      name: `${randomUUID()}.bin`, size: String(content.length), sha256: digest(content), resumable: !complete });
    const transferId = begun.task.transferId, file = await files.createStaging(transferId);
    try { await writeAll(file, complete ? content : content.subarray(0, durableOffset + tailBytes), 0); await file.sync(); }
    finally { await file.close(); }
    const ready = await db.call('tasks.ready', { ...owner, transferId });
    const lease: TaskLeaseActor = { ...owner, transferId, leaseEpoch: ready.lease.leaseEpoch };
    await db.call('tasks.start', lease);
    const offset = complete ? content.length : durableOffset;
    let task = await db.call('tasks.checkpoint', { ...lease, durableOffset: String(offset), durablePrefixSha256: digest(content.subarray(0, offset)) });
    let path = join(dataDir, 'staging', `${transferId}.part`);
    if (complete) {
      await db.call('tasks.verifying', lease);
      const evidence = { verifiedSize: String(content.length), verifiedSha256: digest(content) };
      const prepared = await db.call('tasks.committing', { ...lease, ...evidence });
      await files.publish(transferId, prepared.intent.objectId);
      task = await db.call('tasks.commitUpload', { ...lease, ...evidence, objectId: prepared.intent.objectId });
      await files.removeStaging(transferId); await db.call('tasks.cleanupComplete', { transferId });
      path = join(dataDir, 'objects', prepared.intent.objectId.slice(0, 2), prepared.intent.objectId);
    }
    return { task, lease, path };
  }
  async function seed(direction: 'upload' | 'download', owner = actor) {
    if (direction === 'upload') return upload(false, owner);
    const source = await upload(true, owner);
    assert.equal(source.task.direction, 'upload'); assert(source.task.file);
    const begun = await db.call('tasks.beginDownload', { ...owner, clientOperationId: randomUUID(), fileId: source.task.file.fileId, resumable: true });
    const transferId = begun.task.transferId, ready = await db.call('tasks.ready', { ...owner, transferId });
    const lease: TaskLeaseActor = { ...owner, transferId, leaseEpoch: ready.lease.leaseEpoch };
    await db.call('tasks.start', lease);
    const task = await db.call('tasks.checkpoint', { ...lease, durableOffset: String(durableOffset),
      durablePrefixSha256: digest(content.subarray(0, durableOffset)) });
    return { task, lease, path: source.path };
  }
  async function suspend(seeded: Awaited<ReturnType<typeof seed>>, state: 'PAUSED' | 'INTERRUPTED') {
    if (state === 'PAUSED') await db.call('tasks.pauseBegin', seeded.lease);
    return { ...seeded, task: await db.call('tasks.suspend', { ...seeded.lease, state }) };
  }
  async function initialize(present: boolean, ready = false) {
    const begun = await db.call('tasks.beginUpload', { ...actor, clientOperationId: randomUUID(), dirId: root.dirId,
      name: `${randomUUID()}.bin`, size: String(content.length), sha256: digest(content), resumable: true });
    const transferId = begun.task.transferId;
    if (present) { const file = await files.createStaging(transferId); await file.close(); }
    return { task: ready ? (await db.call('tasks.ready', { ...actor, transferId })).task : begun.task,
      path: join(dataDir, 'staging', `${transferId}.part`) };
  }
  async function prepare(seeded: Awaited<ReturnType<typeof seed>>, offset = durableOffset) {
    const stopped = await suspend(seeded, 'INTERRUPTED'), task = stopped.task;
    const common = { resumeOperationId: randomUUID(), expectedLeaseEpoch: task.leaseEpoch, clientOperationId: task.clientOperationId,
      size: task.size, sha256: task.sha256 };
    const request = task.direction === 'upload' ? { ...common, direction: 'upload' as const }
      : { ...common, direction: 'download' as const, objectId: task.file.objectId, version: task.file.version,
        durableOffset: String(offset), durablePrefixSha256: digest(content.subarray(0, offset)) };
    const result = await db.call('tasks.resumePrepare', { ...actor, connectionId: randomUUID(), transferId: task.transferId, request,
      targetOffset: String(offset), targetPrefixSha256: digest(content.subarray(0, offset)), verifiedSize: task.size, verifiedSha256: task.sha256 });
    assert(result.intent); return { ...seeded, task: result.task, intent: result.intent };
  }
  function expire(transferId: string) {
    const raw = new Database(databasePath);
    try { raw.prepare('UPDATE transfers SET expires_at_ms=created_at_ms WHERE id=?').run(transferId); } finally { raw.close(); }
  }
  async function launch(failure?: string) {
    await server?.stop(); server = undefined; await db.close();
    db = new DatabaseClient(databasePath, { workerUrl: databaseWorkerUrl });
    server = new SftServer({ identity: tls, database: db, dataDir, hashWorkerUrl, port: 0 });
    if (failure) {
      await assert.rejects(server.start(), { code: failure }); assert.equal(server.stats().ready, false);
      assert.equal(server.stats().admission.connected, 0); assert.equal(server.stats().transfers, null); return server;
    }
    const address = await server.start(); assert(address.port > 0); assert.equal(server.stats().ready, true);
    // Startup recovery must never install a network runtime or reserve credit.
    assert.deepEqual(server.stats().transfers, { activeTasks: 0, reservedBytes: 0, connections: 0, users: 0,
      uploads: 0, downloads: 0, pending: 0 });
    return server;
  }
  async function record(transferId: string) {
    const page = await db.call('tasks.recovery', { limit: 20 });
    const record = page.tasks.find(item => item.task.transferId === transferId); assert(record, 'Retained task is still discoverable for recovery');
    return record;
  }
  const task = (transferId: string) => db.call('tasks.get', { userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion, transferId });
  const usage = () => db.call('tasks.usage', { userId: actor.userId });
  return { content, seed, suspend, initialize, prepare, expire, launch, record, task, usage, dataDir,
    databasePath, db: () => db, actor, root };
}

async function clockedSetup(t: TestContext) {
  const clockPath = join(tls.directory, `${randomUUID()}.clock`), wrapperPath = join(tls.directory, `${randomUUID()}.mjs`);
  let now = Date.now(); await fs.writeFile(clockPath, String(now));
  await fs.writeFile(wrapperPath, `import { readFileSync } from 'node:fs';\nDate.now = () => Number(readFileSync(${JSON.stringify(clockPath)}, 'utf8'));\nawait import(${JSON.stringify(workerUrl.href)});\n`);
  const fixture = await setup(t, pathToFileURL(wrapperPath));
  t.mock.method(Date, 'now', () => now);
  return { ...fixture, async advanceTo(value: number) { now = value; await fs.writeFile(clockPath, String(now)); } };
}

for (const direction of ['upload', 'download'] as const) {
  for (const damage of ['missing', 'short', 'hash'] as const) {
    test(`startup terminalizes proven ${damage} ${direction} damage before cleanup`, { timeout: 15000 }, async t => {
      const f = await setup(t), seeded = await f.suspend(await f.seed(direction), 'PAUSED');
      if (damage === 'missing') await fs.unlink(seeded.path);
      else {
        const file = await fs.open(seeded.path, 'r+');
        try {
          if (damage === 'short') await file.truncate(durableOffset - 1);
          else await writeAll(file, Buffer.from([f.content[0]! ^ 0xff]), 0);
          await file.sync();
        } finally { await file.close(); }
      }
      const retainedBytes = damage === 'missing' ? null : await fs.readFile(seeded.path);
      let cleaned = 0;
      const remove = ServerFiles.prototype.removeStaging;
      t.mock.method(ServerFiles.prototype, 'removeStaging', async function (this: ServerFiles, transferId: string) {
        assert.equal(transferId, seeded.task.transferId);
        assert.equal((await f.task(transferId)).state, 'FAILED');
        assert.equal((await f.usage()).serviceCleanupBytes, String(contentSize));
        cleaned++; return remove.call(this, transferId);
      });
      await f.launch(); const ended = await f.task(seeded.task.transferId);
      assert.equal(ended.state, 'FAILED');
      assert.equal(ended.error?.code, damage === 'missing' ? 'STORAGE_NOT_FOUND' : damage === 'short' ? 'SIZE_MISMATCH' : 'HASH_MISMATCH');
      assert.equal(ended.leaseEpoch, seeded.task.leaseEpoch); assert.equal(ended.durableOffset, seeded.task.durableOffset);
      assert.equal(cleaned, direction === 'upload' ? 1 : 0);
      if (direction === 'upload' || retainedBytes === null) await assert.rejects(fs.lstat(seeded.path), { code: 'ENOENT' });
      else assert.deepEqual(await fs.readFile(seeded.path), retainedBytes);
      const usage = await f.usage(); assert.equal(usage.reservedBytes, '0'); assert.equal(usage.serviceCleanupBytes, '0');
      await f.launch(); assert.deepEqual(await f.task(ended.transferId), ended);
      assert.equal(cleaned, direction === 'upload' ? 1 : 0);
    });
  }
}

test('a missing epoch-one zero checkpoint is damage, not pre-create initialization', { timeout: 15000 }, async t => {
  const f = await setup(t), seeded = await f.initialize(false, true);
  assert.equal(seeded.task.leaseEpoch, '1'); await f.launch();
  const ended = await f.task(seeded.task.transferId); assert.equal(ended.state, 'FAILED'); assert.equal(ended.error?.code, 'STORAGE_NOT_FOUND');
  await assert.rejects(fs.lstat(seeded.path), { code: 'ENOENT' });
});

test('proven reset-prefix damage is failed before entering the truncation primitive', { timeout: 15000 }, async t => {
  const f = await setup(t), seeded = await f.prepare(await f.seed('upload'));
  const file = await fs.open(seeded.path, 'r+');
  try { await writeAll(file, Buffer.from([f.content[0]! ^ 0xff]), 0); await file.sync(); } finally { await file.close(); }
  t.mock.method(ServerFiles.prototype, 'resetStaging', async () => { assert.fail('Damaged prefix must never be reset'); });
  await f.launch(); const ended = await f.task(seeded.task.transferId);
  assert.equal(ended.state, 'FAILED'); assert.equal(ended.leaseEpoch, seeded.task.leaseEpoch); assert.equal(ended.error?.code, 'HASH_MISMATCH');
  await assert.rejects(fs.lstat(seeded.path), { code: 'ENOENT' });
});

for (const code of ['HASH_TIMEOUT', 'HASH_IO', 'HASH_WORKER_FAILED', 'HASH_SIZE_MISMATCH'] as const) {
  test(`${code} during read-only preflight preserves the reset and blocks listener readiness`, { timeout: 15000 }, async t => {
    const f = await setup(t), seeded = await f.prepare(await f.seed('upload'));
    const record = await f.record(seeded.task.transferId), usage = await f.usage(), bytes = await fs.readFile(seeded.path);
    const hash = HashPool.prototype.hash;
    const mocked = t.mock.method(HashPool.prototype, 'hash', async function (this: HashPool, ...args: Parameters<HashPool['hash']>) {
      await hash.apply(this, args); throw new HashPoolError(code);
    });
    await f.launch(code); assert.deepEqual(await f.record(seeded.task.transferId), record);
    assert.deepEqual(await f.usage(), usage); assert.deepEqual(await fs.readFile(seeded.path), bytes);
    mocked.mock.restore(); await f.launch(); assert.equal((await f.task(seeded.task.transferId)).state, 'INTERRUPTED');
  });
}

for (const phase of ['short-file-close', 'hash-recheck-close'] as const) {
  test(`a preflight ${phase} failure cannot be reclassified as confirmed damage`, { timeout: 15000 }, async t => {
    const f = await setup(t), seeded = await f.seed('upload');
    if (phase === 'short-file-close') await fs.truncate(seeded.path, durableOffset - 1);
    else {
      const file = await fs.open(seeded.path, 'r+');
      try { await writeAll(file, Buffer.from([f.content[0]! ^ 0xff]), 0); await file.sync(); } finally { await file.close(); }
    }
    const before = await f.record(seeded.task.transferId), usage = await f.usage(), bytes = await fs.readFile(seeded.path);
    const open = ServerFiles.prototype.openStaging; let opened = 0, failed = 0;
    const mocked = t.mock.method(ServerFiles.prototype, 'openStaging', async function (this: ServerFiles, ...args: Parameters<ServerFiles['openStaging']>) {
      const file = await open.apply(this, args); opened++;
      if (opened === (phase === 'short-file-close' ? 1 : 2)) {
        const close = file.close.bind(file);
        t.mock.method(file, 'close', async () => { await close(); failed++; throw new StorageError('STORAGE_IO'); });
      }
      return file;
    });
    await f.launch('STORAGE_CLOSE_UNCERTAIN'); assert.equal(failed, 1);
    assert.deepEqual(await f.record(seeded.task.transferId), before); assert.deepEqual(await f.usage(), usage);
    assert.deepEqual(await fs.readFile(seeded.path), bytes);
    mocked.mock.restore(); await f.launch(); assert.equal((await f.task(seeded.task.transferId)).state, 'FAILED');
  });
}

test('a hash-mismatch code after entering resetStaging preserves the intent and truncated bytes', { timeout: 15000 }, async t => {
  const f = await setup(t), seeded = await f.prepare(await f.seed('upload'));
  const before = await f.record(seeded.task.transferId), usage = await f.usage(), reset = ServerFiles.prototype.resetStaging;
  const mocked = t.mock.method(ServerFiles.prototype, 'resetStaging', async function (this: ServerFiles, ...args: Parameters<ServerFiles['resetStaging']>) {
    const result = await reset.apply(this, args); await result.file.close(); throw new StorageError('STORAGE_HASH_MISMATCH');
  });
  await f.launch('STORAGE_HASH_MISMATCH'); assert.deepEqual(await f.record(seeded.task.transferId), before);
  assert.deepEqual(await f.usage(), usage); assert.deepEqual(await fs.readFile(seeded.path), f.content.subarray(0, durableOffset));
  mocked.mock.restore(); await f.launch(); assert.equal((await f.task(seeded.task.transferId)).leaseEpoch, seeded.intent.newLeaseEpoch);
});

for (const damage of ['catalog-version', 'prefix-binding'] as const) {
  test(`a changed download ${damage} fails the task while preserving the complete object`, { timeout: 15000 }, async t => {
    const f = await setup(t), seeded = await f.seed('download'); assert.equal(seeded.task.direction, 'download');
    const raw = new Database(f.databasePath);
    try {
      if (damage === 'catalog-version') raw.prepare("UPDATE files SET version='2' WHERE id=?").run(seeded.task.file.fileId);
      else raw.prepare('UPDATE transfers SET durable_prefix_sha256=? WHERE id=?').run('f'.repeat(64), seeded.task.transferId);
    } finally { raw.close(); }
    const before = await fs.lstat(seeded.path, { bigint: true });
    await f.launch(); const ended = await f.task(seeded.task.transferId);
    assert.equal(ended.state, 'FAILED'); assert.equal(ended.error?.code, damage === 'catalog-version' ? 'SOURCE_CHANGED' : 'HASH_MISMATCH');
    assert.equal(ended.leaseEpoch, seeded.task.leaseEpoch); assert.deepEqual(await fs.readFile(seeded.path), f.content);
    const after = await fs.lstat(seeded.path, { bigint: true }); assert.equal(after.ino, before.ino); assert.equal(after.mtimeNs, before.mtimeNs);
  });
}

for (const direction of ['upload', 'download'] as const) {
  test(`a ${direction} pathname replaced after hashing is uncertain and never authorizes cleanup`, { timeout: 15000 }, async t => {
    const f = await setup(t), seeded = await f.seed(direction), before = await f.record(seeded.task.transferId), usage = await f.usage();
    if (direction === 'upload') {
      const file = await fs.open(seeded.path, 'r+');
      try { await writeAll(file, Buffer.from([f.content[0]! ^ 0xff]), 0); await file.sync(); } finally { await file.close(); }
    }
    const oldBytes = await fs.readFile(seeded.path), moved = `${seeded.path}.old`, hash = HashPool.prototype.hash;
    const replacement = direction === 'upload' ? f.content.subarray(0, durableOffset + tailBytes) : f.content;
    let replaced = false;
    const mocked = t.mock.method(HashPool.prototype, 'hash', async function (this: HashPool, ...args: Parameters<HashPool['hash']>) {
      const result = await hash.apply(this, args);
      if (!replaced) { replaced = true; await fs.rename(seeded.path, moved); await fs.writeFile(seeded.path, replacement, { mode: 0o600 }); }
      return result;
    });
    await f.launch('STORAGE_CHANGED'); assert(replaced);
    assert.deepEqual(await f.record(seeded.task.transferId), before); assert.deepEqual(await f.usage(), usage);
    assert.deepEqual(await fs.readFile(moved), oldBytes); assert.deepEqual(await fs.readFile(seeded.path), replacement);
    mocked.mock.restore(); await f.launch(); assert.equal((await f.task(seeded.task.transferId)).state, 'INTERRUPTED');
  });
}

for (const initialized of [true, false]) {
  test(`a disappearing staging ancestor blocks ${initialized ? 'epoch-zero initialization' : 'a nonzero checkpoint'} without terminalization`, { timeout: 15000 }, async t => {
    const f = await setup(t), seeded = initialized ? await f.initialize(false) : await f.seed('upload');
    const before = await f.record(seeded.task.transferId), usage = await f.usage(), staging = join(f.dataDir, 'staging'), moved = `${staging}.old`;
    const open = ServerFiles.open;
    const mocked = t.mock.method(ServerFiles, 'open', async function (...args: Parameters<typeof ServerFiles.open>) {
      const files = await open(...args); await fs.rename(staging, moved); return files;
    });
    await f.launch('STORAGE_CHANGED'); assert.deepEqual(await f.record(seeded.task.transferId), before); assert.deepEqual(await f.usage(), usage);
    await assert.rejects(fs.lstat(staging), { code: 'ENOENT' });
    mocked.mock.restore(); await fs.rename(moved, staging); await f.launch();
    assert.equal((await f.task(seeded.task.transferId)).state, 'INTERRUPTED');
  });
}

for (const phase of ['sync', 'close', 'db-before', 'db-after'] as const) {
  test(`a reset ${phase} failure preserves durable evidence for the next independent startup`, { timeout: 15000 }, async t => {
    const f = await setup(t), seeded = await f.prepare(await f.seed('upload')), before = await f.record(seeded.task.transferId), usage = await f.usage();
    let injected = 0;
    if (phase === 'sync') {
      const open = ServerFiles.prototype.openStaging;
      t.mock.method(ServerFiles.prototype, 'openStaging', async function (this: ServerFiles, ...args: Parameters<ServerFiles['openStaging']>) {
        const file = await open.apply(this, args);
        if (args[1]?.readOnly !== true) t.mock.method(file, 'sync', async () => { injected++; throw Object.assign(new Error('sync failed'), { code: 'EIO' }); });
        return file;
      });
    } else if (phase === 'close') {
      const reset = ServerFiles.prototype.resetStaging;
      t.mock.method(ServerFiles.prototype, 'resetStaging', async function (this: ServerFiles, ...args: Parameters<ServerFiles['resetStaging']>) {
        const result = await reset.apply(this, args), close = result.file.close.bind(result.file);
        t.mock.method(result.file, 'close', async () => { await close(); injected++; throw new StorageError('STORAGE_IO'); });
        return result;
      });
    } else {
      const call = DatabaseClient.prototype.call;
      t.mock.method(DatabaseClient.prototype, 'call', async function <K extends Exclude<DbCommand, 'close'>>(this: DatabaseClient, command: K, input: DbCommands[K]['input']) {
        if (command === 'tasks.resetCommit' && phase === 'db-before') { injected++; throw new DatabaseError('DB_UNAVAILABLE'); }
        const result = await call.call(this, command, input);
        if (command === 'tasks.resetCommit' && phase === 'db-after') { injected++; throw new DatabaseError('DB_UNAVAILABLE'); }
        return result as DbCommands[K]['output'];
      });
    }
    await f.launch(phase.startsWith('db-') ? 'DB_UNAVAILABLE' : phase === 'close' ? 'STORAGE_CLOSE_UNCERTAIN' : 'STORAGE_IO'); assert.equal(injected, 1);
    const current = await f.record(seeded.task.transferId);
    if (phase === 'db-after') {
      assert.equal(current.task.leaseEpoch, seeded.intent.newLeaseEpoch); assert.equal(current.task.state, 'INTERRUPTED');
      assert.equal(current.resetIntent, null); assert.equal(current.connectionId, null);
    } else assert.deepEqual(current, before);
    assert.deepEqual(await f.usage(), usage); assert.deepEqual(await fs.readFile(seeded.path), f.content.subarray(0, durableOffset));
    t.mock.restoreAll(); await f.launch(); const recovered = await f.task(seeded.task.transferId);
    assert.equal(recovered.leaseEpoch, seeded.intent.newLeaseEpoch); assert.equal(recovered.state, 'INTERRUPTED');
    assert.equal((await f.record(recovered.transferId)).resetIntent, null); assert.deepEqual(await f.usage(), usage);
  });
}

for (const during of ['hash', 'reset-commit'] as const) {
  test(`expiry during ${during} persists EXPIRED and leaves cleanup for a fresh startup record`, { timeout: 15000 }, async t => {
    const f = await clockedSetup(t), seeded = await f.prepare(await f.seed('upload'));
    let injected = false;
    if (during === 'hash') {
      const hash = HashPool.prototype.hash;
      t.mock.method(HashPool.prototype, 'hash', async function (this: HashPool, ...args: Parameters<HashPool['hash']>) {
        const result = await hash.apply(this, args);
        if (!injected) { injected = true; await f.advanceTo(seeded.task.expiresAtMs! + 1); }
        return result;
      });
      t.mock.method(ServerFiles.prototype, 'resetStaging', async () => { assert.fail('Expired preflight must never truncate'); });
    } else {
      const call = DatabaseClient.prototype.call;
      t.mock.method(DatabaseClient.prototype, 'call', async function <K extends Exclude<DbCommand, 'close'>>(this: DatabaseClient, command: K, input: DbCommands[K]['input']) {
        if (command === 'tasks.resetCommit' && !injected) { injected = true; await f.advanceTo(seeded.task.expiresAtMs! + 1); }
        return await call.call(this, command, input) as DbCommands[K]['output'];
      });
    }
    await f.launch('TASK_EXPIRED'); assert(injected);
    const ended = await f.task(seeded.task.transferId); assert.equal(ended.state, 'EXPIRED'); assert.equal(ended.leaseEpoch, seeded.task.leaseEpoch);
    const bytes = f.content.subarray(0, durableOffset + (during === 'hash' ? tailBytes : 0));
    assert.deepEqual(await fs.readFile(seeded.path), bytes);
    assert.equal((await f.usage()).serviceCleanupBytes, String(contentSize));
    await f.launch(); await assert.rejects(fs.lstat(seeded.path), { code: 'ENOENT' });
    assert.equal((await f.usage()).serviceCleanupBytes, '0');
  });
}

test('ACL revocation during hashing aborts the stale startup and only the next startup cleans the terminal task', { timeout: 15000 }, async t => {
  const f = await setup(t), seeded = await f.prepare(await f.seed('upload')), bytes = await fs.readFile(seeded.path);
  const hash = HashPool.prototype.hash; let revoked = false;
  t.mock.method(HashPool.prototype, 'hash', async function (this: HashPool, ...args: Parameters<HashPool['hash']>) {
    const result = await hash.apply(this, args);
    if (!revoked) { revoked = true; await f.db().call('acl.replace', { userId: f.actor.userId, rules: [] }); }
    return result;
  });
  t.mock.method(ServerFiles.prototype, 'resetStaging', async () => { assert.fail('Revoked task must never truncate'); });
  await f.launch('STALE_LEASE'); assert(revoked);
  const ended = await f.task(seeded.task.transferId); assert.equal(ended.state, 'FAILED'); assert.equal(ended.leaseEpoch, seeded.task.leaseEpoch);
  assert.deepEqual(await fs.readFile(seeded.path), bytes); assert.equal((await f.usage()).serviceCleanupBytes, String(contentSize));
  await f.launch(); await assert.rejects(fs.lstat(seeded.path), { code: 'ENOENT' }); assert.equal((await f.usage()).serviceCleanupBytes, '0');
});

for (const failure of ['STALE_LEASE', 'DB_UNAVAILABLE'] as const) {
  test(`${failure} on the damage CAS preserves the fragment and never reports cleanup complete`, { timeout: 15000 }, async t => {
    const f = await setup(t), seeded = await f.suspend(await f.seed('upload'), 'PAUSED');
    await fs.truncate(seeded.path, durableOffset - 1);
    const before = await f.record(seeded.task.transferId), usage = await f.usage(), bytes = await fs.readFile(seeded.path), call = DatabaseClient.prototype.call;
    let attempted = 0;
    const mocked = t.mock.method(DatabaseClient.prototype, 'call', async function <K extends Exclude<DbCommand, 'close'>>(this: DatabaseClient, command: K, input: DbCommands[K]['input']) {
      if (command === 'tasks.recoveryFail') { attempted++; throw new DatabaseError(failure); }
      if (command === 'tasks.cleanupComplete') assert.fail('Uncommitted failure cannot authorize cleanup');
      return await call.call(this, command, input) as DbCommands[K]['output'];
    });
    await f.launch(failure); assert.equal(attempted, 1);
    assert.deepEqual(await f.record(seeded.task.transferId), before); assert.deepEqual(await f.usage(), usage);
    assert.deepEqual(await fs.readFile(seeded.path), bytes);
    mocked.mock.restore(); await f.launch(); assert.equal((await f.task(seeded.task.transferId)).state, 'FAILED');
    await assert.rejects(fs.lstat(seeded.path), { code: 'ENOENT' });
  });
}

test('startup recovers more than twenty tasks across a six-minute clock advance with bounded pages and hash ownership', { timeout: 15000 }, async t => {
  const f = await clockedSetup(t), extra = await f.db().call('users.create', { username: 'second-resume-owner',
    credential: { algorithm: 'scrypt-v1', salt: randomBytes(16), hash: randomBytes(32) } });
  await f.db().call('acl.replace', { userId: extra.userId, rules: [{ userId: extra.userId, resourceKind: 'directory', resourceId: f.root.dirId,
    actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  const owners = [f.actor, { userId: extra.userId, expectedAuthVersion: extra.authVersion, connectionId: randomUUID() }];
  const seeded = [];
  for (let i = 0; i < 22; i++) seeded.push(await f.suspend(await f.seed('upload', owners[i % owners.length]!), 'PAUSED'));
  const usage = await f.usage(), seen = new Set<string>(), pages: number[] = [];
  const call = DatabaseClient.prototype.call, hash = HashPool.prototype.hash;
  let advanced = false, peakPending = 0, publicCursor: string | null = null;
  t.mock.method(DatabaseClient.prototype, 'call', async function <K extends Exclude<DbCommand, 'close'>>(this: DatabaseClient, command: K, input: DbCommands[K]['input']) {
    if (command === 'tasks.recovery') assert.equal((input as DbCommands['tasks.recovery']['input']).limit, 20);
    if (command === 'tasks.get') {
      seen.add((input as DbCommands['tasks.get']['input']).transferId);
    }
    const result = await call.call(this, command, input);
    if (command === 'tasks.recovery') {
      const page = result as DbCommands['tasks.recovery']['output']; assert(page.tasks.length <= 20); pages.push(page.tasks.length);
      if (publicCursor === null) publicCursor = (await call.call(this, 'tasks.list', {
        userId: f.actor.userId, expectedAuthVersion: f.actor.expectedAuthVersion, limit: 1 }) as DbCommands['tasks.list']['output']).nextCursor;
    }
    return result as DbCommands[K]['output'];
  });
  t.mock.method(HashPool.prototype, 'hash', async function (this: HashPool, ...args: Parameters<HashPool['hash']>) {
    const pending = hash.apply(this, args); peakPending = Math.max(peakPending, this.stats().pending);
    const result = await pending;
    if (!advanced) { advanced = true; await f.advanceTo(Date.now() + 360_001); }
    return result;
  });
  await f.launch(); assert(advanced); assert.equal(seen.size, 22); assert.equal(pages.reduce((a, b) => a + b, 0), 22);
  assert(pages.length >= 2); assert.equal(peakPending, 1); assert.deepEqual(await f.usage(), usage); assert(publicCursor);
  await assert.rejects(f.db().call('tasks.list', { userId: f.actor.userId, expectedAuthVersion: f.actor.expectedAuthVersion, cursor: publicCursor }), { code: 'CURSOR_EXPIRED' });
  for (const seed of seeded) {
    const actual = await f.db().call('tasks.get', { userId: seed.lease.userId, expectedAuthVersion: seed.lease.expectedAuthVersion, transferId: seed.task.transferId });
    assert.deepEqual(actual, seed.task); assert.equal(actual.state, 'PAUSED'); sameCheckpoint(actual, seed.task);
    assert.deepEqual(await fs.readFile(seed.path), f.content.subarray(0, durableOffset + tailBytes));
  }
});

for (const direction of ['upload', 'download'] as const) {
  for (const state of ['PAUSED', 'INTERRUPTED'] as const) {
    test(`startup keeps disconnected ${state} ${direction} evidence and reservations without changing its task`, { timeout: 15000 }, async t => {
      const f = await setup(t), seeded = await f.suspend(await f.seed(direction), state);
      const original = await fs.readFile(seeded.path), before = await fs.lstat(seeded.path, { bigint: true }), usage = await f.usage();
      assert.equal((await f.record(seeded.task.transferId)).connectionId, null);
      for (let restart = 0; restart < 2; restart++) {
        await f.launch(); assert.deepEqual(await f.task(seeded.task.transferId), seeded.task);
        assert.equal((await f.record(seeded.task.transferId)).connectionId, null); assert.deepEqual(await f.usage(), usage);
      }
      const after = await fs.lstat(seeded.path, { bigint: true });
      assert.equal(after.ino, before.ino); assert.equal(after.mtimeNs, before.mtimeNs); assert.equal(after.size, before.size);
      assert.deepEqual(await fs.readFile(seeded.path), original);
    });
  }
}

for (const variant of ['upload-tail', 'upload-truncated', 'download-lower-target'] as const) {
  test(`startup replays a durable ${variant} reset exactly once and grants no old connection a lease`, { timeout: 15000 }, async t => {
    const f = await setup(t), direction = variant.startsWith('upload') ? 'upload' : 'download';
    const offset = direction === 'upload' ? durableOffset : 32771, seeded = await f.prepare(await f.seed(direction), offset);
    if (variant === 'upload-truncated') {
      const file = await fs.open(seeded.path, 'r+'); try { await file.truncate(offset); await file.sync(); } finally { await file.close(); }
    }
    const before = await fs.lstat(seeded.path, { bigint: true }), original = await fs.readFile(seeded.path), usage = await f.usage();
    await f.launch(); const first = await f.task(seeded.task.transferId);
    assert.equal(first.state, 'INTERRUPTED'); assert.equal(first.leaseEpoch, seeded.intent.newLeaseEpoch);
    assert.equal(first.durableOffset, String(offset)); assert.equal(first.durablePrefixSha256, seeded.intent.targetPrefixSha256);
    assert.equal(first.expiresAtMs, seeded.task.expiresAtMs); assert.equal(first.createdAtMs, seeded.task.createdAtMs);
    const record = await f.record(first.transferId); assert.equal(record.connectionId, null); assert.equal(record.resetIntent, null);
    assert.deepEqual(await f.usage(), usage);
    const after = await fs.lstat(seeded.path, { bigint: true });
    assert.equal(after.ino, before.ino); assert.equal(after.dev, before.dev);
    assert.equal(after.size, direction === 'upload' ? BigInt(offset) : before.size);
    assert.deepEqual(await fs.readFile(seeded.path), direction === 'upload' ? original.subarray(0, offset) : original);
    await f.launch(); assert.deepEqual(await f.task(first.transferId), first); assert.deepEqual(await f.usage(), usage);
    const repeated = await fs.lstat(seeded.path, { bigint: true });
    assert.equal(repeated.ino, after.ino); assert.equal(repeated.mtimeNs, after.mtimeNs);
  });
}

test('startup expires a stale reset before any truncation and cleans only after the terminal decision', { timeout: 15000 }, async t => {
  const f = await setup(t), seeded = await f.prepare(await f.seed('upload'));
  let resets = 0;
  t.mock.method(ServerFiles.prototype, 'resetStaging', async () => { resets++; assert.fail('Expired reset must not touch the data mutation primitive'); });
  f.expire(seeded.task.transferId); await f.launch();
  const task = await f.task(seeded.task.transferId); assert.equal(task.state, 'EXPIRED'); assert.equal(task.leaseEpoch, seeded.task.leaseEpoch);
  assert.equal(resets, 0); await assert.rejects(fs.lstat(seeded.path), { code: 'ENOENT' });
  const usage = await f.usage(); assert.equal(usage.reservedBytes, '0'); assert.equal(usage.serviceCleanupBytes, '0');
});

for (const present of [false, true]) {
  test(`epoch zero initialization with ${present ? 'an empty' : 'no'} staging file remains recoverable across two restarts`, { timeout: 15000 }, async t => {
    const f = await setup(t), seeded = await f.initialize(present), usage = await f.usage();
    const before = present ? await fs.lstat(seeded.path, { bigint: true }) : null;
    await f.launch(); const first = await f.task(seeded.task.transferId);
    assert.equal(first.state, 'INTERRUPTED'); assert.equal(first.leaseEpoch, '0'); sameCheckpoint(first, seeded.task);
    assert.equal((await f.record(first.transferId)).connectionId, null); assert.deepEqual(await f.usage(), usage);
    await f.launch(); assert.deepEqual(await f.task(first.transferId), first); assert.deepEqual(await f.usage(), usage);
    if (before) {
      const after = await fs.lstat(seeded.path, { bigint: true });
      assert.equal(after.ino, before.ino); assert.equal(after.size, 0n); assert.equal(after.mtimeNs, before.mtimeNs);
    } else await assert.rejects(fs.lstat(seeded.path), { code: 'ENOENT' });
  });
}

function sameCheckpoint(actual: TaskSnapshot, expected: TaskSnapshot): void {
  for (const key of ['transferId', 'clientOperationId', 'direction', 'name', 'size', 'sha256', 'durableOffset',
    'durablePrefixSha256', 'leaseEpoch', 'createdAtMs', 'expiresAtMs'] as const) assert.deepEqual(actual[key], expected[key]);
  assert.equal(actual.error, null);
}

for (const direction of ['upload', 'download'] as const) {
  test(`startup preserves an active resumable ${direction} checkpoint and disk bytes across two restarts`, { timeout: 15000 }, async t => {
    const f = await setup(t), seeded = await f.seed(direction), before = await fs.lstat(seeded.path, { bigint: true });
    const original = await fs.readFile(seeded.path), usage = await f.usage();
    assert.equal(seeded.task.state, 'TRANSFERRING'); assert.equal(seeded.task.durableOffset, String(durableOffset));
    assert.equal(original.length, direction === 'upload' ? durableOffset + tailBytes : f.content.length);
    await f.launch();
    const first = await f.task(seeded.task.transferId); assert.equal(first.state, 'INTERRUPTED'); sameCheckpoint(first, seeded.task);
    const recovery = await f.record(first.transferId);
    assert.equal(recovery.connectionId, null); assert.equal(recovery.resumable, true); assert.equal(recovery.resetIntent, null);
    assert.equal(recovery.cleanupPending, false); assert.deepEqual(await f.usage(), usage);
    if (first.direction === 'upload') assert.equal(first.reservation, 'HELD');
    else assert.deepEqual(first.file, seeded.task.file);
    await f.launch(); assert.deepEqual(await f.task(first.transferId), first);
    assert.deepEqual(await f.usage(), usage); assert.equal((await f.record(first.transferId)).connectionId, null);
    const after = await fs.lstat(seeded.path, { bigint: true });
    assert.equal(after.ino, before.ino); assert.equal(after.dev, before.dev); assert.equal(after.size, before.size);
    assert.equal(after.mtimeNs, before.mtimeNs); assert.equal(after.nlink, before.nlink);
    assert.deepEqual(await fs.readFile(seeded.path), original);
  });
}
