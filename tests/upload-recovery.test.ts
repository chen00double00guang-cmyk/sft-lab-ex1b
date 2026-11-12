import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { after, before, test, type TestContext } from 'node:test';
import Database from 'better-sqlite3';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import type { TaskLeaseActor, UploadCommitIntent } from '../apps/server/src/db/types.js';
import { SftServer } from '../apps/server/src/server.js';
import { SessionClient } from '../packages/client/src/session.js';
import { PasswordService, createClientTrust } from '../packages/security/src/index.js';
import { ServerFiles, hashFile, writeAll } from '../packages/storage/src/server-files.js';
import { createTlsFixture, type TlsFixture } from './helpers/tls-fixture.js';

let tls: TlsFixture, workerUrl: URL, hashWorkerUrl: URL;
let credential: Awaited<ReturnType<PasswordService['hash']>>;
const password = 'local-recovery-test-only';
const digest = (content: Uint8Array) => createHash('sha256').update(content).digest('hex');

before(async () => {
  tls = await createTlsFixture();
  await build({ entryPoints: { database: 'apps/server/src/db/worker.ts', hash: 'packages/storage/src/hash-worker.ts' },
    outdir: tls.directory, outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(join(tls.directory, 'database.mjs')); hashWorkerUrl = pathToFileURL(join(tls.directory, 'hash.mjs'));
  const passwords = new PasswordService();
  try { credential = await passwords.hash(Buffer.from(password)); } finally { passwords.close(); }
});
after(async () => { await tls?.cleanup(); });

type SeedState = 'PREPARING' | 'READY' | 'TRANSFERRING' | 'VERIFYING' | 'COMMITTING' | 'COMPLETED';
interface Seed {
  transferId: string;
  lease: TaskLeaseActor;
  intent: UploadCommitIntent | null;
  name: string;
}

async function setup(t: TestContext) {
  const directory = await fs.mkdtemp(join(tls.directory, 'recovery-')), dataDir = join(directory, 'data');
  const databasePath = join(dataDir, 'metadata/metadata.db');
  let db = new DatabaseClient(databasePath, { workerUrl });
  const owner = await db.call('users.create', { username: 'owner', credential });
  const observer = await db.call('users.create', { username: 'observer', credential });
  const root = await db.call('directories.create', { parentId: null, name: '恢复验证目录' });
  for (const user of [owner, observer]) {
    await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: root.dirId,
      actions: user.userId === owner.userId ? ['LIST', 'READ', 'WRITE'] : ['LIST', 'READ'], effect: 'ALLOW', inherit: true }] });
  }
  const actor = { userId: owner.userId, expectedAuthVersion: owner.authVersion, connectionId: randomUUID() };
  const files = await ServerFiles.open(dataDir), logs: Array<{ event: string; code: string }> = [];
  const session = new SessionClient();
  let server: SftServer | undefined;
  t.after(async () => { session.disconnect(); await server?.stop(); await db.close(); });

  async function seed(content: Buffer, state: SeedState, published = false, checkpointBytes?: number): Promise<Seed> {
    const name = `${randomUUID()}.bin`, expectedHash = digest(content);
    const begun = await db.call('tasks.beginUpload', { ...actor, clientOperationId: randomUUID(), dirId: root.dirId, name,
      size: String(content.length), sha256: expectedHash });
    const transferId = begun.task.transferId;
    const file = await files.createStaging(transferId);
    try { await writeAll(file, content, 0); await file.sync(); } finally { await file.close(); }
    const lease: TaskLeaseActor = { ...actor, transferId, leaseEpoch: '0' };
    if (state === 'PREPARING') return { transferId, lease, intent: null, name };
    lease.leaseEpoch = (await db.call('tasks.ready', { ...actor, transferId })).lease.leaseEpoch;
    if (state === 'READY') return { transferId, lease, intent: null, name };
    await db.call('tasks.start', lease);
    if (state === 'TRANSFERRING') {
      const confirmed = Math.floor(content.length / 2);
      await db.call('tasks.checkpoint', { ...lease, durableOffset: String(confirmed), durablePrefixSha256: digest(content.subarray(0, confirmed)) });
      return { transferId, lease, intent: null, name };
    }
    await db.call('tasks.verifying', lease);
    const read = await files.openStaging(transferId, { readOnly: true });
    let verified: Awaited<ReturnType<typeof hashFile>>;
    try { verified = await hashFile(read); } finally { await read.close(); }
    assert.equal(verified.size, content.length); assert.equal(verified.sha256, expectedHash);
    const confirmed = checkpointBytes ?? verified.size;
    await db.call('tasks.checkpoint', { ...lease, durableOffset: String(confirmed), durablePrefixSha256: digest(content.subarray(0, confirmed)) });
    if (state === 'VERIFYING') return { transferId, lease, intent: null, name };
    const evidence = { verifiedSize: String(verified.size), verifiedSha256: verified.sha256 };
    const prepared = await db.call('tasks.committing', { ...lease, ...evidence });
    if (published || state === 'COMPLETED') await files.publish(transferId, prepared.intent.objectId);
    if (state === 'COMPLETED') await db.call('tasks.commitUpload', { ...lease, ...evidence, objectId: prepared.intent.objectId });
    return { transferId, lease, intent: prepared.intent, name };
  }

  async function launch() {
    await db.close(); // Reopen the persistent database, dropping all in-memory pre-crash state.
    db = new DatabaseClient(databasePath, { workerUrl });
    server = new SftServer({ identity: tls, database: db, dataDir, hashWorkerUrl, port: 0, log: entry => logs.push(entry) });
    const address = await server.start(); // Recovery must finish before the real TLS listener is ready; no permission skip.
    await session.connect({ ...address, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) });
    await session.loginPassword('observer', password);
    assert.equal(server.stats().ready, true); assert.equal(session.snapshot().state, 'authenticated');
    return server;
  }
  return { actor, root, files, dataDir, databasePath, logs, session, seed, launch, db: () => db,
    task: (record: Seed) => db.call('tasks.get', { userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion, transferId: record.transferId }),
    staging: (record: Seed) => join(dataDir, 'staging', `${record.transferId}.part`),
    object: (record: Seed) => { assert(record.intent); return join(dataDir, 'objects', record.intent.objectId.slice(0, 2), record.intent.objectId); },
    visible: () => session.listDirectory({ dirId: root.dirId }) };
}

async function absent(path: string) { await assert.rejects(fs.lstat(path), { code: 'ENOENT' }); }
async function settled(f: Awaited<ReturnType<typeof setup>>, usedBytes: number) {
  assert.deepEqual(await f.db().call('tasks.recovery', {}), { tasks: [], nextCursor: null });
  const usage = await f.db().call('tasks.usage', { userId: f.actor.userId });
  assert.equal(usage.usedBytes, String(usedBytes)); assert.equal(usage.reservedBytes, '0');
  assert.equal(usage.serviceCommittedBytes, String(usedBytes)); assert.equal(usage.serviceReservedBytes, '0');
  assert.equal(usage.serviceCleanupBytes, '0'); assert.equal(usage.serviceRemainingBytes, '0');
  assert.deepEqual(await fs.readdir(join(f.dataDir, 'staging')), []);
  assert(!JSON.stringify(f.logs).includes(password));
}

for (const published of [false, true]) {
  test(`startup recovers COMMITTING from ${published ? 'published dual links' : 'staging only'} and publishes verified contents over TLS`, { timeout: 15000 }, async t => {
    const f = await setup(t), content = randomBytes(512 * 1024 + 57);
    const seeded = await f.seed(content, 'COMMITTING', published);
    const before = await fs.lstat(f.staging(seeded), { bigint: true });
    assert.equal(before.nlink, published ? 2n : 1n);
    if (!published) await absent(f.object(seeded));
    await f.launch();
    const complete = await f.task(seeded);
    assert.equal(complete.state, 'COMPLETED'); assert.equal(complete.direction, 'upload');
    if (complete.direction !== 'upload') throw new Error('Unexpected direction');
    assert.equal(complete.reservation, 'CONVERTED'); assert.equal(complete.file?.fileId, seeded.intent!.fileId);
    assert.equal(complete.file?.objectId, seeded.intent!.objectId); assert.equal(complete.sha256, digest(content));
    const stored = await fs.readFile(f.object(seeded)); assert.deepEqual(stored, content); assert.equal(digest(stored), complete.sha256);
    const after = await fs.lstat(f.object(seeded), { bigint: true }); assert.equal(after.ino, before.ino); assert.equal(after.nlink, 1n);
    await absent(f.staging(seeded));
    const visible = await f.visible(); assert.equal(visible.entries.length, 1);
    assert.equal(visible.entries[0]?.kind, 'file');
    if (visible.entries[0]?.kind === 'file') assert.equal(visible.entries[0].file.fileId, seeded.intent!.fileId);
    await settled(f, content.length);
  });
}

for (const reason of ['cancelled', 'revoked', 'expired'] as const) {
  test(`startup rejects a ${reason} upload commit and cleans both physical links before freeing its charge`, { timeout: 15000 }, async t => {
    const f = await setup(t), content = randomBytes(32769);
    const seeded = await f.seed(content, 'COMMITTING', true);
    if (reason === 'cancelled') await f.db().call('tasks.cancel', seeded.lease);
    else if (reason === 'revoked') await f.db().call('acl.replace', { userId: f.actor.userId, rules: [] });
    else {
      const raw = new Database(f.databasePath);
      try { raw.prepare('UPDATE transfers SET expires_at_ms=created_at_ms WHERE id=?').run(seeded.transferId); } finally { raw.close(); }
    }
    await f.launch();
    assert.equal((await f.task(seeded)).state, reason === 'cancelled' ? 'CANCELLED' : reason === 'expired' ? 'EXPIRED' : 'FAILED');
    await absent(f.staging(seeded)); await absent(f.object(seeded));
    assert.deepEqual((await f.visible()).entries, []);
    await settled(f, 0);
  });
}

for (const variant of ['staging-content', 'published-content', 'published-length'] as const) {
  test(`startup independently rejects ${variant} corruption despite a previously valid DB commit intent`, { timeout: 15000 }, async t => {
    const f = await setup(t), content = randomBytes(65537);
    const seeded = await f.seed(content, 'COMMITTING', variant !== 'staging-content');
    const path = variant === 'staging-content' ? f.staging(seeded) : f.object(seeded);
    const corrupt = variant === 'published-length' ? content.subarray(0, content.length - 1) : Buffer.from(content);
    if (variant !== 'published-length') corrupt[0] = corrupt[0]! ^ 1;
    const fd = await fs.open(path, 'r+');
    try { await fd.truncate(0); await fd.writeFile(corrupt); await fd.sync(); } finally { await fd.close(); }
    await f.launch();
    assert.equal((await f.task(seeded)).state, 'FAILED');
    assert(f.logs.some(entry => entry.event === 'TRANSFER_RECOVERY_REJECTED'));
    assert.deepEqual((await f.visible()).entries, []);
    await absent(f.staging(seeded)); await absent(f.object(seeded));
    await settled(f, 0);
  });
}

test('startup cleans the residual staging link of COMPLETED without changing or republishing the durable object', { timeout: 15000 }, async t => {
  const f = await setup(t), content = randomBytes(98305);
  const seeded = await f.seed(content, 'COMPLETED');
  const complete = await f.task(seeded), before = await fs.lstat(f.object(seeded), { bigint: true });
  assert.equal(before.nlink, 2n);
  await f.launch();
  assert.deepEqual(await f.task(seeded), complete);
  const after = await fs.lstat(f.object(seeded), { bigint: true });
  assert.equal(after.ino, before.ino); assert.equal(after.nlink, 1n); assert.equal(after.mtimeNs, before.mtimeNs);
  assert.deepEqual(await fs.readFile(f.object(seeded)), content);
  assert.equal((await f.visible()).entries.length, 1);
  await absent(f.staging(seeded)); await settled(f, content.length);
  const raw = new Database(f.databasePath, { readonly: true });
  try { assert.equal((raw.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE event='TASK_COMPLETED'").get() as { count: number }).count, 1); }
  finally { raw.close(); }
});

for (const state of ['PREPARING', 'READY', 'TRANSFERRING'] as const) {
  test(`P0 startup fails ${state} data-stage work and cleans confirmed and unconfirmed bytes`, { timeout: 15000 }, async t => {
    const f = await setup(t), content = randomBytes(100001);
    const seeded = await f.seed(content, state);
    const previous = await f.task(seeded);
    if (state === 'TRANSFERRING') assert.equal(previous.durableOffset, String(Math.floor(content.length / 2)));
    await f.launch();
    const ended = await f.task(seeded);
    assert.equal(ended.state, 'FAILED'); assert.equal(ended.error?.code, 'SERVER_RESTARTED');
    assert.equal(ended.leaseEpoch, previous.leaseEpoch); assert.equal(ended.durableOffset, previous.durableOffset);
    assert.deepEqual((await f.visible()).entries, []);
    await absent(f.staging(seeded)); await settled(f, 0);
  });
}

for (const completeCheckpoint of [true, false]) {
  test(`startup recovers VERIFYING with ${completeCheckpoint ? 'a complete' : 'a lagging'} checkpoint only after independently checking the full staging file`, { timeout: 15000 }, async t => {
    const f = await setup(t), content = randomBytes(196609);
    const confirmed = completeCheckpoint ? content.length : content.length - 1001;
    const seeded = await f.seed(content, 'VERIFYING', false, confirmed);
    const previous = await f.task(seeded);
    assert.equal(previous.state, 'VERIFYING'); assert.equal(previous.durableOffset, String(confirmed));
    const staged = await fs.lstat(f.staging(seeded), { bigint: true }); assert.equal(staged.size, BigInt(content.length));
    await f.launch();
    const complete = await f.task(seeded);
    assert.equal(complete.state, 'COMPLETED'); assert.equal(complete.direction, 'upload');
    if (complete.direction !== 'upload' || !complete.file) throw new Error('Missing recovered file');
    assert.equal(complete.reservation, 'CONVERTED'); assert.equal(complete.durableOffset, String(content.length));
    assert.equal(complete.sha256, digest(content)); assert.equal(complete.durablePrefixSha256, digest(content));
    const objectPath = join(f.dataDir, 'objects', complete.file.objectId.slice(0, 2), complete.file.objectId);
    const after = await fs.lstat(objectPath, { bigint: true }); assert.equal(after.ino, staged.ino); assert.equal(after.nlink, 1n);
    const stored = await fs.readFile(objectPath); assert.deepEqual(stored, content); assert.equal(digest(stored), complete.file.sha256);
    const visible = await f.visible(); assert.equal(visible.entries.length, 1);
    assert.equal(visible.entries[0]?.kind, 'file');
    if (visible.entries[0]?.kind === 'file') assert.equal(visible.entries[0].file.fileId, complete.file.fileId);
    await absent(f.staging(seeded)); await settled(f, content.length);
    const raw = new Database(f.databasePath, { readonly: true });
    try {
      assert.equal((raw.prepare('SELECT COUNT(*) AS count FROM upload_commit_intents WHERE transfer_id=?').get(seeded.transferId) as { count: number }).count, 1);
      assert.equal((raw.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE event='TASK_COMPLETED'").get() as { count: number }).count, 1);
    } finally { raw.close(); }
  });
}

for (const corruption of ['short', 'changed'] as const) {
  test(`startup rejects VERIFYING with ${corruption} staging content and never advances its durable checkpoint`, { timeout: 15000 }, async t => {
    const f = await setup(t), content = randomBytes(65539), confirmed = 16384;
    const seeded = await f.seed(content, 'VERIFYING', false, confirmed);
    const damaged = corruption === 'short' ? content.subarray(0, content.length - 1) : Buffer.from(content);
    if (corruption === 'changed') damaged[damaged.length - 1] = damaged[damaged.length - 1]! ^ 1;
    const fd = await fs.open(f.staging(seeded), 'r+');
    try { await fd.truncate(0); await fd.writeFile(damaged); await fd.sync(); } finally { await fd.close(); }
    await f.launch();
    const ended = await f.task(seeded);
    assert.equal(ended.state, 'FAILED'); assert.equal(ended.durableOffset, String(confirmed));
    assert.equal(ended.durablePrefixSha256, digest(content.subarray(0, confirmed)));
    assert.deepEqual((await f.visible()).entries, []);
    await absent(f.staging(seeded)); await settled(f, 0);
    const raw = new Database(f.databasePath, { readonly: true });
    try {
      assert.equal((raw.prepare('SELECT COUNT(*) AS count FROM upload_commit_intents').get() as { count: number }).count, 0);
      assert.equal((raw.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE event='TASK_COMPLETED'").get() as { count: number }).count, 0);
    } finally { raw.close(); }
  });
}

for (const reason of ['cancelled', 'expired'] as const) {
  test(`startup cannot revive ${reason} VERIFYING work by completing or renewing its checkpoint`, { timeout: 15000 }, async t => {
    const f = await setup(t), content = randomBytes(98307), confirmed = 32768;
    const seeded = await f.seed(content, 'VERIFYING', false, confirmed);
    if (reason === 'cancelled') await f.db().call('tasks.cancel', seeded.lease);
    else {
      const raw = new Database(f.databasePath);
      try { raw.prepare('UPDATE transfers SET expires_at_ms=created_at_ms WHERE id=?').run(seeded.transferId); } finally { raw.close(); }
    }
    await f.launch();
    const ended = await f.task(seeded);
    assert.equal(ended.state, reason === 'cancelled' ? 'CANCELLED' : 'EXPIRED');
    assert.equal(ended.durableOffset, String(confirmed)); assert.equal(ended.durablePrefixSha256, digest(content.subarray(0, confirmed)));
    assert.deepEqual((await f.visible()).entries, []);
    await absent(f.staging(seeded)); await settled(f, 0);
    const raw = new Database(f.databasePath, { readonly: true });
    try {
      assert.equal((raw.prepare('SELECT COUNT(*) AS count FROM upload_commit_intents').get() as { count: number }).count, 0);
      assert.equal((raw.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE event='TASK_COMPLETED'").get() as { count: number }).count, 0);
    } finally { raw.close(); }
  });
}
