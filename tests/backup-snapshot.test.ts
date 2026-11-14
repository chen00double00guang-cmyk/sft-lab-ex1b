import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { Worker } from 'node:worker_threads';
import { setTimeout as delay } from 'node:timers/promises';
import { after, before, test, type TestContext } from 'node:test';
import { build } from 'esbuild';
import Sqlite from 'better-sqlite3';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { AuditArchive } from '../apps/server/src/db/audit-archive.js';
import { SecurityReceipts } from '../apps/server/src/admin/receipts.js';
import { SnapshotRepository } from '../apps/server/src/backup/repository.js';
import type { SnapshotManifest } from '../apps/server/src/backup/types.js';
import type { ServerConfig } from '../packages/config/src/config.js';
import { ServerFiles, writeAll } from '../packages/storage/src/server-files.js';
import { MAX_METADATA_BYTES } from '../packages/protocol/src/constants.js';

const hash = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex');
let root: string, dbWorker: URL, snapshotWorker: URL, closeWorker: URL, crashPath: string;
before(async () => {
  root = await fs.mkdtemp(resolve('.runtime/backup-foundation-'));
  await build({ entryPoints: { database: 'apps/server/src/db/worker.ts', snapshot: 'apps/server/src/backup/worker.ts',
    close: 'tests/helpers/snapshot-close-worker.ts', crash: 'tests/helpers/crash-snapshot.ts' }, outdir: root,
    outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  dbWorker = pathToFileURL(join(root, 'database.mjs')); snapshotWorker = pathToFileURL(join(root, 'snapshot.mjs'));
  closeWorker = pathToFileURL(join(root, 'close.mjs')); crashPath = join(root, 'crash.mjs');
});
after(() => fs.rm(root, { recursive: true, force: true }));
async function fixture(t: TestContext) {
  const directory = await fs.mkdtemp(join(root, 'case-')), dataDir = join(directory, 'data'), databasePath = join(dataDir, 'metadata/metadata.db');
  const files = await ServerFiles.open(dataDir), db = new DatabaseClient(databasePath, { workerUrl: dbWorker });
  t.after(() => db.terminate());
  const user = await db.call('users.create', { username: 'snapshot', credential: { algorithm: 'scrypt-v1', salt: randomBytes(16), hash: randomBytes(32) } });
  const dir = await db.call('directories.create', { parentId: null, name: '快照验证' });
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: dir.dirId,
    actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  const securityDir = join(directory, 'security'), receipts = await SecurityReceipts.forData(dataDir, securityDir), checkpoint = receipts.checkpoint(); await receipts.close();
  const content = Buffer.alloc(65577, 0x67), objectId = randomUUID(), fileId = randomUUID(), objectRelative = `objects/${objectId.slice(0, 2)}/${objectId}`;
  await fs.mkdir(join(dataDir, 'objects', objectId.slice(0, 2)), { mode: 0o700 }); await fs.writeFile(join(dataDir, objectRelative), content, { mode: 0o600 });
  const writer = new Sqlite(databasePath); writer.pragma('wal_autocheckpoint=0'); t.after(() => writer.close());
  writer.prepare('INSERT INTO files VALUES(?,?,?,?,?,?,?,?,?,?,?)').run(fileId, dir.dirId, 'complete.bin', 'complete.bin', objectId, '1', String(content.length), hash(content), user.userId, Date.now(), 'AVAILABLE');
  const actor = { userId: user.userId, expectedAuthVersion: 1, connectionId: randomUUID() }, prefix = Buffer.alloc(65536, 0x48), tail = Buffer.alloc(4096, 0x29);
  const task = (await db.call('tasks.beginUpload', { ...actor, clientOperationId: randomUUID(), dirId: dir.dirId, name: 'resumable.bin',
    size: '131072', sha256: hash(Buffer.concat([prefix, prefix])), resumable: true })).task;
  const staging = await files.createStaging(task.transferId);
  try { await writeAll(staging, Buffer.concat([prefix, tail]), 0); await staging.sync(); } finally { await files.closeOwned(staging); }
  const ready = await db.call('tasks.ready', { ...actor, transferId: task.transferId }), lease = { ...actor, transferId: task.transferId, leaseEpoch: ready.lease.leaseEpoch };
  await db.call('tasks.start', lease); await db.call('tasks.checkpoint', { ...lease, durableOffset: String(prefix.length), durablePrefixSha256: hash(prefix) });
  await db.call('tasks.pauseBegin', lease); const paused = await db.call('tasks.suspend', { ...lease, state: 'PAUSED' });
  // A real committed WAL-only change remains while the source connections stay
  // open. A deliberately copied main file below is used only as a negative probe.
  writer.pragma('wal_checkpoint(TRUNCATE)'); await db.call('users.setQuota', { userId: user.userId, quotaBytes: 1234567 });
  const config: ServerConfig = { schemaVersion: 1, host: '127.0.0.1', port: 7443, dataDir, certFile: join(directory, 'external-server.pem'),
    keyFile: join(directory, 'external-server.key'), securityStateDir: securityDir };
  await fs.writeFile(config.keyFile, 'private material must stay outside the business snapshot', { mode: 0o600 });
  const repositoryRoot = join(directory, 'backups'), repository = new SnapshotRepository(repositoryRoot, { workerUrl: snapshotWorker }); t.after(() => repository.close());
  return { directory, dataDir, databasePath, db, writer, config, checkpoint, user, dir, task: paused, prefix, tail, content, fileId, objectRelative,
    repositoryRoot, repository, create: () => repository.create(dataDir, config, checkpoint) };
}
type Fixture = Awaited<ReturnType<typeof fixture>>;
async function snapshotManifest(f: Fixture, id: string) {
  const directory = join(f.repositoryRoot, id), bytes = await fs.readFile(join(directory, 'manifest.jsonl'));
  const records = bytes.toString('utf8').trimEnd().split('\n').map(line => JSON.parse(line) as Record<string, unknown>);
  const { kind: _kind, ...header } = records.shift()!;
  const entries = records.map(({ kind: _kind, ...entry }) => entry);
  return { directory, bytes, value: { ...header, entries } as unknown as SnapshotManifest };
}
async function completed(f: Fixture) { return (await fs.readdir(f.repositoryRoot)).filter(name => !name.startsWith('.partial-') && name !== 'owner.lock' && name !== 'owner.mutex'); }

test('API snapshot includes committed WAL, immutable object and only the confirmed upload prefix with private independent hashes', async t => {
  const f = await fixture(t), plain = join(f.directory, 'negative-main-copy.db'); await fs.copyFile(f.databasePath, plain);
  const negative = new Sqlite(plain, { readonly: true });
  try { assert.notEqual((negative.prepare('SELECT quota_bytes AS n FROM users WHERE id=?').get(f.user.userId) as { n: number }).n, 1234567); } finally { negative.close(); }
  const audit = new AuditArchive(f.writer, f.databasePath), exported = audit.archiveBatch(); audit.close(); assert(exported.rows > 0);
  await fs.writeFile(join(f.dataDir, 'metadata/wal-pressure.json'), '{"version":1,"reason":"WAL_LIMIT"}\n', { mode: 0o600 });
  let ticks = 0; const timer = setInterval(() => { ticks++; }, 2);
  const creating = f.create(); await assert.rejects(f.repository.prune(), { code: 'BACKUP_BUSY' });
  const result = await creating.finally(() => clearInterval(timer)); assert(ticks > 0); assert.equal(result.snapshot.objects, 1); assert.equal(result.snapshot.uploads, 1);
  const { directory, bytes, value } = await snapshotManifest(f, result.snapshot.snapshotId);
  assert.equal(hash(bytes), result.snapshot.manifestSha256); assert.equal(result.retention.pruned, 0); assert.equal(result.retention.blocked, false);
  assert(value.entries.some(entry => entry.path.includes('/audit-archives/'))); assert(value.entries.some(entry => entry.path.endsWith('wal-pressure.json')));
  for (const entry of value.entries) { const path = join(directory, entry.path), content = await fs.readFile(path), info = await fs.stat(path);
    assert.equal(content.length, entry.bytes); assert.equal(hash(content), entry.sha256); assert.equal(info.mode & 0o7777, 0o600); assert.equal(info.nlink, 1); }
  const backupDb = new Sqlite(join(directory, 'data/metadata/metadata.db'), { readonly: true });
  try { assert.equal((backupDb.prepare('SELECT quota_bytes AS n FROM users WHERE id=?').get(f.user.userId) as { n: number }).n, 1234567);
    assert.equal(backupDb.pragma('quick_check', { simple: true }), 'ok'); assert.equal(backupDb.pragma('journal_mode', { simple: true }), 'delete'); }
  finally { backupDb.close(); }
  const stagingPath = `data/staging/${f.task.transferId}.part`; assert.deepEqual(await fs.readFile(join(directory, stagingPath)), f.prefix);
  assert.equal((await fs.stat(join(f.dataDir, 'staging', `${f.task.transferId}.part`))).size, f.prefix.length + f.tail.length);
  assert.notEqual((await fs.stat(join(directory, 'data', f.objectRelative))).ino, (await fs.stat(join(f.dataDir, f.objectRelative))).ino);
  assert.equal(JSON.stringify(value).includes('private material'), false); assert.equal((await fs.readdir(join(directory, 'config'))).join(','), 'server.json');
  assert.deepEqual(await f.repository.verify(result.snapshot.snapshotId), result.snapshot);
  await fs.unlink(join(f.dataDir, f.objectRelative)); assert.equal(hash(await fs.readFile(join(directory, 'data', f.objectRelative))), hash(f.content));
  t.diagnostic(`SNAPSHOT_FOUNDATION_EVIDENCE ${JSON.stringify({ scenario: 'consistent-copy', apiIncludesCommittedWal: true, negativePlainCopyStale: true,
    objects: 1, recoverableUploads: 1, durablePrefixBytes: f.prefix.length, ignoredUnconfirmedTailBytes: f.tail.length,
    files: result.snapshot.files, bytes: result.snapshot.bytes, independentDigests: true, independentInodes: true,
    archiveAndPressureMarkerPreserved: true, externalPrivateKeyExcluded: true, eventLoopTicks: ticks, sourceDeletionPreservedSnapshot: true })}`);
});

test('content mismatch leaves an unpublished partial and never replaces a previously verified snapshot', async t => {
  const f = await fixture(t), first = await f.create(); await fs.writeFile(join(f.dataDir, f.objectRelative), Buffer.alloc(f.content.length, 0x33));
  await assert.rejects(f.create(), { code: 'BACKUP_HASH_MISMATCH' }); assert.deepEqual(await completed(f), [first.snapshot.snapshotId]);
  const partial = (await fs.readdir(f.repositoryRoot)).find(name => name.startsWith('.partial-')); assert(partial);
  await assert.rejects(fs.stat(join(f.repositoryRoot, partial, 'COMPLETE.json')), { code: 'ENOENT' });
  await f.repository.verify(first.snapshot.snapshotId); assert.deepEqual(await fs.readFile(join(f.repositoryRoot, first.snapshot.snapshotId, 'data', f.objectRelative)), f.content);
  t.diagnostic('SNAPSHOT_FOUNDATION_EVIDENCE {"scenario":"failed-copy","sourceHashMismatchRefused":true,"unpublishedPartial":true,"previousSnapshotPreserved":true}');
});

test('a large private JSONL manifest stays bounded per line without raising public protocol limits', async t => {
  const f = await fixture(t), empty = hash(Buffer.alloc(0)), insert = f.writer.prepare('INSERT INTO files VALUES(?,?,?,?,?,?,?,?,?,?,?)');
  for (let i = 0; i < 400; i++) {
    const objectId = randomUUID(), name = `empty-${i}.bin`, path = join(f.dataDir, 'objects', objectId.slice(0, 2));
    await fs.mkdir(path, { recursive: true, mode: 0o700 }); await fs.writeFile(join(path, objectId), Buffer.alloc(0), { mode: 0o600 });
    insert.run(randomUUID(), f.dir.dirId, name, name, objectId, '1', '0', empty, f.user.userId, Date.now(), 'AVAILABLE');
  }
  const result = await f.create(), value = await snapshotManifest(f, result.snapshot.snapshotId);
  assert(value.bytes.length > MAX_METADATA_BYTES); assert.equal(result.snapshot.objects, 401);
  assert(value.bytes.toString('utf8').trimEnd().split('\n').every(line => Buffer.byteLength(line) <= 1024));
  assert.deepEqual(await f.repository.verify(result.snapshot.snapshotId), result.snapshot);
  t.diagnostic(`SNAPSHOT_FOUNDATION_EVIDENCE ${JSON.stringify({ scenario: 'large-manifest', objects: 401, bytes: value.bytes.length,
    publicMetadataBytesUnchanged: MAX_METADATA_BYTES, perLineMaxBytes: 1024, independentVerification: true })}`);
});

test('active owners, reset intents, terminal cleanup and retirement debt prevent a complete snapshot', async t => {
  const f = await fixture(t), actor = { userId: f.user.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
  const begun = await f.db.call('tasks.beginUpload', { ...actor, dirId: f.dir.dirId, name: 'active.bin', clientOperationId: randomUUID(), size: '0', sha256: hash(Buffer.alloc(0)), resumable: true });
  await assert.rejects(f.create(), { code: 'BACKUP_NOT_QUIESCENT' });
  await f.db.call('tasks.cancel', { ...actor, transferId: begun.task.transferId });
  await assert.rejects(f.create(), { code: 'BACKUP_NOT_QUIESCENT' }); await f.db.call('tasks.cleanupComplete', { transferId: begun.task.transferId });
  const prepared = await f.db.call('tasks.resumePrepare', { ...actor, transferId: f.task.transferId,
    request: { direction: 'upload', resumeOperationId: randomUUID(), expectedLeaseEpoch: f.task.leaseEpoch,
      clientOperationId: f.task.clientOperationId, size: f.task.size, sha256: f.task.sha256 },
    targetOffset: String(f.prefix.length), targetPrefixSha256: hash(f.prefix), verifiedSize: f.task.size, verifiedSha256: f.task.sha256 });
  assert(prepared.intent); await assert.rejects(f.create(), { code: 'BACKUP_NOT_QUIESCENT' });
  await f.db.call('tasks.cancel', { ...actor, transferId: f.task.transferId, leaseEpoch: prepared.task.leaseEpoch });
  await fs.unlink(join(f.dataDir, 'staging', `${f.task.transferId}.part`)); await f.db.call('tasks.cleanupComplete', { transferId: f.task.transferId });
  await f.db.call('files.retire', { fileId: f.fileId }); await assert.rejects(f.create(), { code: 'BACKUP_NOT_QUIESCENT' });
  assert.equal((await completed(f)).length, 0); assert.deepEqual(await fs.readFile(join(f.dataDir, f.objectRelative)), f.content);
  for (const name of (await fs.readdir(f.repositoryRoot)).filter(name => name.startsWith('.partial-'))) await assert.rejects(fs.stat(join(f.repositoryRoot, name, 'COMPLETE.json')), { code: 'ENOENT' });
  t.diagnostic('SNAPSHOT_FOUNDATION_EVIDENCE {"scenario":"quiescence","activeOwnerRefused":true,"resetIntentRefused":true,"terminalCleanupDebtRefused":true,"retirementDebtRefused":true,"noCompletionMarker":true,"sourceObjectPreserved":true}');
});

test('source links, modes, unexpected archive state and wrong ledger are rejected without deleting their targets', async t => {
  const f = await fixture(t), objectPath = join(f.dataDir, f.objectRelative), alias = join(f.directory, 'unowned-alias');
  await fs.link(objectPath, alias); await assert.rejects(f.create(), { code: 'BACKUP_UNSAFE_PATH' }); assert.deepEqual(await fs.readFile(alias), f.content); await fs.unlink(alias);
  await fs.chmod(objectPath, 0o644); await assert.rejects(f.create(), { code: 'BACKUP_UNSAFE_PATH' }); await fs.chmod(objectPath, 0o600);
  await fs.rename(objectPath, alias); await fs.symlink(alias, objectPath); await assert.rejects(f.create(), { code: 'BACKUP_UNSAFE_PATH' });
  await fs.unlink(objectPath); await fs.rename(alias, objectPath);
  const unfinished = join(f.dataDir, 'metadata/audit-archives', `${randomUUID()}.pending`); await fs.writeFile(unfinished, 'incomplete', { mode: 0o600 });
  await assert.rejects(f.create(), { code: 'BACKUP_SOURCE_UNHEALTHY' }); await fs.unlink(unfinished);
  await assert.rejects(f.repository.create(f.dataDir, f.config, { ...f.checkpoint, ledgerId: randomUUID() }), { code: 'BACKUP_INVALID_SNAPSHOT' });
  assert.equal((await completed(f)).length, 0); assert.deepEqual(await fs.readFile(objectPath), f.content);
  assert.equal((await f.create()).snapshot.objects, 1);
  t.diagnostic('SNAPSHOT_FOUNDATION_EVIDENCE {"scenario":"source-boundaries","extraLinkRefused":true,"unsafeModeRefused":true,"symlinkTargetPreserved":true,"pendingArchiveRefused":true,"wrongLedgerRefused":true}');
});

test('verification rejects changed data, extra leaves, duplicate manifest paths and unsafe snapshot links', async t => {
  const f = await fixture(t), result = await f.create(), id = result.snapshot.snapshotId, { directory, bytes, value } = await snapshotManifest(f, id);
  const objectPath = join(directory, 'data', f.objectRelative); await fs.writeFile(objectPath, Buffer.alloc(f.content.length, 0x42));
  await assert.rejects(f.repository.verify(id), { code: 'BACKUP_INVALID_SNAPSHOT' }); await fs.writeFile(objectPath, f.content);
  const extra = join(directory, 'unknown'); await fs.writeFile(extra, 'preserve', { mode: 0o600 });
  await assert.rejects(f.repository.verify(id), { code: 'BACKUP_INVALID_SNAPSHOT' }); assert.equal(await fs.readFile(extra, 'utf8'), 'preserve'); await fs.unlink(extra);
  const alias = join(f.directory, 'snapshot-alias'); await fs.link(objectPath, alias); await assert.rejects(f.repository.verify(id), { code: 'BACKUP_UNSAFE_PATH' }); await fs.unlink(alias);
  value.entries.push(value.entries[0]!); const { entries, ...header } = value;
  await fs.writeFile(join(directory, 'manifest.jsonl'), [JSON.stringify({ kind: 'snapshot', ...header }), ...entries.map(entry => JSON.stringify({ kind: 'file', ...entry }))].join('\n') + '\n');
  await assert.rejects(f.repository.verify(id), { code: 'BACKUP_INVALID_SNAPSHOT' }); await fs.writeFile(join(directory, 'manifest.jsonl'), bytes);
  await f.repository.verify(id); assert.equal((await fs.stat(directory)).mode & 0o7777, 0o700);
});

test('seven valid snapshots are retained, corrupt older evidence is preserved and a repaired old snapshot is rechecked before deletion', async t => {
  const f = await fixture(t), ids: string[] = [];
  for (let i = 0; i < 8; i++) ids.push((await f.create()).snapshot.snapshotId);
  assert.equal((await completed(f)).length, 7); await assert.rejects(fs.stat(join(f.repositoryRoot, ids[0]!)), { code: 'ENOENT' });
  const old = join(f.repositoryRoot, ids[1]!, 'data', f.objectRelative); await fs.writeFile(old, Buffer.alloc(f.content.length, 0x66));
  const ninth = await f.create(); assert.equal(ninth.retention.blocked, true); assert.equal((await completed(f)).length, 8);
  assert.deepEqual(await fs.readFile(old), Buffer.alloc(f.content.length, 0x66));
  await fs.writeFile(old, f.content); assert.deepEqual(await f.repository.prune(), { pruned: 1, blocked: false }); assert.equal((await completed(f)).length, 7);
  await f.repository.verify(ninth.snapshot.snapshotId);
  t.diagnostic('SNAPSHOT_FOUNDATION_EVIDENCE {"scenario":"retention","created":9,"retainedValid":7,"corruptOldEvidencePreserved":true,"repairedSnapshotRevalidatedBeforePrune":true}');
});

test('a real SIGKILL before the completion marker never publishes a valid snapshot and stale owner reclamation preserves the partial', async t => {
  const f = await fixture(t), requestPath = join(f.directory, 'crash-request.json');
  await fs.writeFile(requestPath, JSON.stringify({ command: 'create', root: f.repositoryRoot, dataDir: f.dataDir, config: f.config, checkpoint: f.checkpoint }), { mode: 0o600 });
  const child = spawn(process.execPath, [crashPath, requestPath], { stdio: ['ignore', 'pipe', 'pipe'] }); let output = '', errors = '';
  child.stdout!.on('data', bytes => { output += bytes; }); child.stderr!.on('data', bytes => { errors += bytes; });
  const result = await new Promise(resolveExit => child.once('exit', (code, signal) => resolveExit({ code, signal })));
  assert.deepEqual(result, { code: null, signal: 'SIGKILL' }, errors); assert(output.includes('SNAPSHOT_BEFORE_COMPLETE'));
  const lockPath = join(f.repositoryRoot, 'owner.lock'), oldOwner = JSON.parse(await fs.readFile(lockPath, 'utf8'));
  await fs.writeFile(lockPath, JSON.stringify({ ...oldOwner, pid: process.pid }));
  const partial = (await fs.readdir(f.repositoryRoot)).find(name => name.startsWith('.partial-')); assert(partial);
  await assert.rejects(fs.stat(join(f.repositoryRoot, partial, 'COMPLETE.json')), { code: 'ENOENT' });
  assert.deepEqual(await f.repository.prune(), { pruned: 0, blocked: false }); assert((await fs.readdir(f.repositoryRoot)).includes(partial));
  const next = await f.create(); assert.equal((await completed(f)).length, 1); await f.repository.verify(next.snapshot.snapshotId);
  t.diagnostic('SNAPSHOT_FOUNDATION_EVIDENCE {"scenario":"crash","actualSignal":"SIGKILL","completionAbsent":true,"partialPreserved":true,"deadOwnerReclaimed":true,"validSnapshotsAfterRetry":1}');
});

test('unconfirmed close leaves a complete-looking partial unpublished and keeps the repository instance failed after actual Worker exit', async t => {
  for (const target of ['snapshot', 'source']) {
    const f = await fixture(t), url = new URL(closeWorker); url.searchParams.set('target', target);
    const fault = new SnapshotRepository(f.repositoryRoot, { workerUrl: url }); t.after(() => fault.close());
    await assert.rejects(fault.create(f.dataDir, f.config, f.checkpoint), { code: 'BACKUP_CLOSE_UNCERTAIN' });
    assert.equal(fault.stats().active, false); assert.equal(fault.stats().failed, true); assert.equal((await completed(f)).length, 0);
    const partial = (await fs.readdir(f.repositoryRoot)).find(name => name.startsWith('.partial-')); assert(partial);
    assert((await fs.stat(join(f.repositoryRoot, partial, 'COMPLETE.json'))).isFile());
    await assert.rejects(fault.prune(), { code: 'BACKUP_UNAVAILABLE' }); assert.deepEqual(await f.repository.prune(), { pruned: 0, blocked: false });
  }
  t.diagnostic('SNAPSHOT_FOUNDATION_EVIDENCE {"scenario":"close-uncertain","faultSeam":"close-reports-unknown-after-real-close","targets":["snapshot","source"],"workerExitJoined":true,"completePartialNotPublished":true,"sameInstanceRemainsFailed":true}');
});

test('a Worker reply and timeout cannot release a job before actual exit; close waits and unknown outcome remains failed', async t => {
  const f = await fixture(t), stalledPath = join(f.directory, 'stalled-worker.mjs');
  await fs.writeFile(stalledPath, "import {parentPort} from 'node:worker_threads'; parentPort.postMessage({ok:true,result:{pruned:0,blocked:false}}); setInterval(()=>{},1000);\n", { mode: 0o600 });
  const stalled = new SnapshotRepository(f.repositoryRoot, { workerUrl: pathToFileURL(stalledPath), timeoutMs: 100 });
  const original = Worker.prototype.terminate; let release!: () => void, attempted = false;
  const gate = new Promise<void>(resolveGate => { release = resolveGate; });
  Worker.prototype.terminate = async function() { attempted = true; await gate; return original.call(this); };
  try {
    let settled = false, closed = false; const pending = stalled.prune(); void pending.catch(() => {}); void pending.finally(() => { settled = true; }).catch(() => {});
    await delay(150); assert.equal(attempted, true); assert.equal(settled, false); assert.equal(stalled.stats().active, true);
    const closing = stalled.close().then(() => { closed = true; }); await delay(20); assert.equal(closed, false);
    release(); await assert.rejects(pending, { code: 'BACKUP_WORKER_FAILED' }); await closing; assert.equal(stalled.stats().failed, true);
    await assert.rejects(stalled.prune(), { code: 'BACKUP_UNAVAILABLE' });
  } finally { Worker.prototype.terminate = original; release(); await stalled.close(); }
  t.diagnostic('SNAPSHOT_FOUNDATION_EVIDENCE {"scenario":"worker-lifetime","earlyReplyDidNotRelease":true,"timeoutWaitedForActualExit":true,"closeWaited":true,"unknownOutcomeFailedMonotonically":true}');
});
