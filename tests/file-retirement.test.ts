import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { after, before, test, type TestContext } from 'node:test';
import { pathToFileURL } from 'node:url';
import Sqlite from 'better-sqlite3';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { InspectionCursor } from '../apps/server/src/db/inspection-cursor.js';
import { migrateFileRetirements } from '../apps/server/src/db/migrations.js';
import type { DbCommands, FileInspectionPage, TaskActor } from '../apps/server/src/db/types.js';
import { encodeAdminMessage } from '../apps/server/src/admin/protocol.js';
import { ServerFiles, writeAll } from '../packages/storage/src/server-files.js';
import type { TransferFile } from '../packages/protocol/src/transfer-messages.js';

let root: string, workerUrl: URL;
const observed: Record<string, unknown> = {};
before(async () => {
  root = await fs.mkdtemp(resolve('.runtime/file-retirement-'));
  const worker = join(root, 'worker.mjs');
  await build({ entryPoints: ['apps/server/src/db/worker.ts'], outfile: worker, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(worker);
});
after(async () => {
  process.stdout.write(`FILE_RETIREMENT_PERSISTENCE_EVIDENCE ${JSON.stringify({ schemaVersion: 1, observed })}\n`);
  await fs.rm(root, { recursive: true, force: true });
});
async function fixture(t: TestContext) {
  const directory = await fs.mkdtemp(join(root, 'case-')), dataDir = join(directory, 'data');
  const files = await ServerFiles.open(dataDir), path = join(dataDir, 'metadata/metadata.db');
  const db = new DatabaseClient(path, { workerUrl }); t.after(() => db.terminate());
  const user = await db.call('users.create', { username: 'retirement', credential: { algorithm: 'scrypt-v1', salt: randomBytes(16), hash: randomBytes(32) } });
  const dir = await db.call('directories.create', { parentId: null, name: '退役验证' });
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: dir.dirId,
    actions: ['LIST', 'READ', 'WRITE'], inherit: true, effect: 'ALLOW' }] });
  const actor: TaskActor = { userId: user.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
  return { directory, dataDir, path, files, db, user, actor, dirId: dir.dirId };
}
type Fixture = Awaited<ReturnType<typeof fixture>>;
async function publish(f: Fixture, name = '完成文件.bin', bytes = Buffer.from('retirement evidence'), keepStaging = false) {
  const sha256 = createHash('sha256').update(bytes).digest('hex'), size = String(bytes.length);
  const begun = await f.db.call('tasks.beginUpload', { ...f.actor, clientOperationId: randomUUID(), dirId: f.dirId, name, size, sha256 });
  const staging = await f.files.createStaging(begun.task.transferId);
  try { await writeAll(staging, bytes, 0); await staging.sync(); } finally { await staging.close(); }
  const ready = await f.db.call('tasks.ready', { ...f.actor, transferId: begun.task.transferId });
  const lease = { ...f.actor, transferId: begun.task.transferId, leaseEpoch: ready.lease.leaseEpoch };
  await f.db.call('tasks.start', lease); await f.db.call('tasks.checkpoint', { ...lease, durableOffset: size, durablePrefixSha256: sha256 });
  await f.db.call('tasks.verifying', lease);
  const proof = { verifiedSize: size, verifiedSha256: sha256 }, committing = await f.db.call('tasks.committing', { ...lease, ...proof });
  await f.files.publish(lease.transferId, committing.intent.objectId);
  const task = await f.db.call('tasks.commitUpload', { ...lease, ...proof, objectId: committing.intent.objectId }); assert(task.file);
  if (!keepStaging) { await f.files.removeStaging(task.transferId); await f.db.call('tasks.cleanupComplete', { transferId: task.transferId }); }
  return { task, file: task.file, objectPath: join(f.dataDir, 'objects', task.file.objectId.slice(0, 2), task.file.objectId) };
}
async function download(f: Fixture, fileId: string, state: 'active' | 'paused' | 'reset' | 'receipt' | 'completed' = 'active', actor = f.actor) {
  const begun = await f.db.call('tasks.beginDownload', { ...actor, fileId, clientOperationId: randomUUID(), resumable: true });
  const ready = await f.db.call('tasks.ready', { ...actor, transferId: begun.task.transferId });
  const lease = { ...actor, transferId: begun.task.transferId, leaseEpoch: ready.lease.leaseEpoch };
  let task = await f.db.call('tasks.start', lease), reset: DbCommands['tasks.resumePrepare']['input'] | null = null;
  if (state === 'paused' || state === 'reset') {
    await f.db.call('tasks.pauseBegin', lease); task = await f.db.call('tasks.suspend', { ...lease, state: 'PAUSED' });
    if (state === 'reset') {
      assert.equal(task.direction, 'download'); if (task.direction !== 'download') throw new Error();
      reset = { ...actor, connectionId: randomUUID(), transferId: task.transferId, request: { direction: 'download', resumeOperationId: randomUUID(),
        expectedLeaseEpoch: task.leaseEpoch, clientOperationId: task.clientOperationId, size: task.size, sha256: task.sha256,
        objectId: task.file.objectId, version: task.file.version, durableOffset: task.durableOffset, durablePrefixSha256: task.durablePrefixSha256 },
      targetOffset: task.durableOffset, targetPrefixSha256: task.durablePrefixSha256, verifiedSize: task.size, verifiedSha256: task.sha256 };
      task = (await f.db.call('tasks.resumePrepare', reset)).task;
    }
  } else if (state === 'receipt' || state === 'completed') {
    task = await f.db.call('tasks.awaitingReceipt', lease);
    if (state === 'completed') {
      assert.equal(task.direction, 'download'); if (task.direction !== 'download') throw new Error();
      const { objectId, version, size, sha256 } = task.file;
      task = await f.db.call('tasks.receipt', { userId: actor.userId, expectedAuthVersion: 1, transferId: task.transferId,
        receipt: { receiptId: randomUUID(), objectId, version, size, sha256 } });
    }
  }
  return { task, lease, reset };
}
const evidence = (file: TransferFile) => ({ fileId: file.fileId, objectId: file.objectId, version: file.version, size: file.size, sha256: file.sha256 });

test('user deletion explicitly authorizes the owner, rejects stale versions and replays the same receipt only',async t=>{
  const f=await fixture(t), first=await publish(f), second=await publish(f,'second.txt');
  const req={userId:f.user.userId,expectedAuthVersion:1,fileId:first.file.fileId,version:first.file.version,operationId:randomUUID(),dirs:[f.dirId],mode:'delete' as const};
  await assert.rejects(f.db.call('files.userControl',{...req,dirs:[]}),{code:'ACCESS_DENIED'});
  await assert.rejects(f.db.call('files.userControl',{...req,version:'100'}),{code:'ACCESS_DENIED'});
  const other=await f.db.call('users.create',{username:'other',credential:{algorithm:'scrypt-v1',salt:randomBytes(16),hash:randomBytes(32)}});
  await f.db.call('acl.replace',{userId:other.userId,rules:[{userId:other.userId,resourceKind:'directory',resourceId:f.dirId,actions:['LIST','READ','WRITE'],effect:'ALLOW',inherit:true}]});
  await assert.rejects(f.db.call('files.userControl',{...req,userId:other.userId}),{code:'ACCESS_DENIED'});
  await f.db.call('acl.replace',{userId:req.userId,rules:[{userId:req.userId,resourceKind:'directory',resourceId:f.dirId,actions:['LIST','READ'],effect:'ALLOW',inherit:true}]});
  await assert.rejects(f.db.call('files.userControl',req),{code:'RESOURCE_NOT_FOUND'});
  await f.db.call('acl.replace',{userId:req.userId,rules:[{userId:req.userId,resourceKind:'directory',resourceId:f.dirId,actions:['LIST','READ','WRITE'],effect:'ALLOW',inherit:true}]});
  assert(await f.db.call('files.userControl',req));assert(await f.db.call('files.userControl',req));assert(await f.db.call('files.userControl',{...req,mode:'delete_status'}));
  assert(!await f.db.call('files.userControl',{...req,userId:other.userId,mode:'delete_status'}));
  await assert.rejects(f.db.call('files.userControl',{...req,fileId:second.file.fileId}),{code:'OPERATION_CONFLICT'});
  assert.equal((await f.db.call('files.get',{fileId:first.file.fileId})).status,'UNAVAILABLE');assert.equal((await f.db.call('files.get',{fileId:second.file.fileId})).status,'AVAILABLE');
});
for(const state of ['active','paused','reset','receipt'] as const)test(`ordinary delete refuses ${state} download without invalidating it`,async t=>{
 const f=await fixture(t),{file}=await publish(f),d=await download(f,file.fileId,state);
 await assert.rejects(f.db.call('files.userControl',{userId:f.user.userId,expectedAuthVersion:1,fileId:file.fileId,version:file.version,operationId:randomUUID(),dirs:[f.dirId],mode:'delete'}),{code:'FILE_IN_USE'});
 assert.equal((await f.db.call('tasks.get',{userId:f.user.userId,expectedAuthVersion:1,transferId:d.task.transferId})).state,d.task.state);
 assert.equal((await f.db.call('files.get',{fileId:file.fileId})).status,'AVAILABLE');
});

test('retirement removes visibility and preserves quota until synchronized deletion is recorded exactly once', async t => {
  const f = await fixture(t), seed = await publish(f), proof = evidence(seed.file);
  const retired = await f.db.call('files.retire', { fileId: seed.file.fileId });
  assert.equal(retired.file.status, 'UNAVAILABLE'); assert.equal(retired.file.retirement?.completedAtMs, null);
  assert.equal(await fs.readFile(seed.objectPath, 'utf8'), 'retirement evidence');
  const usage = await f.db.call('tasks.usage', { userId: f.user.userId }); assert.equal(usage.usedBytes, seed.file.size); assert.equal(usage.serviceCommittedBytes, seed.file.size);
  await assert.rejects(f.db.call('users.setQuota', { userId: f.user.userId, quotaBytes: Number(seed.file.size) - 1 }), { code: 'QUOTA_IN_USE' });
  await assert.rejects(f.db.call('tasks.beginDownload', { ...f.actor, fileId: seed.file.fileId, clientOperationId: randomUUID() }), { code: 'RESOURCE_NOT_FOUND' });
  assert.equal((await f.db.call('catalog.list', { userId: f.user.userId, expectedAuthVersion: 1, dirId: f.dirId })).entries.length, 0);
  assert.deepEqual(await f.db.call('files.retire', { fileId: seed.file.fileId }), retired);
  assert(await f.files.removeObject(seed.file.objectId));
  const completed = await f.db.call('files.retirementComplete', proof); assert.equal(completed.releasedBytes, seed.file.size); assert.equal(completed.file.status, 'RETIRED');
  assert(completed.file.retirement?.completedAtMs); assert.equal((await f.db.call('files.retirementComplete', proof)).releasedBytes, '0');
  assert.equal((await f.db.call('tasks.usage', { userId: f.user.userId })).usedBytes, '0');
  assert.equal((await f.db.call('files.retirementDebts', {})).files.length, 0);
  await f.db.call('users.setQuota', { userId: f.user.userId, quotaBytes: 0 });
  const sqlite = new Sqlite(f.path, { readonly: true });
  try {
    assert.deepEqual(sqlite.prepare("SELECT event,file_id FROM audit_events WHERE event LIKE 'FILE_RET%' ORDER BY id").all(), [
      { event: 'FILE_RETIREMENT_REQUESTED', file_id: seed.file.fileId }, { event: 'FILE_RETIRED', file_id: seed.file.fileId }]);
  } finally { sqlite.close(); }
  observed.accounting = { chargedBeforeDeletion: usage.usedBytes, releasedAfterDeletion: completed.releasedBytes,
    duplicateReleasedBytes: '0', requestedAuditRows: 1, completedAuditRows: 1, fileIdAudited: true };
});

test('file retirement invalidates all unfinished downloads including reset and receipt, preserving uploads, other files and completed history', async t => {
  const f = await fixture(t), seed = await publish(f), otherFile = await publish(f, '保留文件.bin');
  const completed = await download(f, seed.file.fileId, 'completed'), paused = await download(f, seed.file.fileId, 'paused');
  const reset = await download(f, seed.file.fileId, 'reset'), receipt = await download(f, seed.file.fileId, 'receipt'), active = await download(f, seed.file.fileId);
  const otherDownload = await download(f, otherFile.file.fileId);
  const upload = await f.db.call('tasks.beginUpload', { ...f.actor, clientOperationId: randomUUID(), dirId: f.dirId, name: '继续上传.bin', size: '19', sha256: seed.file.sha256 });
  const bob = await f.db.call('users.create', { username: 'bob', credential: { algorithm: 'scrypt-v1', salt: randomBytes(16), hash: randomBytes(32) } });
  await f.db.call('acl.replace', { userId: bob.userId, rules: [{ userId: bob.userId, resourceKind: 'directory', resourceId: f.dirId,
    actions: ['READ'], effect: 'ALLOW', inherit: true }] });
  const bobTask = await download(f, seed.file.fileId, 'active', { userId: bob.userId, expectedAuthVersion: 1, connectionId: randomUUID() });
  assert.equal((await f.db.call('files.retire', { fileId: seed.file.fileId })).invalidatedDownloads, 5);
  for (const value of [paused, reset, receipt, active, bobTask]) {
    const task = await f.db.call('tasks.get', { userId: value.lease.userId, expectedAuthVersion: 1, transferId: value.task.transferId });
    assert.equal(task.state, 'FAILED'); assert.equal(task.error?.code, 'FILE_RETIRED');
  }
  for (const value of [completed.task, otherDownload.task, upload.task, seed.task]) {
    assert.equal((await f.db.call('tasks.get', { userId: f.user.userId, expectedAuthVersion: 1, transferId: value.transferId })).state, value.state);
  }
  const sqlite = new Sqlite(f.path, { readonly: true });
  try { assert.equal((sqlite.prepare('SELECT COUNT(*) AS n FROM transfer_reset_intents').get() as { n: number }).n, 0); }
  finally { sqlite.close(); }
  assert(reset.reset);
  await assert.rejects(f.db.call('tasks.resetCommit', { userId: f.actor.userId, expectedAuthVersion: 1, connectionId: reset.reset.connectionId,
    transferId: reset.task.transferId, expectedLeaseEpoch: reset.reset.request.expectedLeaseEpoch, resumeOperationId: reset.reset.request.resumeOperationId,
    taskRevision: reset.task.taskRevision, verifiedOffset: reset.reset.targetOffset, verifiedPrefixSha256: reset.reset.targetPrefixSha256, mode: 'online' }));
  observed.isolation = { invalidatedDownloads: 5, kinds: ['active', 'paused', 'reset', 'receipt', 'other-user'],
    preserved: ['upload', 'other-file-download', 'completed-download', 'completed-upload'], resetIntentsRemaining: 0 };
});

test('retirement audit failure rolls back unlisting, download tombstones, reset intents and deletion permission together', async t => {
  const f = await fixture(t), seed = await publish(f), reset = await download(f, seed.file.fileId, 'reset');
  const before = await f.db.call('files.inspect', {}), recovery = await f.db.call('tasks.recovery', {}), audit = (await f.db.call('health', {})).auditEvents;
  const sqlite = new Sqlite(f.path); t.after(() => sqlite.close());
  sqlite.exec("CREATE TRIGGER fail_retirement BEFORE INSERT ON audit_events WHEN NEW.event='FILE_RETIREMENT_REQUESTED' BEGIN SELECT RAISE(ABORT,'retirement audit failure'); END;");
  await assert.rejects(f.db.call('files.retire', { fileId: seed.file.fileId }), { code: 'AUDIT_WRITE_FAILED' });
  assert.deepEqual(await f.db.call('files.inspect', {}), before); assert.deepEqual(await f.db.call('tasks.recovery', {}), recovery);
  assert.equal((await f.db.call('files.retirementDebts', {})).files.length, 0); assert.equal((await f.db.call('health', {})).auditEvents, audit);
  assert.equal((await f.db.call('tasks.get', { userId: f.actor.userId, expectedAuthVersion: 1, transferId: reset.task.transferId })).state, 'PREPARING');
  assert.equal((await fs.stat(seed.objectPath)).size, Number(seed.file.size));
  observed.requestAuditRollback = { fileAvailable: true, resetAndTaskUnchanged: true, deletionDebts: 0, auditCountUnchanged: true };
});

test('a real deletion failure persists visible charged debt through restart and a safe retry completes it', async t => {
  const f = await fixture(t), seed = await publish(f);
  await f.db.call('files.retire', { fileId: seed.file.fileId }); await fs.chmod(seed.objectPath, 0o400);
  await assert.rejects(f.files.removeObject(seed.file.objectId), { code: 'STORAGE_UNSAFE_PATH' });
  assert.equal((await f.db.call('tasks.usage', { userId: f.user.userId })).usedBytes, seed.file.size);
  const stats = await f.db.call('maintenance.inspect', {}); assert.equal(stats.files.retirementPending, 1); assert.equal(stats.files.retirementBytes, Number(seed.file.size));
  await f.db.terminate(); const restarted = new DatabaseClient(f.path, { workerUrl }); t.after(() => restarted.terminate());
  const debts = await restarted.call('files.retirementDebts', {}); assert.equal(debts.files.length, 1); assert.equal(debts.files[0]!.file.fileId, seed.file.fileId);
  await fs.chmod(seed.objectPath, 0o600); await f.files.removeObject(seed.file.objectId);
  await restarted.call('files.retirementComplete', evidence(seed.file)); assert.equal((await restarted.call('tasks.usage', { userId: f.user.userId })).usedBytes, '0');
  observed.deletionFailure = { code: 'STORAGE_UNSAFE_PATH', debtAfterWorkerRestart: 1, chargedBytes: seed.file.size, retryReleased: true };
});

test('deletion followed by completion-audit failure or process loss never releases quota until an idempotent retry', async t => {
  const f = await fixture(t), seed = await publish(f), sqlite = new Sqlite(f.path); t.after(() => sqlite.close());
  await f.db.call('files.retire', { fileId: seed.file.fileId }); await f.files.removeObject(seed.file.objectId);
  sqlite.exec("CREATE TRIGGER fail_retired BEFORE INSERT ON audit_events WHEN NEW.event='FILE_RETIRED' BEGIN SELECT RAISE(ABORT,'completion audit failure'); END;");
  await assert.rejects(f.db.call('files.retirementComplete', evidence(seed.file)), { code: 'AUDIT_WRITE_FAILED' });
  assert.equal((await f.db.call('files.retirementDebts', {})).files.length, 1); assert.equal((await f.db.call('tasks.usage', { userId: f.user.userId })).usedBytes, seed.file.size);
  await f.db.terminate(); sqlite.exec('DROP TRIGGER fail_retired;');
  const restarted = new DatabaseClient(f.path, { workerUrl }); t.after(() => restarted.terminate());
  assert.equal(await f.files.removeObject(seed.file.objectId), false);
  assert.equal((await restarted.call('files.retirementComplete', evidence(seed.file))).releasedBytes, seed.file.size);
  assert.equal((await restarted.call('files.retirementComplete', evidence(seed.file))).releasedBytes, '0');
  observed.completionAuditRollback = { objectAlreadyDeleted: true, chargedDebtSurvivedRestart: true, absentLeafRetrySynchronized: true, releasedExactlyOnce: true };
});

test('ordinary unavailable files are never deletion debts and completion rejects missing intent or mismatched identity', async t => {
  const f = await fixture(t), seed = await publish(f), sqlite = new Sqlite(f.path); t.after(() => sqlite.close());
  sqlite.prepare("UPDATE files SET status='UNAVAILABLE' WHERE id=?").run(seed.file.fileId);
  assert.equal((await f.db.call('files.retirementDebts', {})).files.length, 0);
  await assert.rejects(f.db.call('files.retirementComplete', evidence(seed.file)), { code: 'RETIREMENT_NOT_REQUESTED' });
  await f.db.call('files.retire', { fileId: seed.file.fileId });
  for (const value of [{ objectId: randomUUID() }, { version: '2' }, { size: '20' }, { sha256: '0'.repeat(64) }]) {
    await assert.rejects(f.db.call('files.retirementComplete', { ...evidence(seed.file), ...value }), { code: 'RETIREMENT_MISMATCH' });
  }
  await assert.rejects(f.db.call('files.retire', { fileId: randomUUID() }), { code: 'DB_NOT_FOUND' });
  assert.equal((await f.db.call('tasks.usage', { userId: f.user.userId })).usedBytes, seed.file.size);
});

test('a completed upload with a remaining staging hard link blocks retirement accounting until its own cleanup is confirmed', async t => {
  const f = await fixture(t), seed = await publish(f, '尚未解除暂存链接.bin', Buffer.from('retirement evidence'), true);
  const stagingPath = join(f.dataDir, 'staging', `${seed.task.transferId}.part`);
  assert.equal((await fs.stat(seed.objectPath)).nlink, 2);
  await f.db.call('files.retire', { fileId: seed.file.fileId }); await f.files.removeObject(seed.file.objectId);
  assert.equal((await fs.stat(stagingPath)).size, Number(seed.file.size));
  assert.equal((await f.db.call('files.retirementDebts', {})).files[0]!.stagingTransferId, seed.task.transferId);
  await assert.rejects(f.db.call('files.retirementComplete', evidence(seed.file)), { code: 'RETIREMENT_STAGING_PENDING' });
  assert.equal((await f.db.call('tasks.usage', { userId: f.user.userId })).usedBytes, seed.file.size);
  await f.files.removeStaging(seed.task.transferId); await f.db.call('tasks.cleanupComplete', { transferId: seed.task.transferId });
  assert.equal((await f.db.call('files.retirementComplete', evidence(seed.file))).releasedBytes, seed.file.size);
  observed.stagingHardLink = { initialLinks: 2, quotaHeldAfterObjectUnlink: true, sourceCleanupRequired: true, releasedAfterLastLinkRemoved: true };
});

test('complete task history has stable bounded pages including clean terminal tasks, with isolated expiring cursors', async t => {
  const f = await fixture(t), seed = await publish(f), expected = new Set([seed.task.transferId]);
  for (let i = 0; i < 23; i++) {
    const task = await f.db.call('tasks.beginUpload', { ...f.actor, clientOperationId: randomUUID(), dirId: f.dirId,
      name: `${i}.bin`, size: '1', sha256: 'a'.repeat(64) }); expected.add(task.task.transferId);
    await f.db.call('tasks.cancel', { ...f.actor, transferId: task.task.transferId }); await f.db.call('tasks.cleanupComplete', { transferId: task.task.transferId });
  }
  assert.equal((await f.db.call('tasks.recovery', {})).tasks.length, 0);
  const seen = new Set<string>(); let cursor: string | undefined, first: string | null = null;
  do {
    const result = await f.db.call('tasks.inspect', cursor ? { cursor } : {}); first ??= result.nextCursor;
    assert(result.tasks.length <= 10); assert(encodeAdminMessage({ version: 1, requestId: randomUUID(), ok: true,
      result: { tasks: result.tasks.map(task => ({ ...task })), nextCursor: result.nextCursor } }).length <= 16388);
    for (const task of result.tasks) { assert(!seen.has(task.transferId)); seen.add(task.transferId); assert(!task.cleanupPending); }
    cursor = result.nextCursor ?? undefined;
  } while (cursor);
  assert.deepEqual(seen, expected); assert(first);
  await assert.rejects(f.db.call('files.inspect', { cursor: first }), { code: 'CURSOR_INVALID' });
  await assert.rejects(f.db.call('tasks.recovery', { cursor: first }), { code: 'CURSOR_INVALID' });
  await assert.rejects(f.db.call('tasks.inspect', { cursor: `${first[0] === 'A' ? 'B' : 'A'}${first.slice(1)}` }), { code: 'CURSOR_INVALID' });
  await f.db.close(); const restarted = new DatabaseClient(f.path, { workerUrl }); t.after(() => restarted.terminate());
  await assert.rejects(restarted.call('tasks.inspect', { cursor: first }), { code: 'CURSOR_INVALID' });
});

test('file inspection and explicit-debt scans page independently through available, unavailable and retired rows', async t => {
  const f = await fixture(t), sqlite = new Sqlite(f.path); t.after(() => sqlite.close()); const ids = new Set<string>();
  const now = Date.now();
  for (let i = 0; i < 23; i++) {
    const id = randomUUID(); ids.add(id);
    sqlite.prepare('INSERT INTO files VALUES(?,?,?,?,?,?,?,?,?,?,?)').run(id, f.dirId, `${'"'.repeat(100)}${i}`, `${'"'.repeat(100)}${i}`,
      randomUUID(), '1', '1', 'a'.repeat(64), f.user.userId, now, i === 22 ? 'UNAVAILABLE' : 'AVAILABLE');
    if (i < 21) await f.db.call('files.retire', { fileId: id });
  }
  const seen = new Set<string>(); let cursor: string | undefined, first: string | null = null;
  do {
    const result = await f.db.call('files.inspect', cursor ? { cursor } : {}); first ??= result.nextCursor;
    assert(result.files.length <= 10); assert(encodeAdminMessage({ version: 1, requestId: randomUUID(), ok: true,
      result: { files: result.files.map(item => ({ ...item, file: { ...item.file }, retirement: item.retirement ? { ...item.retirement } : null })), nextCursor: result.nextCursor } }).length <= 16388);
    for (const file of result.files) { assert(!seen.has(file.file.fileId)); seen.add(file.file.fileId); }
    cursor = result.nextCursor ?? undefined;
  } while (cursor);
  assert.deepEqual(seen, ids); assert(first);
  await assert.rejects(f.db.call('files.retirementDebts', { cursor: first }), { code: 'CURSOR_INVALID' });
  const debtIds = new Set<string>(); cursor = undefined;
  do {
    const page: FileInspectionPage = await f.db.call('files.retirementDebts', { limit: 7, ...(cursor ? { cursor } : {}) });
    for (const file of page.files) { assert(!debtIds.has(file.file.fileId)); debtIds.add(file.file.fileId); assert.equal(file.status, 'UNAVAILABLE'); assert(file.retirement); }
    cursor = page.nextCursor ?? undefined;
  } while (cursor);
  assert.equal(debtIds.size, 21);
  const sweepIds = new Set<string>(); cursor = undefined;
  do {
    const page: FileInspectionPage = await f.db.call('files.retirementBatch', { limit: 7, ...(cursor ? { cursor } : {}) });
    for (const item of page.files) { assert(!sweepIds.has(item.file.fileId)); sweepIds.add(item.file.fileId); }
    cursor = page.nextCursor ?? undefined;
  } while (cursor);
  assert.deepEqual(sweepIds, debtIds);
  observed.inspection = { cleanTerminalTasks: 24, allFiles: seen.size, explicitDebts: debtIds.size, publicLimit: 10,
    debtPageLimitTested: 7, maximumInternalLimit: 100, envelopeBytes: 16384, ordinaryUnavailableExcluded: true };
});

test('inspection inputs reject extra fields and unbounded limits; signed maintenance cursors expire after five minutes', async t => {
  const f = await fixture(t);
  for (const command of ['tasks.inspect', 'files.inspect'] as const) {
    for (const limit of [0, 11, 1.5]) await assert.rejects(f.db.call(command, { limit }), { code: 'DB_BAD_REQUEST' });
    await assert.rejects(f.db.call(command, { cursor: '../invalid' }), { code: 'CURSOR_INVALID' });
    await assert.rejects(f.db.call(command, { userId: f.user.userId } as never), { code: 'DB_BAD_REQUEST' });
  }
  await assert.rejects(f.db.call('files.retirementDebts', { limit: 101 }), { code: 'DB_BAD_REQUEST' });
  const cursors = new InspectionCursor(), now = Date.now(), position = { time: now, id: randomUUID() }, value = cursors.encode('files', position);
  assert.deepEqual(cursors.decode(value, 'files'), position); assert.throws(() => cursors.decode(value, 'tasks'), { code: 'CURSOR_INVALID' });
  t.mock.method(Date, 'now', () => now + 300_001); assert.throws(() => cursors.decode(value, 'files'), { code: 'CURSOR_EXPIRED' });
  observed.cursor = { expiresAfterMs: 300000, boundScope: true, tamperAndRestartRefused: true };
});

test('recurring retirement cursors survive a ten-minute interval while public inspection retains its five-minute expiry', t => {
  const cursors = new InspectionCursor(), now = Date.now(), position = { time: now, id: randomUUID() };
  const internal = cursors.encode('retirement-sweep', position), publicCursor = cursors.encode('retirement-debts', position);
  t.mock.method(Date, 'now', () => now + 660001);
  assert.deepEqual(cursors.decode(internal, 'retirement-sweep'), position);
  assert.throws(() => cursors.decode(publicCursor, 'retirement-debts'), { code: 'CURSOR_EXPIRED' });
  assert.throws(() => cursors.decode(internal, 'retirement-debts'), { code: 'CURSOR_INVALID' });
  assert.throws(() => new InspectionCursor().decode(internal, 'retirement-sweep'), { code: 'CURSOR_INVALID' });
});

test('schema 7 migration keeps committed WAL rows in one verified private backup and preserves catalog and quotas', async t => {
  const f = await fixture(t), seed = await publish(f); await f.db.close(); const sqlite = new Sqlite(f.path); t.after(() => sqlite.close());
  sqlite.exec('DROP TABLE file_retirements; DROP INDEX file_inspection_page; DROP INDEX transfer_file_state; DROP INDEX transfer_file_cleanup; ALTER TABLE audit_events DROP COLUMN file_id; PRAGMA user_version=7; PRAGMA wal_autocheckpoint=0;');
  sqlite.prepare('UPDATE users SET quota_bytes=123456 WHERE id=?').run(f.user.userId);
  assert((await fs.stat(`${f.path}-wal`)).size > 0);
  const next = new DatabaseClient(f.path, { workerUrl }); t.after(() => next.terminate());
  assert.equal((await next.call('health', {})).schemaVersion, 8); assert.equal((await next.call('users.get', { userId: f.user.userId }))!.quotaBytes, 123456);
  assert.equal((await next.call('files.inspect', {})).files[0]!.file.fileId, seed.file.fileId);
  const backups = (await fs.readdir(join(f.path, '..'))).filter(name => name.endsWith('.bak')); assert.equal(backups.length, 1);
  const backupPath = join(f.path, '..', backups[0]!); assert(backups[0]!.includes('.pre-v8-')); assert.equal((await fs.stat(backupPath)).mode & 0o777, 0o600);
  const backup = new Sqlite(backupPath, { readonly: true });
  try {
    assert.equal(backup.pragma('quick_check', { simple: true }), 'ok'); assert.equal(backup.pragma('user_version', { simple: true }), 7);
    assert.equal((backup.prepare('SELECT quota_bytes AS n FROM users WHERE id=?').get(f.user.userId) as { n: number }).n, 123456);
    assert.equal(backup.prepare("SELECT 1 FROM sqlite_master WHERE name='file_retirements'").get(), undefined);
  } finally { backup.close(); }
  observed.migration = { from: 7, to: 8, backups: backups.length, backupMode: '0600', committedWalValueInBackup: 123456, integrity: 'ok' };
});

test('failed schema 8 migration leaves schema 7 and original rows intact instead of partially installing deletion permission', async t => {
  const f = await fixture(t); await f.db.close(); const sqlite = new Sqlite(f.path); t.after(() => sqlite.close());
  sqlite.exec('DROP TABLE file_retirements; DROP INDEX file_inspection_page; DROP INDEX transfer_file_state; DROP INDEX transfer_file_cleanup; ALTER TABLE audit_events DROP COLUMN file_id; PRAGMA user_version=7; CREATE INDEX file_inspection_page ON files(id);');
  await assert.rejects(migrateFileRetirements(sqlite, f.path, true));
  assert.equal(sqlite.pragma('user_version', { simple: true }), 7);
  assert.equal((sqlite.prepare('SELECT COUNT(*) AS n FROM users').get() as { n: number }).n, 1);
  assert.equal(sqlite.prepare("SELECT 1 FROM sqlite_master WHERE name='file_retirements'").get(), undefined);
  assert(!(sqlite.pragma('table_info(audit_events)') as { name: string }[]).some(column => column.name === 'file_id'));
  observed.failedMigration = { schemaVersion: 7, users: 1, partialRetirementTableRolledBack: true, auditColumnAbsent: true };
});
