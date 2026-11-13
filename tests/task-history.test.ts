import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { after, before, test, type TestContext } from 'node:test';
import { pathToFileURL } from 'node:url';
import Sqlite from 'better-sqlite3';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import type { DbCommands, TaskActor } from '../apps/server/src/db/types.js';
import { EMPTY_SHA256, type TaskSnapshot } from '../packages/protocol/src/transfer-messages.js';
import { ServerFiles, writeAll } from '../packages/storage/src/server-files.js';

const DAY = 86400000, RETENTION = 7 * DAY;
const content = Buffer.from('retained history has a real complete object');
const sha256 = createHash('sha256').update(content).digest('hex');
let root: string, workerUrl: URL;
before(async () => {
  await fs.mkdir('.runtime', { recursive: true, mode: 0o700 }); root = await fs.mkdtemp(resolve('.runtime/task-history-'));
  const worker = join(root, 'database-worker.mjs');
  await build({ entryPoints: ['apps/server/src/db/worker.ts'], outfile: worker, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(worker);
});
after(async () => { await fs.rm(root, { recursive: true, force: true }); });
async function fixture(t: TestContext) {
  const directory = await fs.mkdtemp(join(root, 'case-')), dataDir = join(directory, 'data'), path = join(dataDir, 'metadata/metadata.db');
  const files = await ServerFiles.open(dataDir), clock = join(directory, 'clock'), wrapper = join(directory, 'clock-worker.mjs');
  let now = Date.now(); await fs.writeFile(clock, String(now), { mode: 0o600 });
  await fs.writeFile(wrapper, `import {readFileSync} from 'node:fs';\nDate.now=()=>Number(readFileSync(${JSON.stringify(clock)},'utf8'));\nawait import(${JSON.stringify(workerUrl.href)});\n`, { mode: 0o600 });
  const open = () => new DatabaseClient(path, { workerUrl: pathToFileURL(wrapper) }); let db = open(); t.after(() => db.terminate());
  const user = await db.call('users.create', { username: 'history', credential: { algorithm: 'scrypt-v1', salt: randomBytes(16), hash: randomBytes(32) } });
  const dir = await db.call('directories.create', { parentId: null, name: '历史验证' });
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: dir.dirId,
    actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  const actor: TaskActor = { userId: user.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
  function raw<T>(action: (sqlite: Sqlite.Database) => T): T { const sqlite = new Sqlite(path); try { return action(sqlite); } finally { sqlite.close(); } }
  return { files, path, raw, dataDir, actor, dirId: dir.dirId, get db() { return db; },
    advance: async (ms: number) => { now += ms; await fs.writeFile(clock, String(now)); },
    restart: async () => { await db.terminate(); db = open(); await db.call('health', {}); } };
}
type Fixture = Awaited<ReturnType<typeof fixture>>;
async function begin(f: Fixture) {
  const input = { ...f.actor, clientOperationId: randomUUID(), dirId: f.dirId, name: randomUUID(), size: String(content.length), sha256, resumable: true };
  const task = (await f.db.call('tasks.beginUpload', input)).task, file = await f.files.createStaging(task.transferId);
  try { await writeAll(file, content, 0); await file.sync(); } finally { await f.files.closeOwned(file); }
  return { input, task };
}
async function clean(f: Fixture, task: TaskSnapshot) {
  await f.files.removeStaging(task.transferId); await f.db.call('tasks.cleanupComplete', { transferId: task.transferId });
}
async function cancelled(f: Fixture, cleanup = true) {
  const value = await begin(f); value.task = await f.db.call('tasks.cancel', { ...f.actor, transferId: value.task.transferId });
  if (cleanup) await clean(f, value.task); return value;
}
async function ready(f: Fixture, transferId: string) {
  const value = await f.db.call('tasks.ready', { ...f.actor, transferId }), lease = { ...f.actor, transferId, leaseEpoch: value.lease.leaseEpoch };
  await f.db.call('tasks.start', lease); return lease;
}
async function prepared(f: Fixture) {
  const value = await begin(f), lease = await ready(f, value.task.transferId);
  await f.db.call('tasks.pauseBegin', lease);
  const paused = await f.db.call('tasks.suspend', { ...lease, state: 'PAUSED' }), connectionId = randomUUID();
  const request = { direction: 'upload' as const, resumeOperationId: randomUUID(), expectedLeaseEpoch: paused.leaseEpoch,
    clientOperationId: paused.clientOperationId, size: paused.size, sha256: paused.sha256 };
  const result = await f.db.call('tasks.resumePrepare', { ...f.actor, connectionId, transferId: paused.transferId, request,
    targetOffset: '0', targetPrefixSha256: EMPTY_SHA256, verifiedSize: paused.size, verifiedSha256: sha256 });
  assert(result.intent); return { task: result.task, connectionId, operationId: request.resumeOperationId };
}
function snapshot(f: Fixture) {
  return f.raw(db => ['transfers', 'transfer_resume_operations', 'transfer_reset_intents', 'name_reservations',
    'upload_commit_intents', 'download_receipts', 'files', 'audit_events'].map(table => db.prepare(`SELECT * FROM ${table} ORDER BY rowid`).all()));
}

test('history and its idempotency key survive seven full days, then prune exactly once across Worker restart', async t => {
  const f = await fixture(t), value = await cancelled(f);
  assert.equal(value.task.expiresAtMs! - value.task.updatedAtMs, RETENTION);
  await f.advance(RETENTION - 1); assert.equal((await f.db.call('tasks.pruneHistory', {})).tasks, 0);
  const replay = await f.db.call('tasks.beginUpload', value.input); assert.equal(replay.created, false); assert.deepEqual(replay.task, value.task);
  await f.restart(); assert.equal((await f.db.call('tasks.pruneHistory', {})).tasks, 0);
  await f.advance(1); assert.deepEqual(await f.db.call('tasks.pruneHistory', {}), { tasks: 1, resumeOperations: 0, receipts: 0, commitIntents: 0, retentionMs: RETENTION });
  await assert.rejects(f.db.call('tasks.get', { userId: f.actor.userId, expectedAuthVersion: 1, transferId: value.task.transferId }), { code: 'RESOURCE_NOT_FOUND' });
  await f.restart(); assert.equal((await f.db.call('tasks.pruneHistory', {})).tasks, 0);
  const fresh = await f.db.call('tasks.beginUpload', value.input); assert.equal(fresh.created, true); assert.notEqual(fresh.task.transferId, value.task.transferId);
  t.diagnostic('TASK_HISTORY_EVIDENCE {"scenario":"seven-days","retainedBeforeBoundary":true,"idempotencyRetained":true,"workerRestart":true,"prunedAtBoundary":1,"duplicatePruned":0,"clock":"controlled-worker-clock"}');
});

test('a shortened persisted deadline and clock rollback cannot bypass seven days after the terminal transition', async t => {
  const f = await fixture(t), value = await cancelled(f);
  f.raw(db => db.prepare('UPDATE transfers SET expires_at_ms=updated_at_ms WHERE id=?').run(value.task.transferId));
  await f.advance(2 * DAY); assert.equal((await f.db.call('tasks.pruneHistory', {})).tasks, 0);
  await f.advance(-3 * DAY); assert.equal((await f.db.call('tasks.pruneHistory', {})).tasks, 0);
  await f.advance(8 * DAY); assert.equal((await f.db.call('tasks.pruneHistory', {})).tasks, 1);
});

test('a batch is capped at one hundred tasks and skips protected runtime identities', { timeout: 30000 }, async t => {
  const f = await fixture(t), values = [];
  for (let i = 0; i < 103; i++) values.push(await cancelled(f));
  await f.advance(RETENTION); const protectedTransferIds = [values[0]!.task.transferId];
  assert.equal((await f.db.call('tasks.pruneHistory', { protectedTransferIds })).tasks, 100);
  assert.equal((await f.db.call('tasks.pruneHistory', { protectedTransferIds, limit: 1 })).tasks, 1);
  assert.equal((await f.db.call('tasks.get', { userId: f.actor.userId, expectedAuthVersion: 1, transferId: protectedTransferIds[0]! })).state, 'CANCELLED');
  assert.equal((await f.db.call('tasks.pruneHistory', {})).tasks, 2);
  assert.equal(f.raw(db => (db.prepare('SELECT COUNT(*) AS n FROM transfers').get() as { n: number }).n), 0);
  assert.equal(f.raw(db => (db.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event='TASK_HISTORY_PRUNED'").get() as { n: number }).n), 103);
  t.diagnostic('TASK_HISTORY_EVIDENCE {"scenario":"bounded-batch","tasks":103,"batches":[100,1,2],"maximum":100,"protectedIdentityPreserved":true}');
});

test('history pruning preserves overdue unfinished tasks, physical cleanup debt, accounting and unresolved intents', async t => {
  const f = await fixture(t), active = await begin(f), debt = await cancelled(f, false), reserved = await cancelled(f), charged = await cancelled(f);
  const named = await cancelled(f), reset = await prepared(f);
  const saved = f.raw(db => db.prepare('SELECT * FROM transfer_reset_intents WHERE transfer_id=?').get(reset.task.transferId)) as Record<string, string | number>;
  await f.db.call('tasks.cancel', { ...f.actor, connectionId: reset.connectionId, transferId: reset.task.transferId, leaseEpoch: reset.task.leaseEpoch });
  await clean(f, reset.task);
  f.raw(db => {
    db.prepare("UPDATE transfers SET reservation='HELD' WHERE id=?").run(reserved.task.transferId);
    db.prepare('UPDATE transfers SET storage_charge_bytes=1 WHERE id=?').run(charged.task.transferId);
    db.prepare('INSERT INTO name_reservations VALUES(?,?,?)').run(f.dirId, named.task.name, named.task.transferId);
    db.prepare(`INSERT INTO transfer_reset_intents(${Object.keys(saved).join(',')}) VALUES(${Object.keys(saved).map(() => '?').join(',')})`).run(...Object.values(saved));
  });
  await f.advance(RETENTION + DAY); const before = snapshot(f), usage = await f.db.call('tasks.usage', { userId: f.actor.userId });
  assert.equal((await f.db.call('tasks.pruneHistory', {})).tasks, 0); assert.deepEqual(snapshot(f), before);
  assert.deepEqual(await f.db.call('tasks.usage', { userId: f.actor.userId }), usage);
  assert.deepEqual(await fs.readFile(join(f.dataDir, 'staging', `${debt.task.transferId}.part`)), content);
  assert.equal((await f.db.call('tasks.get', { userId: f.actor.userId, expectedAuthVersion: 1, transferId: active.task.transferId })).state, 'PREPARING');
  t.diagnostic('TASK_HISTORY_EVIDENCE {"scenario":"debt-and-intents","preservedTasks":6,"physicalDebtPreserved":true,"accountingUnchanged":true,"unresolvedResetAndNamePreserved":true}');
});

test('an audit failure after one deletion rolls back the entire batch and all resume history across restart', async t => {
  const f = await fixture(t), reset = await prepared(f);
  await f.db.call('tasks.cancel', { ...f.actor, connectionId: reset.connectionId, transferId: reset.task.transferId, leaseEpoch: reset.task.leaseEpoch });
  await clean(f, reset.task); await cancelled(f); await f.advance(RETENTION);
  f.raw(db => db.exec("CREATE TRIGGER history_audit_failure BEFORE INSERT ON audit_events WHEN NEW.event='TASK_HISTORY_PRUNED' AND (SELECT COUNT(*) FROM audit_events WHERE event='TASK_HISTORY_PRUNED')=1 BEGIN SELECT RAISE(ABORT,'controlled history audit failure'); END;"));
  const before = snapshot(f); await assert.rejects(f.db.call('tasks.pruneHistory', {}), { code: 'AUDIT_WRITE_FAILED' }); assert.deepEqual(snapshot(f), before);
  await f.restart(); assert.deepEqual(snapshot(f), before); f.raw(db => db.exec('DROP TRIGGER history_audit_failure'));
  const result = await f.db.call('tasks.pruneHistory', {}); assert.equal(result.tasks, 2); assert.equal(result.resumeOperations, 1);
  assert.equal(f.raw(db => (db.prepare('PRAGMA foreign_key_check').all()).length), 0);
  t.diagnostic('TASK_HISTORY_EVIDENCE {"scenario":"audit-rollback","batchRolledBack":true,"childrenRestored":true,"workerRestartPreserved":true,"retryPruned":2,"resumeOperationsPruned":1}');
});

test('completed upload intent and download receipt prune without changing the live file, quota or ACL', async t => {
  const f = await fixture(t), value = await begin(f), lease = await ready(f, value.task.transferId);
  await f.db.call('tasks.checkpoint', { ...lease, durableOffset: String(content.length), durablePrefixSha256: sha256 }); await f.db.call('tasks.verifying', lease);
  const proof = { verifiedSize: String(content.length), verifiedSha256: sha256 }, commit = await f.db.call('tasks.committing', { ...lease, ...proof });
  await f.files.publish(value.task.transferId, commit.intent.objectId);
  const uploaded = await f.db.call('tasks.commitUpload', { ...lease, ...proof, objectId: commit.intent.objectId }); assert(uploaded.file); await clean(f, uploaded);
  const download = await f.db.call('tasks.beginDownload', { ...f.actor, clientOperationId: randomUUID(), fileId: uploaded.file.fileId, resumable: true });
  const downloading = await ready(f, download.task.transferId); await f.db.call('tasks.awaitingReceipt', downloading);
  const { objectId, version, size } = uploaded.file;
  await f.db.call('tasks.receipt', { userId: f.actor.userId, expectedAuthVersion: 1, transferId: download.task.transferId,
    receipt: { receiptId: randomUUID(), objectId, version, size, sha256 } });
  const usage = await f.db.call('tasks.usage', { userId: f.actor.userId }), catalog = await f.db.call('catalog.list', { userId: f.actor.userId, expectedAuthVersion: 1, dirId: f.dirId });
  await f.advance(RETENTION); const result = await f.db.call('tasks.pruneHistory', {});
  assert.deepEqual(result, { tasks: 2, resumeOperations: 0, receipts: 1, commitIntents: 1, retentionMs: RETENTION });
  assert.deepEqual(await f.db.call('tasks.usage', { userId: f.actor.userId }), usage);
  assert.deepEqual(await f.db.call('catalog.list', { userId: f.actor.userId, expectedAuthVersion: 1, dirId: f.dirId }), catalog);
  const object = await f.files.openObject(objectId);
  try { assert.equal(createHash('sha256').update(await object.readFile()).digest('hex'), sha256); } finally { await f.files.closeOwned(object); }
  assert.equal((await f.db.call('files.get', { fileId: uploaded.file.fileId })).status, 'AVAILABLE');
  t.diagnostic('TASK_HISTORY_EVIDENCE {"scenario":"live-object","prunedTasks":2,"commitIntents":1,"receipts":1,"independentObjectHashPreserved":true,"quotaAndAclUnchanged":true}');
});

test('history pruning rejects unbounded, malformed or externally supplied time/path options before mutation', async t => {
  const f = await fixture(t); await cancelled(f); const before = snapshot(f), id = randomUUID();
  const invalid: unknown[] = [{ limit: 0 }, { limit: 101 }, { limit: 1.5 }, { limit: null }, { limit: '100' },
    { protectedTransferIds: null }, { protectedTransferIds: [id, id] }, { protectedTransferIds: ['../metadata.db'] },
    { protectedTransferIds: Array.from({ length: 129 }, () => randomUUID()) }, { now: Date.now() + RETENTION }, { path: '/tmp/other' }];
  for (const input of invalid) await assert.rejects(f.db.call('tasks.pruneHistory', input as DbCommands['tasks.pruneHistory']['input']), { code: 'DB_BAD_REQUEST' });
  assert.deepEqual(snapshot(f), before);
});

test('one task maintenance budget combines expiry, charged cleanup debt and history without deleting physical data', async t => {
  const f = await fixture(t), histories = [];
  for (let i = 0; i < 23; i++) histories.push(await cancelled(f));
  const unfinished = [await begin(f), await begin(f)]; await f.advance(RETENTION);
  const protectedTransferIds = [histories[0]!.task.transferId], seen = new Set<string>();
  let cursor: string | undefined, examined = 0, pruned = 0, expired = 0, pages = 0;
  do {
    const page: DbCommands['tasks.maintenanceBatch']['output'] = await f.db.call('tasks.maintenanceBatch', { limit: 10, protectedTransferIds, ...(cursor ? { cursor } : {}) });
    assert(page.examined <= 10); assert.equal(page.records.length + page.pruned.tasks, page.examined);
    examined += page.examined; pruned += page.pruned.tasks; expired += page.expired; pages++;
    for (const record of page.records) { assert(!seen.has(record.task.transferId)); seen.add(record.task.transferId);
      assert.equal(record.task.state, 'EXPIRED'); assert.equal(record.cleanupPending, true); assert.equal(record.storageChargeBytes, String(content.length)); }
    cursor = page.nextCursor ?? undefined;
    if (pages === 1) await f.advance(660001);
  } while (cursor);
  assert.deepEqual({ examined, pruned, expired, pages }, { examined: 24, pruned: 22, expired: 2, pages: 3 });
  assert.deepEqual(seen, new Set(unfinished.map(value => value.task.transferId)));
  for (const value of unfinished) assert.deepEqual(await fs.readFile(join(f.dataDir, 'staging', `${value.task.transferId}.part`)), content);
  assert.equal((await f.db.call('tasks.usage', { userId: f.actor.userId })).serviceCleanupBytes, String(2 * content.length));
  assert.equal((await f.db.call('tasks.get', { userId: f.actor.userId, expectedAuthVersion: 1, transferId: protectedTransferIds[0]! })).state, 'CANCELLED');
  const retry = await f.db.call('tasks.maintenanceBatch', {}); assert.equal(retry.expired, 0); assert.equal(retry.records.length, 2); assert.equal(retry.pruned.tasks, 1);
  t.diagnostic('TASK_MAINTENANCE_EVIDENCE {"scenario":"shared-task-budget","examined":24,"maximumPage":10,"historyPruned":22,"expired":2,"cursorSurvivesTenMinutes":true,"protectedHistoryPreserved":true,"physicalDebtPreserved":true}');
});

test('task maintenance audit failure atomically rolls back both expiry and history deletion', async t => {
  const f = await fixture(t), history = await cancelled(f), active = await begin(f); await f.advance(RETENTION);
  f.raw(db => db.exec("CREATE TRIGGER maintenance_audit_failure BEFORE INSERT ON audit_events WHEN NEW.event='TASK_HISTORY_PRUNED' BEGIN SELECT RAISE(ABORT,'controlled collection audit failure'); END;"));
  const before = snapshot(f); await assert.rejects(f.db.call('tasks.maintenanceBatch', {}), { code: 'AUDIT_WRITE_FAILED' }); assert.deepEqual(snapshot(f), before);
  await f.restart(); assert.deepEqual(snapshot(f), before); f.raw(db => db.exec('DROP TRIGGER maintenance_audit_failure'));
  const page = await f.db.call('tasks.maintenanceBatch', {}); assert.equal(page.examined, 2); assert.equal(page.expired, 1); assert.equal(page.pruned.tasks, 1);
  assert.equal(page.records[0]!.task.transferId, active.task.transferId);
  await assert.rejects(f.db.call('tasks.get', { userId: f.actor.userId, expectedAuthVersion: 1, transferId: history.task.transferId }), { code: 'RESOURCE_NOT_FOUND' });
  t.diagnostic('TASK_MAINTENANCE_EVIDENCE {"scenario":"combined-audit-rollback","expiryAndHistoryRolledBack":true,"workerRestartPreserved":true,"retryExpired":1,"retryPruned":1}');
});

test('recurring task cursors are private to their scope and Worker and reject unbounded collection inputs', async t => {
  const f = await fixture(t); await cancelled(f); await cancelled(f); await f.advance(RETENTION);
  const publicPage = await f.db.call('tasks.list', { userId: f.actor.userId, expectedAuthVersion: 1, limit: 1 }); assert(publicPage.nextCursor);
  const bad: unknown[] = [{ limit: 101 }, { limit: null }, { protectedTransferIds: null }, { now: Date.now() },
    { protectedTransferIds: Array.from({ length: 257 }, () => randomUUID()) }];
  const before = snapshot(f);
  for (const input of bad) await assert.rejects(f.db.call('tasks.maintenanceBatch', input as DbCommands['tasks.maintenanceBatch']['input']), { code: 'DB_BAD_REQUEST' });
  await assert.rejects(f.db.call('tasks.maintenanceBatch', { cursor: publicPage.nextCursor }), { code: 'CURSOR_INVALID' }); assert.deepEqual(snapshot(f), before);
  const page = await f.db.call('tasks.maintenanceBatch', { limit: 1 }); assert(page.nextCursor);
  await assert.rejects(f.db.call('tasks.recovery', { cursor: page.nextCursor }), { code: 'CURSOR_INVALID' });
  await assert.rejects(f.db.call('tasks.list', { userId: f.actor.userId, expectedAuthVersion: 1, cursor: page.nextCursor }), { code: 'CURSOR_INVALID' });
  await f.restart(); await assert.rejects(f.db.call('tasks.maintenanceBatch', { cursor: page.nextCursor }), { code: 'CURSOR_INVALID' });
});
