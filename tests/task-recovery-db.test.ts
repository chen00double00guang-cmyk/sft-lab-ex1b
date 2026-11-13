import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { after, before, test } from 'node:test';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import Database from 'better-sqlite3';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { CatalogStore } from '../apps/server/src/db/catalog.js';
import { TaskStore } from '../apps/server/src/db/tasks.js';
import type { DbCommands, TaskActor } from '../apps/server/src/db/types.js';
import type { TaskSnapshot } from '../packages/protocol/src/transfer-messages.js';
import { createErrorMetadata } from '../packages/protocol/src/messages.js';

let root: string, workerUrl: URL;
const clients = new Set<DatabaseClient>(), hash = 'a'.repeat(64), prefix = 'b'.repeat(64);
const secret = () => ({ algorithm: 'scrypt-v1' as const, salt: randomBytes(16), hash: randomBytes(32) });
const failed = createErrorMetadata({ code: 'HASH_MISMATCH', message: '已确认的文件内容损坏。', retryable: false });
before(async () => {
  await mkdir('.runtime', { recursive: true, mode: 0o700 }); root = await mkdtemp(resolve('.runtime/task-recovery-db-'));
  const worker = join(root, 'worker.mjs');
  await build({ entryPoints: ['apps/server/src/db/worker.ts'], outfile: worker, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(worker);
});
after(async () => { await Promise.all([...clients].map(client => client.terminate())); await rm(root, { recursive: true, force: true }); });
function filename(name: string): string { return join(root, name, 'metadata.db'); }
function open(name: string, ordinaryLimit?: number): DatabaseClient {
  const client = new DatabaseClient(filename(name), { workerUrl, ...(ordinaryLimit === undefined ? {} : { ordinaryLimit }) }); clients.add(client); return client;
}
async function fixture(name: string, ordinaryLimit?: number) {
  const client = open(name, ordinaryLimit), user = await client.call('users.create', { username: 'alice', credential: secret() });
  const actor: TaskActor = { userId: user.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
  const { dirId } = await client.call('directories.create', { parentId: null, name: 'files' });
  await client.call('acl.replace', { userId: actor.userId,
    rules: [{ userId: actor.userId, resourceKind: 'directory', resourceId: dirId, actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  return { client, actor, dirId, name };
}
type Fixture = Awaited<ReturnType<typeof fixture>>;
async function paused(f: Fixture, direction: 'upload' | 'download' = 'upload', resumable = true) {
  let fileId: string | undefined;
  if (direction === 'download') {
    const db = new Database(filename(f.name)), name = randomUUID(); fileId = randomUUID();
    try { db.prepare('INSERT INTO files VALUES(?,?,?,?,?,?,?,?,?,?,?)').run(fileId, f.dirId, name, name, randomUUID(), '1', '10', hash, f.actor.userId, Date.now(), 'AVAILABLE'); }
    finally { db.close(); }
  }
  const created = direction === 'upload'
    ? await f.client.call('tasks.beginUpload', { ...f.actor, clientOperationId: randomUUID(), dirId: f.dirId, name: randomUUID(), size: '10', sha256: hash, resumable })
    : await f.client.call('tasks.beginDownload', { ...f.actor, clientOperationId: randomUUID(), fileId: fileId!, resumable });
  const ready = await f.client.call('tasks.ready', { ...f.actor, transferId: created.task.transferId });
  const lease = { ...f.actor, transferId: created.task.transferId, leaseEpoch: ready.lease.leaseEpoch };
  await f.client.call('tasks.start', lease);
  await f.client.call('tasks.checkpoint', { ...lease, durableOffset: '5', durablePrefixSha256: prefix });
  const task = resumable ? await f.client.call('tasks.suspend', { ...lease, state: 'INTERRUPTED' })
    : await f.client.call('tasks.get', { userId: f.actor.userId, expectedAuthVersion: f.actor.expectedAuthVersion, transferId: created.task.transferId });
  return { task, lease };
}
function preparation(f: Fixture, task: TaskSnapshot): DbCommands['tasks.resumePrepare']['input'] {
  const common = { resumeOperationId: randomUUID(), expectedLeaseEpoch: task.leaseEpoch, clientOperationId: task.clientOperationId, size: task.size, sha256: task.sha256 };
  return { ...f.actor, transferId: task.transferId, connectionId: randomUUID(),
    request: task.direction === 'upload' ? { ...common, direction: 'upload' }
      : { ...common, direction: 'download', objectId: task.file.objectId, version: task.file.version, durableOffset: task.durableOffset, durablePrefixSha256: task.durablePrefixSha256 },
    targetOffset: task.durableOffset, targetPrefixSha256: task.durablePrefixSha256, verifiedSize: task.size, verifiedSha256: task.sha256 };
}
function lookup(input: DbCommands['tasks.resumePrepare']['input']): DbCommands['tasks.resumeLookup']['input'] {
  return { userId: input.userId, expectedAuthVersion: input.expectedAuthVersion, connectionId: input.connectionId, transferId: input.transferId, request: input.request };
}
function commit(input: DbCommands['tasks.resumePrepare']['input'], taskRevision: string, mode: 'online' | 'recovery' = 'online'): DbCommands['tasks.resetCommit']['input'] {
  return { userId: input.userId, expectedAuthVersion: input.expectedAuthVersion, connectionId: input.connectionId, transferId: input.transferId,
    expectedLeaseEpoch: input.request.expectedLeaseEpoch, resumeOperationId: input.request.resumeOperationId, taskRevision,
    verifiedOffset: input.targetOffset, verifiedPrefixSha256: input.targetPrefixSha256, mode };
}
function failureInput(task: TaskSnapshot, connectionId: string | null = null, resetId: string | null = null): DbCommands['tasks.recoveryFail']['input'] {
  return { transferId: task.transferId, expectedTaskRevision: task.taskRevision, expectedLeaseEpoch: task.leaseEpoch,
    expectedConnectionId: connectionId, expectedResetOperationId: resetId, error: failed };
}
function persisted(db: Database.Database) {
  return ['transfers', 'transfer_resume_operations', 'transfer_reset_intents', 'name_reservations', 'audit_events'].map(table => db.prepare(`SELECT * FROM ${table} ORDER BY rowid`).all());
}

test('lookup absence validates the current epoch and fixed binding without granting a lease or mutating persistence', async () => {
  const f = await fixture('absent'), { task } = await paused(f), input = preparation(f, task), query = lookup(input);
  const db = new Database(filename(f.name));
  try {
    const before = persisted(db);
    assert.deepEqual(await f.client.call('tasks.resumeLookup', query), { kind: 'absent', task });
    await assert.rejects(f.client.call('tasks.resumeLookup', { ...query, request: { ...query.request, expectedLeaseEpoch: '0' } }), { code: 'STALE_LEASE' });
    await assert.rejects(f.client.call('tasks.resumeLookup', { ...query, request: { ...query.request, clientOperationId: randomUUID() } }), { code: 'RESUME_MISMATCH' });
    await assert.rejects(f.client.call('tasks.resumeLookup', { ...query, request: { ...query.request, sha256: 'c'.repeat(64) } }), { code: 'SOURCE_CHANGED' });
    assert.deepEqual(persisted(db), before);
    const p0 = await paused(f, 'upload', false);
    await assert.rejects(f.client.call('tasks.resumeLookup', lookup(preparation(f, p0.task))), { code: 'RESUME_DISABLED' });
  } finally { db.close(); await f.client.close(); }
});

test('prepared lookup returns fixed evidence across restart and performs no new admission, audit, or deadline update', async () => {
  const f = await fixture('prepared'), { task } = await paused(f), input = preparation(f, task);
  const prepared = await f.client.call('tasks.resumePrepare', input), query = lookup(input), db = new Database(filename(f.name));
  try {
    const before = persisted(db), expected = { kind: 'prepared', task: prepared.task, intent: prepared.intent,
      evidence: { targetOffset: input.targetOffset, targetPrefixSha256: input.targetPrefixSha256, verifiedSize: input.verifiedSize, verifiedSha256: input.verifiedSha256 } };
    assert.deepEqual(await f.client.call('tasks.resumeLookup', query), expected);
    assert.deepEqual(await f.client.call('tasks.resumeLookup', { ...query, request: { ...query.request, resumeOperationId: query.request.resumeOperationId.toUpperCase() } }), expected);
    await assert.rejects(f.client.call('tasks.resumeLookup', { ...query, connectionId: randomUUID() }), { code: 'STALE_LEASE' });
    await assert.rejects(f.client.call('tasks.resumeLookup', { ...query, request: { ...query.request, sha256: 'd'.repeat(64) } }), { code: 'IDEMPOTENCY_CONFLICT' });
    assert.deepEqual(persisted(db), before);
    await f.client.close(); const restarted = open(f.name);
    assert.deepEqual(await restarted.call('tasks.resumeLookup', query), expected);
    assert.deepEqual(persisted(db), before); await restarted.close();
  } finally { db.close(); }
});

test('completed lookup replays the original snapshot after progress and restart, then rejects a detached or newer lease', async () => {
  const f = await fixture('completed'), { task } = await paused(f), input = preparation(f, task), query = lookup(input);
  const prepared = await f.client.call('tasks.resumePrepare', input), result = await f.client.call('tasks.resetCommit', commit(input, prepared.task.taskRevision));
  const lease = { ...f.actor, transferId: task.transferId, connectionId: input.connectionId, leaseEpoch: result.task.leaseEpoch };
  await f.client.call('tasks.start', lease); await f.client.call('tasks.checkpoint', { ...lease, durableOffset: '7', durablePrefixSha256: 'c'.repeat(64) });
  assert.deepEqual(await f.client.call('tasks.resumeLookup', query), { kind: 'completed', result });
  await f.client.close(); const client = open(f.name);
  assert.deepEqual(await client.call('tasks.resumeLookup', query), { kind: 'completed', result });
  await assert.rejects(client.call('tasks.resumeLookup', { ...query, connectionId: randomUUID() }), { code: 'STALE_LEASE' });
  const current = await client.call('tasks.suspend', { ...lease, state: 'INTERRUPTED' });
  await assert.rejects(client.call('tasks.resumeLookup', query), { code: 'STALE_LEASE' });
  const next = preparation(f, current); await client.call('tasks.resumePrepare', next);
  await assert.rejects(client.call('tasks.resumeLookup', query), { code: 'STALE_LEASE' });
  await client.close();
});

test('recovery completion can be looked up without a lease only while its saved revision remains current', async () => {
  const f = await fixture('recovery-result'), { task } = await paused(f), input = preparation(f, task);
  const prepared = await f.client.call('tasks.resumePrepare', input), result = await f.client.call('tasks.resetCommit', commit(input, prepared.task.taskRevision, 'recovery'));
  assert.equal(result.lease, null);
  assert.deepEqual(await f.client.call('tasks.resumeLookup', lookup(input)), { kind: 'completed', result });
  const next = preparation(f, result.task); await f.client.call('tasks.resumePrepare', next);
  await assert.rejects(f.client.call('tasks.resumeLookup', lookup(input)), { code: 'STALE_LEASE' });
  await f.client.close();
});

test('download lookup preserves the smaller target and the original local proof before and after resumed progress', async () => {
  for (const localOffset of ['3', '8']) {
    const f = await fixture(`download-target-${localOffset}`), { task } = await paused(f, 'download'), input = preparation(f, task);
    assert(input.request.direction === 'download');
    input.request = { ...input.request, durableOffset: localOffset, durablePrefixSha256: 'c'.repeat(64) };
    input.targetOffset = localOffset === '3' ? '3' : '5';
    input.targetPrefixSha256 = localOffset === '3' ? input.request.durablePrefixSha256 : task.durablePrefixSha256;
    const prepared = await f.client.call('tasks.resumePrepare', input), query = lookup(input);
    assert.deepEqual(await f.client.call('tasks.resumeLookup', query), { kind: 'prepared', task: prepared.task, intent: prepared.intent,
      evidence: { targetOffset: input.targetOffset, targetPrefixSha256: input.targetPrefixSha256, verifiedSize: input.verifiedSize, verifiedSha256: input.verifiedSha256 } });
    const result = await f.client.call('tasks.resetCommit', commit(input, prepared.task.taskRevision));
    const lease = { ...f.actor, connectionId: input.connectionId, transferId: task.transferId, leaseEpoch: result.task.leaseEpoch };
    await f.client.call('tasks.start', lease);
    await f.client.call('tasks.checkpoint', { ...lease, durableOffset: String(Number(input.targetOffset) + 1), durablePrefixSha256: 'd'.repeat(64) });
    assert.deepEqual(await f.client.call('tasks.resumeLookup', query), { kind: 'completed', result });
    await assert.rejects(f.client.call('tasks.resumeLookup', { ...query, request: { ...input.request, durableOffset: '9' } }), { code: 'IDEMPOTENCY_CONFLICT' });
    await f.client.close();
  }
});

test('terminal lookup returns only the authenticated owner tombstone after revocation and version changes', async () => {
  const f = await fixture('terminal'), { task } = await paused(f), input = preparation(f, task), query = lookup(input);
  await f.client.call('tasks.resumePrepare', input);
  await f.client.call('acl.replace', { userId: f.actor.userId, rules: [] });
  const user = await f.client.call('users.setPassword', { userId: f.actor.userId, credential: secret() });
  const fresh = { ...query, expectedAuthVersion: user.authVersion, connectionId: randomUUID() };
  const tombstone = await f.client.call('tasks.get', { userId: f.actor.userId, expectedAuthVersion: user.authVersion, transferId: task.transferId });
  assert.equal(tombstone.state, 'FAILED');
  assert.deepEqual(await f.client.call('tasks.resumeLookup', fresh), { kind: 'terminal', task: tombstone, lease: null });
  assert.deepEqual(await f.client.call('tasks.resumeLookup', { ...fresh, request: { ...fresh.request, resumeOperationId: randomUUID(), expectedLeaseEpoch: '0' } }), { kind: 'terminal', task: tombstone, lease: null });
  await assert.rejects(f.client.call('tasks.resumeLookup', query), { code: 'AUTH_REQUIRED' });
  await assert.rejects(f.client.call('tasks.resumeLookup', { ...fresh, request: { ...fresh.request, size: '11' } }), { code: 'IDEMPOTENCY_CONFLICT' });
  await assert.rejects(f.client.call('tasks.resumeLookup', { ...fresh, request: { ...fresh.request, resumeOperationId: randomUUID(), sha256: 'c'.repeat(64) } }), { code: 'SOURCE_CHANGED' });
  const other = await f.client.call('users.create', { username: 'bob', credential: secret() });
  await assert.rejects(f.client.call('tasks.resumeLookup', { ...fresh, userId: other.userId, expectedAuthVersion: 1 }), { code: 'RESOURCE_NOT_FOUND' });
  await f.client.call('users.setEnabled', { userId: f.actor.userId, enabled: false });
  await assert.rejects(f.client.call('tasks.resumeLookup', fresh), { code: 'AUTH_REQUIRED' }); await f.client.close();
});

test('nonterminal lookup rechecks expiry, ACL, reservation, and the current download object content', async () => {
  const f = await fixture('authorization'), upload = await paused(f), download = await paused(f, 'download');
  const uploadQuery = lookup(preparation(f, upload.task)), downloadQuery = lookup(preparation(f, download.task)), db = new Database(filename(f.name));
  try {
    assert.equal((await f.client.call('tasks.resumeLookup', downloadQuery)).kind, 'absent');
    const uploadRow = db.prepare('SELECT * FROM transfers WHERE id=?').get(upload.task.transferId) as { expires_at_ms: number };
    db.prepare('UPDATE transfers SET expires_at_ms=created_at_ms WHERE id=?').run(upload.task.transferId);
    await assert.rejects(f.client.call('tasks.resumeLookup', uploadQuery), { code: 'TASK_EXPIRED' });
    db.prepare('UPDATE transfers SET expires_at_ms=? WHERE id=?').run(uploadRow.expires_at_ms, upload.task.transferId);
    db.prepare('DELETE FROM name_reservations WHERE transfer_id=?').run(upload.task.transferId);
    await assert.rejects(f.client.call('tasks.resumeLookup', uploadQuery), { code: 'RESERVATION_LOST' });
    assert(download.task.direction === 'download');
    db.prepare('UPDATE files SET object_id=? WHERE id=?').run(randomUUID(), download.task.file.fileId);
    await assert.rejects(f.client.call('tasks.resumeLookup', downloadQuery), { code: 'SOURCE_CHANGED' });
    db.prepare('UPDATE files SET object_id=? WHERE id=?').run(download.task.file.objectId, download.task.file.fileId);
    // Directly remove the grant to exercise the active read boundary before the normal invalidation callback runs.
    db.prepare('DELETE FROM acl_rules WHERE user_id=?').run(f.actor.userId);
    await assert.rejects(f.client.call('tasks.resumeLookup', downloadQuery), { code: 'RESOURCE_NOT_FOUND' });
  } finally { db.close(); await f.client.close(); }
});

test('lookup rejects corrupt stored evidence, intent bindings, and completed result shapes with DB_CORRUPT', async () => {
  const f = await fixture('corrupt'), { task } = await paused(f), input = preparation(f, task), query = lookup(input);
  const prepared = await f.client.call('tasks.resumePrepare', input), db = new Database(filename(f.name));
  try {
    const saved = db.prepare('SELECT request_fingerprint FROM transfer_resume_operations').get() as { request_fingerprint: string };
    const evidence = JSON.parse(saved.request_fingerprint) as Record<string, unknown>;
    for (const bad of ['{', JSON.stringify({ ...evidence, extra: true }), JSON.stringify({ ...evidence, targetOffset: '9007199254740992' }),
      JSON.stringify({ ...evidence, verifiedSha256: 'c'.repeat(64) }), JSON.stringify({ ...evidence, targetPrefixSha256: 'c'.repeat(64) })]) {
      db.prepare('UPDATE transfer_resume_operations SET request_fingerprint=?').run(bad);
      await assert.rejects(f.client.call('tasks.resumeLookup', query), { code: 'DB_CORRUPT' });
    }
    db.prepare('UPDATE transfer_resume_operations SET request_fingerprint=?').run(saved.request_fingerprint);
    db.prepare('UPDATE transfer_reset_intents SET target_prefix_sha256=?').run('c'.repeat(64));
    await assert.rejects(f.client.call('tasks.resumeLookup', query), { code: 'DB_CORRUPT' });
    db.prepare('UPDATE transfer_reset_intents SET target_prefix_sha256=?').run(input.targetPrefixSha256);
    const result = await f.client.call('tasks.resetCommit', commit(input, prepared.task.taskRevision));
    for (const bad of ['{', JSON.stringify({ task: null, lease: null }), JSON.stringify({ ...result, extra: true }),
      JSON.stringify({ ...result, task: { ...result.task, transferId: randomUUID() } }),
      JSON.stringify({ ...result, task: { ...result.task, durableOffset: '6' } }),
      JSON.stringify({ ...result, lease: { ...result.lease!, connectionId: randomUUID() } }),
      JSON.stringify({ ...result, task: { ...result.task, updatedAtMs: 'bad' } })]) {
      db.prepare('UPDATE transfer_resume_operations SET result_json=?').run(bad);
      await assert.rejects(f.client.call('tasks.resumeLookup', query), { code: 'DB_CORRUPT' });
      await assert.rejects(f.client.call('tasks.resetCommit', commit(input, prepared.task.taskRevision)), { code: 'DB_CORRUPT' });
    }
    db.prepare('UPDATE transfer_resume_operations SET result_json=?').run(JSON.stringify(result));
    assert.deepEqual(await f.client.call('tasks.resumeLookup', query), { kind: 'completed', result });
  } finally { db.close(); await f.client.close(); }
});

test('recoveryFail strictly compares nullable identity and revision, retains storage debt, and never accepts old terminal evidence', async () => {
  const f = await fixture('fail'), { task } = await paused(f), input = failureInput(task), db = new Database(filename(f.name));
  try {
    const before = persisted(db);
    for (const bad of [{ ...input, expectedTaskRevision: '1' }, { ...input, expectedLeaseEpoch: '0' },
      { ...input, expectedConnectionId: randomUUID() }, { ...input, expectedResetOperationId: randomUUID() }]) {
      await assert.rejects(f.client.call('tasks.recoveryFail', bad), { code: 'STALE_LEASE' });
      assert.deepEqual(persisted(db), before);
    }
    const ended = await f.client.call('tasks.recoveryFail', input);
    assert.equal(ended.state, 'FAILED'); assert.equal(ended.taskRevision, String(Number(task.taskRevision) + 1));
    assert.equal((await f.client.call('tasks.usage', { userId: f.actor.userId })).serviceCleanupBytes, '10');
    assert.equal((await f.client.call('tasks.recovery', {})).tasks[0]!.cleanupPending, true);
    await assert.rejects(f.client.call('tasks.recoveryFail', input), { code: 'STALE_LEASE' });
    const terminalBefore = persisted(db);
    assert.deepEqual(await f.client.call('tasks.recoveryFail', failureInput(ended)), ended);
    assert.deepEqual(persisted(db), terminalBefore);
  } finally { db.close(); await f.client.close(); }
});

test('recoveryFail cannot cross a reset or newer lease and rolls back all termination writes when auditing fails', async () => {
  const f = await fixture('fail-reset'), { task } = await paused(f), stale = failureInput(task), input = preparation(f, task);
  const prepared = await f.client.call('tasks.resumePrepare', input), pending = failureInput(prepared.task, input.connectionId, input.request.resumeOperationId);
  const db = new Database(filename(f.name));
  try {
    await assert.rejects(f.client.call('tasks.recoveryFail', stale), { code: 'STALE_LEASE' });
    await assert.rejects(f.client.call('tasks.recoveryFail', { ...pending, expectedResetOperationId: null }), { code: 'STALE_LEASE' });
    const before = persisted(db);
    db.exec("CREATE TRIGGER fail_recovery BEFORE INSERT ON audit_events WHEN NEW.event='TASK_TERMINATED' BEGIN SELECT RAISE(ABORT,'injected'); END");
    await assert.rejects(f.client.call('tasks.recoveryFail', pending), { code: 'AUDIT_WRITE_FAILED' });
    assert.deepEqual(persisted(db), before); db.exec('DROP TRIGGER fail_recovery');
    const committed = await f.client.call('tasks.resetCommit', commit(input, prepared.task.taskRevision));
    await assert.rejects(f.client.call('tasks.recoveryFail', pending), { code: 'STALE_LEASE' });
    assert.equal((await f.client.call('tasks.recoveryFail', failureInput(committed.task, input.connectionId))).state, 'FAILED');
  } finally { db.close(); await f.client.close(); }
});

test('recoveryFail remains available when current account authentication fails and ordinary admission is saturated', async () => {
  const f = await fixture('fail-admission', 1), { task } = await paused(f), db = new Database(filename(f.name));
  try {
    // Simulate startup facts predating an account mutation, without requiring a live authenticated connection.
    db.prepare('UPDATE users SET enabled=0,auth_version=auth_version+1 WHERE id=?').run(f.actor.userId);
    const ordinary = f.client.call('health', {}), critical = f.client.call('tasks.recoveryFail', failureInput(task));
    assert.equal(f.client.stats().ordinary, 1); assert.equal(f.client.stats().critical, 1);
    await assert.rejects(f.client.call('tasks.resumeLookup', lookup(preparation(f, task))), { code: 'DB_QUEUE_FULL' });
    await ordinary; assert.equal((await critical).state, 'FAILED');
    assert.equal(f.client.stats().ordinary, 0); assert.equal(f.client.stats().critical, 0);
  } finally { db.close(); await f.client.close(); }
});

test('internal recovery cursors survive long verification but public cursors retain TTL, scope, MAC, and worker lifetime', async () => {
  const f = await fixture('cursor'), ids = new Set<string>();
  const other = await f.client.call('users.create', { username: 'bob', credential: secret() });
  const second = { ...f, actor: { userId: other.userId, expectedAuthVersion: 1, connectionId: randomUUID() } };
  await f.client.call('acl.replace', { userId: other.userId,
    rules: [{ userId: other.userId, resourceKind: 'directory', resourceId: f.dirId, actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  for (let index = 0; index < 25; index++) ids.add((await paused(index < 13 ? f : second)).task.transferId);
  await f.client.close();
  const db = new Database(filename(f.name)), catalog = new CatalogStore(db, () => undefined), store = new TaskStore(db, catalog, () => undefined);
  const internal = store.recovery({ limit: 20 }), publicPage = store.list({ userId: f.actor.userId, expectedAuthVersion: 1, limit: 1 });
  assert(internal.nextCursor); assert(publicPage.nextCursor);
  const originalNow = Date.now;
  try {
    let future = originalNow(), cursor: string | null = internal.nextCursor;
    const seen = new Set(internal.tasks.map(record => record.task.transferId));
    Date.now = () => future;
    while (cursor !== null) {
      future += 10 * 60_000;
      const next = store.recovery({ cursor, limit: 20 });
      assert(next.tasks.length > 0 && next.tasks.length <= 20);
      for (const record of next.tasks) { assert(!seen.has(record.task.transferId)); seen.add(record.task.transferId); }
      cursor = next.nextCursor;
    }
    assert.deepEqual(seen, ids);
    assert.throws(() => store.list({ userId: f.actor.userId, expectedAuthVersion: 1, cursor: publicPage.nextCursor }), { code: 'CURSOR_EXPIRED' });
    assert.throws(() => store.list({ userId: f.actor.userId, expectedAuthVersion: 1, cursor: internal.nextCursor }), { code: 'CURSOR_INVALID' });
    assert.throws(() => store.recovery({ cursor: publicPage.nextCursor }), { code: 'CURSOR_INVALID' });
    const altered = `${internal.nextCursor[0] === 'A' ? 'B' : 'A'}${internal.nextCursor.slice(1)}`;
    assert.throws(() => store.recovery({ cursor: altered }), { code: 'CURSOR_INVALID' });
    const restarted = new TaskStore(db, catalog, () => undefined);
    assert.throws(() => restarted.recovery({ cursor: internal.nextCursor }), { code: 'CURSOR_INVALID' });
  } finally { Date.now = originalNow; db.close(); }
});
