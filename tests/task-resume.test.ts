import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { after, before, test } from 'node:test';
import { mkdir, mkdtemp, readdir, rm, stat } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import Database from 'better-sqlite3';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import type { DbCommands, TaskActor } from '../apps/server/src/db/types.js';
import type { TaskSnapshot } from '../packages/protocol/src/transfer-messages.js';
import { createErrorMetadata } from '../packages/protocol/src/messages.js';

let root: string, workerUrl: URL;
const clients = new Set<DatabaseClient>();
const hash = 'a'.repeat(64), prefix = 'b'.repeat(64);
before(async () => {
  await mkdir('.runtime', { recursive: true, mode: 0o700 });
  root = await mkdtemp(resolve('.runtime/task-resume-'));
  const worker = join(root, 'worker.mjs');
  await build({ entryPoints: ['apps/server/src/db/worker.ts'], outfile: worker, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(worker);
});
after(async () => { await Promise.all([...clients].map(client => client.terminate())); await rm(root, { recursive: true, force: true }); });
function filename(name: string): string { return join(root, name, 'metadata.db'); }
function open(name: string): DatabaseClient {
  const client = new DatabaseClient(filename(name), { workerUrl }); clients.add(client); return client;
}
async function fixture(name: string) {
  const client = open(name);
  const user = await client.call('users.create', { username: 'alice', credential: { algorithm: 'scrypt-v1', salt: randomBytes(16), hash: randomBytes(32) } });
  const actor: TaskActor = { userId: user.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
  const { dirId } = await client.call('directories.create', { parentId: null, name: 'files' });
  await client.call('acl.replace', { userId: user.userId,
    rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: dirId, actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  return { client, actor, dirId, name };
}
type Fixture = Awaited<ReturnType<typeof fixture>>;
function upload(f: Fixture, resumable?: boolean) {
  return { ...f.actor, clientOperationId: randomUUID(), dirId: f.dirId, name: randomUUID(), size: '10', sha256: hash,
    ...(resumable === undefined ? {} : { resumable }) };
}
async function begin(f: Fixture, resumable = true) {
  const input = upload(f, resumable), result = await f.client.call('tasks.beginUpload', input);
  const ready = await f.client.call('tasks.ready', { ...f.actor, transferId: result.task.transferId });
  const lease = { ...f.actor, transferId: result.task.transferId, leaseEpoch: ready.lease.leaseEpoch };
  await f.client.call('tasks.start', lease);
  return { input, task: ready.task, lease };
}
async function paused(f: Fixture) {
  const pending = await begin(f);
  await f.client.call('tasks.checkpoint', { ...pending.lease, durableOffset: '5', durablePrefixSha256: prefix });
  await f.client.call('tasks.pauseBegin', pending.lease);
  const task = await f.client.call('tasks.suspend', { ...pending.lease, state: 'PAUSED' });
  return { ...pending, task };
}
function preparation(f: Fixture, task: TaskSnapshot): DbCommands['tasks.resumePrepare']['input'] {
  const common = { resumeOperationId: randomUUID(), expectedLeaseEpoch: task.leaseEpoch, clientOperationId: task.clientOperationId,
    size: task.size, sha256: task.sha256 };
  return { ...f.actor, transferId: task.transferId, connectionId: randomUUID(),
    request: task.direction === 'upload' ? { ...common, direction: 'upload' }
      : { ...common, direction: 'download', objectId: task.file.objectId, version: task.file.version,
        durableOffset: task.durableOffset, durablePrefixSha256: task.durablePrefixSha256 },
    targetOffset: task.durableOffset, targetPrefixSha256: task.durablePrefixSha256, verifiedSize: task.size, verifiedSha256: task.sha256 };
}
function commit(input: DbCommands['tasks.resumePrepare']['input'], taskRevision: string, mode: 'online' | 'recovery' = 'online'): DbCommands['tasks.resetCommit']['input'] {
  return { userId: input.userId, expectedAuthVersion: input.expectedAuthVersion, connectionId: input.connectionId,
    transferId: input.transferId, expectedLeaseEpoch: input.request.expectedLeaseEpoch, resumeOperationId: input.request.resumeOperationId,
    taskRevision, verifiedOffset: input.targetOffset, verifiedPrefixSha256: input.targetPrefixSha256, mode };
}

test('P0 remains the default and its tasks cannot pause, suspend, or resume', async () => {
  const f = await fixture('p0'), input = upload(f);
  const task = (await f.client.call('tasks.beginUpload', input)).task;
  const ready = await f.client.call('tasks.ready', { ...f.actor, transferId: task.transferId });
  const lease = { ...f.actor, transferId: task.transferId, leaseEpoch: ready.lease.leaseEpoch };
  await f.client.call('tasks.start', lease);
  assert.equal((await f.client.call('tasks.recovery', {})).tasks[0]!.resumable, false);
  for (const command of ['tasks.pauseBegin', 'tasks.suspend'] as const) {
    await assert.rejects(command === 'tasks.pauseBegin' ? f.client.call(command, lease) : f.client.call(command, { ...lease, state: 'INTERRUPTED' }), { code: 'RESUME_DISABLED' });
  }
  await assert.rejects(f.client.call('tasks.resumePrepare', preparation(f, ready.task)), { code: 'RESUME_DISABLED' });
  await assert.rejects(f.client.call('tasks.beginUpload', { ...input, resumable: true }), { code: 'IDEMPOTENCY_CONFLICT' });
  assert.equal((await f.client.call('tasks.beginUpload', { ...input, resumable: false })).created, false);
  await f.client.close();
});

test('pause drains the current epoch, saves its last checkpoint, detaches and keeps reservations without extending its TTL', async () => {
  const f = await fixture('pause'), p = await begin(f);
  const pausing = await f.client.call('tasks.pauseBegin', p.lease);
  assert.equal(pausing.state, 'PAUSING');
  assert.deepEqual(await f.client.call('tasks.pauseBegin', p.lease), pausing);
  await f.client.call('tasks.checkpoint', { ...p.lease, durableOffset: '5', durablePrefixSha256: prefix });
  const before = await f.client.call('tasks.get', { userId: f.actor.userId, expectedAuthVersion: 1, transferId: p.task.transferId });
  const task = await f.client.call('tasks.suspend', { ...p.lease, state: 'PAUSED' });
  assert.equal(task.expiresAtMs, before.expiresAtMs); assert.equal(task.durableOffset, '5');
  assert.equal(task.leaseEpoch, p.lease.leaseEpoch);
  assert.deepEqual(await f.client.call('tasks.suspend', { ...p.lease, state: 'PAUSED' }), task);
  const record = (await f.client.call('tasks.recovery', {})).tasks[0]!;
  assert.equal(record.connectionId, null); assert.equal(record.resumable, true); assert.equal(record.resetIntent, null);
  assert.equal((await f.client.call('tasks.usage', { userId: f.actor.userId })).reservedBytes, '10');
  await assert.rejects(f.client.call('tasks.checkpoint', { ...p.lease, durableOffset: '6', durablePrefixSha256: prefix }), { code: 'STALE_LEASE' });
  await assert.rejects(f.client.call('tasks.start', p.lease), { code: 'STALE_LEASE' });
  await assert.rejects(f.client.call('tasks.beginUpload', { ...p.input, clientOperationId: randomUUID() }), { code: 'NAME_CONFLICT' });
  await f.client.close();
});

test('reset preparation persists without granting a lease, normalizes the full request and refuses competing or rebound keys', async () => {
  const f = await fixture('prepare'), p = await paused(f), input = preparation(f, p.task);
  const prepared = await f.client.call('tasks.resumePrepare', input);
  assert.equal(prepared.task.state, 'PREPARING'); assert.equal(prepared.task.leaseEpoch, '1'); assert.equal(prepared.completed, null);
  assert.equal(prepared.intent!.newLeaseEpoch, '2'); assert.equal(prepared.task.expiresAtMs, p.task.expiresAtMs);
  assert.deepEqual(await f.client.call('tasks.resumePrepare', { ...input, request: { ...input.request, resumeOperationId: input.request.resumeOperationId.toUpperCase() } }), prepared);
  await assert.rejects(f.client.call('tasks.resumePrepare', { ...input, connectionId: randomUUID() }), { code: 'STALE_LEASE' });
  await assert.rejects(f.client.call('tasks.resumePrepare', { ...input, request: { ...input.request, sha256: 'c'.repeat(64) } }), { code: 'IDEMPOTENCY_CONFLICT' });
  await assert.rejects(f.client.call('tasks.resumePrepare', { ...input, request: { ...input.request, resumeOperationId: randomUUID() } }), { code: 'RESUME_IN_PROGRESS' });
  await assert.rejects(f.client.call('tasks.ready', { ...f.actor, transferId: p.task.transferId, connectionId: input.connectionId }), { code: 'BAD_STATE' });
  assert.equal((await f.client.call('tasks.recovery', {})).tasks[0]!.resetIntent!.taskRevision, prepared.task.taskRevision);
  await f.client.close();
  const restarted = open(f.name);
  assert.deepEqual((await restarted.call('tasks.recovery', {})).tasks[0]!.resetIntent, prepared.intent);
  assert.deepEqual(await restarted.call('tasks.resumePrepare', input), prepared);
  await restarted.close();
});

test('reset commit CAS installs exactly old epoch plus one and old operations cannot reinstall suspended or newer leases', async () => {
  const f = await fixture('commit'), p = await paused(f), input = preparation(f, p.task);
  const prepared = await f.client.call('tasks.resumePrepare', input), command = commit(input, prepared.task.taskRevision);
  for (const bad of [ { ...command, taskRevision: '1' }, { ...command, expectedLeaseEpoch: '2' },
    { ...command, connectionId: randomUUID() }, { ...command, resumeOperationId: randomUUID() } ]) {
    await assert.rejects(f.client.call('tasks.resetCommit', bad), { code: 'STALE_LEASE' });
  }
  await assert.rejects(f.client.call('tasks.resetCommit', { ...command, verifiedOffset: '6' }), { code: 'OFFSET_MISMATCH' });
  await assert.rejects(f.client.call('tasks.resetCommit', { ...command, verifiedPrefixSha256: hash }), { code: 'HASH_MISMATCH' });
  const result = await f.client.call('tasks.resetCommit', command);
  assert.equal(result.task.state, 'READY'); assert.equal(result.lease!.leaseEpoch, '2'); assert.equal(result.lease!.startOffset, '5');
  assert.deepEqual(await f.client.call('tasks.resetCommit', command), result);
  assert.deepEqual((await f.client.call('tasks.resumePrepare', input)).completed, result);
  assert.equal((await f.client.call('tasks.recovery', {})).tasks[0]!.resetIntent, null);
  await assert.rejects(f.client.call('tasks.start', p.lease), { code: 'STALE_LEASE' });
  const lease = { ...f.actor, connectionId: input.connectionId, transferId: p.task.transferId, leaseEpoch: '2' };
  await f.client.call('tasks.pauseBegin', lease);
  const suspended = await f.client.call('tasks.suspend', { ...lease, state: 'PAUSED' });
  await assert.rejects(f.client.call('tasks.resetCommit', command), { code: 'STALE_LEASE' });
  await assert.rejects(f.client.call('tasks.resumePrepare', input), { code: 'STALE_LEASE' });
  const next = preparation(f, suspended), nextPrepared = await f.client.call('tasks.resumePrepare', next);
  assert.equal((await f.client.call('tasks.resetCommit', commit(next, nextPrepared.task.taskRevision))).task.leaseEpoch, '3');
  await f.client.close();
});

test('recovery reset commits without granting the crashed connection a lease, including an epoch zero preparation', async () => {
  const f = await fixture('recovery'), original = await f.client.call('tasks.beginUpload', upload(f, true));
  const task = await f.client.call('tasks.suspend', { ...f.actor, transferId: original.task.transferId, leaseEpoch: '0', state: 'INTERRUPTED' });
  const input = preparation(f, task), prepared = await f.client.call('tasks.resumePrepare', input);
  await assert.rejects(f.client.call('tasks.ready', { ...f.actor, connectionId: input.connectionId, transferId: task.transferId }), { code: 'BAD_STATE' });
  await f.client.close();
  const restarted = open(f.name), command = commit(input, prepared.task.taskRevision, 'recovery');
  const reset = await restarted.call('tasks.resetCommit', command);
  assert.equal(reset.task.state, 'INTERRUPTED'); assert.equal(reset.task.leaseEpoch, '1'); assert.equal(reset.lease, null);
  assert.equal((await restarted.call('tasks.recovery', {})).tasks[0]!.connectionId, null);
  assert.deepEqual(await restarted.call('tasks.resetCommit', command), reset);
  await assert.rejects(restarted.call('tasks.resetCommit', { ...command, mode: 'online' }), { code: 'IDEMPOTENCY_CONFLICT' });
  const next = preparation(f, reset.task), second = await restarted.call('tasks.resumePrepare', next);
  assert.equal((await restarted.call('tasks.resetCommit', commit(next, second.task.taskRevision))).lease!.leaseEpoch, '2');
  await restarted.close();
});

test('download reset uses the smaller verified checkpoint and fingerprints local evidence even when the chosen target stays the same', async () => {
  const f = await fixture('download'), db = new Database(filename(f.name)), fileId = randomUUID();
  db.prepare('INSERT INTO files VALUES(?,?,?,?,?,?,?,?,?,?,?)').run(fileId, f.dirId, 'existing', 'existing', randomUUID(), '1', '10', hash, f.actor.userId, Date.now(), 'AVAILABLE');
  const original = await f.client.call('tasks.beginDownload', { ...f.actor, clientOperationId: randomUUID(), fileId, resumable: true });
  const ready = await f.client.call('tasks.ready', { ...f.actor, transferId: original.task.transferId });
  const lease = { ...f.actor, transferId: original.task.transferId, leaseEpoch: ready.lease.leaseEpoch };
  await f.client.call('tasks.start', lease);
  await f.client.call('tasks.checkpoint', { ...lease, durableOffset: '5', durablePrefixSha256: prefix });
  const task = await f.client.call('tasks.suspend', { ...lease, state: 'INTERRUPTED' });
  const initial = preparation(f, task);
  assert(initial.request.direction === 'download');
  const input = { ...initial, request: { ...initial.request, durableOffset: '8', durablePrefixSha256: 'c'.repeat(64) } };
  await assert.rejects(f.client.call('tasks.resumePrepare', { ...input, targetOffset: '8' }), { code: 'OFFSET_MISMATCH' });
  await assert.rejects(f.client.call('tasks.resumePrepare', { ...input, request: { ...input.request, objectId: randomUUID() } }), { code: 'SOURCE_CHANGED' });
  const prepared = await f.client.call('tasks.resumePrepare', input);
  await assert.rejects(f.client.call('tasks.resumePrepare', { ...input, request: { ...input.request, durableOffset: '9' } }), { code: 'IDEMPOTENCY_CONFLICT' });
  const reset = await f.client.call('tasks.resetCommit', commit(input, prepared.task.taskRevision));
  const nextLease = { ...lease, connectionId: input.connectionId, leaseEpoch: reset.task.leaseEpoch };
  const interrupted = await f.client.call('tasks.suspend', { ...nextLease, state: 'INTERRUPTED' });
  const localBehind = preparation(f, interrupted);
  assert(localBehind.request.direction === 'download');
  localBehind.request = { ...localBehind.request, durableOffset: '3', durablePrefixSha256: 'd'.repeat(64) };
  localBehind.targetOffset = '3'; localBehind.targetPrefixSha256 = 'd'.repeat(64);
  const lower = await f.client.call('tasks.resumePrepare', localBehind);
  assert.equal((await f.client.call('tasks.resetCommit', commit(localBehind, lower.task.taskRevision))).task.durableOffset, '3');
  db.close(); await f.client.close();
});

test('cancel and ACL/account revocation defeat a pending reset without releasing physical upload charges early', async () => {
  for (const kind of ['cancel', 'acl', 'account'] as const) {
    const f = await fixture(`terminal-${kind}`), p = await paused(f), input = preparation(f, p.task);
    const prepared = await f.client.call('tasks.resumePrepare', input), command = commit(input, prepared.task.taskRevision);
    if (kind === 'cancel') await f.client.call('tasks.cancel', { ...f.actor, connectionId: input.connectionId, transferId: p.task.transferId, leaseEpoch: '1' });
    else if (kind === 'acl') await f.client.call('acl.replace', { userId: f.actor.userId, rules: [] });
    else await f.client.call('users.setEnabled', { userId: f.actor.userId, enabled: false });
    await assert.rejects(f.client.call('tasks.resetCommit', command), { code: kind === 'account' ? 'AUTH_REQUIRED' : 'BAD_STATE' });
    const recovery = (await f.client.call('tasks.recovery', {})).tasks[0]!;
    assert.equal(recovery.resetIntent, null); assert.equal(recovery.cleanupPending, true);
    const usage = await f.client.call('tasks.usage', { userId: f.actor.userId });
    assert.equal(usage.reservedBytes, '0'); assert.equal(usage.serviceCleanupBytes, '10');
    await f.client.call('tasks.cleanupComplete', { transferId: p.task.transferId });
    assert.equal((await f.client.call('tasks.usage', { userId: f.actor.userId })).serviceCleanupBytes, '0');
    await f.client.close();
  }
});

test('queries, duplicate checkpoints, pause and reset preparation cannot keep expired unfinished tasks alive', async () => {
  const f = await fixture('expiry'), p = await paused(f), input = preparation(f, p.task);
  const prepared = await f.client.call('tasks.resumePrepare', input);
  const db = new Database(filename(f.name));
  db.prepare('UPDATE transfers SET expires_at_ms=created_at_ms WHERE id=?').run(p.task.transferId);
  const get = { userId: f.actor.userId, expectedAuthVersion: 1, transferId: p.task.transferId };
  await f.client.call('tasks.get', get); await f.client.call('tasks.list', { userId: f.actor.userId, expectedAuthVersion: 1 });
  await assert.rejects(f.client.call('tasks.resumePrepare', input), { code: 'TASK_EXPIRED' });
  await assert.rejects(f.client.call('tasks.resetCommit', commit(input, prepared.task.taskRevision)), { code: 'TASK_EXPIRED' });
  const expired = await f.client.call('tasks.expireUnfinished', { limit: 1 });
  assert.equal(expired.tasks[0]!.state, 'EXPIRED');
  assert.equal((await f.client.call('tasks.recovery', {})).tasks[0]!.resetIntent, null);
  assert.deepEqual(await f.client.call('tasks.expireUnfinished', {}), { tasks: [] });
  await assert.rejects(f.client.call('tasks.resumePrepare', input), { code: 'BAD_STATE' });
  db.close(); await f.client.close();
});

test('reset preparations consume active admission slots while paused reservations continue counting as unfinished tasks', async () => {
  const f = await fixture('admission'), p = await paused(f);
  for (let i = 0; i < 3; i++) await f.client.call('tasks.beginUpload', upload(f));
  const input = preparation(f, p.task);
  await f.client.call('tasks.resumePrepare', input);
  await assert.rejects(f.client.call('tasks.beginUpload', upload(f)), { code: 'TASK_LIMIT' });
  assert.equal((await f.client.call('tasks.resumePrepare', input)).task.state, 'PREPARING');
  await f.client.close();
});

test('exactly 256 unique resume operations are retained and further operations fail without allocating another intent', async () => {
  const f = await fixture('cap'), p = await paused(f);
  let task = p.task;
  for (let i = 0; i < 256; i++) {
    const input = preparation(f, task), prepared = await f.client.call('tasks.resumePrepare', input);
    const result = await f.client.call('tasks.resetCommit', commit(input, prepared.task.taskRevision));
    task = await f.client.call('tasks.suspend', { ...f.actor, connectionId: input.connectionId, transferId: task.transferId,
      leaseEpoch: result.task.leaseEpoch, state: 'INTERRUPTED' });
  }
  await assert.rejects(f.client.call('tasks.resumePrepare', preparation(f, task)), { code: 'RESUME_LIMIT' });
  const db = new Database(filename(f.name));
  assert.equal((db.prepare('SELECT COUNT(*) AS n FROM transfer_resume_operations').get() as { n: number }).n, 256);
  assert.equal((db.prepare('SELECT COUNT(*) AS n FROM transfer_reset_intents').get() as { n: number }).n, 0);
  db.close(); await f.client.close();
});

test('reset audit failures roll back intent admission and epoch/offset changes atomically', async () => {
  const f = await fixture('audit'), p = await paused(f), input = preparation(f, p.task), db = new Database(filename(f.name));
  db.exec("CREATE TRIGGER fail_reset BEFORE INSERT ON audit_events WHEN NEW.event='TASK_RESET_PREPARED' BEGIN SELECT RAISE(ABORT,'injected'); END");
  await assert.rejects(f.client.call('tasks.resumePrepare', input), { code: 'AUDIT_WRITE_FAILED' });
  assert.equal((db.prepare('SELECT COUNT(*) AS n FROM transfer_resume_operations').get() as { n: number }).n, 0);
  assert.equal((await f.client.call('tasks.recovery', {})).tasks[0]!.connectionId, null);
  db.exec('DROP TRIGGER fail_reset');
  assert.equal((await f.client.call('maintenance.auditStatus', {})).blocked, true);
  await f.client.call('maintenance.auditRecover', {});
  const prepared = await f.client.call('tasks.resumePrepare', input), command = commit(input, prepared.task.taskRevision);
  db.exec("CREATE TRIGGER fail_reset BEFORE INSERT ON audit_events WHEN NEW.event='TASK_RESET_COMMITTED' BEGIN SELECT RAISE(ABORT,'injected'); END");
  await assert.rejects(f.client.call('tasks.resetCommit', command), { code: 'AUDIT_WRITE_FAILED' });
  const recovery = (await f.client.call('tasks.recovery', {})).tasks[0]!;
  assert.equal(recovery.task.leaseEpoch, '1'); assert.equal(recovery.task.state, 'PREPARING'); assert(recovery.resetIntent);
  db.exec('DROP TRIGGER fail_reset');
  assert.equal((await f.client.call('tasks.resetCommit', command)).task.leaseEpoch, '2');
  db.close(); await f.client.close();
});

test('late runtime callbacks on the same connection cannot mutate a RESETTING task without its operation identity', async () => {
  const f = await fixture('stale-runtime'), p = await paused(f), input = { ...preparation(f, p.task), connectionId: f.actor.connectionId };
  const prepared = await f.client.call('tasks.resumePrepare', input);
  const terminate = { transferId: p.task.transferId, connectionId: f.actor.connectionId, leaseEpoch: p.task.leaseEpoch,
    state: 'FAILED' as const, error: createErrorMetadata({ code: 'CONNECTION_LOST', message: 'Connection lost.', retryable: false }) };
  await assert.rejects(f.client.call('tasks.terminate', terminate), { code: 'STALE_LEASE' });
  await assert.rejects(f.client.call('tasks.checkpoint', { ...p.lease, durableOffset: '6', durablePrefixSha256: prefix }), { code: 'STALE_LEASE' });
  await assert.rejects(f.client.call('tasks.terminate', { ...terminate, expectedResetOperationId: randomUUID() }), { code: 'STALE_LEASE' });
  assert.deepEqual((await f.client.call('tasks.recovery', {})).tasks[0]!.resetIntent, prepared.intent);
  const failed = await f.client.call('tasks.terminate', { ...terminate, expectedResetOperationId: input.request.resumeOperationId });
  assert.equal(failed.state, 'FAILED');
  assert.equal((await f.client.call('tasks.recovery', {})).tasks[0]!.resetIntent, null);
  await assert.rejects(f.client.call('tasks.resetCommit', commit(input, prepared.task.taskRevision)), { code: 'BAD_STATE' });
  await f.client.close();
});

test('v4 migrates with a verified private backup and old tasks remain non-resumable', async () => {
  const f = await fixture('v4'), p = await begin(f, false); await f.client.close();
  const db = new Database(filename(f.name));
  db.exec('DROP TABLE file_retirements; DROP INDEX file_inspection_page; DROP INDEX transfer_file_state; DROP INDEX transfer_file_cleanup; ALTER TABLE audit_events DROP COLUMN file_id; DROP INDEX transfer_credential; ALTER TABLE transfers DROP COLUMN auth_key_id; DROP TABLE user_keys; ALTER TABLE audit_events DROP COLUMN key_id; DROP TABLE transfer_reset_intents; DROP TABLE transfer_resume_operations; DROP INDEX transfer_expiry; ALTER TABLE transfers DROP COLUMN resume_enabled; PRAGMA user_version=4;');
  db.close();
  const next = open(f.name); assert.equal((await next.call('health', {})).schemaVersion, 8);
  const record = (await next.call('tasks.recovery', {})).tasks[0]!;
  assert.equal(record.task.transferId, p.task.transferId); assert.equal(record.resumable, false); assert.equal(record.resetIntent, null);
  const backups = (await readdir(join(root, f.name))).filter(file => file.includes('.pre-v5-') && file.endsWith('.bak'));
  assert.equal(backups.length, 1);
  const backup = join(root, f.name, backups[0]!);
  assert.equal((await stat(backup)).mode & 0o777, 0o600);
  const old = new Database(backup, { readonly: true });
  assert.equal(old.pragma('user_version', { simple: true }), 4); assert.equal(old.pragma('quick_check', { simple: true }), 'ok');
  old.close(); await next.close();
});
