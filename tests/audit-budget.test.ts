import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { after, before, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import Sqlite from 'better-sqlite3';
import { build } from 'esbuild';
import { AuditArchive, AUDIT_MAX_BYTES, AUDIT_ORDINARY_STOP_BYTES, AUDIT_RETENTION_MS, AUDIT_WARNING_BYTES } from '../apps/server/src/db/audit-archive.js';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import type { DbCommands } from '../apps/server/src/db/types.js';
import { MaintenanceOperations } from '../apps/server/src/admin/operations.js';
import { RuntimeHealth } from '../apps/server/src/admin/health.js';
import { SecurityReceipts } from '../apps/server/src/admin/receipts.js';
import { AuditSchedule, AUDIT_COLLECT_INTERVAL_MS } from '../apps/server/src/admin/audit-schedule.js';
import { adminRequest } from '../apps/server/src/admin/protocol.js';
import type { JsonObject } from '../packages/protocol/src/types.js';
import { effectiveActions, provableAclTightening, type AccessRule, type ResourcePath } from '../packages/domain/src/access.js';
import { createBandwidthFixture, fileSha256 } from './helpers/bandwidth-fixture.js';

let workerRoot: string, workerUrl: URL;
before(async () => {
  workerRoot = await fs.mkdtemp(resolve('.runtime/audit-budget-worker-')); const path = join(workerRoot, 'db.mjs');
  await build({ entryPoints: ['apps/server/src/db/worker.ts'], outfile: path, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(path);
});
after(() => fs.rm(workerRoot, { recursive: true, force: true }));
const secret = () => ({ algorithm: 'scrypt-v1' as const, salt: randomBytes(16), hash: randomBytes(32) });
async function until(probe: () => boolean | Promise<boolean>, limit = 10000) {
  const end = performance.now() + limit; while (!await probe()) { assert(performance.now() < end, 'audit acceptance boundary timed out'); await delay(5); }
}
function liveBytes(db: Sqlite.Database): number {
  return (db.prepare("SELECT SUM(pgsize) AS bytes FROM dbstat WHERE aggregate=TRUE AND name IN('audit_events','audit_events_time')").get() as { bytes: number }).bytes;
}
// Explicit trusted pre-existing metadata fixture, never a protocol or CLI size override.
function fill(db: Sqlite.Database, target: number, timestamp = Date.now()) {
  const ids = Array.from({ length: 5 }, () => randomUUID()), insert = db.prepare('INSERT INTO audit_events(occurred_at,event,user_id,attempt_id,connection_id,code,key_id,file_id) VALUES(?,?,?,?,?,?,?,?)');
  const batch = db.transaction((count: number) => { for (let i = 0; i < count; i++) insert.run(timestamp, 'E'.repeat(64), ...ids.slice(0, 3), 'C'.repeat(64), ...ids.slice(3)); });
  let count = 0;
  while (liveBytes(db) < target) { const size = liveBytes(db) < target - 20 * 1024 ** 2 ? 50000 : 1000;
    batch.immediate(size); count += size; assert(count <= 1000000); }
  return { bytes: liveBytes(db), rowsAdded: count };
}

test('real audit pressure gates TLS creation/resume and permission expansion while a prior download completes independently', { timeout: 60000 }, async t => {
  const f = await createBandwidthFixture({ bytes: 1048699, rates: [65536, 65536] });
  const receipts = await SecurityReceipts.forData(f.dataDir, join(f.directory, 'security'));
  const health = new RuntimeHealth(f.db, f.dataDir, f.server), ops = new MaintenanceOperations(f.db, f.server, () => health.sample(), receipts);
  t.after(async () => { try { await ops.close(); health.close(); await receipts.close(); } finally { await f.close(); } });
  const call = (command: string, input: JsonObject = {}) => ops.dispatch(adminRequest(command, input), new AbortController().signal);
  const client = await f.connect(), userId = client.user.userId, otherId = f.users[1]!.userId;
  const disabled = await f.db.call('users.create', { username: 'disabled-before-pressure', credential: secret() });
  await f.db.call('users.setEnabled', { userId: disabled.userId, enabled: false });
  const beforeRules: AccessRule[] = [{ userId: otherId, resourceKind: 'directory', resourceId: f.root.dirId, actions: ['LIST', 'READ'], effect: 'ALLOW', inherit: true }];
  await f.db.call('acl.replace', { userId: otherId, rules: beforeRules });
  const initial = await f.upload(client); void initial.done.catch(() => {}); await until(() => initial.snapshot().durableOffset > 0);
  await initial.pause(); const paused = await initial.done; await until(() => f.server.stats().transfers!.activeTasks === 0);
  const downloaded = f.download(client); await until(() => downloaded.handle.snapshot().durableOffset > 0);
  assert.notEqual(downloaded.handle.snapshot().phase, 'COMPLETED');
  const db = new Sqlite(join(f.dataDir, 'metadata/metadata.db')); t.after(() => db.close());
  const warningFixture = fill(db, AUDIT_WARNING_BYTES), warning = await f.db.call('maintenance.auditStatus', {});
  assert.equal(warning.measurement!.warning, true); assert.equal(warning.blocked, false);
  const pressureFixture = fill(db, AUDIT_ORDINARY_STOP_BYTES), pressure = await f.db.call('maintenance.auditStatus', {});
  assert.equal(pressure.blocked, true); assert.equal(pressure.measurement!.overLimit, false);
  const marker = join(f.dataDir, 'metadata/audit-pressure.json'); assert.equal((await fs.stat(marker)).mode & 0o777, 0o600);
  const beforeTasks = (db.prepare('SELECT COUNT(*) AS n FROM transfers').get() as { n: number }).n, usage = await f.db.call('tasks.usage', { userId });
  await assert.rejects((await f.upload(client)).done, { code: 'AUDIT_LIMIT' });
  assert.equal((db.prepare('SELECT COUNT(*) AS n FROM transfers').get() as { n: number }).n, beforeTasks);
  assert.deepEqual(await f.db.call('tasks.usage', { userId }), usage);
  const resume = client.engine.resumeUpload(await f.openSource(), { task: paused, userId,
    serverIdentity: client.session.acquireTransferChannel().serverIdentity! }, { hashPool: f.hashes });
  await assert.rejects(resume.done, { code: 'AUDIT_LIMIT' });
  assert.deepEqual(await f.db.call('tasks.get', { userId, expectedAuthVersion: 1, transferId: paused.transferId }), paused);
  assert.equal((db.prepare('SELECT COUNT(*) AS n FROM transfer_reset_intents').get() as { n: number }).n, 0);
  const origin = receipts.checkpoint(), other = await f.db.call('users.get', { userId: otherId });
  await assert.rejects(call('acl.replace', { userId: otherId, rules: [{ ...beforeRules[0]!, actions: ['LIST', 'READ', 'WRITE'] }] }), { code: 'AUDIT_LIMIT' });
  assert.deepEqual(await f.db.call('users.get', { userId: otherId }), other); assert.deepEqual(receipts.checkpoint(), origin);
  await assert.rejects(call('users.setEnabled', { userId: disabled.userId, enabled: true }), { code: 'AUDIT_LIMIT' });
  assert.equal((await f.db.call('users.get', { userId: disabled.userId }))!.enabled, false); assert.deepEqual(receipts.checkpoint(), origin);
  const publicKey = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }).toString();
  await assert.rejects(call('keys.register', { userId, publicKey }), { code: 'AUDIT_LIMIT' });
  await assert.rejects(call('users.setBandwidth', { userId, uploadBps: 131072, downloadBps: 131072 }), { code: 'AUDIT_LIMIT' });
  assert.equal(f.server.bandwidthSnapshot(userId)!.downloadBps, 65536); assert.equal(f.server.stats().transfers!.bandwidth!.maintenance, false);
  await call('acl.replace', { userId: otherId, rules: [] }); assert.equal(receipts.stats().pendingIntents, 0);
  await assert.rejects(call('audit.recover'), { code: 'AUDIT_RECOVERY_BUSY' }); assert.equal(ops.writes.stats().maintenance, false);
  const collected = await call('audit.collect'), exported = collected.exported as { rows: number };
  assert.equal(exported.rows, 1000); assert.equal((collected.status as { blocked: boolean }).blocked, true);
  const sample = await health.sample(); assert.equal(sample.healthy, false); assert.equal(sample.phase, 'READY');
  assert.equal((await downloaded.handle.done).task.state, 'COMPLETED'); assert.equal(await fileSha256(downloaded.destinationPath), f.digest);
  assert.equal(client.session.snapshot().state, 'authenticated'); assert.equal(f.server.stats().authentication.maintenance, false);
  t.diagnostic(`AUDIT_BUDGET_EVIDENCE ${JSON.stringify({ scenario: 'real-pressure', warningBytesObserved: warningFixture.bytes,
    ordinaryBytesObserved: pressureFixture.bytes, warningThreshold: AUDIT_WARNING_BYTES, ordinaryStop: AUDIT_ORDINARY_STOP_BYTES,
    hardLimit: AUDIT_MAX_BYTES, newTaskCreated: false, resumeIntentCreated: false, oldCheckpointPreserved: true,
    expansionRefusedBeforeReceipt: true, tighteningCompleted: true, exportedRows: exported.rows, busyRecoveryRetainsLatch: true,
    oldDownloadIndependentHash: true, originalSessionPreserved: true, scope: 'Trusted real page-size fixture; not long-running business load.' })}`);
});

test('audit INSERT failure rolls back, survives actual Worker exit and requires a successful audited explicit recovery', async t => {
  const root = await fs.mkdtemp(resolve('.runtime/audit-latch-restart-')); t.after(() => fs.rm(root, { recursive: true, force: true }));
  const path = join(root, 'metadata/metadata.db'); let db = new DatabaseClient(path, { workerUrl }); t.after(() => db.close());
  const user = await db.call('users.create', { username: 'original', credential: secret() });
  const writer = new Sqlite(path); t.after(() => writer.close());
  writer.exec("CREATE TRIGGER ordinary_audit_failure BEFORE INSERT ON audit_events WHEN NEW.event='USER_CREATED' BEGIN SELECT RAISE(ABORT,'controlled ordinary audit failure'); END");
  await assert.rejects(db.call('users.create', { username: 'rolled-back', credential: secret() }), { code: 'AUDIT_WRITE_FAILED' });
  assert.equal((await db.call('health', {})).users, 1); const marker = join(root, 'metadata/audit-pressure.json'), bytes = await fs.readFile(marker);
  await db.terminate(); writer.exec('DROP TRIGGER ordinary_audit_failure'); db = new DatabaseClient(path, { workerUrl });
  assert.equal((await db.call('maintenance.auditStatus', {})).blocked, true);
  await assert.rejects(db.call('users.create', { username: 'not-auto-reopened', credential: secret() }), { code: 'AUDIT_RECOVERY_REQUIRED' });
  assert.equal((await db.call('maintenance.auditCollect', {})).status.blocked, true); assert.deepEqual(await fs.readFile(marker), bytes);
  writer.exec("CREATE TRIGGER recovery_audit_failure BEFORE INSERT ON audit_events WHEN NEW.event='AUDIT_RECOVERY_CHECKED' BEGIN SELECT RAISE(ABORT,'controlled recovery audit failure'); END");
  await assert.rejects(db.call('maintenance.auditRecover', {}), { code: 'AUDIT_RECOVERY_REQUIRED' }); assert.deepEqual(await fs.readFile(marker), bytes);
  assert.equal((writer.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event='AUDIT_RECOVERY_CHECKED'").get() as { n: number }).n, 0);
  writer.exec('DROP TRIGGER recovery_audit_failure'); assert.equal((await db.call('maintenance.auditRecover', {})).blocked, false);
  await assert.rejects(fs.stat(marker), { code: 'ENOENT' }); assert.deepEqual(await db.call('users.get', { userId: user.userId }), user);
  await db.call('users.create', { username: 'after-recovery', credential: secret() });
  assert.equal((writer.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event='AUDIT_RECOVERY_CHECKED'").get() as { n: number }).n, 1);
  t.diagnostic('AUDIT_BUDGET_EVIDENCE {"scenario":"durable-fault","actualWorkerExit":true,"ordinaryTransactionRolledBack":true,"smallDatabaseStillLatched":true,"collectionCannotUnlock":true,"recoveryAuditFailureKeepsLatch":true,"auditedExplicitRecovery":true}');
});

test('a real new-auth audit failure preserves a prior authorized download and failed bandwidth auditing restores the old live limits', { timeout: 30000 }, async t => {
  const f = await createBandwidthFixture({ bytes: 524411, rates: [65536, 65536] }); t.after(() => f.close());
  const client = await f.connect(), downloaded = f.download(client);
  await until(() => downloaded.handle.snapshot().durableOffset > 0);
  const writer = new Sqlite(join(f.dataDir, 'metadata/metadata.db')); t.after(() => writer.close());
  writer.exec("CREATE TRIGGER new_auth_audit_failure BEFORE INSERT ON audit_events WHEN NEW.event='AUTH_CONFIRMED' BEGIN SELECT RAISE(ABORT,'controlled new auth audit failure'); END");
  await assert.rejects(f.connect(1), { code: 'AUTH_UNAVAILABLE' });
  assert.equal(f.server.stats().authentication.maintenance, false); assert.equal(client.session.snapshot().state, 'authenticated');
  writer.exec('DROP TRIGGER new_auth_audit_failure'); assert.equal((await f.db.call('maintenance.auditRecover', {})).blocked, false);
  writer.exec("CREATE TRIGGER bandwidth_audit_failure BEFORE INSERT ON audit_events WHEN NEW.event='BANDWIDTH_CHANGED' BEGIN SELECT RAISE(ABORT,'controlled bandwidth audit failure'); END");
  await assert.rejects(f.server.setBandwidth(client.user.userId, { uploadBps: 131072, downloadBps: 131072 }), { code: 'AUDIT_WRITE_FAILED' });
  assert.equal(f.server.bandwidthSnapshot(client.user.userId)!.downloadBps, 65536);
  assert.equal(f.server.stats().transfers!.bandwidth!.maintenance, false);
  assert.equal((await downloaded.handle.done).task.state, 'COMPLETED'); assert.equal(await fileSha256(downloaded.destinationPath), f.digest);
  assert.equal(client.session.snapshot().state, 'authenticated');
  t.diagnostic('AUDIT_BUDGET_EVIDENCE {"scenario":"ordinary-fault-read-isolation","newAuthenticationRefused":true,"existingAuthenticationPreserved":true,"bandwidthAuditRolledBack":true,"oldLiveRatesPreserved":true,"oldDownloadIndependentHash":true,"globalMaintenance":false}');
});

test('post-insert real page growth above 128 MiB rolls back the entire critical account transaction', { timeout: 30000 }, async t => {
  const root = await fs.mkdtemp(resolve('.runtime/audit-hard-limit-')); t.after(() => fs.rm(root, { recursive: true, force: true }));
  const path = join(root, 'metadata/metadata.db'), db = new DatabaseClient(path, { workerUrl }); t.after(() => db.close());
  const user = await db.call('users.create', { username: 'critical-budget', credential: secret() }), writer = new Sqlite(path); t.after(() => writer.close());
  const fixture = fill(writer, AUDIT_MAX_BYTES - 1024 ** 2); assert(fixture.bytes < AUDIT_MAX_BYTES);
  writer.exec(`CREATE TRIGGER grow_critical_audit AFTER INSERT ON audit_events WHEN NEW.event='USER_DISABLED' BEGIN
    INSERT INTO audit_events(occurred_at,event,user_id,attempt_id,connection_id,code,key_id,file_id)
    SELECT occurred_at,event,user_id,attempt_id,connection_id,code,key_id,file_id FROM audit_events ORDER BY id LIMIT 8000; END`);
  const beforeRows = (writer.prepare('SELECT COUNT(*) AS n FROM audit_events').get() as { n: number }).n;
  await assert.rejects(db.call('users.setEnabled', { userId: user.userId, enabled: false }), { code: 'AUDIT_LIMIT' });
  assert.deepEqual(await db.call('users.get', { userId: user.userId }), user);
  assert.equal((writer.prepare('SELECT COUNT(*) AS n FROM audit_events').get() as { n: number }).n, beforeRows);
  assert.equal(liveBytes(writer), fixture.bytes); assert.equal((await db.call('maintenance.auditStatus', {})).blocked, true);
  t.diagnostic(`AUDIT_BUDGET_EVIDENCE ${JSON.stringify({ scenario: 'post-insert-hard-budget', beforeBytes: fixture.bytes,
    hardLimit: AUDIT_MAX_BYTES, triggerExtraRows: 8000, criticalMutationAndAuditRolledBack: true, retainedRows: beforeRows })}`);
});

test('a corrupt archive starts with a durable audit gate, preserves evidence and recovers only after independent revalidation', async t => {
  const root = await fs.mkdtemp(resolve('.runtime/audit-corrupt-restart-')); t.after(() => fs.rm(root, { recursive: true, force: true }));
  const path = join(root, 'metadata/metadata.db'); let db = new DatabaseClient(path, { workerUrl }); t.after(() => db.close());
  await db.call('users.create', { username: 'archive-identity', credential: secret() }); await db.close();
  const writer = new Sqlite(path), archive = new AuditArchive(writer, path); archive.archiveBatch(); archive.close(); writer.close();
  const directory = join(root, 'metadata/audit-archives'), file = join(directory, (await fs.readdir(directory))[0]!), bytes = await fs.readFile(file), bad = Buffer.from(bytes);
  bad[bad.length - 5] = bad[bad.length - 5]! ^ 1; await fs.writeFile(file, bad);
  db = new DatabaseClient(path, { workerUrl }); assert.equal((await db.call('health', {})).integrity, 'ok');
  const status = await db.call('maintenance.auditStatus', {}); assert.equal(status.blocked, true); assert.equal(status.measurement, null);
  await assert.rejects(db.call('users.create', { username: 'must-refuse', credential: secret() }), { code: 'AUDIT_UNAVAILABLE' });
  await assert.rejects(db.call('maintenance.auditRecover', {}), { code: 'AUDIT_RECOVERY_REQUIRED' }); assert.deepEqual(await fs.readFile(file), bad);
  await fs.writeFile(file, bytes); assert.equal((await db.call('maintenance.auditRecover', {})).blocked, false);
  assert.deepEqual(await fs.readFile(file), bytes); assert.equal((await db.call('health', {})).users, 1);
  t.diagnostic('AUDIT_BUDGET_EVIDENCE {"scenario":"archive-fault","restartGate":true,"databaseIntegrity":"ok","badEvidencePreserved":true,"repairedArchiveRevalidated":true,"explicitRecoveryRequired":true}');
});

test('seven-day audit collection uses current Worker time, bounded real old rows, and cannot silently clear an existing latch', async t => {
  const root = await fs.mkdtemp(resolve('.runtime/audit-real-old-')); t.after(() => fs.rm(root, { recursive: true, force: true }));
  const path = join(root, 'metadata/metadata.db'), db = new DatabaseClient(path, { workerUrl }); t.after(() => db.close());
  await db.call('users.create', { username: 'live-retention', credential: secret() }); const writer = new Sqlite(path); t.after(() => writer.close());
  const insert = writer.prepare("INSERT INTO audit_events(occurred_at,event,code) VALUES(?,'OLD_FIXTURE','OK')");
  writer.transaction(() => { for (let i = 0; i < 1005; i++) insert.run(Date.now() - AUDIT_RETENTION_MS - 10000); }).immediate();
  const first = await db.call('maintenance.auditCollect', {}), second = await db.call('maintenance.auditCollect', {}), third = await db.call('maintenance.auditCollect', {});
  assert.deepEqual([first.pruned.liveRows, second.pruned.liveRows, third.pruned.liveRows], [1000, 5, 0]);
  assert.equal((await db.call('health', {})).auditEvents, 1);
  t.diagnostic('AUDIT_BUDGET_EVIDENCE {"scenario":"bounded-old-collection","batches":[1000,5,0],"youngFactRetained":true,"clock":"production-worker-time-with-explicit-old-fixture"}');
});

test('strict audit maintenance rejects external paths, SQL, times and limits, and never proxies internal commands', async t => {
  const f = await createBandwidthFixture(); t.after(() => f.close()); const health = new RuntimeHealth(f.db, f.dataDir, f.server);
  const ops = new MaintenanceOperations(f.db, f.server, () => health.sample()); t.after(async () => { await ops.close(); health.close(); });
  const extras: JsonObject[] = [{ path: '/' }, { sql: 'DELETE FROM audit_events' }, { now: 0 }, { maxBytes: 1 }, { limit: 1000000 }];
  for (const command of ['audit.status', 'audit.collect', 'audit.recover']) for (const input of extras)
    await assert.rejects(ops.dispatch(adminRequest(command, input), new AbortController().signal), { code: 'ADMIN_BAD_INPUT' });
  for (const command of ['maintenance.auditStatus', 'maintenance.auditCollect', 'maintenance.auditRecover', 'maintenance.auditAdmit'] as const) {
    for (const input of extras) await assert.rejects(f.db.call(command, input as unknown as DbCommands[typeof command]['input']), { code: 'DB_BAD_REQUEST' });
    await assert.rejects(ops.dispatch(adminRequest(command), new AbortController().signal), { code: 'ADMIN_UNKNOWN_COMMAND' });
  }
  await assert.rejects(ops.dispatch(adminRequest('acl.checkReplacement'), new AbortController().signal), { code: 'ADMIN_UNKNOWN_COMMAND' });
  assert.equal((await f.db.call('maintenance.auditStatus', {})).blocked, false); assert.equal(ops.writes.stats().maintenance, false);
});

test('unsafe audit pressure markers refuse startup without deleting or overwriting their targets', async t => {
  const root = await fs.mkdtemp(resolve('.runtime/audit-marker-input-')); t.after(() => fs.rm(root, { recursive: true, force: true }));
  for (const kind of ['bad', 'symlink', 'hardlink', 'mode']) {
    const directory = join(root, kind); await fs.mkdir(directory, { mode: 0o700 }); const marker = join(directory, 'audit-pressure.json'), target = join(root, `${kind}-target`);
    const bytes = '{"version":1,"reason":"AUDIT_BLOCKED"}\n'; await fs.writeFile(target, bytes, { mode: 0o600 });
    if (kind === 'symlink') await fs.symlink(target, marker);
    else if (kind === 'hardlink') await fs.link(target, marker);
    else await fs.writeFile(marker, kind === 'bad' ? '{}' : bytes, { mode: kind === 'mode' ? 0o644 : 0o600 });
    const db = new DatabaseClient(join(directory, 'metadata.db'), { workerUrl });
    try { await assert.rejects(db.call('health', {}), { code: 'AUDIT_STATE_UNSAFE' }); } finally { await db.terminate(); }
    assert.equal(await fs.readFile(target, 'utf8'), bytes);
  }
});

test('audit collection schedule waits a fixed sixty-second interval in its declared controlled clock and never overlaps', async t => {
  let now = 0, callback: (() => void) | null = null, runs = 0, release!: () => void;
  const wait = new Promise<void>(done => { release = done; });
  const schedule = new AuditSchedule(async () => { runs++; await wait; }, undefined,
    { now: () => now, after: (_ms, action) => { callback = action; return () => { callback = null; }; } });
  schedule.start(); assert.equal(AUDIT_COLLECT_INTERVAL_MS, 60000); assert.equal(schedule.stats().nextInMs, 60000);
  now = 60000; callback!(); await until(() => runs === 1); assert.equal(schedule.stats().running, true); assert.equal(schedule.stats().nextInMs, null);
  const closing = schedule.close(); let closed = false; void closing.then(() => { closed = true; }); await delay(5); assert.equal(closed, false);
  release(); await closing; assert.equal(runs, 1); assert.equal(schedule.stats().running, false);
  t.diagnostic('AUDIT_BUDGET_EVIDENCE {"scenario":"schedule","intervalMs":60000,"overlapRuns":0,"closeWaited":true,"clock":"controlled-monotonic-clock"}');
});

test('every claimed conservative ACL tightening preserves effective deny precedence and inheritance on representative paths', () => {
  const userId = randomUUID(), root = randomUUID(), child = randomUUID(), file = randomUUID();
  const paths: ResourcePath[] = [{ kind: 'directory', id: root, ancestorDirectoryIds: [] }, { kind: 'directory', id: child, ancestorDirectoryIds: [root] },
    { kind: 'file', id: file, ancestorDirectoryIds: [child, root] }];
  const atoms: AccessRule[] = [];
  for (const resourceId of [root, child]) for (const effect of ['ALLOW', 'DENY'] as const) for (const inherit of [false, true])
    for (const action of ['LIST', 'READ', 'WRITE'] as const) atoms.push({ userId, resourceKind: 'directory', resourceId, effect, inherit, actions: [action] });
  atoms.push({ userId, resourceKind: 'file', resourceId: file, actions: ['READ'], effect: 'DENY', inherit: false });
  const policies = [[], ...atoms.map(rule => [rule]), ...atoms.map(rule => [atoms[0]!, rule])];
  let proven = 0;
  for (const previous of policies) for (const next of policies) if (provableAclTightening(previous, next)) {
    proven++; for (const path of paths) assert(effectiveActions(userId, path, next).every(action => effectiveActions(userId, path, previous).includes(action)));
  }
  assert(proven > 100);
});
