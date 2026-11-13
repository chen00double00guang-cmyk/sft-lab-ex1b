import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { after, before, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import Sqlite from 'better-sqlite3';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { WAL_STOP_BYTES, WAL_WARNING_BYTES } from '../apps/server/src/db/wal-budget.js';
import { RuntimeHealth } from '../apps/server/src/admin/health.js';
import { MaintenanceOperations } from '../apps/server/src/admin/operations.js';
import { WalSchedule, WAL_CHECKPOINT_INTERVAL_MS } from '../apps/server/src/admin/wal-schedule.js';
import type { MaintenanceClock } from '../apps/server/src/admin/maintenance-schedule.js';
import type { DbCommands } from '../apps/server/src/db/types.js';
import type { JsonObject } from '../packages/protocol/src/index.js';
import { createBandwidthFixture, fileSha256 } from './helpers/bandwidth-fixture.js';

let workerRoot: string, workerUrl: URL;
before(async () => {
  workerRoot = await fs.mkdtemp(resolve('.runtime/wal-worker-')); const path = join(workerRoot, 'database-worker.mjs');
  await build({ entryPoints: ['apps/server/src/db/worker.ts'], outfile: path, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(path);
});
after(() => fs.rm(workerRoot, { recursive: true, force: true }));

async function until(probe: () => boolean | Promise<boolean>, limit = 15000) {
  const end = performance.now() + limit; while (!await probe()) { assert(performance.now() < end, 'WAL acceptance boundary timed out'); await delay(5); }
}
// These are real committed WAL pages held by a real independent reader. The
// unrelated fixture table makes size deterministic without forging WAL bytes.
function pinWal(path: string) {
  const writer = new Sqlite(path); writer.pragma('wal_autocheckpoint=0');
  writer.exec('CREATE TABLE wal_budget_fixture(id INTEGER PRIMARY KEY,payload BLOB NOT NULL)'); writer.pragma('wal_checkpoint(TRUNCATE)');
  const reader = new Sqlite(path, { readonly: true }); reader.exec('BEGIN'); reader.prepare('SELECT COUNT(*) FROM wal_budget_fixture').get();
  const bytes = Buffer.alloc(1024 * 1024, 0x73), insert = writer.prepare('INSERT INTO wal_budget_fixture(payload) VALUES(?)');
  let held = true;
  return { writer, grow: (count: number) => writer.transaction(() => { for (let i = 0; i < count; i++) insert.run(bytes); })(),
    release: () => { if (held) { held = false; reader.exec('ROLLBACK'); reader.close(); } },
    close: () => { if (held) { held = false; reader.exec('ROLLBACK'); reader.close(); } writer.close(); } };
}

test('real 64/256 MiB WAL thresholds gate new TLS uploads and upload resume, preserve reads and require successful controlled recovery', { timeout: 30000 }, async t => {
  const f = await createBandwidthFixture({ bytes: 1048699, rates: [65536] }); t.after(() => f.close());
  const health = new RuntimeHealth(f.db, f.dataDir, f.server), operations = new MaintenanceOperations(f.db, f.server, () => health.sample());
  t.after(async () => { await operations.close(); health.close(); });
  const cli = (command: string) => operations.dispatch({ version: 1, requestId: randomUUID(), command, input: {} }, new AbortController().signal);
  const path = join(f.dataDir, 'metadata/metadata.db'), client = await f.connect(), initial = await f.upload(client);
  void initial.done.catch(() => {}); await until(() => initial.snapshot().durableOffset > 0); await initial.pause(); const paused = await initial.done;
  assert.equal(paused.state, 'PAUSED'); await until(() => f.server.stats().transfers!.activeTasks === 0);
  const pinned = pinWal(path); t.after(() => pinned.close()); pinned.grow(72);
  const warning = await f.db.call('maintenance.walStatus', {}); assert.equal(warning.warning, true); assert.equal(warning.blocked, false);
  assert(warning.bytes >= WAL_WARNING_BYTES && warning.bytes < WAL_STOP_BYTES);
  await f.server.setBandwidth(client.user.userId, { uploadBps: 4194304, downloadBps: 4194304 });
  assert.equal((await (await f.upload(client, 'warning-still-admitted.bin')).done).state, 'COMPLETED');
  await until(() => f.server.stats().transfers!.activeTasks === 0); pinned.grow(192);
  const limited = await f.db.call('maintenance.walStatus', {}); assert.equal(limited.blocked, true); assert(limited.bytes >= WAL_STOP_BYTES);
  const marker = join(f.dataDir, 'metadata/wal-pressure.json'); assert.equal((await fs.stat(marker)).mode & 0o777, 0o600);
  const usage = await f.db.call('tasks.usage', { userId: client.user.userId }), beforeCount = (pinned.writer.prepare('SELECT COUNT(*) AS n FROM transfers').get() as { n: number }).n;
  const refused = await f.upload(client); await assert.rejects(refused.done, { code: 'WAL_LIMIT' });
  assert.equal((pinned.writer.prepare('SELECT COUNT(*) AS n FROM transfers').get() as { n: number }).n, beforeCount);
  assert.deepEqual(await f.db.call('tasks.usage', { userId: client.user.userId }), usage);
  const identity = client.session.acquireTransferChannel().serverIdentity!;
  const resume = client.engine.resumeUpload(await f.openSource(), { task: paused, userId: client.user.userId, serverIdentity: identity }, { hashPool: f.hashes });
  await assert.rejects(resume.done, { code: 'WAL_LIMIT' });
  const retained = await f.db.call('tasks.get', { userId: client.user.userId, expectedAuthVersion: 1, transferId: paused.transferId });
  assert.deepEqual(retained, paused); assert.equal((pinned.writer.prepare('SELECT COUNT(*) AS n FROM transfer_reset_intents').get() as { n: number }).n, 0);
  const downloaded = f.download(client); assert.equal((await downloaded.handle.done).task.state, 'COMPLETED'); assert.equal(await fileSha256(downloaded.destinationPath), f.digest);
  assert.equal(client.session.snapshot().state, 'authenticated'); assert.equal((await health.sample()).healthy, false);
  let ticks = 0; const timer = setInterval(() => ticks++, 1), began = performance.now();
  let checkpoint: JsonObject;
  try { checkpoint = await cli('wal.checkpoint'); } finally { clearInterval(timer); }
  assert(performance.now() - began < 2000); assert(ticks > 0); assert.equal(checkpoint.blocked, true);
  const proof = checkpoint.checkpoint as { mode: string; logFrames: number; checkpointedFrames: number };
  assert.equal(proof.mode, 'PASSIVE'); assert(proof.logFrames > proof.checkpointedFrames);
  await assert.rejects(cli('wal.recover'), { code: 'WAL_RECOVERY_BUSY' }); assert.equal(operations.writes.stats().maintenance, false);
  assert.equal((await cli('wal.status')).blocked, true); pinned.release();
  const recovered = await cli('wal.recover'); assert.equal(recovered.blocked, false); assert(Number(recovered.bytes) < WAL_WARNING_BYTES);
  await assert.rejects(fs.stat(marker), { code: 'ENOENT' }); assert.equal((await health.sample()).healthy, true);
  const completed = await client.engine.resumeUpload(await f.openSource(), { task: paused, userId: client.user.userId, serverIdentity: identity }, { hashPool: f.hashes }).done;
  assert.equal(completed.state, 'COMPLETED'); assert.equal(completed.leaseEpoch, '2'); assert(completed.file);
  assert.equal(await fileSha256(join(f.dataDir, 'objects', completed.file.objectId.slice(0, 2), completed.file.objectId)), f.digest);
  t.diagnostic(`WAL_BUDGET_EVIDENCE ${JSON.stringify({ scenario: 'real-pressure', warningBytesObserved: warning.bytes, stopBytesObserved: limited.bytes,
    warningThreshold: WAL_WARNING_BYTES, stopThreshold: WAL_STOP_BYTES, realPinnedReader: true, passiveReturnedWhilePinned: true, networkLoopTicks: ticks,
    newUploadCreated: false, resumeIntentCreated: false, oldCheckpointPreserved: true, unaffectedDownloadHash: true, sessionPreserved: true,
    busyRecoveryRetainedLatch: true, controlledRecoveryClearedLatch: true, resumedEpoch: '2', independentCompletedHash: true })}`);
});

test('a durable WAL pressure latch survives Worker exit and an externally reset WAL, then explicit recovery reopens admission', { timeout: 30000 }, async t => {
  const root = await fs.mkdtemp(resolve('.runtime/wal-restart-')); t.after(() => fs.rm(root, { recursive: true, force: true }));
  const path = join(root, 'metadata/metadata.db');
  let db = new DatabaseClient(path, { workerUrl }); t.after(() => db.terminate());
  const user = await db.call('users.create', { username: 'wal-restart', credential: { algorithm: 'scrypt-v1', salt: randomBytes(16), hash: randomBytes(32) } });
  const dir = await db.call('directories.create', { parentId: null, name: 'WAL restart' });
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: dir.dirId, actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  const pinned = pinWal(path); t.after(() => pinned.close()); pinned.grow(264); assert.equal((await db.call('maintenance.walStatus', {})).blocked, true);
  const marker = join(root, 'metadata/wal-pressure.json'), before = await fs.readFile(marker);
  await db.terminate(); pinned.release(); pinned.writer.pragma('wal_checkpoint(TRUNCATE)'); assert.equal((await fs.stat(`${path}-wal`)).size, 0);
  db = new DatabaseClient(path, { workerUrl }); const status = await db.call('maintenance.walStatus', {});
  assert.equal(status.bytes, 0); assert.equal(status.blocked, true); assert.deepEqual(await fs.readFile(marker), before);
  const input = { userId: user.userId, expectedAuthVersion: 1, connectionId: randomUUID(), clientOperationId: randomUUID(), dirId: dir.dirId,
    name: 'admit-after-recovery.bin', size: '1', sha256: '1'.repeat(64), resumable: true };
  await assert.rejects(db.call('tasks.beginUpload', input), { code: 'WAL_LIMIT' });
  assert.equal((await db.call('maintenance.walCheckpoint', {})).blocked, true);
  pinned.writer.exec("CREATE TRIGGER wal_recovery_audit_failure BEFORE INSERT ON audit_events WHEN NEW.event='WAL_RECOVERY_CHECKED' BEGIN SELECT RAISE(ABORT,'controlled WAL recovery audit failure'); END;");
  await assert.rejects(db.call('maintenance.walRecover', {}), { code: 'AUDIT_WRITE_FAILED' });
  assert.equal((await db.call('maintenance.walStatus', {})).blocked, true); assert.deepEqual(await fs.readFile(marker), before);
  pinned.writer.exec('DROP TRIGGER wal_recovery_audit_failure');
  assert.equal((await db.call('maintenance.walRecover', {})).blocked, false);
  assert.equal((await db.call('maintenance.auditStatus', {})).blocked, true);
  await assert.rejects(db.call('tasks.beginUpload', input), { code: 'AUDIT_RECOVERY_REQUIRED' });
  await db.call('maintenance.auditRecover', {}); assert.equal((await db.call('tasks.beginUpload', input)).created, true);
  t.diagnostic('WAL_BUDGET_EVIDENCE {"scenario":"durable-restart","actualWorkerExit":true,"walResetToZero":true,"latchPreserved":true,"passiveCannotReopen":true,"recoveryAuditFailureKeepsLatch":true,"explicitRecoveryRequired":true,"newUploadAdmittedAfterRecovery":true}');
});

test('WAL maintenance rejects external modes, paths and thresholds before changing state', async t => {
  const f = await createBandwidthFixture(); t.after(() => f.close()); const before = await f.db.call('maintenance.walStatus', {});
  for (const command of ['maintenance.walStatus', 'maintenance.walCheckpoint', 'maintenance.walRecover'] as const) {
    for (const input of [{ mode: 'TRUNCATE' }, { path: '/tmp/elsewhere' }, { stopNewWritesBytes: 1 }]) {
      await assert.rejects(f.db.call(command, input as unknown as DbCommands[typeof command]['input']), { code: 'DB_BAD_REQUEST' });
    }
  }
  assert.deepEqual(await f.db.call('maintenance.walStatus', {}), before);
});

test('a malformed, symlinked or extra-linked WAL latch fails startup without touching its target', async t => {
  const root = await fs.mkdtemp(resolve('.runtime/wal-latch-input-')); t.after(() => fs.rm(root, { recursive: true, force: true }));
  for (const kind of ['malformed', 'symlink', 'hardlink', 'permissions'] as const) {
    const path = join(root, kind, 'metadata.db'), first = new DatabaseClient(path, { workerUrl }); await first.call('health', {}); await first.close();
    const marker = join(root, kind, 'wal-pressure.json'), target = join(root, `${kind}-target`), bytes = '{"version":1,"reason":"WAL_LIMIT"}\n';
    await fs.writeFile(target, bytes, { mode: 0o600 });
    if (kind === 'symlink') await fs.symlink(target, marker); else if (kind === 'hardlink') await fs.link(target, marker);
    else await fs.writeFile(marker, kind === 'malformed' ? '{}' : bytes, { mode: kind === 'permissions' ? 0o644 : 0o600 });
    const db = new DatabaseClient(path, { workerUrl }); try { await assert.rejects(db.call('health', {}), { code: 'WAL_STATE_UNSAFE' }); } finally { await db.terminate(); }
    assert.equal(await fs.readFile(target, 'utf8'), bytes);
  }
});

test('WAL checkpoint schedule uses sixty seconds, never overlaps and waits for admitted work on close', async t => {
  let now = 0, callback: (() => void) | undefined, cancelled = false, release!: () => void, runs = 0;
  const held = new Promise<void>(resolveHeld => { release = resolveHeld; });
  const clock: MaintenanceClock = { now: () => now, after: (ms, action) => { assert.equal(ms, 60000); callback = action; return () => { cancelled = true; }; } };
  const schedule = new WalSchedule(async () => { runs++; await held; }, undefined, clock); schedule.start();
  assert.equal(WAL_CHECKPOINT_INTERVAL_MS, 60000); assert.equal(schedule.stats().nextInMs, 60000); now = 60000; callback!();
  for (let i = 0; i < 5; i++) await Promise.resolve(); assert.equal(runs, 1); callback!(); assert.equal(runs, 1);
  let stopped = false; const stopping = schedule.close().then(() => { stopped = true; }); await Promise.resolve(); assert.equal(stopped, false);
  release(); await stopping; assert.equal(schedule.stats().nextInMs, null); assert.equal(schedule.stats().completed, 1);
  assert.equal(cancelled, false); // The only timer already fired before close.
  t.diagnostic('WAL_BUDGET_EVIDENCE {"scenario":"schedule","intervalMs":60000,"overlapRuns":0,"closeWaited":true,"clock":"controlled-monotonic-clock"}');
});
