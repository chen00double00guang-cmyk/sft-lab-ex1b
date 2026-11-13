import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import Sqlite from 'better-sqlite3';
import { adminSocketPath } from '../apps/server/src/admin/location.js';
import type { JsonObject } from '../packages/protocol/src/index.js';
import { createBandwidthFixture, fileSha256 } from '../tests/helpers/bandwidth-fixture.js';

const f = await createBandwidthFixture({ bytes: 1048699, rates: [65536], retain: true }); await f.stopLocalService();
const configPath = join(f.directory, 'wal-server.json'), socketPath = await adminSocketPath(f.serverConfig);
await fs.writeFile(configPath, JSON.stringify(f.serverConfig), { mode: 0o600 });
async function until(probe: () => boolean | Promise<boolean>, limit = 15000) {
  const end = performance.now() + limit; while (!await probe()) { assert(performance.now() < end, 'production WAL boundary timed out'); await delay(10); }
}
interface Service { child: ReturnType<typeof spawn>; ready(): Promise<void>; stop(): Promise<void> }
const processes: Service[] = [];
function launch(label: string): Service {
  const child = spawn(process.execPath, ['dist/server/main.js', '--config', configPath], { stdio: ['ignore', 'pipe', 'pipe'] });
  let logs = '', exited = false;
  for (const stream of [child.stdout!, child.stderr!]) stream.on('data', bytes => { logs = (logs + bytes).slice(-1024 * 1024); });
  const done = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolveExit, reject) => {
    child.once('error', reject); child.once('exit', (code, signal) => { exited = true; resolveExit({ code, signal }); });
  });
  const service = { child, ready: async () => {
    await until(() => exited || logs.includes('SERVER_LISTENING')); assert(!exited); assert(logs.includes('ADMIN_READY'));
  }, stop: async () => {
    if (!exited) child.kill('SIGTERM'); await until(() => exited, 23000).catch(() => { child.kill('SIGKILL'); });
    const status = await done; await fs.writeFile(join(f.directory, `${label}.log`), logs, { mode: 0o600 }); assert.deepEqual(status, { code: 0, signal: null });
  } };
  processes.push(service); return service;
}
let cliRuns = 0;
async function cli(command: string, input?: JsonObject, expected = 0): Promise<JsonObject> {
  const path = join(f.directory, `wal-input-${randomUUID()}.json`), args = ['dist/tools/admin.js', '--config', configPath, command];
  if (input) { await fs.writeFile(path, JSON.stringify(input), { mode: 0o600 }); args.push('--input-file', path); }
  try {
    return await new Promise<JsonObject>((resolveResult, reject) => {
      const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] }); let output = '', errors = '';
      child.stdout!.on('data', bytes => { output += bytes; }); child.stderr!.on('data', bytes => { errors += bytes; }); child.once('error', reject);
      child.once('exit', code => { try { assert.equal(code, expected); cliRuns++; resolveResult(JSON.parse(code === 0 ? output : errors)); } catch (error) { reject(error); } });
    });
  } finally { if (input) await fs.unlink(path); }
}
const path = join(f.dataDir, 'metadata/metadata.db'), marker = join(f.dataDir, 'metadata/wal-pressure.json');
const writer = new Sqlite(path); let reader: Sqlite.Database | undefined, pinned = false;
const startedAt = new Date().toISOString();
try {
  const first = launch('wal-first'); await first.ready(); const readyAt = performance.now();
  const status = await cli('wal.status'), schedule = status.schedule as { started: boolean; intervalMs: number; nextInMs: number; completed: number };
  assert.equal(schedule.started, true); assert.equal(schedule.intervalMs, 60000); assert(schedule.nextInMs > 50000); assert.equal(schedule.completed, 0);
  const client = await f.connect(), uploading = await f.upload(client); void uploading.done.catch(() => {});
  await until(() => uploading.snapshot().durableOffset > 0); await uploading.pause(); const paused = await uploading.done; assert.equal(paused.state, 'PAUSED');
  await cli('users.setBandwidth', { userId: client.user.userId, uploadBps: 4194304, downloadBps: 4194304 });
  writer.pragma('wal_autocheckpoint=0'); writer.exec('CREATE TABLE wal_budget_fixture(id INTEGER PRIMARY KEY,payload BLOB NOT NULL)'); writer.pragma('wal_checkpoint(TRUNCATE)');
  reader = new Sqlite(path, { readonly: true }); reader.exec('BEGIN'); reader.prepare('SELECT COUNT(*) FROM wal_budget_fixture').get(); pinned = true;
  const insert = writer.prepare('INSERT INTO wal_budget_fixture(payload) VALUES(?)'), bytes = Buffer.alloc(1024 * 1024, 0x64);
  const grow = (count: number) => writer.transaction(() => { for (let i = 0; i < count; i++) insert.run(bytes); })();
  grow(72); const warning = await cli('wal.status'); assert.equal(warning.warning, true); assert.equal(warning.blocked, false);
  grow(192); const pressure = await cli('wal.status'); assert.equal(pressure.blocked, true); assert(Number(pressure.bytes) >= 256 * 1024 ** 2);
  const before = (writer.prepare('SELECT COUNT(*) AS n FROM transfers').get() as { n: number }).n;
  await assert.rejects((await f.upload(client)).done, { code: 'WAL_LIMIT' }); assert.equal((writer.prepare('SELECT COUNT(*) AS n FROM transfers').get() as { n: number }).n, before);
  const download = f.download(client); assert.equal((await download.handle.done).task.state, 'COMPLETED'); assert.equal(await fileSha256(download.destinationPath), f.digest);
  assert.equal((await cli('health')).healthy, false); assert.equal((await cli('wal.recover', undefined, 1)).code, 'WAL_RECOVERY_BUSY');
  assert.equal((await cli('maintenance.status')).maintenance, false); assert.equal((await cli('wal.status')).blocked, true);
  // Observe the unchanged real sixty-second production timer. No clock override,
  // early tick or manual checkpoint substitutes for this observation.
  let scheduled: JsonObject = {};
  await until(async () => { scheduled = await cli('wal.status');
    if ((scheduled.schedule as { completed: number }).completed >= 1) return true; await delay(2000); return false;
  }, 80000);
  const actualIntervalElapsedMs = Math.round(performance.now() - readyAt), last = scheduled.lastCheckpoint as { blocked: boolean; checkpoint: { mode: string; logFrames: number; checkpointedFrames: number } };
  assert(actualIntervalElapsedMs >= 59000); assert.equal(last.blocked, true); assert.equal(last.checkpoint.mode, 'PASSIVE');
  assert(last.checkpoint.logFrames > last.checkpoint.checkpointedFrames); assert.equal(client.session.snapshot().state, 'authenticated');
  assert.equal((scheduled.schedule as { failures: number }).failures, 0); client.session.disconnect(); await first.stop();
  const persisted = await fs.readFile(marker); reader.exec('ROLLBACK'); reader.close(); reader = undefined; pinned = false;
  writer.pragma('wal_checkpoint(TRUNCATE)'); assert.equal((await fs.stat(`${path}-wal`)).size, 0);
  const restarted = launch('wal-restart'); await restarted.ready(); assert.equal((await cli('wal.status')).blocked, true); assert.deepEqual(await fs.readFile(marker), persisted);
  assert.equal((await cli('health')).healthy, false); assert.equal((await cli('wal.recover', { mode: 'TRUNCATE' }, 1)).code, 'ADMIN_BAD_INPUT');
  const recovered = await cli('wal.recover'); assert.equal(recovered.blocked, false); assert(Number(recovered.bytes) < 64 * 1024 ** 2);
  await assert.rejects(fs.stat(marker), { code: 'ENOENT' }); const again = await f.connect();
  const completed = await again.engine.resumeUpload(await f.openSource(), { task: paused, userId: again.user.userId,
    serverIdentity: again.session.acquireTransferChannel().serverIdentity! }, { hashPool: f.hashes }).done;
  assert.equal(completed.state, 'COMPLETED'); assert.equal(completed.leaseEpoch, '2'); assert(completed.file);
  assert.equal(await fileSha256(join(f.dataDir, 'objects', completed.file.objectId.slice(0, 2), completed.file.objectId)), f.digest);
  assert.equal((await cli('health')).healthy, true); assert.equal((await cli('security.status')).sequence, 0);
  assert.equal((writer.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event='WAL_RECOVERY_CHECKED'").get() as { n: number }).n, 1);
  again.session.disconnect(); await restarted.stop();
  for (const value of processes) assert.throws(() => process.kill(value.child.pid!, 0), { code: 'ESRCH' }); await assert.rejects(fs.lstat(socketPath), { code: 'ENOENT' });
  const evidence = { schemaVersion: 1, stage: 'g5b5c1-production', status: 'passed', startedAt, finishedAt: new Date().toISOString(),
    observed: { cliRuns, builtServerRuns: 2, intervalMs: 60000, realScheduledTick: true, actualIntervalElapsedMs, pinnedReaderDuringTick: true,
      warningBytesObserved: warning.bytes, stopBytesObserved: pressure.bytes, newTlsUploadRefused: true, newTaskCreated: false, unaffectedDownloadHash: true,
      busyRecoveryKeptLatch: true, busyRecoveryDidNotSealMaintenance: true, sessionsPreserved: true, latchSurvivedBuiltServiceRestart: true,
      walResetToZeroBeforeRestart: true, explicitRecoveryRequired: true, resumedTlsUploadEpoch: '2', independentCompletedHash: true,
      recoveryAuditRows: 1, independentSecurityReceiptSequence: 0, allProcessExitsConfirmed: true, socketRemoved: true },
    scope: 'Actual built service/CLI and real sixty-second PASSIVE tick, with real committed 64/256 MiB WAL pages and an independent pinned reader. New TLS upload is refused, unrelated download completes, busy recovery leaves the latch, built-service restart cannot clear it even after external WAL reset, and explicit recovery permits real checkpoint resume. The size fixture is explicit trusted metadata, not business payload or production load. Log/audit budgets, backup windows, two-hour runtime and final container/materials remain separate.' };
  await fs.writeFile('.runtime/g5b5c1-production-evidence.json', JSON.stringify(evidence, null, 2) + '\n', { mode: 0o600 });
  process.stdout.write(`G5B5C1_PRODUCTION_EVIDENCE ${JSON.stringify(evidence)}\n`);
} finally {
  if (pinned) reader?.exec('ROLLBACK'); reader?.close();
  for (const value of processes) await value.stop(); writer.close(); await f.close();
}
