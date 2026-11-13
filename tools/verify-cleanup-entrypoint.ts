import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import Sqlite from 'better-sqlite3';
import { adminSocketPath } from '../apps/server/src/admin/location.js';
import type { JsonObject } from '../packages/protocol/src/index.js';
import { ServerFiles } from '../packages/storage/src/server-files.js';
import { createBandwidthFixture, fileSha256 } from '../tests/helpers/bandwidth-fixture.js';

const f = await createBandwidthFixture({ bytes: 1048699, rates: [65536, 65536], retain: true });
const configPath = join(f.directory, 'cleanup-server.json'), socketPath = await adminSocketPath(f.serverConfig);
await fs.writeFile(configPath, JSON.stringify(f.serverConfig), { mode: 0o600 });
const sqlitePath = join(f.dataDir, 'metadata/metadata.db'), userId = f.users[0]!.userId;
const objectPath = join(f.dataDir, 'objects', f.seed.file!.objectId.slice(0, 2), f.seed.file!.objectId);
function sql<T>(action: (db: Sqlite.Database) => T): T { const db = new Sqlite(sqlitePath); try { return action(db); } finally { db.close(); } }
async function until(probe: () => boolean | Promise<boolean>, limit = 15000) {
  const end = performance.now() + limit; while (!await probe()) { assert(performance.now() < end, 'production cleanup deadline exceeded'); await delay(10); }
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
  const path = join(f.directory, `cleanup-input-${randomUUID()}.json`), args = ['dist/tools/admin.js', '--config', configPath, command];
  if (input) { await fs.writeFile(path, JSON.stringify(input), { mode: 0o600 }); args.push('--input-file', path); }
  try {
    return await new Promise<JsonObject>((resolveResult, reject) => {
      const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] }); let output = '', errors = '';
      child.stdout!.on('data', bytes => { output += bytes; }); child.stderr!.on('data', bytes => { errors += bytes; }); child.once('error', reject);
      child.once('exit', code => { try { assert.equal(code, expected); cliRuns++; resolveResult(JSON.parse(code === 0 ? output : errors)); } catch (error) { reject(error); } });
    });
  } finally { if (input) await fs.unlink(path); }
}
const startedAt = new Date().toISOString();
try {
  // Seed real BEGIN/CANCEL/physical cleanup through the trusted internal API.
  // Only retention timestamps are aged; these are not claimed as TLS traffic or seven elapsed days.
  const files = await ServerFiles.open(f.dataDir), histories: string[] = [];
  for (let i = 0; i < 12; i++) {
    const actor = { userId, expectedAuthVersion: 1, connectionId: randomUUID() };
    const result = await f.db.call('tasks.beginUpload', { ...actor, clientOperationId: randomUUID(), dirId: f.root.dirId,
      name: randomUUID(), size: String(f.size), sha256: f.digest, resumable: true });
    const transferId = result.task.transferId, staging = await files.createStaging(transferId); await files.closeOwned(staging);
    await f.db.call('tasks.cancel', { ...actor, transferId }); await files.removeStaging(transferId); await f.db.call('tasks.cleanupComplete', { transferId }); histories.push(transferId);
  }
  await f.stopLocalService(); const old = Date.now() - 8 * 86400000;
  sql(db => db.transaction(() => { const update = db.prepare('UPDATE transfers SET created_at_ms=?,updated_at_ms=?,expires_at_ms=? WHERE id=?');
    for (const id of histories) update.run(old - 1000, old, old + 7 * 86400000, id); }).immediate());
  const first = launch('cleanup-first'); await first.ready(); assert.equal((await cli('health')).healthy, true);
  const initial = await cli('cleanup.status'), schedule = initial.schedule as { started: boolean; intervalMs: number; nextInMs: number; completed: number };
  assert.equal(schedule.started, true); assert.equal(schedule.intervalMs, 600000); assert(schedule.nextInMs > 500000 && schedule.nextInMs <= 600000); assert.equal(schedule.completed, 0);
  assert.equal((await cli('cleanup.run')).historyPruned, 12); assert.equal((await cli('cleanup.run', { now: Date.now() }, 1)).code, 'ADMIN_BAD_INPUT');
  const client = await f.connect(), other = await f.connect(1);
  await cli('users.setBandwidth', { userId, uploadBps: 4194304, downloadBps: 4194304 });
  const alternate = await (await f.upload(client, 'cleanup-production-preserved.bin')).done; assert(alternate.file);
  await cli('users.setBandwidth', { userId, uploadBps: 65536, downloadBps: 65536 });
  const expiring = await f.upload(client, 'cleanup-production-expiring.bin'); void expiring.done.catch(() => {});
  await until(() => expiring.snapshot().durableOffset > 0); await expiring.pause(); const paused = await expiring.done; assert.equal(paused.state, 'PAUSED');
  await until(() => sql(db => (db.prepare('SELECT connection_id AS connection FROM transfers WHERE id=?').get(paused.transferId) as { connection: string | null }).connection === null));
  sql(db => db.prepare('UPDATE transfers SET expires_at_ms=? WHERE id=?').run(Date.now(), paused.transferId));
  const parent = await fs.stat(f.directory, { bigint: true }), destinationPath = join(f.directory, 'cleanup-preserved-download.bin');
  const download = client.engine.download(alternate.file, { destinationPath, parentIdentity: { dev: String(parent.dev), ino: String(parent.ino) } },
    { profileId: randomUUID(), serverIdentity: client.session.acquireTransferChannel().serverIdentity!, hashPool: f.hashes });
  void download.done.catch(() => {}); const upload = await f.upload(other); void upload.done.catch(() => {});
  await until(() => download.snapshot().durableOffset > 0 && upload.snapshot().durableOffset > 0);
  await fs.chmod(dirname(objectPath), 0o400); assert.equal((await cli('files.retire', { fileId: f.seed.file!.fileId })).state, 'PENDING_CLEANUP');
  const pending = await cli('cleanup.run'); assert.equal(pending.expiredTasks, 1); assert.equal(pending.cleanupAttempts, 1); assert.equal(pending.pendingFiles, 1); assert(Number(pending.examined) <= 100);
  assert.deepEqual(sql(db => db.prepare('SELECT state,cleanup_pending AS pending,storage_charge_bytes AS charge FROM transfers WHERE id=?').get(paused.transferId)), { state: 'EXPIRED', pending: 0, charge: 0 });
  await assert.rejects(fs.stat(join(f.dataDir, 'staging', `${paused.transferId}.part`)), { code: 'ENOENT' });
  assert.equal((await cli('users.usage', { userId })).usedBytes, String(2 * f.size));
  await fs.chmod(dirname(objectPath), 0o700); const retry = await cli('cleanup.run'); assert.equal(retry.retiredFiles, 1); assert.equal(retry.retiredBytes, String(f.size));
  assert.equal((await cli('cleanup.run')).retiredBytes, '0'); await assert.rejects(fs.stat(objectPath), { code: 'ENOENT' });
  for (const peer of [client, other]) { assert.equal(peer.session.snapshot().state, 'authenticated'); await cli('users.setBandwidth', { userId: peer.user.userId, uploadBps: 4194304, downloadBps: 4194304 }); }
  assert.equal((await upload.done).state, 'COMPLETED'); assert.equal((await download.done).task.state, 'COMPLETED'); assert.equal(await fileSha256(destinationPath), f.digest);
  assert.equal((await cli('users.usage', { userId })).usedBytes, String(f.size));
  const status = await cli('cleanup.status'); assert.equal((status.schedule as { completed: number }).completed, 0); assert.equal((status.collector as { running: boolean }).running, false);
  for (const peer of [client, other]) peer.session.disconnect(); await first.stop();
  const restarted = launch('cleanup-restart'); await restarted.ready(); const final = await cli('cleanup.run');
  assert.equal(final.historyPruned, 0); assert.equal(final.retiredBytes, '0'); assert.equal((await cli('health')).healthy, true);
  assert.equal((await cli('users.usage', { userId })).usedBytes, String(f.size)); assert.equal((await cli('security.status')).sequence, 0);
  assert.equal(sql(db => (db.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event='TASK_HISTORY_PRUNED'").get() as { n: number }).n), 12);
  await restarted.stop(); for (const value of processes) assert.throws(() => process.kill(value.child.pid!, 0), { code: 'ESRCH' });
  await assert.rejects(fs.lstat(socketPath), { code: 'ENOENT' });
  const evidence = { schemaVersion: 1, stage: 'g5b5b-production', status: 'passed', startedAt, finishedAt: new Date().toISOString(),
    observed: { cliRuns, builtServerRuns: 2, productionScheduleStarted: true, intervalMs: 600000, initialTickCompleted: 0, actualTenMinuteTickObserved: false,
      historyPruned: 12, historyClock: 'trusted-aged-fixtures', realTlsExpiredTask: true, expiredStagingRemovedBeforeAccounting: true,
      realDirectoryFailure: true, retirementDebtCharged: true, retryReleasedBytes: String(f.size), duplicateReleasedBytes: '0',
      unrelatedTlsCompleted: 2, independentDownloadHash: true, sessionsPreserved: true, restartNoDuplicate: true, finalChargedBytes: String(f.size),
      independentSecurityReceiptSequence: 0, allProcessExitsConfirmed: true, socketRemoved: true },
    scope: 'Actual built service and CLI: formal schedule start/status, manual bounded cleanup, aged internal history, real paused TLS upload expiry, directory-fault retirement debt/retry and unrelated bidirectional TLS completion. Deterministic schedule tests separately cover the ten-minute trigger; this short run does not claim a real ten-minute tick, seven elapsed days, backup mutual exclusion or long-runtime acceptance.' };
  await fs.writeFile('.runtime/g5b5b-production-evidence.json', JSON.stringify(evidence, null, 2) + '\n', { mode: 0o600 });
  process.stdout.write(`G5B5B_PRODUCTION_EVIDENCE ${JSON.stringify(evidence)}\n`);
} finally { await fs.chmod(dirname(objectPath), 0o700).catch(() => {}); for (const value of processes) await value.stop(); await f.close(); }
