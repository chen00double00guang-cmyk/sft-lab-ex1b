import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import Sqlite from 'better-sqlite3';
import { adminSocketPath } from '../apps/server/src/admin/location.js';
import { AUDIT_ORDINARY_STOP_BYTES, AUDIT_RETENTION_MS, AUDIT_WARNING_BYTES } from '../apps/server/src/db/audit-archive.js';
import type { JsonObject } from '../packages/protocol/src/index.js';
import { createBandwidthFixture, fileSha256 } from '../tests/helpers/bandwidth-fixture.js';

const f = await createBandwidthFixture({ bytes: 1048699, rates: [65536, 65536], retain: true });
const otherId = f.users[1]!.userId, rules = [{ userId: otherId, resourceKind: 'directory' as const, resourceId: f.root.dirId,
  actions: ['LIST', 'READ'] as ('LIST' | 'READ')[], effect: 'ALLOW' as const, inherit: true }];
await f.db.call('acl.replace', { userId: otherId, rules }); await f.stopLocalService();
const configPath = join(f.directory, 'audit-server.json'), socketPath = await adminSocketPath(f.serverConfig);
await fs.writeFile(configPath, JSON.stringify(f.serverConfig), { mode: 0o600 });
const startedAt = new Date().toISOString(), path = join(f.dataDir, 'metadata/metadata.db'), marker = join(f.dataDir, 'metadata/audit-pressure.json');
async function until(probe: () => boolean | Promise<boolean>, limit = 15000) {
  const end = performance.now() + limit; while (!await probe()) { assert(performance.now() < end, 'production audit boundary timed out'); await delay(10); }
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
    await until(() => exited || logs.includes('SERVER_LISTENING')); assert(!exited, logs); assert(logs.includes('ADMIN_READY'));
  }, stop: async () => {
    if (!exited) child.kill('SIGTERM'); await until(() => exited, 23000).catch(() => { child.kill('SIGKILL'); });
    const status = await done; await fs.writeFile(join(f.directory, `${label}.log`), logs, { mode: 0o600 }); assert.deepEqual(status, { code: 0, signal: null });
  } };
  processes.push(service); return service;
}
let cliRuns = 0;
async function cli(command: string, input?: JsonObject, expected = 0): Promise<JsonObject> {
  const path = join(f.directory, `audit-input-${randomUUID()}.json`), args = ['dist/tools/admin.js', '--config', configPath, command];
  if (input) { await fs.writeFile(path, JSON.stringify(input), { mode: 0o600 }); args.push('--input-file', path); }
  try {
    return await new Promise<JsonObject>((resolveResult, reject) => {
      const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] }); let output = '', errors = '';
      child.stdout!.on('data', bytes => { output += bytes; }); child.stderr!.on('data', bytes => { errors += bytes; }); child.once('error', reject);
      child.once('exit', code => { try { assert.equal(code, expected, errors); cliRuns++; resolveResult(JSON.parse(code === 0 ? output : errors)); } catch (error) { reject(error); } });
    });
  } finally { if (input) await fs.unlink(path); }
}
const writer = new Sqlite(path);
const liveBytes = () => (writer.prepare("SELECT SUM(pgsize) AS bytes FROM dbstat WHERE aggregate=TRUE AND name IN('audit_events','audit_events_time')").get() as { bytes: number }).bytes;
function fill(target: number): number {
  const ids = Array.from({ length: 5 }, () => randomUUID()), insert = writer.prepare('INSERT INTO audit_events(occurred_at,event,user_id,attempt_id,connection_id,code,key_id,file_id) VALUES(?,?,?,?,?,?,?,?)');
  const batch = writer.transaction((count: number) => { for (let i = 0; i < count; i++) insert.run(Date.now(), 'E'.repeat(64), ...ids.slice(0, 3), 'C'.repeat(64), ...ids.slice(3)); });
  let count = 0;
  while (liveBytes() < target) { const size = liveBytes() < target - 20 * 1024 ** 2 ? 50000 : 1000; batch.immediate(size); count += size; assert(count <= 1000000); }
  return liveBytes();
}
try {
  const first = launch('audit-first'); await first.ready(); assert.equal((await cli('health')).healthy, true);
  const client = await f.connect(), uploading = await f.upload(client); void uploading.done.catch(() => {});
  await until(() => uploading.snapshot().durableOffset > 0); await uploading.pause(); const paused = await uploading.done;
  const oldDownload = f.download(client); await until(() => oldDownload.handle.snapshot().durableOffset > 0);
  assert.notEqual(oldDownload.handle.snapshot().phase, 'COMPLETED');
  writer.exec("CREATE TRIGGER production_audit_failure BEFORE INSERT ON audit_events WHEN NEW.event='QUOTA_CHANGED' BEGIN SELECT RAISE(ABORT,'controlled production audit failure'); END");
  assert.equal((await cli('users.setQuota', { userId: client.user.userId, quotaBytes: 3 * f.size }, 1)).code, 'AUDIT_WRITE_FAILED');
  const unchanged = (await cli('users.get', { userId: client.user.userId })).user as { quotaBytes: number }; assert.equal(unchanged.quotaBytes, client.user.quotaBytes);
  const fault = await cli('health'); assert.equal(fault.healthy, false); assert.equal(fault.phase, 'READY');
  assert.equal((await cli('acl.replace', { userId: otherId, rules: [{ ...rules[0]!, actions: ['LIST', 'READ', 'WRITE'] }] }, 1)).code, 'AUDIT_RECOVERY_REQUIRED');
  assert.equal((await cli('security.status')).sequence, 0);
  await cli('acl.replace', { userId: otherId, rules: [] }); assert.equal((await cli('security.status')).pendingIntents, 0);
  await assert.rejects(f.connect(1), { code: 'AUTH_UNAVAILABLE' });
  assert.equal((await oldDownload.handle.done).task.state, 'COMPLETED'); assert.equal(await fileSha256(oldDownload.destinationPath), f.digest);
  assert.equal(client.session.snapshot().state, 'authenticated'); const faultMarker = await fs.readFile(marker);
  client.session.disconnect(); await first.stop(); writer.exec('DROP TRIGGER production_audit_failure');
  const oldTimestamp = Date.now() - AUDIT_RETENTION_MS - 10000, addOld = writer.prepare("INSERT INTO audit_events(occurred_at,event,code) VALUES(?,'OLD_PRODUCTION_FIXTURE','OK')");
  writer.transaction(() => { for (let i = 0; i < 1005; i++) addOld.run(oldTimestamp); }).immediate();
  const second = launch('audit-fault-restart'); await second.ready(); const timerBegan = performance.now();
  const initial = await cli('audit.status'), initialSchedule = initial.schedule as { started: boolean; intervalMs: number; completed: number };
  assert.equal(initial.blocked, true); assert.equal(initialSchedule.started, true); assert.equal(initialSchedule.intervalMs, 60000); assert.equal(initialSchedule.completed, 0);
  assert.deepEqual(await fs.readFile(marker), faultMarker); assert.equal((await cli('directories.create', { parentId: null, name: 'cannot-auto-open' }, 1)).code, 'AUDIT_RECOVERY_REQUIRED');
  // Observe the production timer without overriding a clock or dispatching an
  // early tick. Only the declared old metadata timestamps are fixture inputs.
  await until(async () => { const status = await cli('audit.status'); if ((status.schedule as { completed: number }).completed >= 1) return true;
    await delay(2000); return false;
  }, 80000);
  const actualIntervalElapsedMs = Math.round(performance.now() - timerBegan); assert(actualIntervalElapsedMs >= 59000);
  assert.equal((writer.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event='OLD_PRODUCTION_FIXTURE'").get() as { n: number }).n, 5);
  const collected = await cli('audit.collect'); assert.equal((collected.pruned as { liveRows: number }).liveRows, 5); assert.equal((collected.status as { blocked: boolean }).blocked, true);
  writer.exec("CREATE TRIGGER production_recovery_audit_failure BEFORE INSERT ON audit_events WHEN NEW.event='AUDIT_RECOVERY_CHECKED' BEGIN SELECT RAISE(ABORT,'controlled production recovery audit failure'); END");
  assert.equal((await cli('audit.recover', undefined, 1)).code, 'AUDIT_RECOVERY_REQUIRED'); assert.deepEqual(await fs.readFile(marker), faultMarker);
  assert.equal((await cli('maintenance.status')).maintenance, false); writer.exec('DROP TRIGGER production_recovery_audit_failure');
  assert.equal((await cli('audit.recover')).blocked, false); await assert.rejects(fs.stat(marker), { code: 'ENOENT' });
  assert.equal((await cli('health')).healthy, true); const again = await f.connect();
  const pressureRead = f.download(again); await until(() => pressureRead.handle.snapshot().durableOffset > 0);
  const warningBytesObserved = fill(AUDIT_WARNING_BYTES); assert.equal(((await cli('audit.status')).measurement as { warning: boolean }).warning, true);
  const ordinaryBytesObserved = fill(AUDIT_ORDINARY_STOP_BYTES); assert.equal((await cli('audit.status')).blocked, true);
  const before = (writer.prepare('SELECT COUNT(*) AS n FROM transfers').get() as { n: number }).n;
  await assert.rejects((await f.upload(again)).done, { code: 'AUDIT_LIMIT' }); assert.equal((writer.prepare('SELECT COUNT(*) AS n FROM transfers').get() as { n: number }).n, before);
  const exportResult = await cli('audit.collect'); assert.equal((exportResult.exported as { rows: number }).rows, 1000);
  const archives = join(f.dataDir, 'metadata/audit-archives'), archiveNames = await fs.readdir(archives); assert.equal(archiveNames.length, 1);
  const archivePath = join(archives, archiveNames[0]!), bytes = await fs.readFile(archivePath), lines = bytes.toString('utf8').trimEnd().split('\n'), footer = JSON.parse(lines.pop()!) as { sha256: string };
  assert.equal(createHash('sha256').update(`${lines.join('\n')}\n`).digest('hex'), footer.sha256); assert.equal(lines.length - 1, 1000);
  assert.equal((await fs.stat(archivePath)).mode & 0o777, 0o600);
  assert.equal((await pressureRead.handle.done).task.state, 'COMPLETED'); assert.equal(await fileSha256(pressureRead.destinationPath), f.digest);
  again.session.disconnect(); const pressureMarker = await fs.readFile(marker); await second.stop();
  // Advance only explicit wide fixture facts, retaining every real business row
  // and the mixed first archive. This is not seven elapsed days of runtime.
  writer.prepare('UPDATE audit_events SET occurred_at=? WHERE event=? AND code=?').run(Date.now() - AUDIT_RETENTION_MS - 10000, 'E'.repeat(64), 'C'.repeat(64));
  const third = launch('audit-pressure-restart'); await third.ready(); assert.equal((await cli('audit.status')).blocked, true); assert.deepEqual(await fs.readFile(marker), pressureMarker);
  let rounds = 0, livePruned = 0, archivedPruned = 0;
  while (Number(((await cli('audit.status')).measurement as { totalBytes: number }).totalBytes) >= AUDIT_WARNING_BYTES) {
    const result = await cli('audit.collect'), pruned = result.pruned as { liveRows: number; archives: number };
    assert(pruned.liveRows <= 1000 && pruned.archives <= 8); livePruned += pruned.liveRows; archivedPruned += pruned.archives; rounds++; assert(rounds <= 400);
  }
  assert.equal((await cli('audit.status')).blocked, true); assert.equal((await cli('audit.recover', { now: 0 }, 1)).code, 'ADMIN_BAD_INPUT');
  assert.equal((await cli('audit.recover')).blocked, false); assert.equal((await cli('health')).healthy, true);
  const resumedClient = await f.connect(); await cli('users.setBandwidth', { userId: resumedClient.user.userId, uploadBps: 4194304, downloadBps: 4194304 });
  const completed = await resumedClient.engine.resumeUpload(await f.openSource(), { task: paused, userId: resumedClient.user.userId,
    serverIdentity: resumedClient.session.acquireTransferChannel().serverIdentity! }, { hashPool: f.hashes }).done;
  assert.equal(completed.state, 'COMPLETED'); assert.equal(completed.leaseEpoch, '2'); assert(completed.file);
  assert.equal(await fileSha256(join(f.dataDir, 'objects', completed.file.objectId.slice(0, 2), completed.file.objectId)), f.digest);
  const liveRecoveryRows = (writer.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event='AUDIT_RECOVERY_CHECKED'").get() as { n: number }).n;
  let archivedRecoveryRows = 0;
  for (const name of await fs.readdir(archives)) {
    assert(name.endsWith('.jsonl'));
    const content = await fs.readFile(join(archives, name)), records = content.toString('utf8').trimEnd().split('\n');
    const complete = JSON.parse(records.pop()!) as { kind: string; sha256: string };
    assert.equal(complete.kind, 'complete'); assert.equal(createHash('sha256').update(`${records.join('\n')}\n`).digest('hex'), complete.sha256);
    const header = JSON.parse(records.shift()!) as { kind: string; archiveId: string; records: number };
    assert.equal(header.kind, 'header'); assert.equal(`${header.archiveId}.jsonl`, name); assert.equal(header.records, records.length);
    for (const line of records) { const event = JSON.parse(line) as { kind: string; event: string }; assert.equal(event.kind, 'event');
      if (event.event === 'AUDIT_RECOVERY_CHECKED') archivedRecoveryRows++; }
  }
  assert.equal(liveRecoveryRows, 1); assert.equal(archivedRecoveryRows, 1); assert.equal(liveRecoveryRows + archivedRecoveryRows, 2);
  assert.equal((await cli('security.status')).sequence, 2); resumedClient.session.disconnect(); await third.stop();
  for (const value of processes) assert.throws(() => process.kill(value.child.pid!, 0), { code: 'ESRCH' }); await assert.rejects(fs.lstat(socketPath), { code: 'ENOENT' });
  const evidence = { schemaVersion: 1, stage: 'g5b5c3b-production', status: 'passed', startedAt, finishedAt: new Date().toISOString(),
    observed: { cliRuns, builtServerRuns: 3, realScheduledTick: true, intervalMs: 60000, actualIntervalElapsedMs, scheduledOldRowsPruned: 1000, manualOldRowsPruned: 5,
      actualInsertTriggerFault: true, ordinaryMutationRolledBack: true, faultLatchSurvivedRestart: true, failedRecoveryRetainedLatch: true,
      expansionRefusedBeforeReceipt: true, tighteningAppliedWithReceipt: true, originalAuthorizedDownloadHash: true,
      warningBytesObserved, ordinaryBytesObserved, pressureLatchSurvivedRestart: true, newTlsUploadCreated: false, exportedRows: 1000,
      independentArchiveDigest: true, pressureReadIndependentHash: true, boundedCollectionRounds: rounds, livePruned, archivedPruned,
      collectionDidNotUnlock: true, auditedExplicitRecoveries: 2, liveRecoveryRows, archivedRecoveryRows, independentRecoveryArchiveDigest: true,
      resumedTlsUploadEpoch: '2', independentCompletedHash: true,
      independentSafetyReceiptSequence: 2, allProcessExitsConfirmed: true, socketRemoved: true },
    scope: 'Actual built service/CLI, real TLS and a real sixty-second audit collector tick. Real INSERT faults and real 64/124 MiB audit pages are tested with fault/pressure latches across separate built-service restarts. Only declared fixture timestamps are aged for seven-day bounded reclamation; real business facts and the mixed archive stay. Independent archive and disk hashes are checked. This is not two-hour business load or seven elapsed days; backup/restore and final container/materials remain separate.' };
  await fs.writeFile('.runtime/g5b5c3b-production-evidence.json', JSON.stringify(evidence, null, 2) + '\n', { mode: 0o600 });
  process.stdout.write(`G5B5C3B_PRODUCTION_EVIDENCE ${JSON.stringify(evidence)}\n`);
} finally {
  for (const value of processes) await value.stop(); writer.close(); await f.close();
}
