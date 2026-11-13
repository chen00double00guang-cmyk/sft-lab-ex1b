import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import Sqlite from 'better-sqlite3';
import { adminSocketPath } from '../apps/server/src/admin/location.js';
import { MessageType, validateG2Response, type JsonObject } from '../packages/protocol/src/index.js';
import { createBandwidthFixture } from '../tests/helpers/bandwidth-fixture.js';

const f = await createBandwidthFixture({ bytes: 1048699, rates: [65536, 65536], retain: true }); await f.stopLocalService();
const configPath = join(f.directory, 'file-retirement-server.json'), socketPath = await adminSocketPath(f.serverConfig);
await fs.writeFile(configPath, JSON.stringify(f.serverConfig), { mode: 0o600 });
async function until(probe: () => boolean | Promise<boolean>, limit = 15000) {
  const end = performance.now() + limit; while (!await probe()) { assert(performance.now() < end, 'production retirement deadline exceeded'); await delay(10); }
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
    const status = await done; await fs.writeFile(join(f.directory, `${label}.log`), logs, { mode: 0o600 });
    assert.deepEqual(status, { code: 0, signal: null });
  } };
  processes.push(service); return service;
}
let cliRuns = 0;
async function cli(command: string, input?: JsonObject, expected = 0): Promise<JsonObject> {
  const path = join(f.directory, `retirement-input-${randomUUID()}.json`), args = ['dist/tools/admin.js', '--config', configPath, command];
  if (input) { await fs.writeFile(path, JSON.stringify(input), { mode: 0o600 }); args.push('--input-file', path); }
  try {
    return await new Promise<JsonObject>((resolveResult, reject) => {
      const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] }); let output = '', errors = '';
      child.stdout!.on('data', bytes => { output += bytes; }); child.stderr!.on('data', bytes => { errors += bytes; }); child.once('error', reject);
      child.once('exit', code => { try { assert.equal(code, expected); cliRuns++; resolveResult(JSON.parse(code === 0 ? output : errors)); } catch (error) { reject(error); } });
    });
  } finally { if (input) await fs.unlink(path); }
}
const sqlitePath = join(f.dataDir, 'metadata/metadata.db'), userId = f.users[0]!.userId, fileId = f.seed.file!.fileId;
const objectPath = join(f.dataDir, 'objects', f.seed.file!.objectId.slice(0, 2), f.seed.file!.objectId);
function sql<T>(action: (db: Sqlite.Database) => T): T { const db = new Sqlite(sqlitePath); try { return action(db); } finally { db.close(); } }
const charged = () => cli('users.usage', { userId });
const retire = (id = fileId, expected = 0) => cli('files.retire', { fileId: id }, expected);
const startedAt = new Date().toISOString();
try {
  const first = launch('retirement-first'); await first.ready(); assert.equal((await cli('health')).healthy, true);
  const client = await f.connect(), other = await f.connect(1), downloads = [f.download(client), f.download(other)], uploads = [await f.upload(client), await f.upload(other)];
  const handles = [...downloads.map(value => value.handle), ...uploads]; for (const handle of handles) void handle.done.catch(() => {});
  await until(() => handles.every(handle => handle.snapshot().durableOffset > 0));
  await fs.chmod(dirname(objectPath), 0o400);
  const pending = await retire(); assert.equal(pending.state, 'PENDING_CLEANUP'); assert.equal(pending.cleanupErrorCode, 'STORAGE_UNSAFE_PATH'); assert.equal(pending.releasedBytes, '0');
  await Promise.allSettled(downloads.map(value => value.handle.done)); const before = downloads.map(value => value.handle.snapshot().receivedBytes); await delay(100);
  assert.deepEqual(downloads.map(value => value.handle.snapshot().receivedBytes), before); assert.equal((await charged()).usedBytes, String(f.size));
  assert.equal(((await cli('storage.inspect')).files as { retirementPending: number }).retirementPending, 1);
  for (const peer of [client, other]) assert.equal(peer.session.snapshot().state, 'authenticated');
  assert(uploads.every(handle => handle.snapshot().phase === 'TRANSFERRING')); for (const handle of uploads) await handle.cancel();
  for (const peer of [client, other]) peer.session.disconnect(); await first.stop();
  const restart = launch('retirement-debt-restart'); await restart.ready();
  assert.equal((await charged()).usedBytes, String(f.size));
  const inspected = await cli('files.inspect'); assert((inspected.files as { file: { fileId: string }; status: string; retirement: { completedAtMs: number | null } }[])
    .some(value => value.file.fileId === fileId && value.status === 'UNAVAILABLE' && value.retirement.completedAtMs === null));
  const again = await f.connect(), channel = again.session.acquireTransferChannel();
  const denied = validateG2Response(await channel.request(MessageType.DOWNLOAD_BEGIN, { clientOperationId: randomUUID(), fileId }), 'server');
  assert.equal(denied.type, MessageType.ERROR); if (denied.type === MessageType.ERROR) assert.equal(denied.metadata.code, 'RESOURCE_NOT_FOUND');
  await fs.chmod(dirname(objectPath), 0o700); const completed = await retire(); assert.equal(completed.state, 'RETIRED'); assert.equal(completed.releasedBytes, String(f.size));
  assert.equal((await charged()).usedBytes, '0'); assert.equal((await retire()).releasedBytes, '0'); await assert.rejects(fs.stat(objectPath), { code: 'ENOENT' });
  await cli('users.setBandwidth', { userId, uploadBps: 4194304, downloadBps: 4194304 });
  const published = await (await f.upload(again, 'completion-fault.bin')).done; assert(published.file);
  const faultFileId = published.file.fileId, faultPath = join(f.dataDir, 'objects', published.file.objectId.slice(0, 2), published.file.objectId);
  await until(() => sql(db => (db.prepare('SELECT cleanup_pending AS n FROM transfers WHERE id=?').get(published.transferId) as { n: number }).n === 0));
  sql(db => db.exec("CREATE TRIGGER production_retirement_complete_failure BEFORE INSERT ON audit_events WHEN NEW.event='FILE_RETIRED' BEGIN SELECT RAISE(ABORT,'controlled completion audit failure'); END;"));
  assert.equal((await retire(faultFileId, 1)).code, 'ADMIN_MAINTENANCE_REQUIRED'); await assert.rejects(fs.stat(faultPath), { code: 'ENOENT' });
  assert.equal((await charged()).usedBytes, String(f.size)); assert.equal((await cli('health')).phase, 'MAINTENANCE');
  sql(db => db.exec('DROP TRIGGER production_retirement_complete_failure')); await restart.stop();
  const missing = launch('retirement-missing-leaf-restart'); await missing.ready();
  assert.equal((await cli('audit.status')).blocked, true);
  assert.equal((await charged()).usedBytes, String(f.size)); assert.equal(((await cli('storage.inspect')).files as { retirementPending: number }).retirementPending, 1);
  const retried = await retire(faultFileId); assert.equal(retried.state, 'RETIRED'); assert.equal(retried.releasedBytes, String(f.size));
  assert.equal((await retire(faultFileId)).releasedBytes, '0'); assert.equal((await charged()).usedBytes, '0');
  const audits = sql(db => db.prepare("SELECT event,COUNT(*) AS n FROM audit_events WHERE event IN ('FILE_RETIREMENT_REQUESTED','FILE_RETIRED') GROUP BY event ORDER BY event").all()) as { event: string; n: number }[];
  assert.deepEqual(audits, [{ event: 'FILE_RETIRED', n: 2 }, { event: 'FILE_RETIREMENT_REQUESTED', n: 2 }]);
  assert.equal((await cli('security.status')).sequence, 0); assert.equal((await cli('health')).healthy, false);
  assert.equal((await cli('audit.recover')).blocked, false); assert.equal((await cli('health')).healthy, true); await missing.stop();
  for (const value of processes) assert.throws(() => process.kill(value.child.pid!, 0), { code: 'ESRCH' });
  await assert.rejects(fs.lstat(socketPath), { code: 'ENOENT' });
  const evidence = { schemaVersion: 2, stage: 'g5b4b-production', status: 'passed', startedAt, finishedAt: new Date().toISOString(),
    observed: { cliRuns, builtServerRuns: 3, realTlsTasks: 4, affectedDownloads: 2, unrelatedUploadsPreserved: 2, dataAfterRetirement: 0,
      sessionsPreserved: true, realDirectoryFailure: true, chargedDebtSurvivedRestart: true, restartRefusesDownload: true,
      retryReleasedBytes: String(f.size), duplicateReleasedBytes: '0', completionAuditRollback: true, missingLeafDebtSurvivedRestart: true,
      missingLeafRetryReleasedOnce: true, auditFaultLatchSurvivedRestart: true, auditedExplicitRecovery: true,
      finalChargedBytes: '0', requestedAuditRows: 2, completedAuditRows: 2,
      independentSecurityReceiptSequence: 0, allProcessExitsConfirmed: true, socketRemoved: true },
    scope: 'Actual built service and CLI retirement; cross-user file drain, unrelated uploads, real deletion failure, charged-debt restart and post-unlink audit rollback with missing-leaf restart/retry. Backup window, periodic cleanup, budgets and long runtime remain separate.' };
  await fs.writeFile('.runtime/g5b4b-production-evidence.json', JSON.stringify(evidence, null, 2) + '\n', { mode: 0o600 });
  process.stdout.write(`G5B4B_PRODUCTION_EVIDENCE ${JSON.stringify(evidence)}\n`);
} finally { await fs.chmod(dirname(objectPath), 0o700).catch(() => {}); for (const value of processes) await value.stop(); await f.close(); }
