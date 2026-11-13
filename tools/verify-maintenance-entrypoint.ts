import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import Sqlite from 'better-sqlite3';
import { adminSocketPath } from '../apps/server/src/admin/location.js';
import { SessionClient } from '../packages/client/src/session.js';
import { createClientTrust } from '../packages/security/src/tls.js';
import type { JsonObject } from '../packages/protocol/src/types.js';
import { createBandwidthFixture } from '../tests/helpers/bandwidth-fixture.js';

const f = await createBandwidthFixture({ retain: true }); await f.stopLocalService();
const configPath = join(f.directory, 'maintenance-server.json'), socketPath = await adminSocketPath(f.serverConfig);
await fs.writeFile(configPath, JSON.stringify(f.serverConfig), { mode: 0o600 });
const child = spawn(process.execPath, ['dist/server/main.js', '--config', configPath], { stdio: ['ignore', 'pipe', 'pipe'] });
let logs = '', exited = false;
for (const stream of [child.stdout!, child.stderr!]) stream.on('data', bytes => { logs = (logs + bytes).slice(-1024 * 1024); });
const done = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolveExit, reject) => {
  child.once('error', reject); child.once('exit', (code, signal) => { exited = true; resolveExit({ code, signal }); });
});
async function until(probe: () => boolean, limit = 15000) {
  const deadline = performance.now() + limit; while (!probe()) { assert(performance.now() < deadline, 'entrypoint deadline exceeded'); await delay(10); }
}
const cliExits: number[] = [];
async function cli(command: string, input?: JsonObject, expectedCode = 0): Promise<JsonObject> {
  const path = join(f.directory, `input-${randomUUID()}.json`), args = ['dist/tools/admin.js', '--config', configPath, command];
  if (input) { await fs.writeFile(path, JSON.stringify(input), { mode: 0o600 }); args.push('--input-file', path); }
  try {
    return await new Promise<JsonObject>((resolveResult, reject) => {
      const processCli = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] }); let output = '', errors = '';
      processCli.stdout!.on('data', bytes => { output += bytes; }); processCli.stderr!.on('data', bytes => { errors += bytes; });
      processCli.once('error', reject); processCli.once('exit', code => {
        try { assert.equal(code, expectedCode); cliExits.push(code!); resolveResult(JSON.parse(code === 0 ? output : errors)); } catch (error) { reject(error); }
      });
    });
  } finally { if (input) await fs.unlink(path); }
}
const session = new SessionClient(), startedAt = new Date().toISOString();
try {
  await until(() => logs.includes('SERVER_LISTENING') || exited); assert(!exited);
  assert.equal((await cli('health')).healthy, true);
  const password = randomBytes(24).toString('base64url'), created = await cli('users.create', { username: '正式CLI账号', password, quotaBytes: 1048576 });
  const user = created.user as { userId: string; quotaBytes: number }; assert(user.userId); assert.equal(user.quotaBytes, 1048576);
  await session.connect({ host: f.serverConfig.host, port: f.serverConfig.port, servername: 'localhost', trust: createClientTrust({
    ca: await fs.readFile(join(dirname(f.serverConfig.certFile), 'ca.pem')), crl: await fs.readFile(join(dirname(f.serverConfig.certFile), 'valid-crl.pem')) }) });
  await session.loginPassword('正式CLI账号', password); assert.equal(session.snapshot().user?.userId, user.userId);
  const directory = (await cli('directories.create', { parentId: null, name: '正式维护目录' })).directory as { dirId: string }; assert(directory.dirId);
  const quota = (await cli('users.setQuota', { userId: user.userId, quotaBytes: 2097152 })).user as { quotaBytes: number }; assert.equal(quota.quotaBytes, 2097152);
  await cli('users.setBandwidth', { userId: user.userId, uploadBps: 65536, downloadBps: 131072 });
  const queried = (await cli('users.get', { userId: user.userId })).user as { uploadBps: number; downloadBps: number };
  assert.equal(queried.uploadBps, 65536); assert.equal(queried.downloadBps, 131072);
  assert.equal((await cli('users.setQuota', { userId: f.users[0]!.userId, quotaBytes: f.size - 1 }, 1)).code, 'QUOTA_IN_USE');
  assert.equal((await cli('maintenance.status')).maintenance, false);
  const taskHistory = await cli('tasks.inspect'), fileInspection = await cli('files.inspect');
  assert((taskHistory.tasks as { transferId: string; state: string; cleanupPending: boolean }[])
    .some(task => task.transferId === f.seed.transferId && task.state === 'COMPLETED' && !task.cleanupPending));
  assert((fileInspection.files as { file: { fileId: string }; status: string }[])
    .some(file => file.file.fileId === f.seed.file!.fileId && file.status === 'AVAILABLE'));
  const lists = [await cli('users.list'), await cli('directories.list'), await cli('keys.list', { userId: user.userId }),
    taskHistory, fileInspection, await cli('storage.inspect'), await cli('users.usage', { userId: f.users[0]!.userId })];
  assert(!JSON.stringify([created, lists]).includes(password)); assert(!logs.includes(password));
  const sqlite = new Sqlite(join(f.dataDir, 'metadata/metadata.db'));
  let auditRows = 0;
  try {
    auditRows = (sqlite.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event IN ('USER_CREATED','DIRECTORY_CREATED','QUOTA_CHANGED','BANDWIDTH_CHANGED')").get() as { n: number }).n;
    sqlite.exec("CREATE TRIGGER production_quota_audit_failure BEFORE INSERT ON audit_events WHEN NEW.event='QUOTA_CHANGED' BEGIN SELECT RAISE(ABORT,'controlled failure'); END;");
    assert.equal((await cli('users.setQuota', { userId: user.userId, quotaBytes: 3145728 }, 1)).code, 'AUDIT_WRITE_FAILED');
    assert.equal((sqlite.prepare('SELECT quota_bytes AS n FROM users WHERE id=?').get(user.userId) as { n: number }).n, 2097152);
  } finally { sqlite.close(); }
  assert.equal(session.snapshot().state, 'authenticated');
  const maintenance = await cli('health'); assert.equal(maintenance.healthy, false); assert.equal(maintenance.phase, 'READY');
  assert.equal((maintenance.database as { integrity: string }).integrity, 'ok');
  assert.equal((maintenance.audit as { blocked: boolean }).blocked, true);
  assert.equal((await cli('directories.create', { parentId: null, name: '禁止维护后写' }, 1)).code, 'AUDIT_RECOVERY_REQUIRED');
  child.kill('SIGTERM'); await until(() => exited, 23000); assert.deepEqual(await done, { code: 0, signal: null });
  await assert.rejects(fs.lstat(socketPath), { code: 'ENOENT' }); assert.throws(() => process.kill(child.pid!, 0), { code: 'ESRCH' });
  const evidence = { schemaVersion: 2, stage: 'g5b2-production', status: 'passed', startedAt, finishedAt: new Date().toISOString(),
    observed: { realCliRuns: cliExits.length, cliExits, createdUserAuthenticatedOverTls: true, directoriesCreated: 1,
      quotaBytes: 2097152, uploadBps: queried.uploadBps, downloadBps: queried.downloadBps, auditRows,
      auditFailureRolledBack: true, maintenance: false, auditGate: true, oldSessionDisconnected: false, oldSessionPreserved: true, readIntegrity: 'ok', laterWriteRefused: true,
      passwordAbsentFromPublicResultsAndServerLogs: true, socketRemoved: true, processExitConfirmed: true },
    inspection: { cleanCompletedTaskVisible: true, availableFileVisible: true },
    scope: 'Actual built server/CLI ordinary maintenance and complete inspection. A real audit INSERT failure rolls back the ordinary mutation, durably gates later writes and preserves the already-authorized session. Unknown or security-tightening failures retain separate fail-closed checks.' };
  const path = '.runtime/g5b2-production-evidence.json'; await fs.writeFile(path, JSON.stringify(evidence, null, 2) + '\n', { mode: 0o600 });
  process.stdout.write(`G5B2_PRODUCTION_EVIDENCE ${JSON.stringify(evidence)}\n`);
} finally {
  session.disconnect(); if (!exited) { child.kill('SIGTERM'); await until(() => exited, 23000).catch(() => { child.kill('SIGKILL'); }); }
  await done; await fs.writeFile(join(f.directory, 'maintenance-production.log'), logs, { mode: 0o600 }); await f.close();
}
