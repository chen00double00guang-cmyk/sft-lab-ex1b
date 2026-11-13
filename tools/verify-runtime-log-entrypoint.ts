import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import net from 'node:net';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { adminSocketPath } from '../apps/server/src/admin/location.js';
import type { JsonObject } from '../packages/protocol/src/index.js';
import { createBandwidthFixture, fileSha256 } from '../tests/helpers/bandwidth-fixture.js';

const f = await createBandwidthFixture({ bytes: 1048699, rates: [4194304], retain: true });
const configPath = join(f.directory, 'runtime-log-server.json'), socketPath = await adminSocketPath(f.serverConfig);
await fs.writeFile(configPath, JSON.stringify(f.serverConfig), { mode: 0o600 });
const logsPath = join(f.dataDir, 'logs'), activePath = join(logsPath, 'server.jsonl'), startedAt = new Date().toISOString();
async function until(probe: () => boolean | Promise<boolean>, limit = 15000) {
  const end = performance.now() + limit;
  while (!await probe()) { assert(performance.now() < end, 'production runtime log deadline exceeded'); await delay(10); }
}
interface Service { child: ReturnType<typeof spawn>; output(): string; ready(): Promise<void>; stop(expected?: number): Promise<void> }
const processes: Service[] = [];
function launch(label: string): Service {
  const child = spawn(process.execPath, ['dist/server/main.js', '--config', configPath], { stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '', exited = false, expectedExit = 0;
  for (const stream of [child.stdout!, child.stderr!]) stream.on('data', bytes => { output = (output + bytes).slice(-1024 * 1024); });
  const done = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolveExit, reject) => {
    child.once('error', reject); child.once('exit', (code, signal) => { exited = true; resolveExit({ code, signal }); });
  });
  const service = { child, output: () => output, ready: async () => {
    await until(() => exited || output.includes('SERVER_LISTENING')); assert(!exited); assert(output.includes('ADMIN_READY'));
  }, stop: async (expected = expectedExit) => {
    expectedExit = expected;
    if (!exited) child.kill('SIGTERM'); await until(() => exited, 23000).catch(() => { child.kill('SIGKILL'); });
    const status = await done; await fs.writeFile(join(f.directory, `${label}.log`), output, { mode: 0o600 });
    assert.deepEqual(status, { code: expectedExit, signal: null });
  } };
  processes.push(service); return service;
}
let cliRuns = 0;
async function cli(command: string): Promise<JsonObject> {
  return new Promise<JsonObject>((resolveResult, reject) => {
    const child = spawn(process.execPath, ['dist/tools/admin.js', '--config', configPath, command], { stdio: ['ignore', 'pipe', 'pipe'] });
    let output = '', errors = '';
    child.stdout!.on('data', bytes => { output += bytes; }); child.stderr!.on('data', bytes => { errors += bytes; }); child.once('error', reject);
    child.once('exit', code => { try { assert.equal(code, 0, errors); cliRuns++; resolveResult(JSON.parse(output)); } catch (error) { reject(error); } });
  });
}
async function rows(): Promise<Record<string, unknown>[]> {
  const text = await fs.readFile(activePath, 'utf8'); assert(text.endsWith('\n'));
  return text.trimEnd().split('\n').map(line => JSON.parse(line) as Record<string, unknown>);
}
function burst(): Promise<void> {
  return Promise.all(Array.from({ length: 32 }, () => new Promise<void>(resolveClosed => {
    const socket = net.createConnection({ host: f.serverConfig.host, port: f.serverConfig.port });
    socket.setTimeout(1500); socket.once('connect', () => socket.end()); socket.on('error', () => socket.destroy());
    socket.once('timeout', () => socket.destroy()); socket.once('close', () => resolveClosed());
  }))).then(() => undefined);
}
try {
  await f.stopLocalService(); const first = launch('log-first'); await first.ready();
  const initial = await cli('health'), initialLog = initial.logging as { failed: boolean; maxFileBytes: number; fileCountLimit: number };
  assert.equal(initial.healthy, true); assert.equal(initialLog.failed, false); assert.equal(initialLog.maxFileBytes, 10485760); assert.equal(initialLog.fileCountLimit, 5);
  const client = await f.connect(), upload = await f.upload(client); const completed = await upload.done; assert.equal(completed.state, 'COMPLETED'); assert(completed.file);
  assert.equal(await fileSha256(join(f.dataDir, 'objects', completed.file.objectId.slice(0, 2), completed.file.objectId)), f.digest);
  const downloaded = f.download(client); assert.equal((await downloaded.handle.done).task.state, 'COMPLETED');
  assert.equal(await fileSha256(downloaded.destinationPath), f.digest); client.session.disconnect();
  await burst();
  let merged = 0;
  await until(async () => { const health = await cli('health'), log = health.logging as { mergedRateEvents: number; failed: boolean; droppedRecords: number; invalidRecords: number };
    assert.equal(log.failed, false); assert.equal(log.droppedRecords, 0); assert.equal(log.invalidRecords, 0); merged = log.mergedRateEvents; return merged > 0;
  });
  await first.stop(); const saved = await fs.readFile(activePath), originalRows = await rows();
  const summaries = originalRows.filter(row => row.event === 'RATE_LIMIT_SUMMARY'); assert(summaries.length > 0);
  assert.equal(summaries.reduce((sum, row) => sum + Number(row.count), 0), merged);
  assert(originalRows.some(row => row.event === 'AUTHENTICATED' && typeof row.connectionId === 'string'));
  const stoppedAt = originalRows.findIndex(row => row.event === 'SERVER_STOPPED');
  assert(stoppedAt >= 0); assert(originalRows.findLastIndex(row => row.event === 'RATE_LIMIT_SUMMARY') > stoppedAt);
  const second = launch('log-fault'); await second.ready(); const preserved = await f.connect(); assert.equal((await cli('health')).healthy, true);
  await fs.chmod(logsPath, 0o500);
  // A real TLS accept emits an ordinary log record, which encounters the real
  // changed directory mode. No replacement logger or forced health result.
  const probe = net.createConnection({ host: f.serverConfig.host, port: f.serverConfig.port }); probe.on('error', () => {});
  probe.once('connect', () => probe.end());
  await until(async () => { const health = await cli('health'); return health.healthy === false && (health.logging as { failed: boolean }).failed; });
  assert(second.output().includes('LOG_FAILED'));
  const afterFault = f.download(preserved); assert.equal((await afterFault.handle.done).task.state, 'COMPLETED');
  assert.equal(await fileSha256(afterFault.destinationPath), f.digest); assert.equal(preserved.session.snapshot().state, 'authenticated');
  preserved.session.disconnect(); await second.stop(1); assert(second.output().includes('SHUTDOWN_FAILED'));
  await fs.chmod(logsPath, 0o700); const third = launch('log-restart'); await third.ready();
  assert.equal((await cli('health')).healthy, true); assert.equal((await cli('security.status')).sequence, 0); await third.stop();
  const final = await fs.readFile(activePath); assert(final.subarray(0, saved.length).equals(saved));
  const finalRows = await rows(); assert.equal(finalRows.filter(row => row.event === 'SERVER_LISTENING').length, 3);
  assert.equal((await fs.stat(activePath)).mode & 0o777, 0o600); assert.equal((await fs.stat(logsPath)).mode & 0o777, 0o700);
  assert.equal((await fs.readdir(logsPath)).length, 1); assert(final.length < 10485760);
  for (const value of processes) assert.throws(() => process.kill(value.child.pid!, 0), { code: 'ESRCH' });
  await assert.rejects(fs.lstat(socketPath), { code: 'ENOENT' });
  const evidence = { schemaVersion: 1, stage: 'g5b5c2-production', status: 'passed', startedAt, finishedAt: new Date().toISOString(),
    observed: { cliRuns, builtServerRuns: 3, fileCountLimit: 5, maxFileBytes: 10485760, localLogBytes: final.length,
      localLogSha256: createHash('sha256').update(final).digest('hex'), linesParsed: finalRows.length,
      realAdmissionBurst: 32, mergedRateEvents: merged, exactSummaryCount: true, noQueueDrop: true,
      independentUploadHash: true, independentDownloadHash: true, normalRestartPreservedPrefix: true,
      realDirectoryPermissionFault: true, healthReportedLogFailure: true, unaffectedDownloadAfterFault: true,
      originalSessionPreserved: true, logFailureExitCode: 1, repairedRestartHealthy: true, allProcessExitsConfirmed: true,
      independentSecurityReceiptSequence: 0, socketRemoved: true },
    scope: 'Actual built service and CLI use the private local JSONL writer, real TLS upload/download and a real admission burst. Normal restart preserves log bytes; a real logs-directory mode fault becomes unhealthy, an unrelated authorized download still completes, shutdown reports failure, and repaired restart is healthy. Five-file 10 MiB rotation is verified by separate real logger writes, not by this short production run or Docker logging. Audit retention/budget, backup/restore, two-hour runtime and final container/materials remain separate.' };
  await fs.writeFile('.runtime/g5b5c2-production-evidence.json', JSON.stringify(evidence, null, 2) + '\n', { mode: 0o600 });
  process.stdout.write(`G5B5C2_PRODUCTION_EVIDENCE ${JSON.stringify(evidence)}\n`);
} finally {
  await fs.chmod(logsPath, 0o700).catch(() => {});
  for (const value of processes) await value.stop(); await f.close();
}
