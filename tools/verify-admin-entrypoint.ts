import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { build } from 'esbuild';
import { callAdmin } from '../apps/server/src/admin/client.js';
import { adminSocketPath } from '../apps/server/src/admin/location.js';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import type { JsonObject } from '../packages/protocol/src/types.js';
import { MessageType } from '../packages/protocol/src/index.js';
import { WireConnection } from '../packages/transport/src/connection.js';
import { createBandwidthFixture, fileSha256 } from '../tests/helpers/bandwidth-fixture.js';

const f = await createBandwidthFixture({ rates: [65536], bytes: 1048699, retain: true });
await f.stopLocalService();
const configPath = join(f.directory, 'server.json'), socketPath = await adminSocketPath(f.serverConfig);
await fs.writeFile(configPath, JSON.stringify(f.serverConfig), { mode: 0o600 });
type ManagedService = { child: ReturnType<typeof spawn>; done: Promise<{ code: number | null; signal: NodeJS.Signals | null }>;
  ready(): Promise<void>; terminate(): Promise<{ code: number | null; signal: NodeJS.Signals | null }>;
  save(): Promise<void>; output(): string; exited(): boolean };
const processes: ManagedService[] = [];
function launch(entrypoint: string, label: string): ManagedService {
  const child = spawn(process.execPath, [entrypoint, '--config', configPath], { cwd: process.cwd(), stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '', exited = false;
  const done = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolveExit, reject) => {
    child.once('error', reject); child.once('exit', (code, signal) => { exited = true; resolveExit({ code, signal }); });
  });
  for (const stream of [child.stdout!, child.stderr!]) stream.on('data', bytes => { output = (output + bytes).slice(-1024 * 1024); });
  async function ready() {
    const deadline = performance.now() + 15000;
    while (!output.includes('SERVER_LISTENING') && !exited && performance.now() < deadline) await delay(10);
    assert(output.includes('SERVER_LISTENING'), `${label}: service never ready`); assert.equal(exited, false);
    assert(output.indexOf('ADMIN_READY') >= 0 && output.indexOf('ADMIN_READY') < output.indexOf('SERVER_READY'));
    assert(output.indexOf('SERVER_READY') < output.indexOf('SERVER_LISTENING'));
  }
  async function terminate() {
    if (!exited) child.kill('SIGTERM');
    const deadline = performance.now() + 23000;
    while (!exited && performance.now() < deadline) await delay(10);
    if (!exited) child.kill('SIGKILL');
    return done;
  }
  async function save() { await fs.writeFile(join(f.directory, `${label}.log`), output, { mode: 0o600 }); }
  const value = { child, done, ready, terminate, save, output: () => output, exited: () => exited };
  processes.push(value); return value;
}
async function cli(command: string) {
  return new Promise<JsonObject>((resolveResult, reject) => {
    const child = spawn(process.execPath, ['dist/tools/admin.js', '--config', configPath, command], { stdio: ['ignore', 'pipe', 'pipe'] });
    let output = '', errorOutput = '';
    child.stdout!.on('data', bytes => { output += bytes; }); child.stderr!.on('data', bytes => { errorOutput += bytes; });
    child.once('error', reject); child.once('exit', code => {
      try { assert.equal(code, 0); assert.equal(errorOutput, ''); resolveResult(JSON.parse(output)); } catch (error) { reject(error); }
    });
  });
}
async function activeTraffic() {
  const a = await f.connect(), b = await f.connect();
  const uploads = await Promise.all([f.upload(a), f.upload(b)]), downloads = [f.download(a), f.download(b)];
  const handles = [...uploads, ...downloads.map(value => value.handle)]; for (const handle of handles) void handle.done.catch(() => {});
  const deadline = performance.now() + 12000; let sample: JsonObject, observed: boolean;
  do {
    sample = await callAdmin(socketPath, 'health');
    const users = sample.users as { uploadBytes: number; downloadBytes: number }[];
    observed = (sample.tasks as { activeTasks: number }).activeTasks === 4 && users[0]!.uploadBytes > 0 && users[0]!.downloadBytes > 0
      && handles.every(handle => handle.snapshot().durableOffset > 0 && handle.snapshot().transferId !== null);
    // Download progress describes the client's disk. Verify the server's
    // acknowledged transaction as well before exercising process termination.
    if (observed) {
      const tasks = await Promise.all(handles.map(handle => a.engine.taskStatus(handle.snapshot().transferId!)));
      observed = tasks.every(task => task.state === 'TRANSFERRING' && Number(task.durableOffset) > 0 && Number(task.durableOffset) < f.size);
    }
    if (observed) break; await delay(100);
  } while (performance.now() < deadline);
  assert(observed, 'active tasks/checkpoint were not observed');
  assert.equal(sample.healthy, true);
  return { clients: [a, b], handles, sample, ids: handles.map(handle => handle.snapshot().transferId!) };
}
const respond = WireConnection.prototype.respond; let goaways = 0;
WireConnection.prototype.respond = function(frame, metadata, options) {
  if (frame.header.type === MessageType.GOAWAY) goaways++;
  return respond.call(this, frame, metadata, options);
};
async function faultBuild(kind: 'stalled' | 'rejected') {
  const path = resolve('apps/server/src/transfers/coordinator.ts'), original = await fs.readFile(path, 'utf8');
  const start = original.indexOf('  drain(): Promise<void> {'), end = original.indexOf('  close(): Promise<void> {', start);
  assert(start > 0 && end > start);
  const replacement = `  drain(): Promise<void> {
    this.closing = true; if (this.timer) clearInterval(this.timer);
    process.stdout.write('FAULT_INJECTED_DRAIN_${kind.toUpperCase()}\\n');
    this.drainPromise ??= ${kind === 'stalled' ? 'new Promise<void>(() => {})' : "Promise.reject(new Error('controlled drain rejection'))"};
    return this.drainPromise;
  }
`;
  const source = original.slice(0, start) + replacement + original.slice(end), outfile = join(f.directory, `main-${kind}.mjs`);
  await build({ entryPoints: ['apps/server/src/main.ts'], outfile, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external',
    plugins: [{ name: 'controlled-drain-fault', setup(builder) {
      builder.onLoad({ filter: /\/transfers\/coordinator\.ts$/ }, () => ({ contents: source, loader: 'ts', resolveDir: resolve('apps/server/src/transfers') }));
    } }] });
  await fs.copyFile('dist/server/database-worker.js', join(f.directory, 'database-worker.js'));
  await fs.copyFile('dist/server/hash-worker.js', join(f.directory, 'hash-worker.js'));
  return { outfile, sourceSha256: createHash('sha256').update(source).digest('hex'), replacement };
}
try {
  const normal = launch('dist/server/main.js', 'normal'); await normal.ready();
  const socket = await fs.lstat(socketPath); assert(socket.isSocket()); assert.equal(socket.mode & 0o777, 0o600);
  const initial = await cli('health'); assert.equal(initial.healthy, true);
  assert.equal((await cli('status')).healthy, true);
  await assert.rejects(callAdmin(socketPath, 'health', { secret: 'must-not-appear' }), { code: 'ADMIN_BAD_INPUT' });
  await assert.rejects(callAdmin(socketPath, 'unsupported'), { code: 'ADMIN_UNKNOWN_COMMAND' });
  const traffic = await activeTraffic(), began = performance.now(), goawayBefore = goaways;
  normal.child.kill('SIGTERM'); assert.deepEqual(await normal.terminate(), { code: 0, signal: null });
  const normalMs = performance.now() - began; assert(normalMs < 20000); assert.equal(goaways - goawayBefore, 2);
  assert(normal.output().includes('SERVER_STOPPED')); assert(!normal.output().includes('RECOVERY_REQUIRED'));
  await assert.rejects(fs.lstat(socketPath), { code: 'ENOENT' });
  for (const client of traffic.clients) assert.equal(client.session.snapshot().state, 'disconnected');
  assert.throws(() => process.kill(normal.child.pid!, 0), { code: 'ESRCH' });

  const stalledBuild = await faultBuild('stalled'), fault = launch(stalledBuild.outfile, 'stalled'); await fault.ready();
  const interrupted = await activeTraffic(), faultBegan = performance.now(), faultGoaway = goaways;
  fault.child.kill('SIGTERM'); const faultResult = await fault.terminate(), faultMs = performance.now() - faultBegan;
  assert.deepEqual(faultResult, { code: 1, signal: null }); assert(faultMs >= 19900 && faultMs < 22000);
  assert(fault.output().includes('FAULT_INJECTED_DRAIN_STALLED') && fault.output().includes('SHUTDOWN_DEADLINE') && fault.output().includes('RECOVERY_REQUIRED'));
  assert(!fault.output().includes('SERVER_STOPPED')); assert.equal(goaways - faultGoaway, 2);
  assert.throws(() => process.kill(fault.child.pid!, 0), { code: 'ESRCH' });

  const recovery = launch('dist/server/main.js', 'recovered'), recoveryBegan = performance.now(); await recovery.ready();
  const recoveryMs = performance.now() - recoveryBegan, recovered = await cli('health'); assert.equal(recovered.healthy, true);
  const observer = await f.connect(), recoveredTasks = [];
  for (const id of [...traffic.ids, ...interrupted.ids]) {
    const task = await observer.engine.taskStatus(id); assert.equal(task.state, 'INTERRUPTED');
    assert(Number(task.durableOffset) > 0 && Number(task.durableOffset) < f.size);
    recoveredTasks.push({ transferId: id, direction: task.direction, state: task.state, durableOffset: task.durableOffset });
  }
  assert.equal(await fileSha256(join(f.dataDir, 'objects', f.seed.file!.objectId.slice(0, 2), f.seed.file!.objectId)), f.digest);
  observer.session.disconnect(); assert.deepEqual(await recovery.terminate(), { code: 0, signal: null });

  const rejectedBuild = await faultBuild('rejected'), rejected = launch(rejectedBuild.outfile, 'rejected'); await rejected.ready();
  const rejectedBegan = performance.now(); rejected.child.kill('SIGTERM');
  assert.deepEqual(await rejected.terminate(), { code: 1, signal: null }); const rejectedMs = performance.now() - rejectedBegan;
  assert(rejectedMs < 20000); assert(rejected.output().includes('SHUTDOWN_FAILED') && rejected.output().includes('RECOVERY_REQUIRED'));
  assert(!rejected.output().includes('SERVER_STOPPED'));
  const final = launch('dist/server/main.js', 'final'); await final.ready(); const finalHealth = await cli('health'); assert.equal(finalHealth.healthy, true);
  assert.deepEqual(await final.terminate(), { code: 0, signal: null }); await assert.rejects(fs.lstat(socketPath), { code: 'ENOENT' });
  const db = new DatabaseClient(join(f.dataDir, 'metadata/metadata.db'), { workerUrl: pathToFileURL(resolve('dist/server/database-worker.js')) });
  let inspection;
  try { assert.equal((await db.call('health', {})).integrity, 'ok'); inspection = await db.call('maintenance.inspect', {}); }
  finally { await db.close(); }
  const evidence = { status: 'passed', recordedAt: new Date().toISOString(), productionEntrypoint: true, actualCli: true,
    startupOrder: ['recovery', 'ADMIN_READY', 'SERVER_READY', 'SERVER_LISTENING'], socketMode: '0600', health: initial,
    active: { tasks: 4, connections: 2, sample: traffic.sample }, normalStop: { durationMs: normalMs, exitCode: 0, goawayAcknowledgments: 2, socketRemoved: true },
    stalledDrain: { controlledFaultInjection: true, productionWatchdogUnchanged: true, sourceSha256: stalledBuild.sourceSha256,
      replacement: stalledBuild.replacement, durationMs: faultMs, exit: faultResult, deadlineMs: 20000, goawayAcknowledgments: 2, noFakeStopped: true },
    rejectedDrain: { controlledFaultInjection: true, sourceSha256: rejectedBuild.sourceSha256, replacement: rejectedBuild.replacement,
      durationMs: rejectedMs, exitCode: 1, noFakeStopped: true },
    recovery: { durationMs: recoveryMs, health: recovered.recovery, tasks: recoveredTasks, completedSeedBytes: f.size, completedSeedSha256: f.digest,
      databaseIntegrity: 'ok', finalInspection: inspection }, allProcessExitsConfirmed: processes.every(value => value.exited()),
    limitations: ['Drain stall/rejection use isolated esbuild-injected coordinator methods; watchdog and cleanup code remain production code.',
      'This gate covers health/start/stop/recovery; maintenance mutations, backup/restore and the two-hour run remain separate.'] };
  await fs.writeFile(join(f.directory, 'admin-evidence.json'), JSON.stringify(evidence, null, 2), { mode: 0o600 });
  process.stdout.write(`ADMIN_ENTRYPOINT_EVIDENCE ${JSON.stringify(evidence)}\n`);
} finally {
  for (const child of processes) { await child.terminate(); await child.save(); }
  WireConnection.prototype.respond = respond; await f.close();
}
