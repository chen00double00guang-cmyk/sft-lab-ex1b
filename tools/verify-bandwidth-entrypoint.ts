import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { bandwidthCapacity } from '../packages/domain/src/bandwidth.js';
import { SessionClient, type AuthenticatedTransferChannel } from '../packages/client/src/session.js';
import { MessageType } from '../packages/protocol/src/index.js';
import { createBandwidthFixture, fileSha256 } from '../tests/helpers/bandwidth-fixture.js';

const f = await createBandwidthFixture({ rates: [65536], bytes: 262267, retain: true });
await f.stopLocalService();
const configPath = join(f.directory, 'server.json');
await fs.writeFile(configPath, JSON.stringify(f.serverConfig), { mode: 0o600 });
const traffic = new Map<string, { transferId: string; connectionId: string; direction: 'upload' | 'download'; bytes: number }>();
const idOf = (id: Uint8Array) => { const hex = Buffer.from(id).toString('hex'); return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`; };
function count(id: Uint8Array, connectionId: string, direction: 'upload' | 'download', bytes: number): void {
  const transferId = idOf(id), value = traffic.get(transferId) ?? { transferId, connectionId, direction, bytes: 0 };
  assert.equal(value.connectionId, connectionId); assert.equal(value.direction, direction); value.bytes += bytes; traffic.set(transferId, value);
}
const acquire = SessionClient.prototype.acquireTransferChannel, attach = SessionClient.prototype.attachTransferHandler;
SessionClient.prototype.acquireTransferChannel = function() {
  const channel = acquire.call(this);
  const event: AuthenticatedTransferChannel['event'] = async (type, metadata, options) => {
    const bytes = options.payload?.byteLength ?? 0; await channel.event(type, metadata, options);
    if (type === MessageType.DATA) count(options.transferId!, channel.connectionId, 'upload', bytes);
  };
  return Object.freeze({ ...channel, event });
};
SessionClient.prototype.attachTransferHandler = function(handler, onRequest) {
  return attach.call(this, async frame => {
    const length = frame.payload.byteLength, connectionId = this.snapshot().connectionId!;
    await handler(frame); if (frame.header.type === MessageType.DATA) count(frame.header.transferId, connectionId, 'download', length);
  }, onRequest);
};
const child = spawn(process.execPath, ['dist/server/main.js', '--config', configPath], { cwd: process.cwd(), stdio: ['ignore', 'pipe', 'pipe'] });
let output = '', exited = false;
const done = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve, reject) => {
  child.once('error', reject); child.once('exit', (code, signal) => { exited = true; resolve({ code, signal }); });
});
for (const stream of [child.stdout!, child.stderr!]) stream.on('data', bytes => { output = (output + bytes).slice(-1024 * 1024); });
const deadline = setTimeout(() => { if (!exited) child.kill('SIGKILL'); }, 60000);
async function stop(): Promise<void> {
  if (!exited) child.kill('SIGTERM');
  const limit = performance.now() + 22000;
  while (!exited && performance.now() < limit) await delay(10);
  if (!exited) child.kill('SIGKILL'); await done;
}
try {
  const startup = performance.now() + 15000;
  while (!output.includes('SERVER_LISTENING') && !exited && performance.now() < startup) await delay(10);
  assert(output.includes('SERVER_LISTENING')); assert.equal(exited, false);
  const a = await f.connect(), b = await f.connect(), started = performance.now();
  const uploads = await Promise.all([f.upload(a), f.upload(b)]), downloads = [f.download(a), f.download(b)];
  const handles = [...uploads, ...downloads.map(value => value.handle)]; for (const handle of handles) void handle.done.catch(() => {});
  const results = await Promise.all([uploads[0]!.done, uploads[1]!.done, downloads[0]!.handle.done, downloads[1]!.handle.done]);
  const durationSeconds = (performance.now() - started) / 1000; assert(durationSeconds > 6);
  const independentSha256 = await fileSha256(f.sourcePath); assert.equal(independentSha256, f.digest);
  const completed: { transferId: string; connectionId: string; direction: 'upload' | 'download'; bytes: number;
    state: string; totalBytes: number; independentSha256: string; receiptAcknowledged?: boolean }[] = [];
  for (const [index, value] of results.entries()) {
    const task = 'task' in value ? value.task : value; assert.equal(task.state, 'COMPLETED');
    const path = index < 2 ? join(f.dataDir, 'objects', task.file!.objectId.slice(0, 2), task.file!.objectId) : downloads[index - 2]!.destinationPath;
    assert.equal(await fileSha256(path), independentSha256);
    if ('receiptAcknowledged' in value) assert.equal(value.receiptAcknowledged, true);
    const row = traffic.get(task.transferId); assert(row); assert.equal(row.bytes, f.size);
    completed.push({ ...row, state: task.state, totalBytes: f.size, independentSha256,
      ...('receiptAcknowledged' in value ? { receiptAcknowledged: value.receiptAcknowledged } : {}) });
  }
  const measurements = ['upload', 'download'].map(direction => {
    const tasks = completed.filter(value => value.direction === direction); assert.equal(tasks.length, 2);
    assert.equal(new Set(tasks.map(value => value.connectionId)).size, 2);
    const bytes = tasks.reduce((sum, value) => sum + value.bytes, 0), upperBound = 65536 * durationSeconds + bandwidthCapacity(65536);
    assert(bytes <= upperBound); return { direction, rate: 65536, durationSeconds, bytes, capacity: 65536, upperBound, withinBound: true };
  });
  a.session.disconnect(); b.session.disconnect(); await stop(); assert.deepEqual(await done, { code: 0, signal: null });
  assert.throws(() => process.kill(child.pid!, 0), { code: 'ESRCH' });
  const db = new DatabaseClient(join(f.dataDir, 'metadata/metadata.db'), { workerUrl: pathToFileURL(join(process.cwd(), 'dist/server/database-worker.js')) });
  try {
    for (const value of completed) { const task = await db.call('tasks.get', { userId: f.users[0]!.userId, expectedAuthVersion: 1, transferId: value.transferId });
      assert.equal(task.state, 'COMPLETED'); assert.equal(task.sha256, independentSha256); }
    const user = await db.call('users.get', { userId: f.users[0]!.userId }); assert.equal(user?.uploadBps, 65536); assert.equal(user?.downloadBps, 65536);
  } finally { await db.close(); }
  const evidence = { status: 'passed', recordedAt: new Date().toISOString(), scope: 'Actual built dist/server/main.js --config, default production bandwidth enabled. Two authenticated TLS connections of one user share both directions; client DATA writes/accepted reads are summed from a fresh process bucket. No artificial delay or capability environment switch.',
    userId: f.users[0]!.userId, connections: [a.connectionId, b.connectionId], measurements, completed,
    sourceBytes: f.size, independentSha256, serverPid: child.pid, serverExit: await done, serverExitConfirmed: true, persistedRatesChecked: true,
    limitations: ['The longer 32-second eight-task stable-window measurement is separate.', 'Payload byte counts exclude TLS/TCP and control overhead.'] };
  await fs.writeFile(join(f.directory, 'production-evidence.json'), JSON.stringify(evidence, null, 2), { mode: 0o600 });
  process.stdout.write(`BANDWIDTH_ENTRYPOINT_EVIDENCE ${JSON.stringify(evidence)}\n`);
} finally {
  clearTimeout(deadline); await stop(); await fs.writeFile(join(f.directory, 'server.log'), output, { mode: 0o600 });
  SessionClient.prototype.acquireTransferChannel = acquire; SessionClient.prototype.attachTransferHandler = attach; await f.close();
}
