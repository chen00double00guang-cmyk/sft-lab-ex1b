import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { bandwidthCapacity } from '../packages/domain/src/bandwidth.js';
import { LIMITS } from '../packages/domain/src/limits.js';
import { createBandwidthFixture, fileSha256 } from '../tests/helpers/bandwidth-fixture.js';

const sha = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
const seconds = Number(process.argv[2] ?? 32);
assert(Number.isSafeInteger(seconds) && seconds >= 30 && seconds <= 120, 'BANDWIDTH_WINDOW_BOUNDS');
const f = await createBandwidthFixture({ bytes: 96 * 1024 ** 2 + 123, rates: [1024 ** 2, 4 * 1024 ** 2], retain: true });
const startedAt = new Date().toISOString();
let result: Record<string, unknown> | undefined;
try {
  const clients = [await f.connect(0), await f.connect(0), await f.connect(1), await f.connect(1)];
  const uploads = await Promise.all(clients.map(client => f.upload(client)));
  const downloads = clients.map(client => f.download(client));
  for (const handle of [...uploads, ...downloads.map(value => value.handle)]) void handle.done.catch(() => {});
  const warmupDeadline = performance.now() + 20000;
  while (f.snapshot().traffic.length !== 8 || f.snapshot().traffic.some(value => value.bytes < 262144)) {
    assert(performance.now() < warmupDeadline, 'BANDWIDTH_WARMUP_DEADLINE'); await delay(20);
  }
  await delay(2000);
  const start = f.snapshot(), initial = f.users.map(user => f.server.bandwidthSnapshot(user.userId)!);
  const samples = [];
  for (let index = 0; index < seconds; index++) {
    await delay(1000); const stats = f.server.stats(), budgets = f.users.map(user => f.server.bandwidthSnapshot(user.userId)!);
    assert.equal(stats.transfers?.activeTasks, 8, 'STABLE_WINDOW_TASK_ENDED');
    assert(stats.transfers!.reservedBytes <= 32 * 1024 ** 2);
    for (const budget of budgets) assert(budget.pendingUpload <= bandwidthCapacity(budget.uploadBps));
    assert((stats.transfers?.bandwidth?.scheduler.timers ?? 0) <= 1);
    samples.push({ ...f.snapshot(), budgets, active: stats.transfers?.activeTasks, reservedBytes: stats.transfers?.reservedBytes,
      scheduler: stats.transfers?.bandwidth?.scheduler });
    if ((index + 1) % 5 === 0) process.stdout.write(`BANDWIDTH_PROGRESS ${index + 1}/${seconds}\n`);
  }
  const end = f.snapshot(), durationSeconds = (end.at - start.at) / 1000, measurements = [];
  assert(durationSeconds >= 30);
  for (const [index, user] of f.users.entries()) {
    const budget = initial[index]!;
    for (const direction of ['upload', 'download'] as const) {
      const rows = end.traffic.filter(value => value.userId === user.userId && value.direction === direction);
      assert.equal(rows.length, 2); assert.equal(new Set(rows.map(value => value.connectionId)).size, 2);
      const tasks = rows.map(value => ({ ...value, startBytes: start.traffic.find(before => before.transferId === value.transferId)!.bytes,
        measuredBytes: value.bytes - start.traffic.find(before => before.transferId === value.transferId)!.bytes }));
      const rate = direction === 'upload' ? user.uploadBps : user.downloadBps, capacity = bandwidthCapacity(rate);
      // Upload: all granted but unconsumed bytes. Download: conservative sum of
      // two already approved task windows, including read/socket work in progress.
      const initialAllowance = direction === 'upload' ? budget.pendingUpload : rows.length * LIMITS.taskWindowBytes;
      const measuredBytes = tasks.reduce((sum, value) => sum + value.measuredBytes, 0), upperBound = rate * durationSeconds + capacity + initialAllowance;
      assert(measuredBytes > 0 && measuredBytes <= upperBound, 'AGGREGATE_BANDWIDTH_EXCEEDED');
      assert(tasks.every(value => value.measuredBytes > 0), 'BANDWIDTH_TASK_STARVED');
      const taskShareRatio = Math.max(...tasks.map(value => value.measuredBytes)) / Math.min(...tasks.map(value => value.measuredBytes));
      assert(taskShareRatio < 2, 'BANDWIDTH_TASK_UNFAIR');
      measurements.push({ userId: user.userId, direction, rate, durationSeconds, capacity, initialAllowance,
        initialAllowanceBasis: direction === 'upload' ? 'Actual unconsumed user upload credit at window start.' : 'Two task windows, each at most 1 MiB; includes all previously approved read/socket work.',
        measuredBytes, meanBytesPerSecond: measuredBytes / durationSeconds, upperBound, withinBound: true, taskShareRatio, tasks });
    }
  }
  // The stable window has ended. Explicitly raise limits only to finish the
  // same eight files and independently verify publication and receipts.
  for (const user of f.users) await f.server.setBandwidth(user.userId, { uploadBps: 64 * 1024 ** 2, downloadBps: 64 * 1024 ** 2 });
  const uploadTasks = await Promise.all(uploads.map(value => value.done)), downloadResults = await Promise.all(downloads.map(value => value.handle.done));
  const independentSourceSha256 = await fileSha256(f.sourcePath); assert.equal(independentSourceSha256, f.digest);
  const completed = [];
  for (const [index, task] of uploadTasks.entries()) {
    assert.equal(task.state, 'COMPLETED'); assert(task.file);
    const independentSha256 = await fileSha256(join(f.dataDir, 'objects', task.file.objectId.slice(0, 2), task.file.objectId)); assert.equal(independentSha256, independentSourceSha256);
    completed.push({ userId: clients[index]!.user.userId, connectionId: clients[index]!.connectionId, direction: 'upload', transferId: task.transferId,
      state: task.state, totalBytes: f.size, dataBytes: f.snapshot().traffic.find(value => value.transferId === task.transferId)!.bytes, independentSha256 });
  }
  for (const [index, value] of downloadResults.entries()) {
    assert.equal(value.task.state, 'COMPLETED'); assert.equal(value.receiptAcknowledged, true);
    const independentSha256 = await fileSha256(downloads[index]!.destinationPath); assert.equal(independentSha256, independentSourceSha256);
    completed.push({ userId: clients[index]!.user.userId, connectionId: clients[index]!.connectionId, direction: 'download', transferId: value.task.transferId,
      state: value.task.state, totalBytes: f.size, dataBytes: f.snapshot().traffic.find(row => row.transferId === value.task.transferId)!.bytes,
      independentSha256, receiptAcknowledged: value.receiptAcknowledged });
  }
  for (const value of completed) {
    assert.equal(value.dataBytes, f.size);
    const stored = await f.db.call('tasks.get', { userId: value.userId, expectedAuthVersion: 1, transferId: value.transferId });
    assert.equal(stored.state, 'COMPLETED'); assert.equal(stored.sha256, independentSourceSha256);
  }
  const limit = performance.now() + 5000;
  while (f.server.stats().transfers?.activeTasks !== 0 && performance.now() < limit) await delay(10);
  assert.equal(f.server.stats().transfers?.activeTasks, 0); assert.equal(f.server.stats().transfers?.bandwidth?.pendingUpload, 0);
  await fs.writeFile(join(f.directory, 'measurement.json'), JSON.stringify({ start, end, initial, samples, measurements, completed }, null, 2), { mode: 0o600 });
  const raw = await fs.readFile(join(f.directory, 'measurement.json'));
  result = { schemaVersion: 1, stage: 'e04', status: 'passed', startedAt, finishedAt: new Date().toISOString(),
    scope: 'Actual TLS 1.3, four authenticated connections, two users and eight simultaneous tasks. Server-side DATA counters aggregate all tasks/connections. Trusted seed publication is setup outside measurement; no artificial transport delay is used. Limits are explicitly raised only after the stable window to complete independent disk/receipt checks.',
    stableWindow: { start: start.atIso, end: end.atIso, durationSeconds, samples: samples.length, allEightActive: true }, measurements, completed,
    source: { bytes: f.size, independentSha256: independentSourceSha256 },
    input: { path: join(f.directory, 'measurement.json').slice(process.cwd().length + 1), bytes: raw.length, sha256: sha(raw) },
    tokenTimersAtMost: 1, userPendingUploadWithinCapacity: true, globalDataWindowWithinBudget: true,
    limitsAfterStableWindow: 64 * 1024 ** 2,
    limitations: ['Payload bytes are measured at server DATA admission/write completion; TLS/TCP/control overhead is excluded.',
      'Download initial allowance conservatively includes both 1 MiB task windows. Finite bursts and preapproved work are included in each bound.',
      'This run uses an opt-in SftServer in the Node verifier process. Formal production entrypoint and final G5 runtime checks are separate.',
      'Application upload credit cannot prevent a malicious peer from consuming upstream physical-link capacity.'] };
} catch (error) {
  await fs.writeFile(join(f.directory, 'failure.json'), JSON.stringify({ startedAt, failedAt: new Date().toISOString(),
    code: (error as { code?: string }).code ?? 'ACCEPTANCE_FAILED', snapshot: f.snapshot(), stats: f.server.stats(),
    budgets: f.users.map(user => { try { return f.server.bandwidthSnapshot(user.userId); } catch { return null; } }) }, null, 2), { mode: 0o600 });
  throw error;
} finally { await f.close(); }
assert(result); assert.equal(f.server.stats().ready, false); assert.equal(f.server.stats().authentication.authenticated, 0);
result.finally = { serverStopped: true, authenticated: 0, activeTasks: f.server.stats().transfers?.activeTasks, workersClosed: true };
await fs.writeFile(join(f.directory, 'evidence.json'), `${JSON.stringify(result, null, 2)}\n`, { mode: 0o600 });
const destination = 'docs/验收证据/G4-E04-用户聚合带宽.json';
try { await fs.copyFile(destination, `${destination}.${startedAt.replaceAll(':', '-')}.previous.json`, 1); }
catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
await fs.writeFile(destination, `${JSON.stringify(result, null, 2)}\n`);
process.stdout.write(`BANDWIDTH_ACCEPTANCE ${JSON.stringify({ status: 'passed', destination, measurements: result.measurements, completed: completedCount(result) })}\n`);
function completedCount(value: Record<string, unknown>): number { assert(Array.isArray(value.completed)); return value.completed.length; }
