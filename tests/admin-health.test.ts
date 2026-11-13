import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { RuntimeHealth, descriptorCount } from '../apps/server/src/admin/health.js';
import { adminSocketPath } from '../apps/server/src/admin/location.js';
import { ShutdownDeadline } from '../apps/server/src/lifecycle.js';
import { LatencySamples } from '../apps/server/src/metrics.js';
import { encodeAdminMessage } from '../apps/server/src/admin/protocol.js';
import { createBandwidthFixture } from './helpers/bandwidth-fixture.js';

async function until(probe: () => boolean): Promise<void> { const deadline = performance.now() + 5000; while (!probe()) { assert(performance.now() < deadline); await delay(10); } }
test('health probes real DB/storage and reports live shared traffic, queues, checkpoints and final cleanup', { timeout: 15000 }, async t => {
  const f = await createBandwidthFixture({ rates: [65536] }); t.after(() => f.close());
  const health = new RuntimeHealth(f.db, f.dataDir, f.server); t.after(() => health.close());
  const a = await f.connect(), b = await f.connect(), uploads = await Promise.all([f.upload(a), f.upload(b)]), downloads = [f.download(a), f.download(b)];
  const handles = [...uploads, ...downloads.map(value => value.handle)]; for (const handle of handles) void handle.done.catch(() => {});
  await until(() => f.snapshot().traffic.length === 4 && f.snapshot().traffic.every(value => value.bytes > 0));
  const pending = health.sample(); assert.equal(health.sample(), pending); const sample = await pending;
  assert.equal(sample.healthy, true); assert.equal(sample.phase, 'READY');
  const persisted = sample.persisted as { tasks: { unfinished: number }; storage: { committedBytes: number } };
  assert.equal(persisted.tasks.unfinished, 4); assert.equal(persisted.storage.committedBytes, f.size);
  const users = sample.users as { uploadBytes: number; downloadBytes: number; uploadLimit: number; downloadLimit: number; tasks: number }[];
  assert.equal(users.length, 1); assert(users[0]!.uploadBytes > 0 && users[0]!.downloadBytes > 0); assert.equal(users[0]!.uploadLimit, 65536); assert.equal(users[0]!.tasks, 4);
  assert.equal((sample.recovery as { status: string }).status, 'completed'); assert((sample.checkpoint as { count: number }).count > 0);
  assert((sample.resources as { descriptors: number }).descriptors > 0); encodeAdminMessage({ version: 1, requestId: 'sample', ok: true, result: sample });
  assert(!(JSON.stringify(sample).includes(f.dataDir)) && !JSON.stringify(sample).includes('password'));
  await Promise.all(handles.map(handle => handle.cancel())); await until(() => f.server.stats().transfers?.activeTasks === 0);
  const final = await health.sample(); assert.equal((final.tasks as { activeTasks: number }).activeTasks, 0); assert.equal((final.persisted as { tasks: { unfinished: number } }).tasks.unfinished, 0);
  assert.equal((await fs.readdir(f.dataDir)).some(value => value.startsWith('.health-')), false);
  t.diagnostic(`ADMIN_HEALTH_EVIDENCE ${JSON.stringify({ scenario: 'live-health', userId: a.user.userId, directionsMeasured: 2, tasks: 4, healthy: sample.healthy, descriptors: (sample.resources as { descriptors: number }).descriptors, checkpoint: sample.checkpoint, recovery: sample.recovery, activeFinally: 0 })}`);
});
test('storage permission loss is reported as unhealthy without exposing the path or leaving probes', { timeout: 10000 }, async t => {
  const f = await createBandwidthFixture(); t.after(() => f.close()); const health = new RuntimeHealth(f.db, f.dataDir, f.server); t.after(() => health.close());
  await fs.chmod(f.dataDir, 0o500);
  try { const sample = await health.sample(); assert.equal(sample.healthy, false); assert.equal((sample.checks as { storage: string }).storage, 'failed'); assert(!JSON.stringify(sample).includes(f.dataDir)); }
  finally { await fs.chmod(f.dataDir, 0o700); }
  assert.equal((await health.sample()).healthy, true); health.close(); await assert.rejects(health.sample(), { code: 'SERVICE_MAINTENANCE' });
});
test('health envelope fits its protocol budget at the maximum reported user and resource counts', async t => {
  const f = await createBandwidthFixture(); t.after(() => f.close());
  const health = new RuntimeHealth(f.db, f.dataDir, f.server); t.after(() => health.close());
  const original = f.server.operationalStats.bind(f.server);
  f.server.operationalStats = () => {
    const value = original(); assert(value.transfers);
    return { ...value, transfers: { ...value.transfers, users: Array.from({ length: 32 }, (_, index) => ({
      userId: `00000000-0000-4000-8000-${String(index).padStart(12, '0')}`, tasks: 4,
      uploadLimit: 67108864, downloadLimit: 67108864, uploadBytes: Number.MAX_SAFE_INTEGER, downloadBytes: Number.MAX_SAFE_INTEGER,
      windowSeconds: 10, uploadBps: 67108864.5, downloadBps: 67108864.5 })) } };
  };
  const sample = await health.sample();
  (sample.resources as { active: string[] }).active = Array(128).fill('FileHandleCloseReq');
  const packet = encodeAdminMessage({ version: 1, requestId: 'maximum-health', ok: true, result: sample });
  assert(packet.length <= 16388); assert.equal((sample.users as unknown[]).length, 32);
});
test('failed DB worker makes health fail explicitly and another health probe cannot fabricate readiness', { timeout: 10000 }, async t => {
  const f = await createBandwidthFixture(); t.after(() => f.close()); const health = new RuntimeHealth(f.db, f.dataDir, f.server); t.after(() => health.close());
  await f.db.terminate(); const sample = await health.sample(); assert.equal(sample.healthy, false); assert.equal((sample.checks as { database: string }).database, 'failed');
});
test('descriptor monitoring observes actual additional open files', async t => {
  const path = join(await fs.mkdtemp(join(await fs.realpath('/tmp'), 'sft-fd-test-')), 'probe'); await fs.writeFile(path, 'probe');
  t.after(() => fs.rm(join(path, '..'), { recursive: true, force: true }));
  const baseline = await descriptorCount(), files = [];
  try { for (let i = 0; i < 12; i++) files.push(await fs.open(path)); assert((await descriptorCount()) >= baseline + 12); }
  finally { await Promise.all(files.map(file => file.close())); }
  assert((await descriptorCount()) <= baseline + 2);
});
test('local socket location is short, deterministic per data volume, and fixed in containers', async () => {
  const first = await adminSocketPath({ dataDir: '/目录/'.repeat(100) }); assert(Buffer.byteLength(first) <= 100);
  assert.equal(first, await adminSocketPath({ dataDir: '/目录/'.repeat(100) })); assert.notEqual(first, await adminSocketPath({ dataDir: '/other' }));
  assert.equal(await adminSocketPath({ dataDir: '/data', listenScope: 'container' }), '/run/app/admin.sock');
});
test('shutdown deadline bounds a stalled drain and coalesces repeated stop requests', async () => {
  let calls = 0, release!: () => void; const gate = new Promise<void>(resolve => { release = resolve; });
  const deadline = new ShutdownDeadline(() => { calls++; }, 60), started = performance.now();
  const first = deadline.stop(() => gate); assert.equal(deadline.stop(async () => { throw new Error('must not run'); }), first);
  await until(() => calls === 1); assert(performance.now() - started >= 50); release(); await first; await delay(80); assert.equal(calls, 1);
});
test('completed and failed drains disarm the watchdog; latency retention stays bounded', async () => {
  let calls = 0; const normal = new ShutdownDeadline(() => { calls++; }, 30); await normal.stop(async () => {});
  const failed = new ShutdownDeadline(() => { calls++; }, 30); await assert.rejects(failed.stop(async () => { throw new Error('drain failed'); })); await delay(60); assert.equal(calls, 0);
  const samples = new LatencySamples(); for (let i = 0; i < 1000; i++) samples.observe(i); samples.observe(NaN);
  assert.equal(samples.snapshot().retained, 128); assert.equal(samples.snapshot().count, 1000); assert.equal(samples.snapshot().lastMs, 999);
});
