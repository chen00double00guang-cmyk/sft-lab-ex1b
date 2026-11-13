import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import Sqlite from 'better-sqlite3';
import { MaintenanceCoordinator, MaintenanceRefusal, type WriteFence } from '../apps/server/src/admin/coordinator.js';
import { AdminSocket } from '../apps/server/src/admin/socket.js';
import { callAdmin } from '../apps/server/src/admin/client.js';
import { createBandwidthFixture } from './helpers/bandwidth-fixture.js';

function gate() { let resolve!: () => void; const promise = new Promise<void>(done => { resolve = done; }); return { promise, resolve }; }
test('exclusive acceptance waits for earlier persistence and receipts, rejects later fences and survives caller abort', async () => {
  const queue = new MaintenanceCoordinator(), earlier = gate(), copy = gate(), order: string[] = [];
  const first = queue.submit({ execute: async () => { await earlier.promise; order.push('write'); }, record: async () => { order.push('receipt'); } });
  const controller = new AbortController();
  const backup = queue.startExclusive(async () => { order.push('snapshot'); await copy.promise; return 7; }, controller.signal);
  controller.abort(); assert.equal(queue.stats().exclusive, true); assert.equal(queue.stats().pending, 2);
  let fenced = false;
  await assert.rejects(queue.submit({ fence: () => { fenced = true; return { drain: async () => {}, release: () => {} }; },
    execute: async () => {}, record: async () => {} }), { code: 'BACKUP_BUSY' });
  assert.throws(() => queue.startExclusive(async () => {}), { code: 'BACKUP_BUSY' }); assert.equal(fenced, false);
  earlier.resolve(); await first; await until(() => order.includes('snapshot')); assert.deepEqual(order, ['write', 'receipt', 'snapshot']);
  const closing = queue.close(); let stopped = false; void closing.then(() => { stopped = true; }); await delay(5); assert.equal(stopped, false);
  copy.resolve(); assert.equal(await backup, 7); await closing; assert.equal(queue.stats().exclusive, false);
});
test('failed exclusive work keeps denial even for an ordinary refusal, and refusals before acceptance leave no reservation', async () => {
  const queue = new MaintenanceCoordinator(), controller = new AbortController(); controller.abort();
  assert.throws(() => queue.startExclusive(async () => {}, controller.signal), { code: 'ADMIN_ABORTED' }); assert.equal(queue.stats().exclusive, false);
  await assert.rejects(queue.startExclusive(async () => { throw new MaintenanceRefusal('BACKUP_HASH_MISMATCH'); }), { code: 'BACKUP_HASH_MISMATCH' });
  assert.equal(queue.stats().maintenance, true); assert.equal(queue.stats().exclusive, true);
  await assert.rejects(queue.submit({ execute: async () => {} }), { code: 'ADMIN_MAINTENANCE_REQUIRED' }); await queue.close();
});
test('explicit database durability still requires persistence and strict drain before releasing its fence', async () => {
  const queue = new MaintenanceCoordinator(), drain = gate(), order: string[] = [];
  const job = queue.submit({ durability: 'database', fence: () => ({ drain: async () => { order.push('drain'); await drain.promise; },
    release: () => { order.push('release'); } }), execute: async () => { order.push('database'); return 3; } });
  await delay(5); assert.deepEqual(order, ['database', 'drain']); drain.resolve(); assert.equal(await job, 3);
  assert.deepEqual(order, ['database', 'drain', 'release']); await queue.close();
  for (const operation of [{ durability: 'anything', execute: async () => {} }, { durability: 'database', execute: async () => {} },
    { durability: 'database', fence: () => ({ drain: async () => {}, release: () => {} }), execute: async () => {}, record: async () => {} }]) {
    const refused = new MaintenanceCoordinator(); await assert.rejects(refused.submit(operation as never), { code: 'ADMIN_BAD_OPTIONS' });
    assert.equal(refused.stats().maintenance, false); await refused.close();
  }
});
async function until(probe: () => boolean) { const end = performance.now() + 5000; while (!probe()) { assert(performance.now() < end); await delay(5); } }
test('write lane bounds accepted work, fences queued changes synchronously and preserves receipt ordering', async () => {
  const first = gate(), drained = gate(), order: string[] = []; let fenced = false, released = false;
  const queue = new MaintenanceCoordinator({ limit: 2 });
  const a = queue.submit({ execute: async () => { order.push('a-start'); await first.promise; order.push('a-committed'); return 1; } });
  const b = queue.submit({ fence: () => { fenced = true; return {
    drain: async () => { order.push('b-drain'); await drained.promise; }, release: () => { released = true; order.push('b-release'); } };
  }, execute: async () => { order.push('b-committed'); return 2; }, record: async result => { assert.equal(result, 2); order.push('b-receipt'); } });
  assert.equal(fenced, true); assert.equal(released, false); assert.equal(queue.stats().pending, 2);
  let excessFence = false;
  await assert.rejects(queue.submit({ fence: () => { excessFence = true; throw new Error('must not execute'); }, execute: async () => 3, record: async () => {} }), { code: 'ADMIN_BUSY' });
  assert.equal(excessFence, false); first.resolve(); await a; await until(() => order.includes('b-drain'));
  assert.equal(released, false); assert(!order.includes('b-receipt')); drained.resolve(); assert.equal(await b, 2);
  assert.deepEqual(order, ['a-start', 'a-committed', 'b-committed', 'b-drain', 'b-receipt', 'b-release']);
  assert.equal(queue.stats().pending, 0); await queue.close();
});
test('abort before acceptance has no fence; abort after acceptance retains its slot and committed result', async () => {
  const controller = new AbortController(), wait = gate(), queue = new MaintenanceCoordinator({ limit: 1 }); controller.abort();
  let calls = 0;
  await assert.rejects(queue.submit({ execute: async () => { calls++; } }, { signal: controller.signal }), { code: 'ADMIN_ABORTED' });
  const active = new AbortController(), job = queue.submit({ execute: async () => { await wait.promise; calls++; return 'durable'; } }, { signal: active.signal });
  active.abort(); await delay(10); assert.equal(queue.stats().pending, 1);
  await assert.rejects(queue.submit({ execute: async () => {} }), { code: 'ADMIN_BUSY' }); wait.resolve(); assert.equal(await job, 'durable');
  assert.equal(calls, 1); assert.equal(queue.stats().pending, 0); await queue.close();
});
test('close shares completion and finishes accepted writes and receipts while refusing new admission', async () => {
  const queue = new MaintenanceCoordinator(), wait = gate(), order: number[] = [];
  const jobs = [queue.submit({ execute: async () => { await wait.promise; order.push(1); }, record: async () => { order.push(2); } }),
    queue.submit({ execute: async () => { order.push(3); }, record: async () => { order.push(4); } })];
  const closing = queue.close(); assert.equal(queue.close(), closing);
  let stopped = false; void closing.then(() => { stopped = true; }); await delay(10); assert.equal(stopped, false);
  await assert.rejects(queue.submit({ execute: async () => {} }), { code: 'SERVICE_MAINTENANCE' });
  wait.resolve(); await Promise.all(jobs); await closing; assert.deepEqual(order, [1, 2, 3, 4]); assert.equal(queue.stats().pending, 0);
});
test('ordinary explicit refusal does not poison later writes; a fenced refusal keeps denial and requires maintenance', async () => {
  const ordinary = new MaintenanceCoordinator(); await assert.rejects(ordinary.submit({ execute: async () => { throw new MaintenanceRefusal('DB_CONFLICT'); } }), { code: 'DB_CONFLICT' });
  assert.equal(ordinary.stats().maintenance, false); assert.equal(await ordinary.submit({ execute: async () => 7 }), 7); await ordinary.close();
  let releases = 0, drains = 0; const secured = new MaintenanceCoordinator();
  await assert.rejects(secured.submit({ fence: () => ({ drain: async () => { drains++; }, release: () => { releases++; } }),
    execute: async () => { throw new MaintenanceRefusal('DB_NOT_FOUND'); }, record: async () => {} }), { code: 'ADMIN_MAINTENANCE_REQUIRED' });
  assert.equal(drains, 1); assert.equal(releases, 0); assert.equal(secured.stats().maintenance, true); await secured.close();
});
test('known preflight refusal joins its synchronous fence without executing an intent, and a failed drain cannot release it', async () => {
  for (const failedDrain of [false, true]) {
    const queue = new MaintenanceCoordinator(), wait = gate(), order: string[] = []; let fenced = false;
    const job = queue.submit({ fence: () => { fenced = true; return { drain: async () => { order.push('drain'); await wait.promise;
      if (failedDrain) throw new Error('controlled close fault'); }, release: () => { order.push('release'); } }; },
      preflight: async () => { order.push('preflight'); throw new MaintenanceRefusal('AUDIT_LIMIT'); },
      execute: async () => { order.push('intent'); }, record: async () => { order.push('receipt'); } });
    assert.equal(fenced, true); const refused = assert.rejects(job, { code: failedDrain ? 'ADMIN_MAINTENANCE_REQUIRED' : 'AUDIT_LIMIT' });
    await until(() => order.includes('drain')); assert(!order.includes('release')); assert.equal(queue.stats().pending, 1);
    wait.resolve(); await refused; assert.deepEqual(order, failedDrain ? ['preflight', 'drain'] : ['preflight', 'drain', 'release']);
    assert.equal(queue.stats().maintenance, failedDrain); await queue.close();
  }
});
test('maintenance discovered during preflight prevents intent persistence and retains its already-admitted fence', async () => {
  const queue = new MaintenanceCoordinator(), entered = gate(), resume = gate(); let executed = false, drained = false, released = false;
  const job = queue.submit({ fence: () => ({ drain: async () => { drained = true; }, release: () => { released = true; } }),
    preflight: async () => { entered.resolve(); await resume.promise; }, execute: async () => { executed = true; }, record: async () => {} });
  const refused = assert.rejects(job, { code: 'ADMIN_MAINTENANCE_REQUIRED' }); await entered.promise; queue.failClosed(); resume.resolve(); await refused;
  assert.equal(executed, false); assert.equal(drained, true); assert.equal(released, false); await queue.close();
});
test('actual SQLite audit failure rolls back the mutation, holds fences and prevents queued writes without hiding read health', async t => {
  const f = await createBandwidthFixture(); t.after(() => f.close());
  const sqlite = new Sqlite(join(f.dataDir, 'metadata/metadata.db')); t.after(() => sqlite.close());
  sqlite.exec("CREATE TRIGGER fail_admin_audit BEFORE INSERT ON audit_events WHEN NEW.event='BANDWIDTH_CHANGED' BEGIN SELECT RAISE(ABORT,'controlled audit fault'); END;");
  const blocked = gate(), drained = gate(); let releases = 0, later = 0, notices = 0, secondDrain = false;
  const queue = new MaintenanceCoordinator({ onMaintenance: () => { notices++; } }); t.after(() => queue.close());
  const fence = (): WriteFence => ({ drain: () => drained.promise, release: () => { releases++; } });
  const first = queue.submit({ fence, execute: async () => { await blocked.promise;
    return f.db.call('users.setBandwidth', { userId: f.users[0]!.userId, uploadBps: 65536, downloadBps: 65536 }); }, record: async () => {} });
  const refused = assert.rejects(first, { code: 'ADMIN_MAINTENANCE_REQUIRED' });
  const second = queue.submit({ fence: () => ({ drain: async () => { secondDrain = true; }, release: () => { releases++; } }), execute: async () => { later++; }, record: async () => {} });
  const secondRefused = assert.rejects(second, { code: 'ADMIN_MAINTENANCE_REQUIRED' });
  try {
    blocked.resolve(); await until(() => queue.stats().maintenance); assert.equal(queue.stats().pending, 2);
    assert.equal((await f.db.call('health', {})).integrity, 'ok');
    assert.equal((await f.db.call('users.get', { userId: f.users[0]!.userId }))!.uploadBps, 4194304);
    assert.equal(releases, 0); drained.resolve(); await Promise.all([refused, secondRefused]);
    assert.equal(later, 0); assert.equal(secondDrain, true); assert.equal(notices, 1); assert.equal(queue.stats().pending, 0);
    t.diagnostic(`ADMIN_COORDINATOR_EVIDENCE ${JSON.stringify({ scenario: 'real-audit-failure', rollback: true, fencesReleased: releases, laterWrites: later,
      readIntegrity: 'ok', maintenance: queue.stats().maintenance, pendingFinally: queue.stats().pending })}`);
  } finally { blocked.resolve(); drained.resolve(); }
});
test('receipt failure after a real committed change never releases the fence or returns success', async t => {
  const f = await createBandwidthFixture(); t.after(() => f.close()); let drained = false, released = false;
  const queue = new MaintenanceCoordinator(); t.after(() => queue.close());
  await assert.rejects(queue.submit({ fence: () => ({ drain: async () => { drained = true; }, release: () => { released = true; } }),
    execute: () => f.db.call('users.setBandwidth', { userId: f.users[0]!.userId, uploadBps: 65536, downloadBps: 65536 }),
    record: async result => { assert.equal(result.uploadBps, 65536); assert.equal(drained, true); throw new Error('controlled receipt storage fault'); }
  }), { code: 'ADMIN_MAINTENANCE_REQUIRED' });
  assert.equal((await f.db.call('users.get', { userId: f.users[0]!.userId }))!.uploadBps, 65536);
  assert.equal(released, false); assert.equal(queue.stats().maintenance, true);
});
test('actual timed-out local caller cannot free the mutation lane; read probes remain available and accepted work persists', async t => {
  const f = await createBandwidthFixture(); t.after(() => f.close()); const wait = gate(), entered = gate(), queue = new MaintenanceCoordinator({ limit: 1 });
  const directory = await fs.mkdtemp(join(await fs.realpath('/tmp'), 'sft-admin-lane-')), socket = join(directory, 'admin.sock');
  const admin = new AdminSocket(async request => {
    if (request.command === 'status') return { ...queue.stats() };
    return queue.submit({ execute: async () => { entered.resolve(); await wait.promise;
      return { ...(await f.db.call('users.setBandwidth', { userId: f.users[0]!.userId, uploadBps: 131072, downloadBps: 131072 })) }; }
    });
  }, { timeoutMs: 50 });
  t.after(async () => { wait.resolve(); await admin.close(); await queue.close(); await fs.rm(directory, { recursive: true, force: true }); });
  await admin.start(socket); const changed = callAdmin(socket, 'change', {}, 1000); const timedOut = assert.rejects(changed, { code: 'ADMIN_CONNECTION_CLOSED' });
  await entered.promise; await timedOut;
  assert.equal((await callAdmin(socket, 'status')).pending, 1);
  await assert.rejects(callAdmin(socket, 'change'), { code: 'ADMIN_BUSY' });
  wait.resolve(); await until(() => queue.stats().pending === 0);
  assert.equal((await f.db.call('users.get', { userId: f.users[0]!.userId }))!.uploadBps, 131072);
  assert.equal(queue.stats().maintenance, false);
});
test('fence/drain errors and notification callback exceptions cannot reopen the lane', async () => {
  for (const boundary of ['fence', 'drain'] as const) {
    let released = false, notices = 0;
    const queue = new MaintenanceCoordinator({ onMaintenance: () => { notices++; throw new Error('observer failed'); } });
    await assert.rejects(queue.submit({ fence: () => { if (boundary === 'fence') throw new Error('partial fence fault'); return {
      drain: async () => { throw new Error('drain fault'); }, release: () => { released = true; } }; }, execute: async () => 1, record: async () => {} }), { code: 'ADMIN_MAINTENANCE_REQUIRED' });
    await assert.rejects(queue.submit({ execute: async () => 2 }), { code: 'ADMIN_MAINTENANCE_REQUIRED' });
    assert.equal(released, false); assert.equal(notices, 1); await queue.close();
  }
  for (const limit of [0, 17, 1.5, NaN]) assert.throws(() => new MaintenanceCoordinator({ limit }), { code: 'ADMIN_BAD_OPTIONS' });
});
test('maintenance discovered while a receipt is in flight prevents a late successful release', async () => {
  const entered = gate(), finish = gate(), queue = new MaintenanceCoordinator(); let released = false;
  const job = queue.submit({ fence: () => ({ drain: async () => {}, release: () => { released = true; } }), execute: async () => 1,
    record: async () => { entered.resolve(); await finish.promise; } });
  const refused = assert.rejects(job, { code: 'ADMIN_MAINTENANCE_REQUIRED' });
  await entered.promise; queue.failClosed(); assert.equal(queue.stats().pending, 1); finish.resolve(); await refused;
  assert.equal(released, false); assert.equal(queue.stats().maintenance, true); await queue.close();
});
test('synchronous fence reentry cannot bypass admission or ordering; close during a failed fence settles', async () => {
  const queue = new MaintenanceCoordinator({ limit: 2 }); let reentry!: Promise<unknown>, innerRan = false;
  const job = queue.submit({ fence: () => {
    assert.equal(queue.stats().pending, 1);
    reentry = queue.submit({ execute: async () => { innerRan = true; } });
    return { drain: async () => {}, release: () => {} };
  }, execute: async () => 1, record: async () => {} });
  await assert.rejects(reentry, { code: 'ADMIN_BUSY' }); assert.equal(await job, 1); assert.equal(innerRan, false); await queue.close();
  const broken = new MaintenanceCoordinator(); let closing!: Promise<void>;
  await assert.rejects(broken.submit({ fence: () => { closing = broken.close(); throw new Error('partial fence'); }, execute: async () => 1,
    record: async () => {} }), { code: 'ADMIN_MAINTENANCE_REQUIRED' }); await closing;
  assert.equal(broken.stats().pending, 0);
  const missing = new MaintenanceCoordinator(); let fenced = false;
  await assert.rejects(missing.submit({ fence: () => { fenced = true; return { drain: async () => {}, release: () => {} }; }, execute: async () => 1 } as never), { code: 'ADMIN_BAD_OPTIONS' });
  assert.equal(fenced, false); await missing.close();
});
