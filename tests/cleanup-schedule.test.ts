import assert from 'node:assert/strict';
import { test } from 'node:test';
import { CleanupSchedule, CLEANUP_INTERVAL_MS, type CleanupClock } from '../apps/server/src/admin/cleanup-schedule.js';
import { MaintenanceCoordinator } from '../apps/server/src/admin/coordinator.js';

function gate() { let resolve!: () => void; const promise = new Promise<void>(done => { resolve = done; }); return { promise, resolve }; }
async function flush() { for (let i = 0; i < 12; i++) await Promise.resolve(); }
function time() {
  let now = 0; const timers: { at: number; callback(): void; cancelled: boolean }[] = [];
  const clock: CleanupClock = { now: () => now, after: (ms, callback) => {
    const timer = { at: now + ms, callback, cancelled: false }; timers.push(timer); return () => { timer.cancelled = true; };
  } };
  return { clock, timers, advance: (ms: number) => {
    now += ms; for (const timer of timers.filter(timer => !timer.cancelled && timer.at <= now)) { timer.cancelled = true; timer.callback(); }
  } };
}

test('cleanup begins after ten minutes, never overlaps and re-arms only after the accepted work drains', async context => {
  const t = time(), held = gate(); let runs = 0;
  const schedule = new CleanupSchedule(async () => { runs++; if (runs === 1) await held.promise; }, undefined, t.clock);
  schedule.start(); schedule.start(); assert.equal(CLEANUP_INTERVAL_MS, 600000); assert.equal(t.timers.length, 1);
  t.advance(599999); await flush(); assert.equal(runs, 0);
  t.advance(1); await flush(); assert.equal(runs, 1); assert.equal(schedule.stats().running, true);
  t.advance(3600000); await flush(); assert.equal(runs, 1); assert.equal(t.timers.length, 1);
  held.resolve(); await flush(); assert.equal(schedule.stats().completed, 1); assert.equal(schedule.stats().nextInMs, 600000);
  t.advance(600000); await flush(); assert.equal(runs, 2); await schedule.close();
  context.diagnostic('CLEANUP_SCHEDULE_EVIDENCE {"intervalMs":600000,"beforeBoundaryRuns":0,"overlapRuns":0,"rearmedAfterDrain":true,"clock":"controlled-monotonic-clock"}');
});

test('a scheduled cleanup occupies the same write lane and close waits for the accepted action', async () => {
  const t = time(), held = gate(), writes = new MaintenanceCoordinator(); let persisted = false, closed = false;
  const schedule = new CleanupSchedule(() => writes.submit({ execute: async () => { await held.promise; persisted = true; } }), undefined, t.clock);
  schedule.start(); t.advance(600000); await flush(); assert.equal(writes.stats().pending, 1);
  const closing = schedule.close().then(() => { closed = true; }); const stopping = writes.close(); await flush(); assert.equal(closed, false);
  held.resolve(); await Promise.all([closing, stopping]); assert.equal(persisted, true); assert.equal(closed, true); assert.equal(schedule.stats().nextInMs, null);
  t.advance(3600000); await flush(); assert.equal(writes.stats().pending, 0);
});

test('close cancels an idle or not-yet-admitted tick and ignores a late timer callback', async () => {
  for (const fireFirst of [false, true]) {
    const t = time(); let runs = 0; const schedule = new CleanupSchedule(async () => { runs++; }, undefined, t.clock);
    schedule.start(); const late = t.timers[0]!.callback;
    if (fireFirst) t.advance(600000); await schedule.close(); late(); schedule.start(); await flush();
    assert.equal(runs, 0); assert.equal(schedule.stats().closing, true); assert.equal(schedule.stats().nextInMs, null);
  }
});

test('rejected admission and reporting failures are bounded and do not cause a retry loop', async () => {
  const t = time(), codes: string[] = []; let runs = 0;
  const schedule = new CleanupSchedule(async () => { runs++; throw Object.assign(new Error('/private/secret'), { code: 'ADMIN_BUSY' }); },
    code => { codes.push(code); throw new Error('reporting failure'); }, t.clock);
  schedule.start(); t.advance(600000); await flush(); assert.equal(runs, 1); assert.deepEqual(codes, ['ADMIN_BUSY']);
  assert.equal(schedule.stats().failures, 1); assert.equal(schedule.stats().lastCode, 'ADMIN_BUSY'); assert.equal(schedule.stats().nextInMs, 600000);
  t.advance(599999); await flush(); assert.equal(runs, 1); t.advance(1); await flush(); assert.equal(runs, 2); await schedule.close();
});

test('synchronous action errors never expose a native error message in public scheduling status', async () => {
  const t = time(), schedule = new CleanupSchedule(() => { throw new Error('/private/password'); }, undefined, t.clock);
  schedule.start(); t.advance(600000); await flush(); assert.equal(schedule.stats().lastCode, 'CLEANUP_FAILED');
  assert(!JSON.stringify(schedule.stats()).includes('password')); await schedule.close();
});
