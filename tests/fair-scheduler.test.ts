import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { FairScheduler } from '../apps/server/src/transfers/fair-scheduler.js';

function deferred() { let resolve!: () => void; const promise = new Promise<void>(done => { resolve = done; }); return { resolve, promise }; }
async function until(probe: () => boolean): Promise<void> {
  const deadline = performance.now() + 3000;
  while (!probe()) { assert(performance.now() < deadline); await delay(2); }
}
test('fair scheduler rotates users before serving the next task of a user', async () => {
  const order: string[] = [], failures: unknown[] = [], scheduler = new FairScheduler(error => failures.push(error));
  for (const id of ['a1', 'a2', 'a3']) scheduler.schedule('alice', id, async () => { order.push(id); return null; });
  for (const id of ['b1', 'b2']) scheduler.schedule('bob', id, async () => { order.push(id); return null; });
  await until(() => order.length === 5); assert.deepEqual(order, ['a1', 'b1', 'a2', 'b2', 'a3']);
  await scheduler.close(); assert.deepEqual(failures, []); assert.equal(scheduler.stats().timers, 0);
});
test('one task blocked on actual I/O does not hold the user or global scheduler', async () => {
  const gate = deferred(), order: string[] = [], scheduler = new FairScheduler(error => { throw error; });
  scheduler.schedule('alice', 'slow', async () => { order.push('slow'); await gate.promise; return null; });
  scheduler.schedule('alice', 'fast', async () => { order.push('fast'); return null; });
  scheduler.schedule('bob', 'other', async () => { order.push('other'); return null; });
  await until(() => order.length === 3); assert.equal(scheduler.stats().running, 1); gate.resolve(); await scheduler.close();
});
test('waiting for future tokens uses one timer and cancellation never waits for them', async () => {
  let calls = 0; const scheduler = new FairScheduler(error => { throw error; });
  for (let index = 0; index < 32; index++) scheduler.schedule('alice', String(index), async () => { calls++; return 1000; });
  await until(() => calls === 32); await delay(30); assert.equal(calls, 32); assert.equal(scheduler.stats().timers, 1);
  const started = performance.now(); await scheduler.close(); assert(performance.now() - started < 100);
  assert.equal(scheduler.stats().tasks, 0); assert.equal(scheduler.stats().timers, 0);
});
test('duplicate requests remain one task and cancelled in-flight work cannot requeue itself', async () => {
  const gate = deferred(); let calls = 0; const scheduler = new FairScheduler(error => { throw error; });
  const work = async () => { calls++; await gate.promise; return 1; };
  scheduler.schedule('alice', 'a', work); await until(() => calls === 1);
  for (let index = 0; index < 100; index++) scheduler.schedule('alice', 'a', work);
  assert.equal(scheduler.stats().tasks, 1); scheduler.cancel('a'); gate.resolve(); await delay(20); assert.equal(calls, 1); await scheduler.close();
});
test('scheduler bounds pending callbacks, reports failures and clears their ownership', async () => {
  const gate = deferred(), failures: unknown[] = [], scheduler = new FairScheduler(error => failures.push(error));
  for (let index = 0; index < 32; index++) scheduler.schedule('alice', String(index), async () => { await gate.promise; return null; });
  assert.throws(() => scheduler.schedule('bob', 'overflow', async () => null), { code: 'SERVER_BUSY' });
  gate.resolve(); await until(() => scheduler.stats().tasks === 0);
  scheduler.schedule('bob', 'failure', async () => { throw new Error('EXPECTED_WORK_FAILURE'); });
  await until(() => failures.length === 1); assert.equal((failures[0] as Error).message, 'EXPECTED_WORK_FAILURE'); await scheduler.close();
});
