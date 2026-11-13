import assert from 'node:assert/strict';
import test from 'node:test';
import { saveCheckpoints } from '../apps/desktop/src/checkpoint-shutdown.js';

function pending() {
  let resolve!: () => void, reject!: (error: unknown) => void;
  const promise = new Promise<void>((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}
function fixture(drain: () => Promise<void>) {
  let timeout!: () => void, interrupted = 0, cleared = 0;
  const result = saveCheckpoints(drain, () => { interrupted++; }, { timeoutMs: 8500,
    setTimer: callback => { timeout = callback; return 1 as unknown as ReturnType<typeof setTimeout>; },
    clearTimer: () => { cleared++; } });
  return { result, timeout: () => timeout(), get interrupted() { return interrupted; }, get cleared() { return cleared; } };
}
test('checkpoint shutdown reports success only after the actual drain finishes', async () => {
  const gate = pending(), f = fixture(() => gate.promise); let completed = false;
  void f.result.then(() => { completed = true; }); await Promise.resolve(); assert.equal(completed, false);
  gate.resolve(); assert.deepEqual(await f.result, { saved: true, code: null }); assert.equal(f.interrupted, 0); assert.equal(f.cleared, 1);
});
test('checkpoint timeout interrupts the transport and a late drain cannot report saved', async () => {
  const gate = pending(), f = fixture(() => gate.promise); f.timeout();
  const result = await f.result; assert.deepEqual(result, { saved: false, code: 'SAVE_TIMEOUT' });
  assert.equal(f.interrupted, 1); gate.resolve(); await Promise.resolve(); assert.equal(result.saved, false); assert.equal(f.cleared, 1);
});
test('checkpoint persistence failures preserve their safe error code and interrupt immediately', async () => {
  const f = fixture(async () => { throw Object.assign(new Error('/private/path'), { code: 'TASK_INDEX_UNAVAILABLE' }); });
  assert.deepEqual(await f.result, { saved: false, code: 'TASK_INDEX_UNAVAILABLE' }); assert.equal(f.interrupted, 1); assert.equal(f.cleared, 1);
});
test('checkpoint shutdown consumes a late rejection after its deadline without changing the result', async () => {
  const gate = pending(), f = fixture(() => gate.promise); f.timeout();
  assert.deepEqual(await f.result, { saved: false, code: 'SAVE_TIMEOUT' }); gate.reject(new Error('/private/path'));
  await new Promise(resolve => setImmediate(resolve)); assert.equal(f.interrupted, 1);
});
