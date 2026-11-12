import assert from 'node:assert/strict';
import test from 'node:test';
import { terminateOwnedAgent } from '../apps/desktop/src/agent-termination.js';

function fixture() {
  let owned = true;
  let pid: number | undefined = 12345;
  let stopRequests = 0;
  let sequence = 0;
  let now = 0;
  const listeners = new Set<() => void>();
  const signals: number[] = [];
  const timers = new Map<number, { at: number; callback: () => void }>();
  const result = terminateOwnedAgent({
    pid: () => pid, isCurrent: () => owned,
    requestStop: () => { stopRequests += 1; },
    onExit: listener => { listeners.add(listener); return () => { listeners.delete(listener); }; },
  }, {
    forceKill: value => { signals.push(value); }, graceMs: 1000, confirmMs: 2000,
    setTimer: (callback, ms) => { const id = ++sequence; timers.set(id, { at: now + ms, callback }); return id as unknown as ReturnType<typeof setTimeout>; },
    clearTimer: timer => { timers.delete(timer as unknown as number); },
  });
  return {
    result, signals, timers, listeners,
    get stopRequests() { return stopRequests; },
    set owned(value: boolean) { owned = value; },
    set pid(value: number | undefined) { pid = value; },
    exit() { for (const listener of [...listeners]) listener(); pid = undefined; },
    async next() {
      const entry = [...timers.entries()].sort((a, b) => a[1].at - b[1].at)[0];
      assert.ok(entry); timers.delete(entry[0]); now = entry[1].at; entry[1].callback(); await Promise.resolve();
    },
  };
}

test('a frozen utility that ignores normal stop escalates to SIGKILL and waits for observed exit', async () => {
  const f = fixture(); let completed = false;
  void f.result.then(() => { completed = true; });
  assert.equal(f.stopRequests, 1);
  await f.next();
  assert.deepEqual(f.signals, [12345]);
  assert.equal(completed, false, 'Sending SIGKILL alone must not claim process exit');
  f.exit();
  assert.deepEqual(await f.result, { exited: true, forced: true });
  assert.equal(f.timers.size, 0);
  assert.equal(f.listeners.size, 0);
});

test('normal exit cancels the escalation and confirmation timers', async () => {
  const f = fixture();
  f.exit();
  assert.deepEqual(await f.result, { exited: true, forced: false });
  assert.deepEqual(f.signals, []);
  assert.equal(f.timers.size, 0);
  assert.equal(f.listeners.size, 0);
});

test('an old child object or changed PID cannot receive a forced kill', async () => {
  for (const change of ['child', 'pid', 'missing'] as const) {
    const f = fixture();
    if (change === 'child') f.owned = false;
    if (change === 'pid') f.pid = 23456;
    if (change === 'missing') f.pid = undefined;
    await f.next(); await f.next();
    assert.deepEqual(f.signals, []);
    assert.deepEqual(await f.result, { exited: false, forced: false });
    assert.equal(f.listeners.size, 0);
  }
});

test('an unconfirmed forced exit is reported as failure within the bounded deadline', async () => {
  const f = fixture();
  await f.next(); await f.next();
  assert.deepEqual(f.signals, [12345]);
  assert.deepEqual(await f.result, { exited: false, forced: true });
  assert.equal(f.timers.size, 0);
  assert.equal(f.listeners.size, 0);
});
