import assert from 'node:assert/strict';
import { setImmediate as nextTurn } from 'node:timers/promises';
import { test } from 'node:test';
import { Heartbeat } from '../packages/transport/src/heartbeat.js';
import { FrameDecoder, encodeFrame, FrameFlag, MessageType, createSuccessMetadata, type Frame } from '../packages/protocol/src/index.js';

function response(nonce: string): Frame {
  const bytes = Buffer.concat(encodeFrame({ type: MessageType.PING, flags: FrameFlag.RESPONSE, requestId: 1n, metadata: { ...createSuccessMetadata(), nonce } }).parts);
  const decoded = new FrameDecoder().consume(bytes);
  assert.equal(decoded.status, 'frame');
  if (decoded.status !== 'frame') throw new Error('Bad fixture');
  return decoded.frame;
}

interface Scheduled {
  callback: () => void;
  at: number;
  interval: number | null;
  active: boolean;
}

class Clock {
  now = 0;
  readonly jobs: Scheduled[] = [];
  readonly options = {
    now: () => this.now,
    repeat: (callback: () => void, interval: number) => this.schedule(callback, interval, interval),
    after: (callback: () => void, delay: number) => this.schedule(callback, delay, null),
  };

  private schedule(callback: () => void, delay: number, interval: number | null): () => void {
    const job = { callback, at: this.now + delay, interval, active: true };
    this.jobs.push(job);
    return () => { job.active = false; };
  }

  get active(): Scheduled[] { return this.jobs.filter(job => job.active); }
  get deadline(): Scheduled {
    const deadlines = this.active.filter(job => job.interval === null);
    assert.equal(deadlines.length, 1);
    return deadlines[0]!;
  }

  fire(job: Scheduled): void {
    if (job.interval === null) job.active = false;
    else job.at += job.interval;
    job.callback();
  }

  async advanceTo(at: number): Promise<void> {
    assert(at >= this.now);
    for (;;) {
      const job = this.active.filter(candidate => candidate.at <= at).sort((a, b) => a.at - b.at)[0];
      if (!job) break;
      this.now = job.at;
      this.fire(job);
      await nextTurn();
    }
    this.now = at;
    await nextTurn();
  }
}

test('heartbeats send every 15s and matching responses keep the connection live', async () => {
  const clock = new Clock();
  const closed: string[] = [];
  const heartbeat = new Heartbeat({ request: async (_type, metadata) => response(String(metadata.nonce)), close: code => closed.push(code) }, 'server', clock.options);
  assert.equal(heartbeat.stats().sent, 0);
  await clock.advanceTo(15_000);
  assert.deepEqual(heartbeat.stats(), { sent: 1, received: 1, pending: false, ageMs: 0 });
  await clock.advanceTo(30_000);
  assert.equal(heartbeat.stats().received, 2);
  assert.equal(clock.deadline.at, 75_000);
  assert.deepEqual(closed, []);
  heartbeat.stop();
  assert.equal(clock.active.length, 0);
  await clock.advanceTo(90_000);
  assert.equal(heartbeat.stats().sent, 2);
});

test('a peer without any PONG is closed at 45s without accumulating requests', async () => {
  const clock = new Clock();
  const closed: string[] = [];
  const heartbeat = new Heartbeat({ request: () => new Promise<Frame>(() => {}), close: code => closed.push(code) }, 'server', clock.options);
  await clock.advanceTo(44_999);
  assert.equal(heartbeat.stats().sent, 1);
  assert.deepEqual(closed, []);
  await clock.advanceTo(45_000);
  assert.deepEqual(closed, ['HEARTBEAT_TIMEOUT']);
  assert.equal(clock.active.length, 0);
});

test('an off-tick PONG starts its own 45s deadline instead of waiting for the next 15s tick', async () => {
  const clock = new Clock();
  let reply: (() => void) | undefined;
  const closed: { code: string; at: number }[] = [];
  const heartbeat = new Heartbeat({ request: (_type, metadata) => new Promise<Frame>(resolve => {
    reply = () => resolve(response(String(metadata.nonce)));
  }), close: code => closed.push({ code, at: clock.now }) }, 'server', clock.options);
  await clock.advanceTo(15_000);
  await clock.advanceTo(15_001);
  assert(reply); reply(); await nextTurn();
  assert.equal(clock.deadline.at, 60_001);
  await clock.advanceTo(60_000);
  assert.equal(heartbeat.stats().ageMs, 44_999);
  assert.deepEqual(closed, []);
  await clock.advanceTo(60_001);
  assert.deepEqual(closed, [{ code: 'HEARTBEAT_TIMEOUT', at: 60_001 }]);
  assert.equal(clock.active.length, 0);
});

test('incorrect nonce closes the peer and request timeout never refreshes liveness', async () => {
  for (const mismatch of [true, false]) {
    const clock = new Clock();
    const closed: string[] = [];
    const heartbeat = new Heartbeat({ request: async (_type, metadata) => {
      if (mismatch) return response(metadata.nonce === '0'.repeat(32) ? '1'.repeat(32) : '0'.repeat(32));
      throw Object.assign(new Error('timeout'), { code: 'REQUEST_TIMEOUT' });
    }, close: code => closed.push(code) }, 'server', clock.options);
    await clock.advanceTo(15_000);
    if (mismatch) assert.deepEqual(closed, ['HEARTBEAT_INVALID']);
    else {
      assert.deepEqual(closed, []);
      assert.equal(clock.deadline.at, 45_000);
      await clock.advanceTo(45_000);
      assert.deepEqual(closed, ['HEARTBEAT_TIMEOUT']);
    }
    assert.equal(heartbeat.stats().received, 0);
    assert.equal(clock.active.length, 0);
  }
});

test('an early deadline callback rearms only the remaining time', async () => {
  const clock = new Clock();
  const closed: string[] = [];
  new Heartbeat({ request: () => new Promise<Frame>(() => {}), close: code => closed.push(code) }, 'server', clock.options);
  await clock.advanceTo(44_999);
  clock.fire(clock.deadline);
  assert.deepEqual(closed, []);
  assert.equal(clock.deadline.at, 45_000);
  await clock.advanceTo(45_000);
  assert.deepEqual(closed, ['HEARTBEAT_TIMEOUT']);
  assert.equal(clock.active.length, 0);
});

test('a cancelled deadline callback cannot replace the deadline established by a later PONG', async () => {
  const clock = new Clock();
  const closed: string[] = [];
  let first = true;
  new Heartbeat({ request: (_type, metadata) => {
    if (!first) return new Promise<Frame>(() => {});
    first = false;
    return Promise.resolve(response(String(metadata.nonce)));
  }, close: code => closed.push(code) }, 'server', clock.options);
  const obsolete = clock.deadline;
  await clock.advanceTo(15_000);
  const current = clock.deadline;
  assert.equal(current.at, 60_000);
  await clock.advanceTo(45_000);
  obsolete.callback();
  assert.equal(clock.deadline, current);
  assert.deepEqual(closed, []);
  await clock.advanceTo(60_000);
  obsolete.callback(); current.callback();
  assert.deepEqual(closed, ['HEARTBEAT_TIMEOUT']);
  assert.equal(clock.active.length, 0);
});

test('stop cancels both timers and a pending PONG cannot restart them', async () => {
  const clock = new Clock();
  const closed: string[] = [];
  let reply: (() => void) | undefined;
  const heartbeat = new Heartbeat({ request: (_type, metadata) => new Promise<Frame>(resolve => {
    reply = () => resolve(response(String(metadata.nonce)));
  }), close: code => closed.push(code) }, 'server', clock.options);
  await clock.advanceTo(15_000);
  const callbacks = clock.active.map(job => job.callback);
  heartbeat.stop(); heartbeat.stop();
  assert.equal(clock.active.length, 0);
  assert(reply); reply(); await nextTurn();
  for (const callback of callbacks) callback();
  await clock.advanceTo(90_000);
  assert.deepEqual(heartbeat.stats(), { sent: 1, received: 0, pending: false, ageMs: 90_000 });
  assert.deepEqual(closed, []);
  assert.equal(clock.active.length, 0);
});

test('a matching PONG at or after expiry cannot revive the peer when timer delivery is delayed', async () => {
  for (const at of [45_000, 45_001]) {
    const clock = new Clock();
    const closed: string[] = [];
    let reply: (() => void) | undefined;
    const heartbeat = new Heartbeat({ request: (_type, metadata) => new Promise<Frame>(resolve => {
      reply = () => resolve(response(String(metadata.nonce)));
    }), close: code => closed.push(code) }, 'server', clock.options);
    await clock.advanceTo(15_000);
    const callbacks = clock.active.map(job => job.callback);
    clock.now = at;
    assert(reply); reply(); await nextTurn();
    for (const callback of callbacks) callback();
    assert.deepEqual(closed, ['HEARTBEAT_TIMEOUT']);
    assert.equal(heartbeat.stats().received, 0);
    assert.equal(clock.active.length, 0);
  }
});
