import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { UserBandwidth, bandwidthCapacity, MIN_BANDWIDTH, MAX_BANDWIDTH, DEFAULT_BANDWIDTH } from '../packages/domain/src/bandwidth.js';

const block = 64 * 1024;
function fixture(rate = DEFAULT_BANDWIDTH) {
  let clock = 0; const budget = new UserBandwidth(() => clock), user = randomUUID();
  budget.configure(user, { uploadBps: rate, downloadBps: rate });
  const attach = (direction: 'upload' | 'download', owner = user) => { const id = randomUUID(); budget.attach(id, owner, direction); return id; };
  return { budget, user, attach, advance: (ms: number) => { clock += ms; } };
}
test('bandwidth capacity follows the approved range and rejects invalid rates', () => {
  assert.equal(bandwidthCapacity(MIN_BANDWIDTH), block); assert.equal(bandwidthCapacity(DEFAULT_BANDWIDTH), 1024 * 1024);
  assert.equal(bandwidthCapacity(MAX_BANDWIDTH), 1024 * 1024);
  for (const rate of [0, MIN_BANDWIDTH - 1, MAX_BANDWIDTH + 1, 65536.5, NaN, Infinity]) assert.throws(() => bandwidthCapacity(rate), { code: 'BANDWIDTH_INVALID' });
});
test('all tasks and replacement connections consume one user bucket, directions stay independent', () => {
  const f = fixture(MIN_BANDWIDTH), a = f.attach('upload'), b = f.attach('upload'), d = f.attach('download');
  assert(f.budget.take(a, block)); assert.equal(f.budget.take(b, block), false); assert(f.budget.take(d, block));
  f.budget.consumeUpload(a, block); f.budget.detach(a);
  const reconnected = f.attach('upload'); assert.equal(f.budget.take(reconnected, block), false);
  f.advance(500); assert.equal(f.budget.take(b, block), false); assert.equal(f.budget.delay(b, block), 500);
  f.advance(500); assert(f.budget.take(b, block)); assert.equal(f.budget.take(reconnected, block), false);
});
test('unconsumed upload permission is aggregated across tasks even after the bucket refills', () => {
  const f = fixture(MIN_BANDWIDTH), a = f.attach('upload'), b = f.attach('upload');
  assert(f.budget.take(a, block)); f.advance(10000);
  assert.equal(f.budget.take(b, block), false); assert.equal(f.budget.delay(b, block), null);
  f.budget.consumeUpload(a, 32768); assert.equal(f.budget.take(b, block), false);
  f.budget.consumeUpload(a, 32768); assert(f.budget.take(b, block)); assert.equal(f.budget.snapshot(f.user).pendingUpload, block);
});
test('rate decrease preserves already-issued permission and stops new grants until within capacity', () => {
  const f = fixture(), a = f.attach('upload'), b = f.attach('upload');
  for (let i = 0; i < 16; i++) assert(f.budget.take(a, block));
  f.budget.configure(f.user, { uploadBps: MIN_BANDWIDTH, downloadBps: MIN_BANDWIDTH });
  assert.equal(f.budget.snapshot(f.user).pendingUpload, 1024 * 1024); f.advance(2000);
  assert.equal(f.budget.take(b, block), false);
  for (let i = 0; i < 16; i++) f.budget.consumeUpload(a, block);
  assert(f.budget.take(b, block)); assert.equal(f.budget.snapshot(f.user).pendingUpload, block);
});
test('rate increase or repeated reconfiguration does not refill a depleted bucket', () => {
  const f = fixture(MIN_BANDWIDTH), d = f.attach('download'); assert(f.budget.take(d, block));
  f.advance(500); f.budget.configure(f.user, { uploadBps: MAX_BANDWIDTH, downloadBps: MAX_BANDWIDTH });
  assert.equal(f.budget.snapshot(f.user).downloadTokens, block / 2);
  for (let i = 0; i < 10; i++) f.budget.configure(f.user, { uploadBps: MAX_BANDWIDTH, downloadBps: MAX_BANDWIDTH });
  assert.equal(f.budget.snapshot(f.user).downloadTokens, block / 2);
});
test('cancel and new leases release outstanding credit but never refund charged tokens', () => {
  const f = fixture(MIN_BANDWIDTH), a = f.attach('upload'); assert(f.budget.take(a, block)); f.budget.detach(a); f.budget.detach(a);
  const b = f.attach('upload'); assert.equal(f.budget.snapshot(f.user).pendingUpload, 0); assert.equal(f.budget.take(b, block), false);
  f.advance(1000); assert(f.budget.take(b, block));
});
test('distinct users cannot spend each other\'s tokens or outstanding permission', () => {
  const f = fixture(MIN_BANDWIDTH), other = randomUUID(); f.budget.configure(other, { uploadBps: MIN_BANDWIDTH, downloadBps: DEFAULT_BANDWIDTH });
  const a = f.attach('upload'), b = f.attach('upload', other); assert(f.budget.take(a, block)); assert(f.budget.take(b, block));
  assert.equal(f.budget.snapshot(f.user).pendingUpload, block); assert.equal(f.budget.snapshot(other).pendingUpload, block);
});
test('monotonic refill ignores backward clock movement without minting a second interval', () => {
  const f = fixture(MIN_BANDWIDTH), d = f.attach('download'); assert(f.budget.take(d, block));
  f.advance(500); assert.equal(f.budget.snapshot(f.user).downloadTokens, block / 2);
  f.advance(-250); assert.equal(f.budget.snapshot(f.user).downloadTokens, block / 2);
  f.advance(500); assert.equal(f.budget.snapshot(f.user).downloadTokens, 3 * block / 4);
});
test('aggregate payload respects R*T+B under uneven time, reconnects and both directions', () => {
  const f = fixture(1024 * 1024), tasks = [f.attach('upload'), f.attach('upload'), f.attach('download'), f.attach('download')];
  const totals = [0, 0]; let elapsed = 0;
  for (let turn = 0; turn < 700; turn++) {
    const step = turn % 3 === 0 ? 17 : 5; f.advance(step); elapsed += step;
    for (let index = 0; index < tasks.length; index++) {
      if (f.budget.take(tasks[index]!, block)) { totals[index < 2 ? 0 : 1]! += block; if (index < 2) f.budget.consumeUpload(tasks[index]!, block); }
    }
    for (const total of totals) assert(total <= 1024 * 1024 * elapsed / 1000 + 1024 * 1024);
    if (turn % 31 === 0) { f.budget.detach(tasks[0]!); tasks[0] = f.attach('upload'); }
  }
});
test('task and user maps are bounded and depleted idle users cannot be evicted to mint bursts', () => {
  const f = fixture(MIN_BANDWIDTH), tasks = Array.from({ length: 32 }, () => f.attach('download'));
  assert.throws(() => f.attach('upload'), { code: 'BANDWIDTH_LIMIT' }); tasks.forEach(id => f.budget.detach(id));
  const budget = new UserBandwidth(() => 0), owners = Array.from({ length: 4096 }, () => randomUUID());
  for (const user of owners) { budget.configure(user, { uploadBps: MIN_BANDWIDTH, downloadBps: MIN_BANDWIDTH });
    const task = randomUUID(); budget.attach(task, user, 'download'); assert(budget.take(task, block)); budget.detach(task); }
  assert.throws(() => budget.configure(randomUUID(), { uploadBps: MIN_BANDWIDTH, downloadBps: MIN_BANDWIDTH }), { code: 'BANDWIDTH_LIMIT' });
  assert.equal(budget.stats().users, 4096);
});
test('invalid consumption, missing ownership and partial overspend cannot corrupt balances', () => {
  const f = fixture(MIN_BANDWIDTH), a = f.attach('upload'), d = f.attach('download');
  for (const bytes of [0, -1, 1.5, block + 1, Infinity]) assert.throws(() => f.budget.take(a, bytes), { code: 'BANDWIDTH_INVALID' });
  assert.throws(() => f.budget.consumeUpload(a, 1), { code: 'BANDWIDTH_INVALID' }); assert.throws(() => f.budget.consumeUpload(d, 1), { code: 'BANDWIDTH_INVALID' });
  assert.throws(() => f.budget.take(randomUUID(), 1), { code: 'BANDWIDTH_UNKNOWN' }); assert.equal(f.budget.snapshot(f.user).pendingUpload, 0);
});

test('a ready task keeps its turn across token timers and faster peer callbacks', () => {
  const f = fixture(MIN_BANDWIDTH), fast = f.attach('download'), slow = f.attach('download');
  assert(f.budget.take(fast, block)); assert.equal(f.budget.take(slow, block), false);
  for (let turn = 0; turn < 10; turn++) assert.equal(f.budget.take(fast, block), false);
  f.advance(1000); assert.equal(f.budget.take(fast, block), false); assert.equal(f.budget.delay(fast, block), null);
  assert(f.budget.take(slow, block)); f.advance(1000); assert(f.budget.take(fast, block));
});
test('a task that loses flow permission withdraws its turn without blocking eligible peers', () => {
  const f = fixture(MIN_BANDWIDTH), a = f.attach('upload'), b = f.attach('upload');
  assert(f.budget.take(a, block)); f.budget.consumeUpload(a, block); assert.equal(f.budget.take(a, block), false); assert.equal(f.budget.take(b, block), false);
  f.budget.withdraw(a); f.advance(1000); assert(f.budget.take(b, block));
});
