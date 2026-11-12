import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { CreditLedger } from '../packages/domain/src/credits.js';

test('reserved future credit stays charged through receive/write until durable acknowledgement', () => {
  const ledger = new CreditLedger({ taskBytes: 100, connectionBytes: 200, globalBytes: 400 });
  const task = randomUUID(); ledger.admit(task, randomUUID(), randomUUID());
  assert(ledger.reserve(task, 100));
  assert(!ledger.reserve(task, 1));
  assert.equal(ledger.available(task), 0);
  ledger.release(task, 40);
  assert.equal(ledger.stats().reservedBytes, 60);
  assert(ledger.reserve(task, 40));
  assert.throws(() => ledger.release(task, 101), { code: 'CREDIT_INVALID' });
  assert.equal(ledger.stats().reservedBytes, 100);
  ledger.remove(task); ledger.remove(task);
  assert.deepEqual(ledger.stats(), { activeTasks: 0, reservedBytes: 0, connections: 0, users: 0 });
});

test('all tasks on one connection share its byte limit and all connections share the global limit', () => {
  const ledger = new CreditLedger({ taskBytes: 100, connectionBytes: 150, globalBytes: 250 });
  const connection = randomUUID(), a = randomUUID(), b = randomUUID(), c = randomUUID();
  ledger.admit(a, connection, randomUUID()); ledger.admit(b, connection, randomUUID()); ledger.admit(c, randomUUID(), randomUUID());
  assert(ledger.reserve(a, 100)); assert.equal(ledger.available(b), 50);
  assert(!ledger.reserve(b, 51)); assert(ledger.reserve(b, 50));
  assert(ledger.reserve(c, 100)); assert.equal(ledger.stats().reservedBytes, 250);
  ledger.release(a, 20); assert.equal(ledger.available(b), 20);
  assert(ledger.reserve(b, 20)); assert.equal(ledger.stats().reservedBytes, 250);
});

test('the per-user task budget covers multiple connections and the global task budget is finite', () => {
  const ledger = new CreditLedger();
  const user = randomUUID();
  for (let i = 0; i < 4; i++) ledger.admit(randomUUID(), randomUUID(), user);
  assert.throws(() => ledger.admit(randomUUID(), randomUUID(), user), { code: 'TASK_LIMIT' });
  for (let i = 4; i < 32; i++) ledger.admit(randomUUID(), randomUUID(), randomUUID());
  assert.throws(() => ledger.admit(randomUUID(), randomUUID(), randomUUID()), { code: 'TASK_LIMIT' });
  assert.equal(ledger.stats().activeTasks, 32);
});

test('invalid budgets, duplicate tasks, unknown tasks and fractional byte claims fail without changing totals', () => {
  assert.throws(() => new CreditLedger({ globalBytes: 33 * 1024 * 1024 }), { code: 'CREDIT_INVALID' });
  assert.throws(() => new CreditLedger({ connectionBytes: 1 }), { code: 'CREDIT_INVALID' });
  const ledger = new CreditLedger(), task = randomUUID();
  ledger.admit(task, randomUUID(), randomUUID());
  assert.throws(() => ledger.admit(task, randomUUID(), randomUUID()), { code: 'CREDIT_INVALID' });
  for (const value of [-1, 0.5, NaN, Infinity]) assert.throws(() => ledger.reserve(task, value), { code: 'CREDIT_INVALID' });
  assert.throws(() => ledger.reserve(randomUUID(), 0), { code: 'TASK_UNKNOWN' });
  assert.equal(ledger.stats().reservedBytes, 0);
});

test('coercible UUID arrays cannot split one logical user or connection into multiple budgets', () => {
  const ledger = new CreditLedger(), id = randomUUID();
  for (let i = 0; i < 5; i++) {
    assert.throws(() => ledger.admit(randomUUID(), [id] as unknown as string, [id] as unknown as string), { code: 'CREDIT_INVALID' });
  }
  const hostile = { toString: () => { throw new Error('Must not coerce an untrusted identifier'); } };
  assert.throws(() => ledger.admit(hostile as unknown as string, id, id), { code: 'CREDIT_INVALID' });
  assert.equal(ledger.stats().activeTasks, 0);
});
