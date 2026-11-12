import assert from 'node:assert/strict';
import { test } from 'node:test';
import { AdmissionController, canonicalAddress, TokenBucket } from '../apps/server/src/admission.js';
import type { ResourceOverrides } from '../packages/domain/src/resources.js';

test('handshake admission counts TLS-incomplete sockets and releases permits exactly once', () => {
  let now = 0;
  const admission = new AdmissionController({ now: () => now });
  const tokens = Array.from({ length: 8 }, () => admission.acquire('127.0.0.1'));
  assert.throws(() => admission.acquire('::ffff:127.0.0.1'), { code: 'SERVER_BUSY' });
  admission.promote(tokens[0]!); admission.promote(tokens[0]!);
  assert.equal(admission.stats().unauthenticated, 7);
  const replacement = admission.acquire('127.0.0.1');
  now += 1000;
  for (const token of [...tokens, replacement]) { admission.release(token); admission.release(token); }
  assert.equal(admission.stats().connected, 0);
  assert.equal(admission.stats().unauthenticated, 0);
});

test('global unauthenticated limit and draining prevent new sockets', () => {
  const admission = new AdmissionController({ now: () => 0 });
  for (let i = 1; i <= 16; i++) admission.acquire(`127.0.0.${i}`);
  assert.throws(() => admission.acquire('127.0.0.17'), { code: 'SERVER_BUSY' });
  admission.drain();
  assert.throws(() => admission.acquire('127.0.0.18'), { code: 'SERVER_BUSY' });
});

test('authenticated connections remain within global64 and per-IP32 budgets', () => {
  let now = 0;
  const admission = new AdmissionController({ now: () => now });
  for (let i = 0; i < 64; i++) {
    now += 250;
    const token = admission.acquire(i < 32 ? '127.0.0.1' : '127.0.0.2');
    admission.promote(token);
  }
  now += 250;
  assert.throws(() => admission.acquire('127.0.0.3'), { code: 'SERVER_BUSY' });
  assert.equal(admission.stats().connected, 64);
  const perIp = new AdmissionController({ now: () => now });
  for (let i = 0; i < 32; i++) { now += 250; perIp.promote(perIp.acquire('127.0.0.1')); }
  now += 250;
  assert.throws(() => perIp.acquire('127.0.0.1'), { code: 'SERVER_BUSY' });
});

test('handshake rate is shared across IP spellings and idle IP records expire', () => {
  let now = 0;
  const admission = new AdmissionController({ now: () => now });
  for (let i = 0; i < 10; i++) admission.release(admission.acquire('::ffff:7f00:1'));
  assert.throws(() => admission.acquire('127.0.0.1'), { code: 'RATE_LIMITED' });
  now = 200;
  admission.release(admission.acquire('127.0.0.1'));
  now = 60_201;
  admission.acquire('127.0.0.2');
  assert.equal(admission.stats().addresses, 1);
  assert.equal(canonicalAddress('2001:0DB8:0:0:0:0:0:1'), '2001:db8::1');
});

test('token bucket never borrows future credit, exceeds burst, or refills on backward clock', () => {
  let now = 0;
  const bucket = new TokenBucket(5, 10, () => now);
  assert(bucket.take(10)); assert(!bucket.take());
  now = 100; assert(!bucket.take());
  now = 200; assert(bucket.take());
  now = 100; assert(!bucket.take());
  now = 400; assert(bucket.take());
  now = 100000; assert(!bucket.take(11)); assert(bucket.take(10)); assert(!bucket.take());
});

for (const key of ['maxConnections', 'maxUnauthenticatedConnections', 'maxAddressConnections', 'maxAddressUnauthenticatedConnections'] as const) {
  test(`tightened ${key}=2 rejects L+1 and releases its permit`, () => {
    const resources: ResourceOverrides = { [key]: 2 };
    const admission = new AdmissionController({ now: () => 0, resources });
    const addressScoped = key.startsWith('maxAddress');
    const authenticated = key === 'maxConnections' || key === 'maxAddressConnections';
    const first = admission.acquire('127.0.0.1'); if (authenticated) admission.promote(first);
    const second = admission.acquire(addressScoped ? '127.0.0.1' : '127.0.0.2'); if (authenticated) admission.promote(second);
    assert.throws(() => admission.acquire(addressScoped ? '::ffff:7f00:1' : '127.0.0.3'), { code: 'SERVER_BUSY' });
    assert.equal(admission.stats().connected, 2);
    admission.release(first);
    const replacement = admission.acquire('127.0.0.1');
    admission.release(second); admission.release(replacement);
    assert.equal(admission.stats().connected, 0); assert.equal(admission.stats().unauthenticated, 0);
  });
}

for (const scope of ['global', 'address'] as const) {
  test(`tightened ${scope} connection rate/burst rejects L+1 and refills only elapsed credit`, () => {
    let now = 0;
    const resources = scope === 'global' ? { connectionRate: 1, connectionBurst: 2 } : { addressConnectionRate: 1, addressConnectionBurst: 2 };
    const admission = new AdmissionController({ now: () => now, resources });
    admission.release(admission.acquire('127.0.0.1'));
    admission.release(admission.acquire(scope === 'global' ? '127.0.0.2' : '::ffff:7f00:1'));
    const address = scope === 'global' ? '127.0.0.3' : '127.0.0.1';
    assert.throws(() => admission.acquire(address), { code: 'RATE_LIMITED' });
    now = 999; assert.throws(() => admission.acquire(address), { code: 'RATE_LIMITED' });
    now = 1000; admission.release(admission.acquire(address));
    assert.throws(() => admission.acquire(address), { code: 'RATE_LIMITED' });
  });
}
