import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';
import { test } from 'node:test';
import { AuthRateLimiter, PasswordService, SCRYPT_PARAMETERS, createDummyCredential } from '../packages/security/src/index.js';

const password = Buffer.from('G1-local-test-password');

test('password credentials use fixed scrypt parameters and reject wrong passwords', async () => {
  const service = new PasswordService();
  const credential = await service.hash(password);
  assert.equal(credential.algorithm, 'scrypt-v1');
  assert.equal(credential.salt.byteLength, 16);
  assert.equal(credential.hash.byteLength, 32);
  assert.equal(SCRYPT_PARAMETERS.N, 131072);
  assert.equal(SCRYPT_PARAMETERS.maxmem, 192 * 1024 ** 2);
  assert(await service.verify(password, credential));
  assert(!await service.verify(Buffer.from('wrong'), credential));
  assert(!await service.verify(password, createDummyCredential()));
  await assert.rejects(service.verify(password, { ...credential, hash: new Uint8Array(1) }), { code: 'INVALID_CREDENTIAL' });
  await assert.rejects(service.hash(new Uint8Array()), { code: 'INVALID_PASSWORD' });
  await assert.rejects(service.hash(new Uint8Array(1025)), { code: 'INVALID_PASSWORD' });
  service.close();
  await assert.rejects(service.hash(password), { code: 'KDF_CLOSED' });
});

test('KDF bounds 2 active plus 8 waiting; cancellation retains native running slots', async () => {
  const service = new PasswordService();
  const controllers = Array.from({ length: 10 }, () => new AbortController());
  const pending = controllers.map(controller => service.hash(password, { signal: controller.signal })
    .then(() => 'completed', (error: unknown) => (error as { code: string }).code));
  assert.deepEqual(service.getStats(), { running: 2, queued: 8, closed: false });
  await assert.rejects(service.hash(password), { code: 'KDF_BUSY' });
  controllers[0]!.abort();
  assert.equal(await pending[0], 'KDF_ABORTED');
  assert.deepEqual(service.getStats(), { running: 2, queued: 8, closed: false });
  controllers[2]!.abort();
  assert.equal(await pending[2], 'KDF_ABORTED');
  assert.deepEqual(service.getStats(), { running: 2, queued: 7, closed: false });
  const replacement = service.hash(password);
  assert.deepEqual(service.getStats(), { running: 2, queued: 8, closed: false });
  await Promise.all([...pending, replacement]);
  assert.deepEqual(service.getStats(), { running: 0, queued: 0, closed: false });
});

test('KDF shutdown rejects pending callers but drains active native work before freeing slots', async () => {
  const service = new PasswordService();
  const first = service.hash(password).catch((error: { code: string }) => error.code);
  const second = service.hash(password).catch((error: { code: string }) => error.code);
  const third = service.hash(password).catch((error: { code: string }) => error.code);
  service.close();
  assert.deepEqual(await Promise.all([first, second, third]), ['KDF_CLOSED', 'KDF_CLOSED', 'KDF_CLOSED']);
  assert.deepEqual(service.getStats(), { running: 2, queued: 0, closed: true });
  const deadline = performance.now() + 5000;
  while (service.getStats().running > 0 && performance.now() < deadline) await delay(10);
  assert.equal(service.getStats().running, 0);
});

test('account rate limit applies across IPs and expires on a rolling window', () => {
  let now = 0;
  const limiter = new AuthRateLimiter({ now: () => now });
  for (let i = 0; i < 5; i++) assert(limiter.consume({ usernameKey: 'alice', remoteAddress: `127.0.0.${i + 1}` }).allowed);
  assert.deepEqual(limiter.consume({ usernameKey: 'alice', remoteAddress: '127.0.0.9' }),
    { allowed: false, reason: 'RATE_LIMITED', retryAfterMs: 60_000 });
  now = 59_999;
  assert(!limiter.consume({ usernameKey: 'alice', remoteAddress: '127.0.0.9' }).allowed);
  now = 60_000;
  assert(limiter.consume({ usernameKey: 'alice', remoteAddress: '127.0.0.9' }).allowed);
});

test('IP rate limit covers random users and IPv4-mapped addresses', () => {
  const limiter = new AuthRateLimiter({ now: () => 1 });
  for (let i = 0; i < 30; i++) assert(limiter.consume({ usernameKey: `u${i}`, remoteAddress: '127.0.0.1' }).allowed);
  assert.deepEqual(limiter.consume({ usernameKey: 'another', remoteAddress: '::ffff:127.0.0.1' }),
    { allowed: false, reason: 'RATE_LIMITED', retryAfterMs: 60_000 });
  assert.deepEqual(limiter.consume({ usernameKey: 'another', remoteAddress: '::FFFF:7F00:1' }),
    { allowed: false, reason: 'RATE_LIMITED', retryAfterMs: 60_000 });
});

test('equivalent IPv6 addresses share one limit and backward clocks do not reset budgets', () => {
  let now = 10;
  const limiter = new AuthRateLimiter({ now: () => now });
  for (let i = 0; i < 30; i++) assert(limiter.consume({ usernameKey: `u${i}`, remoteAddress: '2001:db8::1' }).allowed);
  now = 0;
  assert.deepEqual(limiter.consume({ usernameKey: 'another', remoteAddress: '2001:0DB8:0000:0000:0000:0000:0000:0001' }),
    { allowed: false, reason: 'RATE_LIMITED', retryAfterMs: 60_000 });
});

test('full limiter table refuses fresh keys without evicting live account budgets', () => {
  let now = 1;
  const limiter = new AuthRateLimiter({ maxEntries: 4, now: () => now });
  for (let i = 0; i < 5; i++) assert(limiter.consume({ usernameKey: 'alice', remoteAddress: '127.0.0.1' }).allowed);
  assert(limiter.consume({ usernameKey: 'bob', remoteAddress: '127.0.0.2' }).allowed);
  assert.equal(limiter.size, 4);
  assert.deepEqual(limiter.consume({ usernameKey: 'new', remoteAddress: '127.0.0.3' }),
    { allowed: false, reason: 'CAPACITY', retryAfterMs: 60_000 });
  assert.equal(limiter.size, 4);
  assert.equal(limiter.consume({ usernameKey: 'alice', remoteAddress: '127.0.0.1' }).allowed, false);
  now += 60_000;
  assert(limiter.consume({ usernameKey: 'new', remoteAddress: '127.0.0.3' }).allowed);
  assert.equal(limiter.size, 2);
});

test('invalid limiter and KDF budgets are rejected', () => {
  assert.throws(() => new AuthRateLimiter({ maxEntries: 4097 }), RangeError);
  assert.throws(() => new PasswordService({ maxConcurrent: 3 }), RangeError);
  assert.throws(() => new PasswordService({ maxQueued: 9 }), RangeError);
});
