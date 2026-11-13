import assert from 'node:assert/strict';
import { randomBytes, randomUUID, verify } from 'node:crypto';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { after, before, test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { Worker } from 'node:worker_threads';
import { build } from 'esbuild';
import { keyAuthBytes, KeySigner, type KeyEnrollment, type KeyFileSelection, type KeySignerOptions } from '../packages/security/src/index.js';
import { encryptedKeyFixture } from './helpers/encrypted-key-fixture.js';

let root: string, workerUrl: URL, selection: KeyFileSelection, valid: Awaited<ReturnType<typeof encryptedKeyFixture>>;
const password = 'key-worker-fixture-only';
before(async () => {
  await fs.mkdir('.runtime', { recursive: true, mode: 0o700 }); root = await fs.mkdtemp(resolve('.runtime/key-signer-'));
  workerUrl = pathToFileURL(join(root, 'key-worker.mjs'));
  await build({ entryPoints: ['packages/security/src/key-worker.ts'], outfile: join(root, 'key-worker.mjs'),
    bundle: true, platform: 'node', format: 'esm', target: 'node24' });
  valid = await encryptedKeyFixture(Buffer.from(password)); selection = await file(valid.pem);
});
after(async () => { await fs.rm(root, { recursive: true, force: true }); });
async function file(content: Uint8Array | string): Promise<KeyFileSelection> {
  const path = join(root, randomUUID()); await fs.writeFile(path, content, { mode: 0o600 });
  const info = await fs.lstat(path, { bigint: true }); return { path, identity: { dev: String(info.dev), ino: String(info.ino) } };
}
const receipt = (): KeyEnrollment => ({ schemaVersion: 1, algorithm: 'ed25519', username: 'alice', userId: randomUUID(), keyId: randomUUID(), fingerprint: valid.fingerprint });
function message(enrollment: KeyEnrollment): Buffer {
  return keyAuthBytes({ challengeId: randomUUID(), userId: enrollment.userId, keyId: enrollment.keyId, connectionId: randomUUID(),
    nonce: randomBytes(32).toString('hex'), expiryUnixSeconds: String(Math.floor(Date.now() / 1000) + 25) }, randomBytes(32));
}
function signer(t: TestContext, options: KeySignerOptions = {}): KeySigner {
  const value = new KeySigner({ workerUrl, ...options }); t.after(() => value.close()); return value;
}
async function fakeWorker(body: string): Promise<URL> {
  const path = join(root, `${randomUUID()}.mjs`);
  await fs.writeFile(path, `import { parentPort } from 'node:worker_threads';\n${body}\n`, { mode: 0o600 }); return pathToFileURL(path);
}
function deferred() { let resolve!: () => void; const promise = new Promise<void>(done => { resolve = done; }); return { promise, resolve }; }

test('a real Worker unlocks only the approved identity and signs the exact Ed25519 context', { timeout: 12000 }, async t => {
  const value = signer(t), enrollment = receipt(), secret = Buffer.from(password), wireMessages: unknown[] = [];
  const post = Worker.prototype.postMessage;
  const mock = t.mock.method(Worker.prototype, 'postMessage', function(this: Worker, ...args: Parameters<Worker['postMessage']>) {
    this.on('message', message => wireMessages.push(message)); return post.apply(this, args);
  });
  try {
    const unlocking = value.unlock(selection, enrollment, secret); assert(secret.every(byte => byte === 0));
    assert.deepEqual(value.stats(), { state: 'unlocking', workers: 1, active: 1, queued: 0 });
    const publicResult = await unlocking; assert.deepEqual(publicResult, enrollment); assert(Object.isFrozen(publicResult));
    assert.deepEqual(Object.keys(publicResult).sort(), Object.keys(enrollment).sort());
    const credential = value.credential(), input = message(enrollment), original = Buffer.from(input);
    assert(Object.isFrozen(credential)); assert.equal(Object.keys(credential).length, 5);
    const signature = await credential.sign(input, new AbortController().signal);
    assert.equal(signature.byteLength, 64); assert(verify(null, input, valid.publicKey, signature)); assert.deepEqual(input, original);
    assert(wireMessages.every(item => {
      const reply = item as { result?: unknown };
      return reply.result === undefined || reply.result instanceof Uint8Array && reply.result.byteLength === 64
        || !!reply.result && Object.keys(reply.result).sort().join(',') === Object.keys(enrollment).sort().join(',');
    }));
    await value.lock(); assert.deepEqual(value.stats(), { state: 'locked', workers: 0, active: 0, queued: 0 });
    await assert.rejects(credential.sign(input, new AbortController().signal), { code: 'KEY_LOCKED' });
    await value.unlock(selection, enrollment, Buffer.from(password));
    await assert.rejects(credential.sign(input, new AbortController().signal), { code: 'KEY_LOCKED' });
    assert(verify(null, input, valid.publicKey, await value.credential().sign(input, new AbortController().signal)));
    await value.close(); await value.close(); await value.lock();
    await assert.rejects(credential.sign(input, new AbortController().signal), { code: 'KEY_CLOSED' });
    assert.throws(() => value.credential(), { code: 'KEY_CLOSED' });
    const closedSecret = Buffer.from(password);
    await assert.rejects(value.unlock(selection, enrollment, closedSecret), { code: 'KEY_CLOSED' }); assert(closedSecret.every(byte => byte === 0));
    t.diagnostic(`KEY_SIGNER_EVIDENCE ${JSON.stringify({ scenario: 'real-worker-signature', publicOnlyReplies: true, signatureBytes: 64,
      signatureVerified: true, callerPasswordCleared: true, staleCallbackRefusedAfterSameKeyReload: true, workersFinally: value.stats().workers })}`);
  } finally { mock.mock.restore(); }
});

test('one Worker and one pending request reject additional unlock/sign without a queue', { timeout: 12000 }, async t => {
  const value = signer(t), enrollment = receipt(), first = value.unlock(selection, enrollment, Buffer.from(password)), rejected = Buffer.from(password);
  await assert.rejects(value.unlock(selection, enrollment, rejected), { code: 'KEY_BUSY' }); assert(rejected.every(byte => byte === 0));
  assert.equal(value.stats().workers, 1); assert.equal(value.stats().active, 1); assert.equal(value.stats().queued, 0); await first;
  const credential = value.credential(), input = message(enrollment), signing = credential.sign(input, new AbortController().signal);
  await assert.rejects(credential.sign(input, new AbortController().signal), { code: 'KEY_BUSY' }); await signing;
  await assert.rejects(value.unlock(selection, enrollment, Buffer.from(password)), { code: 'KEY_BUSY' });
});

test('main event-loop timers continue during a real fixed-cost private-key unlock', { timeout: 12000 }, async t => {
  const value = signer(t); let ticks = 0, maximumDelay = 0, last = performance.now();
  const timer = setInterval(() => { const now = performance.now(); maximumDelay = Math.max(maximumDelay, now - last); last = now; ticks++; }, 5);
  const began = performance.now();
  try { await value.unlock(selection, receipt(), Buffer.from(password)); }
  finally { clearInterval(timer); }
  const elapsedMs = Math.round(performance.now() - began);
  assert(ticks >= 2); assert(maximumDelay < elapsedMs);
  t.diagnostic(`KEY_SIGNER_EVIDENCE ${JSON.stringify({ scenario: 'real-unlock-event-loop', elapsedMs, timerTicks: ticks,
    maximumTimerDelayMs: Math.round(maximumDelay), intervalMs: 5, scope: 'Local event-loop observation during real Worker startup, file read and PBKDF2 decryption; no production latency guarantee.' })}`);
});

for (const [name, expected] of [['wrong-password', 'KEY_UNLOCK_FAILED'], ['wrong-type', 'KEY_TYPE_INVALID'],
  ['wrong-fingerprint', 'KEY_FINGERPRINT_MISMATCH'], ['plain-label', 'KEY_FORMAT_INVALID'], ['unapproved-cost', 'KEY_PARAMETERS_INVALID']] as const) {
  test(`real unlock refuses ${name} and releases its Worker before returning`, { timeout: 12000 }, async t => {
    const value = signer(t); let enrollment = receipt(), input = selection;
    if (name === 'wrong-type') input = await file((await encryptedKeyFixture(Buffer.from(password), { type: 'ec' })).pem);
    if (name === 'wrong-fingerprint') enrollment = { ...enrollment, fingerprint: '0'.repeat(64) };
    if (name === 'plain-label') input = await file('-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n');
    if (name === 'unapproved-cost') input = await file((await encryptedKeyFixture(Buffer.from(password), { iterations: 1 })).pem);
    const secret = Buffer.from(name === 'wrong-password' ? 'incorrect-fixture-only' : password);
    await assert.rejects(value.unlock(input, enrollment, secret), { code: expected, message: expected });
    assert(secret.every(byte => byte === 0)); assert.equal(value.stats().workers, 0); assert.equal(value.stats().state, 'locked');
    assert.throws(() => value.credential(), { code: 'KEY_LOCKED' });
    await value.unlock(selection, receipt(), Buffer.from(password)); assert.equal(value.stats().state, 'unlocked');
  });
}

test('invalid inputs are rejected before any Worker is created and consumed password views are cleared', async t => {
  const value = signer(t), enrollment = receipt();
  for (const input of [Buffer.alloc(0), Buffer.alloc(1025, 1), new Uint8Array(new SharedArrayBuffer(4))]) {
    await assert.rejects(value.unlock(selection, enrollment, input), { code: 'KEY_BAD_INPUT' }); assert(input.every(byte => byte === 0));
  }
  const detached = new Uint8Array(10); structuredClone(detached, { transfer: [detached.buffer] });
  await assert.rejects(value.unlock(selection, enrollment, detached), { code: 'KEY_BAD_INPUT' });
  const secret = Buffer.from(password);
  await assert.rejects(value.unlock({ ...selection, path: 'relative' }, enrollment, secret), { code: 'KEY_BAD_INPUT' }); assert(secret.every(byte => byte === 0));
  await assert.rejects(value.unlock(selection, { ...enrollment, fingerprint: 'invalid' }, Buffer.from(password)), { code: 'KEY_ENROLLMENT_INVALID' });
  const controller = new AbortController(); controller.abort();
  await assert.rejects(value.unlock(selection, enrollment, Buffer.from(password), { signal: controller.signal }), { code: 'KEY_ABORTED' });
  assert.deepEqual(value.stats(), { state: 'locked', workers: 0, active: 0, queued: 0 });
  for (const options of [{ timeoutMs: 30001 }, { startTimeoutMs: 0 }, { workerUrl: new URL('https://example.invalid/key.js') }]) {
    assert.throws(() => new KeySigner(options), { code: 'KEY_BAD_INPUT' });
  }
});

for (const action of ['abort', 'lock', 'close'] as const) {
  test(`${action} synchronously invalidates pending unlock and holds its only slot until exit`, { timeout: 12000 }, async t => {
    const value = signer(t), enrollment = receipt(), controller = new AbortController();
    const unlocking = value.unlock(selection, enrollment, Buffer.from(password), { signal: controller.signal });
    const refused = assert.rejects(unlocking, { code: action === 'close' ? 'KEY_CLOSED' : 'KEY_ABORTED' });
    let draining: Promise<void> | undefined;
    if (action === 'abort') controller.abort(); else draining = value[action]();
    assert.equal(value.stats().workers, 1); assert.equal(value.stats().state, action === 'close' ? 'closed' : 'locking');
    await assert.rejects(value.unlock(selection, enrollment, Buffer.from(password)), { code: action === 'close' ? 'KEY_CLOSED' : 'KEY_BUSY' });
    await refused; await draining; assert.equal(value.stats().workers, 0); assert.equal(value.stats().active, 0);
    if (action !== 'close') { await value.unlock(selection, enrollment, Buffer.from(password)); assert.equal(value.stats().state, 'unlocked'); }
  });
}

test('aborting an in-flight signature invalidates its credential and drains the actual Worker', { timeout: 12000 }, async t => {
  const value = signer(t), enrollment = receipt(); await value.unlock(selection, enrollment, Buffer.from(password));
  const credential = value.credential(), controller = new AbortController(), input = message(enrollment);
  const pending = credential.sign(input, controller.signal), refused = assert.rejects(pending, { code: 'KEY_ABORTED' }); controller.abort();
  await assert.rejects(credential.sign(input, new AbortController().signal), { code: 'KEY_LOCKED' });
  assert.equal(value.stats().workers, 1); await refused; assert.equal(value.stats().workers, 0);
});

test('unexpected exit of a genuinely unlocked Worker invalidates old callbacks across replacement', { timeout: 12000 }, async t => {
  const threads = new Set<Worker>();
  const post = Worker.prototype.postMessage;
  const mock = t.mock.method(Worker.prototype, 'postMessage', function(this: Worker, ...args: Parameters<Worker['postMessage']>) {
    threads.add(this); return post.apply(this, args);
  });
  try {
    const value = signer(t), enrollment = receipt(); await value.unlock(selection, enrollment, Buffer.from(password));
    const credential = value.credential(), input = message(enrollment), thread = [...threads][0]; assert(thread); await thread.terminate();
    assert.deepEqual(value.stats(), { state: 'locked', workers: 0, active: 0, queued: 0 });
    await assert.rejects(credential.sign(input, new AbortController().signal), { code: 'KEY_LOCKED' });
    await value.unlock(selection, enrollment, Buffer.from(password));
    await assert.rejects(credential.sign(input, new AbortController().signal), { code: 'KEY_LOCKED' });
    assert(verify(null, input, valid.publicKey, await value.credential().sign(input, new AbortController().signal)));
  } finally { mock.mock.restore(); }
});

test('a late successful unlock cannot revive a cancelled identity or free the slot before exit', { timeout: 12000 }, async t => {
  const url = await fakeWorker("parentPort.on('message', job => parentPort.postMessage({version:1,type:'result',id:job.id,ok:true,result:job.enrollment})); parentPort.postMessage({version:1,type:'ready'});");
  const value = signer(t, { workerUrl: url }), dispatched = deferred(), late = deferred(), controller = new AbortController();
  let lateReplies = 0, exited = false, settled = false;
  const post = Worker.prototype.postMessage, terminate = Worker.prototype.terminate;
  const sendMock = t.mock.method(Worker.prototype, 'postMessage', function(this: Worker, ...args: Parameters<Worker['postMessage']>) {
    this.on('message', (reply: { type?: string }) => { if (reply.type === 'result') { lateReplies++; late.resolve(); } });
    this.once('exit', () => { exited = true; }); const result = post.apply(this, args); dispatched.resolve(); return result;
  });
  const stopMock = t.mock.method(Worker.prototype, 'terminate', async function(this: Worker) { await delay(150); return terminate.call(this); });
  try {
    const enrollment = receipt(), unlocking = value.unlock(selection, enrollment, Buffer.from(password), { signal: controller.signal });
    const refused = assert.rejects(unlocking, { code: 'KEY_ABORTED' }).then(() => { settled = true; assert(exited); });
    await dispatched.promise; controller.abort(); await late.promise;
    assert.equal(lateReplies, 1); assert.equal(settled, false); assert.equal(exited, false);
    assert.deepEqual(value.stats(), { state: 'locking', workers: 1, active: 1, queued: 0 });
    assert.throws(() => value.credential(), { code: 'KEY_LOCKED' });
    await assert.rejects(value.unlock(selection, enrollment, Buffer.from(password)), { code: 'KEY_BUSY' });
    await refused; assert.equal(value.stats().workers, 0);
    t.diagnostic(`KEY_SIGNER_EVIDENCE ${JSON.stringify({ scenario: 'late-unlock-generation', scope: 'Controlled Worker public-only result and delayed actual termination.',
      lateRepliesObserved: lateReplies, lateResultActivated: false, slotHeldUntilExit: true, rejectionAfterExit: true, workersFinally: value.stats().workers })}`);
  } finally { sendMock.mock.restore(); stopMock.mock.restore(); }
});

for (const variant of ['startup-timeout', 'request-timeout', 'early-exit', 'worker-error', 'wrong-id', 'wrong-enrollment', 'secret-field', 'bad-signature'] as const) {
  test(`a controlled ${variant} fails closed and never exposes Worker details`, { timeout: 12000 }, async t => {
    const bodies = {
      'startup-timeout': 'setInterval(() => {}, 1000);',
      'request-timeout': "parentPort.on('message', () => {}); parentPort.postMessage({version:1,type:'ready'});",
      'early-exit': 'process.exit(0);',
      'worker-error': "throw new Error('sensitive-native-path-and-key-marker');",
      'wrong-id': "parentPort.on('message', job => parentPort.postMessage({version:1,type:'result',id:job.id+1,ok:true,result:job.enrollment})); parentPort.postMessage({version:1,type:'ready'});",
      'wrong-enrollment': "parentPort.on('message', job => parentPort.postMessage({version:1,type:'result',id:job.id,ok:true,result:{...job.enrollment,username:'other'}})); parentPort.postMessage({version:1,type:'ready'});",
      'secret-field': "parentPort.on('message', job => parentPort.postMessage({version:1,type:'result',id:job.id,ok:true,result:{...job.enrollment,privateKey:'forbidden'}})); parentPort.postMessage({version:1,type:'ready'});",
      'bad-signature': "parentPort.on('message', job => parentPort.postMessage({version:1,type:'result',id:job.id,ok:true,result:job.type==='unlock'?job.enrollment:new Uint8Array(65)})); parentPort.postMessage({version:1,type:'ready'});",
    };
    const value = signer(t, { workerUrl: await fakeWorker(bodies[variant]), timeoutMs: variant === 'request-timeout' ? 1500 : 5000,
      startTimeoutMs: variant === 'startup-timeout' ? 150 : 5000 });
    const enrollment = receipt(), unlocking = value.unlock(selection, enrollment, Buffer.from(password));
    const code = variant.endsWith('timeout') ? 'KEY_TIMEOUT' : 'KEY_WORKER_FAILED';
    if (variant === 'bad-signature') {
      await unlocking; await assert.rejects(value.credential().sign(message(enrollment), new AbortController().signal), { code, message: code });
    } else await assert.rejects(unlocking, { code, message: code });
    assert.deepEqual(value.stats(), { state: 'locked', workers: 0, active: 0, queued: 0 });
    assert.throws(() => value.credential(), { code: 'KEY_LOCKED' });
  });
}

for (const boundary of ['prefix', 'user', 'key', 'challenge', 'connection', 'expired', 'too-far', 'short', 'arbitrary'] as const) {
  test(`the real signing Worker rejects an invalid ${boundary} context`, { timeout: 12000 }, async t => {
    const value = signer(t), enrollment = receipt(); await value.unlock(selection, enrollment, Buffer.from(password));
    let input = message(enrollment);
    if (boundary === 'prefix') input[0] = input[0]! ^ 1;
    if (boundary === 'user') input[26] = input[26]! ^ 1;
    if (boundary === 'key') input[42] = input[42]! ^ 1;
    if (boundary === 'challenge') input.fill(0, 10, 26);
    if (boundary === 'connection') input.fill(0, 58, 74);
    if (boundary === 'expired') input.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000) - 1), 106);
    if (boundary === 'too-far') input.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000) + 60), 106);
    if (boundary === 'short') input = input.subarray(0, 145);
    if (boundary === 'arbitrary') input = Buffer.alloc(146, 0x41);
    await assert.rejects(value.credential().sign(input, new AbortController().signal), { code: 'KEY_BINDING_INVALID' });
  });
}
