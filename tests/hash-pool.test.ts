import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { constants, fstat } from 'node:fs';
import { mkdir, mkdtemp, open, rm, stat, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { after, before, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { build } from 'esbuild';
import { HashPool, type HashPoolOptions, type HashRequest } from '../packages/storage/src/hash-pool.js';
import type { FileIdentity } from '../packages/storage/src/server-files.js';

let root: string;
let workerUrl: URL;
let bundledPoolUrl: URL;
let sequence = 0;
const pools = new Set<HashPool>();
const digest = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
const rawStat = promisify(fstat);
before(async () => {
  await mkdir('.runtime', { recursive: true, mode: 0o700 });
  root = await mkdtemp(resolve('.runtime/hash-test-'));
  const file = join(root, 'hash-worker.js');
  await build({ entryPoints: ['packages/storage/src/hash-worker.ts'], outfile: file, bundle: true, platform: 'node', format: 'esm', target: 'node24' });
  workerUrl = pathToFileURL(file);
  const poolFile = join(root, 'hash-pool.mjs');
  await build({ entryPoints: ['packages/storage/src/hash-pool.ts'], outfile: poolFile, bundle: true, platform: 'node', format: 'esm', target: 'node24' });
  bundledPoolUrl = pathToFileURL(poolFile);
});
after(async () => { await Promise.all([...pools].map(pool => pool.close())); await rm(root, { recursive: true, force: true }); });
function poolFor(options: HashPoolOptions = {}): HashPool {
  const pool = new HashPool({ workerUrl, ...options }); pools.add(pool); return pool;
}
async function source(bytes: Uint8Array = Buffer.from('content')) {
  const path = join(root, `source-${++sequence}`);
  await writeFile(path, bytes, { flag: 'wx', mode: 0o644 });
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  const before = await file.stat({ bigint: true });
  const identity: FileIdentity = { dev: before.dev.toString(), ino: before.ino.toString(), size: Number(before.size),
    mtimeNs: before.mtimeNs.toString(), ctimeNs: before.ctimeNs.toString() };
  return { path, file, identity };
}
async function reader(path: string) { return open(path, constants.O_RDONLY | constants.O_NOFOLLOW); }
async function fixtureWorker(code: string) {
  const path = join(root, `fixture-worker-${++sequence}.mjs`);
  await writeFile(path, code); return { path, url: pathToFileURL(path) };
}
async function waitUntil(condition: () => boolean): Promise<void> {
  for (let attempt = 0; attempt < 300; attempt += 1) { if (condition()) return; await new Promise(resolve => setTimeout(resolve, 10)); }
  assert.fail('Worker condition did not become true within three seconds');
}
const frozenWorker = `import {parentPort} from 'node:worker_threads';
let owned; parentPort.on('message', message => { owned=message.file; while(owned.fd >= 0) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0); });
parentPort.postMessage({version:1,type:'ready'});`;

test('real worker hashes full and prefix data with distinct length semantics and closes transferred handles', async () => {
  const pool = poolFor(); const bytes = Buffer.from('abcdef'); const input = await source(bytes);
  const result = await pool.hash(input.file, { mode: 'full', expectedSize: 6 }, { expectedIdentity: input.identity });
  assert.deepEqual(result, { mode: 'full', bytesHashed: 6, fileSize: 6, sha256: digest(bytes), identity: input.identity });
  assert.equal(input.file.fd, -1);
  const prefix = await pool.hash(await reader(input.path), { mode: 'prefix', prefixBytes: 3, expectedFileSize: 6 });
  assert.equal(prefix.bytesHashed, 3); assert.equal(prefix.fileSize, 6); assert.equal(prefix.sha256, digest(bytes.subarray(0, 3)));
  await assert.rejects(pool.hash(await reader(input.path), { mode: 'full', expectedSize: 3 }), { code: 'HASH_SIZE_MISMATCH' });
  await assert.rejects(pool.hash(await reader(input.path), { mode: 'prefix', prefixBytes: 3, expectedFileSize: 3 }), { code: 'HASH_SIZE_MISMATCH' });
  await assert.rejects(pool.hash(await reader(input.path), { mode: 'prefix', prefixBytes: 7 }), { code: 'HASH_SIZE_MISMATCH' });
  const zeroPrefix = await pool.hash(await reader(input.path), { mode: 'prefix', prefixBytes: 0 });
  assert.equal(zeroPrefix.bytesHashed, 0); assert.equal(zeroPrefix.fileSize, 6); assert.equal(zeroPrefix.sha256, digest(Buffer.alloc(0)));
  const empty = await source(Buffer.alloc(0));
  assert.equal((await pool.hash(empty.file, { mode: 'full', expectedSize: 0 })).sha256, digest(Buffer.alloc(0)));
  await pool.close();
});

test('invalid request and pre-aborted or closed admission consume and close the owned handle', async () => {
  const pool = poolFor();
  for (const request of [{ mode: 'full', prefixBytes: 1 }, { mode: 'prefix', prefixBytes: -1 }, { mode: 'full', expectedSize: 2 ** 40 }]) {
    const input = await source();
    await assert.rejects(pool.hash(input.file, request as HashRequest), { code: 'HASH_BAD_INPUT' });
    assert.equal(input.file.fd, -1);
  }
  const aborted = await source(); const controller = new AbortController(); controller.abort();
  await assert.rejects(pool.hash(aborted.file, { mode: 'full' }, { signal: controller.signal }), { code: 'HASH_ABORTED' });
  assert.equal(aborted.file.fd, -1);
  await pool.close(); const closed = await source();
  await assert.rejects(pool.hash(closed.file, { mode: 'full' }), { code: 'HASH_CLOSED' });
  assert.equal(closed.file.fd, -1);
  // A renderer path is not a file capability.
  // @ts-expect-error Runtime boundary must reject string paths.
  await assert.rejects(pool.hash(closed.path, { mode: 'full' }), { code: 'HASH_BAD_INPUT' });
});

test('a worker close failure waits for worker exit and cannot be hidden by cancellation', async t => {
  const input = await source(), descriptor = input.file.fd, marker = join(root, `close-entered-${++sequence}`);
  const fixture = await fixtureWorker(`import {parentPort} from 'node:worker_threads';
import {writeFile} from 'node:fs/promises';
parentPort.on('message', job => {
 job.file.close = async () => {
  await writeFile(${JSON.stringify(marker)}, 'entered');
  while (!Atomics.load(new Int32Array(job.cancel), 0)) await new Promise(done => setTimeout(done, 5));
  throw new Error('injected close failure');
 };
});
await import(${JSON.stringify(workerUrl.href)});`);
  const pool = poolFor({ workerUrl: fixture.url }), controller = new AbortController();
  t.after(() => pool.close());
  const hashing = assert.rejects(pool.hash(input.file, { mode: 'full' }, { signal: controller.signal }), { code: 'HASH_CLOSE_FAILED' });
  for (let attempt = 0; ; attempt++) {
    if (await stat(marker).then(() => true, () => false)) break;
    assert(attempt < 300); await new Promise(done => setTimeout(done, 10));
  }
  assert((await rawStat(descriptor)).isFile()); controller.abort();
  await hashing;
  assert.equal(pool.stats().workers, 0);
  await assert.rejects(rawStat(descriptor), { code: 'EBADF' });
  pool.assertCloseSafe();
});

test('main-thread close failure remains latched after the job and cancellation have gone', async t => {
  const input = await source(), originalClose = input.file.close.bind(input.file), pool = poolFor({ workers: 1, maxQueued: 1 });
  t.after(() => originalClose());
  input.file.close = async () => { throw new Error('native close at a private path'); };
  let release!: () => void;
  const blocked = pool.runBounded(() => new Promise<void>(done => { release = done; }));
  const controller = new AbortController();
  const queued = assert.rejects(pool.hash(input.file, { mode: 'full' }, { signal: controller.signal }),
    { code: 'HASH_CLOSE_UNCERTAIN', message: 'HASH_CLOSE_UNCERTAIN' });
  controller.abort(); await queued;
  assert.throws(() => pool.assertCloseSafe(), { code: 'HASH_CLOSE_UNCERTAIN' });
  input.file.close = originalClose; await originalClose(); release(); await blocked;
  assert.equal(pool.stats().pending, 0);
  assert.throws(() => pool.assertCloseSafe(), { code: 'HASH_CLOSE_UNCERTAIN' });
  await pool.close();
});

test('rolling scans share worker admission and retain permits until cancelled I/O drains', async () => {
  const pool = poolFor({ workers: 1, maxQueued: 1 });
  let release!: () => void, entered = false;
  const drain = new Promise<void>(resolve => { release = resolve; }), controller = new AbortController();
  const prefix = pool.runBounded(async signal => {
    entered = true; await drain;
    if (signal.aborted) throw new Error('drained');
    return 1;
  }, { signal: controller.signal }).then(() => 'unexpected', (error: { code: string }) => error.code);
  assert(entered); const input = await source();
  const hash = pool.hash(input.file, { mode: 'full' });
  assert.deepEqual(pool.stats(), { active: 1, queued: 1, workers: 0, pending: 2, closing: false });
  await assert.rejects(pool.runBounded(async () => 2), { code: 'HASH_QUEUE_FULL' });
  controller.abort();
  assert.equal(pool.stats().active, 1); assert.equal(pool.stats().queued, 1);
  release(); assert.equal(await prefix, 'HASH_ABORTED');
  assert.equal((await hash).sha256, digest(Buffer.from('content'))); assert.equal(input.file.fd, -1);
  await pool.close(); assert.equal(pool.stats().pending, 0);
});

test('pool admits exactly two active and eight queued jobs; cancellation frees one bounded slot', async () => {
  const fixture = await fixtureWorker(frozenWorker);
  const pool = poolFor({ workerUrl: fixture.url, abortGraceMs: 30 });
  const input = await source(); await input.file.close();
  const controllers: AbortController[] = []; const results: Promise<string>[] = [];
  for (let index = 0; index < 10; index += 1) {
    const controller = new AbortController(); controllers.push(controller);
    results.push(pool.hash(await reader(input.path), { mode: 'full' }, { signal: controller.signal }).then(() => 'ok', (error: { code: string }) => error.code));
  }
  assert.deepEqual(pool.stats(), { active: 2, queued: 8, workers: 2, pending: 10, closing: false });
  const refused = await reader(input.path);
  await assert.rejects(pool.hash(refused, { mode: 'full' }), { code: 'HASH_QUEUE_FULL' });
  assert.equal(refused.fd, -1);
  controllers[5]!.abort(); assert.equal(await results[5], 'HASH_ABORTED');
  assert.equal(pool.stats().queued, 7);
  results.push(pool.hash(await reader(input.path), { mode: 'full' }).then(() => 'ok', (error: { code: string }) => error.code));
  assert.equal(pool.stats().queued, 8);
  const firstClose = pool.close(); const secondClose = pool.close(); assert.equal(firstClose, secondClose);
  await firstClose;
  assert.equal((await Promise.all(results)).filter(code => code === 'HASH_CLOSED').length, 10);
  assert.deepEqual(pool.stats(), { active: 0, queued: 0, workers: 0, pending: 0, closing: true });
});

test('abort terminates a frozen worker, closes its transferred descriptor, and recovers capacity', async () => {
  const fixture = await fixtureWorker(frozenWorker);
  const pool = poolFor({ workerUrl: fixture.url, workers: 1, maxQueued: 0, abortGraceMs: 30 });
  const input = await source(); const fd = input.file.fd; const controller = new AbortController();
  const outcome = pool.hash(input.file, { mode: 'full' }, { signal: controller.signal }).then(() => 'ok', (error: { code: string }) => error.code);
  await waitUntil(() => input.file.fd === -1);
  controller.abort(); assert.equal(await outcome, 'HASH_ABORTED');
  await assert.rejects(rawStat(fd), { code: 'EBADF' });
  assert.equal(pool.stats().workers, 0);
  await writeFile(fixture.path, `import ${JSON.stringify(workerUrl.href)};`);
  const recovered = await pool.hash(await reader(input.path), { mode: 'full' });
  assert.equal(recovered.sha256, digest(Buffer.from('content')));
  await pool.close();
});

test('worker crash closes the transferred descriptor and the next job uses a replacement worker', async () => {
  const fixture = await fixtureWorker(`import {parentPort} from 'node:worker_threads';
parentPort.on('message', () => { throw new Error('private /secret/path'); });
parentPort.postMessage({version:1,type:'ready'});`);
  const pool = poolFor({ workerUrl: fixture.url, workers: 1 });
  const input = await source(); const fd = input.file.fd;
  await assert.rejects(pool.hash(input.file, { mode: 'full' }), (error: unknown) => {
    assert.equal((error as { code: string }).code, 'HASH_WORKER_FAILED'); assert.doesNotMatch(String(error), /secret|private/); return true;
  });
  await assert.rejects(rawStat(fd), { code: 'EBADF' });
  assert.equal(pool.stats().workers, 0);
  await writeFile(fixture.path, `import ${JSON.stringify(workerUrl.href)};`);
  assert.equal((await pool.hash(await reader(input.path), { mode: 'full' })).fileSize, 7);
  await pool.close();
});

test('job timeout and worker startup timeout are bounded and reclaim their handles', async () => {
  const frozen = await fixtureWorker(frozenWorker);
  const pool = poolFor({ workerUrl: frozen.url, timeoutMs: 150, abortGraceMs: 20 });
  const input = await source();
  await assert.rejects(pool.hash(input.file, { mode: 'full' }), { code: 'HASH_TIMEOUT' });
  assert.equal(pool.stats().pending, 0); await pool.close();
  const neverReady = await fixtureWorker(`Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0);`);
  const other = poolFor({ workerUrl: neverReady.url, startTimeoutMs: 30, abortGraceMs: 20 });
  const another = await source();
  await assert.rejects(other.hash(another.file, { mode: 'full' }), { code: 'HASH_WORKER_FAILED' });
  assert.equal(another.file.fd, -1); await other.close();
});

test('worker validates expected identity and ordinary file type before scanning', async () => {
  const pool = poolFor(); const input = await source();
  await assert.rejects(pool.hash(input.file, { mode: 'full' }, { expectedIdentity: { ...input.identity, ino: '999999999999' } }), { code: 'HASH_FILE_CHANGED' });
  const directory = await open(root, constants.O_RDONLY | constants.O_DIRECTORY);
  await assert.rejects(pool.hash(directory, { mode: 'full' }), { code: 'HASH_FILE_UNSAFE' });
  assert.equal(directory.fd, -1); await pool.close();
});

test('every read and allocated read buffer are bounded to 64 KiB', async () => {
  const fixture = await fixtureWorker(`import {parentPort} from 'node:worker_threads';
parentPort.on('message', job => {
 const read=job.file.read.bind(job.file);
 job.file.read=async (buffer,offset,length,position) => {
  if(buffer.byteLength>65536 || length>65536 || position<0) throw new Error('Unbounded read');
  return read(buffer,offset,length,position);
 };
});
await import(${JSON.stringify(workerUrl.href)});`);
  const bytes = Buffer.alloc(2 * 1024 * 1024 + 71, 0xa3); const input = await source(bytes);
  const pool = poolFor({ workerUrl: fixture.url });
  const result = await pool.hash(input.file, { mode: 'full' });
  assert.equal(result.bytesHashed, bytes.length); assert.equal(result.sha256, digest(bytes));
  await pool.close();
});

test('a same-inode file modification during scanning fails the final identity check', async () => {
  const input = await source(Buffer.alloc(192 * 1024, 0x41));
  const fixture = await fixtureWorker(`import {parentPort} from 'node:worker_threads';
import {writeFile} from 'node:fs/promises';
parentPort.on('message', job => {
 const read=job.file.read.bind(job.file); let changed=false;
 job.file.read=async (...args) => {
  const result=await read(...args);
  if(!changed) { changed=true; await writeFile(${JSON.stringify(input.path)}, Buffer.alloc(192*1024,0x42)); }
  return result;
 };
});
await import(${JSON.stringify(workerUrl.href)});`);
  const pool = poolFor({ workerUrl: fixture.url });
  await assert.rejects(pool.hash(input.file, { mode: 'full' }, { expectedIdentity: input.identity }), { code: 'HASH_FILE_CHANGED' });
  assert.equal((await stat(input.path, { bigint: true })).ino.toString(), input.identity.ino);
  await pool.close();
});

test('passing one already-owned handle twice cannot close or steal its active job', async () => {
  const input = await source(Buffer.alloc(512 * 1024)); const pool = poolFor();
  const first = pool.hash(input.file, { mode: 'full' });
  await assert.rejects(pool.hash(input.file, { mode: 'full' }), { code: 'HASH_BAD_INPUT' });
  assert.equal((await first).fileSize, 512 * 1024);
  await pool.close();
});

test('pool rejects configuration above its hard concurrency and queue bounds', () => {
  for (const options of [{ workers: 3 }, { workers: 0 }, { maxQueued: 9 }, { maxQueued: -1 }, { timeoutMs: Infinity }, { abortGraceMs: 1001 }]) {
    assert.throws(() => new HashPool(options), { code: 'HASH_BAD_INPUT' });
  }
});

test('bundled pool resolves the colocated default hash-worker.js without an override', async () => {
  const bundled = await import(bundledPoolUrl.href) as { HashPool: typeof HashPool };
  const pool = new bundled.HashPool(); pools.add(pool);
  const input = await source(Buffer.from('default worker path'));
  const result = await pool.hash(input.file, { mode: 'full' });
  assert.equal(result.sha256, digest(Buffer.from('default worker path')));
  await pool.close();
});
