import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { ServerFiles } from '../packages/storage/src/server-files.js';
import { UploadWriter, type UploadWriterOptions } from '../apps/server/src/transfers/upload-writer.js';

const digest = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
async function fixture(t: TestContext, size: number, prefix: Buffer, options: UploadWriterOptions) {
  await fs.mkdir('.runtime', { recursive: true, mode: 0o700 });
  const directory = await fs.mkdtemp(join(process.cwd(), '.runtime/writer-resume-'));
  const files = await ServerFiles.open(join(directory, 'data')), id = randomUUID(), file = await files.createStaging(id);
  t.after(async () => { await file.close(); await fs.rm(directory, { recursive: true, force: true }); });
  await file.writeFile(prefix); await file.sync();
  const hash = createHash('sha256').update(prefix);
  const writer = new UploadWriter(file, size, { ...options,
    initial: { durableOffset: prefix.length, durablePrefixSha256: digest(prefix), hash } });
  t.after(() => writer.abort());
  return { file, writer, hash, bytes: () => fs.readFile(join(directory, 'data/staging', `${id}.part`)) };
}

test('resumed upload starts at a verified non-block boundary and extends the full-file hash', async t => {
  const content = Buffer.alloc(270003); for (let i = 0; i < content.length; i++) content[i] = i % 251;
  const offset = 65539, points: number[] = [];
  const f = await fixture(t, content.length, content.subarray(0, offset), { checkpoint: async point => { points.push(point.durableOffset); } });
  assert.deepEqual(f.writer.snapshot(), { acceptedOffset: offset, writtenOffset: offset, durableOffset: offset,
    durablePrefixSha256: digest(content.subarray(0, offset)), sendLimit: offset, queuedBytes: 0, sealed: false });
  f.hash.update('caller mutation'); // Writer must own a detached copy.
  await assert.rejects(f.writer.receive(offset, Buffer.from([1])), { code: 'FLOW_CONTROL' });
  f.writer.grant(content.length);
  for (let at = offset; at < content.length; at += 65536) await f.writer.receive(at, content.subarray(at, at + 65536));
  assert.deepEqual(await f.writer.finish(), { durableOffset: content.length, durablePrefixSha256: digest(content) });
  assert.deepEqual(await f.bytes(), content); assert.equal(f.file.fd, -1);
  assert(points.every(point => point >= offset));
});

test('pause fences immediately, drains accepted writes, synchronizes metadata and closes without completion', async t => {
  let entered!: () => void, release!: () => void;
  const syncing = new Promise<void>(resolve => { entered = resolve; }), gate = new Promise<void>(resolve => { release = resolve; });
  t.after(() => release());
  const events: string[] = [], prefix = Buffer.from('prior');
  const f = await fixture(t, 1024, prefix, { checkpoint: async () => { events.push('metadata'); entered(); await gate; },
    committed: async () => { events.push('committed'); assert.equal(f.writer.snapshot().sealed, true); } });
  const original = f.file.sync.bind(f.file); f.file.sync = async () => { events.push('sync'); await original(); };
  f.writer.grant(1024);
  const writes = [f.writer.receive(5, Buffer.from('first')), f.writer.receive(10, Buffer.from('last'))];
  const pausing = f.writer.pause(); assert.equal(pausing, f.writer.pause());
  await assert.rejects(f.writer.receive(14, Buffer.from('x')), { code: 'BAD_STATE' });
  await assert.rejects(f.writer.finish(), { code: 'BAD_STATE' });
  await syncing; assert.equal(f.writer.snapshot().durableOffset, 5); assert.notEqual(f.file.fd, -1);
  release(); await Promise.all(writes);
  assert.deepEqual(await pausing, { durableOffset: 14, durablePrefixSha256: digest(Buffer.from('priorfirstlast')) });
  assert.deepEqual(events, ['sync', 'metadata', 'committed']); assert.equal(f.file.fd, -1);
  assert.equal(f.writer.snapshot().queuedBytes, 0); assert.deepEqual(await f.bytes(), Buffer.from('priorfirstlast'));
});

test('pause at zero or EOF is durable while finish and pause never race two checkpoint owners', async t => {
  for (const prefix of [Buffer.alloc(0), Buffer.from('complete')]) {
    let checkpoints = 0;
    const f = await fixture(t, prefix.length, prefix, { checkpoint: async () => { checkpoints++; } });
    const finishing = f.writer.finish(); await assert.rejects(f.writer.pause(), { code: 'BAD_STATE' });
    assert.deepEqual(await finishing, { durableOffset: prefix.length, durablePrefixSha256: digest(prefix) });
    assert.equal(checkpoints, 1);
  }
  const zero = await fixture(t, 20, Buffer.alloc(0), { checkpoint: async () => {} });
  assert.deepEqual(await zero.writer.pause(), { durableOffset: 0, durablePrefixSha256: digest(Buffer.alloc(0)) });
});

test('pause sync or metadata failure never advances durable progress or reports successful pause', async t => {
  for (const stage of ['sync', 'metadata']) {
    let notifications = 0, failures = 0;
    const error = Object.assign(new Error('isolated failure'), { code: 'STORAGE_UNAVAILABLE' });
    const f = await fixture(t, 100, Buffer.from('old'), { checkpoint: async () => { if (stage === 'metadata') throw error; },
      committed: async () => { notifications++; }, failed: () => { failures++; } });
    if (stage === 'sync') f.file.sync = async () => { throw error; };
    f.writer.grant(100); await f.writer.receive(3, Buffer.from('new'));
    await assert.rejects(f.writer.pause(), { code: 'STORAGE_UNAVAILABLE' });
    assert.equal(f.writer.snapshot().durableOffset, 3); assert.equal(notifications, 0); assert.equal(failures, 1);
    assert.equal(f.file.fd, -1); assert.equal(f.writer.snapshot().queuedBytes, 0);
  }
});

test('cancellation interrupts a pending pause without fabricating its success', async t => {
  let release!: () => void; const gate = new Promise<void>(resolve => { release = resolve; });
  t.after(() => release());
  const f = await fixture(t, 100, Buffer.from('old'), { checkpoint: async () => {} });
  const original = f.file.sync.bind(f.file); let syncing = false;
  f.file.sync = async () => { syncing = true; await gate; await original(); };
  f.writer.grant(100); await f.writer.receive(3, Buffer.from('new'));
  const paused = assert.rejects(f.writer.pause(), { code: 'CANCELLED' });
  while (!syncing) await delay(1);
  const aborted = f.writer.abort(); release(); await Promise.all([paused, aborted]);
  assert.equal(f.writer.snapshot().durableOffset, 3); assert.equal(f.file.fd, -1);
});

test('writer rejects invalid or mismatching initial checkpoints before accepting descriptor ownership', async t => {
  await fs.mkdir('.runtime', { recursive: true, mode: 0o700 });
  const directory = await fs.mkdtemp('.runtime/writer-invalid-'), filename = join(directory, 'part');
  const file = await fs.open(filename, 'wx+', 0o600); t.after(async () => { await file.close(); await fs.rm(directory, { recursive: true, force: true }); });
  const hashed = createHash('sha256').update('a');
  for (const initial of [
    { durableOffset: -1, durablePrefixSha256: digest(Buffer.from('a')), hash: hashed },
    { durableOffset: 11, durablePrefixSha256: digest(Buffer.from('a')), hash: hashed },
    { durableOffset: 0, durablePrefixSha256: digest(Buffer.from('a')), hash: hashed },
    { durableOffset: 1, durablePrefixSha256: digest(Buffer.from('b')), hash: hashed },
  ]) assert.throws(() => new UploadWriter(file, 10, { initial, checkpoint: async () => {} }), { code: 'INVALID_INPUT' });
  assert.notEqual(file.fd, -1);
});

test('cancellation during the committed observer prevents pause success while retaining the durable fact', async t => {
  let release!: () => void, entered!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; }), observing = new Promise<void>(resolve => { entered = resolve; });
  t.after(() => release());
  const f = await fixture(t, 100, Buffer.from('old'), { checkpoint: async () => {},
    committed: async () => { entered(); await gate; } });
  f.writer.grant(100); await f.writer.receive(3, Buffer.from('new'));
  const paused = assert.rejects(f.writer.pause(), { code: 'CANCELLED' });
  await observing;
  const aborted = f.writer.abort(); release(); await Promise.all([paused, aborted]);
  assert.equal(f.writer.snapshot().durableOffset, 6); assert.equal(f.file.fd, -1);
});

test('pause and finish both reject a cancellation that occurs during descriptor close', async t => {
  for (const action of ['pause', 'finish'] as const) {
    let release!: () => void, entered!: () => void;
    const gate = new Promise<void>(resolve => { release = resolve; }), closing = new Promise<void>(resolve => { entered = resolve; });
    t.after(() => release());
    const f = await fixture(t, action === 'finish' ? 3 : 100, Buffer.from('old'), { checkpoint: async () => {} });
    const original = f.file.close.bind(f.file);
    f.file.close = async () => { entered(); await gate; await original(); };
    const result = assert.rejects(f.writer[action](), { code: 'CANCELLED' });
    await closing; const aborted = f.writer.abort(); release(); await Promise.all([result, aborted]);
    assert.equal(f.writer.snapshot().durableOffset, 3); assert.equal(f.file.fd, -1);
  }
});
