import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { ServerFiles } from '../packages/storage/src/server-files.js';
import { UploadWriter, type DurablePoint, type UploadWriterOptions } from '../apps/server/src/transfers/upload-writer.js';

const digest = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
async function fixture(t: TestContext, size: number, options: UploadWriterOptions) {
  const directory = await fs.mkdtemp(join(process.cwd(), '.runtime/writer-'));
  const files = await ServerFiles.open(join(directory, 'data'));
  const id = randomUUID(); const file = await files.createStaging(id);
  const writer = new UploadWriter(file, size, options);
  t.after(async () => { await writer.abort(); await fs.rm(directory, { recursive: true, force: true }); });
  return { file, writer, bytes: () => fs.readFile(join(directory, 'data/staging', `${id}.part`)) };
}

test('upload FINISH fences new DATA and waits for all writes, file sync and database checkpoint', async t => {
  const content = Buffer.alloc(512 * 1024, 37); const points: DurablePoint[] = [];
  let release!: () => void; const gate = new Promise<void>(resolve => { release = resolve; });
  const f = await fixture(t, content.length, { checkpoint: async point => { await gate; points.push(point); } });
  f.writer.grant(content.length);
  const pending = [];
  for (let offset = 0; offset < content.length; offset += 65536) pending.push(f.writer.receive(offset, content.subarray(offset, offset + 65536)));
  let finished = false;
  const finishing = f.writer.finish().then(point => { finished = true; return point; });
  await assert.rejects(f.writer.receive(content.length, Buffer.from([1])), { code: 'BAD_STATE' });
  await delay(20);
  assert.equal(finished, false); assert.equal(f.writer.snapshot().durableOffset, 0);
  release(); await Promise.all(pending); const point = await finishing;
  assert.equal(point.durableOffset, content.length); assert.equal(point.durablePrefixSha256, digest(content));
  assert.deepEqual(await f.bytes(), content); assert.equal(f.file.fd, -1);
  assert.equal(f.writer.snapshot().queuedBytes, 0);
  assert.deepEqual(points.map(value => value.durableOffset), [262144, 524288, 524288]);
});

test('upload credit is absolute, bounded and advances only after persisted checkpoints', async t => {
  const f = await fixture(t, 2 * 1024 ** 2, { checkpoint: async () => {} });
  assert.throws(() => f.writer.grant(1024 ** 2 + 1), { code: 'FLOW_CONTROL' });
  f.writer.grant(65536); f.writer.grant(65536);
  await assert.rejects(f.writer.receive(1, Buffer.alloc(1)), { code: 'FLOW_CONTROL' });
  await assert.rejects(f.writer.receive(0, Buffer.alloc(65537)), { code: 'FLOW_CONTROL' });
  await f.writer.receive(0, Buffer.alloc(65536));
  await assert.rejects(f.writer.receive(65536, Buffer.alloc(1)), { code: 'FLOW_CONTROL' });
  assert.throws(() => f.writer.grant(1), { code: 'FLOW_CONTROL' });
  assert.equal(f.writer.snapshot().acceptedOffset, 65536);
});

test('short upload batches checkpoint on time and notify only after persistence, allowing fresh credit', async t => {
  const events: string[] = [];
  const f = await fixture(t, 1024 ** 2 + 100, { checkpointMs: 5,
    checkpoint: async () => { events.push('db'); },
    committed: async point => { events.push('notify'); f.writer.grant(point.durableOffset + 1024 ** 2); },
  });
  const originalSync = f.file.sync.bind(f.file);
  f.file.sync = async () => { events.push('sync'); await originalSync(); };
  f.writer.grant(100); await f.writer.receive(0, Buffer.alloc(100));
  const deadline = performance.now() + 2000;
  while (events.length < 3 && performance.now() < deadline) await delay(5);
  assert.deepEqual(events, ['sync', 'db', 'notify']);
  assert.equal(f.writer.snapshot().durableOffset, 100);
  assert.equal(f.writer.snapshot().sendLimit, 1024 ** 2 + 100);
});

test('failed checkpoint prevents acknowledgment, poisons later writes and never fabricates durable progress', async t => {
  const failed: Error[] = []; let notified = false;
  const f = await fixture(t, 10, { checkpoint: async () => { throw Object.assign(new Error('failure'), { code: 'DB_UNAVAILABLE' }); },
    committed: async () => { notified = true; }, failed: error => failed.push(error) });
  f.writer.grant(10);
  await assert.rejects(f.writer.receive(0, Buffer.alloc(10)), { code: 'DB_UNAVAILABLE' });
  assert.equal(f.writer.snapshot().durableOffset, 0); assert.equal(notified, false); assert.equal(failed.length, 1);
  await assert.rejects(f.writer.finish(), { code: 'DB_UNAVAILABLE' });
  assert.equal(f.file.fd, -1);
});

test('empty files use the durable finish path; incomplete files and cancellation cannot finish successfully', async t => {
  let checkpoints = 0;
  const empty = await fixture(t, 0, { checkpoint: async () => { checkpoints++; } });
  empty.writer.grant(0);
  assert.deepEqual(await empty.writer.finish(), { durableOffset: 0, durablePrefixSha256: digest(Buffer.alloc(0)) });
  assert.equal(checkpoints, 1);
  const partial = await fixture(t, 2, { checkpoint: async () => {} });
  partial.writer.grant(2); await partial.writer.receive(0, Buffer.from([1]));
  await assert.rejects(partial.writer.finish(), { code: 'SIZE_MISMATCH' });
  const cancelled = await fixture(t, 1, { checkpoint: async () => {} });
  await cancelled.writer.abort();
  await assert.rejects(cancelled.writer.receive(0, Buffer.from([1])), { code: 'CANCELLED' });
  await assert.rejects(cancelled.writer.finish(), { code: 'CANCELLED' });
});
