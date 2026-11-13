import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import fs, { type FileHandle } from 'node:fs/promises';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { LIMITS } from '../packages/domain/src/limits.js';
import { SourceFile } from '../packages/storage/src/client-files.js';
import { ServerFiles, writeAll } from '../packages/storage/src/server-files.js';

const digest = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
const blockBytes = 64 * 1024;
async function fixture(t: TestContext) {
  await fs.mkdir('.runtime', { recursive: true, mode: 0o700 });
  const root = await fs.mkdtemp(join(process.cwd(), '.runtime/resume-storage-'));
  const close: Array<() => Promise<void>> = [];
  t.after(async () => {
    const errors: unknown[] = [];
    for (const fn of close.reverse()) { try { await fn(); } catch (error) { errors.push(error); } }
    await fs.rm(root, { recursive: true, force: true });
    if (errors.length) throw new AggregateError(errors, 'Storage fixture close failed');
  });
  async function source(content: Buffer) {
    const path = join(root, randomUUID()); await fs.writeFile(path, content, { mode: 0o644 });
    const stat = await fs.lstat(path, { bigint: true });
    const file = await SourceFile.open(path, { dev: String(stat.dev), ino: String(stat.ino) });
    close.push(() => file.close()); return { path, file };
  }
  const keep = (file: FileHandle) => { close.push(() => file.close()); return file; };
  async function server() {
    const data = join(root, randomUUID()), files = await ServerFiles.open(data);
    async function staging(content: Buffer) {
      const id = randomUUID(), writer = keep(await files.createStaging(id));
      await writeAll(writer, content, 0); await writer.sync(); await writer.close();
      return { id, path: join(data, 'staging', `${id}.part`) };
    }
    return { data, files, staging };
  }
  return { root, source, server, keep };
}

function captureResetHandles(t: TestContext, files: ServerFiles, configure?: (file: FileHandle) => void) {
  const original = files.openStaging.bind(files), opened: FileHandle[] = [];
  const mock = t.mock.method(files, 'openStaging', async (id: string) => {
    const file = await original(id); opened.push(file); configure?.(file); return file;
  });
  t.after(async () => { for (const file of opened) await file.close(); });
  return { opened, restore: () => mock.mock.restore() };
}

test('source prefix rebuild supports zero, non-block and EOF continuation with one bounded read buffer', async t => {
  const f = await fixture(t), content = Buffer.alloc(blockBytes * 3 + 29, 0x6b), { file } = await f.source(content);
  const owned = (file as unknown as { file: FileHandle }).file;
  const originalRead = owned.read.bind(owned), reads: { length: number; position: number }[] = [];
  t.mock.method(owned, 'read', async (buffer: Buffer, offset: number, length: number, position: number) => {
    reads.push({ length, position }); return originalRead(buffer, offset, length, position);
  });
  for (const offset of [0, blockBytes + 17, content.length]) {
    reads.length = 0;
    const resumed = await file.rebuildPrefix({ offset, expectedSha256: digest(content.subarray(0, offset)) });
    assert.equal(resumed.sha256, digest(content.subarray(0, offset))); assert.deepEqual(resumed.identity, file.identity);
    assert(reads.every(read => read.length <= blockBytes));
    assert.equal(reads.reduce((sum, read) => sum + read.length, 0), offset);
    for (const [index, read] of reads.entries()) assert.equal(read.position, index * blockBytes);
    assert.equal(resumed.hash.copy().update(content.subarray(offset)).digest('hex'), digest(content));
    assert.equal(resumed.hash.update(content.subarray(offset)).digest('hex'), digest(content));
  }
  await file.verifyUnchanged(); assert.equal(owned.fd >= 0, true);
});

test('source prefix rebuild rejects a wrong prefix, changed source and invalid bounds without closing the source', async t => {
  const f = await fixture(t), content = Buffer.from('checked source prefix'), { file, path } = await f.source(content);
  await assert.rejects(file.rebuildPrefix({ offset: 8, expectedSha256: digest(Buffer.from('different')) }), { code: 'LOCAL_HASH_MISMATCH' });
  for (const offset of [-1, 1.5, NaN, content.length + 1]) {
    await assert.rejects(file.rebuildPrefix({ offset, expectedSha256: digest(content) }), { code: 'LOCAL_BAD_INPUT' });
  }
  await assert.rejects(file.rebuildPrefix({ offset: 0, expectedSha256: 'invalid' }), { code: 'LOCAL_BAD_INPUT' });
  await file.verifyUnchanged(); assert.equal((file as unknown as { file: FileHandle }).file.fd >= 0, true);
  await fs.writeFile(path, Buffer.alloc(content.length, 0x33));
  await assert.rejects(file.rebuildPrefix({ offset: 8, expectedSha256: digest(content.subarray(0, 8)) }), { code: 'LOCAL_CHANGED' });
});

test('source prefix rebuild honors pre-abort and mid-read abort without returning partial hash state', async t => {
  const f = await fixture(t), content = Buffer.alloc(2 * blockBytes + 1, 0x71), { file } = await f.source(content);
  const cancelled = new AbortController(); cancelled.abort();
  await assert.rejects(file.rebuildPrefix({ offset: content.length, expectedSha256: digest(content), signal: cancelled.signal }), { code: 'LOCAL_ABORTED' });
  const owned = (file as unknown as { file: FileHandle }).file, originalRead = owned.read.bind(owned), controller = new AbortController();
  let reads = 0;
  t.mock.method(owned, 'read', async (buffer: Buffer, offset: number, length: number, position: number) => {
    reads++; const result = await originalRead(buffer, offset, length, position); controller.abort(); return result;
  });
  await assert.rejects(file.rebuildPrefix({ offset: content.length, expectedSha256: digest(content), signal: controller.signal }), { code: 'LOCAL_ABORTED' });
  assert.equal(reads, 1); await file.verifyUnchanged(); assert.equal(owned.fd >= 0, true);
});

test('staging reset verifies both scans, preserves the inode and returns a live hash at zero, non-block and EOF offsets', async t => {
  const f = await fixture(t), { files, staging } = await f.server();
  const content = Buffer.from(Array.from({ length: 2 * blockBytes + 37 }, (_, index) => index % 251));
  const reads: { length: number; position: number; buffer: Buffer }[] = [];
  const captured = captureResetHandles(t, files, file => {
    const original = file.read.bind(file);
    t.mock.method(file, 'read', async (buffer: Buffer, offset: number, length: number, position: number) => {
      reads.push({ length, position, buffer }); return original(buffer, offset, length, position);
    });
  });
  for (const [bytes, offset] of [[content, 0], [content, blockBytes + 17], [content, content.length], [Buffer.alloc(0), 0]] as const) {
    const { id, path } = await staging(bytes), before = await fs.lstat(path, { bigint: true });
    const options = { offset, expectedPrefixSha256: digest(bytes.subarray(0, offset)), expectedSize: bytes.length };
    reads.length = 0;
    const reset = await files.resetStaging(id, options);
    assert.equal(reset.offset, offset); assert.equal(reset.sha256, options.expectedPrefixSha256);
    assert.equal(reset.identity.size, offset); assert.equal(reset.identity.ino, String(before.ino));
    assert.equal(reset.identity.dev, String(before.dev)); assert.equal(reset.file.fd >= 0, true);
    assert.equal((await reset.file.stat()).size, offset); assert.equal((await reset.file.stat()).mode & 0o7777, 0o600);
    assert(reads.every(read => read.length <= blockBytes));
    assert.equal(reads.reduce((total, read) => total + read.length, 0), offset * 2);
    assert.equal(new Set(reads.map(read => read.buffer)).size, offset ? 2 : 0);
    const positions = Array.from({ length: Math.ceil(offset / blockBytes) }, (_, index) => index * blockBytes);
    assert.deepEqual(reads.map(read => read.position), [...positions, ...positions]);
    assert.equal(reset.hash.copy().update(bytes.subarray(offset)).digest('hex'), digest(bytes));
    await reset.file.close();
    const repeated = await files.resetStaging(id, options);
    assert.equal(repeated.identity.ino, reset.identity.ino); assert.equal(repeated.sha256, reset.sha256);
    await writeAll(repeated.file, bytes.subarray(offset), offset); await repeated.file.sync();
    assert.equal(repeated.hash.update(bytes.subarray(offset)).digest('hex'), digest(bytes));
    await repeated.file.close(); assert.deepEqual(await fs.readFile(path), bytes);
  }
  assert(captured.opened.every(file => file.fd === -1));
});

test('object resume rebuilds a bounded live prefix without changing the immutable object', async t => {
  const f = await fixture(t), { files, staging, data } = await f.server();
  const content = Buffer.from(Array.from({ length: blockBytes * 2 + 39 }, (_, i) => i % 251));
  const staged = await staging(content), objectId = randomUUID();
  await files.publish(staged.id, objectId); await files.removeStaging(staged.id);
  const path = join(data, 'objects', objectId.slice(0, 2), objectId), before = await fs.stat(path, { bigint: true });
  const expectedIdentity = { dev: String(before.dev), ino: String(before.ino), size: content.length,
    mtimeNs: String(before.mtimeNs), ctimeNs: String(before.ctimeNs) };
  for (const offset of [0, blockBytes + 17, content.length]) {
    const state = await files.openObjectResumeState(objectId, { offset, expectedSize: content.length, expectedIdentity,
      expectedPrefixSha256: digest(content.subarray(0, offset)) });
    try {
      assert.equal(state.offset, offset); assert.deepEqual(state.identity, expectedIdentity);
      assert.equal(state.hash.update(content.subarray(offset)).digest('hex'), digest(content));
      await assert.rejects(state.file.truncate(0), { code: 'EINVAL' });
    } finally { await state.file.close(); }
  }
  const after = await fs.stat(path, { bigint: true });
  for (const field of ['ino', 'size', 'mtimeNs', 'ctimeNs'] as const) assert.equal(after[field], before[field]);
  assert.deepEqual(await fs.readFile(path), content);
  await assert.rejects(files.openObjectResumeState(objectId, { offset: 1, expectedSize: content.length, expectedIdentity,
    expectedPrefixSha256: 'f'.repeat(64) }), { code: 'STORAGE_HASH_MISMATCH' });
  await assert.rejects(files.openObjectResumeState(objectId, { offset: 0, expectedSize: content.length,
    expectedIdentity: { ...expectedIdentity, ino: '0' }, expectedPrefixSha256: digest(Buffer.alloc(0)) }), { code: 'STORAGE_CHANGED' });
});

test('object resume captures caller inputs and closes a cancelled prefix scan', async t => {
  const f = await fixture(t), { files, staging } = await f.server(), content = Buffer.alloc(blockBytes * 2, 0x63);
  const staged = await staging(content), objectId = randomUUID(); await files.publish(staged.id, objectId);
  const file = await files.openObject(objectId), stat = await file.stat({ bigint: true }); await file.close();
  const expectedIdentity = { dev: String(stat.dev), ino: String(stat.ino), size: content.length,
    mtimeNs: String(stat.mtimeNs), ctimeNs: String(stat.ctimeNs) };
  const controller = new AbortController(), opened: FileHandle[] = [], original = files.openObject.bind(files);
  t.mock.method(files, 'openObject', async (id: string) => {
    const owned = await original(id); opened.push(owned); const read = owned.read.bind(owned);
    t.mock.method(owned, 'read', async (buffer: Buffer, offset: number, length: number, position: number) => {
      assert(length <= blockBytes); const result = await read(buffer, offset, length, position); controller.abort(); return result;
    });
    return owned;
  });
  const options = { offset: content.length, expectedSize: content.length, expectedIdentity,
    expectedPrefixSha256: digest(content), signal: controller.signal };
  const pending = files.openObjectResumeState(objectId, options);
  options.offset = 0; options.expectedIdentity.ino = '0'; options.signal = new AbortController().signal;
  await assert.rejects(pending, { code: 'STORAGE_ABORTED' });
  assert(opened.every(owned => owned.fd === -1));
});

test('staging reset rejects invalid bounds, missing files, short fragments and oversize fragments without expansion', async t => {
  const f = await fixture(t), { files, staging } = await f.server(), bytes = Buffer.from('known durable prefix plus tail');
  const { id, path } = await staging(bytes), captured = captureResetHandles(t, files);
  const valid = { offset: 8, expectedPrefixSha256: digest(bytes.subarray(0, 8)), expectedSize: bytes.length };
  const invalid = [
    { ...valid, offset: -1 }, { ...valid, offset: 1.5 }, { ...valid, offset: NaN },
    { ...valid, offset: bytes.length + 1 }, { ...valid, expectedSize: -1 }, { ...valid, expectedSize: Infinity },
    { ...valid, expectedSize: LIMITS.maxFileBytes + 1 }, { ...valid, expectedPrefixSha256: 'bad' },
    { ...valid, signal: {} as AbortSignal },
  ];
  for (const options of invalid) await assert.rejects(files.resetStaging(id, options), { code: 'STORAGE_BAD_INPUT' });
  await assert.rejects(files.resetStaging('../outside', valid), { code: 'STORAGE_BAD_INPUT' });
  assert.equal(captured.opened.length, 0);
  await assert.rejects(files.resetStaging(randomUUID(), valid), { code: 'STORAGE_NOT_FOUND' });
  await assert.rejects(files.resetStaging(id, { ...valid, offset: bytes.length + 1, expectedSize: bytes.length + 2 }),
    { code: 'STORAGE_SIZE_MISMATCH' });
  await assert.rejects(files.resetStaging(id, { ...valid, expectedSize: bytes.length - 1 }), { code: 'STORAGE_SIZE_MISMATCH' });
  assert.deepEqual(await fs.readFile(path), bytes); assert(captured.opened.every(file => file.fd === -1));
});

test('staging reset captures offset before scan so later option changes cannot expand the fragment', async t => {
  const f = await fixture(t), { files, staging } = await f.server(), bytes = Buffer.from('durable prefix and unconfirmed tail');
  const { id, path } = await staging(bytes), offset = 8;
  const options = { offset, expectedPrefixSha256: digest(bytes.subarray(0, offset)), expectedSize: bytes.length };
  const captured = captureResetHandles(t, files, file => {
    const original = file.read.bind(file);
    t.mock.method(file, 'read', async (buffer: Buffer, start: number, length: number, position: number) => {
      const result = await original(buffer, start, length, position);
      options.offset = bytes.length + 128;
      return result;
    });
  });
  const reset = await files.resetStaging(id, options); f.keep(reset.file);
  const stored = await fs.readFile(path);
  assert.equal(stored.length, offset, 'the original validated target must be used for truncate');
  assert.deepEqual(stored, bytes.subarray(0, offset));
  assert.equal(reset.offset, offset); assert.equal(reset.identity.size, offset);
  assert.equal(reset.sha256, digest(stored));
  assert.equal(reset.hash.update(bytes.subarray(offset)).digest('hex'), digest(bytes));
  await reset.file.close(); assert.equal(captured.opened[0]!.fd, -1);
});

test('staging reset captures size, prefix and signal before opening its file', async t => {
  const f = await fixture(t), { files, staging } = await f.server(), bytes = Buffer.from('original input snapshot');
  const { id, path } = await staging(bytes), offset = 8, controller = new AbortController(), substituted = new AbortController();
  const options = { offset, expectedPrefixSha256: digest(bytes.subarray(0, offset)), expectedSize: bytes.length, signal: controller.signal };
  const pending = files.resetStaging(id, options);
  options.offset = bytes.length + 1; options.expectedSize = 0; options.expectedPrefixSha256 = 'f'.repeat(64);
  substituted.abort(); options.signal = substituted.signal;
  const reset = await pending; f.keep(reset.file);
  assert.equal(reset.offset, offset); assert.equal(reset.sha256, digest(bytes.subarray(0, offset)));
  assert.deepEqual(await fs.readFile(path), bytes.subarray(0, offset));
  assert.equal(reset.hash.update(bytes.subarray(offset)).digest('hex'), digest(bytes));
});

test('staging reset cannot bypass its captured size or prefix checks by changing caller options', async t => {
  const f = await fixture(t), { files, staging } = await f.server(), bytes = Buffer.from('actual prefix and length');
  const { id, path } = await staging(bytes), offset = 8;
  const sizeOptions = { offset, expectedPrefixSha256: digest(bytes.subarray(0, offset)), expectedSize: bytes.length - 1 };
  const sizeCheck = files.resetStaging(id, sizeOptions); sizeOptions.expectedSize = bytes.length;
  await assert.rejects(sizeCheck, { code: 'STORAGE_SIZE_MISMATCH' });
  const prefixOptions = { offset, expectedPrefixSha256: 'f'.repeat(64), expectedSize: bytes.length };
  const captured = captureResetHandles(t, files, file => {
    const read = file.read.bind(file);
    t.mock.method(file, 'read', async (buffer: Buffer, start: number, length: number, position: number) => {
      const result = await read(buffer, start, length, position);
      prefixOptions.expectedPrefixSha256 = digest(bytes.subarray(0, offset)); return result;
    });
  });
  await assert.rejects(files.resetStaging(id, prefixOptions), { code: 'STORAGE_HASH_MISMATCH' });
  assert.deepEqual(await fs.readFile(path), bytes); assert(captured.opened.every(file => file.fd === -1));
});

test('staging reset retains the original abort signal when options replace it during truncate', async t => {
  const f = await fixture(t), { files, staging } = await f.server(), bytes = Buffer.from('abort between truncate and sync');
  const { id, path } = await staging(bytes), offset = 8, originalController = new AbortController(), replacement = new AbortController();
  const options = { offset, expectedPrefixSha256: digest(bytes.subarray(0, offset)), expectedSize: bytes.length, signal: originalController.signal };
  const captured = captureResetHandles(t, files, file => {
    const truncate = file.truncate.bind(file);
    t.mock.method(file, 'truncate', async (length: number) => {
      await truncate(length); options.signal = replacement.signal; originalController.abort();
    });
  });
  await assert.rejects(files.resetStaging(id, options), { code: 'STORAGE_ABORTED' });
  assert.equal(captured.opened[0]!.fd, -1); assert.deepEqual(await fs.readFile(path), bytes.subarray(0, offset));
});

test('staging reset rejects a changed target prefix before truncate and retains the fragment', async t => {
  const f = await fixture(t), { files, staging } = await f.server(), bytes = Buffer.from('verified bytes then stale tail');
  const { id, path } = await staging(bytes), captured = captureResetHandles(t, files);
  await assert.rejects(files.resetStaging(id, { offset: 8, expectedPrefixSha256: digest(Buffer.from('tampered')), expectedSize: bytes.length }),
    { code: 'STORAGE_HASH_MISMATCH' });
  assert.deepEqual(await fs.readFile(path), bytes); assert.equal(captured.opened[0]!.fd, -1);
});

test('staging reset refuses a published hardlink, symbolic link and unsafe file mode without touching their contents', async t => {
  const f = await fixture(t), { data, files, staging } = await f.server(), bytes = Buffer.from('published immutable object');
  const { id, path } = await staging(bytes), objectId = randomUUID();
  const options = { offset: 3, expectedPrefixSha256: digest(bytes.subarray(0, 3)), expectedSize: bytes.length };
  await files.publish(id, objectId);
  await assert.rejects(files.resetStaging(id, options), { code: 'STORAGE_UNSAFE_PATH' });
  assert.equal((await fs.lstat(path)).nlink, 2);
  assert.deepEqual(await fs.readFile(join(data, 'objects', objectId.slice(0, 2), objectId)), bytes);
  const outside = join(f.root, 'outside'); await fs.writeFile(outside, bytes, { mode: 0o600 });
  const symlinkId = randomUUID(); await fs.symlink(outside, join(data, 'staging', `${symlinkId}.part`));
  await assert.rejects(files.resetStaging(symlinkId, options), { code: 'STORAGE_UNSAFE_PATH' });
  assert.deepEqual(await fs.readFile(outside), bytes);
  const unsafe = await staging(bytes); await fs.chmod(unsafe.path, 0o640);
  await assert.rejects(files.resetStaging(unsafe.id, options), { code: 'STORAGE_UNSAFE_PATH' });
  assert.deepEqual(await fs.readFile(unsafe.path), bytes); assert.equal((await fs.lstat(unsafe.path)).mode & 0o777, 0o640);
});

test('staging reset detects swapped file, staging directory and storage root before truncating its opened file', async t => {
  const f = await fixture(t), bytes = Buffer.alloc(blockBytes + 31, 0x5b), offset = blockBytes + 3;
  for (const target of ['file', 'staging', 'root'] as const) {
    const { data, files, staging } = await f.server(), { id, path } = await staging(bytes);
    const moved = target === 'file' ? `${path}.moved` : target === 'staging' ? join(data, 'staging-moved') : `${data}-moved`;
    const originalPath = target === 'file' ? path : target === 'staging' ? join(data, 'staging') : data;
    let changed = false;
    const captured = captureResetHandles(t, files, file => {
      const original = file.read.bind(file);
      t.mock.method(file, 'read', async (buffer: Buffer, start: number, length: number, position: number) => {
        const result = await original(buffer, start, length, position);
        if (!changed) {
          changed = true; await fs.rename(originalPath, moved);
          if (target === 'file') await fs.writeFile(path, bytes, { mode: 0o600 });
          else await fs.mkdir(originalPath, { mode: 0o700 });
        }
        return result;
      });
    });
    await assert.rejects(files.resetStaging(id, { offset, expectedPrefixSha256: digest(bytes.subarray(0, offset)), expectedSize: bytes.length }),
      { code: 'STORAGE_CHANGED' });
    const originalFragment = target === 'file' ? moved : target === 'staging' ? join(moved, `${id}.part`) : join(moved, 'staging', `${id}.part`);
    assert.deepEqual(await fs.readFile(originalFragment), bytes); assert.equal(captured.opened[0]!.fd, -1);
    if (target === 'file') assert.deepEqual(await fs.readFile(path), bytes);
    else assert.deepEqual(await fs.readdir(originalPath), []);
  }
});

test('staging reset honors abort before open and during prefix scan, closing every acquired descriptor', async t => {
  const f = await fixture(t), { files, staging } = await f.server(), bytes = Buffer.alloc(2 * blockBytes + 23, 0x52);
  const { id, path } = await staging(bytes), controller = new AbortController(), cancelled = new AbortController(); cancelled.abort();
  let reads = 0;
  const captured = captureResetHandles(t, files, file => {
    const original = file.read.bind(file);
    t.mock.method(file, 'read', async (buffer: Buffer, start: number, length: number, position: number) => {
      reads++; const result = await original(buffer, start, length, position); controller.abort(); return result;
    });
  });
  const options = { offset: blockBytes + 9, expectedPrefixSha256: digest(bytes.subarray(0, blockBytes + 9)), expectedSize: bytes.length };
  await assert.rejects(files.resetStaging(id, { ...options, signal: cancelled.signal }), { code: 'STORAGE_ABORTED' });
  assert.equal(captured.opened.length, 0);
  await assert.rejects(files.resetStaging(id, { ...options, signal: controller.signal }), { code: 'STORAGE_ABORTED' });
  assert.equal(reads, 1); assert.equal(captured.opened[0]!.fd, -1); assert.deepEqual(await fs.readFile(path), bytes);
});

test('staging reset retains a truncated fragment after cancellation for replay of the durable reset intent', async t => {
  const f = await fixture(t), { files, staging } = await f.server(), bytes = Buffer.from('durable prefix with unconfirmed tail');
  const { id, path } = await staging(bytes), controller = new AbortController();
  const captured = captureResetHandles(t, files, file => {
    const original = file.truncate.bind(file);
    t.mock.method(file, 'truncate', async (length: number) => { await original(length); controller.abort(); });
  });
  const options = { offset: 9, expectedPrefixSha256: digest(bytes.subarray(0, 9)), expectedSize: bytes.length };
  await assert.rejects(files.resetStaging(id, { ...options, signal: controller.signal }), { code: 'STORAGE_ABORTED' });
  assert.equal(captured.opened[0]!.fd, -1); assert.deepEqual(await fs.readFile(path), bytes.subarray(0, 9));
  captured.restore();
  const replay = await files.resetStaging(id, options); f.keep(replay.file);
  assert.equal(replay.offset, 9); assert.equal(replay.hash.update(bytes.subarray(9)).digest('hex'), digest(bytes));
});

test('staging reset closes its descriptor on sync failure, preserves the fragment and succeeds when replayed', async t => {
  const f = await fixture(t), { files, staging } = await f.server(), bytes = Buffer.from('verified prefix and a stale trailing part');
  const { id, path } = await staging(bytes), captured = captureResetHandles(t, files, file => {
    t.mock.method(file, 'sync', async () => { throw Object.assign(new Error('injected sync failure'), { code: 'EIO' }); });
  });
  const options = { offset: 8, expectedPrefixSha256: digest(bytes.subarray(0, 8)), expectedSize: bytes.length };
  await assert.rejects(files.resetStaging(id, options), { code: 'STORAGE_IO' });
  assert.equal(captured.opened[0]!.fd, -1); assert.deepEqual(await fs.readFile(path), bytes.subarray(0, 8));
  captured.restore();
  const replay = await files.resetStaging(id, options); f.keep(replay.file);
  assert.equal(replay.sha256, options.expectedPrefixSha256); assert.equal((await replay.file.stat()).size, 8);
});

test('staging reset checks cancellation after the final directory validation before transferring ownership', async t => {
  const f = await fixture(t), { data, files, staging } = await f.server(), bytes = Buffer.from('verified prefix then tail');
  const { id, path } = await staging(bytes), controller = new AbortController(); let scans = 0;
  const captured = captureResetHandles(t, files, file => {
    const original = file.read.bind(file);
    t.mock.method(file, 'read', async (buffer: Buffer, start: number, length: number, position: number) => {
      if (position === 0) scans++;
      return original(buffer, start, length, position);
    });
  });
  const originalStat = fs.lstat;
  t.mock.method(fs, 'lstat', async (...args: unknown[]) => {
    const stat = await Reflect.apply(originalStat, fs, args);
    if (args[0] === data && scans === 2) controller.abort();
    return stat;
  });
  await assert.rejects(files.resetStaging(id, {
    offset: 8, expectedPrefixSha256: digest(bytes.subarray(0, 8)), expectedSize: bytes.length, signal: controller.signal,
  }), { code: 'STORAGE_ABORTED' });
  assert.equal(scans, 2); assert.equal(captured.opened[0]!.fd, -1); assert.deepEqual(await fs.readFile(path), bytes.subarray(0, 8));
});

test('staging reset revalidates the prefix after sync and rejects content changed during the first scan', async t => {
  const f = await fixture(t), bytes = Buffer.alloc(blockBytes + 11, 0x49), offset = blockBytes + 1;
  for (const phase of ['read', 'sync'] as const) {
    const { files, staging } = await f.server(), { id, path } = await staging(bytes);
    let changed = false;
    const captured = captureResetHandles(t, files, file => {
      if (phase === 'sync') {
        const original = file.sync.bind(file);
        t.mock.method(file, 'sync', async () => { await file.write(Buffer.from('X'), 0, 1, 0); await original(); changed = true; });
      } else {
        const original = file.read.bind(file);
        t.mock.method(file, 'read', async (buffer: Buffer, start: number, length: number, position: number) => {
          const result = await original(buffer, start, length, position);
          if (!changed) { await file.write(Buffer.from('X'), 0, 1, 0); changed = true; }
          return result;
        });
      }
    });
    await assert.rejects(files.resetStaging(id, { offset, expectedPrefixSha256: digest(bytes.subarray(0, offset)), expectedSize: bytes.length }),
      { code: phase === 'sync' ? 'STORAGE_HASH_MISMATCH' : 'STORAGE_CHANGED' });
    assert(changed); assert.equal(captured.opened[0]!.fd, -1);
    assert.equal((await fs.lstat(path)).size, phase === 'sync' ? offset : bytes.length);
  }
});
