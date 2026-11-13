import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import fs, { type FileHandle } from 'node:fs/promises';
import { dirname, join, relative } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { LIMITS } from '../packages/domain/src/limits.js';
import { hashFile, ServerFiles, writeAll } from '../packages/storage/src/server-files.js';

const digest = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
const runtime = fileURLToPath(new URL('../.runtime/', import.meta.url));

async function fixture(context: TestContext, initialize = true) {
  await fs.mkdir(runtime, { mode: 0o700 }).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== 'EEXIST') throw error;
  });
  const parent = await fs.mkdtemp(join(runtime, 'g2-storage-test-'));
  const root = join(parent, 'data');
  const handles: FileHandle[] = [];
  context.after(async () => {
    for (const handle of handles) await handle.close();
    await fs.rm(parent, { force: true, recursive: true });
  });
  const files = initialize ? await ServerFiles.open(root) : null;
  return { parent, root, files: files!,
    staging: (id: string) => join(root, 'staging', `${id}.part`),
    object: (id: string) => join(root, 'objects', id.slice(0, 2), id),
    keep: (handle: FileHandle) => { handles.push(handle); return handle; },
  };
}

test('initialization creates private same-device directories and safely reopens them', async context => {
  const setup = await fixture(context);
  const rootStat = await fs.lstat(setup.root);
  for (const path of [setup.root, ...['metadata', 'staging', 'objects', 'quarantine'].map(name => join(setup.root, name))]) {
    const stat = await fs.lstat(path);
    assert(stat.isDirectory() && !stat.isSymbolicLink());
    assert.equal(stat.mode & 0o7777, 0o700);
    assert.equal(stat.uid, process.geteuid!());
    assert.equal(stat.dev, rootStat.dev);
  }
  await ServerFiles.open(setup.root);
  assert.equal((await fs.lstat(setup.root)).ino, rootStat.ino);
});

test('empty file creation, publication and idempotent removal retain the durable object', async context => {
  const setup = await fixture(context);
  const transferId = randomUUID(), objectId = randomUUID();
  const handle = setup.keep(await setup.files.createStaging(transferId));
  assert.equal((await handle.stat()).mode & 0o7777, 0o600);
  assert.deepEqual(await hashFile(handle).then(value => ({ size: value.size, sha256: value.sha256 })),
    { size: 0, sha256: digest(Buffer.alloc(0)) });
  await assert.rejects(setup.files.createStaging(transferId), { code: 'STORAGE_CONFLICT' });
  await setup.files.publish(transferId, objectId);
  const sourceStat = await fs.lstat(setup.staging(transferId));
  const targetStat = await fs.lstat(setup.object(objectId));
  assert.equal(sourceStat.ino, targetStat.ino); assert.equal(sourceStat.nlink, 2);
  assert.equal(await setup.files.removeStaging(transferId), true);
  assert.equal(await setup.files.removeStaging(transferId), false);
  const object = setup.keep(await setup.files.openObject(objectId));
  assert.equal((await hashFile(object)).sha256, digest(Buffer.alloc(0)));
  await assert.rejects(object.write(Buffer.from('must remain read-only')));
  assert.equal(await setup.files.removeObject(objectId), true);
  assert.equal(await setup.files.removeObject(objectId), false);
  assert.equal(await setup.files.removeObject(randomUUID()), false);
  await assert.rejects(setup.files.openObject(objectId), { code: 'STORAGE_NOT_FOUND' });
});

test('published staging aliases cannot be reopened or used by writeAll as writers', async context => {
  const setup = await fixture(context);
  const transferId = randomUUID(), objectId = randomUUID();
  const writer = setup.keep(await setup.files.createStaging(transferId));
  await writeAll(writer, Buffer.from('immutable object'), 0);
  await setup.files.publish(transferId, objectId);
  await assert.rejects(setup.files.openStaging(transferId), { code: 'STORAGE_UNSAFE_PATH' });
  await assert.rejects(writeAll(writer, Buffer.from('overwritten'), 0), { code: 'STORAGE_UNSAFE_PATH' });
  const recoveryReader = setup.keep(await setup.files.openStaging(transferId, { readOnly: true }));
  assert.equal((await hashFile(recoveryReader)).sha256, digest(Buffer.from('immutable object')));
  assert.equal((await fs.lstat(setup.object(objectId))).nlink, 2);
});

test('all public identifier operations reject paths, noncanonical UUIDs and malformed values', async context => {
  const setup = await fixture(context);
  for (const invalid of ['', '../outside', randomUUID().toUpperCase(), `${randomUUID()}/../x`,
    '00000000000000000000000000000000', '00000000-0000-0000-0000-000000000000', 'x\0y']) {
    for (const action of [() => setup.files.createStaging(invalid), () => setup.files.openStaging(invalid),
      () => setup.files.openObject(invalid), () => setup.files.publish(invalid, randomUUID()),
      () => setup.files.publish(randomUUID(), invalid), () => setup.files.removeStaging(invalid),
      () => setup.files.removeObject(invalid)]) {
      await assert.rejects(action(), { code: 'STORAGE_BAD_INPUT' });
    }
  }
  await assert.rejects(ServerFiles.open('relative/data'), { code: 'STORAGE_BAD_INPUT' });
  assert.deepEqual(await fs.readdir(join(setup.root, 'staging')), []);
});

test('root, managed directories, ancestor aliases and object shards reject symlinks', async context => {
  const setup = await fixture(context);
  const rootAlias = join(setup.parent, 'root-alias');
  await fs.symlink(setup.root, rootAlias);
  await assert.rejects(ServerFiles.open(rootAlias), { code: 'STORAGE_UNSAFE_PATH' });
  await assert.rejects(ServerFiles.open(join(rootAlias, 'nested')), { code: 'STORAGE_UNSAFE_PATH' });
  const staging = join(setup.root, 'staging'), moved = join(setup.root, 'staging-original');
  await fs.rename(staging, moved); await fs.symlink(moved, staging);
  await assert.rejects(setup.files.createStaging(randomUUID()), { code: 'STORAGE_UNSAFE_PATH' });
  await assert.rejects(ServerFiles.open(setup.root), { code: 'STORAGE_UNSAFE_PATH' });
  await fs.unlink(staging); await fs.rename(moved, staging);
  const transferId = randomUUID(), objectId = randomUUID();
  setup.keep(await setup.files.createStaging(transferId));
  await fs.symlink(join(setup.root, 'quarantine'), dirname(setup.object(objectId)));
  await assert.rejects(setup.files.publish(transferId, objectId), { code: 'STORAGE_UNSAFE_PATH' });
  assert.deepEqual(await fs.readdir(join(setup.root, 'quarantine')), []);
});

test('replaced directories are rejected even when their permissions remain private', async context => {
  const setup = await fixture(context);
  const staging = join(setup.root, 'staging');
  await fs.rename(staging, join(setup.root, 'old-staging'));
  await fs.mkdir(staging, { mode: 0o700 });
  await assert.rejects(setup.files.createStaging(randomUUID()), { code: 'STORAGE_CHANGED' });
  assert.deepEqual(await fs.readdir(staging), []);
});

test('unsafe directory and file modes are rejected without changing existing permissions', async context => {
  const fresh = await fixture(context, false);
  await fs.mkdir(fresh.root, { mode: 0o755 });
  await assert.rejects(ServerFiles.open(fresh.root), { code: 'STORAGE_UNSAFE_PATH' });
  assert.equal((await fs.stat(fresh.root)).mode & 0o777, 0o755);
  const setup = await fixture(context);
  const transferId = randomUUID();
  await fs.writeFile(setup.staging(transferId), 'externally accessible', { mode: 0o640 });
  for (const action of [() => setup.files.openStaging(transferId),
    () => setup.files.openStaging(transferId, { readOnly: true }),
    () => setup.files.publish(transferId, randomUUID()), () => setup.files.removeStaging(transferId)]) {
    await assert.rejects(action(), { code: 'STORAGE_UNSAFE_PATH' });
  }
  assert.equal(await fs.readFile(setup.staging(transferId), 'utf8'), 'externally accessible');
});

test('file symlinks and special files cannot be opened, published or removed by the store', { timeout: 4_000 }, async context => {
  const setup = await fixture(context);
  const outside = join(setup.parent, 'outside.txt');
  await fs.writeFile(outside, 'preserve', { mode: 0o600 });
  const symlinkId = randomUUID();
  await fs.symlink(outside, setup.staging(symlinkId));
  for (const action of [() => setup.files.openStaging(symlinkId), () => setup.files.removeStaging(symlinkId),
    () => setup.files.publish(symlinkId, randomUUID())]) {
    await assert.rejects(action(), { code: 'STORAGE_UNSAFE_PATH' });
  }
  const fifoId = randomUUID();
  await promisify(execFile)('mkfifo', ['-m', '600', setup.staging(fifoId)]);
  await assert.rejects(setup.files.openStaging(fifoId), { code: 'STORAGE_UNSAFE_PATH' });
  await assert.rejects(setup.files.openStaging(fifoId, { readOnly: true }), { code: 'STORAGE_UNSAFE_PATH' });
  await assert.rejects(setup.files.removeStaging(fifoId), { code: 'STORAGE_UNSAFE_PATH' });
  assert.equal(await fs.readFile(outside, 'utf8'), 'preserve');
});

test('publish never overwrites an existing object or a symlink at the object name', async context => {
  const setup = await fixture(context);
  const first = randomUUID(), second = randomUUID(), objectId = randomUUID();
  await writeAll(setup.keep(await setup.files.createStaging(first)), Buffer.from('first'), 0);
  await writeAll(setup.keep(await setup.files.createStaging(second)), Buffer.from('second'), 0);
  await setup.files.publish(first, objectId);
  await assert.rejects(setup.files.publish(second, objectId), { code: 'STORAGE_CONFLICT' });
  assert.equal(await fs.readFile(setup.object(objectId), 'utf8'), 'first');
  assert.equal((await fs.lstat(setup.staging(second))).nlink, 1);
  const linkedId = `${objectId.slice(0, 2)}${randomUUID().slice(2)}`;
  await fs.symlink(setup.staging(first), setup.object(linkedId));
  await assert.rejects(setup.files.publish(second, linkedId), { code: 'STORAGE_CONFLICT' });
  await assert.rejects(setup.files.openObject(linkedId), { code: 'STORAGE_UNSAFE_PATH' });
  await assert.rejects(setup.files.removeObject(linkedId), { code: 'STORAGE_UNSAFE_PATH' });
});

test('writeAll handles actual short writes, rejects zero progress, and never creates holes', async context => {
  const setup = await fixture(context);
  const handle = setup.keep(await setup.files.createStaging(randomUUID()));
  const original = handle.write;
  let calls = 0;
  const mock = context.mock.method(handle, 'write', async (...args: unknown[]) => {
    calls++;
    const [bytes, offset, length, position] = args as [Uint8Array, number, number, number];
    assert(length <= 64 * 1024);
    return Reflect.apply(original, handle, [bytes, offset, Math.min(length, 997), position]);
  });
  const bytes = Buffer.alloc(130_123, 0x5a);
  assert.equal(await writeAll(handle, bytes, 0), bytes.length); assert(calls > 100);
  assert.equal((await hashFile(handle)).sha256, digest(bytes));
  mock.mock.restore();
  await assert.rejects(writeAll(handle, Buffer.from('hole'), bytes.length + 1), { code: 'STORAGE_BAD_INPUT' });
  const zero = context.mock.method(handle, 'write', async () => ({ bytesWritten: 0, buffer: Buffer.alloc(0) }));
  await assert.rejects(writeAll(handle, Buffer.from('tail'), bytes.length), { code: 'STORAGE_SHORT_WRITE' });
  zero.mock.restore();
  const controller = new AbortController(); controller.abort();
  await assert.rejects(writeAll(handle, Buffer.from('tail'), bytes.length, { signal: controller.signal }), { code: 'STORAGE_ABORTED' });
});

test('hashFile handles short reads with one bounded buffer, hashes prefixes and preserves the handle cursor', async context => {
  const setup = await fixture(context);
  const handle = setup.keep(await setup.files.createStaging(randomUUID()));
  const bytes = Buffer.from(Array.from({ length: 180_007 }, (_, index) => index % 251));
  await writeAll(handle, bytes, 0);
  const head = Buffer.alloc(8); await handle.read(head, 0, 8, null);
  const original = handle.read;
  const buffers = new Set<Uint8Array>();
  let reads = 0;
  const mocked = context.mock.method(handle, 'read', async (...args: unknown[]) => {
    const [buffer, offset, length, position] = args as [Uint8Array, number, number, number];
    buffers.add(buffer); reads++; assert(length <= 64 * 1024); assert.equal(buffer.byteLength, 64 * 1024);
    return Reflect.apply(original, handle, [buffer, offset, Math.min(length, 8_191), position]);
  });
  const full = await hashFile(handle);
  assert.equal(full.size, bytes.length); assert.equal(full.identity.size, bytes.length);
  assert.equal(full.sha256, digest(bytes)); assert.equal(buffers.size, 1); assert(reads > 20);
  mocked.mock.restore();
  const next = Buffer.alloc(8); await handle.read(next, 0, 8, null);
  assert.deepEqual(next, bytes.subarray(8, 16));
  const prefixSize = 65_549;
  const prefix = await hashFile(handle, { size: prefixSize });
  assert.equal(prefix.sha256, digest(bytes.subarray(0, prefixSize)));
  assert.equal(prefix.size, prefixSize); assert.equal(prefix.identity.size, bytes.length);
  assert.equal((await hashFile(handle, { size: 0 })).sha256, digest(Buffer.alloc(0)));
  await assert.rejects(hashFile(handle, { size: bytes.length + 1 }), { code: 'STORAGE_SIZE_MISMATCH' });
  await assert.rejects(hashFile(handle, { size: -1 }), { code: 'STORAGE_BAD_INPUT' });
  assert.equal((await handle.stat()).size, bytes.length);
});

test('hashFile rejects truncation, same-length modification, oversized files and cancellation', async context => {
  const setup = await fixture(context);
  for (const mode of ['truncate', 'modify', 'abort'] as const) {
    const handle = setup.keep(await setup.files.createStaging(randomUUID()));
    await writeAll(handle, Buffer.alloc(150_000, 0x41), 0);
    const original = handle.read, controller = new AbortController();
    let changed = false;
    const mocked = context.mock.method(handle, 'read', async (...args: unknown[]) => {
      const result = await Reflect.apply(original, handle, args);
      if (!changed) {
        changed = true;
        if (mode === 'truncate') await handle.truncate(100);
        if (mode === 'modify') {
          await handle.write(Buffer.from('B'), 0, 1, 0);
          await handle.utimes(new Date(), new Date(Date.now() + 5_000));
        }
        if (mode === 'abort') controller.abort();
      }
      return result;
    });
    await assert.rejects(hashFile(handle, { signal: controller.signal }),
      { code: mode === 'abort' ? 'STORAGE_ABORTED' : 'STORAGE_CHANGED' });
    mocked.mock.restore();
  }
  const huge = setup.keep(await setup.files.createStaging(randomUUID()));
  await huge.truncate(LIMITS.maxFileBytes + 1);
  await assert.rejects(hashFile(huge), { code: 'STORAGE_SIZE_MISMATCH' });
  const controller = new AbortController(); controller.abort();
  await assert.rejects(hashFile(huge, { signal: controller.signal }), { code: 'STORAGE_ABORTED' });
});

test('creation, shard initialization, publication and unlink await the required sync ordering', async context => {
  const setup = await fixture(context);
  const events: string[] = [];
  const originalOpen = fs.open, originalLink = fs.link, originalUnlink = fs.unlink;
  context.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
    const handle = await originalOpen(...args), originalSync = handle.sync;
    const path = relative(setup.root, String(args[0]));
    context.mock.method(handle, 'sync', async () => { events.push(`sync:${path}`); return originalSync.call(handle); });
    return handle;
  });
  context.mock.method(fs, 'link', async (...args: Parameters<typeof fs.link>) => {
    events.push('link'); return originalLink(...args);
  });
  context.mock.method(fs, 'unlink', async (...args: Parameters<typeof fs.unlink>) => {
    events.push('unlink'); return originalUnlink(...args);
  });
  const transferId = randomUUID(), objectId = randomUUID(), shard = `objects/${objectId.slice(0, 2)}`;
  setup.keep(await setup.files.createStaging(transferId));
  assert.deepEqual(events, [`sync:staging/${transferId}.part`, 'sync:staging']);
  events.length = 0;
  await setup.files.publish(transferId, objectId);
  assert.deepEqual(events, [`sync:staging/${transferId}.part`, `sync:${shard}`, 'sync:objects', 'link', `sync:${shard}`]);
  events.length = 0;
  await setup.files.removeStaging(transferId);
  assert.deepEqual(events, ['unlink', 'sync:staging']);
  events.length = 0;
  await setup.files.removeObject(objectId);
  assert.deepEqual(events, ['unlink', `sync:${shard}`]);
});

test('sync failures propagate without claiming publication or rolling back an uncertain link', async context => {
  const setup = await fixture(context);
  const transferId = randomUUID(), objectId = randomUUID();
  await writeAll(setup.keep(await setup.files.createStaging(transferId)), Buffer.from('recoverable'), 0);
  const shard = dirname(setup.object(objectId));
  await fs.mkdir(shard, { mode: 0o700 });
  const originalOpen = fs.open;
  let shardSyncs = 0;
  const mocked = context.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
    const handle = await originalOpen(...args);
    if (args[0] === shard) {
      const originalSync = handle.sync;
      context.mock.method(handle, 'sync', async () => {
        if (++shardSyncs === 2) throw Object.assign(new Error(`native failure path ${shard}`), { code: 'EIO' });
        return originalSync.call(handle);
      });
    }
    return handle;
  });
  await assert.rejects(setup.files.publish(transferId, objectId), error => {
    assert.equal((error as { code: string }).code, 'STORAGE_IO');
    assert.equal((error as Error).message, 'STORAGE_IO');
    assert(!JSON.stringify(error).includes(setup.root)); return true;
  });
  mocked.mock.restore();
  assert.equal(await fs.readFile(setup.object(objectId), 'utf8'), 'recoverable');
  const recovery = setup.keep(await setup.files.openStaging(transferId, { readOnly: true }));
  assert.equal((await hashFile(recovery)).sha256, digest(Buffer.from('recoverable')));
});

test('reusing a shard syncs its parent again after any earlier uncertain initialization', async context => {
  const setup = await fixture(context);
  const transferId = randomUUID(), objectId = randomUUID();
  setup.keep(await setup.files.createStaging(transferId));
  const shard = dirname(setup.object(objectId));
  await fs.mkdir(shard, { mode: 0o700 });
  const originalOpen = fs.open, events: string[] = [];
  context.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
    const handle = await originalOpen(...args), originalSync = handle.sync;
    context.mock.method(handle, 'sync', async () => {
      events.push(relative(setup.root, String(args[0])));
      return originalSync.call(handle);
    });
    return handle;
  });
  await setup.files.publish(transferId, objectId);
  assert.deepEqual(events, [`staging/${transferId}.part`, `objects/${objectId.slice(0, 2)}`, 'objects', `objects/${objectId.slice(0, 2)}`]);
});

test('failed staging directory sync reports failure while preserving a recoverable exclusive file', async context => {
  const setup = await fixture(context), transferId = randomUUID();
  const originalOpen = fs.open;
  const mocked = context.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
    const handle = await originalOpen(...args);
    if (args[0] === join(setup.root, 'staging')) context.mock.method(handle, 'sync', async () => {
      throw Object.assign(new Error('sync failed'), { code: 'EIO' });
    });
    return handle;
  });
  await assert.rejects(setup.files.createStaging(transferId), { code: 'STORAGE_IO' });
  mocked.mock.restore();
  assert.equal((await fs.lstat(setup.staging(transferId))).mode & 0o777, 0o600);
  await assert.rejects(setup.files.createStaging(transferId), { code: 'STORAGE_CONFLICT' });
  assert.equal(await setup.files.removeStaging(transferId), true);
});

test('recovery can unlink an oversized or multiply-linked private file without touching its other names', async context => {
  const setup = await fixture(context), largeId = randomUUID(), linkedId = randomUUID();
  const large = setup.keep(await setup.files.createStaging(largeId));
  await large.truncate(LIMITS.maxFileBytes + 1);
  await assert.rejects(setup.files.openStaging(largeId), { code: 'STORAGE_SIZE_MISMATCH' });
  assert.equal(await setup.files.removeStaging(largeId), true);
  await writeAll(setup.keep(await setup.files.createStaging(linkedId)), Buffer.from('preserved aliases'), 0);
  const aliasA = join(setup.parent, 'alias-a'), aliasB = join(setup.parent, 'alias-b');
  await fs.link(setup.staging(linkedId), aliasA); await fs.link(setup.staging(linkedId), aliasB);
  await assert.rejects(setup.files.openStaging(linkedId, { readOnly: true }), { code: 'STORAGE_UNSAFE_PATH' });
  assert.equal(await setup.files.removeStaging(linkedId), true);
  assert.equal(await fs.readFile(aliasA, 'utf8'), 'preserved aliases');
  assert.equal(await fs.readFile(aliasB, 'utf8'), 'preserved aliases');
});

test('disk-full errors from bounded writes use a safe public code', async context => {
  const setup = await fixture(context);
  const handle = setup.keep(await setup.files.createStaging(randomUUID()));
  context.mock.method(handle, 'write', async () => {
    throw Object.assign(new Error(`ENOSPC at ${setup.root}`), { code: 'ENOSPC' });
  });
  await assert.rejects(writeAll(handle, Buffer.from('data'), 0), { code: 'DISK_FULL', message: 'DISK_FULL' });
});

test('retirement requires the last object link and syncs missing-leaf retries', async context => {
  const setup = await fixture(context), transferId = randomUUID(), objectId = randomUUID();
  const source = setup.keep(await setup.files.createStaging(transferId));
  await writeAll(source, Buffer.from('last link'), 0); await source.close();
  await setup.files.publish(transferId, objectId);
  await assert.rejects(setup.files.removeRetiredObject(objectId), { code: 'STORAGE_UNSAFE_PATH' });
  await setup.files.removeStaging(transferId);
  const alias = join(setup.parent, 'extra-link'); await fs.link(setup.object(objectId), alias);
  await assert.rejects(setup.files.removeRetiredObject(objectId), { code: 'STORAGE_UNSAFE_PATH' });
  assert.equal(await fs.readFile(alias, 'utf8'), 'last link'); await fs.unlink(alias);
  assert.equal(await setup.files.removeRetiredObject(objectId), true);
  let synced = 0; const originalOpen = fs.open;
  context.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
    const handle = await originalOpen(...args);
    if (args[0] === dirname(setup.object(objectId))) {
      const sync = handle.sync.bind(handle); context.mock.method(handle, 'sync', async () => { synced++; await sync(); });
    }
    return handle;
  });
  assert.equal(await setup.files.removeRetiredObject(objectId), false); assert.equal(synced, 1);
  await fs.rmdir(dirname(setup.object(objectId)));
  await assert.rejects(setup.files.removeRetiredObject(objectId), { code: 'STORAGE_NOT_FOUND' });
});

test('retirement cannot erase an observed close failure after unlink or after a failed open', async context => {
  for (const phase of ['unlink', 'failed-open'] as const) {
    const setup = await fixture(context), transferId = randomUUID(), objectId = randomUUID();
    const source = setup.keep(await setup.files.createStaging(transferId)); await source.close();
    await setup.files.publish(transferId, objectId); await setup.files.removeStaging(transferId);
    const originalOpen = fs.open; let close!: () => Promise<void>;
    const mocked = context.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
      const handle = await originalOpen(...args);
      if (args[0] === setup.object(objectId)) {
        close = handle.close.bind(handle);
        context.mock.method(handle, 'close', async () => { throw new Error('private native close error'); });
      }
      return handle;
    });
    if (phase === 'failed-open') {
      await fs.chmod(setup.object(objectId), 0o640);
      await assert.rejects(setup.files.openObject(objectId), { code: 'STORAGE_CLOSE_UNCERTAIN' });
      await fs.chmod(setup.object(objectId), 0o600);
    } else await assert.rejects(setup.files.removeRetiredObject(objectId), { code: 'STORAGE_CLOSE_UNCERTAIN' });
    mocked.mock.restore(); await close();
    assert.throws(() => setup.files.assertCloseSafe(), { code: 'STORAGE_CLOSE_UNCERTAIN' });
    await assert.rejects(setup.files.removeRetiredObject(objectId), { code: 'STORAGE_CLOSE_UNCERTAIN' });
    // A new capability models the next process, after all descriptors were closed.
    const restarted = await ServerFiles.open(setup.root);
    assert.equal(await restarted.removeRetiredObject(objectId), phase === 'failed-open');
  }
});

test('retirement staging cleanup verifies both expected links and refuses unrelated or extra aliases', async context => {
  const setup = await fixture(context), transferId = randomUUID(), objectId = randomUUID(), otherId = randomUUID();
  const source = setup.keep(await setup.files.createStaging(transferId)), other = setup.keep(await setup.files.createStaging(otherId));
  await writeAll(source, Buffer.from('retire'), 0); await source.close(); await other.close();
  await setup.files.publish(transferId, objectId);
  await assert.rejects(setup.files.removeRetiredStaging(otherId, objectId), { code: 'STORAGE_CHANGED' });
  const alias = join(setup.parent, 'alias'); await fs.link(setup.staging(transferId), alias);
  await assert.rejects(setup.files.removeRetiredStaging(transferId, objectId), { code: 'STORAGE_UNSAFE_PATH' });
  await fs.unlink(alias); assert.equal(await setup.files.removeRetiredStaging(transferId, objectId), true);
  assert.equal((await fs.stat(setup.object(objectId))).nlink, 1); assert.equal(await setup.files.removeRetiredStaging(transferId, objectId), false);
  assert.equal(await setup.files.removeRetiredObject(objectId), true);
  const remainingId = randomUUID(), missingObject = `${objectId.slice(0, 2)}${randomUUID().slice(2)}`;
  await setup.files.closeOwned(setup.keep(await setup.files.createStaging(remainingId)));
  await fs.link(setup.staging(remainingId), alias);
  await assert.rejects(setup.files.removeRetiredStaging(remainingId, missingObject), { code: 'STORAGE_UNSAFE_PATH' });
  await fs.unlink(alias); assert.equal(await setup.files.removeRetiredStaging(remainingId, missingObject), true);
});
