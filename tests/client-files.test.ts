import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import fs, { type FileHandle } from 'node:fs/promises';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { LIMITS } from '../packages/domain/src/limits.js';
import { LocalDownload, SourceFile, type DownloadBinding, type NativeFileIdentity } from '../packages/storage/src/client-files.js';
import { hashFile } from '../packages/storage/src/server-files.js';

const digest = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
const runtime = fileURLToPath(new URL('../.runtime/', import.meta.url));
const chunkBytes = 64 * 1024;
async function native(path: string): Promise<NativeFileIdentity> {
  const stat = await fs.lstat(path, { bigint: true }); return { dev: String(stat.dev), ino: String(stat.ino) };
}
async function fixture(context: TestContext) {
  await fs.mkdir(runtime, { mode: 0o700 }).catch((error: NodeJS.ErrnoException) => { if (error.code !== 'EEXIST') throw error; });
  const parent = await fs.mkdtemp(join(runtime, 'g2-client-files-'));
  await fs.chmod(parent, 0o755);
  const resources: { close(): Promise<void> }[] = [];
  context.after(async () => {
    for (const resource of resources) await resource.close().catch(() => undefined);
    await fs.rm(parent, { force: true, recursive: true });
  });
  const keep = <T extends { close(): Promise<void> }>(resource: T): T => { resources.push(resource); return resource; };
  return { parent, keep,
    source: async (bytes: Uint8Array, name = randomUUID()) => {
      const path = join(parent, name); await fs.writeFile(path, bytes, { mode: 0o644 });
      return { path, source: keep(await SourceFile.open(path, await native(path))) };
    },
    download: async (bytes: Uint8Array, name = 'result.bin', changes: Partial<DownloadBinding> = {}) => {
      const binding: DownloadBinding = { profileId: randomUUID(), serverIdentity: 'a'.repeat(64), userId: randomUUID(),
        transferId: randomUUID(), clientOperationId: randomUUID(), objectId: randomUUID(), version: '1',
        size: bytes.byteLength, sha256: digest(bytes), ...changes };
      const selection = { destinationPath: join(parent, name), parentIdentity: await native(parent) };
      const local = keep(await LocalDownload.create({ ...selection, binding }));
      const workspace = join(parent, `.sft-${binding.transferId}`);
      return { local, binding, selection, workspace, partPath: join(workspace, 'content.part'), statePath: join(workspace, 'state.json') };
    },
  };
}
async function feed(local: LocalDownload, bytes: Uint8Array): Promise<void> {
  for (let offset = 0; offset < bytes.byteLength; offset += chunkBytes) {
    await local.write(offset, bytes.subarray(offset, offset + chunkBytes));
  }
}
type Internals = { part: FileHandle; parent: { file: FileHandle }; workspace: { file: FileHandle } };
const internals = (local: LocalDownload): Internals => local as unknown as Internals;

test('native source selection accepts ordinary 0644 files, exact reads, full/prefix hashes and independent read-only handles', async context => {
  const setup = await fixture(context), bytes = Buffer.from(Array.from({ length: 170_003 }, (_, i) => i % 251));
  const { source, path } = await setup.source(bytes);
  assert.equal((await fs.stat(path)).mode & 0o777, 0o644);
  assert.equal(source.size, bytes.length);
  assert.deepEqual(await source.read(9, chunkBytes), bytes.subarray(9, 9 + chunkBytes));
  assert.equal((await source.hash()).sha256, digest(bytes));
  assert.equal((await source.hash({ size: 65_541 })).sha256, digest(bytes.subarray(0, 65_541)));
  assert.equal((await source.hash({ size: 0 })).sha256, digest(Buffer.alloc(0)));
  const reader = setup.keep(await source.openReader());
  await assert.rejects(reader.write(Buffer.from('not writable')));
  await reader.close(); await source.verifyUnchanged();
  await source.close(); await source.close();
  await assert.rejects(source.hash(), { code: 'LOCAL_CLOSED' });
});

test('source paths and native identities reject aliases, symlinks, directories and FIFOs without blocking', { timeout: 4_000 }, async context => {
  const setup = await fixture(context), { path } = await setup.source(Buffer.from('keep'));
  await assert.rejects(SourceFile.open(path, { ...await native(path), ino: '0' }), { code: 'LOCAL_CHANGED' });
  await assert.rejects(SourceFile.open('relative/file', await native(path)), { code: 'LOCAL_BAD_INPUT' });
  const link = join(setup.parent, 'file-link'); await fs.symlink(path, link);
  await assert.rejects(SourceFile.open(link, await native(link)), { code: 'LOCAL_UNSAFE' });
  await assert.rejects(SourceFile.open(setup.parent, await native(setup.parent)), { code: 'LOCAL_UNSAFE' });
  const alias = join(setup.parent, 'parent-alias'); await fs.symlink(setup.parent, alias);
  await assert.rejects(SourceFile.open(join(alias, path.split('/').at(-1)!), await native(path)), { code: 'LOCAL_UNSAFE' });
  const fifo = join(setup.parent, 'fifo'); await promisify(execFile)('mkfifo', [fifo]);
  await assert.rejects(SourceFile.open(fifo, await native(fifo)), { code: 'LOCAL_UNSAFE' });
});

test('source detects replacement, truncation and same-length modification before emitting more data', async context => {
  const setup = await fixture(context);
  for (const mutation of ['replace', 'truncate', 'modify'] as const) {
    const { source, path } = await setup.source(Buffer.alloc(100, 0x61));
    if (mutation === 'replace') { await fs.rename(path, `${path}-old`); await fs.writeFile(path, Buffer.alloc(100, 0x61)); }
    if (mutation === 'truncate') await fs.truncate(path, 10);
    if (mutation === 'modify') { await fs.writeFile(path, Buffer.alloc(100, 0x62)); await fs.utimes(path, new Date(1), new Date(2)); }
    await assert.rejects(source.verifyUnchanged(), { code: 'LOCAL_CHANGED' });
    await assert.rejects(source.read(0, 10), { code: 'LOCAL_CHANGED' });
    await assert.rejects(source.openReader(), { code: 'LOCAL_CHANGED' });
  }
});

test('source bounded scanner handles short reads, catches mutation during scan, and honors abort/bounds', async context => {
  const setup = await fixture(context), bytes = Buffer.alloc(180_000, 0x6c), { source, path } = await setup.source(bytes);
  const file = (source as unknown as { file: FileHandle }).file, original = file.read;
  const buffers = new Set<Uint8Array>(); let count = 0;
  const short = context.mock.method(file, 'read', async (...args: unknown[]) => {
    const [buffer, offset, length, position] = args as [Uint8Array, number, number, number];
    assert(length <= chunkBytes); assert(buffer.byteLength <= chunkBytes); buffers.add(buffer); count++;
    return Reflect.apply(original, file, [buffer, offset, Math.min(length, 997), position]);
  });
  assert.equal((await source.hash()).sha256, digest(bytes)); assert(count > 100); assert.equal(buffers.size, 1);
  assert.deepEqual(await source.read(7, 20_000), bytes.subarray(7, 20_007)); short.mock.restore();
  const controller = new AbortController(); controller.abort();
  await assert.rejects(source.hash({ signal: controller.signal }), { code: 'LOCAL_ABORTED' });
  await assert.rejects(source.read(0, chunkBytes + 1), { code: 'LOCAL_BAD_INPUT' });
  await assert.rejects(source.read(bytes.length, 1), { code: 'LOCAL_BAD_INPUT' });
  await assert.rejects(source.hash({ size: bytes.length + 1 }), { code: 'LOCAL_SIZE_MISMATCH' });
  await assert.rejects(source.hash({ size: -1 }), { code: 'LOCAL_BAD_INPUT' });
  let mutated = false;
  context.mock.method(file, 'read', async (...args: unknown[]) => {
    const result = await Reflect.apply(original, file, args);
    if (!mutated) { mutated = true; await fs.truncate(path, 1); }
    return result;
  });
  await assert.rejects(source.hash(), { code: 'LOCAL_CHANGED' });
});

test('file size ceiling is 2 GiB, including sparse selected sources and declared downloads', async context => {
  const setup = await fixture(context), path = join(setup.parent, 'sparse');
  await fs.writeFile(path, ''); await fs.truncate(path, LIMITS.maxFileBytes);
  const selected = setup.keep(await SourceFile.open(path, await native(path)));
  assert.equal(selected.size, LIMITS.maxFileBytes); await selected.close();
  await fs.truncate(path, LIMITS.maxFileBytes + 1);
  await assert.rejects(SourceFile.open(path, await native(path)), { code: 'LOCAL_SIZE_MISMATCH' });
  const { local } = await setup.download(Buffer.alloc(0), 'large', { size: LIMITS.maxFileBytes });
  await local.cancel();
  await assert.rejects(setup.download(Buffer.alloc(0), 'too-large', { size: LIMITS.maxFileBytes + 1 }), { code: 'LOCAL_BAD_INPUT' });
});

test('download creation binds private files to an ordinary chosen directory and checks all identifiers', async context => {
  const setup = await fixture(context), download = await setup.download(Buffer.from('hello'));
  const { binding, selection, workspace, partPath, statePath, local } = download;
  for (const [path, mode] of [[workspace, 0o700], [partPath, 0o600], [statePath, 0o600]] as const) {
    assert.equal((await fs.stat(path)).mode & 0o7777, mode);
    assert.equal((await fs.stat(path)).dev, (await fs.stat(setup.parent)).dev);
  }
  assert.equal((await fs.stat(setup.parent)).mode & 0o777, 0o755);
  const state = JSON.parse(await fs.readFile(statePath, 'utf8'));
  assert.deepEqual(state.binding, binding); assert.deepEqual(state.parentIdentity, selection.parentIdentity);
  assert.equal(state.destinationName, 'result.bin'); assert.equal(state.state, 'RECEIVING');
  assert(!JSON.stringify(local.snapshot()).includes(setup.parent));
  await assert.rejects(LocalDownload.create({ ...selection, binding }), { code: 'LOCAL_BUSY' });
  await local.close();
  await assert.rejects(LocalDownload.create({ ...selection, binding }), { code: 'LOCAL_CONFLICT' });
  await assert.rejects(LocalDownload.create({ ...selection, binding: { ...binding, transferId: randomUUID() },
    parentIdentity: { ...selection.parentIdentity, ino: '0' } }), { code: 'LOCAL_CHANGED' });
  for (const invalid of ['../escape', binding.transferId.toUpperCase(), '00000000-0000-0000-0000-000000000000']) {
    await assert.rejects(LocalDownload.create({ ...selection, binding: { ...binding, transferId: invalid } }), { code: 'LOCAL_BAD_INPUT' });
  }
  await assert.rejects(LocalDownload.create({ ...selection, binding: { ...binding, version: '01' } }), { code: 'LOCAL_BAD_INPUT' });
  await assert.rejects(LocalDownload.create({ ...selection, binding: { ...binding, version: '18446744073709551616' } }), { code: 'LOCAL_BAD_INPUT' });
  await assert.rejects(LocalDownload.create({ ...selection, destinationPath: join(setup.parent, 'bad\\name'), binding }), { code: 'LOCAL_BAD_INPUT' });
});

test('checkpoint syncs data before atomically replacing and syncing state, using incremental prefix hashes', async context => {
  const setup = await fixture(context), bytes = Buffer.alloc(100_003, 0x35);
  const { local, statePath } = await setup.download(bytes); await feed(local, bytes);
  const { part, workspace } = internals(local), events: string[] = [];
  const partSync = part.sync, workspaceSync = workspace.file.sync, open = fs.open, rename = fs.rename;
  context.mock.method(part, 'sync', async () => { events.push('dataSync'); return Reflect.apply(partSync, part, []); });
  context.mock.method(workspace.file, 'sync', async () => { events.push('directorySync'); return Reflect.apply(workspaceSync, workspace.file, []); });
  context.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
    const file = await Reflect.apply(open, fs, args);
    if (String(args[0]).includes('/.state-')) {
      const sync = file.sync;
      context.mock.method(file, 'sync', async () => { events.push('stateSync'); return Reflect.apply(sync, file, []); });
    }
    return file;
  });
  context.mock.method(fs, 'rename', async (...args: Parameters<typeof fs.rename>) => {
    events.push('stateReplace'); return Reflect.apply(rename, fs, args);
  });
  context.mock.method(part, 'read', async () => { throw new Error('checkpoint must not rescan the file'); });
  const checkpoint = await local.checkpoint();
  assert.deepEqual(events, ['dataSync', 'stateSync', 'stateReplace', 'directorySync']);
  assert.equal(checkpoint.durableOffset, bytes.length); assert.equal(checkpoint.durablePrefixSha256, digest(bytes));
  const manifest = JSON.parse(await fs.readFile(statePath, 'utf8'));
  assert.equal(manifest.durableOffset, bytes.length); assert.equal(manifest.durablePrefixSha256, digest(bytes));
});

test('short writes complete fully; a partial failure poisons reception without claiming a checkpoint', async context => {
  const setup = await fixture(context), bytes = Buffer.alloc(60_000, 0x7a);
  const good = await setup.download(bytes), file = internals(good.local).part, original = file.write;
  let calls = 0;
  const short = context.mock.method(file, 'write', async (...args: unknown[]) => {
    const [buffer, offset, length, position] = args as [Uint8Array, number, number, number];
    calls++; return Reflect.apply(original, file, [buffer, offset, Math.min(997, length), position]);
  });
  assert.equal(await good.local.write(0, bytes), bytes.length); assert(calls > 50); short.mock.restore();
  assert.equal((await good.local.checkpoint()).durablePrefixSha256, digest(bytes));
  const broken = await setup.download(bytes, 'broken'), brokenFile = internals(broken.local).part, real = brokenFile.write;
  let writes = 0;
  context.mock.method(brokenFile, 'write', async (...args: unknown[]) => {
    if (++writes > 1) throw Object.assign(new Error('sensitive local path'), { code: 'ENOSPC' });
    const [buffer, offset, , position] = args as [Uint8Array, number, number, number];
    return Reflect.apply(real, brokenFile, [buffer, offset, 99, position]);
  });
  await assert.rejects(broken.local.write(0, bytes), { code: 'DISK_FULL', message: 'DISK_FULL' });
  assert.equal(broken.local.snapshot().durableOffset, 0);
  await assert.rejects(broken.local.checkpoint(), { code: 'LOCAL_RECOVERY_REQUIRED' });
  await assert.rejects(broken.local.publish(), { code: 'LOCAL_RECOVERY_REQUIRED' });
  assert.equal((await broken.local.cancel()).state, 'CANCELLED');
  await assert.rejects(fs.stat(broken.partPath), { code: 'ENOENT' });
});

test('download admission rejects holes/oversize and caps queued DATA at 1 MiB while reserving cancellation', async context => {
  const setup = await fixture(context), bytes = Buffer.alloc(17 * chunkBytes, 0x42), { local, selection } = await setup.download(bytes);
  await assert.rejects(local.write(1, bytes.subarray(0, 1)), { code: 'LOCAL_BAD_INPUT' });
  await assert.rejects(local.write(0, bytes.subarray(0, chunkBytes + 1)), { code: 'LOCAL_BAD_INPUT' });
  const writes = Array.from({ length: 16 }, (_, index) => local.write(index * chunkBytes, bytes.subarray(index * chunkBytes, (index + 1) * chunkBytes)));
  await assert.rejects(local.write(16 * chunkBytes, bytes.subarray(16 * chunkBytes)), { code: 'LOCAL_BUSY' });
  const cancelled = local.cancel();
  await Promise.all(writes); assert.equal((await cancelled).state, 'CANCELLED');
  await assert.rejects(local.publish(), { code: 'LOCAL_CANCELLED' });
  await assert.rejects(local.write(0, Buffer.from('x')), { code: 'LOCAL_CANCELLED' });
  await assert.rejects(fs.stat(selection.destinationPath), { code: 'ENOENT' });
});

test('empty and nonempty publication persist a stable receipt and survive repeat publish, cancel and reopen', async context => {
  const setup = await fixture(context);
  for (const bytes of [Buffer.alloc(0), Buffer.alloc(150_003, 0x44)]) {
    const { local, selection, binding, partPath, statePath } = await setup.download(bytes, randomUUID());
    await feed(local, bytes);
    const receipt = await local.publish();
    assert.equal(receipt.size, String(bytes.length)); assert.equal(receipt.sha256, digest(bytes));
    assert.deepEqual(await fs.readFile(selection.destinationPath), bytes);
    assert.equal((await fs.stat(selection.destinationPath)).ino, (await fs.stat(partPath)).ino);
    assert.equal(JSON.parse(await fs.readFile(statePath, 'utf8')).state, 'LOCAL_COMMITTED');
    assert.deepEqual(await local.publish(), receipt);
    assert.equal((await local.cancel()).state, 'LOCAL_COMMITTED');
    assert.deepEqual(await local.publish(), receipt);
    await local.close();
    const reopened = setup.keep(await LocalDownload.reopenCommitted(selection, binding));
    assert.deepEqual(reopened.snapshot().receipt, receipt);
    await assert.rejects(reopened.markReceiptAcknowledged(randomUUID()), { code: 'LOCAL_BAD_INPUT' });
    assert.equal((await reopened.markReceiptAcknowledged(receipt.receiptId)).receiptAcknowledged, true);
    assert.equal((await reopened.markReceiptAcknowledged(receipt.receiptId)).receiptAcknowledged, true);
    assert.deepEqual(await fs.readFile(selection.destinationPath), bytes);
    await reopened.close();
    const confirmed = setup.keep(await LocalDownload.reopenCommitted(selection, binding));
    assert.equal(confirmed.snapshot().receiptAcknowledged, true);
  }
});

test('FINISH shares the DATA queue; cancel-before-publish forbids publication while publish-before-cancel preserves it', async context => {
  const setup = await fixture(context), bytes = Buffer.alloc(60_001, 0x55);
  const first = await setup.download(bytes, 'cancel-first');
  const firstWrite = first.local.write(0, bytes), cancel = first.local.cancel();
  await assert.rejects(first.local.publish(), { code: 'LOCAL_CANCELLED' });
  await firstWrite; await cancel;
  await assert.rejects(fs.stat(first.selection.destinationPath), { code: 'ENOENT' });
  const second = await setup.download(bytes, 'publish-first');
  const write = second.local.write(0, bytes), publish = second.local.publish(), lateCancel = second.local.cancel();
  await write; const receipt = await publish;
  assert.deepEqual((await lateCancel).receipt, receipt);
  assert.deepEqual(await fs.readFile(second.selection.destinationPath), bytes);
});

test('unrelated destination files and symlinks are never overwritten and retain the verified partial for conflict handling', async context => {
  const setup = await fixture(context), bytes = Buffer.from('incoming');
  for (const symlink of [false, true]) {
    const entry = await setup.download(bytes, randomUUID()); await feed(entry.local, bytes);
    const other = join(setup.parent, randomUUID()); await fs.writeFile(other, 'preserve');
    if (symlink) await fs.symlink(other, entry.selection.destinationPath);
    else await fs.writeFile(entry.selection.destinationPath, 'preserve');
    await assert.rejects(entry.local.publish(), { code: 'LOCAL_CONFLICT' });
    assert.equal(await fs.readFile(entry.selection.destinationPath, 'utf8'), 'preserve');
    assert.deepEqual(await fs.readFile(entry.partPath), bytes);
    assert.equal((await entry.local.cancel()).state, 'CANCELLED');
    assert.equal(await fs.readFile(entry.selection.destinationPath, 'utf8'), 'preserve');
  }
});

test('length and full content digest are independently required before a file becomes visible', async context => {
  const setup = await fixture(context), bytes = Buffer.from('expected');
  const short = await setup.download(bytes, 'short'); await short.local.write(0, bytes.subarray(0, 3));
  await assert.rejects(short.local.publish(), { code: 'LOCAL_SIZE_MISMATCH' });
  const wrong = await setup.download(bytes, 'wrong'); await feed(wrong.local, Buffer.from('tampered'));
  await assert.rejects(wrong.local.publish(), { code: 'LOCAL_HASH_MISMATCH' });
  for (const entry of [short, wrong]) await assert.rejects(fs.stat(entry.selection.destinationPath), { code: 'ENOENT' });
  const tampered = await setup.download(bytes, 'tampered'); await feed(tampered.local, bytes);
  await fs.writeFile(tampered.partPath, Buffer.from('tampered')); await fs.utimes(tampered.partPath, 1, 2);
  await assert.rejects(tampered.local.checkpoint(), { code: 'LOCAL_CHANGED' });
  await assert.rejects(tampered.local.publish(), { code: 'LOCAL_CHANGED' });
});

test('injected Worker hasher receives a dedicated read-only handle and false size/identity results cannot commit', async context => {
  const setup = await fixture(context), bytes = Buffer.from('pool hashing');
  const good = await setup.download(bytes, 'pool'); await feed(good.local, bytes);
  let captured: FileHandle | undefined;
  await good.local.publish({ hash: async (file, expected) => {
    captured = file;
    await assert.rejects(file.write(Buffer.from('readonly')));
    try { const result = await hashFile(file); assert.deepEqual(result.identity, expected); return result; }
    finally { await file.close(); }
  } });
  assert.equal(captured!.fd, -1);
  for (const field of ['size', 'identity'] as const) {
    const bad = await setup.download(bytes, randomUUID()); await feed(bad.local, bytes);
    await assert.rejects(bad.local.publish({ hash: async (file, expected) => {
      await file.close();
      return { size: field === 'size' ? 0 : bytes.length, sha256: digest(bytes),
        identity: field === 'identity' ? { ...expected, ino: '0' } : expected };
    } }), { code: field === 'size' ? 'LOCAL_SIZE_MISMATCH' : 'LOCAL_CHANGED' });
    await assert.rejects(fs.stat(bad.selection.destinationPath), { code: 'ENOENT' });
  }
});

test('checkpoint sync failure does not acknowledge bytes and requires reopening after an uncertain rename', async context => {
  const setup = await fixture(context), bytes = Buffer.from('durable retry'), entry = await setup.download(bytes);
  await feed(entry.local, bytes);
  const file = internals(entry.local).workspace.file, original = file.sync;
  let fail = true;
  context.mock.method(file, 'sync', async () => {
    if (fail) { fail = false; throw new Error('state directory sync failed'); }
    return Reflect.apply(original, file, []);
  });
  await assert.rejects(entry.local.checkpoint(), { code: 'LOCAL_IO' });
  assert.equal(entry.local.snapshot().durableOffset, 0);
  // A renamed state may already be durable. This instance must not overwrite it from stale memory.
  await assert.rejects(entry.local.checkpoint(), { code: 'LOCAL_RECOVERY_REQUIRED' });
  await assert.rejects(entry.local.publish(), { code: 'LOCAL_RECOVERY_REQUIRED' });
  await entry.local.close();
  assert.equal(JSON.parse(await fs.readFile(entry.statePath, 'utf8')).durableOffset, bytes.length);
});

test('post-link directory-sync failure never permits deletion and durable intent recovers with the same receipt', async context => {
  const setup = await fixture(context), bytes = Buffer.from('saved despite interrupted sync');
  const entry = await setup.download(bytes); await feed(entry.local, bytes);
  const parent = internals(entry.local).parent.file, sync = parent.sync;
  let failed = false;
  context.mock.method(parent, 'sync', async () => {
    if (!failed) { failed = true; throw new Error('parent sync failed'); }
    return Reflect.apply(sync, parent, []);
  });
  await assert.rejects(entry.local.publish(), { code: 'LOCAL_IO' });
  assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
  const intent = JSON.parse(await fs.readFile(entry.statePath, 'utf8'));
  assert.equal(intent.state, 'COMMITTING'); assert.equal(entry.local.snapshot().receipt, null);
  await assert.rejects(entry.local.cancel(), { code: 'LOCAL_RECOVERY_REQUIRED' });
  assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
  // Simulate restart at the same already-durable intent, before the completion
  // record could be persisted. Only receipt recovery is supported here.
  await entry.local.close(); await fs.writeFile(entry.statePath, JSON.stringify(intent), { mode: 0o600 });
  const recovered = setup.keep(await LocalDownload.reopenCommitted(entry.selection, entry.binding));
  assert.equal(recovered.snapshot().state, 'LOCAL_COMMITTED'); assert.equal(recovered.snapshot().receipt!.receiptId, intent.receiptId);
  assert.equal(JSON.parse(await fs.readFile(entry.statePath, 'utf8')).state, 'LOCAL_COMMITTED');
});

test('failed cancellation establishes a barrier and cleanup rereads the durable tombstone after close', async context => {
  const setup = await fixture(context), entry = await setup.download(Buffer.from('cancel'));
  const file = internals(entry.local).workspace.file, sync = file.sync;
  let failed = false;
  context.mock.method(file, 'sync', async () => {
    if (!failed) { failed = true; throw new Error('cancellation sync failure'); }
    return Reflect.apply(sync, file, []);
  });
  await assert.rejects(entry.local.cancel(), { code: 'LOCAL_IO' });
  await assert.rejects(entry.local.publish(), { code: 'LOCAL_RECOVERY_REQUIRED' });
  await assert.rejects(entry.local.cancel(), { code: 'LOCAL_RECOVERY_REQUIRED' });
  assert.equal(JSON.parse(await fs.readFile(entry.statePath, 'utf8')).state, 'CANCELLED');
  await entry.local.close(); await LocalDownload.cleanupTerminal(entry.selection, entry.binding);
  await assert.rejects(fs.stat(entry.partPath), { code: 'ENOENT' });
});

test('cleanup after an uncertain cancellation unlink never reuses its zero-link descriptor', async context => {
  const setup = await fixture(context), entry = await setup.download(Buffer.from('cancel after unlink'));
  const file = internals(entry.local).workspace.file, sync = file.sync;
  let count = 0;
  context.mock.method(file, 'sync', async () => {
    if (++count === 2) throw new Error('unlink directory sync failure');
    return Reflect.apply(sync, file, []);
  });
  await assert.rejects(entry.local.cancel(), { code: 'LOCAL_IO' });
  await assert.rejects(fs.stat(entry.partPath), { code: 'ENOENT' });
  await assert.rejects(entry.local.cancel(), { code: 'LOCAL_RECOVERY_REQUIRED' });
  await assert.rejects(entry.local.publish(), { code: 'LOCAL_RECOVERY_REQUIRED' });
  await entry.local.close(); await LocalDownload.cleanupTerminal(entry.selection, entry.binding);
  await assert.rejects(fs.stat(entry.workspace), { code: 'ENOENT' });
});

test('post-verification modification during intent persistence prevents publication', async context => {
  const setup = await fixture(context), bytes = Buffer.from('verified'), entry = await setup.download(bytes);
  await feed(entry.local, bytes);
  const rename = fs.rename; let changed = false;
  context.mock.method(fs, 'rename', async (...args: Parameters<typeof fs.rename>) => {
    await Reflect.apply(rename, fs, args);
    if (!changed && String(args[1]) === entry.statePath) {
      changed = true; await fs.writeFile(entry.partPath, Buffer.from('tampered')); await fs.utimes(entry.partPath, 1, 2);
    }
  });
  await assert.rejects(entry.local.publish(), { code: 'LOCAL_CHANGED' });
  await assert.rejects(fs.stat(entry.selection.destinationPath), { code: 'ENOENT' });
});

test('post-link recovery reopens with the injected bounded hash executor', async context => {
  const setup = await fixture(context), bytes = Buffer.from('recover in worker'), entry = await setup.download(bytes);
  await feed(entry.local, bytes);
  const file = internals(entry.local).parent.file, sync = file.sync; let failed = false, scans = 0;
  context.mock.method(file, 'sync', async () => {
    if (!failed) { failed = true; throw new Error('post-link sync failure'); }
    return Reflect.apply(sync, file, []);
  });
  const hasher = async (file: FileHandle) => {
    scans++;
    try { return await hashFile(file); } finally { await file.close(); }
  };
  await assert.rejects(entry.local.publish({ hash: hasher }), { code: 'LOCAL_IO' });
  await assert.rejects(entry.local.cancel(), { code: 'LOCAL_RECOVERY_REQUIRED' });
  await entry.local.close();
  const recovered = setup.keep(await LocalDownload.reopenCommitted(entry.selection, entry.binding, { hash: hasher }));
  assert.equal(recovered.snapshot().state, 'LOCAL_COMMITTED');
  assert.equal(scans, 2);
});

test('recovery binds server/user/object/version and rejects forged state, replaced files and unfinished reception', async context => {
  const setup = await fixture(context), bytes = Buffer.from('recovery binding'), entry = await setup.download(bytes);
  await feed(entry.local, bytes); await entry.local.publish(); await entry.local.close();
  for (const change of [{ userId: randomUUID() }, { serverIdentity: 'b'.repeat(64) }, { profileId: randomUUID() },
    { objectId: randomUUID() }, { version: '2' }, { sha256: 'f'.repeat(64) }]) {
    await assert.rejects(LocalDownload.reopenCommitted(entry.selection, { ...entry.binding, ...change }), { code: 'LOCAL_CHANGED' });
  }
  const original = await fs.readFile(entry.statePath, 'utf8');
  for (const invalid of [original.slice(0, -1) + ',"schemaVersion":1}', '{"deep":'.repeat(10) + '0' + '}'.repeat(10),
    JSON.stringify({ ...JSON.parse(original), durableOffset: 0 }), ' '.repeat(16 * 1024 + 1)]) {
    await fs.writeFile(entry.statePath, invalid);
    await assert.rejects(LocalDownload.reopenCommitted(entry.selection, entry.binding), { code: 'LOCAL_UNSAFE' });
  }
  await fs.writeFile(entry.statePath, original);
  await fs.unlink(entry.selection.destinationPath); await fs.writeFile(entry.selection.destinationPath, bytes, { mode: 0o600 });
  await assert.rejects(LocalDownload.reopenCommitted(entry.selection, entry.binding), { code: 'LOCAL_RECOVERY_REQUIRED' });
  const unfinished = await setup.download(bytes, 'unfinished'); await unfinished.local.close();
  await assert.rejects(LocalDownload.reopenCommitted(unfinished.selection, unfinished.binding), { code: 'LOCAL_RECOVERY_REQUIRED' });
});

test('changed parent/task directory identities, unsafe modes and symlink manifests fail closed', async context => {
  const setup = await fixture(context), bytes = Buffer.from('protect boundaries');
  const entry = await setup.download(bytes); await feed(entry.local, bytes);
  await fs.chmod(entry.workspace, 0o755);
  await assert.rejects(entry.local.checkpoint(), { code: 'LOCAL_UNSAFE' });
  await fs.chmod(entry.workspace, 0o700);
  await fs.rename(entry.workspace, `${entry.workspace}-old`); await fs.mkdir(entry.workspace, { mode: 0o700 });
  await assert.rejects(entry.local.publish(), { code: 'LOCAL_CHANGED' });
  const other = await setup.download(bytes, 'manifest-link'); await feed(other.local, bytes); await other.local.publish(); await other.local.close();
  await fs.rename(other.statePath, `${other.statePath}-original`); await fs.symlink(`${other.statePath}-original`, other.statePath);
  await assert.rejects(LocalDownload.reopenCommitted(other.selection, other.binding), { code: 'LOCAL_UNSAFE' });
});

test('close drains admitted writes, releases all handles, and rejects further work without deleting final files', async context => {
  const setup = await fixture(context), bytes = Buffer.from('close order'), entry = await setup.download(bytes);
  const write = entry.local.write(0, bytes), publish = entry.local.publish(), closed = entry.local.close();
  await assert.rejects(entry.local.checkpoint(), { code: 'LOCAL_CLOSED' });
  await write; await publish; await closed; await entry.local.close();
  for (const file of [internals(entry.local).part, internals(entry.local).workspace.file, internals(entry.local).parent.file]) assert.equal(file.fd, -1);
  assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
});

test('terminal cleanup removes acknowledged metadata and its extra link while preserving the final file', async context => {
  const setup = await fixture(context), bytes = Buffer.from('keep the published file'), entry = await setup.download(bytes);
  await feed(entry.local, bytes); const receipt = await entry.local.publish();
  await entry.local.markReceiptAcknowledged(receipt.receiptId); await entry.local.close();
  await LocalDownload.cleanupTerminal(entry.selection, entry.binding);
  assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
  assert.equal((await fs.stat(entry.selection.destinationPath)).nlink, 1);
  await assert.rejects(fs.stat(entry.workspace), { code: 'ENOENT' });
  await LocalDownload.cleanupTerminal(entry.selection, entry.binding);
});

test('terminal cleanup preserves pending receipts and unfinished downloads but removes cancelled workspaces', async context => {
  const setup = await fixture(context), bytes = Buffer.from('pending confirmation'), entry = await setup.download(bytes);
  await feed(entry.local, bytes); await entry.local.publish(); await entry.local.close();
  await assert.rejects(LocalDownload.cleanupTerminal(entry.selection, entry.binding), { code: 'LOCAL_RECOVERY_REQUIRED' });
  assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
  const unfinished = await setup.download(bytes, 'unfinished-cleanup'); await unfinished.local.close();
  await assert.rejects(LocalDownload.cleanupTerminal(unfinished.selection, unfinished.binding), { code: 'LOCAL_RECOVERY_REQUIRED' });
  const cancelled = await setup.download(bytes, 'cancelled-cleanup'); await feed(cancelled.local, bytes);
  await cancelled.local.cancel(); await cancelled.local.close();
  await LocalDownload.cleanupTerminal(cancelled.selection, cancelled.binding);
  await assert.rejects(fs.stat(cancelled.workspace), { code: 'ENOENT' });
});

test('terminal cleanup validates identity and ownership and never recursively removes unknown entries', async context => {
  const setup = await fixture(context), entry = await setup.download(Buffer.alloc(0));
  const receipt = await entry.local.publish(); await entry.local.markReceiptAcknowledged(receipt.receiptId); await entry.local.close();
  await assert.rejects(LocalDownload.cleanupTerminal(entry.selection, { ...entry.binding, userId: randomUUID() }), { code: 'LOCAL_CHANGED' });
  await assert.rejects(LocalDownload.cleanupTerminal({ ...entry.selection, parentIdentity: { ...entry.selection.parentIdentity, ino: '0' } }, entry.binding), { code: 'LOCAL_CHANGED' });
  const unknown = join(entry.workspace, 'unrelated.txt'); await fs.writeFile(unknown, 'preserve');
  await assert.rejects(LocalDownload.cleanupTerminal(entry.selection, entry.binding), { code: 'LOCAL_UNSAFE' });
  assert.equal(await fs.readFile(unknown, 'utf8'), 'preserve'); assert(await fs.stat(entry.statePath));
});

test('terminal cleanup recovers partial metadata removal and never follows a replaced part symlink', async context => {
  const setup = await fixture(context), bytes = Buffer.from('safe cleanup'), entry = await setup.download(bytes);
  await feed(entry.local, bytes); const receipt = await entry.local.publish();
  await entry.local.markReceiptAcknowledged(receipt.receiptId); await entry.local.close();
  await fs.unlink(entry.partPath); await fs.symlink(entry.selection.destinationPath, entry.partPath);
  await assert.rejects(LocalDownload.cleanupTerminal(entry.selection, entry.binding), { code: 'LOCAL_UNSAFE' });
  assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
  await fs.unlink(entry.partPath); await LocalDownload.cleanupTerminal(entry.selection, entry.binding);
  assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
  await fs.mkdir(entry.workspace, { mode: 0o700 }); // crash after removing manifest but before rmdir
  await LocalDownload.cleanupTerminal(entry.selection, entry.binding);
  await assert.rejects(fs.stat(entry.workspace), { code: 'ENOENT' });
});
