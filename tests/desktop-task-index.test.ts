import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DownloadTaskIndex, TaskIndex, validIndexedUpload, type IndexedDownload, type IndexedUpload,
  type IndexedUploadTask, type TaskIndexPort } from '../apps/desktop/src/download-index.js';
import { EMPTY_SHA256, type UploadTaskSnapshot } from '../packages/protocol/src/index.js';

const id = (value: number): string => `00000000-0000-4000-8000-${value.toString(16).padStart(12, '0')}`;
const identity = { profileId: id(1), serverIdentity: 'a'.repeat(64), userId: id(2) };
const contentHash = 'b'.repeat(64), prefixHash = 'c'.repeat(64);
const maxBytes = 8 * 1024 * 1024;
function upload(value = 10): IndexedUpload {
  return { ...identity, operationId: id(value), request: { dirId: id(4), name: '实验文件.bin', size: '100', sha256: contentHash },
    sourceHint: { name: 'source.bin', identity: { dev: '1', ino: '2', size: 100, mtimeNs: '1000000', ctimeNs: '1000000' } },
    serverTask: null, state: 'STAGED', code: null, createdAtMs: 1, updatedAtMs: 1 };
}
function download(value = 20): IndexedDownload {
  return { ...identity, operationId: id(value), selection: { destinationPath: '/private/selected/file.bin', parentIdentity: { dev: '1', ino: '2' } },
    file: { fileId: id(3), dirId: id(4), objectId: id(5), version: '1', name: 'file.bin', size: '100', sha256: contentHash, committedAtMs: 1 },
    binding: null, state: 'STAGED', code: null, createdAtMs: 1, updatedAtMs: 1 };
}
function binding(value = 20) {
  return { ...identity, transferId: id(500), clientOperationId: id(value), objectId: id(5), version: '1', size: 100, sha256: contentHash };
}
function snapshot(value = 10, change: Partial<UploadTaskSnapshot> = {}): UploadTaskSnapshot {
  const entry = upload(value), state = change.state ?? 'READY';
  return { transferId: id(value + 10000), clientOperationId: entry.operationId, direction: 'upload', state,
    taskRevision: '1', ...entry.request, durableOffset: state === 'COMPLETED' ? entry.request.size : '0',
    durablePrefixSha256: state === 'COMPLETED' ? contentHash : EMPTY_SHA256,
    leaseEpoch: '1', createdAtMs: 10, updatedAtMs: 10, expiresAtMs: 86400010, error: null,
    file: state === 'COMPLETED' ? { fileId: id(3), objectId: id(5), version: '1', ...entry.request, committedAtMs: 20 } : null,
    reservation: state === 'COMPLETED' ? 'CONVERTED' : ['FAILED', 'CANCELLED', 'EXPIRED'].includes(state) ? 'RELEASED' : 'HELD', ...change };
}
type Stored = (IndexedDownload & { direction: 'download' }) | (IndexedUpload & { direction: 'upload' });
async function fixture(t: { after(fn: () => Promise<void>): void }, seed?: { schemaVersion: number; entries: unknown[] }) {
  const parent = await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), 'sft-task-index-')), root = path.join(parent, 'state');
  if (seed) { await fs.mkdir(root, { mode: 0o700 }); await fs.writeFile(path.join(root, 'tasks-index.json'), JSON.stringify(seed), { mode: 0o600 }); }
  const index = await TaskIndex.open(root);
  t.after(async () => { await index.close(); await fs.rm(parent, { recursive: true, force: true }); });
  return { root, index, filename: path.join(root, 'tasks-index.json') };
}

test('v1 download import is read-only until a successful mixed index mutation writes v2', async t => {
  const old: IndexedDownload = { ...download(), binding: binding(), state: 'LOCAL_COMMITTED', code: 'CONNECTION_CLOSED', updatedAtMs: 5 };
  const original = JSON.stringify({ schemaVersion: 1, entries: [old] }), f = await fixture(t, JSON.parse(original));
  const before = await fs.stat(f.filename, { bigint: true });
  assert.deepEqual(await f.index.list(identity), [old]); assert.deepEqual(await f.index.listUploads(identity), []);
  await assert.rejects(f.index.stageUpload(upload(20)), { code: 'TASK_INDEX_CONFLICT' });
  assert.equal(await fs.readFile(f.filename, 'utf8'), original);
  assert.equal((await fs.stat(f.filename, { bigint: true })).mtimeNs, before.mtimeNs);
  await f.index.stageUpload(upload());
  const disk = JSON.parse(await fs.readFile(f.filename, 'utf8'));
  assert.equal(disk.schemaVersion, 2); assert.deepEqual(disk.entries[0], { ...old, direction: 'download' });
  await f.index.close(); const reopened = await TaskIndex.open(f.root);
  try { assert.deepEqual(await reopened.list(identity), [old]); assert.deepEqual(await reopened.listUploads(identity), [upload()]); }
  finally { await reopened.close(); }
});

test('one writer serializes mixed operations and keeps both APIs direction isolated', async t => {
  const f = await fixture(t), port: TaskIndexPort = f.index;
  assert.equal(TaskIndex, DownloadTaskIndex);
  await Promise.all([port.stageUpload(upload()), port.stage(download()), port.stageUpload(upload(11)), port.stage(download(21))]);
  await Promise.all([port.bindUpload(id(10), snapshot()), port.bind(id(20), binding())]);
  await assert.rejects(port.stageUpload(upload(20)), { code: 'TASK_INDEX_CONFLICT' });
  await assert.rejects(port.stage(download(10)), { code: 'TASK_INDEX_CONFLICT' });
  await assert.rejects(port.bind(id(10), binding(10)), { code: 'TASK_INDEX_CONFLICT' });
  await assert.rejects(port.finish(id(10), 'FAILED', null), { code: 'TASK_INDEX_CONFLICT' });
  await assert.rejects(port.remove(id(10)), { code: 'TASK_INDEX_CONFLICT' });
  await assert.rejects(port.bindUpload(id(20), snapshot(20)), { code: 'TASK_INDEX_CONFLICT' });
  await assert.rejects(port.finishUpload(id(20), 'FAILED', null), { code: 'TASK_INDEX_CONFLICT' });
  await assert.rejects(port.removeUpload(id(20)), { code: 'TASK_INDEX_CONFLICT' });
  await Promise.all([port.removeUpload(id(11)), port.remove(id(21))]);
  assert.equal((await port.list(identity)).length, 1); assert.equal((await port.listUploads(identity)).length, 1);
  assert.equal(JSON.parse(await fs.readFile(f.filename, 'utf8')).entries.length, 2);
});

test('upload entries and returned snapshots cannot escape their identity or mutate queued data', async t => {
  const f = await fixture(t), entry = upload(), staged = f.index.stageUpload(entry);
  entry.request.name = 'changed.bin'; entry.sourceHint!.identity = { ...entry.sourceHint!.identity, ino: '99' };
  await staged;
  for (const changed of [{ ...identity, profileId: id(99) }, { ...identity, userId: id(99) }, { ...identity, serverIdentity: 'd'.repeat(64) }]) {
    assert.deepEqual(await f.index.listUploads(changed), []);
  }
  const task = snapshot(), bound = f.index.bindUpload(id(10), task); task.name = 'changed.bin'; await bound;
  const listed = (await f.index.listUploads(identity))[0]!;
  assert.equal(listed.request.name, upload().request.name); assert.equal(listed.sourceHint?.identity.ino, '2');
  listed.request.name = 'mutated.bin'; listed.serverTask!.state = 'FAILED';
  assert.equal((await f.index.listUploads(identity))[0]?.request.name, upload().request.name);
  assert.equal((await f.index.listUploads(identity))[0]?.serverTask?.state, 'READY');
});

test('download writes and both identity queries capture their object parameters before entering the queue', async t => {
  const f = await fixture(t), entry = download(), selected = { ...entry.selection };
  entry.selection = selected; const staged = f.index.stage(entry);
  selected.destinationPath = '/private/changed.bin'; selected.parentIdentity = { dev: '7', ino: '8' };
  entry.file.name = 'changed.bin'; entry.userId = id(99);
  await staged;
  const selectedBinding = binding(), bound = f.index.bind(id(20), selectedBinding);
  selectedBinding.transferId = id(999); selectedBinding.userId = id(99); await bound;
  const saved = (await f.index.list(identity))[0]!;
  assert.deepEqual(saved.selection, download().selection); assert.deepEqual(saved.file, download().file);
  assert.deepEqual(saved.binding, binding());
  await Promise.all([f.index.stageUpload(upload()), f.index.stage({ ...download(21), userId: id(99) }),
    f.index.stageUpload({ ...upload(11), userId: id(99) })]);
  const selectedIdentity = { ...identity }, listedDownloads = f.index.list(selectedIdentity), listedUploads = f.index.listUploads(selectedIdentity);
  selectedIdentity.userId = id(99);
  assert.deepEqual((await listedDownloads).map(row => row.operationId), [id(20)]);
  assert.deepEqual((await listedUploads).map(row => row.operationId), [id(10)]);
  assert.deepEqual((await f.index.list(selectedIdentity)).map(row => row.operationId), [id(21)]);
  assert.deepEqual((await f.index.listUploads(selectedIdentity)).map(row => row.operationId), [id(11)]);
});

test('upload index strictly validates operation binding and persists no source authorization or credentials', () => {
  const base = upload(), hint = base.sourceHint!;
  assert.equal(validIndexedUpload(base), true); assert.equal(validIndexedUpload({ ...base, sourceHint: null }), true);
  assert.equal(validIndexedUpload({ ...base, sourceHint: { ...hint, name: 'e\u0301.bin' } }), true);
  const invalid: unknown[] = [
    { ...base, path: '/private/source' }, { ...base, selectionId: id(9) }, { ...base, connectionId: id(9) },
    { ...base, password: 'secret' }, { ...base, direction: 'upload' }, { ...base, state: 'BOUND' },
    { ...base, state: 'COMPLETED' }, { ...base, state: 'PAUSED' }, { ...base, operationId: id(10).toUpperCase() },
    { ...base, operationId: 'invalid' }, { ...base, request: { ...base.request, name: '../secret' } },
    { ...base, request: { ...base.request, sha256: 'b'.repeat(63) } }, { ...base, request: { ...base.request, size: '01' } },
    { ...base, request: { ...base.request, size: '2147483649' } }, { ...base, request: { ...base.request, size: '0' } },
    { ...base, request: { ...base.request, path: '/private/source' } },
    { ...base, sourceHint: { ...hint, name: '/private/source.bin' } },
    { ...base, sourceHint: { ...hint, path: '/private/source.bin' } },
    { ...base, sourceHint: { ...hint, identity: { ...hint.identity, size: 101 } } },
    { ...base, sourceHint: { ...hint, identity: { ...hint.identity, ino: '02' } } },
    { ...base, sourceHint: { ...hint, identity: { ...hint.identity, mtimeNs: '-0' } } },
    { ...base, sourceHint: { ...hint, identity: { ...hint.identity, ctimeNs: '1e3' } } },
    { ...base, sourceHint: { ...hint, identity: { ...hint.identity, extra: true } } },
  ];
  for (const value of invalid) assert.equal(validIndexedUpload(value), false, JSON.stringify(value));
});

test('unbound uncertain BEGIN entries survive restart with original operation keys and request parameters', async t => {
  const f = await fixture(t); await f.index.stageUpload(upload()); await f.index.stageUpload({ ...upload(11), sourceHint: null });
  await f.index.finishUpload(id(11), 'RECOVERY_REQUIRED', 'CONNECTION_CLOSED');
  await assert.rejects(f.index.finishUpload(id(11), 'STAGED', null), { code: 'TASK_INDEX_CONFLICT' });
  await f.index.close(); const reopened = await TaskIndex.open(f.root);
  try {
    const entries = await reopened.listUploads(identity);
    assert.equal(entries[0]?.state, 'STAGED'); assert.equal(entries[1]?.state, 'RECOVERY_REQUIRED');
    assert.deepEqual(entries.map(entry => entry.operationId), [id(10), id(11)]);
    assert(entries.every(entry => entry.serverTask === null)); assert.deepEqual(entries[1]?.request, upload().request);
    assert.equal(entries[1]?.sourceHint, null);
    await assert.rejects(reopened.observeUpload(id(10), snapshot()), { code: 'TASK_INDEX_CONFLICT' });
    await reopened.bindUpload(id(11), snapshot(11, { state: 'INTERRUPTED' }));
    assert.equal((await reopened.listUploads(identity))[1]?.state, 'INTERRUPTED');
  } finally { await reopened.close(); }
});

test('binding validates complete server snapshots and immutable BEGIN content before accepting authority', async t => {
  const f = await fixture(t); await f.index.stageUpload(upload());
  const invalid: UploadTaskSnapshot[] = [
    snapshot(11), snapshot(10, { dirId: id(99) }), snapshot(10, { name: 'other.bin' }), snapshot(10, { size: '99' }),
    snapshot(10, { sha256: 'd'.repeat(64) }), snapshot(10, { expiresAtMs: null }), snapshot(10, { expiresAtMs: 1 }),
    snapshot(10, { taskRevision: '0' }), snapshot(10, { leaseEpoch: '01' }), snapshot(10, { durableOffset: '101' }),
    snapshot(10, { durablePrefixSha256: contentHash }), snapshot(10, { state: 'AWAITING_RECEIPT' }),
    snapshot(10, { state: 'COMPLETED', file: null }), snapshot(10, { state: 'COMPLETED', durablePrefixSha256: EMPTY_SHA256 }),
    snapshot(10, { state: 'COMPLETED', reservation: 'HELD' }),
    { ...snapshot(), token: 'forbidden' } as UploadTaskSnapshot,
  ];
  for (const value of invalid) {
    await assert.rejects(f.index.bindUpload(id(10), value), { code: 'TASK_INDEX_CONFLICT' });
    assert.equal((await f.index.listUploads(identity))[0]?.serverTask, null);
  }
  await f.index.bindUpload(id(10), snapshot());
  const row = (await f.index.listUploads(identity))[0]!;
  assert.equal(row.createdAtMs, 1); assert.equal(row.serverTask?.createdAtMs, 10);
  assert.equal(row.state, 'BOUND'); assert(!Object.hasOwn(row.serverTask!, 'connectionId'));
});

test('equal revisions are disk no-ops, stale observations are ignored and contradictory facts are rejected', async t => {
  const f = await fixture(t); await f.index.stageUpload(upload());
  const current = snapshot(10, { taskRevision: '3', state: 'TRANSFERRING', durableOffset: '50', durablePrefixSha256: prefixHash, updatedAtMs: 30 });
  await f.index.bindUpload(id(10), current);
  const before = await fs.stat(f.filename, { bigint: true }), text = await fs.readFile(f.filename, 'utf8');
  await f.index.observeUpload(id(10), structuredClone(current)); await f.index.bindUpload(id(10), structuredClone(current));
  await f.index.observeUpload(id(10), snapshot());
  const after = await fs.stat(f.filename, { bigint: true });
  assert.equal(after.ino, before.ino); assert.equal(after.mtimeNs, before.mtimeNs); assert.equal(await fs.readFile(f.filename, 'utf8'), text);
  for (const change of [{ state: 'PAUSED' as const }, { durableOffset: '51' }, { updatedAtMs: 31 }, { expiresAtMs: 86400011 }]) {
    await assert.rejects(f.index.observeUpload(id(10), { ...current, ...change }), { code: 'TASK_INDEX_CONFLICT' });
  }
  await assert.rejects(f.index.observeUpload(id(10), { ...snapshot(), sha256: 'd'.repeat(64) }), { code: 'TASK_INDEX_CONFLICT' });
  await assert.rejects(f.index.observeUpload(id(10), { ...snapshot(), transferId: id(99) }), { code: 'TASK_INDEX_CONFLICT' });
  assert.equal(await fs.readFile(f.filename, 'utf8'), text);
});

test('epochs authorize offset resets while revisions cannot roll back identity, time or same-epoch durable bytes', async t => {
  const f = await fixture(t); await f.index.stageUpload(upload());
  const current = snapshot(10, { taskRevision: '3', leaseEpoch: '2', state: 'PAUSED', durableOffset: '50', durablePrefixSha256: prefixHash, updatedAtMs: 30 });
  await f.index.bindUpload(id(10), current);
  for (const change of [{ leaseEpoch: '1' }, { createdAtMs: 11 }, { updatedAtMs: 29 }, { durableOffset: '49' }, { durablePrefixSha256: 'd'.repeat(64) }]) {
    await assert.rejects(f.index.observeUpload(id(10), { ...current, taskRevision: '4', ...change }), { code: 'TASK_INDEX_CONFLICT' });
  }
  await f.index.observeUpload(id(10), { ...current, taskRevision: '4', leaseEpoch: '3', state: 'INTERRUPTED', durableOffset: '0', durablePrefixSha256: EMPTY_SHA256 });
  const entry = (await f.index.listUploads(identity))[0]!;
  assert.equal(entry.state, 'INTERRUPTED'); assert.equal(entry.serverTask?.durableOffset, '0');
  await f.index.finishUpload(id(10), 'RECOVERY_REQUIRED', 'LOCAL_CHANGED');
  assert.equal((await f.index.listUploads(identity))[0]?.serverTask?.state, 'INTERRUPTED');
});

test('completion, pause and interruption display states require matching server evidence and never regress terminal facts', async t => {
  const f = await fixture(t); await f.index.stageUpload(upload());
  await assert.rejects(f.index.finishUpload(id(10), 'COMPLETED', null), { code: 'TASK_INDEX_CONFLICT' });
  await f.index.bindUpload(id(10), snapshot());
  await assert.rejects(f.index.finishUpload(id(10), 'PAUSED', null), { code: 'TASK_INDEX_CONFLICT' });
  await assert.rejects(f.index.finishUpload(id(10), 'COMPLETED', null), { code: 'TASK_INDEX_CONFLICT' });
  await f.index.observeUpload(id(10), snapshot(10, { state: 'PAUSED', taskRevision: '2' }));
  assert.equal((await f.index.listUploads(identity))[0]?.state, 'PAUSED');
  await f.index.observeUpload(id(10), snapshot(10, { state: 'INTERRUPTED', taskRevision: '3' }));
  assert.equal((await f.index.listUploads(identity))[0]?.state, 'INTERRUPTED');
  const done = snapshot(10, { state: 'COMPLETED', taskRevision: '4' });
  await f.index.observeUpload(id(10), done); await f.index.finishUpload(id(10), 'COMPLETED', null);
  assert.equal((await f.index.listUploads(identity))[0]?.state, 'COMPLETED');
  await assert.rejects(f.index.observeUpload(id(10), snapshot(10, { taskRevision: '5' })), { code: 'TASK_INDEX_CONFLICT' });
  await assert.rejects(f.index.finishUpload(id(10), 'RECOVERY_REQUIRED', null), { code: 'TASK_INDEX_CONFLICT' });
  await assert.rejects(f.index.finishUpload(id(10), 'COMPLETED', 'LOCAL_CHANGED'), { code: 'TASK_INDEX_CONFLICT' });
  const row = (await f.index.listUploads(identity))[0]!;
  assert.equal(validIndexedUpload({ ...row, code: 'LOCAL_CHANGED' }), false);
  assert.equal(validIndexedUpload({ ...row, serverTask: { ...row.serverTask!, errorCode: 'LOCAL_CHANGED' } }), false);
  await f.index.close(); const reopened = await TaskIndex.open(f.root);
  try { assert.equal((await reopened.listUploads(identity))[0]?.state, 'COMPLETED'); }
  finally { await reopened.close(); }
});

test('server failure and local unbound cancellation keep terminal errors immutable', async t => {
  const f = await fixture(t); await f.index.stageUpload(upload()); await f.index.stageUpload(upload(11));
  await f.index.bindUpload(id(10), snapshot(10, { state: 'FAILED', error: { ok: false, code: 'HASH_MISMATCH', message: 'Mismatch', retryable: false } }));
  assert.equal((await f.index.listUploads(identity))[0]?.code, 'HASH_MISMATCH');
  await assert.rejects(f.index.finishUpload(id(10), 'FAILED', null), { code: 'TASK_INDEX_CONFLICT' });
  await f.index.finishUpload(id(11), 'CANCELLED', null);
  await assert.rejects(f.index.bindUpload(id(11), snapshot(11)), { code: 'TASK_INDEX_CONFLICT' });
});

test('mixed entries share the hundred-per-identity limit and the thousand-entry global limit', async t => {
  const entries: Stored[] = Array.from({ length: 1000 }, (_, i) => {
    const record = i % 2 ? { ...upload(i + 100), direction: 'upload' as const } : { ...download(i + 100), direction: 'download' as const };
    return { ...record, userId: id(20000 + Math.floor(i / 100)) };
  });
  const f = await fixture(t, { schemaVersion: 2, entries });
  await assert.rejects(f.index.stageUpload({ ...upload(30000), userId: id(40000) }), { code: 'TASK_INDEX_FULL' });
  await f.index.remove(id(100));
  await assert.rejects(f.index.stageUpload({ ...upload(30000), userId: id(20001) }), { code: 'TASK_INDEX_FULL' });
  await f.index.stageUpload({ ...upload(30000), userId: id(20000) });
  const selected = { ...identity, userId: id(20000) };
  assert.equal((await f.index.listUploads(selected)).length, 51); assert.equal((await f.index.list(selected)).length, 49);
  await assert.rejects(f.index.stage(download(30001)), { code: 'TASK_INDEX_FULL' });
});

test('the eight MiB bound covers the complete mixed document and failed growth preserves both directions', async t => {
  const entries: Stored[] = [{ ...upload(), direction: 'upload' }];
  const large = (value: number): IndexedDownload & { direction: 'download' } => ({ ...download(value), userId: id(20000 + Math.floor(value / 90)), direction: 'download',
    selection: { destinationPath: `/private/${'界'.repeat(3900)}/file.bin`, parentIdentity: { dev: '1', ino: '2' } } });
  let value = 100;
  while (Buffer.byteLength(JSON.stringify({ schemaVersion: 2, entries: [...entries, large(value)] })) <= maxBytes) entries.push(large(value++));
  assert(entries.length < 1000);
  const f = await fixture(t, { schemaVersion: 2, entries }), before = await fs.readFile(f.filename);
  const { direction: _direction, ...tooLarge } = large(value);
  await assert.rejects(f.index.stage(tooLarge), { code: 'TASK_INDEX_FULL' });
  assert.deepEqual(await fs.readFile(f.filename), before); assert.deepEqual(await f.index.listUploads(identity), [upload()]);
  await f.index.remove(id(100)); await f.index.stageUpload(upload(30000));
  assert((await fs.stat(f.filename)).size <= maxBytes); assert.equal((await f.index.listUploads(identity)).length, 2);
});

test('a post-rename directory sync failure blocks already-queued operations in both directions', async t => {
  const f = await fixture(t); await f.index.stage(download());
  const directory = (f.index as unknown as { directory: fs.FileHandle }).directory;
  directory.sync = async () => { throw Object.assign(new Error('simulated fsync failure'), { code: 'EIO' }); };
  const first = f.index.stageUpload(upload()), queuedDownload = f.index.stage(download(21)), queuedUpload = f.index.stageUpload(upload(11));
  await assert.rejects(first, { code: 'EIO' });
  await assert.rejects(queuedDownload, { code: 'TASK_INDEX_UNAVAILABLE' }); await assert.rejects(queuedUpload, { code: 'TASK_INDEX_UNAVAILABLE' });
  await assert.rejects(f.index.listUploads(identity), { code: 'TASK_INDEX_UNAVAILABLE' });
  const disk = JSON.parse(await fs.readFile(f.filename, 'utf8'));
  assert.deepEqual(disk.entries.map((entry: Stored) => entry.operationId), [id(20), id(10)]);
  assert.deepEqual(await fs.readdir(f.root), ['tasks-index.json']);
  await f.index.close(); const reopened = await TaskIndex.open(f.root);
  try { assert.equal((await reopened.list(identity)).length, 1); assert.equal((await reopened.listUploads(identity)).length, 1); }
  finally { await reopened.close(); }
});

test('v2 disk parsing rejects unknown direction, duplicate keys, impossible upload projections and relaxed v1 download fields', async t => {
  const f = await fixture(t); await f.index.close();
  const taggedUpload = { ...upload(), direction: 'upload' }, taggedDownload = { ...download(), direction: 'download' };
  const badSnapshots = [
    { schemaVersion: 2, entries: [{ ...taggedUpload, direction: 'other' }] },
    { schemaVersion: 2, entries: [{ ...taggedUpload, extra: true }] },
    { schemaVersion: 2, entries: [{ ...taggedDownload, extra: true }] },
    { schemaVersion: 2, entries: [taggedUpload, { ...taggedDownload, operationId: id(10) }] },
    { schemaVersion: 2, entries: [{ ...taggedUpload, state: 'COMPLETED', serverTask: null }] },
    { schemaVersion: 2, entries: [{ ...taggedUpload, state: 'BOUND', serverTask: { transferId: id(1) } as IndexedUploadTask }] },
    { schemaVersion: 1, entries: [{ ...download(), extra: true }] },
    { schemaVersion: 1, entries: [taggedDownload] },
    { schemaVersion: 3, entries: [] },
  ];
  for (const seed of badSnapshots) {
    await fs.writeFile(f.filename, JSON.stringify(seed), { mode: 0o600 });
    await assert.rejects(TaskIndex.open(f.root), { code: 'TASK_INDEX_UNSAFE' });
  }
  await fs.writeFile(f.filename, '{"schemaVersion":2,"entries":[],"entries":[]}');
  await assert.rejects(TaskIndex.open(f.root), { code: 'TASK_INDEX_UNSAFE' });
});
