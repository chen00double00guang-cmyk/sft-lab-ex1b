import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DownloadTaskIndex, validIndexedDownload, type IndexedDownload } from '../apps/desktop/src/download-index.js';
import { EMPTY_SHA256 } from '../packages/protocol/src/index.js';

const id = (value: number): string => `00000000-0000-4000-8000-${value.toString(16).padStart(12, '0')}`;
const identity = { profileId: id(1), serverIdentity: 'a'.repeat(64), userId: id(2) };
function record(value = 10): IndexedDownload {
  return { ...identity, operationId: id(value), selection: { destinationPath: '/private/selected/file.bin', parentIdentity: { dev: '1', ino: '2' } },
    file: { fileId: id(3), dirId: id(4), objectId: id(5), version: '1', name: 'file.bin', size: '100', sha256: EMPTY_SHA256, committedAtMs: 1 },
    binding: null, state: 'STAGED', code: null, createdAtMs: 1, updatedAtMs: 1 };
}
function binding(value = 10) {
  return { ...identity, transferId: id(500), clientOperationId: id(value), objectId: id(5), version: '1', size: 100, sha256: EMPTY_SHA256 };
}
async function fixture(t: { after(fn: () => Promise<void>): void }) {
  const parent = await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), 'sft-index-')), root = path.join(parent, 'state');
  const index = await DownloadTaskIndex.open(root);
  t.after(async () => { await index.close(); await fs.rm(parent, { recursive: true, force: true }); });
  return { root, index };
}

test('download index durably records selection before BEGIN and binding before receiving bytes', async t => {
  const f = await fixture(t); await f.index.stage(record());
  assert.equal((await fs.stat(f.root)).mode & 0o777, 0o700);
  assert.equal((await fs.stat(path.join(f.root, 'tasks-index.json'))).mode & 0o777, 0o600);
  const staged = JSON.parse(await fs.readFile(path.join(f.root, 'tasks-index.json'), 'utf8'));
  assert.equal(staged.entries[0].binding, null); assert.equal(staged.entries[0].operationId, id(10));
  await f.index.bind(id(10), binding()); await f.index.finish(id(10), 'LOCAL_COMMITTED', 'CONNECTION_CLOSED');
  await f.index.close();
  const reopened = await DownloadTaskIndex.open(f.root);
  try {
    const entries = await reopened.list(identity);
    assert.equal(entries.length, 1); assert.equal(entries[0]?.state, 'LOCAL_COMMITTED');
    assert.deepEqual(entries[0]?.binding, binding());
    assert.equal(entries[0]?.selection.destinationPath, record().selection.destinationPath);
  } finally { await reopened.close(); }
});

test('persistent tasks require the same profile, verified server and user while allowing a new connection', async t => {
  const f = await fixture(t); await f.index.stage(record());
  for (const changed of [{ ...identity, profileId: id(99) }, { ...identity, userId: id(99) }, { ...identity, serverIdentity: 'b'.repeat(64) }]) {
    assert.deepEqual(await f.index.list(changed), []);
  }
  const entries = await f.index.list(identity); entries[0]!.selection = { destinationPath: '/private/changed', parentIdentity: { dev: '7', ino: '8' } };
  assert.equal((await f.index.list(identity))[0]?.selection.destinationPath, record().selection.destinationPath);
  await assert.rejects(f.index.bind(id(10), { ...binding(), userId: id(99) }), { code: 'TASK_INDEX_CONFLICT' });
  assert.equal((await f.index.list(identity))[0]?.binding, null);
});

test('index validation rejects extra fields, path tricks, mismatched content and impossible states', () => {
  assert.equal(validIndexedDownload(record()), true);
  assert.equal(validIndexedDownload({ ...record(), selection: { ...record().selection, destinationPath: '/private/e\u0301.bin' } }), true);
  for (const value of [{ ...record(), extra: true }, { ...record(), state: 'LOCAL_COMMITTED' },
    { ...record(), selection: { ...record().selection, destinationPath: '/private/../etc/file' } },
    { ...record(), file: { ...record().file, size: '2147483649' } },
    { ...record(), binding: { ...binding(), sha256: 'f'.repeat(64) }, state: 'BOUND' },
    { ...record(), code: '/private/error' }]) assert.equal(validIndexedDownload(value), false);
});

test('a renamed but unsynced index fails closed for writes already queued behind it', async t => {
  const f = await fixture(t); await f.index.stage(record());
  const directory = (f.index as unknown as { directory: fs.FileHandle }).directory;
  directory.sync = async () => { throw Object.assign(new Error('simulated directory fsync failure'), { code: 'EIO' }); };
  const first = f.index.stage(record(11)), queued = f.index.stage(record(12));
  await assert.rejects(first, { code: 'EIO' });
  await assert.rejects(queued, { code: 'TASK_INDEX_UNAVAILABLE' });
  await assert.rejects(f.index.list(identity), { code: 'TASK_INDEX_UNAVAILABLE' });
  const disk = JSON.parse(await fs.readFile(path.join(f.root, 'tasks-index.json'), 'utf8'));
  assert.deepEqual(disk.entries.map((entry: IndexedDownload) => entry.operationId), [id(10), id(11)]);
  assert.deepEqual(await fs.readdir(f.root), ['tasks-index.json']);
});

test('index serializes concurrent writes and refuses duplicate operations or more than one hundred per identity', async t => {
  const f = await fixture(t);
  await Promise.all(Array.from({ length: 100 }, (_, number) => f.index.stage(record(number + 10))));
  assert.equal((await f.index.list(identity)).length, 100);
  await assert.rejects(f.index.stage(record(500)), { code: 'TASK_INDEX_FULL' });
  await assert.rejects(f.index.stage(record(10)), { code: 'TASK_INDEX_CONFLICT' });
  await f.index.remove(id(10)); await f.index.stage(record(500));
  assert.equal((await f.index.list(identity)).length, 100);
});

test('index load rejects public permissions, links, duplicate JSON keys and oversized files', async t => {
  const f = await fixture(t); await f.index.stage(record()); await f.index.close();
  const filename = path.join(f.root, 'tasks-index.json');
  await fs.chmod(filename, 0o644); await assert.rejects(DownloadTaskIndex.open(f.root), { code: 'TASK_INDEX_UNSAFE' });
  await fs.chmod(filename, 0o600); await fs.writeFile(filename, '{"schemaVersion":1,"schemaVersion":1,"entries":[]}');
  await assert.rejects(DownloadTaskIndex.open(f.root));
  await fs.writeFile(filename, 'x'.repeat(8 * 1024 * 1024 + 1)); await assert.rejects(DownloadTaskIndex.open(f.root), { code: 'TASK_INDEX_UNSAFE' });
  await fs.unlink(filename); await fs.symlink('/private/unavailable', filename); await assert.rejects(DownloadTaskIndex.open(f.root));
});

test('index never overwrites an externally replaced locator and removes its own failed temporary write', async t => {
  const f = await fixture(t); await f.index.stage(record());
  const filename = path.join(f.root, 'tasks-index.json');
  await fs.unlink(filename); await fs.writeFile(filename, 'replacement', { mode: 0o600 });
  await assert.rejects(f.index.stage(record(11)), { code: 'TASK_INDEX_UNSAFE' });
  assert.equal(await fs.readFile(filename, 'utf8'), 'replacement');
  assert.deepEqual(await fs.readdir(f.root), ['tasks-index.json']);
});
