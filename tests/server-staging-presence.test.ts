import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { test, type TestContext } from 'node:test';
import { ServerFiles, writeAll } from '../packages/storage/src/server-files.js';

async function fixture(t: TestContext) {
  await fs.mkdir('.runtime', { recursive: true, mode: 0o700 });
  const directory = await fs.mkdtemp(resolve('.runtime/staging-presence-')), data = join(directory, 'data');
  const files = await ServerFiles.open(data), transferId = randomUUID(), leaf = join(data, 'staging', `${transferId}.part`);
  t.after(async () => { await fs.rm(directory, { recursive: true, force: true }); });
  return { directory, data, files, transferId, leaf };
}
async function objectFixture(t: TestContext) {
  const f = await fixture(t), objectId = randomUUID(), file = await f.files.createStaging(f.transferId);
  try { await writeAll(file, Buffer.from('fixed-object'), 0); await file.sync(); } finally { await file.close(); }
  await f.files.publish(f.transferId, objectId); await f.files.removeStaging(f.transferId);
  return { ...f, objectId, shard: join(f.data, 'objects', objectId.slice(0, 2)), objectPath: join(f.data, 'objects', objectId.slice(0, 2), objectId) };
}

test('staging presence confirms only the leaf absence and never creates or changes entries', async t => {
  const f = await fixture(t), parent = join(f.data, 'staging'), before = await fs.lstat(parent, { bigint: true });
  assert.equal(await f.files.stagingPresence(f.transferId), 'absent');
  await assert.rejects(fs.lstat(f.leaf), { code: 'ENOENT' });
  const after = await fs.lstat(parent, { bigint: true });
  for (const key of ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs', 'mode', 'nlink'] as const) assert.equal(after[key], before[key]);
  const file = await f.files.createStaging(f.transferId);
  try { await writeAll(file, Buffer.from('unchanged'), 0); await file.sync(); } finally { await file.close(); }
  const original = await fs.lstat(f.leaf, { bigint: true });
  assert.equal(await f.files.stagingPresence(f.transferId), 'present');
  const current = await fs.lstat(f.leaf, { bigint: true });
  for (const key of ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs', 'mode', 'nlink'] as const) assert.equal(current[key], original[key]);
  assert.equal(await fs.readFile(f.leaf, 'utf8'), 'unchanged');
  await assert.rejects(f.files.stagingPresence('../escape'), { code: 'STORAGE_BAD_INPUT' });
});

test('a leaf symlink is present evidence only and is never followed or validated for use', async t => {
  const f = await fixture(t), target = join(f.directory, 'missing-target');
  await fs.symlink(target, f.leaf);
  assert.equal(await f.files.stagingPresence(f.transferId), 'present');
  assert.equal(await fs.readlink(f.leaf), target);
  await assert.rejects(fs.lstat(target), { code: 'ENOENT' });
  await assert.rejects(f.files.openStaging(f.transferId, { readOnly: true }), { code: 'STORAGE_UNSAFE_PATH' });
});

for (const ancestor of ['root', 'staging'] as const) {
  for (const change of ['missing', 'replacement', 'symlink'] as const) {
    test(`staging absence refuses an anchored ${ancestor} that is ${change}`, async t => {
      const f = await fixture(t), path = ancestor === 'root' ? f.data : join(f.data, 'staging'), moved = join(f.directory, `moved-${ancestor}`);
      await fs.rename(path, moved);
      if (change === 'replacement') await fs.mkdir(path, { mode: 0o700 });
      if (change === 'symlink') await fs.symlink(moved, path);
      await assert.rejects(f.files.stagingPresence(f.transferId), { code: change === 'symlink' ? 'STORAGE_UNSAFE_PATH' : 'STORAGE_CHANGED' });
      assert.equal((await fs.lstat(moved)).isDirectory(), true);
    });
  }
}

test('an ancestor disappearing during the leaf probe cannot be mistaken for leaf absence', async t => {
  const f = await fixture(t), parent = join(f.data, 'staging'), moved = join(f.directory, 'moved-staging');
  const original = fs.lstat;
  let movedOnce = false;
  t.mock.method(fs, 'lstat', async (...args: Parameters<typeof fs.lstat>) => {
    if (args[0] === f.leaf && !movedOnce) { movedOnce = true; await fs.rename(parent, moved); }
    return original(...args);
  });
  await assert.rejects(f.files.stagingPresence(f.transferId), { code: 'STORAGE_CHANGED' });
  assert.equal(movedOnce, true);
});

test('object presence preserves existing bytes and reports an absent leaf only under its verified shard', async t => {
  const f = await objectFixture(t), before = await fs.lstat(f.objectPath, { bigint: true });
  assert.equal(await f.files.objectPresence(f.objectId), 'present');
  const after = await fs.lstat(f.objectPath, { bigint: true });
  for (const key of ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs', 'mode', 'nlink'] as const) assert.equal(after[key], before[key]);
  assert.equal(await fs.readFile(f.objectPath, 'utf8'), 'fixed-object');
  await f.files.removeObject(f.objectId);
  const shardBefore = await fs.lstat(f.shard, { bigint: true });
  assert.equal(await f.files.objectPresence(f.objectId), 'absent');
  await assert.rejects(fs.lstat(f.objectPath), { code: 'ENOENT' });
  const shardAfter = await fs.lstat(f.shard, { bigint: true });
  for (const key of ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs', 'mode', 'nlink'] as const) assert.equal(shardAfter[key], shardBefore[key]);
  await assert.rejects(f.files.objectPresence('../escape'), { code: 'STORAGE_BAD_INPUT' });
});

for (const ancestor of ['root', 'objects', 'shard'] as const) {
  for (const change of ['missing', 'replacement', 'symlink'] as const) {
    test(`object absence refuses an anchored ${ancestor} that is ${change}`, async t => {
      const f = await objectFixture(t), path = ancestor === 'root' ? f.data : ancestor === 'objects' ? join(f.data, 'objects') : f.shard;
      const moved = join(f.directory, `moved-${ancestor}`); await fs.rename(path, moved);
      if (change === 'replacement') await fs.mkdir(path, { mode: 0o700 });
      if (change === 'symlink') await fs.symlink(moved, path);
      await assert.rejects(f.files.objectPresence(f.objectId), { code: change === 'symlink' ? 'STORAGE_UNSAFE_PATH' : 'STORAGE_CHANGED' });
      assert.equal((await fs.lstat(moved)).isDirectory(), true);
    });
  }
}

test('an object shard disappearing during the leaf probe cannot be mistaken for object absence', async t => {
  const f = await objectFixture(t), moved = join(f.directory, 'moved-shard'), original = fs.lstat;
  let movedOnce = false;
  t.mock.method(fs, 'lstat', async (...args: Parameters<typeof fs.lstat>) => {
    if (args[0] === f.objectPath && !movedOnce) { movedOnce = true; await fs.rename(f.shard, moved); }
    return original(...args);
  });
  await assert.rejects(f.files.objectPresence(f.objectId), { code: 'STORAGE_CHANGED' }); assert.equal(movedOnce, true);
});
