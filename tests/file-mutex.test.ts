import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { promisify } from 'node:util';
import { build } from 'esbuild';
import { PrivateFileMutex } from '../apps/server/src/file-mutex.js';

test('a rejected second lease cannot release the first process lease; a separate process acquires only after close', async t => {
  const root = await fs.mkdtemp(resolve('.runtime/file-mutex-')), path = join(root, 'owner.mutex'), module = join(root, 'mutex.mjs');
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await build({ entryPoints: ['apps/server/src/file-mutex.ts'], outfile: module, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  const code = "const{PrivateFileMutex}=await import(process.argv[1]);try{const v=PrivateFileMutex.acquire(process.argv[2]);v.close();process.stdout.write('ACQUIRED');}catch(e){process.stdout.write(e.code);}";
  const probe = async () => (await promisify(execFile)(process.execPath, ['--input-type=module', '-e', code, module, path])).stdout;
  const lease = PrivateFileMutex.acquire(path);
  try {
    assert.throws(() => PrivateFileMutex.acquire(path), { code: 'MUTEX_IN_USE' });
    assert.throws(() => PrivateFileMutex.acquire(path), { code: 'MUTEX_IN_USE' });
    assert.equal(await probe(), 'MUTEX_IN_USE');
    assert.deepEqual(await fs.readdir(root), ['mutex.mjs', 'owner.mutex']);
    assert.equal((await fs.stat(path)).size, 0);
  } finally { lease.close(); }
  assert.equal(await probe(), 'ACQUIRED');
  assert.equal((await fs.stat(path)).mode & 0o7777, 0o600);
});

test('mutex rejects links, permissions and unexpected bytes without changing their targets', async t => {
  const root = await fs.mkdtemp(resolve('.runtime/file-mutex-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  for (const damage of ['symlink', 'hardlink', 'mode', 'bytes']) {
    const path = join(root, damage), target = join(root, `${damage}-target`);
    await fs.writeFile(target, damage === 'bytes' ? 'unexpected' : '', { mode: 0o600 });
    if (damage === 'symlink') await fs.symlink(target, path);
    else if (damage === 'hardlink') await fs.link(target, path);
    else { await fs.rename(target, path); if (damage === 'mode') await fs.chmod(path, 0o644); }
    assert.throws(() => PrivateFileMutex.acquire(path), { code: 'MUTEX_UNSAFE' });
    assert.equal(await fs.readFile(damage === 'symlink' || damage === 'hardlink' ? target : path, 'utf8'), damage === 'bytes' ? 'unexpected' : '');
  }
});

test('mutex close detects an inode replacement and reports uncertainty after releasing its actual lease', async t => {
  const root = await fs.mkdtemp(resolve('.runtime/file-mutex-')), path = join(root, 'owner.mutex');
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const lease = PrivateFileMutex.acquire(path);
  await fs.rename(path, join(root, 'original')); await fs.writeFile(path, '', { mode: 0o600 });
  assert.throws(() => lease.close(), { code: 'MUTEX_CLOSE_UNCERTAIN' });
  lease.close();
  const original = PrivateFileMutex.acquire(join(root, 'original')); original.close();
});
