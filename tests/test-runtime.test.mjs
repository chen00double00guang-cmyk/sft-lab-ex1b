import assert from 'node:assert/strict';
import { chmod, lstat, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { prepareTestRuntime } from '../tools/test-runtime.mjs';

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'sft-test-runtime-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  return { root, runtime: join(root, '.runtime') };
}

test('first test run creates a private directory; repeated preparation preserves its contents', async t => {
  const { root, runtime } = await fixture(t);
  await Promise.all([prepareTestRuntime(root), prepareTestRuntime(root)]);
  assert.equal((await lstat(runtime)).mode & 0o777, 0o700);
  await writeFile(join(runtime, 'existing'), 'keep');
  await prepareTestRuntime(root);
  assert.equal(await readFile(join(runtime, 'existing'), 'utf8'), 'keep');
});

test('test preparation rejects shared or linked directories without changing their permissions', async t => {
  const { root, runtime } = await fixture(t);
  await mkdir(runtime); await chmod(runtime, 0o755);
  await assert.rejects(prepareTestRuntime(root), /private directory/);
  assert.equal((await lstat(runtime)).mode & 0o777, 0o755);
  await rm(runtime, { recursive: true });
  const target = join(root, 'private'); await mkdir(target, { mode: 0o700 }); await symlink(target, runtime);
  await assert.rejects(prepareTestRuntime(root), /private directory/);
  assert((await lstat(runtime)).isSymbolicLink());
});
