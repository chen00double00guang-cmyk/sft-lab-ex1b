import { lstat, mkdir } from 'node:fs/promises';
import { join } from 'node:path';

export async function prepareTestRuntime(root) {
  const directory = join(root, '.runtime');
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const stat = await lstat(directory);
  if (!stat.isDirectory() || stat.uid !== process.getuid() || (stat.mode & 0o777) !== 0o700) {
    throw new Error('Tests require .runtime to be a private directory owned by the current user (0700).');
  }
}

if (import.meta.main) await prepareTestRuntime(process.cwd());
