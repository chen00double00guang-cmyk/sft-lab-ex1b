import { Worker } from 'node:worker_threads';
import { mkdir, lstat } from 'node:fs/promises';
import { resolve, join } from 'node:path';

// G0 has no network service: do not expose a placeholder as a functioning server.
if (process.argv[2] !== '--preflight') {
  process.stderr.write('当前是 G0 平台预检骨架；使用 --preflight，业务服务尚未启用。\n');
  process.exitCode = 2;
} else {
  const root = resolve(process.env.SFT_DATA_DIR ?? '.runtime/g0-server');
  await mkdir(root, { recursive: true, mode: 0o700 });
  if (!(await lstat(root)).isDirectory() || (await lstat(root)).isSymbolicLink()) throw new Error('Unsafe data directory');
  const result = await new Promise<unknown>((resolveResult, reject) => {
    const worker = new Worker(new URL('./db-worker.js', import.meta.url), { workerData: { path: join(root, 'probe.db') } });
    worker.once('message', resolveResult);
    worker.once('error', reject);
    worker.once('exit', code => { if (code !== 0) reject(new Error(`Worker exit ${code}`)); });
  });
  process.stdout.write(JSON.stringify({ stage: 'G0', runtime: process.versions.node, arch: process.arch, uid: process.getuid?.(), database: result }) + '\n');
  if (!result || typeof result !== 'object' || !('ok' in result) || result.ok !== true) process.exitCode = 1;
}
