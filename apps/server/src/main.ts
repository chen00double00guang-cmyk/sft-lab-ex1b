import { Worker } from 'node:worker_threads';
import { mkdir, lstat } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { DatabaseClient } from './db/client.js';
import { SftServer } from './server.js';
import { loadServerConfig } from '../../../packages/config/src/config.js';
import { loadServerIdentity } from '../../../packages/security/src/index.js';

async function runService(configFile: string): Promise<void> {
  const config = await loadServerConfig(configFile);
  const identity = await loadServerIdentity(config);
  const database = new DatabaseClient(join(config.dataDir, 'metadata', 'metadata.db'),
    config.resources ? { resources: config.resources } : {});
  const service = new SftServer({ ...config, identity, database, enableResume: true, enableKeyAuth: true, enableBandwidth: true,
    log: entry => process.stdout.write(`${JSON.stringify({ at: new Date().toISOString(), ...entry })}\n`) });
  let stopPromise: Promise<void> | null = null;
  const stop = (): Promise<void> => {
    stopPromise ??= (async () => {
      try { await service.stop(); } finally { await database.close(); identity.key.fill(0); }
    })();
    return stopPromise;
  };
  const signal = (): void => { void stop().catch(() => { process.exitCode = 1; }); };
  process.on('SIGINT', signal); process.on('SIGTERM', signal);
  try {
    const address = await service.start();
    process.stdout.write(`${JSON.stringify({ event: 'SERVER_LISTENING', stage: 'G4-bandwidth', ...address })}\n`);
  } catch (error) {
    const wasStopping = stopPromise !== null;
    await stop();
    if (!wasStopping) throw error;
  }
}

async function main(): Promise<void> {
if (process.argv.length === 4 && process.argv[2] === '--config' && process.argv[3]) {
  await runService(process.argv[3]);
} else if (process.argv.length === 3 && process.argv[2] === '--database-check') {
  const root = resolve(process.env.SFT_DATA_DIR ?? '.runtime/g1-server');
  const database = new DatabaseClient(join(root, 'metadata', 'metadata.db'));
  try { process.stdout.write(JSON.stringify({ stage: 'G1-database', database: await database.call('health', {}) }) + '\n'); }
  finally { await database.close(); }
} else if (process.argv.length !== 3 || process.argv[2] !== '--preflight') {
  process.stderr.write('用法：--config <server.json> 启动目录与双向传输服务；--preflight / --database-check 执行预检。\n');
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
}

void main().catch(error => {
  const code: unknown = error && typeof error === 'object' && 'code' in error ? error.code : 'SERVER_START_FAILED';
  process.stderr.write(`${JSON.stringify({ event: 'SERVER_FAILED', code: typeof code === 'string' && /^[A-Z0-9_]{1,64}$/.test(code) ? code : 'SERVER_START_FAILED' })}\n`);
  process.exitCode = 1;
});
