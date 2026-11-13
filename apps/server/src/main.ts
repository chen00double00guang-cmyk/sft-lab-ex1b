import { Worker } from 'node:worker_threads';
import { writeSync } from 'node:fs';
import { mkdir, lstat } from 'node:fs/promises';
import { resolve, join, dirname, basename } from 'node:path';
import { DatabaseClient } from './db/client.js';
import { SftServer } from './server.js';
import { loadServerConfig } from '../../../packages/config/src/config.js';
import { loadServerIdentity } from '../../../packages/security/src/index.js';
import { AdminSocket } from './admin/socket.js';
import { AdminError } from './admin/protocol.js';
import { adminSocketPath } from './admin/location.js';
import { RuntimeHealth } from './admin/health.js';
import { MaintenanceOperations } from './admin/operations.js';
import { SecurityReceipts } from './admin/receipts.js';
import { ShutdownDeadline } from './lifecycle.js';
import { RuntimeLog } from './runtime-log.js';
import { readRestoreState } from './backup/restore-state.js';

async function runService(configFile: string): Promise<void> {
  const config = await loadServerConfig(configFile);
  const restored = readRestoreState(config);
  const identity = await loadServerIdentity(config);
  let receipts: SecurityReceipts;
  try {
    await mkdir(config.dataDir, { recursive: true, mode: 0o700 });
    receipts = await SecurityReceipts.forData(config.dataDir, config.securityStateDir ?? join(dirname(config.dataDir), `${basename(config.dataDir)}-security`));
    if (restored) {
      try { receipts.since(restored.header.securityCheckpoint);
        if (!restored.activated && JSON.stringify(receipts.checkpoint()) !== JSON.stringify(restored.header.securityCheckpoint)) throw new AdminError('RECEIPT_CHECKPOINT_MISMATCH');
      } catch (error) { await receipts.close(); throw error; }
    }
  } catch (error) { identity.key.fill(0); throw error; }
  const database = new DatabaseClient(join(config.dataDir, 'metadata', 'metadata.db'),
    config.resources ? { resources: config.resources } : {});
  let runtimeLog: RuntimeLog;
  try {
    await database.call('health', {});
    runtimeLog = await RuntimeLog.open(config.dataDir,
      code => process.stderr.write(`${JSON.stringify({ event: 'LOG_FAILED', code })}\n`));
  } catch (error) { try { await database.close(); } finally { await receipts.close(); identity.key.fill(0); } throw error; }
  let admin: AdminSocket | undefined;
  const service = new SftServer({ ...config, identity, database, enableResume: true, enableKeyAuth: true, enableBandwidth: true,
    beforeListen: async () => {
      const initial = await health.sample();
      if (stopping) throw new AdminError('SERVICE_MAINTENANCE');
      if ((initial.checks as { database?: string; storage?: string }).database !== 'ok' || (initial.checks as { storage?: string }).storage !== 'ok') throw new AdminError('STARTUP_HEALTH_FAILED');
      admin = new AdminSocket((request, signal) => operations.dispatch(request, signal));
      await admin.start(await adminSocketPath(config));
      runtimeLog.record({ event: 'ADMIN_READY', code: 'OK' });
      process.stdout.write(`${JSON.stringify({ event: 'ADMIN_READY', code: 'OK' })}\n`);
    },
    log: entry => {
      runtimeLog.record(entry);
      if (['SERVER_READY', 'SERVER_STOPPED', 'SERVICE_MAINTENANCE'].includes(entry.event)) process.stdout.write(`${JSON.stringify({ at: new Date().toISOString(), ...entry })}\n`);
    } });
  const health = new RuntimeHealth(database, config.dataDir, service, () => runtimeLog.stats());
  const operations = new MaintenanceOperations(database, service, () => health.sample(), receipts,
    code => { runtimeLog.record({ event: 'CLEANUP_FAILED', code }); },
    code => { runtimeLog.record({ event: 'WAL_MAINTENANCE', code }); },
    code => { runtimeLog.record({ event: 'AUDIT_MAINTENANCE', code }); }, { config });
  if (restored && !restored.activated) { operations.writes.failClosed(); runtimeLog.record({ event: 'RESTORE_HOLD', code: 'RECOVERY_REQUIRED' }); }
  let stopping = false;
  const shutdown = new ShutdownDeadline(() => {
    writeSync(2, `${JSON.stringify({ event: 'SHUTDOWN_DEADLINE', code: 'RECOVERY_REQUIRED', timeoutMs: 20000 })}\n`); process.exit(1);
  });
  const stop = (): Promise<void> => { stopping = true; return shutdown.stop(async () => {
    try {
      const results = await Promise.allSettled([admin?.close(), operations.close()]);
      try { await service.stop(); } catch { throw new AdminError('SHUTDOWN_FAILED'); }
      if (results.some(value => value.status === 'rejected')) throw new AdminError('SHUTDOWN_FAILED');
    } finally { try { await database.close(); } finally {
      identity.key.fill(0); health.close(); try { await runtimeLog.close(); } finally { await receipts.close(); }
    } }
  }).catch(() => {
    // A failed drain may leave listeners or Workers alive. Exit explicitly after
    // best-effort cleanup rather than merely setting exitCode and waiting forever.
    writeSync(2, `${JSON.stringify({ event: 'SHUTDOWN_FAILED', code: 'RECOVERY_REQUIRED' })}\n`); process.exit(1);
  }); };
  const signal = (): void => { void stop().catch(() => { process.exitCode = 1; }); };
  process.on('SIGINT', signal); process.on('SIGTERM', signal);
  try {
    const address = await service.start();
    if (service.stats().ready) { operations.startCleanup(); operations.startWal(); operations.startAudit(); }
    runtimeLog.record({ event: service.stats().ready ? 'SERVER_LISTENING' : 'SERVER_MAINTENANCE', code: 'OK' });
    process.stdout.write(`${JSON.stringify({ event: service.stats().ready ? 'SERVER_LISTENING' : 'SERVER_MAINTENANCE', stage: 'G5-admin', ...address })}\n`);
  } catch (error) {
    const wasStopping = stopping;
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
