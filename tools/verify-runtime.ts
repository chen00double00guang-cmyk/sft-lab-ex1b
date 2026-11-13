import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import fs from 'node:fs/promises';
import { createServer } from 'node:net';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import Sqlite from 'better-sqlite3';
import { initLocal } from './init-local.js';
import { callAdmin } from '../apps/server/src/admin/client.js';
import { loadServerConfig, loadClientProfile } from '../packages/config/src/config.js';
import { loadClientTrust } from '../packages/security/src/tls.js';
import { SessionClient } from '../packages/client/src/session.js';
import { TransferClient } from '../packages/client/src/transfers.js';
import { SourceFile, type DownloadBinding } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import type { JsonObject, TransferFile } from '../packages/protocol/src/index.js';
import type { MaintenanceInspection } from '../apps/server/src/db/types.js';

assert(process.argv.length === 2 || process.argv.length === 3 && process.argv[2] === '--pilot', 'Only --pilot is supported');
const pilot = process.argv[2] === '--pilot', targetMs = pilot ? 120000 : 7200000;
const stamp = new Date().toISOString().replaceAll(':', '-'), root = resolve('.');
const directory = await fs.mkdtemp(resolve(`.runtime/g5d-${pilot ? 'pilot' : 'formal'}-${stamp}-`));
const sha = (bytes: Buffer | string) => createHash('sha256').update(bytes).digest('hex');
async function fileDigest(path: string) { const digest = createHash('sha256'); for await (const bytes of createReadStream(path)) digest.update(bytes); return digest.digest('hex'); }
async function manifest(paths: string[]) {
  const names: string[] = [];
  async function walk(path: string) {
    const info = await fs.lstat(join(root, path));
    if (info.isDirectory()) for (const name of (await fs.readdir(join(root, path))).sort()) await walk(`${path}/${name}`);
    else { assert(info.isFile() && !info.isSymbolicLink()); if (!path.endsWith('.md')) names.push(path); }
  }
  for (const path of paths) await walk(path);
  const files = [];
  for (const path of names.sort()) files.push({ path, bytes: (await fs.stat(join(root, path))).size, sha256: await fileDigest(join(root, path)) });
  return { files, fileCount: files.length, sha256: sha(JSON.stringify(files)) };
}
const sourcePaths = ['apps','packages','tests','tools','deploy','package.json','package-lock.json','tsconfig.json','vite.config.ts','eslint.config.mjs','.npmrc','.gitignore','.dockerignore'];
const source = await manifest(sourcePaths), built = await manifest(['dist']);
await fs.writeFile(join(directory, 'source.json'), JSON.stringify(source, null, 2) + '\n', { mode: 0o600 });
await fs.writeFile(join(directory, 'built.json'), JSON.stringify(built, null, 2) + '\n', { mode: 0o600 });
async function freePort() {
  const server = createServer(); await new Promise<void>((yes, no) => { server.once('error', no); server.listen(0, '127.0.0.1', yes); });
  const address = server.address(); assert(address && typeof address !== 'string');
  await new Promise<void>((yes, no) => server.close(error => error ? no(error) : yes())); return address.port;
}
const environment = await initLocal({ directory: join(directory, 'environment'), port: await freePort(), workerUrl: pathToFileURL(resolve('dist/server/database-worker.js')) });
const loadedConfig = await loadServerConfig(environment.serverConfigFile), profile = await loadClientProfile(environment.clientProfileFile), trust = await loadClientTrust(profile);
const sockets = await fs.mkdtemp(join(await fs.realpath('/tmp'), 'sft-runtime-')), config = { ...loadedConfig, adminSocketFile: join(sockets, 'admin.sock') };
await fs.writeFile(environment.serverConfigFile, JSON.stringify(config), { mode: 0o600 });
const credentials = JSON.parse(await fs.readFile(environment.accountsFile, 'utf8')) as { accounts: { username: string; password: string }[] };
const account = credentials.accounts.find(value => value.username === 'alice')!;
const databasePath = join(config.dataDir, 'metadata/metadata.db');
function sql<T>(action: (db: Sqlite.Database) => T) { const db = new Sqlite(databasePath); try { return action(db); } finally { db.close(); } }
const userId = sql(db => (db.prepare('SELECT id FROM users WHERE username=?').get(account.username) as { id: string }).id);
const dirId = sql(db => (db.prepare("SELECT resource_id AS id FROM acl_rules WHERE user_id=? AND resource_kind='directory'").get(userId) as { id: string }).id);
const dataBytes = 2 * 1024 ** 2 + 123, content = Buffer.alloc(dataBytes, 0x52), digest = sha(content), sourcePath = join(directory, 'source.bin');
await fs.writeFile(sourcePath, content, { mode: 0o600 }); content.fill(0);
const sourceIdentity = await fs.stat(sourcePath, { bigint: true }), parentIdentity = await fs.stat(directory, { bigint: true });
const openSource = () => SourceFile.open(sourcePath, { dev: String(sourceIdentity.dev), ino: String(sourceIdentity.ino) });
const hashes = new HashPool({ workerUrl: pathToFileURL(resolve('dist/server/hash-worker.js')) });
const clients = new Set<{ session: SessionClient; engine: TransferClient }>();
async function client() {
  const session = new SessionClient(undefined, { enableResume: true, enableKeyAuth: true });
  const value = { session, engine: new TransferClient(session) }; clients.add(value);
  await session.connect({ host: config.host, port: config.port, servername: profile.servername, trust }); await session.loginPassword(account.username, account.password); return value;
}
async function closeClient(value: Awaited<ReturnType<typeof client>>) { value.session.disconnect(); await value.engine.close(); clients.delete(value); }
const admin = async <T = JsonObject>(command: string, input: JsonObject = {}) => await callAdmin(config.adminSocketFile!, command, input) as unknown as T;
async function until(probe: () => boolean | Promise<boolean>, limit = 20000) {
  const end = performance.now() + limit; while (!await probe()) { assert(performance.now() < end, 'runtime observation deadline'); await delay(100); }
}
interface Service { ready(): Promise<void>; stop(): Promise<void>; pid: number; path: string }
const services: Service[] = [];
async function launch(label: string): Promise<Service> {
  const path = join(directory, `${label}.log`), log = await fs.open(path, 'wx', 0o600);
  const processChild = spawn(process.execPath, ['dist/server/main.js', '--config', environment.serverConfigFile], { stdio: ['ignore', log.fd, log.fd] });
  let exited = false, closed = false;
  const done = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((yes, no) => { processChild.once('error', no); processChild.once('exit', (code, signal) => { exited = true; yes({ code, signal }); }); });
  const service: Service = { pid: processChild.pid!, path, ready: async () => {
    await until(async () => { assert(!exited, await fs.readFile(path, 'utf8')); try { return (await admin('health')).healthy === true; } catch (error) { if (['ENOENT','ECONNREFUSED','ADMIN_UNAVAILABLE'].includes((error as NodeJS.ErrnoException).code ?? '')) return false; throw error; } });
    assert((await fs.readFile(path, 'utf8')).includes('SERVER_LISTENING'));
  }, stop: async () => {
    if (!exited) processChild.kill('SIGTERM'); await until(() => exited, 23000).catch(() => processChild.kill('SIGKILL'));
    assert.deepEqual(await done, { code: 0, signal: null }); if (!closed) { await log.sync(); await log.close(); closed = true; }
  } }; services.push(service); return service;
}
const rawPath = join(directory, 'samples.jsonl'), raw = await fs.open(rawPath, 'wx', 0o600);
let elapsedStart = 0, startedAt = '', phase = 'setup', sampling = false, sampler: Promise<void> | undefined, sampleError: unknown;
let currentCycle = 0, sampleCount = 0, maximumSampleGapMs = 0, lastSampleAt = 0, firstTick: { elapsedMs: number; completed: number } | null = null;
let seed!: TransferFile, retainedTaskId = ''; const histories: string[] = [];
interface Metric { elapsedMs: number; phase: string; descriptors: number; rss: number; heapUsed: number; external: number; taskHistory: number; staging: number }
const metrics: Metric[] = [], cycles: { mode: string; elapsedMs: number; offsets: number[]; completed: number }[] = [];
interface Health { healthy: boolean; uptimeMs: number; resources: { descriptors: number; memory: { rss: number; heapUsed: number; external: number } };
  persisted: MaintenanceInspection; tasks: { activeTasks: number; reservedBytes: number; pending: number }; eventLoop: { p95Ms: number };
  logging: { failed: boolean; droppedRecords: number; invalidRecords: number }; warnings: string[] }
interface Cleanup { schedule: { completed: number; failures: number; intervalMs: number; started: boolean; nextInMs: number | null }; collector: { last: null | { expiredTasks: number; historyPruned: number; examined: number } } }
async function capture() {
  const health = await admin<Health>('health'), cleanup = await admin<Cleanup>('cleanup.status'), elapsedMs = Math.round(performance.now() - elapsedStart);
  assert.equal(health.healthy, true); assert(health.resources.descriptors < 900 && health.resources.memory.rss < 900 * 1024 ** 2);
  assert.equal(health.logging.failed, false); assert.equal(health.logging.droppedRecords, 0); assert.equal(health.logging.invalidRecords, 0);
  assert.equal(cleanup.schedule.started, true); assert.equal(cleanup.schedule.intervalMs, 600000); assert.equal(cleanup.schedule.failures, 0);
  if (cleanup.schedule.completed && !firstTick) {
    assert(elapsedMs >= 590000); assert(cleanup.collector.last); assert.equal(cleanup.collector.last.expiredTasks, 1); assert.equal(cleanup.collector.last.historyPruned, 3);
    assert(cleanup.collector.last.examined <= 100);
    assert.equal(sql(db => (db.prepare(`SELECT COUNT(*) AS n FROM transfers WHERE id IN (${histories.map(() => '?').join(',')})`).get(...histories) as { n: number }).n), 0);
    assert.deepEqual(sql(db => db.prepare('SELECT state,cleanup_pending AS pending,storage_charge_bytes AS charge FROM transfers WHERE id=?').get(retainedTaskId)), { state: 'EXPIRED', pending: 0, charge: 0 });
    firstTick = { elapsedMs, completed: cleanup.schedule.completed };
  }
  const staging = (await fs.readdir(join(config.dataDir, 'staging'))).length;
  const taskHistory = sql(db => (db.prepare('SELECT COUNT(*) AS n FROM transfers').get() as { n: number }).n);
  const metric = { elapsedMs, phase, descriptors: health.resources.descriptors, ...health.resources.memory, taskHistory, staging };
  if (lastSampleAt) maximumSampleGapMs = Math.max(maximumSampleGapMs, elapsedMs - lastSampleAt); lastSampleAt = elapsedMs;
  metrics.push(metric); sampleCount++;
  await raw.writeFile(JSON.stringify({ at: new Date().toISOString(), elapsedMs, phase, cycle: currentCycle, health, cleanup, metric }) + '\n');
  if (sampleCount % 6 === 0) { await raw.sync(); process.stdout.write(`G5D_PROGRESS ${JSON.stringify({ mode: pilot ? 'pilot' : 'formal', elapsedMs, cycle: currentCycle, phase, samples: sampleCount, cleanupTicks: cleanup.schedule.completed, rss: metric.rss, descriptors: metric.descriptors })}\n`); }
  return health;
}
let samplePending: Promise<Health> | undefined;
function sample(): Promise<Health> {
  if (!samplePending) { const work = capture(); samplePending = work; void work.finally(() => { if (samplePending === work) samplePending = undefined; }).catch(() => {}); }
  return samplePending;
}
async function idleInvariant() {
  await until(async () => { const h = await admin<Health>('health'); return h.tasks.activeTasks === 0 && h.tasks.pending === 0 && h.persisted.tasks.cleanup === 0 && h.persisted.files.retirementPending === 0; });
  const h = await sample(), expected = firstTick ? 0 : dataBytes;
  assert.equal(h.tasks.reservedBytes, 0); assert.equal(h.persisted.storage.committedBytes, dataBytes); assert.equal(h.persisted.storage.reservedBytes, expected); assert.equal(h.persisted.storage.cleanupBytes, 0);
  assert.equal(h.persisted.tasks.unfinished, firstTick ? 0 : 1); assert.equal(h.persisted.files.available, 1);
  assert.equal((await fs.readdir(join(config.dataDir, 'staging'))).length, firstTick ? 0 : 1);
  assert.equal(hashes.stats().active, 0); assert.equal(hashes.stats().queued, 0); assert.equal(hashes.stats().pending, 0);
}
let outcome: unknown;
try {
  const setup = await launch('setup'); await setup.ready(); let peer = await client();
  const seedTask = await peer.engine.upload(await openSource(), dirId, '持续运行固定源.bin', { hashPool: hashes }).done; assert.equal(seedTask.state, 'COMPLETED'); assert(seedTask.file); seed = seedTask.file;
  await admin('users.setBandwidth', { userId, uploadBps: 65536, downloadBps: 65536 });
  for (let n = 0; n < 3; n++) {
    const cancelled = peer.engine.upload(await openSource(), dirId, `old-history-${n}.bin`, { hashPool: hashes }); void cancelled.done.catch(() => {});
    await until(() => cancelled.snapshot().durableOffset > 0); histories.push(cancelled.snapshot().transferId!); await cancelled.cancel(); await cancelled.done.catch(() => null);
  }
  const retained = peer.engine.upload(await openSource(), dirId, 'scheduled-expiry.bin', { hashPool: hashes }); void retained.done.catch(() => {});
  await until(() => retained.snapshot().durableOffset > 0); await retained.pause(); assert.equal((await retained.done).state, 'PAUSED'); retainedTaskId = retained.snapshot().transferId!;
  await closeClient(peer); await setup.stop();
  // Only these fixture timestamps are aged. The production service clock and
  // its ten-minute scheduler remain real throughout the formal observation.
  const old = Date.now() - 8 * 86400000;
  sql(db => db.transaction(() => {
    const age = db.prepare('UPDATE transfers SET created_at_ms=?,updated_at_ms=?,expires_at_ms=? WHERE id=?');
    for (const id of histories) age.run(old - 1000, old, old + 7 * 86400000, id);
    db.prepare('UPDATE transfers SET expires_at_ms=? WHERE id=?').run(Date.now() + 120000, retainedTaskId);
  }).immediate());
  const formal = await launch(pilot ? 'pilot' : 'formal'); await formal.ready(); startedAt = new Date().toISOString(); elapsedStart = performance.now();
  peer = await client(); const serverIdentity = peer.session.acquireTransferChannel().serverIdentity!;
  sampling = true; sampler = (async () => { while (sampling) { try { await sample(); } catch (error) { sampleError = error; sampling = false; break; } for (let i = 0; i < 100 && sampling; i++) await delay(100); } })();
  while (performance.now() - elapsedStart < targetMs) {
    assert(!sampleError, String(sampleError)); currentCycle++; const mode = ['complete','pause','disconnect'][(currentCycle - 1) % 3]!; phase = mode;
    await admin('users.setBandwidth', { userId, uploadBps: 65536, downloadBps: 65536 });
    const uploads = await Promise.all([0,1].map(async n => peer.engine.upload(await openSource(), dirId, `runtime-${currentCycle}-${n}.bin`, { hashPool: hashes })));
    const downloads = [0,1].map(n => {
      const selection = { destinationPath: join(directory, `download-${currentCycle}-${n}.bin`), parentIdentity: { dev: String(parentIdentity.dev), ino: String(parentIdentity.ino) } };
      let binding: DownloadBinding | undefined; const options = { profileId: profile.id, serverIdentity, hashPool: hashes };
      const handle = peer.engine.download(seed, selection, { ...options, onBinding: async value => { binding = value; } }); void handle.done.catch(() => {});
      return { selection, options, handle, binding: () => { assert(binding); return binding; } };
    });
    for (const handle of uploads) void handle.done.catch(() => {});
    const handles = [...uploads, ...downloads.map(value => value.handle)]; await until(() => handles.every(handle => handle.snapshot().durableOffset > 0));
    const ids = handles.map(handle => handle.snapshot().transferId!); await delay(2500);
    const durable = await Promise.all(ids.map(id => peer.engine.taskStatus(id))); assert(durable.every(task => task.state === 'TRANSFERRING' && Number(task.durableOffset) > 0 && Number(task.durableOffset) < dataBytes));
    const offsets = durable.map(task => Number(task.durableOffset));
    if (mode === 'pause') {
      const paused = await Promise.all(handles.map(handle => handle.pause())); assert(paused.every(value => value.phase === 'PAUSED'));
      assert((await Promise.all(uploads.map(handle => handle.done))).every(task => task.state === 'PAUSED'));
      for (const value of downloads) await assert.rejects(value.handle.done, { code: 'DOWNLOAD_PAUSED' });
      await peer.engine.close(); peer.engine = new TransferClient(peer.session); await delay(1000);
    }
    else if (mode === 'disconnect') {
      peer.session.disconnect(); const interrupted = await Promise.allSettled(handles.map(handle => handle.done)); assert(interrupted.every(value => value.status === 'rejected'));
      await closeClient(peer); peer = await client(); assert.equal(peer.session.acquireTransferChannel().serverIdentity, serverIdentity);
      await until(async () => (await Promise.all(ids.map(id => peer.engine.taskStatus(id)))).every(task => task.state === 'INTERRUPTED'));
    }
    await admin('users.setBandwidth', { userId, uploadBps: 4194304, downloadBps: 4194304 });
    const resumed = mode !== 'complete';
    const uploadResults = await Promise.all(uploads.map(async (handle, index) => {
      if (!resumed) return handle.done; const task = await peer.engine.taskStatus(ids[index]!); assert(task.direction === 'upload');
      return peer.engine.resumeUpload(await openSource(), { task, userId, serverIdentity }, { hashPool: hashes }).done;
    }));
    const downloadResults = await Promise.all(downloads.map(value => resumed ? peer.engine.resumeDownload(value.selection, value.binding(), value.options).done : value.handle.done));
    assert(uploadResults.every(task => task.state === 'COMPLETED' && task.file));
    assert(downloadResults.every(value => value.task.state === 'COMPLETED' && value.receiptAcknowledged));
    for (const task of uploadResults) { const objectId = task.file!.objectId; assert.equal(await fileDigest(join(config.dataDir, 'objects', objectId.slice(0, 2), objectId)), digest); }
    for (const value of downloads) { assert.equal(await fileDigest(value.selection.destinationPath), digest); await fs.unlink(value.selection.destinationPath); }
    for (const task of uploadResults) { const retired = await admin('files.retire', { fileId: task.file!.fileId }); assert.equal(retired.state, 'RETIRED'); assert.equal(retired.releasedBytes, String(dataBytes)); }
    cycles.push({ mode, elapsedMs: Math.round(performance.now() - elapsedStart), offsets, completed: 4 });
    phase = 'idle'; await idleInvariant(); const connectionId = peer.session.snapshot().connectionId;
    const idleMs = pilot ? 10000 : 40000; for (let t = 0; t < idleMs && performance.now() - elapsedStart < targetMs; t += 1000) { assert(!sampleError, String(sampleError)); await delay(1000); }
    assert.equal(peer.session.snapshot().state, 'authenticated'); assert.equal(peer.session.snapshot().connectionId, connectionId);
    await peer.engine.close(); peer.engine = new TransferClient(peer.session);
  }
  phase = 'final-idle'; await idleInvariant(); const actualElapsedMs = Math.round(performance.now() - elapsedStart); assert(actualElapsedMs >= targetMs);
  assert(cycles.length >= 3 && new Set(cycles.map(value => value.mode)).size === 3); if (!pilot) assert(firstTick);
  sampling = false; await sampler; assert(!sampleError, String(sampleError)); assert(maximumSampleGapMs < 30000, 'sampling gap can hide suspended host time');
  await closeClient(peer); await formal.stop(); await hashes.close();
  const finalSql = sql(db => ({ integrity: db.pragma('quick_check', { simple: true }), foreignKeys: db.pragma('foreign_key_check'),
    usage: db.prepare("SELECT COALESCE(SUM(CAST(size AS INTEGER)),0) AS bytes FROM files WHERE status='AVAILABLE'").get(),
    active: (db.prepare("SELECT COUNT(*) AS n FROM transfers WHERE connection_id IS NOT NULL").get() as { n: number }).n }));
  assert.equal(finalSql.integrity, 'ok'); assert.deepEqual(finalSql.foreignKeys, []); assert.deepEqual(finalSql.usage, { bytes: dataBytes }); assert.equal(finalSql.active, 0);
  assert.equal(await fileDigest(join(config.dataDir, 'objects', seed.objectId.slice(0, 2), seed.objectId)), digest);
  for (const service of services) assert.throws(() => process.kill(service.pid, 0), { code: 'ESRCH' }); await assert.rejects(fs.stat(config.adminSocketFile!), { code: 'ENOENT' });
  const sourceAfter = await manifest(sourcePaths), builtAfter = await manifest(['dist']); assert.equal(sourceAfter.sha256, source.sha256); assert.equal(builtAfter.sha256, built.sha256);
  await raw.sync();
  const idle = metrics.filter(value => ['idle','final-idle'].includes(value.phase) && value.elapsedMs >= (pilot ? 20000 : 600000)); assert(idle.length >= 3);
  const median = (values: number[]) => { const ordered = [...values].sort((a,b) => a-b); return ordered[Math.floor(ordered.length / 2)]!; };
  const width = Math.max(1, Math.floor(idle.length / 4)), first = idle.slice(0, width), last = idle.slice(-width);
  const delta = (key: 'descriptors' | 'rss' | 'heapUsed') => median(last.map(value => value[key])) - median(first.map(value => value[key]));
  const slope = (key: 'descriptors' | 'rss' | 'heapUsed') => { const meanX = idle.reduce((n,v) => n+v.elapsedMs,0)/idle.length, meanY = idle.reduce((n,v) => n+v[key],0)/idle.length;
    return idle.reduce((n,v) => n+(v.elapsedMs-meanX)*(v[key]-meanY),0)/idle.reduce((n,v) => n+(v.elapsedMs-meanX)**2,0)*3600000; };
  const analysis = { warmedIdleSamples: idle.length, medianDelta: { descriptors: delta('descriptors'), rss: delta('rss'), heapUsed: delta('heapUsed') }, perHourSlope: { descriptors: slope('descriptors'), rss: slope('rss'), heapUsed: slope('heapUsed') },
    maximum: { descriptors: Math.max(...metrics.map(value => value.descriptors)), rss: Math.max(...metrics.map(value => value.rss)), heapUsed: Math.max(...metrics.map(value => value.heapUsed)) } };
  if (!pilot) { assert(analysis.medianDelta.descriptors <= 4 && analysis.medianDelta.rss <= 64 * 1024 ** 2 && analysis.medianDelta.heapUsed <= 32 * 1024 ** 2); assert(analysis.perHourSlope.descriptors <= 2 && analysis.perHourSlope.rss <= 32 * 1024 ** 2 && analysis.perHourSlope.heapUsed <= 16 * 1024 ** 2); }
  outcome = { schemaVersion: 1, stage: pilot ? 'g5d-pilot' : 'g5d-formal', status: 'passed', startedAt, finishedAt: new Date().toISOString(), targetMs, actualElapsedMs,
    source: { fileCount: source.fileCount, sha256: source.sha256, manifestPath: join(directory, 'source.json') }, built: { fileCount: built.fileCount, sha256: built.sha256, manifestPath: join(directory, 'built.json') },
    sourceAndBuiltUnchanged: true, samples: sampleCount, maximumSampleGapMs, raw: { path: rawPath, sha256: await fileDigest(rawPath) }, firstRealCleanupTick: firstTick,
    dataset: { bytes: dataBytes, sha256: digest }, cycles: { completed: cycles.length, tasks: cycles.length * 4, modes: Object.fromEntries(['complete','pause','disconnect'].map(name => [name, cycles.filter(value => value.mode === name).length])) },
    resourceAnalysis: analysis, independentHashesAndReceipts: true, idleResourceAndAccountingReturned: true, allProcessesExited: true, socketRemoved: true, finalSql,
    scope: 'Actual built service and real TLS transfer clients; no production timer/clock/network/storage replacement. Three explicitly aged canceled fixture histories and one real paused upload with a shortened trusted fixture expiry demonstrate a genuine ten-minute scheduled collector when present. Every workload cycle uses four nonzero tasks, completion/pause/real disconnect modes, real bandwidth changes, independent disk hashes, download receipts and explicit retirement before idle accounting checks. Pilot is never two-hour acceptance. Final container, report, video and user-approved submission package remain separate.' };
  await fs.writeFile(join(directory, 'cycles.json'), JSON.stringify(cycles, null, 2) + '\n', { mode: 0o600 });
} catch (error) {
  await fs.writeFile(join(directory, 'failure.json'), JSON.stringify({ status: 'failed', mode: pilot ? 'pilot' : 'formal', startedAt, failedAt: new Date().toISOString(), phase, cycle: currentCycle, elapsedMs: elapsedStart ? performance.now()-elapsedStart : 0,
    code: (error as { code?: string }).code ?? 'RUNTIME_VERIFICATION_FAILED', message: String(error), stack: (error as Error).stack }, null, 2) + '\n', { mode: 0o600 }); throw error;
} finally {
  sampling = false; await sampler; for (const value of clients) await closeClient(value).catch(() => {});
  await Promise.allSettled(services.map(service => service.stop())); await hashes.close().catch(() => {}); await raw.close(); await fs.rm(sockets, { recursive: true, force: true });
}
// Publish acceptance only after the raw sample owner and temporary socket
// directory have actually closed; a failed cleanup cannot leave passed output.
await fs.writeFile(join(directory, 'evidence.json'), JSON.stringify(outcome, null, 2) + '\n', { mode: 0o600 });
if (!pilot) await fs.writeFile('docs/验收证据/G5-D-两小时真实混合运行.json', JSON.stringify(outcome, null, 2) + '\n');
process.stdout.write(`G5D_EVIDENCE ${JSON.stringify(outcome)}\n`);
