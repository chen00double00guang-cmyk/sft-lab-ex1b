import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { build } from 'esbuild';
import Sqlite from 'better-sqlite3';
import { MaintenanceOperations } from '../apps/server/src/admin/operations.js';
import { SecurityReceipts } from '../apps/server/src/admin/receipts.js';
import { RuntimeHealth } from '../apps/server/src/admin/health.js';
import { AdminSocket } from '../apps/server/src/admin/socket.js';
import { callAdmin } from '../apps/server/src/admin/client.js';
import { SnapshotRepository } from '../apps/server/src/backup/repository.js';
import { TransferCoordinator } from '../apps/server/src/transfers/coordinator.js';
import { ServerFiles } from '../packages/storage/src/server-files.js';
import type { ServerConfig } from '../packages/config/src/config.js';
import type { JsonObject } from '../packages/protocol/src/index.js';
import type { DownloadBinding } from '../packages/storage/src/client-files.js';
import type { DbCallOptions } from '../apps/server/src/db/client.js';
import type { DbCommand, DbCommands } from '../apps/server/src/db/types.js';
import { createBandwidthFixture, fileSha256 } from './helpers/bandwidth-fixture.js';

function gate() { let resolve!: () => void; const promise = new Promise<void>(done => { resolve = done; }); return { promise, resolve }; }
async function until(probe: () => boolean | Promise<boolean>, limit = 10000) {
  const end = performance.now() + limit; while (!await probe()) { assert(performance.now() < end, 'online backup deadline exceeded'); await delay(5); }
}
interface Job { jobId: string; phase: string; running: boolean; result: { snapshot: { snapshotId: string; uploads: number; objects: number } } | null; code: string | null }
async function fixture(options: { timeoutMs?: number; worker?: 'snapshot' | 'close' } = {}) {
  const f = await createBandwidthFixture({ bytes: 1048699, rates: [65536, 65536] });
  await build({ entryPoints: { snapshot: 'apps/server/src/backup/worker.ts', close: 'tests/helpers/snapshot-close-worker.ts' }, outdir: f.directory,
    outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  const config = { ...f.serverConfig, backupDir: join(f.directory, 'backups'), securityStateDir: join(f.directory, 'security') } as ServerConfig;
  const ledger = await SecurityReceipts.forData(f.dataDir, config.securityStateDir!), health = new RuntimeHealth(f.db, f.dataDir, f.server);
  const repository = new SnapshotRepository(config.backupDir!, { workerUrl: pathToFileURL(join(f.directory, `${options.worker ?? 'snapshot'}.mjs`)) });
  const operations = new MaintenanceOperations(f.db, f.server, () => health.sample(), ledger, undefined, undefined, undefined,
    { config, repository, ...(options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs }) });
  const socketRoot = await fs.mkdtemp(join(await fs.realpath('/tmp'), 'sft-backup-')), path = join(socketRoot, 'admin.sock');
  const socket = new AdminSocket((request, signal) => operations.dispatch(request, signal)); await socket.start(path);
  const call = (command: string, input: JsonObject = {}) => callAdmin(path, command, input, 5000);
  const status = async () => (await call('backup.status')).job as unknown as Job;
  return { ...f, config, ledger, health, repository, operations, call, status,
    close: async () => { await Promise.all([socket.close(), operations.close()]); health.close(); await ledger.close(); await f.close(); await fs.rm(socketRoot, { recursive: true, force: true }); } };
}
type Fixture = Awaited<ReturnType<typeof fixture>>;
async function download(f: Fixture, client: Awaited<ReturnType<Fixture['connect']>>) {
  const parent = await fs.stat(f.directory, { bigint: true }), selection = { destinationPath: join(f.directory, `${randomUUID()}.bin`),
    parentIdentity: { dev: String(parent.dev), ino: String(parent.ino) } };
  const options = { profileId: randomUUID(), serverIdentity: client.session.acquireTransferChannel().serverIdentity!, hashPool: f.hashes };
  let binding: DownloadBinding | undefined;
  const handle = client.engine.download(f.seed.file!, selection, { ...options, onBinding: async value => { binding = value; } });
  void handle.done.catch(() => {}); return { handle, selection, options, binding: () => { assert(binding); return binding; } };
}

test('queued online backup excludes later maintenance writes, saves four live TLS tasks, resumes on fresh authentication and preserves its independent object after retirement', { timeout: 30000 }, async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), identity = client.session.acquireTransferChannel().serverIdentity!;
  const uploads = [await f.upload(client), await f.upload(client)], downloads = [await download(f, client), await download(f, client)];
  for (const handle of uploads) void handle.done.catch(() => {});
  await until(() => [...uploads, ...downloads.map(value => value.handle)].every(handle => handle.snapshot().durableOffset > 0));
  const ids = [...uploads, ...downloads.map(value => value.handle)].map(handle => handle.snapshot().transferId!);
  const earlier = gate(), copying = gate(), write = f.operations.writes.submit({ execute: () => earlier.promise });
  const disabling = f.call('users.setEnabled', { userId: f.users[1]!.userId, enabled: false });
  void disabling.catch(() => {}); await until(() => f.operations.writes.stats().pending === 2);
  const create = f.repository.create.bind(f.repository); let entered = false;
  f.repository.create = async (...args) => { entered = true; await copying.promise; return create(...args); };
  try {
    const accepted = (await f.call('backup.start')).job as unknown as Job; assert.equal(accepted.phase, 'QUEUED');
    assert.equal(accepted.running, true); assert.equal(f.ledger.checkpoint().sequence, 0);
    for (const [command, input] of [
      ['users.setQuota', { userId: client.user.userId, quotaBytes: 8000000 }],
      ['users.setEnabled', { userId: client.user.userId, enabled: false }],
      ['acl.replace', { userId: client.user.userId, rules: [] }],
      ['files.retire', { fileId: f.seed.file!.fileId }], ['cleanup.run', {}], ['wal.checkpoint', {}], ['audit.collect', {}]
    ] as [string, JsonObject][]) await assert.rejects(f.call(command, input), { code: 'BACKUP_BUSY' });
    assert(f.server.auth.principal(client.connectionId)); assert.equal(f.ledger.checkpoint().sequence, 0);
    earlier.resolve(); await write; await disabling; await until(() => entered);
    assert.equal((await f.status()).phase, 'COPYING'); assert.equal((await f.call('health')).phase, 'BACKUP');
    assert.equal(f.server.backupStats().pendingNetwork, 0); assert.equal(client.session.snapshot().state, 'disconnected');
    const before = f.snapshot(); await delay(40); assert.deepEqual(f.snapshot().traffic, before.traffic); await assert.rejects(f.connect());
    copying.resolve(); await until(async () => !(await f.status()).running); const done = await f.status();
    assert.equal(done.phase, 'COMPLETED'); assert.equal(done.code, 'OK'); assert.equal(done.result!.snapshot.uploads, 2);
    assert.equal(f.operations.writes.stats().exclusive, false); assert.equal((await f.call('health')).healthy, true);
    const snapshotId = done.result!.snapshot.snapshotId, directory = join(f.config.backupDir!, snapshotId);
    const metadata = new Sqlite(join(directory, 'data/metadata/metadata.db'), { readonly: true });
    let saved: { id: string; direction: string; state: string; durable_offset: number; connection_id: string | null }[];
    try {
      saved = (metadata.prepare('SELECT id,direction,state,durable_offset,connection_id FROM transfers').all() as typeof saved).filter(row => ids.includes(row.id));
      assert.equal(saved.length, 4); assert(saved.every(row => row.state === 'INTERRUPTED' && row.connection_id === null && row.durable_offset > 0));
      assert.equal((metadata.prepare('SELECT enabled FROM users WHERE id=?').get(f.users[1]!.userId) as { enabled: number }).enabled, 0);
    } finally { metadata.close(); }
    const records = (await fs.readFile(join(directory, 'manifest.jsonl'), 'utf8')).trimEnd().split('\n').map(line => JSON.parse(line) as { securityCheckpoint?: { sequence: number } });
    assert.equal(records[0]!.securityCheckpoint!.sequence, 2);
    for (const row of saved.filter(row => row.direction === 'upload')) assert.equal((await fs.stat(join(directory, 'data/staging', `${row.id}.part`))).size, row.durable_offset);
    const fresh = await f.connect(); await f.call('users.setBandwidth', { userId: client.user.userId, uploadBps: 4194304, downloadBps: 4194304 });
    const resumed = [];
    for (const id of ids.slice(0, 2)) { const task = await fresh.engine.taskStatus(id); assert(task.direction === 'upload');
      resumed.push(fresh.engine.resumeUpload(await f.openSource(), { task, userId: fresh.user.userId, serverIdentity: identity }, { hashPool: f.hashes }).done); }
    const downloading = downloads.map(item => fresh.engine.resumeDownload(item.selection, item.binding(), item.options).done);
    const [results, downloaded] = await Promise.all([Promise.all(resumed), Promise.all(downloading)]);
    assert(results.every(task => task.state === 'COMPLETED')); assert(downloaded.every(result => result.task.state === 'COMPLETED' && result.receiptAcknowledged));
    for (const task of results) assert.equal(await fileSha256(join(f.dataDir, 'objects', task.file!.objectId.slice(0, 2), task.file!.objectId)), f.digest);
    for (const item of downloads) assert.equal(await fileSha256(item.selection.destinationPath), f.digest);
    await f.call('files.retire', { fileId: f.seed.file!.fileId });
    const object = f.seed.file!.objectId; assert.equal(await fileSha256(join(directory, 'data/objects', object.slice(0, 2), object)), f.digest);
    await f.repository.verify(snapshotId);
    t.diagnostic(`ONLINE_BACKUP_EVIDENCE ${JSON.stringify({ scenario: 'four-live-tasks', tasks: 4, directions: ['upload', 'download'],
      independentDigests: true, savedOffsets: saved.map(row => row.durable_offset), earlierReceiptSequence: 2, laterWritesRefused: 7,
      snapshotIndependentAfterRetirement: true, authenticatedAgain: true })}`);
  } finally { earlier.resolve(); copying.resolve(); await write; await disabling.catch(() => {}); }
});

test('snapshot creation joins actual late authentication and directory handlers after their wires have closed', { timeout: 20000 }, async t => {
  for (const command of ['auth.confirmPassword', 'catalog.list'] as const) {
    const f = await fixture(); const client = command === 'catalog.list' ? await f.connect() : null;
    const wait = gate(), call = f.db.call.bind(f.db); let entered = false, copied = false;
    f.db.call = async <K extends Exclude<DbCommand, 'close'>>(cmd: K, input: DbCommands[K]['input'], options?: DbCallOptions): Promise<DbCommands[K]['output']> => {
      const result = await call(cmd, input, options); if (cmd === command) { entered = true; await wait.promise; } return result;
    };
    const create = f.repository.create.bind(f.repository); f.repository.create = async (...args) => { copied = true; return create(...args); };
    const pending = client ? client.session.listDirectory({ dirId: f.root.dirId }) : f.connect(); void pending.catch(() => {});
    try {
      await until(() => entered); await f.call('backup.start'); await until(() => f.server.backupStats().window);
      await delay(25); assert.equal(copied, false); assert(f.server.backupStats().pendingNetwork > 0);
      wait.resolve(); await pending.catch(() => {}); await until(async () => !(await f.status()).running);
      assert.equal((await f.status()).phase, 'COMPLETED'); assert.equal(f.server.backupStats().pendingNetwork, 0);
      assert.equal((await f.call('health')).healthy, true); f.db.call = call;
    } finally { wait.resolve(); f.db.call = call; await f.close(); }
  }
  t.diagnostic('ONLINE_BACKUP_EVIDENCE {"scenario":"late-network-handlers","closedWiresNotMistakenForFinishedHandlers":true,"authenticationJoined":true,"directoryJoined":true}');
});

test('a close-uncertain snapshot Worker fails the online window without reopening public or maintenance writes', async t => {
  const f = await fixture({ worker: 'close' }); t.after(() => f.close()); await f.call('backup.start');
  await until(async () => !(await f.status()).running); assert.equal((await f.status()).phase, 'FAILED');
  assert.equal(f.server.stats().ready, false); assert.equal(f.operations.writes.stats().maintenance, true);
  assert.equal(f.repository.stats().failed, true); assert.equal((await f.call('health')).phase, 'MAINTENANCE');
  await assert.rejects(f.call('cleanup.run'), { code: 'ADMIN_MAINTENANCE_REQUIRED' }); await assert.rejects(f.connect());
  assert((await fs.readdir(f.config.backupDir!)).filter(name => name !== 'owner.mutex').every(name => name.startsWith('.partial-')));
  assert.equal((await fs.stat(join(f.config.backupDir!, 'owner.mutex'))).size, 0);
  t.diagnostic('ONLINE_BACKUP_EVIDENCE {"scenario":"unknown-close","workerExited":true,"partialUnpublished":true,"publicAndMaintenanceRemainClosed":true}');
});

test('a slow real upload handle close holds the window before snapshot creation until the handle actually exits', async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), upload = await f.upload(client); void upload.done.catch(() => {});
  await until(() => upload.snapshot().durableOffset > 0);
  const wait = gate(), close = ServerFiles.prototype.closeOwned, create = f.repository.create.bind(f.repository); let held = false, copied = false;
  ServerFiles.prototype.closeOwned = async function(file) {
    if (file && f.server.backupStats().window && !held) { held = true; await wait.promise; } return close.call(this, file);
  };
  f.repository.create = async (...args) => { copied = true; return create(...args); };
  try {
    await f.call('backup.start'); await until(() => held); await delay(25); assert.equal(copied, false);
    assert.equal((await f.status()).phase, 'DRAINING'); assert.equal((await f.call('health')).phase, 'BACKUP');
    wait.resolve(); await until(async () => !(await f.status()).running); assert.equal((await f.status()).phase, 'COMPLETED');
    assert.equal((await f.status()).result!.snapshot.uploads, 1);
  } finally { wait.resolve(); ServerFiles.prototype.closeOwned = close; }
  t.diagnostic('ONLINE_BACKUP_EVIDENCE {"scenario":"actual-handle-close","copyWaitedForHandle":true,"durableUploadRetained":true}');
});

test('a late prepared resume reset is drained and reconciled before freezing its recoverable prefix', { timeout: 20000 }, async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), upload = await f.upload(client); void upload.done.catch(() => {});
  await until(() => upload.snapshot().durableOffset > 0); const paused = (await upload.pause()).task!;
  const wait = gate(), call = f.db.call.bind(f.db), create = f.repository.create.bind(f.repository); let entered = false, copied = false;
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(cmd: K, input: DbCommands[K]['input'], options?: DbCallOptions): Promise<DbCommands[K]['output']> => {
    const result = await call(cmd, input, options); if (cmd === 'tasks.resumePrepare') { entered = true; await wait.promise; } return result;
  };
  f.repository.create = async (...args) => { copied = true; return create(...args); };
  const resumed = client.engine.resumeUpload(await f.openSource(), { task: paused, userId: client.user.userId,
    serverIdentity: client.session.acquireTransferChannel().serverIdentity! }, { hashPool: f.hashes }); void resumed.done.catch(() => {});
  try {
    await until(() => entered); await f.call('backup.start'); await until(() => f.server.backupStats().window);
    await delay(25); assert.equal(copied, false); wait.resolve(); await resumed.done.catch(() => {});
    await until(async () => !(await f.status()).running); const done = await f.status(); assert.equal(done.phase, 'COMPLETED', JSON.stringify(done));
    const path = join(f.config.backupDir!, done.result!.snapshot.snapshotId, 'data'), metadata = new Sqlite(join(path, 'metadata/metadata.db'), { readonly: true });
    try { assert.equal((metadata.prepare('SELECT COUNT(*) AS n FROM transfer_reset_intents').get() as { n: number }).n, 0); }
    finally { metadata.close(); }
    assert.equal((await fs.stat(join(path, 'staging', `${paused.transferId}.part`))).size, Number(paused.durableOffset));
    await f.repository.verify(done.result!.snapshot.snapshotId);
  } finally { wait.resolve(); f.db.call = call; }
  t.diagnostic('ONLINE_BACKUP_EVIDENCE {"scenario":"late-resume-reset","preparedIntentJoined":true,"snapshotHasNoResetIntent":true,"persistentPrefixVerified":true}');
});

test('shutdown during coordinator reopening joins the newly opened owner and cannot publish READY later', async t => {
  const f = await fixture(); t.after(() => f.close()); const wait = gate(), open = TransferCoordinator.open; let entered = false;
  TransferCoordinator.open = async options => { const value = await open(options); entered = true; await wait.promise; return value; };
  try {
    await f.call('backup.start'); await until(() => entered); let stopped = false;
    const stopping = f.server.stop().then(() => { stopped = true; }); await delay(20); assert.equal(stopped, false);
    wait.resolve(); await stopping; await until(async () => !(await f.status()).running);
    assert.equal((await f.status()).phase, 'FAILED'); assert.equal(f.server.stats().ready, false); assert.equal(f.server.stats().admission.connected, 0);
  } finally { wait.resolve(); TransferCoordinator.open = open; }
  t.diagnostic('ONLINE_BACKUP_EVIDENCE {"scenario":"shutdown-reopen","newCoordinatorExitJoined":true,"lateReadyPrevented":true}');
});

test('online timeout and shutdown keep the exclusive reservation until the actual snapshot work exits', async t => {
  const f = await fixture({ timeoutMs: 100 }); t.after(() => f.close());
  const wait = gate(), create = f.repository.create.bind(f.repository); let entered = false;
  f.repository.create = async (...args) => { entered = true; await wait.promise; return create(...args); };
  try {
    await f.call('backup.start'); await until(() => entered); await until(() => f.operations.writes.stats().maintenance);
    const status = await f.status(); assert.equal(status.code, 'BACKUP_TIMEOUT'); assert.equal(status.running, true);
    let closed = false; const closing = f.operations.close().then(() => { closed = true; }); await delay(20); assert.equal(closed, false);
    assert.equal(f.operations.writes.stats().exclusive, true); assert.equal(f.server.stats().ready, false);
    wait.resolve(); await closing; assert.equal((await f.status()).running, false); assert.equal((await f.status()).phase, 'FAILED');
    assert.equal(f.server.stats().ready, false); assert.equal(f.operations.writes.stats().exclusive, true);
  } finally { wait.resolve(); }
  t.diagnostic('ONLINE_BACKUP_EVIDENCE {"scenario":"timeout-shutdown","boundedSingleJob":true,"shutdownJoinedActualWork":true,"reservationNotReleased":true,"serviceNotReopened":true}');
});

test('backup commands reject caller paths, SQL, timeout overrides and unknown job ids before accepting work', async t => {
  const f = await fixture(); t.after(() => f.close());
  for (const input of [{ path: resolve('.runtime') }, { sql: 'SELECT 1' }, { timeoutMs: 1 }, { snapshotId: randomUUID() }]) await assert.rejects(f.call('backup.start', input), { code: 'ADMIN_BAD_INPUT' });
  await assert.rejects(f.call('backup.status', { jobId: randomUUID() }), { code: 'BACKUP_JOB_NOT_FOUND' });
  assert.equal((await f.call('backup.status')).job, null); assert.equal(f.operations.writes.stats().exclusive, false);
});
