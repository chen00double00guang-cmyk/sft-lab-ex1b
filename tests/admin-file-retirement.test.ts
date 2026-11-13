import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import Sqlite from 'better-sqlite3';
import { MaintenanceOperations } from '../apps/server/src/admin/operations.js';
import { RuntimeHealth } from '../apps/server/src/admin/health.js';
import { AdminSocket } from '../apps/server/src/admin/socket.js';
import { callAdmin } from '../apps/server/src/admin/client.js';
import type { DbCallOptions } from '../apps/server/src/db/client.js';
import type { DbCommand, DbCommands, FileInspection } from '../apps/server/src/db/types.js';
import type { JsonObject, TransferFile } from '../packages/protocol/src/index.js';
import { ServerFiles, StorageError } from '../packages/storage/src/server-files.js';
import type { DownloadBinding } from '../packages/storage/src/client-files.js';
import { createBandwidthFixture, fileSha256 } from './helpers/bandwidth-fixture.js';

function gate() { let resolve!: () => void; const promise = new Promise<void>(done => { resolve = done; }); return { promise, resolve }; }
async function until(probe: () => boolean | Promise<boolean>, limit = 10000) {
  const end = performance.now() + limit;
  while (!await probe()) { assert(performance.now() < end, 'file retirement deadline exceeded'); await delay(5); }
}
async function fixture() {
  const f = await createBandwidthFixture({ bytes: 1048699, rates: [65536, 65536] });
  const health = new RuntimeHealth(f.db, f.dataDir, f.server), operations = new MaintenanceOperations(f.db, f.server, () => health.sample());
  const root = await fs.mkdtemp(join(await fs.realpath('/tmp'), 'sft-file-retirement-')), path = join(root, 'admin.sock');
  const socket = new AdminSocket((request, signal) => operations.dispatch(request, signal)); await socket.start(path);
  const call = (command: string, input: JsonObject = {}) => callAdmin(path, command, input, 10000);
  const retire = (fileId = f.seed.file!.fileId) => call('files.retire', { fileId });
  const objectPath = join(f.dataDir, 'objects', f.seed.file!.objectId.slice(0, 2), f.seed.file!.objectId);
  async function downloadFrom(client: Awaited<ReturnType<typeof f.connect>>, file: TransferFile = f.seed.file!) {
    const parent = await fs.stat(f.directory, { bigint: true }), profileId = randomUUID();
    const selection = { destinationPath: join(f.directory, `retirement-${randomUUID()}.bin`), parentIdentity: { dev: String(parent.dev), ino: String(parent.ino) } };
    const options = { profileId, serverIdentity: client.session.acquireTransferChannel().serverIdentity!, hashPool: f.hashes };
    let binding: DownloadBinding | undefined;
    const handle = client.engine.download(file, selection, { ...options, onBinding: async value => { binding = { ...value }; } });
    void handle.done.catch(() => {});
    return { handle, selection, options, binding: () => { assert(binding); return binding; } };
  }
  const stored = (transferId: string) => {
    const db = new Sqlite(join(f.dataDir, 'metadata/metadata.db'), { readonly: true });
    try { return db.prepare('SELECT state,lease_epoch AS epoch,durable_offset AS offset,error_json AS error FROM transfers WHERE id=?').get(transferId) as
      { state: string; epoch: number; offset: number; error: string | null }; } finally { db.close(); }
  };
  const usage = () => f.db.call('tasks.usage', { userId: f.users[0]!.userId });
  return { ...f, operations, call, retire, objectPath, downloadFrom, stored, usage,
    close: async () => { await Promise.all([socket.close(), operations.close()]); health.close(); await f.close(); await fs.rm(root, { recursive: true, force: true }); } };
}

test('queued retirement drains both users of one file while four other real TLS tasks complete', { timeout: 25000 }, async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), other = await f.connect(1);
  await f.server.setBandwidth(client.user.userId, { uploadBps: 4194304, downloadBps: 4194304 });
  const alternate = await (await f.upload(client, 'unaffected-file.bin')).done; assert(alternate.file);
  await f.server.setBandwidth(client.user.userId, { uploadBps: 65536, downloadBps: 65536 });
  const victims = [await f.downloadFrom(client), await f.downloadFrom(other)];
  const preservedDownloads = [await f.downloadFrom(client, alternate.file), await f.downloadFrom(other, alternate.file)];
  const preservedUploads = [await f.upload(client), await f.upload(other)], preserved = [...preservedUploads, ...preservedDownloads.map(value => value.handle)];
  for (const handle of preserved) void handle.done.catch(() => {});
  await until(() => [...victims.map(value => value.handle), ...preserved].every(handle => handle.snapshot().durableOffset > 0));
  const ids = victims.map(value => value.handle.snapshot().transferId!), wait = gate(), earlier = f.operations.writes.submit({ execute: () => wait.promise });
  const retiring = f.retire(); void retiring.catch(() => {});
  try {
    await until(() => f.operations.writes.stats().pending === 2);
    assert.equal((await f.db.call('files.get', { fileId: f.seed.file!.fileId })).status, 'AVAILABLE');
    const listed = await client.session.listDirectory({ dirId: f.root.dirId });
    assert(!listed.entries.some(entry => entry.kind === 'file' && entry.file.fileId === f.seed.file!.fileId));
    assert(listed.entries.some(entry => entry.kind === 'file' && entry.file.fileId === alternate.file!.fileId));
    const refused = await f.downloadFrom(client); await assert.rejects(refused.handle.done, { code: 'FILE_RETIRED' });
    await delay(100); const fenced = f.snapshot(); await delay(100);
    for (const value of f.snapshot().traffic.filter(value => ids.includes(value.transferId))) assert.equal(value.bytes, fenced.traffic.find(old => old.transferId === value.transferId)!.bytes);
    wait.resolve(); await earlier; const result = await retiring;
    assert.equal(result.state, 'RETIRED'); assert.equal(result.releasedBytes, String(f.size));
    assert.equal((result.file as unknown as FileInspection).status, 'RETIRED');
    await Promise.allSettled(victims.map(value => value.handle.done));
    for (const id of ids) { const row = f.stored(id); assert.equal(row.state, 'FAILED'); assert.equal(JSON.parse(row.error!).code, 'FILE_RETIRED'); }
    await assert.rejects(fs.stat(f.objectPath), { code: 'ENOENT' }); assert.equal((await f.usage()).usedBytes, String(f.size));
    assert.equal(f.server.stats().transfers!.activeTasks, 4); const after = f.snapshot(); await delay(100);
    for (const value of f.snapshot().traffic.filter(value => ids.includes(value.transferId))) assert.equal(value.bytes, after.traffic.find(old => old.transferId === value.transferId)!.bytes);
    for (const peer of [client, other]) { assert.equal(peer.session.snapshot().state, 'authenticated');
      await f.server.setBandwidth(peer.user.userId, { uploadBps: 4194304, downloadBps: 4194304 }); }
    const uploads = await Promise.all(preservedUploads.map(handle => handle.done)); assert(uploads.every(task => task.state === 'COMPLETED'));
    for (const value of preservedDownloads) { assert.equal((await value.handle.done).task.state, 'COMPLETED'); assert.equal(await fileSha256(value.selection.destinationPath), f.digest); }
    assert.equal((await f.retire()).releasedBytes, '0'); assert.equal((await f.call('health')).healthy, true);
    t.diagnostic(`FILE_RETIREMENT_ONLINE_EVIDENCE ${JSON.stringify({ scenario: 'cross-user-isolation', affected: 2, unaffectedCompleted: 4,
      queuedCatalogHidesFile: true, queuedBeginRefused: true, queuedDataBytes: 0, dataAfterSuccess: 0, releasedBytes: String(f.size), duplicateReleasedBytes: '0', sessionsPreserved: true })}`);
  } finally { wait.resolve(); await earlier; await retiring.catch(() => {}); }
});

for (const failure of ['directory-mode', 'extra-link', 'unlink', 'directory-sync'] as const) {
  test(`online retirement preserves charged debt after ${failure} and releases it only on safe retry`, { timeout: 15000 }, async t => {
    const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), before = await f.usage(), alias = join(f.directory, 'extra-object-link');
    const originalOpen = fs.open, originalUnlink = fs.unlink; let mocked: ReturnType<typeof t.mock.method> | undefined;
    if (failure === 'directory-mode') await fs.chmod(dirname(f.objectPath), 0o400);
    else if (failure === 'extra-link') await fs.link(f.objectPath, alias);
    else if (failure === 'unlink') mocked = t.mock.method(fs, 'unlink', async (path: Parameters<typeof fs.unlink>[0]) => {
      if (path === f.objectPath) throw Object.assign(new Error('unlink fault'), { code: 'EIO' }); return originalUnlink(path);
    });
    else mocked = t.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
      const handle = await originalOpen(...args); if (args[0] === dirname(f.objectPath)) t.mock.method(handle, 'sync', async () => { throw Object.assign(new Error('sync fault'), { code: 'EIO' }); });
      return handle;
    });
    try {
      const result = await f.retire(); assert.equal(result.state, 'PENDING_CLEANUP'); assert.equal(result.releasedBytes, '0');
      assert.equal(result.cleanupErrorCode, failure === 'directory-sync' || failure === 'unlink' ? 'STORAGE_IO' : 'STORAGE_UNSAFE_PATH');
      assert.deepEqual(await f.usage(), before); const debt = await f.db.call('files.get', { fileId: f.seed.file!.fileId });
      assert.equal(debt.status, 'UNAVAILABLE'); assert.equal(debt.retirement!.completedAtMs, null);
      assert.equal(((await f.call('storage.inspect')).files as { retirementPending: number }).retirementPending, 1);
      assert.equal(f.operations.writes.stats().maintenance, false); assert.equal(client.session.snapshot().state, 'authenticated');
    } finally { if (failure === 'directory-mode') await fs.chmod(dirname(f.objectPath), 0o700); if (failure === 'extra-link') await fs.unlink(alias); mocked?.mock.restore(); }
    const result = await f.retire(); assert.equal(result.state, 'RETIRED'); assert.equal(result.releasedBytes, String(f.size));
    assert.equal((await f.usage()).usedBytes, '0'); assert.equal((await f.retire()).releasedBytes, '0');
    t.diagnostic(`FILE_RETIREMENT_ONLINE_EVIDENCE ${JSON.stringify({ scenario: failure, debtCharged: true, retryReleasedOnce: true, sessionsPreserved: true })}`);
  });
}

test('request audit rollback enters maintenance before any physical deletion or quota release', { timeout: 15000 }, async t => {
  const f = await fixture(); t.after(() => f.close()); const before = await f.usage(), sqlite = new Sqlite(join(f.dataDir, 'metadata/metadata.db')); t.after(() => sqlite.close());
  sqlite.exec("CREATE TRIGGER file_request_audit_failure BEFORE INSERT ON audit_events WHEN NEW.event='FILE_RETIREMENT_REQUESTED' BEGIN SELECT RAISE(ABORT,'controlled audit failure'); END;");
  await assert.rejects(f.retire(), { code: 'ADMIN_MAINTENANCE_REQUIRED' });
  const file = await f.db.call('files.get', { fileId: f.seed.file!.fileId }); assert.equal(file.status, 'AVAILABLE'); assert.equal(file.retirement, null);
  assert.equal(await fileSha256(f.objectPath), f.digest); assert.deepEqual(await f.usage(), before); assert.equal((await f.call('health')).phase, 'MAINTENANCE');
  t.diagnostic('FILE_RETIREMENT_ONLINE_EVIDENCE {"scenario":"request-audit-failure","rollback":true,"objectPreserved":true,"accountingPreserved":true,"maintenance":true}');
});

test('retirement waits for a late download BEGIN and emits no DATA from its returned row', { timeout: 15000 }, async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), entered = gate(), release = gate(), call = f.db.call.bind(f.db);
  const mock = t.mock.method(f.db, 'call', async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input'], options?: DbCallOptions): Promise<DbCommands[K]['output']> => {
    const result = await call(command, input, options); if (command === 'tasks.beginDownload') { entered.resolve(); await release.promise; } return result;
  });
  const download = await f.downloadFrom(client); let retiring: Promise<JsonObject> | undefined;
  try {
    await entered.promise; let settled = false; retiring = f.retire().then(value => { settled = true; return value; });
    await until(() => f.operations.writes.stats().pending === 1); await delay(20); assert.equal(settled, false);
    assert.equal((await call('files.get', { fileId: f.seed.file!.fileId })).status, 'AVAILABLE');
    release.resolve(); assert.equal((await retiring).state, 'RETIRED'); await assert.rejects(download.handle.done, { code: 'FILE_RETIRED' });
    assert.equal(f.snapshot().traffic.reduce((sum, value) => sum + value.bytes, 0), 0); assert.equal(f.server.stats().transfers!.activeTasks, 0);
    t.diagnostic('FILE_RETIREMENT_ONLINE_EVIDENCE {"scenario":"late-begin","drainWaited":true,"dataBytes":0,"activeFinally":0}');
  } finally { release.resolve(); await retiring?.catch(() => {}); mock.mock.restore(); }
});

test('a catalog response crossing completed retirement cannot publish the stale file', { timeout: 15000 }, async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), entered = gate(), release = gate(), call = f.db.call.bind(f.db);
  const mock = t.mock.method(f.db, 'call', async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input'], options?: DbCallOptions): Promise<DbCommands[K]['output']> => {
    const result = await call(command, input, options); if (command === 'catalog.list') { entered.resolve(); await release.promise; } return result;
  });
  const listed = assert.rejects(client.session.listDirectory({ dirId: f.root.dirId }), { code: 'CURSOR_EXPIRED' });
  try { await entered.promise; assert.equal((await f.retire()).state, 'RETIRED'); release.resolve(); await listed;
    assert.equal(client.session.snapshot().state, 'authenticated');
    t.diagnostic('FILE_RETIREMENT_ONLINE_EVIDENCE {"scenario":"late-list","staleReplyRefused":true,"sessionPreserved":true}');
  } finally { release.resolve(); mock.mock.restore(); }
});

for (const boundary of ['before-prepare', 'after-prepare', 'before-reset'] as const) {
  test(`file retirement drains real download resume at ${boundary} without admitting a new lease`, { timeout: 20000 }, async t => {
    const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), download = await f.downloadFrom(client);
    await until(() => download.handle.snapshot().durableOffset > 0); const saved = await download.handle.pause();
    await assert.rejects(download.handle.done, { code: 'DOWNLOAD_PAUSED' }); const paused = saved.task; assert(paused);
    assert.equal(paused.state, 'PAUSED'); const entered = gate(), release = gate(), call = f.db.call.bind(f.db), before = f.snapshot();
    const mock = t.mock.method(f.db, 'call', async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input'], options?: DbCallOptions): Promise<DbCommands[K]['output']> => {
      if (boundary === 'before-prepare' && command === 'tasks.resumePrepare' || boundary === 'before-reset' && command === 'tasks.resetCommit') { entered.resolve(); await release.promise; }
      const result = await call(command, input, options); if (boundary === 'after-prepare' && command === 'tasks.resumePrepare') { entered.resolve(); await release.promise; } return result;
    });
    const resumed = client.engine.resumeDownload(download.selection, download.binding(), download.options); void resumed.done.catch(() => {});
    let retiring: Promise<JsonObject> | undefined;
    try {
      await entered.promise; let settled = false; retiring = f.retire().then(value => { settled = true; return value; });
      await until(() => f.operations.writes.stats().pending === 1); await delay(20); assert.equal(settled, false); release.resolve();
      assert.equal((await retiring).state, 'RETIRED'); await assert.rejects(resumed.done);
      const row = f.stored(paused.transferId); assert.equal(row.state, 'FAILED'); assert.equal(String(row.epoch), paused.leaseEpoch); assert.equal(JSON.parse(row.error!).code, 'FILE_RETIRED');
      const sqlite = new Sqlite(join(f.dataDir, 'metadata/metadata.db'), { readonly: true });
      try { assert.equal((sqlite.prepare('SELECT COUNT(*) AS n FROM transfer_reset_intents WHERE transfer_id=?').get(paused.transferId) as { n: number }).n, 0); } finally { sqlite.close(); }
      assert.equal(f.snapshot().traffic.find(value => value.transferId === paused.transferId)?.bytes, before.traffic.find(value => value.transferId === paused.transferId)?.bytes);
      assert.equal(f.server.stats().transfers!.activeTasks, 0);
      t.diagnostic(`FILE_RETIREMENT_ONLINE_EVIDENCE ${JSON.stringify({ scenario: `resume-${boundary}`, drainWaited: true, newEpochInstalled: false, resumedDataBytes: 0, resetIntentFinally: null })}`);
    } finally { release.resolve(); await retiring?.catch(() => {}); mock.mock.restore(); }
  });
}

test('a download descriptor close fault keeps the file and accounting and cannot report successful retirement', { timeout: 15000 }, async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), open = ServerFiles.prototype.openObject;
  let opened = 0, actualClose: (() => Promise<void>) | undefined;
  const mock = t.mock.method(ServerFiles.prototype, 'openObject', async function (this: ServerFiles, ...args: Parameters<ServerFiles['openObject']>) {
    const file = await open.apply(this, args);
    if (++opened === 2) { actualClose = file.close.bind(file); t.mock.method(file, 'close', async () => { throw new Error('native close fault'); }); }
    return file;
  });
  const before = await f.usage(), download = await f.downloadFrom(client);
  try {
    await until(() => download.handle.snapshot().durableOffset > 0);
    await assert.rejects(f.retire(), { code: 'ADMIN_MAINTENANCE_REQUIRED' });
    assert(actualClose); assert.equal((await f.db.call('files.get', { fileId: f.seed.file!.fileId })).status, 'AVAILABLE');
    assert.equal(await fileSha256(f.objectPath), f.digest); assert.deepEqual(await f.usage(), before);
    assert.equal((await f.call('health')).phase, 'MAINTENANCE');
    t.diagnostic('FILE_RETIREMENT_ONLINE_EVIDENCE {"scenario":"download-close-failure","noDeletion":true,"noQuotaRelease":true,"maintenance":true}');
  } finally { mock.mock.restore(); await actualClose?.(); }
});

test('retirement waits for an already committed upload reply and the source owner to release its known link', { timeout: 15000 }, async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect();
  await f.server.setBandwidth(client.user.userId, { uploadBps: 4194304, downloadBps: 4194304 });
  const entered = gate(), release = gate(), call = f.db.call.bind(f.db); let file: TransferFile | undefined;
  const mock = t.mock.method(f.db, 'call', async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input'], options?: DbCallOptions): Promise<DbCommands[K]['output']> => {
    const result = await call(command, input, options);
    if (command === 'tasks.commitUpload') { file = (result as DbCommands['tasks.commitUpload']['output']).file!; entered.resolve(); await release.promise; }
    return result;
  });
  const upload = await f.upload(client); void upload.done.catch(() => {}); let retiring: Promise<JsonObject> | undefined;
  try {
    await entered.promise; assert(file); let settled = false; retiring = f.retire(file.fileId).then(value => { settled = true; return value; });
    await until(() => f.operations.writes.stats().pending === 1); await delay(20); assert.equal(settled, false);
    const pending = await call('files.get', { fileId: file.fileId }); assert(pending.stagingTransferId);
    const path = join(f.dataDir, 'objects', file.objectId.slice(0, 2), file.objectId); assert.equal((await fs.stat(path)).nlink, 2);
    release.resolve(); const result = await retiring; assert.equal(result.state, 'RETIRED'); assert.equal(result.releasedBytes, String(f.size));
    assert.equal((await upload.done).state, 'COMPLETED'); await assert.rejects(fs.stat(path), { code: 'ENOENT' });
    assert.equal((await call('files.get', { fileId: file.fileId })).stagingTransferId, null); assert.equal((await f.usage()).usedBytes, String(f.size));
    assert.equal(await fileSha256(f.objectPath), f.digest); assert.equal(client.session.snapshot().state, 'authenticated');
    t.diagnostic('FILE_RETIREMENT_ONLINE_EVIDENCE {"scenario":"late-upload-release","drainWaited":true,"initialLinks":2,"sourceHistoryCompleted":true,"lastLinkRemoved":true,"accountingReleasedOnce":true}');
  } finally { release.resolve(); await retiring?.catch(() => {}); mock.mock.restore(); }
});

test('retirement safely clears a committed staging cleanup debt before releasing file occupancy', { timeout: 15000 }, async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect();
  await f.server.setBandwidth(client.user.userId, { uploadBps: 4194304, downloadBps: 4194304 });
  const mock = t.mock.method(ServerFiles.prototype, 'removeStaging', async () => { throw new StorageError('STORAGE_IO'); });
  try {
    const upload = await (await f.upload(client)).done; assert(upload.file);
    await until(async () => !!(await f.db.call('files.get', { fileId: upload.file!.fileId })).stagingTransferId);
    const pending = await f.db.call('files.get', { fileId: upload.file.fileId }); assert.equal(pending.stagingTransferId, upload.transferId);
    const path = join(f.dataDir, 'objects', upload.file.objectId.slice(0, 2), upload.file.objectId);
    assert.equal((await fs.stat(path)).nlink, 2); assert.equal((await f.usage()).usedBytes, String(2 * f.size));
    const result = await f.retire(upload.file.fileId); assert.equal(result.state, 'RETIRED'); assert.equal(result.releasedBytes, String(f.size));
    const completed = await f.db.call('files.get', { fileId: upload.file.fileId }); assert.equal(completed.stagingTransferId, null);
    await assert.rejects(fs.stat(join(f.dataDir, 'staging', `${upload.transferId}.part`)), { code: 'ENOENT' });
    await assert.rejects(fs.stat(path), { code: 'ENOENT' }); assert.equal((await f.usage()).usedBytes, String(f.size));
    t.diagnostic('FILE_RETIREMENT_ONLINE_EVIDENCE {"scenario":"staging-cleanup-debt","initialLinks":2,"bothExpectedLinksRemoved":true,"sourceCleanupRecorded":true,"releasedOnce":true}');
  } finally { mock.mock.restore(); }
});

test('completion audit failure after actual deletion preserves charged debt and requires maintenance', { timeout: 15000 }, async t => {
  const f = await fixture(); t.after(() => f.close()); const before = await f.usage(), sqlite = new Sqlite(join(f.dataDir, 'metadata/metadata.db')); t.after(() => sqlite.close());
  sqlite.exec("CREATE TRIGGER file_complete_audit_failure BEFORE INSERT ON audit_events WHEN NEW.event='FILE_RETIRED' BEGIN SELECT RAISE(ABORT,'controlled audit failure'); END;");
  await assert.rejects(f.retire(), { code: 'ADMIN_MAINTENANCE_REQUIRED' }); await assert.rejects(fs.stat(f.objectPath), { code: 'ENOENT' });
  assert.deepEqual(await f.usage(), before); const pending = await f.db.call('files.get', { fileId: f.seed.file!.fileId });
  assert.equal(pending.status, 'UNAVAILABLE'); assert.equal(pending.retirement!.completedAtMs, null);
  assert.equal((await f.call('health')).phase, 'MAINTENANCE');
  t.diagnostic('FILE_RETIREMENT_ONLINE_EVIDENCE {"scenario":"completion-audit-failure","objectDeleted":true,"chargedDebtPreserved":true,"maintenance":true}');
});

test('a final download transition held before IPC rechecks retirement before reaching SQLite', { timeout: 15000 }, async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect();
  await f.server.setBandwidth(client.user.userId, { uploadBps: 4194304, downloadBps: 4194304 });
  const entered = gate(), release = gate(), call = f.db.call.bind(f.db); let finalDispatched = false;
  const mock = t.mock.method(f.db, 'call', async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input'], options?: DbCallOptions): Promise<DbCommands[K]['output']> => {
    if (command === 'tasks.awaitingReceipt') {
      entered.resolve(); await release.promise;
      return call(command, input, { beforeDispatch: () => { options?.beforeDispatch?.(); finalDispatched = true; } });
    }
    return call(command, input, options);
  });
  const download = await f.downloadFrom(client); let retiring: Promise<JsonObject> | undefined;
  try {
    await entered.promise; retiring = f.retire(); await until(() => f.operations.writes.stats().pending === 1); release.resolve();
    assert.equal((await retiring).state, 'RETIRED'); await assert.rejects(download.handle.done, { code: 'FILE_RETIRED' });
    assert.equal(finalDispatched, false); assert.equal(f.stored(download.binding().transferId).state, 'FAILED');
    t.diagnostic('FILE_RETIREMENT_ONLINE_EVIDENCE {"scenario":"final-download-dispatch","finalSqlDispatched":false,"taskFailed":true,"retired":true}');
  } finally { release.resolve(); await retiring?.catch(() => {}); mock.mock.restore(); }
});

test('a failed close of uninstalled resume state blocks retirement and retains its charged source', { timeout: 20000 }, async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), download = await f.downloadFrom(client);
  await until(() => download.handle.snapshot().durableOffset > 0); await download.handle.pause(); await assert.rejects(download.handle.done, { code: 'DOWNLOAD_PAUSED' });
  const entered = gate(), release = gate(), call = f.db.call.bind(f.db), open = ServerFiles.prototype.openObjectResumeState;
  let actualClose: (() => Promise<void>) | undefined;
  const openMock = t.mock.method(ServerFiles.prototype, 'openObjectResumeState', async function (this: ServerFiles, ...args: Parameters<ServerFiles['openObjectResumeState']>) {
    const state = await open.apply(this, args); actualClose = state.file.close.bind(state.file);
    t.mock.method(state.file, 'close', async () => { throw new Error('resume close fault'); }); return state;
  });
  const callMock = t.mock.method(f.db, 'call', async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input'], options?: DbCallOptions): Promise<DbCommands[K]['output']> => {
    if (command === 'tasks.resetCommit') { entered.resolve(); await release.promise; } return call(command, input, options);
  });
  const before = await f.usage(), resumed = client.engine.resumeDownload(download.selection, download.binding(), download.options); void resumed.done.catch(() => {});
  let retiring: Promise<JsonObject> | undefined;
  try {
    await entered.promise; retiring = f.retire(); const refused = assert.rejects(retiring, { code: 'ADMIN_MAINTENANCE_REQUIRED' });
    await until(() => f.operations.writes.stats().pending === 1); release.resolve(); await refused; await assert.rejects(resumed.done);
    assert(actualClose); assert.equal((await call('files.get', { fileId: f.seed.file!.fileId })).status, 'AVAILABLE');
    assert.deepEqual(await f.usage(), before); assert.equal(await fileSha256(f.objectPath), f.digest); assert.equal((await f.call('health')).phase, 'MAINTENANCE');
    t.diagnostic('FILE_RETIREMENT_ONLINE_EVIDENCE {"scenario":"resume-close-failure","noDeletion":true,"noQuotaRelease":true,"maintenance":true}');
  } finally { release.resolve(); await retiring?.catch(() => {}); callMock.mock.restore(); openMock.mock.restore(); await actualClose?.(); }
});
