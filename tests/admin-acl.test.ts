import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import Sqlite from 'better-sqlite3';
import { MaintenanceOperations } from '../apps/server/src/admin/operations.js';
import { SecurityReceipts } from '../apps/server/src/admin/receipts.js';
import { RuntimeHealth } from '../apps/server/src/admin/health.js';
import { AdminSocket } from '../apps/server/src/admin/socket.js';
import { callAdmin } from '../apps/server/src/admin/client.js';
import type { DbCommand, DbCommands } from '../apps/server/src/db/types.js';
import type { DbCallOptions } from '../apps/server/src/db/client.js';
import type { AccessRule } from '../packages/domain/src/access.js';
import type { JsonObject, TransferFile } from '../packages/protocol/src/index.js';
import { createBandwidthFixture, fileSha256 } from './helpers/bandwidth-fixture.js';

function gate() { let resolve!: () => void; const promise = new Promise<void>(done => { resolve = done; }); return { promise, resolve }; }
async function until(probe: () => boolean | Promise<boolean>, limit = 10000) {
  const end = performance.now() + limit; while (!await probe()) { assert(performance.now() < end, 'ACL boundary deadline exceeded'); await delay(5); }
}
async function fixture() {
  const f = await createBandwidthFixture({ bytes: 1048699, rates: [65536, 65536] });
  const ledger = await SecurityReceipts.forData(f.dataDir, join(f.directory, 'security'));
  const health = new RuntimeHealth(f.db, f.dataDir, f.server), operations = new MaintenanceOperations(f.db, f.server, () => health.sample(), ledger);
  const root = await fs.mkdtemp(join(await fs.realpath('/tmp'), 'sft-acl-')), socketPath = join(root, 'admin.sock');
  const socket = new AdminSocket((request, signal) => operations.dispatch(request, signal)); await socket.start(socketPath);
  const rules = (userId = f.users[0]!.userId): AccessRule[] => [{ userId, resourceKind: 'directory', resourceId: f.root.dirId,
    actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }];
  const call = (command: string, input: JsonObject = {}) => callAdmin(socketPath, command, input, 5000);
  const replace = (rules: AccessRule[], expectedAclVersion?: number) => call('acl.replace', { userId: f.users[0]!.userId,
    rules: rules.map(rule => ({ ...rule, actions: [...rule.actions] })), ...(expectedAclVersion === undefined ? {} : { expectedAclVersion }) });
  function stored(ids: readonly string[]) {
    const db = new Sqlite(join(f.dataDir, 'metadata/metadata.db'), { readonly: true });
    try {
      const rows = db.prepare('SELECT id,state,CAST(durable_offset AS TEXT) AS durableOffset,error_json AS error FROM transfers ORDER BY id').all() as
        { id: string; state: string; durableOffset: string; error: string | null }[];
      return rows.filter(row => ids.includes(row.id));
    }
    finally { db.close(); }
  }
  async function downloadFrom(client: Awaited<ReturnType<typeof f.connect>>, file: TransferFile) {
    const destinationPath = join(f.directory, `acl-${randomUUID()}.bin`), parent = await fs.stat(f.directory, { bigint: true });
    const handle = client.engine.download(file, { destinationPath, parentIdentity: { dev: String(parent.dev), ino: String(parent.ino) } },
      { profileId: randomUUID(), serverIdentity: client.session.acquireTransferChannel().serverIdentity!, hashPool: f.hashes });
    return { handle, destinationPath };
  }
  return { ...f, ledger, operations, rules, call, replace, stored, downloadFrom,
    close: async () => { await Promise.all([socket.close(), operations.close()]); health.close(); await ledger.close(); await f.close(); await fs.rm(root, { recursive: true, force: true }); } };
}

test('queued file deny drains only two affected downloads while same-user uploads and another user continue', { timeout: 20000 }, async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), other = await f.connect(1), origin = f.ledger.checkpoint();
  const uploads = [await f.upload(client), await f.upload(client)], downloads = [f.download(client), f.download(client)];
  const peers = [await f.upload(other), f.download(other).handle], victims = downloads.map(value => value.handle), handles = [...uploads, ...victims, ...peers];
  for (const handle of handles) void handle.done.catch(() => {});
  await until(() => handles.every(handle => handle.snapshot().durableOffset > 0));
  const ids = victims.map(handle => handle.snapshot().transferId!), wait = gate(), earlier = f.operations.writes.submit({ execute: () => wait.promise });
  const rules: AccessRule[] = [...f.rules(), { userId: client.user.userId, resourceKind: 'file', resourceId: f.seed.file!.fileId,
    actions: ['READ'], effect: 'DENY', inherit: false }];
  const revoking = f.replace(rules);
  try {
    await until(() => f.operations.writes.stats().pending === 2);
    assert.equal(f.ledger.checkpoint().sequence, 0); assert.equal(client.session.snapshot().state, 'authenticated');
    await assert.rejects(client.session.listDirectory({ dirId: f.root.dirId }), { code: 'CURSOR_EXPIRED' });
    await delay(100); const fenced = f.snapshot(); await delay(100);
    for (const value of f.snapshot().traffic.filter(value => ids.includes(value.transferId))) assert.equal(value.bytes, fenced.traffic.find(old => old.transferId === value.transferId)?.bytes);
    wait.resolve(); await earlier; await revoking; await Promise.allSettled(victims.map(handle => handle.done));
    const rows = f.stored(ids); assert.equal(rows.length, 2); assert(rows.every(row => row.state === 'FAILED' && JSON.parse(row.error!).code === 'ACCESS_DENIED'));
    const after = f.snapshot(), offsets = rows.map(row => row.durableOffset); await delay(100);
    for (const value of f.snapshot().traffic.filter(value => ids.includes(value.transferId))) assert.equal(value.bytes, after.traffic.find(old => old.transferId === value.transferId)?.bytes);
    assert.deepEqual(f.stored(ids).map(row => row.durableOffset), offsets);
    for (const value of downloads) await assert.rejects(fs.stat(value.destinationPath), { code: 'ENOENT' });
    assert.equal(client.session.snapshot().state, 'authenticated'); assert.equal(other.session.snapshot().state, 'authenticated');
    assert.equal(f.server.stats().transfers!.activeTasks, 4); assert.equal((await f.call('health')).healthy, true);
    const records = f.ledger.since(origin); assert.deepEqual(records.map(value => value.phase), ['INTENT', 'APPLIED']);
    assert(records.every(value => value.change.kind === 'ACL_REPLACED')); assert.equal(f.ledger.stats().pendingIntents, 0);
    for (const handle of [...uploads, ...peers]) await handle.cancel();
    t.diagnostic(`ACL_MAINTENANCE_EVIDENCE ${JSON.stringify({ scenario: 'file-revocation-isolation', affected: 2, unaffectedSameUser: 2,
      unaffectedOtherUser: 2, synchronousQueuedFence: true, dataAfterSuccess: 0, appliedReceiptSynced: true, originalSessionPreserved: true, durableOffsets: offsets })}`);
  } finally { wait.resolve(); await earlier; await revoking.catch(() => {}); }
});

test('directory removal stops its upload and download but preserves both directions in another authorized directory', { timeout: 20000 }, async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), userId = client.user.userId;
  const allowed = await f.server.createDirectory({ parentId: null, name: '继续授权' });
  const allowedRule: AccessRule = { userId, resourceKind: 'directory', resourceId: allowed.dirId, actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true };
  await f.replace([...f.rules(), allowedRule]); await f.server.setBandwidth(userId, { uploadBps: 4 * 1024 ** 2, downloadBps: 4 * 1024 ** 2 });
  const seed = client.engine.upload(await f.openSource(), allowed.dirId, '继续读取.bin', { hashPool: f.hashes });
  const published = await seed.done; assert(published.file); await until(() => f.server.stats().transfers!.activeTasks === 0);
  await f.server.setBandwidth(userId, { uploadBps: 65536, downloadBps: 65536 });
  const deniedUpload = await f.upload(client), deniedDownload = f.download(client), keptDownload = await f.downloadFrom(client, published.file);
  const keptUpload = client.engine.upload(await f.openSource(), allowed.dirId, '继续写入.bin', { hashPool: f.hashes });
  const victims = [deniedUpload, deniedDownload.handle], kept = [keptUpload, keptDownload.handle];
  for (const handle of [...victims, ...kept]) void handle.done.catch(() => {});
  await until(() => [...victims, ...kept].every(handle => handle.snapshot().durableOffset > 0));
  await f.replace([allowedRule]); const ids = victims.map(handle => handle.snapshot().transferId!), after = f.snapshot();
  await Promise.allSettled(victims.map(handle => handle.done)); await delay(100);
  assert(f.stored(ids).every(row => row.state === 'FAILED' && JSON.parse(row.error!).code === 'ACCESS_DENIED'));
  for (const value of f.snapshot().traffic.filter(value => ids.includes(value.transferId))) assert.equal(value.bytes, after.traffic.find(old => old.transferId === value.transferId)?.bytes);
  assert.equal(client.session.snapshot().state, 'authenticated'); assert.equal(f.server.stats().transfers!.activeTasks, 2);
  assert(kept.every(handle => handle.snapshot().phase === 'TRANSFERRING'));
  for (const handle of kept) await handle.cancel();
  t.diagnostic('ACL_MAINTENANCE_EVIDENCE {"scenario":"directory-revocation-isolation","affected":2,"unaffectedSameUser":2,"directions":2,"dataAfterSuccess":0,"originalSessionPreserved":true}');
});

test('LIST result held after the real SQL read cannot publish old actions across a complete ACL change', async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), entered = gate(), release = gate(), call = f.db.call.bind(f.db);
  const mock = t.mock.method(f.db, 'call', async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    const result = await call(command, input); if (command === 'catalog.list') { entered.resolve(); await release.promise; } return result;
  });
  const listing = client.session.listDirectory({ dirId: f.root.dirId }); void listing.catch(() => {});
  try {
    await entered.promise; await f.replace(f.rules().map(rule => ({ ...rule, actions: ['LIST', 'READ'] })));
    release.resolve(); await assert.rejects(listing, { code: 'CURSOR_EXPIRED' }); assert.equal(client.session.snapshot().state, 'authenticated');
  } finally { release.resolve(); mock.mock.restore(); }
});

test('a held authentication-root reply is refused after ACL tightening while an existing authorized session remains', async t => {
  const f = await fixture(); t.after(() => f.close()); const existing = await f.connect(), entered = gate(), release = gate(), call = f.db.call.bind(f.db);
  const mock = t.mock.method(f.db, 'call', async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    const result = await call(command, input); if (command === 'catalog.roots') { entered.resolve(); await release.promise; } return result;
  });
  const login = f.connect(); void login.catch(() => {});
  try {
    await entered.promise; await f.replace([]); release.resolve(); await assert.rejects(login, { code: 'SERVICE_MAINTENANCE' });
    assert.equal(existing.session.snapshot().state, 'authenticated');
  } finally { release.resolve(); mock.mock.restore(); }
});

test('upload BEGIN admitted before a queued ACL fence cannot install or emit DATA when its real SQL reply arrives late', async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), entered = gate(), release = gate(), changed = gate(), call = f.db.call.bind(f.db);
  const mock = t.mock.method(f.db, 'call', async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    try { const result = await call(command, input); if (command === 'tasks.beginUpload') { entered.resolve(); await release.promise; } return result; }
    finally { if (command === 'acl.replace') changed.resolve(); }
  });
  const handle = await f.upload(client); void handle.done.catch(() => {}); let revoking: Promise<unknown> | undefined;
  try {
    await entered.promise; let settled = false; revoking = f.replace([]).then(value => { settled = true; return value; });
    await changed.promise; assert.equal(settled, false); release.resolve(); await revoking; await assert.rejects(handle.done);
    assert.equal(f.snapshot().traffic.filter(value => value.userId === client.user.userId).reduce((n, value) => n + value.bytes, 0), 0);
    assert.equal(f.server.stats().transfers!.activeTasks, 0); assert.equal(f.ledger.stats().pendingIntents, 0);
    t.diagnostic('ACL_MAINTENANCE_EVIDENCE {"scenario":"late-begin","dataBytes":0,"drainWaited":true,"activeFinally":0}');
  } finally { release.resolve(); await revoking?.catch(() => {}); mock.mock.restore(); }
});

for (const boundary of ['before-commit', 'after-commit', 'audit-failure'] as const) {
  test(`ACL publication ${boundary} preserves transaction ordering and joins actual local work`, { timeout: 20000 }, async t => {
    const f = await fixture(); t.after(() => f.close()); const client = await f.connect();
    await f.server.setBandwidth(client.user.userId, { uploadBps: 4 * 1024 ** 2, downloadBps: 4 * 1024 ** 2 });
    const entered = gate(), release = gate(), changed = gate(), call = f.db.call.bind(f.db);
    const mock = t.mock.method(f.db, 'call', async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input'], options?: DbCallOptions): Promise<DbCommands[K]['output']> => {
      if (command === 'tasks.commitUpload' && boundary !== 'after-commit') { entered.resolve(); await release.promise; }
      try { const result = await call(command, input, options); if (command === 'tasks.commitUpload' && boundary === 'after-commit') { entered.resolve(); await release.promise; } return result; }
      finally { if (command === 'acl.replace') changed.resolve(); }
    });
    const handle = await f.upload(client), clientOutcome = handle.done.then(task => task.state, () => 'FAILED'); let sqlite: Sqlite.Database | undefined;
    let revoking: Promise<unknown> | undefined;
    try {
      await entered.promise;
      if (boundary === 'audit-failure') { sqlite = new Sqlite(join(f.dataDir, 'metadata/metadata.db'));
        sqlite.exec("CREATE TRIGGER acl_audit_failure BEFORE INSERT ON audit_events WHEN NEW.event='ACL_REPLACED' BEGIN SELECT RAISE(ABORT,'controlled ACL audit failure'); END;"); }
      let settled = false;
      revoking = f.replace([]).then(value => { settled = true; return { value }; }, error => { settled = true; return { code: (error as { code: string }).code }; });
      await changed.promise; assert.equal(settled, false); release.resolve(); const outcome = await revoking as { code?: string };
      await clientOutcome;
      const task = await call('tasks.get', { userId: client.user.userId, expectedAuthVersion: 1, transferId: handle.snapshot().transferId! });
      assert.equal(task.state, boundary === 'after-commit' ? 'COMPLETED' : 'FAILED');
      if (task.direction === 'upload' && task.file) {
        assert.equal(await fileSha256(join(f.dataDir, 'objects', task.file.objectId.slice(0, 2), task.file.objectId)), f.digest);
      } else assert.equal(task.error?.code, 'ACCESS_DENIED');
      assert.equal(f.server.stats().transfers!.activeTasks, 0);
      if (boundary === 'audit-failure') { assert.equal(outcome.code, 'ADMIN_MAINTENANCE_REQUIRED'); assert.equal(f.ledger.stats().pendingIntents, 1);
        assert.equal((await f.call('health')).phase, 'MAINTENANCE'); assert.equal(f.server.auth.principal(client.connectionId), null); }
      else { assert.equal(outcome.code, undefined); assert.equal(f.ledger.stats().pendingIntents, 0); assert.equal(client.session.snapshot().state, 'authenticated'); }
      t.diagnostic(`ACL_MAINTENANCE_EVIDENCE ${JSON.stringify({ scenario: `publication-${boundary}`, state: task.state, drainWaited: true,
        pendingIntents: f.ledger.stats().pendingIntents, maintenance: f.server.auth.stats().maintenance, activeFinally: 0 })}`);
    } finally { release.resolve(); await revoking?.catch(() => {}); sqlite?.close(); mock.mock.restore(); }
  });
}

test('ACL tightening drains a real persisted resume preparation without installing a new lease', { timeout: 20000 }, async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), first = await f.upload(client);
  await until(() => first.snapshot().durableOffset > 0); await first.pause(); const paused = await first.done; assert.equal(paused.state, 'PAUSED');
  const entered = gate(), release = gate(), changed = gate(), call = f.db.call.bind(f.db);
  const mock = t.mock.method(f.db, 'call', async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    try { const result = await call(command, input); if (command === 'tasks.resumePrepare') { entered.resolve(); await release.promise; } return result; }
    finally { if (command === 'acl.replace') changed.resolve(); }
  });
  const before = f.snapshot(), handle = client.engine.resumeUpload(await f.openSource(), { userId: client.user.userId,
    serverIdentity: client.session.acquireTransferChannel().serverIdentity!, task: paused }, { hashPool: f.hashes });
  void handle.done.catch(() => {}); let revoking: Promise<unknown> | undefined;
  try {
    await entered.promise; let settled = false; revoking = f.replace([]).then(value => { settled = true; return value; });
    await changed.promise; assert.equal(settled, false); release.resolve(); await revoking; await assert.rejects(handle.done);
    const task = await call('tasks.get', { userId: client.user.userId, expectedAuthVersion: 1, transferId: paused.transferId });
    assert.equal(task.state, 'FAILED'); assert.equal(task.error?.code, 'ACCESS_DENIED');
    const sqlite = new Sqlite(join(f.dataDir, 'metadata/metadata.db'), { readonly: true });
    try { assert.equal((sqlite.prepare('SELECT COUNT(*) AS n FROM transfer_reset_intents WHERE transfer_id=?').get(paused.transferId) as { n: number }).n, 0); }
    finally { sqlite.close(); }
    assert.equal(f.snapshot().traffic.find(value => value.transferId === paused.transferId)?.bytes, before.traffic.find(value => value.transferId === paused.transferId)?.bytes);
    assert.equal(f.server.stats().transfers!.activeTasks, 0);
    t.diagnostic('ACL_MAINTENANCE_EVIDENCE {"scenario":"resume-preparation","drainWaited":true,"resetIntentFinally":null,"resumedDataBytes":0,"activeFinally":0}');
  } finally { release.resolve(); await revoking?.catch(() => {}); mock.mock.restore(); }
});

test('invalid ACL schemas are rejected before any barrier, intent or session change', async t => {
  const f = await fixture(); t.after(() => f.close()); const client = await f.connect(), userId = client.user.userId;
  for (const value of [null, [{ ...f.rules()[0], userId: randomUUID() }], [{ ...f.rules()[0], actions: ['EXEC'] }], [{ ...f.rules()[0], path: '/' }]]) {
    await assert.rejects(f.call('acl.replace', { userId, rules: value as JsonObject['rules'] }), { code: 'ADMIN_BAD_INPUT' });
  }
  assert.equal(f.operations.writes.stats().pending, 0); assert.equal(f.ledger.checkpoint().sequence, 0);
  assert.equal(client.session.snapshot().state, 'authenticated');
});
