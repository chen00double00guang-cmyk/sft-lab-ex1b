import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { after, before, test } from 'node:test';
import { chmod, mkdir, mkdtemp, readdir, rm, stat } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import Database from 'better-sqlite3';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import type { CatalogActor, PasswordCredential, TaskActor, TaskRecoveryPage } from '../apps/server/src/db/types.js';
import type { AccessRule } from '../packages/domain/src/access.js';
import { createErrorMetadata, createSuccessMetadata } from '../packages/protocol/src/messages.js';
import { EMPTY_SHA256, validateG2Response, type TaskSnapshot } from '../packages/protocol/src/transfer-messages.js';
import { FrameFlag, MessageType } from '../packages/protocol/src/constants.js';
import { encodeStrictJson } from '../packages/protocol/src/strict-json.js';

let root: string, workerUrl: URL;
const clients = new Set<DatabaseClient>();
const secret = (): PasswordCredential => ({ algorithm: 'scrypt-v1', salt: randomBytes(16), hash: randomBytes(32) });
const failed = createErrorMetadata({ code: 'CONNECTION_LOST', message: '连接已中断，请重新传输。', retryable: false });
before(async () => {
  await mkdir('.runtime', { recursive: true, mode: 0o700 }); root = await mkdtemp(resolve('.runtime/tasks-test-'));
  const worker = join(root, 'database-worker.mjs');
  await build({ entryPoints: ['apps/server/src/db/worker.ts'], outfile: worker, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(worker);
});
after(async () => { await Promise.all([...clients].map(client => client.terminate())); await rm(root, { recursive: true, force: true }); });
function filename(name: string): string { return join(root, name, 'metadata.db'); }
function clientFor(name: string): DatabaseClient { const client = new DatabaseClient(filename(name), { workerUrl }); clients.add(client); return client; }
function rule(actor: CatalogActor, dirId: string): AccessRule { return { userId: actor.userId, resourceKind: 'directory', resourceId: dirId, actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }; }
async function fixture(name: string, quotaBytes?: number): Promise<{ client: DatabaseClient; actor: TaskActor; dirId: string }> {
  const client = clientFor(name);
  const user = await client.call('users.create', { username: 'alice', credential: secret(), ...(quotaBytes === undefined ? {} : { quotaBytes }) });
  const dir = await client.call('directories.create', { parentId: null, name: 'files' });
  const actor = { userId: user.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
  await client.call('acl.replace', { userId: actor.userId, rules: [rule(actor, dir.dirId)] });
  return { client, actor, dirId: dir.dirId };
}
function upload(actor: TaskActor, dirId: string, name: string, size = '10') {
  return { ...actor, dirId, name, size, sha256: size === '0' ? EMPTY_SHA256 : 'a'.repeat(64), clientOperationId: randomUUID() };
}
function validateSnapshot(task: TaskSnapshot): void {
  const metadata = { ...createSuccessMetadata(), task };
  validateG2Response({ header: { type: MessageType.TASK_STATUS, flags: FrameFlag.RESPONSE, requestId: 1n,
    transferId: Buffer.from(task.transferId.replaceAll('-', ''), 'hex'), offset: 0n, metadataLength: encodeStrictJson(metadata).byteLength, payloadLength: 0 },
    metadata, payload: new Uint8Array() }, 'server');
}
async function start(client: DatabaseClient, actor: TaskActor, transferId: string) {
  const ready = await client.call('tasks.ready', { ...actor, transferId });
  const lease = { ...actor, transferId, leaseEpoch: ready.lease.leaseEpoch };
  await client.call('tasks.start', lease); return lease;
}
function fileFixture(name: string, owner: string, dirId: string, size = '10'): string {
  const db = new Database(filename(name)), id = randomUUID();
  try {
    db.prepare('INSERT INTO files VALUES(?,?,?,?,?,?,?,?,?,?,?)').run(id, dirId, 'existing.bin', 'existing.bin', randomUUID(), '1', size,
      size === '0' ? EMPTY_SHA256 : 'b'.repeat(64), owner, Date.now(), 'AVAILABLE');
    return id;
  } finally { db.close(); }
}

async function prepareUpload(client: DatabaseClient, actor: TaskActor, dirId: string, name: string, size = '10') {
  const input = upload(actor, dirId, name, size);
  const begun = await client.call('tasks.beginUpload', input);
  const lease = await start(client, actor, begun.task.transferId);
  await client.call('tasks.verifying', lease);
  await client.call('tasks.checkpoint', { ...lease, durableOffset: size, durablePrefixSha256: input.sha256 });
  const evidence = { verifiedSize: size, verifiedSha256: input.sha256 };
  const prepared = await client.call('tasks.committing', { ...lease, ...evidence });
  return { ...prepared, lease, evidence, commit: { ...lease, ...evidence, objectId: prepared.intent.objectId } };
}

async function prepareDownload(client: DatabaseClient, actor: TaskActor, fileId: string) {
  const begun = await client.call('tasks.beginDownload', { ...actor, fileId, clientOperationId: randomUUID() });
  const lease = await start(client, actor, begun.task.transferId);
  const awaiting = await client.call('tasks.awaitingReceipt', lease);
  assert.equal(awaiting.direction, 'download');
  if (awaiting.direction !== 'download') throw new Error('Invalid fixture direction');
  const { objectId, version, size, sha256 } = awaiting.file;
  return { task: awaiting, lease, receipt: { receiptId: randomUUID(), objectId, version, size, sha256 },
    actor: { userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion, transferId: awaiting.transferId } };
}

test('upload BEGIN is persistent, canonical and idempotent; it reserves once and only ready grants a lease', async () => {
  const { client, actor, dirId } = await fixture('begin');
  const input = upload(actor, dirId, 'e\u0301.txt');
  const first = await client.call('tasks.beginUpload', input);
  assert(first.created); assert.equal(first.task.state, 'PREPARING'); assert.equal(first.task.name, 'é.txt'); assert.equal(first.task.leaseEpoch, '0'); assert.equal(first.lease, null);
  validateSnapshot(first.task);
  assert.deepEqual(await client.call('tasks.beginUpload', { ...input, name: 'é.txt' }), { ...first, created: false });
  const prepared = await client.call('tasks.ready', { ...actor, transferId: first.task.transferId });
  assert.equal(prepared.task.state, 'READY'); assert.equal(prepared.lease.leaseEpoch, '1');
  assert.deepEqual(await client.call('tasks.ready', { ...actor, transferId: first.task.transferId }), prepared);
  const repeat = await client.call('tasks.beginUpload', input); assert.deepEqual(repeat.lease, prepared.lease); assert.equal(repeat.created, false);
  assert.equal((await client.call('tasks.beginUpload', { ...input, connectionId: randomUUID() })).lease, null);
  assert.equal((await client.call('tasks.usage', { userId: actor.userId })).reservedBytes, '10');
  await assert.rejects(client.call('tasks.beginUpload', { ...input, size: '11' }), { code: 'IDEMPOTENCY_CONFLICT' });
  await assert.rejects(client.call('tasks.beginDownload', { ...actor, clientOperationId: input.clientOperationId, fileId: randomUUID() }), { code: 'IDEMPOTENCY_CONFLICT' });
  await client.close();
  const restarted = clientFor('begin');
  assert.equal((await restarted.call('tasks.get', { userId: actor.userId, expectedAuthVersion: 1, transferId: first.task.transferId })).state, 'READY');
  assert.equal((await restarted.call('tasks.beginUpload', input)).created, false);
  await restarted.close();
});

test('name reservations exclude competing uploads and directory creation, with cancellation freeing only the logical name', async () => {
  const { client, actor, dirId } = await fixture('name-reservation');
  const first = await client.call('tasks.beginUpload', upload(actor, dirId, 'reserved'));
  await assert.rejects(client.call('tasks.beginUpload', upload(actor, dirId, 'reserved')), { code: 'NAME_CONFLICT' });
  await assert.rejects(client.call('directories.create', { parentId: dirId, name: 'reserved' }), { code: 'DB_CONFLICT' });
  await client.call('directories.create', { parentId: dirId, name: 'directory' });
  await assert.rejects(client.call('tasks.beginUpload', upload(actor, dirId, 'directory')), { code: 'NAME_CONFLICT' });
  fileFixture('name-reservation', actor.userId, dirId);
  await assert.rejects(client.call('tasks.beginUpload', upload(actor, dirId, 'existing.bin')), { code: 'NAME_CONFLICT' });
  const cancelled = await client.call('tasks.cancel', { ...actor, transferId: first.task.transferId });
  assert.equal(cancelled.state, 'CANCELLED'); validateSnapshot(cancelled);
  assert.equal((await client.call('tasks.usage', { userId: actor.userId })).serviceCleanupBytes, '10');
  await client.call('directories.create', { parentId: dirId, name: 'reserved' });
  await client.close();
});

test('checkpoint requires current connection, epoch and state and persists only monotonically confirmed offsets', async () => {
  const { client, actor, dirId } = await fixture('checkpoint');
  const begun = await client.call('tasks.beginUpload', upload(actor, dirId, 'data'));
  await assert.rejects(client.call('tasks.ready', { ...actor, connectionId: randomUUID(), transferId: begun.task.transferId }), { code: 'STALE_LEASE' });
  const ready = await client.call('tasks.ready', { ...actor, transferId: begun.task.transferId });
  const lease = { ...actor, transferId: begun.task.transferId, leaseEpoch: ready.lease.leaseEpoch };
  const check = { ...lease, durableOffset: '5', durablePrefixSha256: 'c'.repeat(64) };
  await assert.rejects(client.call('tasks.checkpoint', check), { code: 'BAD_STATE' });
  await client.call('tasks.start', lease);
  await assert.rejects(client.call('tasks.checkpoint', { ...check, connectionId: randomUUID() }), { code: 'STALE_LEASE' });
  await assert.rejects(client.call('tasks.checkpoint', { ...check, leaseEpoch: '2' }), { code: 'STALE_LEASE' });
  const durable = await client.call('tasks.checkpoint', check); validateSnapshot(durable); assert.equal(durable.durableOffset, '5');
  assert.deepEqual(await client.call('tasks.checkpoint', check), durable);
  await assert.rejects(client.call('tasks.checkpoint', { ...check, durableOffset: '4' }), { code: 'OFFSET_MISMATCH' });
  await assert.rejects(client.call('tasks.checkpoint', { ...check, durableOffset: '11' }), { code: 'OFFSET_MISMATCH' });
  await assert.rejects(client.call('tasks.checkpoint', { ...check, durablePrefixSha256: 'd'.repeat(64) }), { code: 'HASH_MISMATCH' });
  const usage = await client.call('tasks.usage', { userId: actor.userId });
  assert.equal(usage.serviceReservedBytes, '10'); assert.equal(usage.serviceRemainingBytes, '5');
  await client.close();
  const restarted = clientFor('checkpoint');
  assert.deepEqual(await restarted.call('tasks.get', { userId: actor.userId, expectedAuthVersion: 1, transferId: begun.task.transferId }), durable);
  await restarted.close();
});

test('cancellation, failure and cleanup are idempotent and cannot revive a terminal task or release storage early', async () => {
  const { client, actor, dirId } = await fixture('terminate');
  const input = upload(actor, dirId, 'data'), begun = await client.call('tasks.beginUpload', input);
  const lease = await start(client, actor, begun.task.transferId);
  await assert.rejects(client.call('tasks.cleanupComplete', { transferId: begun.task.transferId }), { code: 'BAD_STATE' });
  await assert.rejects(client.call('tasks.cancel', { ...actor, transferId: begun.task.transferId }), { code: 'STALE_LEASE' });
  await assert.rejects(client.call('tasks.cancel', { ...lease, connectionId: randomUUID() }), { code: 'STALE_LEASE' });
  const end = await client.call('tasks.cancel', lease); validateSnapshot(end);
  assert.equal(end.state, 'CANCELLED'); assert.equal(end.expiresAtMs! - end.updatedAtMs, 7 * 86_400_000);
  assert.deepEqual(await client.call('tasks.cancel', { ...actor, transferId: begun.task.transferId, connectionId: randomUUID() }), end);
  const usage = await client.call('tasks.usage', { userId: actor.userId });
  assert.equal(usage.reservedBytes, '0'); assert.equal(usage.serviceReservedBytes, '0'); assert.equal(usage.serviceCleanupBytes, '10');
  assert.deepEqual(await client.call('tasks.cleanupComplete', { transferId: begun.task.transferId }), { releasedBytes: '10' });
  assert.deepEqual(await client.call('tasks.cleanupComplete', { transferId: begun.task.transferId }), { releasedBytes: '0' });
  assert.equal((await client.call('tasks.beginUpload', input)).task.state, 'CANCELLED');
  await assert.rejects(client.call('tasks.start', lease), { code: 'STALE_LEASE' });
  const replacement = await client.call('tasks.beginUpload', upload(actor, dirId, 'data'));
  const fail = { transferId: replacement.task.transferId, connectionId: actor.connectionId, leaseEpoch: '0', state: 'FAILED' as const, error: failed };
  await assert.rejects(client.call('tasks.terminate', { ...fail, connectionId: randomUUID() }), { code: 'STALE_LEASE' });
  const failedTask = await client.call('tasks.terminate', fail);
  assert.equal(failedTask.state, 'FAILED'); assert.deepEqual(await client.call('tasks.terminate', fail), failedTask);
  await client.close();
});

test('downloads freeze the authorized file version, reserve no upload quota, and hide cross-user task IDs', async () => {
  const { client, actor, dirId } = await fixture('download');
  const fileId = fileFixture('download', actor.userId, dirId);
  const input = { ...actor, clientOperationId: randomUUID(), fileId };
  const result = await client.call('tasks.beginDownload', input); validateSnapshot(result.task);
  assert.equal(result.task.direction, 'download'); if (result.task.direction === 'download') assert.equal(result.task.file.fileId, fileId);
  assert.equal((await client.call('tasks.usage', { userId: actor.userId })).reservedBytes, '0');
  const bob = await client.call('users.create', { username: 'bob', credential: secret() });
  const other = { userId: bob.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
  for (const transferId of [result.task.transferId, randomUUID()]) {
    await assert.rejects(client.call('tasks.get', { userId: other.userId, expectedAuthVersion: 1, transferId }), { code: 'RESOURCE_NOT_FOUND' });
    await assert.rejects(client.call('tasks.cancel', { ...other, transferId }), { code: 'RESOURCE_NOT_FOUND' });
  }
  assert.deepEqual((await client.call('tasks.list', { userId: other.userId, expectedAuthVersion: 1 })).tasks, []);
  await assert.rejects(client.call('tasks.beginDownload', { ...other, fileId, clientOperationId: randomUUID() }), { code: 'RESOURCE_NOT_FOUND' });
  const lease = await start(client, actor, result.task.transferId);
  const ended = await client.call('tasks.cancel', lease); validateSnapshot(ended);
  assert.equal((await client.call('tasks.usage', { userId: actor.userId })).serviceCleanupBytes, '0');
  await client.close();
});

test('account and ACL revocation terminate affected tasks in the same transaction and preserve unrelated grants', async () => {
  const { client, actor, dirId } = await fixture('revoke');
  const other = await client.call('directories.create', { parentId: null, name: 'other' });
  await client.call('acl.replace', { userId: actor.userId, rules: [rule(actor, dirId), rule(actor, other.dirId)] });
  const first = await client.call('tasks.beginUpload', upload(actor, dirId, 'first'));
  const second = await client.call('tasks.beginUpload', upload(actor, other.dirId, 'second'));
  await client.call('acl.replace', { userId: actor.userId, rules: [rule(actor, other.dirId)] });
  assert.equal((await client.call('tasks.get', { userId: actor.userId, expectedAuthVersion: 1, transferId: first.task.transferId })).state, 'FAILED');
  assert.equal((await client.call('tasks.get', { userId: actor.userId, expectedAuthVersion: 1, transferId: second.task.transferId })).state, 'PREPARING');
  await client.call('users.setPassword', { userId: actor.userId, credential: secret() });
  await assert.rejects(client.call('tasks.get', { userId: actor.userId, expectedAuthVersion: 1, transferId: second.task.transferId }), { code: 'AUTH_REQUIRED' });
  assert.equal((await client.call('tasks.get', { userId: actor.userId, expectedAuthVersion: 2, transferId: second.task.transferId })).state, 'FAILED');
  await client.close();
});

test('audit failure rolls back task reservation, checkpoint-independent terminal changes and security mutation together', async () => {
  const { client, actor, dirId } = await fixture('audit');
  const db = new Database(filename('audit'));
  db.exec("CREATE TRIGGER fail_task_create BEFORE INSERT ON audit_events WHEN NEW.event='TASK_CREATED' BEGIN SELECT RAISE(ABORT,'injected'); END");
  const input = upload(actor, dirId, 'reserved');
  await assert.rejects(client.call('tasks.beginUpload', input), { code: 'AUDIT_WRITE_FAILED' });
  assert.equal((await client.call('tasks.usage', { userId: actor.userId })).reservedBytes, '0');
  assert.equal((db.prepare('SELECT COUNT(*) AS n FROM name_reservations').get() as { n: number }).n, 0);
  db.exec('DROP TRIGGER fail_task_create');
  assert.equal((await client.call('maintenance.auditStatus', {})).blocked, true);
  await client.call('maintenance.auditRecover', {});
  const begun = await client.call('tasks.beginUpload', input);
  db.exec("CREATE TRIGGER fail_task_end BEFORE INSERT ON audit_events WHEN NEW.event='TASK_TERMINATED' BEGIN SELECT RAISE(ABORT,'injected'); END");
  await assert.rejects(client.call('users.setEnabled', { userId: actor.userId, enabled: false }), { code: 'AUDIT_WRITE_FAILED' });
  assert.equal((await client.call('users.get', { userId: actor.userId }))?.enabled, true);
  assert.equal((await client.call('tasks.get', { userId: actor.userId, expectedAuthVersion: 1, transferId: begun.task.transferId })).state, 'PREPARING');
  await assert.rejects(client.call('acl.replace', { userId: actor.userId, rules: [] }), { code: 'AUDIT_WRITE_FAILED' });
  assert.equal((await client.call('catalog.roots', { userId: actor.userId, expectedAuthVersion: 1 })).roots.length, 1);
  db.close(); await client.close();
});

test('user quota includes complete files and held uploads, while failed storage remains charged until cleanup', async () => {
  const { client, actor, dirId } = await fixture('quota', 20);
  fileFixture('quota', actor.userId, dirId, '10');
  const begun = await client.call('tasks.beginUpload', upload(actor, dirId, 'new', '10'));
  await assert.rejects(client.call('tasks.beginUpload', upload(actor, dirId, 'too-much', '1')), { code: 'QUOTA_EXCEEDED' });
  const usage = await client.call('tasks.usage', { userId: actor.userId }); assert.equal(usage.usedBytes, '10'); assert.equal(usage.reservedBytes, '10');
  await client.call('tasks.cancel', { ...actor, transferId: begun.task.transferId });
  await client.call('tasks.beginUpload', upload(actor, dirId, 'replacement', '10'));
  const after = await client.call('tasks.usage', { userId: actor.userId });
  assert.equal(after.serviceCommittedBytes, '10'); assert.equal(after.serviceReservedBytes, '10'); assert.equal(after.serviceCleanupBytes, '10');
  await client.close();
});

test('active task admission enforces four per user and 32 globally; replay does not use another slot', async () => {
  const { client, actor, dirId } = await fixture('active-limit');
  let first: ReturnType<typeof upload> | undefined;
  for (let account = 0; account < 8; account++) {
    let current = actor;
    if (account > 0) {
      const user = await client.call('users.create', { username: `user-${account}`, credential: secret() });
      current = { userId: user.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
      await client.call('acl.replace', { userId: current.userId, rules: [rule(current, dirId)] });
    }
    for (let task = 0; task < 4; task++) {
      const input = upload(current, dirId, `file-${account}-${task}`, '0'); first ??= input;
      await client.call('tasks.beginUpload', input);
    }
    await assert.rejects(client.call('tasks.beginUpload', upload(current, dirId, `extra-${account}`, '0')), { code: 'TASK_LIMIT' });
  }
  assert.equal((await client.call('tasks.beginUpload', first!)).created, false);
  const extra = await client.call('users.create', { username: 'extra', credential: secret() });
  const extraActor = { userId: extra.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
  await client.call('acl.replace', { userId: extra.userId, rules: [rule(extraActor, dirId)] });
  await assert.rejects(client.call('tasks.beginUpload', upload(extraActor, dirId, 'global-extra', '0')), { code: 'TASK_LIMIT' });
  await client.close();
});

test('unfinished task admission enforces 20 per user and 200 globally including zero-byte cleanup debt', async () => {
  const { client, actor, dirId } = await fixture('unfinished-limit');
  const db = new Database(filename('unfinished-limit'));
  const detach = db.prepare("UPDATE transfers SET state='INTERRUPTED',connection_id=NULL WHERE id=?");
  let first: { input: ReturnType<typeof upload>; id: string } | undefined;
  try {
    for (let account = 0; account < 10; account++) {
      let current = actor;
      if (account > 0) {
        const user = await client.call('users.create', { username: `user-${account}`, credential: secret() });
        current = { userId: user.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
        await client.call('acl.replace', { userId: current.userId, rules: [rule(current, dirId)] });
      }
      for (let task = 0; task < 20; task++) {
        const input = upload(current, dirId, `file-${account}-${task}`, '0');
        const begun = await client.call('tasks.beginUpload', input);
        first ??= { input, id: begun.task.transferId };
        // A persisted interrupted fixture exercises admission without introducing a P1 resume API.
        detach.run(begun.task.transferId);
      }
      await assert.rejects(client.call('tasks.beginUpload', upload(current, dirId, `extra-${account}`, '0')), { code: 'TASK_LIMIT' });
    }
    assert.equal((await client.call('tasks.beginUpload', first!.input)).created, false);
    const extra = await client.call('users.create', { username: 'extra', credential: secret() });
    const extraActor = { userId: extra.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
    await client.call('acl.replace', { userId: extra.userId, rules: [rule(extraActor, dirId)] });
    const attempt = upload(extraActor, dirId, 'global-extra', '0');
    await assert.rejects(client.call('tasks.beginUpload', attempt), { code: 'TASK_LIMIT' });
    await client.call('tasks.cancel', { ...actor, transferId: first!.id });
    assert.equal((await client.call('tasks.usage', { userId: actor.userId })).serviceCleanupBytes, '0');
    await assert.rejects(client.call('tasks.beginUpload', attempt), { code: 'TASK_LIMIT' });
    await assert.rejects(client.call('tasks.beginUpload', upload(actor, dirId, 'user-extra', '0')), { code: 'TASK_LIMIT' });
    await client.call('tasks.cleanupComplete', { transferId: first!.id });
    assert((await client.call('tasks.beginUpload', attempt)).created);
  } finally { db.close(); await client.close(); }
});

test('P0 restart recovery preserves leases for checked termination and pages cleanup until confirmed', async () => {
  const { client, actor, dirId } = await fixture('recovery');
  const ready = await client.call('tasks.beginUpload', upload(actor, dirId, 'ready'));
  await client.call('tasks.ready', { ...actor, transferId: ready.task.transferId });
  const transferring = await client.call('tasks.beginUpload', upload(actor, dirId, 'transferring'));
  const lease = await start(client, actor, transferring.task.transferId);
  await client.call('tasks.checkpoint', { ...lease, durableOffset: '5', durablePrefixSha256: 'c'.repeat(64) });
  const download = await client.call('tasks.beginDownload', { ...actor, clientOperationId: randomUUID(),
    fileId: fileFixture('recovery', actor.userId, dirId) });
  const before = await client.call('tasks.recovery', { limit: 1 }); assert(before.nextCursor);
  await client.close();
  const restarted = clientFor('recovery');
  await assert.rejects(restarted.call('tasks.recovery', { cursor: before.nextCursor }), { code: 'CURSOR_INVALID' });
  const recovered = new Set<string>(); let cursor: string | undefined;
  do {
    const page: TaskRecoveryPage = await restarted.call('tasks.recovery', { limit: 1, ...(cursor ? { cursor } : {}) });
    for (const record of page.tasks) {
      assert.equal(record.connectionId, actor.connectionId); assert.equal(record.cleanupPending, false);
      assert(['PREPARING', 'READY', 'TRANSFERRING'].includes(record.task.state));
      if (record.task.transferId === transferring.task.transferId) assert.equal(record.task.durableOffset, '5');
      const ended = await restarted.call('tasks.terminate', { transferId: record.task.transferId, connectionId: record.connectionId!,
        leaseEpoch: record.task.leaseEpoch, state: 'FAILED', error: failed });
      validateSnapshot(ended); assert.equal(ended.state, 'FAILED'); assert.equal(ended.leaseEpoch, record.task.leaseEpoch);
      assert(!recovered.has(ended.transferId)); recovered.add(ended.transferId);
    }
    cursor = page.nextCursor ?? undefined;
  } while (cursor);
  assert.deepEqual(recovered, new Set([ready.task.transferId, transferring.task.transferId, download.task.transferId]));
  assert.equal((await restarted.call('tasks.usage', { userId: actor.userId })).serviceCleanupBytes, '20');
  await restarted.call('directories.create', { parentId: dirId, name: 'ready' });
  const cleaned = new Set<string>(); cursor = undefined;
  do {
    const page: TaskRecoveryPage = await restarted.call('tasks.recovery', { limit: 1, ...(cursor ? { cursor } : {}) });
    for (const record of page.tasks) {
      assert.equal(record.cleanupPending, true); assert.equal(record.connectionId, null);
      assert.equal(record.task.state, 'FAILED'); assert(!cleaned.has(record.task.transferId));
      cleaned.add(record.task.transferId);
      await restarted.call('tasks.cleanupComplete', { transferId: record.task.transferId });
    }
    cursor = page.nextCursor ?? undefined;
  } while (cursor);
  assert.deepEqual(cleaned, new Set([ready.task.transferId, transferring.task.transferId]));
  assert.deepEqual(await restarted.call('tasks.recovery', {}), { tasks: [], nextCursor: null });
  assert.equal((await restarted.call('tasks.usage', { userId: actor.userId })).serviceCleanupBytes, '0');
  await restarted.close();
});

test('32 GiB service commitment includes cleanup debt and never counts confirmed bytes twice', async () => {
  const { client, actor, dirId } = await fixture('service-quota');
  let first: { actor: TaskActor; id: string } | undefined;
  for (let account = 0; account < 4; account++) {
    let current = actor;
    if (account > 0) {
      const user = await client.call('users.create', { username: `user-${account}`, credential: secret() });
      current = { userId: user.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
      await client.call('acl.replace', { userId: current.userId, rules: [rule(current, dirId)] });
    }
    for (let i = 0; i < 4; i++) {
      const task = await client.call('tasks.beginUpload', upload(current, dirId, `file-${account}-${i}`, String(2 * 1024 ** 3)));
      first ??= { actor: current, id: task.task.transferId };
    }
  }
  const extra = await client.call('users.create', { username: 'extra', credential: secret() });
  const extraActor = { userId: extra.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
  await client.call('acl.replace', { userId: extra.userId, rules: [rule(extraActor, dirId)] });
  const request = upload(extraActor, dirId, 'too-much', '1');
  await assert.rejects(client.call('tasks.beginUpload', request), { code: 'STORAGE_BUDGET_EXCEEDED' });
  await client.call('tasks.cancel', { ...first!.actor, transferId: first!.id });
  await assert.rejects(client.call('tasks.beginUpload', request), { code: 'STORAGE_BUDGET_EXCEEDED' });
  await client.call('tasks.cleanupComplete', { transferId: first!.id });
  assert((await client.call('tasks.beginUpload', request)).created);
  await client.close();
});

test('task pages include only owned snapshots, fit full JSON and use bound cursors; recovery retains cleanup debt', async () => {
  const { client, actor, dirId } = await fixture('pages');
  const ids: string[] = [];
  for (let i = 0; i < 25; i++) {
    const result = await client.call('tasks.beginUpload', upload(actor, dirId, '"'.repeat(250) + String(i), '0'));
    ids.push(result.task.transferId); await client.call('tasks.cancel', { ...actor, transferId: result.task.transferId });
    if (i < 10) await client.call('tasks.cleanupComplete', { transferId: result.task.transferId });
  }
  const seen = new Set<string>(); let cursor: string | undefined, firstCursor: string | null = null;
  do {
    const page = await client.call('tasks.list', { userId: actor.userId, expectedAuthVersion: 1, ...(cursor ? { cursor } : {}) });
    firstCursor ??= page.nextCursor;
    assert(page.tasks.length <= 20); assert(encodeStrictJson({ ...createSuccessMetadata('"'.repeat(512)), ...page }).byteLength <= 16 * 1024);
    for (const task of page.tasks) { validateSnapshot(task); assert(!seen.has(task.transferId)); seen.add(task.transferId); }
    cursor = page.nextCursor ?? undefined;
  } while (cursor);
  assert.deepEqual(seen, new Set(ids)); assert(firstCursor);
  const other = await client.call('users.create', { username: 'other', credential: secret() });
  await assert.rejects(client.call('tasks.list', { userId: other.userId, expectedAuthVersion: 1, cursor: firstCursor }), { code: 'CURSOR_INVALID' });
  await assert.rejects(client.call('tasks.recovery', { cursor: firstCursor }), { code: 'CURSOR_INVALID' });
  const altered = `${firstCursor[0] === 'A' ? 'B' : 'A'}${firstCursor.slice(1)}`;
  await assert.rejects(client.call('tasks.list', { userId: actor.userId, expectedAuthVersion: 1, cursor: altered }), { code: 'CURSOR_INVALID' });
  await client.call('acl.replace', { userId: actor.userId, rules: [rule(actor, dirId)] });
  await assert.rejects(client.call('tasks.list', { userId: actor.userId, expectedAuthVersion: 1, cursor: firstCursor }), { code: 'CURSOR_EXPIRED' });
  const recovery = await client.call('tasks.recovery', { limit: 1 });
  assert.equal(recovery.tasks[0]?.cleanupPending, true); assert.equal(recovery.tasks[0]?.connectionId, null);
  await client.call('tasks.cleanupComplete', { transferId: recovery.tasks[0]!.task.transferId });
  assert.notEqual((await client.call('tasks.recovery', { limit: 1 })).tasks[0]?.task.transferId, recovery.tasks[0]!.task.transferId);
  await client.close();
});

test('v2 upgrades to the current schema after a verified private backup without changing catalog grants', async () => {
  const { client, actor, dirId } = await fixture('v2'); await client.close();
  const db = new Database(filename('v2'));
  db.exec('DROP TABLE file_retirements; DROP INDEX file_inspection_page; DROP INDEX transfer_file_state; DROP INDEX transfer_file_cleanup; ALTER TABLE audit_events DROP COLUMN file_id; DROP INDEX transfer_credential; ALTER TABLE transfers DROP COLUMN auth_key_id; DROP TABLE user_keys; ALTER TABLE audit_events DROP COLUMN key_id; DROP TABLE transfer_reset_intents; DROP TABLE transfer_resume_operations; DROP TABLE download_receipts; DROP TABLE upload_commit_intents; DROP TRIGGER directory_reserved_name; DROP TRIGGER directory_rename_reserved_name; DROP TABLE name_reservations; DROP TABLE transfers; DROP INDEX file_owner_usage; PRAGMA user_version=2;');
  db.close(); await chmod(filename('v2'), 0o600);
  const next = clientFor('v2'); assert.equal((await next.call('health', {})).schemaVersion, 8);
  assert.equal((await next.call('catalog.roots', { userId: actor.userId, expectedAuthVersion: 1 })).roots[0]?.dirId, dirId);
  const backups = (await readdir(join(root, 'v2'))).filter(file => file.includes('.pre-v3-') && file.endsWith('.bak'));
  assert.equal(backups.length, 1); const backup = join(root, 'v2', backups[0]!);
  assert.equal((await stat(backup)).mode & 0o777, 0o600);
  const old = new Database(backup, { readonly: true }); assert.equal(old.pragma('user_version', { simple: true }), 2); old.close();
  await next.close();
});

test('invalid task inputs fail before allocation and empty tasks have valid snapshots', async () => {
  const { client, actor, dirId } = await fixture('inputs');
  const base = upload(actor, dirId, 'input');
  for (const size of ['-1', '01', '2147483649', '18446744073709551616']) {
    await assert.rejects(client.call('tasks.beginUpload', { ...base, size }), { code: 'DB_BAD_REQUEST' });
  }
  await assert.rejects(client.call('tasks.beginUpload', { ...base, size: '0' }), { code: 'DB_BAD_REQUEST' });
  await assert.rejects(client.call('tasks.beginUpload', { ...base, name: '../escape' }), { code: 'DB_BAD_REQUEST' });
  await assert.rejects(client.call('tasks.beginUpload', { ...base, expectedAuthVersion: 2 }), { code: 'AUTH_REQUIRED' });
  const empty = await client.call('tasks.beginUpload', upload(actor, dirId, 'empty', '0')); validateSnapshot(empty.task);
  const lease = await start(client, actor, empty.task.transferId);
  validateSnapshot(await client.call('tasks.checkpoint', { ...lease, durableOffset: '0', durablePrefixSha256: EMPTY_SHA256 }));
  await client.close();
});

test('upload verification drains accepted checkpoints, freezes one intent and publishes metadata exactly once', async () => {
  const { client, actor, dirId } = await fixture('commit');
  const input = upload(actor, dirId, 'complete.bin');
  const begun = await client.call('tasks.beginUpload', input);
  const ready = await client.call('tasks.ready', { ...actor, transferId: begun.task.transferId });
  const lease = { ...actor, transferId: begun.task.transferId, leaseEpoch: ready.lease.leaseEpoch };
  await assert.rejects(client.call('tasks.verifying', lease), { code: 'BAD_STATE' });
  await client.call('tasks.start', lease);
  const verifying = await client.call('tasks.verifying', lease);
  assert.equal(verifying.state, 'VERIFYING'); assert.equal(verifying.durableOffset, '0'); validateSnapshot(verifying);
  assert.deepEqual(await client.call('tasks.verifying', lease), verifying);
  const evidence = { ...lease, verifiedSize: '10', verifiedSha256: input.sha256 };
  await assert.rejects(client.call('tasks.committing', evidence), { code: 'LENGTH_MISMATCH' });
  await client.call('tasks.checkpoint', { ...lease, durableOffset: '5', durablePrefixSha256: 'c'.repeat(64) });
  await client.call('tasks.checkpoint', { ...lease, durableOffset: '10', durablePrefixSha256: input.sha256 });
  await assert.rejects(client.call('tasks.committing', { ...evidence, verifiedSize: '9' }), { code: 'LENGTH_MISMATCH' });
  await assert.rejects(client.call('tasks.committing', { ...evidence, verifiedSha256: 'b'.repeat(64) }), { code: 'HASH_MISMATCH' });
  const prepared = await client.call('tasks.committing', evidence); validateSnapshot(prepared.task);
  assert.equal(prepared.task.state, 'COMMITTING'); assert.equal(prepared.intent.version, '1');
  assert.deepEqual(await client.call('tasks.committing', evidence), prepared);
  await assert.rejects(client.call('tasks.checkpoint', { ...lease, durableOffset: '10', durablePrefixSha256: input.sha256 }), { code: 'BAD_STATE' });
  const view = { userId: actor.userId, expectedAuthVersion: 1, dirId };
  assert.equal((await client.call('catalog.list', view)).entries.length, 0);
  const commit = { ...evidence, objectId: prepared.intent.objectId };
  await assert.rejects(client.call('tasks.commitUpload', { ...commit, objectId: randomUUID() }), { code: 'COMMIT_MISMATCH' });
  await assert.rejects(client.call('tasks.commitUpload', { ...commit, connectionId: randomUUID() }), { code: 'STALE_LEASE' });
  const complete = await client.call('tasks.commitUpload', commit); validateSnapshot(complete);
  assert.equal(complete.state, 'COMPLETED'); assert.equal(complete.direction, 'upload');
  if (complete.direction === 'upload') { assert.equal(complete.reservation, 'CONVERTED'); assert.equal(complete.file?.fileId, prepared.intent.fileId); }
  assert.deepEqual(await client.call('tasks.commitUpload', commit), complete);
  assert.deepEqual(await client.call('tasks.cancel', lease), complete);
  assert.equal((await client.call('catalog.list', view)).entries.length, 1);
  const usage = await client.call('tasks.usage', { userId: actor.userId });
  assert.equal(usage.usedBytes, '10'); assert.equal(usage.reservedBytes, '0'); assert.equal(usage.serviceCommittedBytes, '10'); assert.equal(usage.serviceCleanupBytes, '0');
  const record = (await client.call('tasks.recovery', {})).tasks[0]!;
  assert.equal(record.cleanupPending, true); assert.equal(record.storageChargeBytes, '0'); assert.deepEqual(record.commitIntent, prepared.intent);
  assert.equal(record.connectionId, null); assert.equal(record.userId, actor.userId); assert.equal(record.expectedAuthVersion, 1);
  assert.deepEqual(await client.call('tasks.cleanupComplete', { transferId: complete.transferId }), { releasedBytes: '0' });
  assert.deepEqual((await client.call('tasks.recovery', {})).tasks, []);
  assert.equal((await client.call('catalog.list', view)).entries.length, 1);
  await client.close();
});

test('commit rejects a false durable prefix, lost name reservation and cancelled or revoked intents', async () => {
  const { client, actor, dirId } = await fixture('commit-rejections');
  const bad = await client.call('tasks.beginUpload', upload(actor, dirId, 'bad-prefix'));
  const badLease = await start(client, actor, bad.task.transferId);
  await client.call('tasks.verifying', badLease);
  await client.call('tasks.checkpoint', { ...badLease, durableOffset: '10', durablePrefixSha256: 'b'.repeat(64) });
  await assert.rejects(client.call('tasks.committing', { ...badLease, verifiedSize: '10', verifiedSha256: 'a'.repeat(64) }), { code: 'HASH_MISMATCH' });
  await client.call('tasks.cancel', badLease);
  const cancelled = await prepareUpload(client, actor, dirId, 'cancelled');
  await client.call('tasks.cancel', cancelled.lease);
  await assert.rejects(client.call('tasks.commitUpload', cancelled.commit), { code: 'BAD_STATE' });
  const revoked = await prepareUpload(client, actor, dirId, 'revoked');
  await client.call('acl.replace', { userId: actor.userId, rules: [] });
  await assert.rejects(client.call('tasks.commitUpload', revoked.commit), { code: 'BAD_STATE' });
  assert.equal((await client.call('tasks.get', { userId: actor.userId, expectedAuthVersion: 1, transferId: revoked.task.transferId })).state, 'FAILED');
  await client.call('acl.replace', { userId: actor.userId, rules: [rule(actor, dirId)] });
  const lost = await prepareUpload(client, actor, dirId, 'lost-name');
  const db = new Database(filename('commit-rejections'));
  db.prepare('DELETE FROM name_reservations WHERE transfer_id=?').run(lost.task.transferId);
  await assert.rejects(client.call('tasks.commitUpload', lost.commit), { code: 'RESERVATION_LOST' });
  assert.equal((db.prepare('SELECT COUNT(*) AS n FROM files').get() as { n: number }).n, 0);
  db.close();
  const debts = await client.call('tasks.recovery', {});
  assert.deepEqual(debts.tasks.find(item => item.task.transferId === revoked.task.transferId)?.commitIntent, revoked.intent);
  assert.deepEqual(debts.tasks.find(item => item.task.transferId === cancelled.task.transferId)?.commitIntent, cancelled.intent);
  await client.close();
});

test('a harmless ACL version change permits final commit but a disabled identity cannot publish', async () => {
  const { client, actor, dirId } = await fixture('commit-auth');
  const prepared = await prepareUpload(client, actor, dirId, 'allowed');
  await client.call('acl.replace', { userId: actor.userId, rules: [rule(actor, dirId)] });
  assert.equal((await client.call('tasks.commitUpload', prepared.commit)).state, 'COMPLETED');
  const denied = await prepareUpload(client, actor, dirId, 'disabled');
  await client.call('users.setEnabled', { userId: actor.userId, enabled: false });
  await assert.rejects(client.call('tasks.commitUpload', denied.commit), { code: 'AUTH_REQUIRED' });
  const db = new Database(filename('commit-auth'));
  assert.equal((db.prepare('SELECT COUNT(*) AS n FROM files').get() as { n: number }).n, 1);
  assert.equal((db.prepare('SELECT state FROM transfers WHERE id=?').get(denied.task.transferId) as { state: string }).state, 'FAILED');
  db.close(); await client.close();
});

test('commit intent and final publication roll back completely when their audit event fails', async () => {
  const { client, actor, dirId } = await fixture('commit-atomic');
  const begun = await client.call('tasks.beginUpload', upload(actor, dirId, 'atomic'));
  const lease = await start(client, actor, begun.task.transferId);
  await client.call('tasks.verifying', lease);
  await client.call('tasks.checkpoint', { ...lease, durableOffset: '10', durablePrefixSha256: 'a'.repeat(64) });
  const evidence = { ...lease, verifiedSize: '10', verifiedSha256: 'a'.repeat(64) };
  const db = new Database(filename('commit-atomic'));
  db.exec("CREATE TRIGGER fail_prepare BEFORE INSERT ON audit_events WHEN NEW.event='UPLOAD_COMMIT_PREPARED' BEGIN SELECT RAISE(ABORT,'injected'); END");
  await assert.rejects(client.call('tasks.committing', evidence), { code: 'AUDIT_WRITE_FAILED' });
  assert.equal((db.prepare('SELECT COUNT(*) AS n FROM upload_commit_intents').get() as { n: number }).n, 0);
  assert.equal((db.prepare('SELECT state FROM transfers WHERE id=?').get(lease.transferId) as { state: string }).state, 'VERIFYING');
  db.exec('DROP TRIGGER fail_prepare');
  const prepared = await client.call('tasks.committing', evidence);
  db.exec("CREATE TRIGGER fail_complete BEFORE INSERT ON audit_events WHEN NEW.event='TASK_COMPLETED' BEGIN SELECT RAISE(ABORT,'injected'); END");
  const commit = { ...evidence, objectId: prepared.intent.objectId };
  await assert.rejects(client.call('tasks.commitUpload', commit), { code: 'AUDIT_WRITE_FAILED' });
  assert.equal((db.prepare('SELECT COUNT(*) AS n FROM files').get() as { n: number }).n, 0);
  assert.equal((db.prepare('SELECT COUNT(*) AS n FROM name_reservations').get() as { n: number }).n, 1);
  assert.equal((await client.call('tasks.usage', { userId: actor.userId })).reservedBytes, '10');
  assert.equal((await client.call('tasks.get', { userId: actor.userId, expectedAuthVersion: 1, transferId: lease.transferId })).state, 'COMMITTING');
  db.exec('DROP TRIGGER fail_complete');
  assert.equal((await client.call('tasks.commitUpload', commit)).state, 'COMPLETED');
  db.close(); await client.close();
});

test('COMMITTING recovery exposes the same immutable intent and identity for checked publication after restart', async () => {
  const { client, actor, dirId } = await fixture('commit-recovery');
  const prepared = await prepareUpload(client, actor, dirId, 'recovered');
  await client.close();
  const restarted = clientFor('commit-recovery');
  const record = (await restarted.call('tasks.recovery', {})).tasks[0]!;
  assert.equal(record.task.state, 'COMMITTING'); assert.equal(record.userId, actor.userId);
  assert.equal(record.expectedAuthVersion, actor.expectedAuthVersion); assert.equal(record.connectionId, actor.connectionId);
  assert.deepEqual(record.commitIntent, prepared.intent);
  const complete = await restarted.call('tasks.commitUpload', { userId: record.userId, expectedAuthVersion: record.expectedAuthVersion,
    transferId: record.task.transferId, connectionId: record.connectionId!, leaseEpoch: record.task.leaseEpoch,
    objectId: record.commitIntent!.objectId, verifiedSize: '10', verifiedSha256: 'a'.repeat(64) });
  validateSnapshot(complete); assert.equal(complete.state, 'COMPLETED');
  await restarted.call('tasks.cleanupComplete', { transferId: complete.transferId });
  await restarted.close();
  const again = clientFor('commit-recovery');
  assert.deepEqual(await again.call('tasks.commitUpload', prepared.commit), complete);
  assert.deepEqual(await again.call('tasks.recovery', {}), { tasks: [], nextCursor: null });
  await again.close();
});

test('empty uploads follow the same verifying, intent, publication and cleanup path', async () => {
  const { client, actor, dirId } = await fixture('empty-commit');
  const prepared = await prepareUpload(client, actor, dirId, 'empty', '0');
  const complete = await client.call('tasks.commitUpload', prepared.commit); validateSnapshot(complete);
  assert.equal(complete.sha256, EMPTY_SHA256); assert.equal(complete.durableOffset, '0');
  await client.call('tasks.cleanupComplete', { transferId: complete.transferId });
  await client.close();
});

test('download receipt survives reconnect, accepts late checkpoints and completes once with bound proof', async () => {
  const { client, actor, dirId } = await fixture('receipts');
  const fileId = fileFixture('receipts', actor.userId, dirId);
  const pending = await prepareDownload(client, actor, fileId);
  validateSnapshot(pending.task); assert.equal(pending.task.durableOffset, '0');
  assert.deepEqual(await client.call('tasks.awaitingReceipt', pending.lease), pending.task);
  await client.call('tasks.checkpoint', { ...pending.lease, durableOffset: '5', durablePrefixSha256: 'c'.repeat(64) });
  await assert.rejects(client.call('tasks.checkpoint', { ...pending.lease, connectionId: randomUUID(), durableOffset: '10', durablePrefixSha256: pending.receipt.sha256 }), { code: 'STALE_LEASE' });
  // Waiting for client receipts releases active slots while retaining the unfinished-record bound.
  for (let i = 0; i < 5; i++) await prepareDownload(client, actor, fileId);
  await client.close();
  const restarted = clientFor('receipts');
  const records = await restarted.call('tasks.recovery', {});
  assert.equal(records.tasks.length, 6); assert(records.tasks.every(record => record.task.state === 'AWAITING_RECEIPT'));
  const command = { ...pending.actor, receipt: pending.receipt };
  for (const proof of [{ ...pending.receipt, size: '9' }, { ...pending.receipt, sha256: 'a'.repeat(64) },
    { ...pending.receipt, objectId: randomUUID() }, { ...pending.receipt, version: '2' }]) {
    await assert.rejects(restarted.call('tasks.receipt', { ...pending.actor, receipt: proof }), { code: 'RECEIPT_MISMATCH' });
  }
  const complete = await restarted.call('tasks.receipt', command); validateSnapshot(complete);
  assert.equal(complete.state, 'COMPLETED'); assert.equal(complete.durableOffset, '10'); assert.equal(complete.durablePrefixSha256, pending.receipt.sha256);
  assert.deepEqual(await restarted.call('tasks.receipt', command), complete);
  assert.deepEqual(await restarted.call('tasks.receipt', { ...command, receipt: { ...pending.receipt, receiptId: randomUUID() } }), complete);
  await assert.rejects(restarted.call('tasks.receipt', { ...command, receipt: { ...pending.receipt, sha256: 'a'.repeat(64) } }), { code: 'IDEMPOTENCY_CONFLICT' });
  const another = records.tasks.find(record => record.task.transferId !== pending.task.transferId)!;
  await assert.rejects(restarted.call('tasks.receipt', { ...command, transferId: another.task.transferId }), { code: 'IDEMPOTENCY_CONFLICT' });
  const otherUser = await restarted.call('users.create', { username: 'other', credential: secret() });
  await assert.rejects(restarted.call('tasks.receipt', { ...command, userId: otherUser.userId }), { code: 'RESOURCE_NOT_FOUND' });
  const db = new Database(filename('receipts'));
  assert.equal((db.prepare('SELECT COUNT(*) AS n FROM download_receipts').get() as { n: number }).n, 1);
  assert.equal((db.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event='TASK_COMPLETED'").get() as { n: number }).n, 1);
  db.close();
  assert.equal((await restarted.call('tasks.recovery', {})).tasks.length, 5);
  await restarted.close();
});

test('receipt cannot skip transfer state or revive a cancelled, revoked or expired download', async () => {
  const { client, actor, dirId } = await fixture('receipt-rejections');
  const fileId = fileFixture('receipt-rejections', actor.userId, dirId);
  const notSent = await client.call('tasks.beginDownload', { ...actor, fileId, clientOperationId: randomUUID() });
  assert.equal(notSent.task.direction, 'download');
  if (notSent.task.direction !== 'download') throw new Error('Invalid fixture');
  const { objectId, version, size, sha256 } = notSent.task.file;
  const early = { userId: actor.userId, expectedAuthVersion: 1, transferId: notSent.task.transferId,
    receipt: { receiptId: randomUUID(), objectId, version, size, sha256 } };
  await assert.rejects(client.call('tasks.receipt', early), { code: 'BAD_STATE' });
  await client.call('tasks.cancel', { ...actor, transferId: notSent.task.transferId });
  await assert.rejects(client.call('tasks.receipt', early), { code: 'BAD_STATE' });
  const cancelled = await prepareDownload(client, actor, fileId);
  await client.call('tasks.cancel', cancelled.lease);
  await assert.rejects(client.call('tasks.receipt', { ...cancelled.actor, receipt: cancelled.receipt }), { code: 'BAD_STATE' });
  const revoked = await prepareDownload(client, actor, fileId);
  await client.call('acl.replace', { userId: actor.userId, rules: [] });
  await assert.rejects(client.call('tasks.receipt', { ...revoked.actor, receipt: revoked.receipt }), { code: 'BAD_STATE' });
  await client.call('acl.replace', { userId: actor.userId, rules: [rule(actor, dirId)] });
  const expired = await prepareDownload(client, actor, fileId);
  const db = new Database(filename('receipt-rejections'));
  db.prepare('UPDATE transfers SET expires_at_ms=created_at_ms WHERE id=?').run(expired.task.transferId);
  await assert.rejects(client.call('tasks.receipt', { ...expired.actor, receipt: expired.receipt }), { code: 'TASK_EXPIRED' });
  await client.call('tasks.terminate', { transferId: expired.task.transferId, connectionId: actor.connectionId,
    leaseEpoch: expired.lease.leaseEpoch, state: 'EXPIRED', error: failed });
  await assert.rejects(client.call('tasks.receipt', { ...expired.actor, receipt: expired.receipt }), { code: 'BAD_STATE' });
  assert.equal((db.prepare('SELECT COUNT(*) AS n FROM download_receipts').get() as { n: number }).n, 0);
  db.close(); await client.close();
});

test('receipt and completion audit are atomic, and malformed proof never changes state', async () => {
  const { client, actor, dirId } = await fixture('receipt-atomic');
  const pending = await prepareDownload(client, actor, fileFixture('receipt-atomic', actor.userId, dirId, '0'));
  const command = { ...pending.actor, receipt: pending.receipt };
  for (const version of ['0', '01', '18446744073709551616']) {
    await assert.rejects(client.call('tasks.receipt', { ...command, receipt: { ...pending.receipt, version } }), { code: 'DB_BAD_REQUEST' });
  }
  const db = new Database(filename('receipt-atomic'));
  db.exec("CREATE TRIGGER fail_receipt BEFORE INSERT ON audit_events WHEN NEW.event='TASK_COMPLETED' BEGIN SELECT RAISE(ABORT,'injected'); END");
  await assert.rejects(client.call('tasks.receipt', command), { code: 'AUDIT_WRITE_FAILED' });
  assert.equal((db.prepare('SELECT COUNT(*) AS n FROM download_receipts').get() as { n: number }).n, 0);
  assert.equal((await client.call('tasks.get', pending.actor)).state, 'AWAITING_RECEIPT');
  db.exec('DROP TRIGGER fail_receipt');
  const complete = await client.call('tasks.receipt', command); validateSnapshot(complete); assert.equal(complete.state, 'COMPLETED');
  db.close(); await client.close();
});

test('v3 completion migration preserves an active task and creates one consistent private backup', async () => {
  const { client, actor, dirId } = await fixture('v3');
  const begun = await client.call('tasks.beginUpload', upload(actor, dirId, 'legacy'));
  await client.call('tasks.ready', { ...actor, transferId: begun.task.transferId });
  await client.close();
  const db = new Database(filename('v3'));
  db.exec('DROP TABLE file_retirements; DROP INDEX file_inspection_page; DROP INDEX transfer_file_state; DROP INDEX transfer_file_cleanup; ALTER TABLE audit_events DROP COLUMN file_id; DROP INDEX transfer_credential; ALTER TABLE transfers DROP COLUMN auth_key_id; DROP TABLE user_keys; ALTER TABLE audit_events DROP COLUMN key_id; DROP TABLE transfer_reset_intents; DROP TABLE transfer_resume_operations; DROP INDEX transfer_expiry; ALTER TABLE transfers DROP COLUMN resume_enabled; DROP TABLE download_receipts; DROP TABLE upload_commit_intents; PRAGMA user_version=3;');
  db.close();
  const next = clientFor('v3'); assert.equal((await next.call('health', {})).schemaVersion, 8);
  const record = (await next.call('tasks.recovery', {})).tasks[0]!;
  assert.equal(record.task.transferId, begun.task.transferId); assert.equal(record.task.state, 'READY'); assert.equal(record.commitIntent, null);
  const backups = (await readdir(join(root, 'v3'))).filter(file => file.includes('.pre-v4-') && file.endsWith('.bak'));
  assert.equal(backups.length, 1); const backup = join(root, 'v3', backups[0]!);
  assert.equal((await stat(backup)).mode & 0o777, 0o600);
  const old = new Database(backup, { readonly: true });
  assert.equal(old.pragma('user_version', { simple: true }), 3);
  assert.equal((old.prepare('SELECT state FROM transfers WHERE id=?').get(begun.task.transferId) as { state: string }).state, 'READY'); old.close();
  await next.close();
  const again = clientFor('v3'); await again.call('health', {}); await again.close();
  assert.equal((await readdir(join(root, 'v3'))).filter(file => file.endsWith('.bak')).length, 1);
});

test('an expired upload intent and a contradictory full download checkpoint cannot become complete', async () => {
  const { client, actor, dirId } = await fixture('final-evidence');
  const prepared = await prepareUpload(client, actor, dirId, 'expired');
  const db = new Database(filename('final-evidence'));
  db.prepare('UPDATE transfers SET expires_at_ms=created_at_ms WHERE id=?').run(prepared.task.transferId);
  await assert.rejects(client.call('tasks.commitUpload', prepared.commit), { code: 'TASK_EXPIRED' });
  const pending = await prepareDownload(client, actor, fileFixture('final-evidence', actor.userId, dirId));
  await client.call('tasks.checkpoint', { ...pending.lease, durableOffset: '10', durablePrefixSha256: 'c'.repeat(64) });
  await assert.rejects(client.call('tasks.receipt', { ...pending.actor, receipt: pending.receipt }), { code: 'HASH_MISMATCH' });
  assert.equal((await client.call('tasks.get', pending.actor)).state, 'AWAITING_RECEIPT');
  assert.equal((db.prepare('SELECT COUNT(*) AS n FROM download_receipts').get() as { n: number }).n, 0);
  db.close(); await client.close();
});

test('a failed completion migration leaves schema 3 tasks and name reservations unchanged', async () => {
  const { client, actor, dirId } = await fixture('v3-failure');
  const begun = await client.call('tasks.beginUpload', upload(actor, dirId, 'pending'));
  await client.close();
  const db = new Database(filename('v3-failure'));
  db.exec('DROP TABLE file_retirements; DROP INDEX file_inspection_page; DROP INDEX transfer_file_state; DROP INDEX transfer_file_cleanup; ALTER TABLE audit_events DROP COLUMN file_id; DROP INDEX transfer_credential; ALTER TABLE transfers DROP COLUMN auth_key_id; DROP TABLE user_keys; ALTER TABLE audit_events DROP COLUMN key_id; DROP TABLE transfer_reset_intents; DROP TABLE transfer_resume_operations; DROP INDEX transfer_expiry; ALTER TABLE transfers DROP COLUMN resume_enabled; DROP TABLE upload_commit_intents; DROP TABLE download_receipts; CREATE TABLE download_receipts(incompatible TEXT); PRAGMA user_version=3;');
  const next = clientFor('v3-failure');
  await assert.rejects(next.call('health', {}), { code: 'DB_UNAVAILABLE' });
  assert.equal(db.pragma('user_version', { simple: true }), 3);
  assert.equal(db.prepare("SELECT 1 FROM sqlite_master WHERE name='upload_commit_intents'").get(), undefined);
  assert.equal((db.prepare('SELECT state FROM transfers WHERE id=?').get(begun.task.transferId) as { state: string }).state, 'PREPARING');
  assert.equal((db.prepare('SELECT transfer_id FROM name_reservations').get() as { transfer_id: string }).transfer_id, begun.task.transferId);
  assert.equal((await readdir(join(root, 'v3-failure'))).filter(file => file.endsWith('.bak')).length, 1);
  db.close();
});

test('bounded receipt expiry uses the database clock, releases offline unfinished slots once and preserves file objects', async () => {
  const name = 'expire-offline', { client, actor, dirId } = await fixture(name);
  const fileId = fileFixture(name, actor.userId, dirId), waiting = [];
  for (let index = 0; index < 20; index++) waiting.push(await prepareDownload(client, actor, fileId));
  const source = new Database(filename(name));
  const beforeFile = source.prepare('SELECT * FROM files WHERE id=?').get(fileId);
  source.prepare("UPDATE transfers SET expires_at_ms=created_at_ms WHERE direction='download'").run();
  await assert.rejects(client.call('tasks.beginDownload', { ...actor, fileId, clientOperationId: randomUUID() }), { code: 'TASK_LIMIT' });
  // No coordinator/connection is alive when maintenance next opens the same durable metadata.
  await client.close(); const restarted = clientFor(name);
  const first = await restarted.call('tasks.expireAwaitingReceipts', { limit: 7 });
  assert.equal(first.tasks.length, 7);
  for (const task of first.tasks) {
    validateSnapshot(task); assert.equal(task.state, 'EXPIRED'); assert.equal(task.error?.code, 'TASK_EXPIRED');
    assert.equal(task.durableOffset, '0'); assert.equal(task.direction, 'download');
    const row = source.prepare('SELECT connection_id,cleanup_pending FROM transfers WHERE id=?').get(task.transferId) as { connection_id: string | null; cleanup_pending: number };
    assert.equal(row.connection_id, null); assert.equal(row.cleanup_pending, 0);
  }
  const begun = await restarted.call('tasks.beginDownload', { ...actor, fileId, clientOperationId: randomUUID() });
  assert.equal(begun.task.state, 'PREPARING');
  const next = await restarted.call('tasks.expireAwaitingReceipts', {}); assert.equal(next.tasks.length, 13);
  assert.deepEqual(await restarted.call('tasks.expireAwaitingReceipts', {}), { tasks: [] });
  assert.equal(new Set([...first.tasks, ...next.tasks].map(task => task.transferId)).size, 20);
  assert.equal((source.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event='TASK_TERMINATED' AND code='TASK_EXPIRED'").get() as { n: number }).n, 20);
  assert.deepEqual(source.prepare('SELECT * FROM files WHERE id=?').get(fileId), beforeFile);
  assert.equal((await restarted.call('tasks.usage', { userId: actor.userId })).usedBytes, '10');
  await assert.rejects(restarted.call('tasks.receipt', { ...waiting[0]!.actor, receipt: waiting[0]!.receipt }), { code: 'BAD_STATE' });
  source.close(); await restarted.close();
});

test('receipt expiry ignores live deadlines and other task states, rejects supplied time, and serializes with a valid receipt', async () => {
  const name = 'expire-live', { client, actor, dirId } = await fixture(name);
  const fileId = fileFixture(name, actor.userId, dirId), live = await prepareDownload(client, actor, fileId);
  const transfer = await client.call('tasks.beginDownload', { ...actor, fileId, clientOperationId: randomUUID() });
  await start(client, actor, transfer.task.transferId);
  const pendingUpload = await client.call('tasks.beginUpload', upload(actor, dirId, 'untouched'));
  const source = new Database(filename(name));
  source.prepare('UPDATE transfers SET expires_at_ms=created_at_ms WHERE id IN (?,?)').run(transfer.task.transferId, pendingUpload.task.transferId);
  for (const limit of [0, 21, 1.5]) await assert.rejects(client.call('tasks.expireAwaitingReceipts', { limit }), { code: 'DB_BAD_REQUEST' });
  // @ts-expect-error A caller must not advance the trusted maintenance clock.
  await assert.rejects(client.call('tasks.expireAwaitingReceipts', { now: Number.MAX_SAFE_INTEGER }), { code: 'DB_BAD_REQUEST' });
  const [sweep, receipt] = await Promise.all([
    client.call('tasks.expireAwaitingReceipts', {}), client.call('tasks.receipt', { ...live.actor, receipt: live.receipt }),
  ]);
  assert.deepEqual(sweep, { tasks: [] }); assert.equal(receipt.state, 'COMPLETED');
  // Even expired history after successful completion cannot be changed by this scoped command.
  source.prepare('UPDATE transfers SET expires_at_ms=created_at_ms WHERE id=?').run(live.task.transferId);
  assert.deepEqual(await client.call('tasks.expireAwaitingReceipts', {}), { tasks: [] });
  assert.equal((await client.call('tasks.get', live.actor)).state, 'COMPLETED');
  assert.equal((await client.call('tasks.get', { ...live.actor, transferId: transfer.task.transferId })).state, 'TRANSFERRING');
  assert.equal((await client.call('tasks.get', { ...live.actor, transferId: pendingUpload.task.transferId })).state, 'PREPARING');
  assert.equal((source.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event='TASK_COMPLETED'").get() as { n: number }).n, 1);
  assert.equal((source.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE code='TASK_EXPIRED'").get() as { n: number }).n, 0);
  source.close(); await client.close();
});

test('expiry and its audit are atomic; an expired receipt racing maintenance cannot resurrect the task', async () => {
  const name = 'expire-atomic', { client, actor, dirId } = await fixture(name);
  const fileId = fileFixture(name, actor.userId, dirId), pending = await prepareDownload(client, actor, fileId);
  const source = new Database(filename(name));
  source.prepare('UPDATE transfers SET expires_at_ms=created_at_ms WHERE id=?').run(pending.task.transferId);
  source.exec("CREATE TRIGGER fail_expiry BEFORE INSERT ON audit_events WHEN NEW.code='TASK_EXPIRED' BEGIN SELECT RAISE(ABORT,'injected'); END");
  await assert.rejects(client.call('tasks.expireAwaitingReceipts', {}), { code: 'AUDIT_WRITE_FAILED' });
  assert.equal((await client.call('tasks.get', pending.actor)).state, 'AWAITING_RECEIPT');
  source.exec('DROP TRIGGER fail_expiry');
  const [sweep, receipt] = await Promise.allSettled([
    client.call('tasks.expireAwaitingReceipts', {}), client.call('tasks.receipt', { ...pending.actor, receipt: pending.receipt }),
  ]);
  assert.equal(sweep.status, 'fulfilled'); if (sweep.status !== 'fulfilled') throw new Error('Sweep failed');
  assert.equal(sweep.value.tasks.length, 1); assert.equal(sweep.value.tasks[0]!.state, 'EXPIRED');
  assert.equal(receipt.status, 'rejected'); if (receipt.status === 'rejected') assert.equal((receipt.reason as { code: string }).code, 'BAD_STATE');
  assert.equal((source.prepare('SELECT COUNT(*) AS n FROM download_receipts').get() as { n: number }).n, 0);
  assert.equal((source.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE code='TASK_EXPIRED'").get() as { n: number }).n, 1);
  source.close(); await client.close();
});
