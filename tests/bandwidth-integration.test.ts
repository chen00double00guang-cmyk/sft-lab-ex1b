import assert from 'node:assert/strict';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import Database from 'better-sqlite3';
import type { DbCommand, DbCommands, TaskLeaseActor } from '../apps/server/src/db/types.js';
import { DatabaseError } from '../apps/server/src/db/types.js';
import { createBandwidthFixture, fileSha256 } from './helpers/bandwidth-fixture.js';

async function until(probe: () => boolean, timeout = 5000): Promise<void> {
  const deadline = performance.now() + timeout;
  while (!probe()) { assert(performance.now() < deadline, 'BANDWIDTH_TEST_DEADLINE'); await delay(5); }
}
test('global budget wakeups cannot announce upload credit before the BEGIN response', { timeout: 15000 }, async t => {
  const f = await createBandwidthFixture({ rates: [4 * 1024 ** 2, 4 * 1024 ** 2] }); t.after(() => f.close());
  const alice = await f.connect(), bob = await f.connect(1), call = f.db.call.bind(f.db);
  let entered = false, release!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    const result = await call(command, input);
    if (command === 'tasks.start' && (input as TaskLeaseActor).userId === alice.user.userId) { entered = true; await gate; }
    return result;
  };
  const pending = await f.upload(alice); void pending.done.catch(() => {});
  try {
    await until(() => entered);
    const other = await f.upload(bob); await other.done;
    assert.equal(alice.session.snapshot().state, 'authenticated'); assert.equal(pending.snapshot().sentBytes, 0);
    assert.equal(f.snapshot().traffic.filter(value => value.userId === alice.user.userId).length, 0);
    release(); assert.equal((await pending.done).state, 'COMPLETED');
  } finally { release(); f.db.call = call; }
});
test('minimum-rate shared upload credit makes progress across two connections, pause/resume keeps the bucket', { timeout: 25000 }, async t => {
  const f = await createBandwidthFixture({ rates: [65536], bytes: 196731 }); t.after(() => f.close());
  const first = await f.connect(), second = await f.connect(), a = await f.upload(first), b = await f.upload(second);
  void a.done.catch(() => {}); void b.done.catch(() => {});
  await until(() => a.snapshot().sentBytes > 0 && b.snapshot().sentBytes > 0, 4000);
  const paused = await a.pause(); assert.equal(paused.phase, 'PAUSED'); const old = paused.task!;
  const before = f.server.bandwidthSnapshot(f.users[0]!.userId)!, observedAt = performance.now();
  assert(before.pendingUpload <= 65536); assert.equal(before.uploadBps, 65536);
  const resumed = first.engine.resumeUpload(await f.openSource(), { task: old, userId: first.user.userId,
    serverIdentity: first.session.acquireTransferChannel().serverIdentity! }, { hashPool: f.hashes });
  void resumed.done.catch(() => {});
  const after = f.server.bandwidthSnapshot(first.user.userId)!;
  assert(after.uploadTokens <= before.uploadTokens + Math.ceil(65536 * (performance.now() - observedAt) / 1000) + 1);
  const results = await Promise.all([resumed.done, b.done]);
  for (const task of results) { assert.equal(task.state, 'COMPLETED'); assert(task.file);
    assert.equal(await fileSha256(join(f.dataDir, 'objects', task.file.objectId.slice(0, 2), task.file.objectId)), f.digest); }
  await until(() => f.server.stats().transfers?.activeTasks === 0);
  assert.equal(f.server.stats().transfers?.bandwidth?.pendingUpload, 0);
  t.diagnostic(`BANDWIDTH_EVIDENCE ${JSON.stringify({ scenario: 'minimum-rate-resume', userId: first.user.userId,
    connections: [first.connectionId, second.connectionId], rate: 65536, pausedOffset: old.durableOffset,
    reconfigurationBurst: false, completed: results.map(value => value.transferId), independentSha256: f.digest })}`);
});
test('two uploads and two downloads share user rates across two real TLS connections with an odd payload ceiling', { timeout: 20000 }, async t => {
  const f = await createBandwidthFixture({ rates: [131072], maxPayloadBytes: 32771 }); t.after(() => f.close());
  const a = await f.connect(), b = await f.connect(), started = performance.now();
  const uploads = await Promise.all([f.upload(a), f.upload(b)]), downloads = [f.download(a), f.download(b)];
  for (const handle of [...uploads, ...downloads.map(value => value.handle)]) void handle.done.catch(() => {});
  await until(() => f.snapshot().traffic.length === 4 && f.snapshot().traffic.every(value => value.bytes > 0));
  assert(f.server.stats().transfers!.activeTasks >= 2);
  assert(f.server.bandwidthSnapshot(a.user.userId)!.pendingUpload <= 131072);
  const [u1, u2, d1, d2] = await Promise.all([uploads[0]!.done, uploads[1]!.done, downloads[0]!.handle.done, downloads[1]!.handle.done]);
  const durationMs = performance.now() - started;
  for (const task of [u1, u2]) { assert(task.file); assert.equal(task.state, 'COMPLETED');
    assert.equal(await fileSha256(join(f.dataDir, 'objects', task.file.objectId.slice(0, 2), task.file.objectId)), f.digest); }
  for (const [index, result] of [d1, d2].entries()) { assert.equal(result.task.state, 'COMPLETED'); assert(result.receiptAcknowledged);
    assert.equal(await fileSha256(downloads[index]!.destinationPath), f.digest); }
  for (const direction of ['upload', 'download']) {
    const bytes = f.snapshot().traffic.filter(value => value.direction === direction).reduce((sum, value) => sum + value.bytes, 0);
    assert.equal(bytes, f.size * 2); assert(bytes <= 131072 * durationMs / 1000 + 131072);
  }
  t.diagnostic(`BANDWIDTH_EVIDENCE ${JSON.stringify({ scenario: 'bidirectional-two-connections', userId: a.user.userId,
    connections: [a.connectionId, b.connectionId], rate: 131072, payloadCeiling: 32771, durationMs,
    tasks: f.snapshot().traffic, independentSha256: f.digest, receiptsAcknowledged: true })}`);
});
test('online decrease is durable and isolated; cancellation does not wait for future tokens', { timeout: 20000 }, async t => {
  const f = await createBandwidthFixture({ rates: [4 * 1024 ** 2, 4 * 1024 ** 2], bytes: 2097275 }); t.after(() => f.close());
  const alice = await f.connect(), bob = await f.connect(1), upload = await f.upload(alice); void upload.done.catch(() => {});
  await until(() => upload.snapshot().sentBytes >= 65536);
  await f.server.setBandwidth(alice.user.userId, { uploadBps: 65536, downloadBps: 65536 });
  const saved = await f.db.call('users.get', { userId: alice.user.userId }); assert.equal(saved?.uploadBps, 65536); assert.equal(saved?.authVersion, 1);
  const download = f.download(alice); void download.handle.done.catch(() => {});
  const other = await f.upload(bob); const completed = await other.done; assert.equal(completed.state, 'COMPLETED');
  assert.equal(alice.session.snapshot().state, 'authenticated'); assert.equal(f.server.bandwidthSnapshot(bob.user.userId)!.uploadBps, 4 * 1024 ** 2);
  const started = performance.now(); await Promise.all([upload.cancel(), download.handle.cancel()]);
  const cancellationMs = performance.now() - started; assert(cancellationMs < 2000);
  await until(() => f.server.stats().transfers?.activeTasks === 0);
  assert.equal(f.server.stats().transfers?.bandwidth?.scheduler.tasks, 0);
  assert.equal(f.server.stats().transfers?.bandwidth?.pendingUpload, 0);
  t.diagnostic(`BANDWIDTH_EVIDENCE ${JSON.stringify({ scenario: 'online-adjustment-cancel', userId: alice.user.userId,
    persistedRate: saved?.uploadBps, unrelatedUserRate: 4 * 1024 ** 2, cancellationMs, activeFinally: 0 })}`);
});
test('bandwidth audit failure with an unknown transport outcome keeps scheduling fenced', { timeout: 10000 }, async t => {
  const f = await createBandwidthFixture({ bytes: 2097275 }); t.after(() => f.close()); const client = await f.connect();
  const upload = await f.upload(client); void upload.done.catch(() => {}); await until(() => upload.snapshot().sentBytes >= 65536);
  const database = new Database(join(f.dataDir, 'metadata/metadata.db'));
  database.exec("CREATE TRIGGER deny_bandwidth BEFORE INSERT ON audit_events WHEN NEW.event='BANDWIDTH_CHANGED' BEGIN SELECT RAISE(ABORT,'fixture'); END");
  database.close();
  const call = f.db.call.bind(f.db);
  // A real INSERT fault occurs first; this explicit transport seam removes its
  // rollback proof. Unknown outcomes must retain the original fail-closed path.
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    try { return await call(command, input); }
    catch (error) { if (command === 'users.setBandwidth' && error instanceof DatabaseError && error.code === 'AUDIT_WRITE_FAILED')
      throw new DatabaseError('DB_UNAVAILABLE'); throw error; }
  };
  t.after(() => { f.db.call = call; });
  await assert.rejects(f.server.setBandwidth(client.user.userId, { uploadBps: 65536, downloadBps: 65536 }));
  assert.equal((await f.db.call('users.get', { userId: client.user.userId }))?.uploadBps, 4 * 1024 ** 2);
  assert.equal(f.server.stats().transfers?.bandwidth?.maintenance, true);
  await delay(100); const before = upload.snapshot().sendLimit; await delay(100); assert.equal(upload.snapshot().sendLimit, before);
  await upload.cancel();
  t.diagnostic(`BANDWIDTH_EVIDENCE ${JSON.stringify({ scenario: 'audit-failure-fence', userId: client.user.userId,
    persistedRate: 4 * 1024 ** 2, maintenance: true, newCreditAfterSettling: 0, transportReportedUnknownOutcome: true })}`);
});
