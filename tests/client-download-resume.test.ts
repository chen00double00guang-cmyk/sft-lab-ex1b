import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import fs, { type FileHandle } from 'node:fs/promises';
import { join } from 'node:path';
import { after, before, test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { SftServer } from '../apps/server/src/server.js';
import { SessionClient } from '../packages/client/src/session.js';
import { TransferClient, type DownloadProgress, type TransferClientOptions } from '../packages/client/src/transfers.js';
import { MessageType, type TransferFile } from '../packages/protocol/src/index.js';
import { PasswordService, createClientTrust } from '../packages/security/src/index.js';
import { LocalDownload, SourceFile, type DownloadBinding, type DownloadSelection } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { createTlsFixture, type TlsFixture } from './helpers/tls-fixture.js';

let tls: TlsFixture, workerUrl: URL, hashWorkerUrl: URL, credential: Awaited<ReturnType<PasswordService['hash']>>;
const password = 'download-resume-fixture-password';
const digest = (value: Uint8Array) => createHash('sha256').update(value).digest('hex');
before(async () => {
  tls = await createTlsFixture();
  await build({ entryPoints: { db: 'apps/server/src/db/worker.ts', hash: 'packages/storage/src/hash-worker.ts' },
    outdir: tls.directory, outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(join(tls.directory, 'db.mjs')); hashWorkerUrl = pathToFileURL(join(tls.directory, 'hash.mjs'));
  const passwords = new PasswordService(); credential = await passwords.hash(Buffer.from(password)); passwords.close();
});
after(async () => { await tls?.cleanup(); });
async function until(predicate: () => boolean | Promise<boolean>, timeout = 6000): Promise<void> {
  const deadline = performance.now() + timeout;
  while (performance.now() < deadline) { if (await predicate()) return; await delay(10); }
  assert.fail('Client download did not reach the expected boundary');
}
function gate() { let resolve!: () => void; const promise = new Promise<void>(done => { resolve = done; }); return { promise, resolve }; }
async function fixture(t: TestContext, options: TransferClientOptions = {}, resume = true) {
  const directory = await fs.mkdtemp(join(tls.directory, 'download-resume-')), dataDir = join(directory, 'data');
  const db = new DatabaseClient(join(dataDir, 'metadata/metadata.db'), { workerUrl, resources: { maxPayloadBytes: 32771 } });
  const user = await db.call('users.create', { username: 'alice', credential });
  const root = await db.call('directories.create', { parentId: null, name: 'download resume' });
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: root.dirId,
    actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  const hashes = new HashPool({ workerUrl: hashWorkerUrl }), logs: Array<{ event: string; code: string }> = [];
  const server = new SftServer({ identity: tls, database: db, dataDir, hashWorkerUrl, port: 0, enableResume: resume, log: value => logs.push(value) });
  const address = await server.start(), session = new SessionClient(undefined, { enableResume: resume });
  const connection = { ...address, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) };
  const observed = { dataBytes: 0, offsets: [] as number[] },
    control = { dropFinish: false, finishGate: null as ReturnType<typeof gate> | null }, attach = session.attachTransferHandler.bind(session);
  session.attachTransferHandler = (handler, onRequest) => attach(frame => {
    if (frame.header.type === MessageType.DATA) { observed.dataBytes += frame.payload.byteLength; observed.offsets.push(Number(frame.header.offset)); }
    return handler(frame);
  }, async frame => {
    if (control.dropFinish && frame.header.type === MessageType.FINISH) { session.disconnect(); return; }
    if (frame.header.type === MessageType.FINISH) await control.finishGate?.promise;
    await onRequest?.(frame);
  });
  const engine = new TransferClient(session, options), profileId = randomUUID();
  t.after(async () => { control.finishGate?.resolve(); session.disconnect(); await engine.close(); await server.stop(); await hashes.close(); await db.close(); });
  async function login() { await session.connect(connection); await session.loginPassword('alice', password); }
  await login();
  async function upload(content: Uint8Array) {
    const path = join(directory, randomUUID()); await fs.writeFile(path, content, { mode: 0o600 }); const stat = await fs.stat(path, { bigint: true });
    const source = await SourceFile.open(path, { dev: String(stat.dev), ino: String(stat.ino) });
    const result = await engine.upload(source, root.dirId, `${randomUUID()}.bin`, { hashPool: hashes }).done; assert(result.file); return result.file;
  }
  async function selection(): Promise<DownloadSelection> {
    const parent = await fs.mkdtemp(join(directory, 'saved-')), info = await fs.stat(parent, { bigint: true });
    return { destinationPath: join(parent, 'saved.bin'), parentIdentity: { dev: String(info.dev), ino: String(info.ino) } };
  }
  const downloadOptions = () => ({ hashPool: hashes, profileId, serverIdentity: session.acquireTransferChannel().serverIdentity! });
  const task = (transferId: string) => db.call('tasks.get', { userId: user.userId, expectedAuthVersion: 1, transferId });
  return { db, user, root, directory, dataDir, hashes, logs, server, session, engine, profileId, connection, login, upload, selection, downloadOptions, task, observed, control };
}
async function seed(f: Awaited<ReturnType<typeof fixture>>, file: TransferFile, content: Buffer, localOffset: number, remoteOffset: number,
  state: 'INTERRUPTED' | 'AWAITING_RECEIPT' = 'INTERRUPTED') {
  const actor = { userId: f.user.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
  const begun = await f.db.call('tasks.beginDownload', { ...actor, clientOperationId: randomUUID(), fileId: file.fileId, resumable: true });
  const ready = await f.db.call('tasks.ready', { ...actor, transferId: begun.task.transferId });
  const lease = { ...actor, transferId: begun.task.transferId, leaseEpoch: ready.lease.leaseEpoch };
  await f.db.call('tasks.start', lease);
  const selection = await f.selection(), binding: DownloadBinding = { profileId: f.profileId,
    serverIdentity: f.session.acquireTransferChannel().serverIdentity!, userId: f.user.userId, transferId: begun.task.transferId,
    clientOperationId: begun.task.clientOperationId, objectId: file.objectId, version: file.version, size: content.length, sha256: digest(content) };
  const local = await LocalDownload.create({ ...selection, binding, resumeContext: { leaseEpoch: lease.leaseEpoch,
    createdAtMs: begun.task.createdAtMs, expiresAtMs: begun.task.expiresAtMs! } });
  for (let offset = 0; offset < localOffset; offset += 65536) await local.write(offset, content.subarray(offset, Math.min(offset + 65536, localOffset)));
  await local.suspend();
  await f.db.call('tasks.checkpoint', { ...lease, durableOffset: String(remoteOffset), durablePrefixSha256: digest(content.subarray(0, remoteOffset)) });
  const task = state === 'AWAITING_RECEIPT' ? await f.db.call('tasks.awaitingReceipt', lease)
    : await f.db.call('tasks.suspend', { ...lease, state: 'INTERRUPTED' });
  return { selection, binding, task, lease, local, statePath: join(selection.destinationPath, '..', `.sft-${binding.transferId}`, 'state.json'),
    partPath: join(selection.destinationPath, '..', `.sft-${binding.transferId}`, 'content.part') };
}

test('a lost FINISH after complete durable DATA recovers publication under fresh READ authorization without DATA replay', { timeout: 20000 }, async t => {
  const f = await fixture(t), content = Buffer.alloc(524411, 0x29), file = await f.upload(content), target = await f.selection();
  let binding: DownloadBinding | undefined; const originalConnectionId = f.session.snapshot().connectionId;
  f.control.dropFinish = true;
  const handle = f.engine.download(file, target, { ...f.downloadOptions(), onBinding: async value => { binding = { ...value }; } });
  await assert.rejects(handle.done, { code: 'CONNECTION_CLOSED' });
  const task = await f.task(binding!.transferId); assert.equal(task.state, 'AWAITING_RECEIPT'); assert.equal(task.durableOffset, String(content.length));
  await assert.rejects(fs.access(target.destinationPath));
  await f.login(); f.control.dropFinish = false; f.observed.dataBytes = 0; f.observed.offsets.length = 0;
  const result = await f.engine.resumeDownload(target, binding!, f.downloadOptions()).done;
  assert.equal(result.task.state, 'COMPLETED'); assert.equal(result.task.leaseEpoch, '1'); assert.equal(result.receiptAcknowledged, true);
  assert.equal(f.observed.dataBytes, 0); const independent = digest(await fs.readFile(target.destinationPath)); assert.equal(independent, digest(content));
  t.diagnostic(`CLIENT_DOWNLOAD_RESUME_EVIDENCE ${JSON.stringify({ interruption: 'finish-lost', transferId: task.transferId,
    totalBytes: content.length, originalConnectionId, resumedConnectionId: f.session.snapshot().connectionId,
    localDurableOffset: content.length, remoteDurableOffset: content.length, startOffset: content.length,
    originalEpoch: task.leaseEpoch, resumedEpoch: result.task.leaseEpoch, resumedDataBytes: 0, independentSha256: independent, state: result.task.state })}`);
});

for (const linked of [false, true]) {
  test(`COMMITTING download recovers the original receipt with target linked=${linked}`, { timeout: 20000 }, async t => {
    const f = await fixture(t), content = Buffer.alloc(65539, 0x38), file = await f.upload(content);
    const saved = await seed(f, file, content, content.length, content.length, 'AWAITING_RECEIPT');
    const local = await LocalDownload.openRecovery(saved.selection, saved.binding);
    const link = fs.link.bind(fs), stop = t.mock.method(fs, 'link', async (...args: Parameters<typeof fs.link>) => {
      if (args[1] === saved.selection.destinationPath) { if (linked) await link(...args); throw Object.assign(new Error('publication boundary'), { code: 'EIO' }); }
      return link(...args);
    });
    await assert.rejects(local.publishRecovered(), { code: 'LOCAL_IO' }); stop.mock.restore(); await local.close();
    const before = JSON.parse(await fs.readFile(saved.statePath, 'utf8')) as { state: string; receiptId: string };
    assert.equal(before.state, 'COMMITTING');
    await f.session.logout(); await f.login();
    const result = await f.engine.resumeDownload(saved.selection, saved.binding, f.downloadOptions()).done;
    assert.equal(result.receipt.receiptId, before.receiptId); assert.equal(result.task.state, 'COMPLETED');
    assert.equal(f.observed.dataBytes, 0); assert.deepEqual(await fs.readFile(saved.selection.destinationPath), content);
  });
}

for (const completed of [false, true]) {
  test(`LOCAL_COMMITTED download reuses its original receipt with remote completed=${completed}`, { timeout: 20000 }, async t => {
    const f = await fixture(t), content = Buffer.from('saved result only'), file = await f.upload(content);
    const saved = await seed(f, file, content, content.length, content.length, 'AWAITING_RECEIPT');
    const local = await LocalDownload.openRecovery(saved.selection, saved.binding), proof = await local.publishRecovered(); await local.close();
    if (completed) await f.session.acquireTransferChannel().request(MessageType.RECEIPT, { ...proof },
      { transferId: Buffer.from(saved.binding.transferId.replaceAll('-', ''), 'hex') });
    await f.session.logout(); await f.login(); const requests: number[] = [], acquire = f.session.acquireTransferChannel.bind(f.session);
    f.session.acquireTransferChannel = () => { const channel = acquire(); return { ...channel, request: (type, metadata, options) => {
      requests.push(type); return channel.request(type, metadata, options);
    } }; };
    const result = await f.engine.resumeDownload(saved.selection, saved.binding, f.downloadOptions()).done;
    assert.equal(result.receipt.receiptId, proof.receiptId); assert.equal(result.task.state, 'COMPLETED'); assert.equal(result.receiptAcknowledged, true);
    assert.equal(f.observed.dataBytes, 0); assert.deepEqual(requests, [MessageType.TASK_STATUS, MessageType.RECEIPT]);
  });
}

test('first publication requires current READ and refuses an incomplete local file even when remote awaits receipt', { timeout: 20000 }, async t => {
  for (const revoke of [false, true]) {
    const f = await fixture(t), content = Buffer.alloc(65539, 0x3b), file = await f.upload(content);
    const saved = await seed(f, file, content, revoke ? content.length : 32771, content.length, 'AWAITING_RECEIPT');
    const before = await fs.readFile(saved.statePath);
    if (revoke) await f.db.call('acl.replace', { userId: f.user.userId, rules: [] });
    await assert.rejects(f.engine.resumeDownload(saved.selection, saved.binding, f.downloadOptions()).done,
      { code: revoke ? 'ACCESS_DENIED' : 'LOCAL_SIZE_MISMATCH' });
    const remote = await f.task(saved.task.transferId);
    assert(revoke ? ['AWAITING_RECEIPT', 'FAILED'].includes(remote.state) : remote.state === 'AWAITING_RECEIPT');
    if (remote.state === 'FAILED') assert.equal(remote.error?.code, 'ACCESS_DENIED');
    assert.deepEqual(await fs.readFile(saved.statePath), before);
    await assert.rejects(fs.access(saved.selection.destinationPath)); assert.equal(f.observed.dataBytes, 0);
  }
});

test('download PAUSE saves every accepted DATA byte before confirm and releases its activity slot', { timeout: 20000 }, async t => {
  let paused: Promise<DownloadProgress> | undefined;
  const f = await fixture(t, { onDownloadProgress: value => {
    if (value.phase === 'TRANSFERRING' && value.receivedBytes >= 65542 && !paused) paused = handle.pause();
  } });
  const originalConnectionId = f.session.snapshot().connectionId;
  const content = Buffer.alloc(2097275, 0x6b), file = await f.upload(content), selection = await f.selection();
  let binding: DownloadBinding | undefined;
  const handle = f.engine.download(file, selection, { ...f.downloadOptions(), onBinding: async value => { binding = { ...value }; } });
  await assert.rejects(handle.done, { code: 'DOWNLOAD_PAUSED' }); assert(paused); const saved = await paused;
  assert.equal(saved.phase, 'PAUSED'); assert.equal(saved.task?.state, 'PAUSED'); assert.equal(saved.localCommitted, false);
  const local = await LocalDownload.openRecovery(selection, binding!);
  assert.equal(local.snapshot().state, 'SUSPENDED'); assert.equal(local.snapshot().durableOffset, saved.receivedBytes);
  assert.equal(saved.durableOffset, saved.receivedBytes); assert.equal(saved.task?.durableOffset, String(saved.durableOffset));
  assert.equal(local.snapshot().durablePrefixSha256, digest(content.subarray(0, saved.durableOffset)));
  assert.equal(local.snapshot().leaseEpoch, '1'); await local.close();
  assert.deepEqual(await handle.pause(), saved); assert.equal(f.engine.stats().active, 0); assert.equal(f.engine.stats().routes, 0);
  await until(() => f.server.stats().transfers?.activeTasks === 0); await assert.rejects(fs.access(selection.destinationPath));
  assert.equal(f.session.snapshot().state, 'authenticated');
  await f.session.logout(); await f.login(); f.observed.dataBytes = 0; f.observed.offsets.length = 0;
  const result = await f.engine.resumeDownload(selection, binding!, f.downloadOptions()).done;
  assert.equal(result.task.state, 'COMPLETED'); assert.equal(result.task.transferId, saved.transferId);
  assert.equal(result.task.leaseEpoch, '2'); assert.equal(result.receiptAcknowledged, true);
  assert.equal(f.observed.offsets[0], saved.durableOffset); assert.equal(f.observed.dataBytes, content.length - saved.durableOffset);
  const independent = digest(await fs.readFile(selection.destinationPath)); assert.equal(independent, digest(content));
  t.diagnostic(`CLIENT_DOWNLOAD_RESUME_EVIDENCE ${JSON.stringify({ interruption: 'pause', transferId: saved.transferId,
    totalBytes: content.length, originalConnectionId, resumedConnectionId: f.session.snapshot().connectionId,
    localDurableOffset: saved.durableOffset, remoteDurableOffset: Number(saved.task!.durableOffset), startOffset: saved.durableOffset,
    originalEpoch: saved.task!.leaseEpoch, resumedEpoch: result.task.leaseEpoch, resumedDataBytes: f.observed.dataBytes,
    independentSha256: independent, state: result.task.state })}`);
});

test('download PAUSE waits for a pending local write and stops further WINDOW grants', { timeout: 20000 }, async t => {
  const entered = gate(), proceed = gate(), original = LocalDownload.prototype.write;
  t.after(() => proceed.resolve());
  t.mock.method(LocalDownload.prototype, 'write', async function (this: LocalDownload, offset: number, bytes: Uint8Array) {
    if (offset === 0) { entered.resolve(); await proceed.promise; } return original.call(this, offset, bytes);
  });
  const f = await fixture(t), file = await f.upload(Buffer.alloc(2097275, 0x71)), target = await f.selection();
  const requests: string[] = []; let windows = 0;
  const acquire = f.session.acquireTransferChannel.bind(f.session);
  f.session.acquireTransferChannel = () => { const channel = acquire(); return { ...channel,
    event: (type, metadata, options) => { if (type === MessageType.WINDOW) windows++; return channel.event(type, metadata, options); },
    request: (type, metadata, options) => { if (type === MessageType.PAUSE) requests.push(String(metadata.phase)); return channel.request(type, metadata, options); },
  }; };
  const handle = f.engine.download(file, target, f.downloadOptions()); await entered.promise;
  const paused = handle.pause(); await delay(50);
  assert.equal(handle.snapshot().phase, 'PAUSING'); assert.deepEqual(requests, ['request']); assert.equal(windows, 1);
  proceed.resolve(); assert.equal((await paused).phase, 'PAUSED'); await assert.rejects(handle.done, { code: 'DOWNLOAD_PAUSED' });
  assert.deepEqual(requests, ['request', 'confirm']); assert.equal(windows, 1); assert.equal(handle.snapshot().receivedBytes, handle.snapshot().durableOffset);
});

test('P1 download disconnect persists admitted writes as SUSPENDED without cancelling the remote task', { timeout: 20000 }, async t => {
  let disconnected = false;
  const f = await fixture(t, { onDownloadProgress: value => {
    if (value.receivedBytes >= 65542 && !disconnected) { disconnected = true; f.session.disconnect(); }
  } });
  const originalConnectionId = f.session.snapshot().connectionId;
  const content = Buffer.alloc(2097275, 0x4a), file = await f.upload(content), target = await f.selection(); let binding: DownloadBinding | undefined;
  const handle = f.engine.download(file, target, { ...f.downloadOptions(), onBinding: async value => { binding = { ...value }; } });
  await assert.rejects(handle.done, { code: 'CONNECTION_CLOSED' }); assert.equal(handle.snapshot().phase, 'INTERRUPTED');
  await until(async () => (await f.task(handle.snapshot().transferId!)).state === 'INTERRUPTED');
  const local = await LocalDownload.openRecovery(target, binding!);
  assert.equal(local.snapshot().state, 'SUSPENDED'); assert(local.snapshot().durableOffset >= 65542);
  const localDurableOffset = local.snapshot().durableOffset;
  assert.equal(local.snapshot().durablePrefixSha256, digest(content.subarray(0, localDurableOffset))); await local.close();
  assert.equal(f.engine.stats().active, 0); await assert.rejects(fs.access(target.destinationPath));
  const remote = await f.task(binding!.transferId), startOffset = Math.min(localDurableOffset, Number(remote.durableOffset));
  await f.login(); f.observed.dataBytes = 0; f.observed.offsets.length = 0;
  const result = await f.engine.resumeDownload(target, binding!, f.downloadOptions()).done;
  assert.equal(result.task.state, 'COMPLETED'); assert.equal(result.task.transferId, binding!.transferId);
  assert.equal(f.observed.offsets[0], startOffset); assert.equal(f.observed.dataBytes, content.length - startOffset);
  const independent = digest(await fs.readFile(target.destinationPath)); assert.equal(independent, digest(content));
  t.diagnostic(`CLIENT_DOWNLOAD_RESUME_EVIDENCE ${JSON.stringify({ interruption: 'disconnect', transferId: binding!.transferId,
    totalBytes: content.length, originalConnectionId, resumedConnectionId: f.session.snapshot().connectionId,
    localDurableOffset, remoteDurableOffset: Number(remote.durableOffset), startOffset,
    originalEpoch: remote.leaseEpoch, resumedEpoch: result.task.leaseEpoch, resumedDataBytes: f.observed.dataBytes,
    independentSha256: independent, state: result.task.state })}`);
});

for (const [total, localOffset, remoteOffset] of [[524411, 32771, 65542], [524411, 65542, 32771], [0, 0, 0], [65539, 65539, 65539]]) {
  test(`download resume uses the smaller durable point for total/local/remote ${total}/${localOffset}/${remoteOffset}`, { timeout: 20000 }, async t => {
    const f = await fixture(t), content = Buffer.alloc(total!, 0x3e), file = await f.upload(content);
    const saved = await seed(f, file, content, localOffset!, remoteOffset!), originalConnectionId = f.session.snapshot().connectionId;
    await f.session.logout(); await f.login(); f.observed.dataBytes = 0; f.observed.offsets.length = 0;
    const startOffset = Math.min(localOffset!, remoteOffset!), result = await f.engine.resumeDownload(saved.selection, saved.binding, f.downloadOptions()).done;
    assert.equal(result.task.state, 'COMPLETED'); assert.equal(result.task.transferId, saved.task.transferId); assert.equal(result.task.leaseEpoch, '2');
    assert.equal(result.receiptAcknowledged, true); assert.equal(f.observed.dataBytes, content.length - startOffset);
    assert.equal(f.observed.offsets[0], startOffset < content.length ? startOffset : undefined);
    const independent = digest(await fs.readFile(saved.selection.destinationPath)); assert.equal(independent, digest(content));
    t.diagnostic(`CLIENT_DOWNLOAD_RESUME_EVIDENCE ${JSON.stringify({ interruption: 'seeded-checkpoint', transferId: saved.task.transferId,
      totalBytes: content.length, originalConnectionId, resumedConnectionId: f.session.snapshot().connectionId,
      localDurableOffset: localOffset, remoteDurableOffset: remoteOffset, startOffset, originalEpoch: saved.task.leaseEpoch,
      resumedEpoch: result.task.leaseEpoch, resumedDataBytes: f.observed.dataBytes, independentSha256: independent, state: result.task.state })}`);
  });
}

test('download resume rejects account, profile and TLS server identity changes before local or network mutation', { timeout: 15000 }, async t => {
  const f = await fixture(t), content = Buffer.alloc(65539, 0x6f), file = await f.upload(content), saved = await seed(f, file, content, 32771, 32771);
  const before = await fs.readFile(saved.statePath), options = f.downloadOptions();
  for (const binding of [{ ...saved.binding, userId: randomUUID() }, { ...saved.binding, profileId: randomUUID() },
    { ...saved.binding, serverIdentity: 'b'.repeat(64) }]) {
    assert.throws(() => f.engine.resumeDownload(saved.selection, binding, options), error => ['DOWNLOAD_SCOPE', 'DOWNLOAD_BAD_INPUT'].includes((error as { code: string }).code));
  }
  assert.throws(() => f.engine.resumeDownload(saved.selection, saved.binding, { ...options, serverIdentity: 'b'.repeat(64) }), { code: 'DOWNLOAD_BAD_INPUT' });
  assert.deepEqual(await fs.readFile(saved.statePath), before); assert.deepEqual(await f.task(saved.task.transferId), saved.task);
  assert.equal(f.observed.dataBytes, 0);
});

for (const fault of ['corrupt', 'short', 'conflict', 'local-expired', 'remote-expired', 'revoke'] as const) {
  test(`download resume refuses ${fault} evidence without DATA or a published destination`, { timeout: 15000 }, async t => {
    const f = await fixture(t), content = Buffer.alloc(65539, 0x3c), file = await f.upload(content), saved = await seed(f, file, content, 32771, 32771);
    if (fault === 'corrupt') {
      const part = await fs.open(saved.partPath, 'r+'); try { await part.write(Buffer.from([0]), 0, 1, 0); await part.sync(); } finally { await part.close(); }
    } else if (fault === 'short') await fs.truncate(saved.partPath, 32770);
    else if (fault === 'conflict') await fs.writeFile(saved.selection.destinationPath, 'keep original');
    else if (fault === 'local-expired') {
      const record = JSON.parse(await fs.readFile(saved.statePath, 'utf8')) as Record<string, unknown>;
      record.createdAtMs = Date.now() - 2 * 86400000; record.lastProgressAtMs = record.createdAtMs;
      record.expiresAtMs = Number(record.createdAtMs) + 86400000; await fs.writeFile(saved.statePath, JSON.stringify(record));
    } else if (fault === 'remote-expired') {
      const Database = (await import('better-sqlite3')).default, raw = new Database(join(f.dataDir, 'metadata/metadata.db'));
      try { raw.prepare('UPDATE transfers SET expires_at_ms=created_at_ms WHERE id=?').run(saved.task.transferId); } finally { raw.close(); }
    } else await f.db.call('acl.replace', { userId: f.user.userId, rules: [] });
    const code = { corrupt: 'LOCAL_HASH_MISMATCH', short: 'LOCAL_SIZE_MISMATCH', conflict: 'LOCAL_CONFLICT',
      'local-expired': 'LOCAL_EXPIRED', 'remote-expired': 'TASK_EXPIRED', revoke: 'ACCESS_DENIED' }[fault];
    const handle = f.engine.resumeDownload(saved.selection, saved.binding, f.downloadOptions()); await assert.rejects(handle.done, { code });
    assert.equal(handle.snapshot().phase, 'FAILED'); assert.equal(f.observed.dataBytes, 0); assert.equal(f.engine.stats().active, 0);
    if (fault === 'conflict') assert.equal(await fs.readFile(saved.selection.destinationPath, 'utf8'), 'keep original');
    else await assert.rejects(fs.access(saved.selection.destinationPath));
  });
}

for (const fault of ['foreign-connection', 'bad-prefix'] as const) {
  test(`download resume refuses a ${fault} new lease before WINDOW grants or truncation`, { timeout: 15000 }, async t => {
    const f = await fixture(t), content = Buffer.alloc(524411, 0x2c), file = await f.upload(content), saved = await seed(f, file, content, 65542, 32771);
    const acquire = f.session.acquireTransferChannel.bind(f.session), before = await fs.readFile(saved.statePath); let injected = false, windows = 0;
    f.session.acquireTransferChannel = () => { const channel = acquire(); return { ...channel,
      request: (type, metadata, options) => channel.request(type, metadata, { ...options, onResponse: frame => {
        if (type === MessageType.RESUME && frame.metadata.lease && !injected) {
          injected = true; const changed = structuredClone(frame), lease = changed.metadata.lease as { connectionId: string };
          if (fault === 'foreign-connection') lease.connectionId = randomUUID();
          else (changed.metadata.task as { durablePrefixSha256: string }).durablePrefixSha256 = 'a'.repeat(64);
          options?.onResponse?.(changed);
        } else options?.onResponse?.(frame);
      } }),
      event: (type, metadata, options) => { if (type === MessageType.WINDOW) windows++; return channel.event(type, metadata, options); },
    }; };
    const handle = f.engine.resumeDownload(saved.selection, saved.binding, f.downloadOptions());
    await assert.rejects(handle.done, { code: fault === 'foreign-connection' ? 'BAD_FRAME' : 'LOCAL_HASH_MISMATCH' });
    assert(injected); assert.equal(windows, 0); assert.equal(f.observed.dataBytes, 0); assert.equal(handle.snapshot().phase, 'FAILED');
    assert.deepEqual(await fs.readFile(saved.statePath), before); assert.equal((await fs.stat(saved.partPath)).size, 65542);
  });
}

for (const boundary of ['after-truncate', 'after-reset-commit', 'lost-response'] as const) {
  test(`download resume disconnect at ${boundary} preserves evidence and requires a fresh third epoch`, { timeout: 20000 }, async t => {
    const f = await fixture(t), content = Buffer.alloc(524411, 0x7c), file = await f.upload(content), saved = await seed(f, file, content, 65542, 32771);
    const original = LocalDownload.prototype.resetForLease, acquire = f.session.acquireTransferChannel.bind(f.session); let injected = false, windows = 0;
    if (boundary !== 'lost-response') t.mock.method(LocalDownload.prototype, 'resetForLease', async function (this: LocalDownload, ...args: Parameters<LocalDownload['resetForLease']>) {
      if (injected) return original.apply(this, args);
      injected = true;
      if (boundary === 'after-truncate') {
        const part = (this as unknown as { part: FileHandle }).part, truncate = part.truncate.bind(part);
        part.truncate = async size => { await truncate(size); f.session.disconnect(); };
      }
      const result = await original.apply(this, args);
      if (boundary === 'after-reset-commit') f.session.disconnect();
      return result;
    });
    f.session.acquireTransferChannel = () => { const channel = acquire(); return { ...channel,
      request: (type, metadata, options) => channel.request(type, metadata, { ...options, onResponse: frame => {
        if (boundary === 'lost-response' && type === MessageType.RESUME && frame.metadata.lease && !injected) {
          injected = true; channel.close('CONNECTION_CLOSED'); return;
        }
        options?.onResponse?.(frame);
      } }),
      event: (type, metadata, options) => { if (type === MessageType.WINDOW) windows++; return channel.event(type, metadata, options); },
    }; };
    const handle = f.engine.resumeDownload(saved.selection, saved.binding, f.downloadOptions()); await assert.rejects(handle.done, { code: 'CONNECTION_CLOSED' });
    assert(injected); assert.equal(handle.snapshot().phase, 'INTERRUPTED'); assert.equal(windows, 0); assert.equal(f.observed.dataBytes, 0);
    await until(async () => (await f.task(saved.task.transferId)).state === 'INTERRUPTED');
    assert.equal((await f.task(saved.task.transferId)).leaseEpoch, '2');
    const record = JSON.parse(await fs.readFile(saved.statePath, 'utf8')) as { state: string; leaseEpoch: string };
    if (boundary === 'after-truncate') { assert.equal(record.state, 'RESETTING'); assert.equal(record.leaseEpoch, '1'); assert.equal((await fs.stat(saved.partPath)).size, 32771); }
    else assert.equal(record.leaseEpoch, boundary === 'lost-response' ? '1' : '2');
    await f.login();
    const result = await f.engine.resumeDownload(saved.selection, saved.binding, f.downloadOptions()).done;
    assert.equal(result.task.state, 'COMPLETED'); assert.equal(result.task.leaseEpoch, '3'); assert.equal(f.observed.offsets[0], 32771);
    assert.equal(f.observed.dataBytes, content.length - 32771); assert.equal(digest(await fs.readFile(saved.selection.destinationPath)), digest(content));
  });
}

test('P0 download pause and resume are rejected locally while its original transfer completes', { timeout: 15000 }, async t => {
  const f = await fixture(t, {}, false), content = Buffer.alloc(65539, 0x5a), file = await f.upload(content), target = await f.selection();
  let binding: DownloadBinding | undefined;
  const handle = f.engine.download(file, target, { ...f.downloadOptions(), onBinding: async value => { binding = { ...value }; } });
  await assert.rejects(handle.pause(), { code: 'RESUME_DISABLED' }); assert.equal((await handle.done).task.state, 'COMPLETED');
  assert.throws(() => f.engine.resumeDownload(target, binding!, f.downloadOptions()), { code: 'RESUME_DISABLED' });
});

test('a real P1 publication I/O failure retains COMMITTING and AWAITING_RECEIPT for the original receipt recovery', { timeout: 15000 }, async t => {
  const f = await fixture(t), content = Buffer.alloc(65539, 0x41), file = await f.upload(content), target = await f.selection();
  const link = fs.link.bind(fs); let binding: DownloadBinding | undefined;
  const stop = t.mock.method(fs, 'link', async (...args: Parameters<typeof fs.link>) => {
    if (args[1] === target.destinationPath) throw Object.assign(new Error('publication failure'), { code: 'EIO' });
    return link(...args);
  });
  const handle = f.engine.download(file, target, { ...f.downloadOptions(), onBinding: async value => { binding = { ...value }; } });
  await assert.rejects(handle.done, { code: 'LOCAL_IO' }); stop.mock.restore();
  const record = JSON.parse(await fs.readFile(join(target.destinationPath, '..', `.sft-${binding!.transferId}`, 'state.json'), 'utf8')) as { state: string; receiptId: string };
  assert.equal(record.state, 'COMMITTING'); assert.equal((await f.task(binding!.transferId)).state, 'AWAITING_RECEIPT');
  await f.session.logout(); await f.login(); f.observed.dataBytes = 0;
  const result = await f.engine.resumeDownload(target, binding!, f.downloadOptions()).done;
  assert.equal(result.receipt.receiptId, record.receiptId); assert.equal(result.receiptAcknowledged, true); assert.equal(f.observed.dataBytes, 0);
  assert.equal(digest(await fs.readFile(target.destinationPath)), digest(content));
});

test('a pause that loses the race to AWAITING_RECEIPT refuses pause while allowing publication to finish', { timeout: 15000 }, async t => {
  const f = await fixture(t), content = Buffer.alloc(65539, 0x42), file = await f.upload(content), target = await f.selection();
  f.control.finishGate = gate();
  const acquire = f.session.acquireTransferChannel.bind(f.session); let paused: Promise<DownloadProgress> | undefined;
  f.session.acquireTransferChannel = () => { const channel = acquire(); return { ...channel,
    event: async (type, metadata, options) => {
      await channel.event(type, metadata, options);
      if (type === MessageType.CHECKPOINT && options.offset === BigInt(content.length) && !paused) {
        await until(async () => (await f.task(handle.snapshot().transferId!)).state === 'AWAITING_RECEIPT');
        paused = handle.pause(); void paused.catch(() => undefined);
      }
    },
  }; };
  const handle = f.engine.download(file, target, f.downloadOptions()), result = await handle.done;
  assert(paused); await assert.rejects(paused, { code: 'BAD_STATE' }); assert.equal(result.task.state, 'COMPLETED');
  assert.equal(digest(await fs.readFile(target.destinationPath)), digest(content)); f.control.finishGate.resolve();
});

test('cancel during download PAUSING drains its accepted writes and persists cancellation instead of PAUSED', { timeout: 15000 }, async t => {
  const entered = gate(), proceed = gate(), original = LocalDownload.prototype.write; t.after(() => proceed.resolve());
  t.mock.method(LocalDownload.prototype, 'write', async function (this: LocalDownload, ...args: Parameters<LocalDownload['write']>) {
    if (args[0] === 0) { entered.resolve(); await proceed.promise; } return original.apply(this, args);
  });
  const f = await fixture(t), file = await f.upload(Buffer.alloc(2097275, 0x43)), target = await f.selection();
  const handle = f.engine.download(file, target, f.downloadOptions()); await entered.promise;
  const paused = assert.rejects(handle.pause(), { code: 'TRANSFER_CANCELLED' });
  await until(async () => (await f.task(handle.snapshot().transferId!)).state === 'PAUSING');
  const cancelled = handle.cancel(); proceed.resolve(); await paused;
  await assert.rejects(handle.done, { code: 'TRANSFER_CANCELLED' }); assert.equal((await cancelled).phase, 'CANCELLED');
  assert.equal((await f.task(handle.snapshot().transferId!)).state, 'CANCELLED'); await assert.rejects(fs.access(target.destinationPath));
});

test('download preparation polls one immutable resume operation without granting WINDOW early', { timeout: 15000 }, async t => {
  const f = await fixture(t), content = Buffer.alloc(524411, 0x44), file = await f.upload(content), saved = await seed(f, file, content, 65542, 32771);
  const entered = gate(), proceed = gate(), requests: string[] = []; t.after(() => proceed.resolve());
  const original = HashPool.prototype.hash, acquire = f.session.acquireTransferChannel.bind(f.session); let windows = 0;
  t.mock.method(HashPool.prototype, 'hash', async function (this: HashPool, ...args: Parameters<HashPool['hash']>) {
    if (args[1].mode === 'prefix') { entered.resolve(); await proceed.promise; } return original.apply(this, args);
  });
  f.session.acquireTransferChannel = () => { const channel = acquire(); return { ...channel,
    request: (type, metadata, options) => { if (type === MessageType.RESUME) requests.push(JSON.stringify(metadata)); return channel.request(type, metadata, options); },
    event: (type, metadata, options) => { if (type === MessageType.WINDOW) windows++; return channel.event(type, metadata, options); },
  }; };
  const handle = f.engine.resumeDownload(saved.selection, saved.binding, f.downloadOptions()); await entered.promise;
  await until(() => requests.length >= 2); assert.equal(windows, 0); assert.equal(f.observed.dataBytes, 0);
  assert.equal((await f.task(saved.task.transferId)).leaseEpoch, '1');
  proceed.resolve(); const result = await handle.done; assert.equal(result.task.leaseEpoch, '2'); assert.equal(result.task.state, 'COMPLETED');
  assert.equal(new Set(requests).size, 1); assert.equal(f.observed.dataBytes, content.length - 32771);
});
