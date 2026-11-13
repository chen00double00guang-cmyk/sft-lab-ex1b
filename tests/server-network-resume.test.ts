import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { after, before, test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import type { DbCommand, DbCommands } from '../apps/server/src/db/types.js';
import { SftServer } from '../apps/server/src/server.js';
import { bytes } from '../apps/server/src/transfers/common.js';
import { MessageType, createSuccessMetadata, validateG1Response, validateG2Response, validateResumeResponse,
  type Frame, type JsonObject, type ResumeRequestMetadata, type TaskSnapshot } from '../packages/protocol/src/index.js';
import { PasswordService, connectVerifiedTls, createClientTrust } from '../packages/security/src/index.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { ServerFiles } from '../packages/storage/src/server-files.js';
import { WireConnection } from '../packages/transport/src/connection.js';
import { createTlsFixture, type TlsFixture } from './helpers/tls-fixture.js';

const digest = (value: Uint8Array) => createHash('sha256').update(value).digest('hex');
let tls: TlsFixture, workerUrl: URL, hashWorkerUrl: URL, credential: Awaited<ReturnType<PasswordService['hash']>>;
const password = 'network-resume-fixture-password';
before(async () => {
  tls = await createTlsFixture();
  await build({ entryPoints: { db: 'apps/server/src/db/worker.ts', hash: 'packages/storage/src/hash-worker.ts' },
    outdir: tls.directory, outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(join(tls.directory, 'db.mjs')); hashWorkerUrl = pathToFileURL(join(tls.directory, 'hash.mjs'));
  const passwords = new PasswordService(); credential = await passwords.hash(Buffer.from(password)); passwords.close();
});
after(async () => { await tls?.cleanup(); });
async function until(predicate: () => boolean | Promise<boolean>, timeout = 6000) {
  const deadline = performance.now() + timeout;
  while (performance.now() < deadline) { if (await predicate()) return; await delay(10); }
  assert.fail('Network resume condition did not become true before deadline');
}
function gate() { let resolve!: () => void; const promise = new Promise<void>(done => { resolve = done; }); return { promise, resolve }; }

async function fixture(t: TestContext, enabled = true) {
  const directory = await fs.mkdtemp(join(tls.directory, 'network-')), dataDir = join(directory, 'data');
  const db = new DatabaseClient(join(dataDir, 'metadata/metadata.db'), { workerUrl, resources: { maxPayloadBytes: 32771 } });
  const user = await db.call('users.create', { username: 'alice', credential });
  const root = await db.call('directories.create', { parentId: null, name: '网络续传' });
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: root.dirId,
    actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  const content = Buffer.from(Array.from({ length: 512 * 1024 + 123 }, (_, i) => (i * 31 + Math.floor(i / 257)) & 0xff));
  const files = await ServerFiles.open(dataDir), actor = { userId: user.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
  const begun = await db.call('tasks.beginUpload', { ...actor, clientOperationId: randomUUID(), dirId: root.dirId,
    name: '固定下载源.bin', size: String(content.length), sha256: digest(content) });
  const file = await files.createStaging(begun.task.transferId); await file.writeFile(content); await file.sync(); await file.close();
  const ready = await db.call('tasks.ready', { ...actor, transferId: begun.task.transferId });
  const leaseActor = { ...actor, transferId: begun.task.transferId, leaseEpoch: ready.lease.leaseEpoch };
  await db.call('tasks.start', leaseActor); await db.call('tasks.checkpoint', { ...leaseActor,
    durableOffset: String(content.length), durablePrefixSha256: digest(content) });
  await db.call('tasks.verifying', leaseActor);
  const proof = { verifiedSize: String(content.length), verifiedSha256: digest(content) };
  const committing = await db.call('tasks.committing', { ...leaseActor, ...proof }); await files.publish(begun.task.transferId, committing.intent.objectId);
  const completed = await db.call('tasks.commitUpload', { ...leaseActor, ...proof, objectId: committing.intent.objectId }); assert(completed.file);
  await files.removeStaging(begun.task.transferId); await db.call('tasks.cleanupComplete', { transferId: begun.task.transferId });
  const logs: Array<{ event: string; code: string }> = [];
  const server = new SftServer({ identity: tls, database: db, dataDir, hashWorkerUrl, port: 0, enableResume: enabled, log: value => logs.push(value) });
  const address = await server.start(), clients: WireConnection[] = [];
  t.after(async () => { for (const client of clients) client.close(); await server.stop(); await db.close(); });
  const task = (transferId: string) => db.call('tasks.get', { userId: user.userId, expectedAuthVersion: 1, transferId });
  async function connect(negotiate = true, username = 'alice') {
    const socket = await connectVerifiedTls({ ...address, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) });
    const events: Frame[] = [], received: Array<{ offset: number; payload: Buffer; epoch: string }> = [];
    let uploadBytes = 0;
    const wire = new WireConnection(socket, 'client', {
      onEvent: frame => { events.push(frame); if (frame.header.type === MessageType.DATA) received.push({ offset: Number(frame.header.offset),
        payload: Buffer.from(frame.payload), epoch: String(frame.metadata.leaseEpoch) }); },
      onRequest: async (frame, connection) => {
        if (frame.header.type === MessageType.FINISH) await connection.respond(frame,
          { ...createSuccessMetadata(), leaseEpoch: frame.metadata.leaseEpoch!, state: 'VERIFYING' });
        else if (frame.header.type === MessageType.PING) await connection.respond(frame, { ...createSuccessMetadata(), nonce: frame.metadata.nonce! });
        else if (frame.header.type === MessageType.GOAWAY) await connection.respond(frame, createSuccessMetadata());
      },
    });
    clients.push(wire);
    const hello = validateG1Response(await wire.request(MessageType.HELLO, { version: 1, clientName: 'resume-test',
      capabilities: negotiate ? ['password', 'resume'] : ['password'] }), 'server');
    assert.equal(hello.type, MessageType.HELLO); if (hello.type !== MessageType.HELLO) throw new Error('HELLO failed');
    const auth = validateG1Response(await wire.request(MessageType.AUTH_PASSWORD, { username, password }), 'server');
    assert.equal(auth.type, MessageType.AUTH_PASSWORD);
    async function data(task: TaskSnapshot, epoch: string, start: number, end: number) {
      let offset = start;
      while (offset < end) {
        const count = Math.min(32771, end - offset);
        await until(() => events.some(frame => frame.header.type === MessageType.WINDOW && frame.metadata.leaseEpoch === epoch
          && Number(frame.metadata.sendLimit) >= offset + count));
        const payload = content.subarray(offset, offset + count);
        await wire.event(MessageType.DATA, { leaseEpoch: epoch }, { transferId: bytes(task.transferId), offset: BigInt(offset), payload });
        uploadBytes += count; offset += count;
      }
    }
    async function resume(task: TaskSnapshot, request: ResumeRequestMetadata) {
      const deadline = performance.now() + 8000;
      for (;;) {
        const response = validateResumeResponse(await wire.request(MessageType.RESUME, request, { transferId: bytes(task.transferId) }), 'server');
        if (response.type === MessageType.ERROR) throw Object.assign(new Error(response.metadata.code), { code: response.metadata.code });
        assert.equal(response.type, MessageType.RESUME);
        if (response.type !== MessageType.RESUME) throw new Error('Unexpected response');
        if (response.metadata.lease) return response.metadata;
        assert(performance.now() < deadline, 'A usable lease must eventually become available'); await delay(70);
      }
    }
    const response = (type: MessageType, metadata: JsonObject, id: string) => wire.request(type, metadata, { transferId: bytes(id) });
    return { wire, hello: hello.metadata, events, received, data, resume, response, uploadBytes: () => uploadBytes };
  }
  const resumeRequest = (task: TaskSnapshot, offset = Number(task.durableOffset)): ResumeRequestMetadata => {
    const common = { resumeOperationId: randomUUID(), expectedLeaseEpoch: task.leaseEpoch, clientOperationId: task.clientOperationId,
      size: task.size, sha256: task.sha256 };
    return task.direction === 'upload' ? { ...common, direction: 'upload' } : { ...common, direction: 'download',
      objectId: task.file.objectId, version: task.file.version, durableOffset: String(offset), durablePrefixSha256: digest(content.subarray(0, offset)) };
  };
  async function upload(client: Awaited<ReturnType<typeof connect>>) {
    const response = validateG2Response(await client.wire.request(MessageType.UPLOAD_BEGIN, { clientOperationId: randomUUID(), dirId: root.dirId,
      name: `${randomUUID()}.bin`, size: String(content.length), sha256: digest(content) }), 'server');
    assert.equal(response.type, MessageType.UPLOAD_BEGIN);
    if (response.type !== MessageType.UPLOAD_BEGIN || !response.metadata.lease) throw new Error('Missing upload lease');
    return { task: response.metadata.task, lease: response.metadata.lease };
  }
  async function download(client: Awaited<ReturnType<typeof connect>>) {
    const request = { clientOperationId: randomUUID(), fileId: completed.file!.fileId };
    for (;;) {
      const response = validateG2Response(await client.wire.request(MessageType.DOWNLOAD_BEGIN, request), 'server');
      assert.equal(response.type, MessageType.DOWNLOAD_BEGIN);
      if (response.type !== MessageType.DOWNLOAD_BEGIN) throw new Error('Missing download');
      if (response.metadata.lease) return { task: response.metadata.task, lease: response.metadata.lease };
      await delay(70);
    }
  }
  async function syncLocal(path: string, content: Buffer) {
    const local = await fs.open(path, 'w', 0o600); try { await local.writeFile(content); await local.sync(); } finally { await local.close(); }
  }
  return { directory, dataDir, db, server, logs, user, root, content, files, connect, task, resumeRequest, upload, download, syncLocal };
}

for (const mode of ['pause', 'disconnect', 'takeover'] as const) {
  test(`real TLS upload resumes from a non-block checkpoint after ${mode}, replay never reinstalls`, { timeout: 20000 }, async t => {
    const f = await fixture(t), old = await f.connect(), upload = await f.upload(old), offset = 65539;
    assert(old.hello.capabilities.includes('resume'));
    await old.data(upload.task, upload.lease.leaseEpoch, 0, offset);
    if (mode === 'pause') {
      const paused = validateResumeResponse(await old.response(MessageType.PAUSE, { phase: 'request', leaseEpoch: upload.lease.leaseEpoch }, upload.task.transferId), 'server');
      assert.equal(paused.type, MessageType.PAUSE);
    } else await until(async () => Number((await f.task(upload.task.transferId)).durableOffset) === offset);
    let next = old;
    if (mode === 'disconnect') { old.wire.close(); await until(async () => (await f.task(upload.task.transferId)).state === 'INTERRUPTED'); next = await f.connect(); }
    if (mode === 'takeover') next = await f.connect();
    const request = f.resumeRequest(await f.task(upload.task.transferId)), resumed = await next.resume(upload.task, request), lease = resumed.lease!;
    assert.equal(lease.startOffset, String(offset)); assert.equal(lease.leaseEpoch, '2'); assert.equal(lease.connectionId, next.hello.connectionId);
    assert.equal(resumed.task.state, 'READY');
    if (mode === 'takeover') {
      await old.wire.event(MessageType.DATA, { leaseEpoch: upload.lease.leaseEpoch }, { transferId: bytes(upload.task.transferId), offset: BigInt(offset), payload: Buffer.alloc(17) });
      const ping = validateG1Response(await old.wire.request(MessageType.PING, { nonce: randomUUID().replaceAll('-', '') }), 'server'); assert.equal(ping.type, MessageType.PING);
      assert.equal((await f.task(upload.task.transferId)).durableOffset, String(offset));
      const foreign = validateResumeResponse(await old.response(MessageType.RESUME, request, upload.task.transferId), 'server');
      assert.equal(foreign.type, MessageType.ERROR); assert.equal(foreign.metadata.code, 'STALE_LEASE');
    }
    const before = next.uploadBytes();
    await next.data(upload.task, lease.leaseEpoch, offset, offset + 32771);
    await until(async () => Number((await f.task(upload.task.transferId)).durableOffset) > offset);
    // A DB read can observe the checkpoint before its ACK and follow-up WINDOW
    // finish traversing TLS. Establish that real wire boundary before measuring
    // whether the subsequent replay emits any new grant.
    const resumeWindows = () => next.events.filter(event => event.header.type === MessageType.WINDOW && event.metadata.leaseEpoch === lease.leaseEpoch).length;
    await until(() => resumeWindows() === 2);
    const windows = resumeWindows();
    const replay = validateResumeResponse(await next.response(MessageType.RESUME, request, upload.task.transferId), 'server');
    assert.equal(replay.type, MessageType.RESUME); assert.deepEqual(replay.metadata, resumed);
    assert.equal(resumeWindows(), windows);
    await next.data(upload.task, lease.leaseEpoch, offset + 32771, f.content.length);
    await next.response(MessageType.FINISH, { leaseEpoch: lease.leaseEpoch, size: upload.task.size, sha256: upload.task.sha256 }, upload.task.transferId);
    await until(async () => (await f.task(upload.task.transferId)).state === 'COMPLETED');
    const completed = await f.task(upload.task.transferId); assert(completed.file);
    const saved = await fs.readFile(join(f.dataDir, 'objects', completed.file.objectId.slice(0, 2), completed.file.objectId));
    assert.deepEqual(saved, f.content); assert.equal(digest(saved), upload.task.sha256);
    assert.equal(next.uploadBytes() - before, f.content.length - offset);
    await until(() => f.server.stats().transfers?.activeTasks === 0); assert.equal(f.server.stats().transfers?.reservedBytes, 0);
    assert(!f.logs.some(value => value.event === 'TRANSFER_RESUME_FAILED'));
    t.diagnostic(`NETWORK_RESUME_EVIDENCE ${JSON.stringify({ direction: 'upload', interruption: mode, transferId: upload.task.transferId,
      originalConnectionId: old.hello.connectionId, resumedConnectionId: next.hello.connectionId, totalBytes: f.content.length,
      durableOffset: offset, resumedDataBytes: next.uploadBytes() - before, originalEpoch: upload.lease.leaseEpoch,
      resumedEpoch: lease.leaseEpoch, expectedSha256: upload.task.sha256, independentSha256: digest(saved), state: completed.state })}`);
  });
}

for (const mode of ['pause', 'disconnect', 'takeover'] as const) {
  test(`real TLS download resumes at the smaller verified checkpoint after ${mode}`, { timeout: 20000 }, async t => {
    const f = await fixture(t), old = await f.connect(), download = await f.download(old), remoteOffset = 65542, localOffset = 32771;
    const objectPath = join(f.dataDir, 'objects', download.task.file.objectId.slice(0, 2), download.task.file.objectId);
    const before = await fs.stat(objectPath, { bigint: true }), path = join(f.directory, 'local-download.part');
    await old.wire.event(MessageType.WINDOW, { leaseEpoch: download.lease.leaseEpoch, sendLimit: String(remoteOffset) }, { transferId: bytes(download.task.transferId) });
    await until(() => old.received.reduce((sum, chunk) => sum + chunk.payload.length, 0) === remoteOffset);
    await f.syncLocal(path, Buffer.concat(old.received.map(chunk => chunk.payload)));
    await old.wire.event(MessageType.CHECKPOINT, { leaseEpoch: download.lease.leaseEpoch, durablePrefixSha256: digest(await fs.readFile(path)) },
      { transferId: bytes(download.task.transferId), offset: BigInt(remoteOffset) });
    await until(async () => (await f.task(download.task.transferId)).durableOffset === String(remoteOffset));
    if (mode === 'pause') {
      const response = validateResumeResponse(await old.response(MessageType.PAUSE, { phase: 'request', leaseEpoch: download.lease.leaseEpoch }, download.task.transferId), 'server');
      assert.equal(response.type, MessageType.PAUSE);
      const confirmed = validateResumeResponse(await old.response(MessageType.PAUSE, { phase: 'confirm', leaseEpoch: download.lease.leaseEpoch,
        durableOffset: String(remoteOffset), durablePrefixSha256: digest(f.content.subarray(0, remoteOffset)) }, download.task.transferId), 'server');
      assert.equal(confirmed.type, MessageType.PAUSE);
    }
    let next = old;
    if (mode === 'disconnect') { old.wire.close(); await until(async () => (await f.task(download.task.transferId)).state === 'INTERRUPTED'); next = await f.connect(); }
    if (mode === 'takeover') next = await f.connect();
    // The local recovery evidence can legitimately be behind the server ACK.
    await f.syncLocal(path, f.content.subarray(0, localOffset));
    const request = f.resumeRequest(await f.task(download.task.transferId), localOffset), resumed = await next.resume(download.task, request), lease = resumed.lease!;
    assert.equal(lease.startOffset, String(localOffset)); assert.equal(lease.leaseEpoch, '2');
    const first = next.received.length;
    await next.wire.event(MessageType.WINDOW, { leaseEpoch: lease.leaseEpoch, sendLimit: download.task.size }, { transferId: bytes(download.task.transferId) });
    await until(() => next.received.slice(first).reduce((sum, chunk) => sum + chunk.payload.length, 0) === f.content.length - localOffset);
    const suffix = next.received.slice(first); assert.equal(suffix[0]?.offset, localOffset);
    assert(suffix.every(chunk => chunk.epoch === lease.leaseEpoch));
    const assembled = Buffer.concat([await fs.readFile(path), ...suffix.map(chunk => chunk.payload)]); await f.syncLocal(path, assembled);
    const actual = await fs.readFile(path); assert.deepEqual(actual, f.content); assert.equal(digest(actual), download.task.sha256);
    await next.wire.event(MessageType.CHECKPOINT, { leaseEpoch: lease.leaseEpoch, durablePrefixSha256: digest(actual) },
      { transferId: bytes(download.task.transferId), offset: BigInt(actual.length) });
    await until(async () => (await f.task(download.task.transferId)).state === 'AWAITING_RECEIPT');
    const receipt = { receiptId: randomUUID(), objectId: download.task.file.objectId, version: download.task.file.version, size: download.task.size, sha256: digest(actual) };
    const received = validateG2Response(await next.response(MessageType.RECEIPT, receipt, download.task.transferId), 'server');
    assert.equal(received.type, MessageType.RECEIPT); assert.equal((await f.task(download.task.transferId)).state, 'COMPLETED');
    const after = await fs.stat(objectPath, { bigint: true }); for (const field of ['ino', 'size', 'mtimeNs', 'ctimeNs'] as const) assert.equal(after[field], before[field]);
    await until(() => f.server.stats().transfers?.activeTasks === 0); assert.equal(f.server.stats().transfers?.reservedBytes, 0);
    t.diagnostic(`NETWORK_RESUME_EVIDENCE ${JSON.stringify({ direction: 'download', interruption: mode, transferId: download.task.transferId,
      originalConnectionId: old.hello.connectionId, resumedConnectionId: next.hello.connectionId, totalBytes: f.content.length,
      serverCheckpoint: remoteOffset, localCheckpoint: localOffset, durableOffset: Number(lease.startOffset),
      resumedDataBytes: suffix.reduce((sum, chunk) => sum + chunk.payload.length, 0), firstDataOffset: suffix[0]?.offset,
      resumedEpoch: lease.leaseEpoch, expectedSha256: download.task.sha256, independentSha256: digest(actual),
      objectIdentityUnchanged: ['ino', 'size', 'mtimeNs', 'ctimeNs'].every(field => before[field as keyof typeof before] === after[field as keyof typeof after]), state: 'COMPLETED' })}`);
  });
}

test('a preparation lasting beyond ten seconds releases handlers, deduplicates and observes cancellation', { timeout: 22000 }, async t => {
  const f = await fixture(t), client = await f.connect(), upload = await f.upload(client), offset = 32771;
  await client.data(upload.task, upload.lease.leaseEpoch, 0, offset);
  await client.response(MessageType.PAUSE, { phase: 'request', leaseEpoch: upload.lease.leaseEpoch }, upload.task.transferId);
  const entered = gate(), proceed = gate(), original = HashPool.prototype.hash; let scans = 0;
  t.mock.method(HashPool.prototype, 'hash', async function (this: HashPool, ...args: Parameters<HashPool['hash']>) {
    if (args[1].mode === 'prefix') { scans++; entered.resolve(); await proceed.promise; }
    return original.apply(this, args);
  });
  const request = f.resumeRequest(await f.task(upload.task.transferId)), start = performance.now();
  try {
    const initial = validateResumeResponse(await client.response(MessageType.RESUME, request, upload.task.transferId), 'server');
    assert(performance.now() - start < 2000); assert.equal(initial.type, MessageType.RESUME);
    if (initial.type !== MessageType.RESUME) throw new Error('Missing preparation'); assert.equal(initial.metadata.lease, null);
    await entered.promise;
    for (let i = 0; i < 4; i++) await client.response(MessageType.RESUME, request, upload.task.transferId);
    await delay(10_100);
    const ping = validateG1Response(await client.wire.request(MessageType.PING, { nonce: randomUUID().replaceAll('-', '') }), 'server'); assert.equal(ping.type, MessageType.PING);
    assert.equal(scans, 1);
    await client.response(MessageType.CANCEL, {}, upload.task.transferId); proceed.resolve();
    await until(async () => (await f.task(upload.task.transferId)).state === 'CANCELLED');
    const terminal = validateResumeResponse(await client.response(MessageType.RESUME, request, upload.task.transferId), 'server');
    assert.equal(terminal.type, MessageType.RESUME);
    if (terminal.type === MessageType.RESUME) { assert.equal(terminal.metadata.task.state, 'CANCELLED'); assert.equal(terminal.metadata.lease, null); }
    await until(() => f.server.stats().transfers?.activeTasks === 0);
  } finally { proceed.resolve(); }
});

test('disconnect immediately after durable reset commit leaves an interrupted new epoch without credit', { timeout: 15000 }, async t => {
  const f = await fixture(t), client = await f.connect(), upload = await f.upload(client);
  await client.data(upload.task, upload.lease.leaseEpoch, 0, 32771);
  await client.response(MessageType.PAUSE, { phase: 'request', leaseEpoch: upload.lease.leaseEpoch }, upload.task.transferId);
  const call = f.db.call.bind(f.db), committed = gate();
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    const result = await call(command, input);
    if (command === 'tasks.resetCommit') { client.wire.close(); await until(() => f.server.stats().admission.connected === 0); committed.resolve(); }
    return result;
  };
  t.after(() => { f.db.call = call; });
  await client.response(MessageType.RESUME, f.resumeRequest(await f.task(upload.task.transferId)), upload.task.transferId);
  await committed.promise;
  await until(async () => (await f.task(upload.task.transferId)).state === 'INTERRUPTED');
  assert.equal((await f.task(upload.task.transferId)).leaseEpoch, '2'); assert.equal(f.server.stats().transfers?.activeTasks, 0);
  assert.equal(f.server.stats().transfers?.reservedBytes, 0);
});

test('a lost internal reset commit reply cannot leave an ownerless READY lease', { timeout: 18000 }, async t => {
  const f = await fixture(t), client = await f.connect(), begun = await f.upload(client);
  await client.data(begun.task, begun.lease.leaseEpoch, 0, 32771);
  await client.response(MessageType.PAUSE, { phase: 'request', leaseEpoch: begun.lease.leaseEpoch }, begun.task.transferId);
  const call = f.db.call.bind(f.db); let injected = false;
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    const result = await call(command, input);
    if (command === 'tasks.resetCommit' && !injected) { injected = true; throw Object.assign(new Error('lost reply'), { code: 'DB_QUEUE_FULL' }); }
    return result;
  };
  try {
    await client.response(MessageType.RESUME, f.resumeRequest(await f.task(begun.task.transferId)), begun.task.transferId);
    await until(() => injected);
    await until(async () => (await f.task(begun.task.transferId)).state === 'INTERRUPTED');
    assert.equal(f.server.stats().transfers?.activeTasks, 0); assert.equal(f.server.stats().transfers?.reservedBytes, 0);
    const saved = await f.task(begun.task.transferId), next = await f.connect();
    assert.equal(saved.leaseEpoch, '2');
    const result = await next.resume(saved, f.resumeRequest(saved)); assert.equal(result.lease?.leaseEpoch, '3');
  } finally { f.db.call = call; }
});

for (const direction of ['upload', 'download'] as const) {
  for (const phase of ['reset intent', 'reset file'] as const) {
    test(`a ${direction} disconnect after ${phase} recovers online before a new connection resumes`, { timeout: 18000 }, async t => {
      const f = await fixture(t), client = await f.connect();
      const begun = direction === 'upload' ? await f.upload(client) : await f.download(client);
      if (direction === 'upload') await client.data(begun.task, begun.lease.leaseEpoch, 0, 32771);
      await client.response(MessageType.PAUSE, { phase: 'request', leaseEpoch: begun.lease.leaseEpoch }, begun.task.transferId);
      if (direction === 'download') await client.response(MessageType.PAUSE, { phase: 'confirm', leaseEpoch: begun.lease.leaseEpoch,
        durableOffset: '0', durablePrefixSha256: digest(Buffer.alloc(0)) }, begun.task.transferId);
      const entered = gate(), call = f.db.call.bind(f.db);
      const disconnect = async () => { client.wire.close(); await until(() => f.server.stats().admission.connected === 0); entered.resolve(); };
      if (phase === 'reset intent') {
        f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
          const result = await call(command, input); if (command === 'tasks.resumePrepare' && !client.wire.signal.aborted) await disconnect(); return result;
        };
      } else if (direction === 'upload') {
        const reset = ServerFiles.prototype.resetStaging;
        t.mock.method(ServerFiles.prototype, 'resetStaging', async function (this: ServerFiles, ...args: Parameters<ServerFiles['resetStaging']>) {
          const state = await reset.apply(this, args); if (!client.wire.signal.aborted) await disconnect(); return state;
        });
      } else {
        const reset = ServerFiles.prototype.openObjectResumeState;
        t.mock.method(ServerFiles.prototype, 'openObjectResumeState', async function (this: ServerFiles, ...args: Parameters<ServerFiles['openObjectResumeState']>) {
          const state = await reset.apply(this, args); if (!client.wire.signal.aborted) await disconnect(); return state;
        });
      }
      try {
        const request = f.resumeRequest(await f.task(begun.task.transferId));
        await client.response(MessageType.RESUME, request, begun.task.transferId); await entered.promise;
        await until(async () => (await f.task(begun.task.transferId)).state === 'INTERRUPTED');
        const saved = await f.task(begun.task.transferId); assert.equal(saved.leaseEpoch, '2');
        const next = await f.connect(), resumed = await next.resume(saved, f.resumeRequest(saved));
        assert.equal(resumed.lease?.leaseEpoch, '3'); assert.equal(resumed.lease?.startOffset, saved.durableOffset);
      } finally { f.db.call = call; }
    });
  }
}

test('resume requires both capabilities and rejects changed source and mismatched local proof', { timeout: 15000 }, async t => {
  const f = await fixture(t), client = await f.connect(), upload = await f.upload(client);
  await client.response(MessageType.PAUSE, { phase: 'request', leaseEpoch: upload.lease.leaseEpoch }, upload.task.transferId);
  const changed = { ...f.resumeRequest(await f.task(upload.task.transferId)), sha256: 'f'.repeat(64) };
  const response = validateResumeResponse(await client.response(MessageType.RESUME, changed, upload.task.transferId), 'server');
  assert.equal(response.type, MessageType.ERROR); assert.equal(response.metadata.code, 'SOURCE_CHANGED');
  const legacy = await f.connect(false); assert(!legacy.hello.capabilities.includes('resume'));
  const rejected = validateResumeResponse(await legacy.response(MessageType.RESUME, f.resumeRequest(await f.task(upload.task.transferId)), upload.task.transferId), 'server');
  assert.equal(rejected.type, MessageType.ERROR); assert.equal(rejected.metadata.code, 'UNSUPPORTED_OPERATION');
  const download = await f.download(client);
  await client.response(MessageType.PAUSE, { phase: 'request', leaseEpoch: download.lease.leaseEpoch }, download.task.transferId);
  await client.response(MessageType.PAUSE, { phase: 'confirm', leaseEpoch: download.lease.leaseEpoch,
    durableOffset: '0', durablePrefixSha256: digest(Buffer.alloc(0)) }, download.task.transferId);
  const bad = { ...f.resumeRequest(await f.task(download.task.transferId), 17), durablePrefixSha256: 'f'.repeat(64) };
  await client.response(MessageType.RESUME, bad, download.task.transferId);
  await assert.rejects(client.resume(download.task, bad), { code: 'HASH_MISMATCH' });
  assert.equal((await f.task(download.task.transferId)).state, 'PAUSED'); assert.equal(f.server.stats().transfers?.activeTasks, 0);
});

test('preparations enforce the per-user task budget and a competing connection cannot duplicate work', { timeout: 18000 }, async t => {
  const f = await fixture(t), client = await f.connect(), other = await f.connect(), paused: TaskSnapshot[] = [];
  for (let i = 0; i < 5; i++) {
    const begun = await f.upload(client);
    await client.response(MessageType.PAUSE, { phase: 'request', leaseEpoch: begun.lease.leaseEpoch }, begun.task.transferId);
    paused.push(await f.task(begun.task.transferId));
  }
  const entered = gate(), proceed = gate(), hash = HashPool.prototype.hash; let scans = 0;
  t.mock.method(HashPool.prototype, 'hash', async function (this: HashPool, ...args: Parameters<HashPool['hash']>) {
    if (args[1].mode === 'prefix') { scans++; if (scans === 2) entered.resolve(); await proceed.promise; }
    return hash.apply(this, args);
  });
  const requests = paused.map(task => f.resumeRequest(task));
  try {
    for (let i = 0; i < 4; i++) {
      const response = validateResumeResponse(await client.response(MessageType.RESUME, requests[i]!, paused[i]!.transferId), 'server');
      assert.equal(response.type, MessageType.RESUME);
    }
    await entered.promise; assert.equal(scans, 2); assert.equal(f.server.stats().transfers?.activeTasks, 2);
    const overload = validateResumeResponse(await client.response(MessageType.RESUME, requests[4]!, paused[4]!.transferId), 'server');
    assert.equal(overload.type, MessageType.ERROR); assert.equal(overload.metadata.code, 'SERVER_BUSY');
    const conflict = validateResumeResponse(await other.response(MessageType.RESUME, { ...requests[0]!, resumeOperationId: randomUUID() }, paused[0]!.transferId), 'server');
    assert.equal(conflict.type, MessageType.ERROR); assert.equal(conflict.metadata.code, 'RESUME_IN_PROGRESS');
    const changed = validateResumeResponse(await client.response(MessageType.RESUME, { ...requests[0]!, expectedLeaseEpoch: '0' }, paused[0]!.transferId), 'server');
    assert.equal(changed.type, MessageType.ERROR); assert.equal(changed.metadata.code, 'STALE_LEASE');
    assert.equal(scans, 2);
    for (const task of paused) await client.response(MessageType.CANCEL, {}, task.transferId);
    proceed.resolve(); await until(() => f.server.stats().transfers?.pending === 0);
    assert.equal(f.server.stats().transfers?.activeTasks, 0); assert.equal(f.server.stats().transfers?.reservedBytes, 0);
  } finally { proceed.resolve(); }
});

for (const boundary of ['empty', 'EOF'] as const) {
  test(`upload resume at ${boundary} returns a new lease with zero repeated DATA bytes`, { timeout: 15000 }, async t => {
    const f = await fixture(t), client = await f.connect();
    const content = boundary === 'empty' ? Buffer.alloc(0) : f.content;
    const response = validateG2Response(await client.wire.request(MessageType.UPLOAD_BEGIN, { clientOperationId: randomUUID(), dirId: f.root.dirId,
      name: `${randomUUID()}.bin`, size: String(content.length), sha256: digest(content) }), 'server');
    assert.equal(response.type, MessageType.UPLOAD_BEGIN);
    if (response.type !== MessageType.UPLOAD_BEGIN || !response.metadata.lease) throw new Error('Missing lease');
    const { task, lease } = response.metadata;
    if (content.length) await client.data(task, lease.leaseEpoch, 0, content.length);
    await client.response(MessageType.PAUSE, { phase: 'request', leaseEpoch: lease.leaseEpoch }, task.transferId);
    const before = client.uploadBytes(), resumed = await client.resume(task, f.resumeRequest(await f.task(task.transferId)));
    assert.equal(resumed.lease?.startOffset, String(content.length)); assert.equal(resumed.lease?.leaseEpoch, '2');
    await client.response(MessageType.FINISH, { leaseEpoch: '2', size: String(content.length), sha256: digest(content) }, task.transferId);
    await until(async () => (await f.task(task.transferId)).state === 'COMPLETED');
    const completed = await f.task(task.transferId); assert(completed.file);
    assert.deepEqual(await fs.readFile(join(f.dataDir, 'objects', completed.file.objectId.slice(0, 2), completed.file.objectId)), content);
    assert.equal(client.uploadBytes(), before);
  });
}

for (const action of ['revoke', 'expire'] as const) {
  test(`${action} while a resume hash is pending cannot install a lease or discard existing objects`, { timeout: 15000 }, async t => {
    const f = await fixture(t), client = await f.connect(), begun = await f.upload(client);
    await client.data(begun.task, begun.lease.leaseEpoch, 0, 32771);
    await client.response(MessageType.PAUSE, { phase: 'request', leaseEpoch: begun.lease.leaseEpoch }, begun.task.transferId);
    const entered = gate(), proceed = gate(), hash = HashPool.prototype.hash;
    t.mock.method(HashPool.prototype, 'hash', async function (this: HashPool, ...args: Parameters<HashPool['hash']>) {
      if (args[1].mode === 'prefix') { entered.resolve(); await proceed.promise; }
      return hash.apply(this, args);
    });
    try {
      const request = f.resumeRequest(await f.task(begun.task.transferId));
      await client.response(MessageType.RESUME, request, begun.task.transferId); await entered.promise;
      if (action === 'revoke') await f.db.call('acl.replace', { userId: f.user.userId, rules: [] });
      else {
        const Database = (await import('better-sqlite3')).default;
        const raw = new Database(join(f.dataDir, 'metadata/metadata.db'));
        try { raw.prepare('UPDATE transfers SET expires_at_ms=created_at_ms WHERE id=?').run(begun.task.transferId); } finally { raw.close(); }
        const collected = await f.server.collectGarbage(); assert.equal(collected.expiredTasks, 1); assert.equal(collected.deferredTasks, 1);
        assert.deepEqual(await fs.readFile(join(f.dataDir, 'staging', `${begun.task.transferId}.part`)), f.content.subarray(0, 32771));
      }
      proceed.resolve(); await until(() => f.server.stats().transfers?.pending === 0);
      assert.equal(f.server.stats().transfers?.activeTasks, 0); assert.equal(f.server.stats().transfers?.reservedBytes, 0);
      await until(async () => ['FAILED', 'EXPIRED'].includes((await f.task(begun.task.transferId)).state));
      const final = await f.task(begun.task.transferId); assert.equal(final.leaseEpoch, '1');
      assert.equal(final.direction, 'upload'); if (final.direction !== 'upload') throw new Error('Wrong task direction');
      assert.equal(final.reservation, 'RELEASED');
    } finally { proceed.resolve(); }
  });
}
