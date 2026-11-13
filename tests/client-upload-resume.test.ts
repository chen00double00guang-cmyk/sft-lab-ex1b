import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { after, before, test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { SftServer } from '../apps/server/src/server.js';
import { SessionClient } from '../packages/client/src/session.js';
import { TransferClient, type UploadProgress } from '../packages/client/src/transfers.js';
import { MessageType, validateG2Response, type UploadTaskSnapshot } from '../packages/protocol/src/index.js';
import { PasswordService, createClientTrust } from '../packages/security/src/index.js';
import { SourceFile } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { ServerFiles } from '../packages/storage/src/server-files.js';
import { createTlsFixture, type TlsFixture } from './helpers/tls-fixture.js';

let tls: TlsFixture, workerUrl: URL, hashWorkerUrl: URL, credential: Awaited<ReturnType<PasswordService['hash']>>;
const password = 'client-resume-fixture-password';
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
  assert.fail('Client resume did not reach the expected boundary');
}
async function fixture(t: TestContext, serverResume = true) {
  const directory = await fs.mkdtemp(join(tls.directory, 'client-resume-')), dataDir = join(directory, 'data');
  const db = new DatabaseClient(join(dataDir, 'metadata/metadata.db'), { workerUrl, resources: { maxPayloadBytes: 32771 } });
  const user = await db.call('users.create', { username: 'alice', credential });
  const root = await db.call('directories.create', { parentId: null, name: 'client resume' });
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: root.dirId,
    actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  const hashes = new HashPool({ workerUrl: hashWorkerUrl }), logs: Array<{ event: string; code: string }> = [];
  const server = new SftServer({ identity: tls, database: db, dataDir, hashWorkerUrl, port: 0, enableResume: serverResume,
    log: value => logs.push(value) });
  const address = await server.start(), clients: SessionClient[] = [], sources: SourceFile[] = [];
  const connection = { ...address, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) };
  t.after(async () => { for (const client of clients) client.disconnect(); await server.stop(); await hashes.close();
    await Promise.all(sources.map(source => source.close())); await db.close(); });
  async function connect(resume = true, username = 'alice') {
    const session = new SessionClient(undefined, { enableResume: resume }); clients.push(session);
    await session.connect(connection); await session.loginPassword(username, password); return session;
  }
  async function source(content: Uint8Array, path = join(directory, randomUUID())) {
    await fs.writeFile(path, content, { mode: 0o600 }); const stat = await fs.lstat(path, { bigint: true });
    const value = await SourceFile.open(path, { dev: String(stat.dev), ino: String(stat.ino) }); sources.push(value); return value;
  }
  const task = (transferId: string) => db.call('tasks.get', { userId: user.userId, expectedAuthVersion: 1, transferId });
  return { db, user, root, directory, dataDir, hashes, logs, server, connection, connect, source, task };
}
function gate() { let resolve!: () => void; const promise = new Promise<void>(done => { resolve = done; }); return { promise, resolve }; }
async function pausedUpload(t: TestContext, f: Awaited<ReturnType<typeof fixture>>, session: SessionClient,
  content = Buffer.alloc(524411, 0x62), boundary = 65542) {
  let paused: Promise<UploadProgress> | undefined;
  const engine = new TransferClient(session, { onProgress: value => {
    if (value.phase === 'TRANSFERRING' && value.sentBytes >= boundary && !paused) paused = handle.pause();
  } });
  t.after(() => engine.close());
  const handle = engine.upload(await f.source(content), f.root.dirId, `${randomUUID()}.bin`, { hashPool: f.hashes });
  await until(() => !!paused); await paused!; const task = await handle.done;
  assert.equal(task.state, 'PAUSED'); return { engine, handle, task, content };
}
async function seedInterrupted(f: Awaited<ReturnType<typeof fixture>>, content: Buffer, offset: number): Promise<UploadTaskSnapshot> {
  const actor = { userId: f.user.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
  const begun = await f.db.call('tasks.beginUpload', { ...actor, clientOperationId: randomUUID(), dirId: f.root.dirId,
    name: `${randomUUID()}.bin`, size: String(content.length), sha256: digest(content), resumable: true });
  const files = await ServerFiles.open(f.dataDir), file = await files.createStaging(begun.task.transferId);
  try { await file.writeFile(content.subarray(0, offset)); await file.sync(); } finally { await file.close(); }
  const ready = await f.db.call('tasks.ready', { ...actor, transferId: begun.task.transferId });
  const lease = { ...actor, transferId: begun.task.transferId, leaseEpoch: ready.lease.leaseEpoch };
  await f.db.call('tasks.start', lease); await f.db.call('tasks.checkpoint', { ...lease, durableOffset: String(offset),
    durablePrefixSha256: digest(content.subarray(0, offset)) });
  return await f.db.call('tasks.suspend', { ...lease, state: 'INTERRUPTED' }) as UploadTaskSnapshot;
}

test('SessionClient negotiates resume explicitly and old channels cannot operate after reauthentication', { timeout: 15000 }, async t => {
  const f = await fixture(t), session = await f.connect(), old = session.acquireTransferChannel();
  assert.equal(old.resume, true); assert.match(old.serverIdentity!, /^[a-f0-9]{64}$/);
  const listed = validateG2Response(await old.request(MessageType.TASK_LIST, {}), 'server');
  assert.equal(listed.type, MessageType.TASK_LIST);
  await session.logout(); await session.connect(f.connection); await session.loginPassword('alice', password);
  const current = session.acquireTransferChannel(); assert.equal(current.resume, true);
  assert.notEqual(current.connectionId, old.connectionId); assert.equal(current.serverIdentity, old.serverIdentity);
  await assert.rejects(old.request(MessageType.TASK_LIST, {}), { code: 'CONNECTION_CLOSED' });
  assert.equal(session.snapshot().state, 'authenticated');
});

test('SessionClient P0 defaults and a server without resume reject PAUSE before any task operation', { timeout: 15000 }, async t => {
  for (const enabled of [true, false]) {
    const f = await fixture(t, enabled), session = await f.connect(!enabled), channel = session.acquireTransferChannel();
    assert.equal(channel.resume, false);
    await assert.rejects(channel.request(MessageType.PAUSE, { phase: 'request', leaseEpoch: '1' },
      { transferId: Buffer.from(randomUUID().replaceAll('-', ''), 'hex') }), { code: 'RESUME_DISABLED' });
    assert.equal(f.server.stats().transfers?.activeTasks, 0); assert.equal(session.snapshot().state, 'authenticated');
  }
});

test('client upload pauses, closes its source and resumes only remaining DATA after fresh TLS authentication', { timeout: 20000 }, async t => {
  const f = await fixture(t), session = await f.connect(), identity = session.acquireTransferChannel().serverIdentity!;
  const originalConnectionId = session.snapshot().connectionId;
  const content = Buffer.from(Array.from({ length: 524411 }, (_, i) => (i * 31 + Math.floor(i / 257)) & 0xff));
  const original = await f.source(content); let paused: Promise<UploadProgress> | undefined;
  const engine = new TransferClient(session, { onProgress: progress => {
    if (progress.phase === 'TRANSFERRING' && progress.sentBytes >= 65542 && !paused) paused = handle.pause();
  } });
  t.after(() => engine.close());
  const handle = engine.upload(original, f.root.dirId, 'client-upload.bin', { hashPool: f.hashes });
  assert.equal(typeof handle.pause, 'function');
  await until(() => !!paused); const point = await paused!; const saved = await handle.done;
  assert.equal(point.phase, 'PAUSED'); assert.equal(saved.state, 'PAUSED'); assert.equal(saved.durableOffset, '65542');
  await assert.rejects(original.read(0, 1), { code: 'LOCAL_CLOSED' });
  assert.equal(engine.stats().active, 0); assert.equal(engine.stats().routes, 0);
  await session.logout(); await session.connect(f.connection); await session.loginPassword('alice', password);
  const offsets: number[] = []; let networkBytes = 0;
  const acquire = session.acquireTransferChannel.bind(session);
  session.acquireTransferChannel = () => {
    const channel = acquire(); return { ...channel, event: (type, metadata, options) => {
      if (type === MessageType.DATA) { offsets.push(Number(options.offset)); networkBytes += options.payload!.byteLength; }
      return channel.event(type, metadata, options);
    } };
  };
  const resumed = engine.resumeUpload(await f.source(content), { serverIdentity: identity, userId: f.user.userId, task: saved }, { hashPool: f.hashes });
  const completed = await resumed.done; assert.equal(completed.state, 'COMPLETED'); assert.equal(completed.leaseEpoch, '2');
  assert.equal(offsets[0], 65542); assert.equal(networkBytes, content.length - 65542); assert(completed.file);
  const independent = digest(await fs.readFile(join(f.dataDir, 'objects', completed.file.objectId.slice(0, 2), completed.file.objectId)));
  assert.equal(independent, digest(content)); assert.equal(completed.sha256, independent);
  await until(() => f.server.stats().transfers?.activeTasks === 0); assert.equal(f.server.stats().transfers?.reservedBytes, 0);
  t.diagnostic(`CLIENT_UPLOAD_RESUME_EVIDENCE ${JSON.stringify({ transferId: saved.transferId, totalBytes: content.length,
    interruption: 'pause',
    originalConnectionId, resumedConnectionId: session.snapshot().connectionId,
    durableOffset: Number(saved.durableOffset), resumedDataBytes: networkBytes, firstDataOffset: offsets[0],
    originalEpoch: saved.leaseEpoch, resumedEpoch: completed.leaseEpoch, independentSha256: independent, state: completed.state })}`);
});

test('upload PAUSE waits for a pending DATA write and admits no subsequent source read or FINISH', { timeout: 15000 }, async t => {
  const f = await fixture(t), session = await f.connect(), entered = gate(), proceed = gate(), requests: number[] = [];
  const acquire = session.acquireTransferChannel.bind(session); let writes = 0;
  session.acquireTransferChannel = () => {
    const channel = acquire(); return { ...channel,
      request: (type, metadata, options) => { requests.push(type); return channel.request(type, metadata, options); },
      event: async (type, metadata, options) => {
        await channel.event(type, metadata, options);
        if (type === MessageType.DATA && ++writes === 1) { entered.resolve(); await proceed.promise; }
      },
    };
  };
  const source = await f.source(Buffer.alloc(300001, 0x73)), read = source.read.bind(source); let reads = 0;
  source.read = (...args) => { reads++; return read(...args); };
  const engine = new TransferClient(session); t.after(() => engine.close());
  const handle = engine.upload(source, f.root.dirId, 'pending-data.bin', { hashPool: f.hashes });
  try {
    await entered.promise; const pausing = handle.pause(); await delay(30);
    assert.equal(handle.snapshot().phase, 'PAUSING'); assert.equal(reads, 1);
    assert.equal(requests.filter(type => type === MessageType.PAUSE).length, 0);
    proceed.resolve(); const saved = await pausing;
    assert.equal(saved.phase, 'PAUSED'); assert.equal(saved.durableOffset, 32771); assert.equal(reads, 1);
    assert.equal(requests.filter(type => type === MessageType.PAUSE).length, 1);
    assert(!requests.includes(MessageType.FINISH)); assert.equal((await handle.done).state, 'PAUSED');
    assert.deepEqual(await handle.pause(), saved); assert.equal(engine.stats().active, 0);
  } finally { proceed.resolve(); }
});

test('interrupted client upload reopens a source under a new session and keeps the same remote task', { timeout: 20000 }, async t => {
  const f = await fixture(t), session = await f.connect(), first = session.acquireTransferChannel(), content = Buffer.alloc(1048593, 0x31);
  let lost = false;
  const engine = new TransferClient(session, { onProgress: value => {
    if (!lost && value.sentBytes >= 65542) { lost = true; session.disconnect(); }
  } });
  t.after(() => engine.close());
  const handle = engine.upload(await f.source(content), f.root.dirId, 'disconnect-client.bin', { hashPool: f.hashes });
  await assert.rejects(handle.done, { code: 'CONNECTION_CLOSED' }); assert.equal(handle.snapshot().phase, 'INTERRUPTED');
  const id = handle.snapshot().transferId!;
  await until(async () => (await f.task(id)).state === 'INTERRUPTED');
  const saved = await f.task(id); assert.equal(saved.direction, 'upload'); assert(saved.durableOffset !== '0');
  await session.connect(f.connection); await session.loginPassword('alice', password);
  const offsets: number[] = []; let count = 0; const acquire = session.acquireTransferChannel.bind(session);
  session.acquireTransferChannel = () => {
    const channel = acquire(); return { ...channel, event: (type, metadata, options) => {
      if (type === MessageType.DATA) { offsets.push(Number(options.offset)); count += options.payload!.byteLength; }
      return channel.event(type, metadata, options);
    } };
  };
  const result = await engine.resumeUpload(await f.source(content), { task: saved as UploadTaskSnapshot,
    userId: f.user.userId, serverIdentity: first.serverIdentity! }, { hashPool: f.hashes }).done;
  assert.equal(result.transferId, id); assert.equal(result.state, 'COMPLETED'); assert.equal(result.leaseEpoch, '2');
  assert.equal(offsets[0], Number(saved.durableOffset)); assert.equal(count, content.length - Number(saved.durableOffset));
  assert.notEqual(session.snapshot().connectionId, first.connectionId); assert(result.file);
  const independent = digest(await fs.readFile(join(f.dataDir, 'objects', result.file.objectId.slice(0, 2), result.file.objectId)));
  assert.equal(independent, digest(content));
  t.diagnostic(`CLIENT_UPLOAD_RESUME_EVIDENCE ${JSON.stringify({ interruption: 'disconnect', transferId: id, totalBytes: content.length,
    originalConnectionId: first.connectionId, resumedConnectionId: session.snapshot().connectionId, durableOffset: Number(saved.durableOffset),
    resumedDataBytes: count, firstDataOffset: offsets[0], originalEpoch: saved.leaseEpoch, resumedEpoch: result.leaseEpoch,
    independentSha256: independent, state: result.state })}`);
});

test('changed sources are rejected before RESUME and do not cancel or replace the paused task', { timeout: 15000 }, async t => {
  const f = await fixture(t), session = await f.connect(), paused = await pausedUpload(t, f, session), requests: number[] = [];
  const acquire = session.acquireTransferChannel.bind(session), channel = acquire();
  session.acquireTransferChannel = () => ({ ...channel, request: (type, metadata, options) => {
    requests.push(type); return channel.request(type, metadata, options);
  } });
  for (const content of [Buffer.alloc(paused.content.length, 0x63), paused.content.subarray(0, paused.content.length - 1)]) {
    const source = await f.source(content), resumed = paused.engine.resumeUpload(source, { task: paused.task,
      userId: f.user.userId, serverIdentity: channel.serverIdentity! }, { hashPool: f.hashes });
    await assert.rejects(resumed.done, { code: 'SOURCE_CHANGED' });
    await assert.rejects(source.read(0, 1), { code: 'LOCAL_CLOSED' });
    assert.equal(resumed.snapshot().phase, 'FAILED'); assert.equal(paused.engine.stats().active, 0);
    assert.deepEqual(await f.task(paused.task.transferId), paused.task);
  }
  assert.deepEqual(requests, []); assert.equal(session.snapshot().state, 'authenticated');
});

test('upload recovery rejects foreign account and server bindings without consuming the selected source', { timeout: 15000 }, async t => {
  const f = await fixture(t), session = await f.connect(), paused = await pausedUpload(t, f, session), original = session.acquireTransferChannel();
  const source = await f.source(paused.content), recovery = { task: paused.task, userId: f.user.userId, serverIdentity: original.serverIdentity! };
  assert.throws(() => paused.engine.resumeUpload(source, { ...recovery, serverIdentity: 'a'.repeat(64) }, { hashPool: f.hashes }), { code: 'RESUME_IDENTITY_MISMATCH' });
  const bob = await f.db.call('users.create', { username: 'bob', credential });
  await session.logout(); await session.connect(f.connection); await session.loginPassword('bob', password);
  assert.throws(() => paused.engine.resumeUpload(source, recovery, { hashPool: f.hashes }), { code: 'RESUME_IDENTITY_MISMATCH' });
  assert.deepEqual(await source.read(0, 1), paused.content.subarray(0, 1));
  const forged = paused.engine.resumeUpload(source, { ...recovery, userId: bob.userId }, { hashPool: f.hashes });
  await assert.rejects(forged.done, { code: 'RESOURCE_NOT_FOUND' });
  assert.deepEqual(await f.task(paused.task.transferId), paused.task); assert.equal(session.snapshot().state, 'authenticated');
});

for (const action of ['revoke', 'expire', 'corrupt'] as const) {
  test(`upload recovery ${action} refuses DATA and cannot publish`, { timeout: 15000 }, async t => {
    const f = await fixture(t), session = await f.connect(), paused = await pausedUpload(t, f, session), channel = session.acquireTransferChannel();
    if (action === 'revoke') await f.db.call('acl.replace', { userId: f.user.userId, rules: [] });
    else if (action === 'expire') {
      const Database = (await import('better-sqlite3')).default, raw = new Database(join(f.dataDir, 'metadata/metadata.db'));
      try { raw.prepare('UPDATE transfers SET expires_at_ms=created_at_ms WHERE id=?').run(paused.task.transferId); } finally { raw.close(); }
    } else {
      const part = await fs.open(join(f.dataDir, 'staging', `${paused.task.transferId}.part`), 'r+');
      try { await part.write(Buffer.from([0x00]), 0, 1, 0); await part.sync(); } finally { await part.close(); }
    }
    let data = 0;
    session.acquireTransferChannel = () => ({ ...channel, event: (type, metadata, options) => {
      if (type === MessageType.DATA) data += options.payload!.byteLength;
      return channel.event(type, metadata, options);
    } });
    const handle = paused.engine.resumeUpload(await f.source(paused.content), { task: paused.task,
      userId: f.user.userId, serverIdentity: channel.serverIdentity! }, { hashPool: f.hashes });
    await assert.rejects(handle.done, { code: action === 'revoke' ? 'ACCESS_DENIED' : action === 'expire' ? 'TASK_EXPIRED' : 'HASH_MISMATCH' });
    assert.equal(data, 0); const task = await f.task(paused.task.transferId); assert.equal(task.file, null); assert.equal(task.leaseEpoch, '1');
    assert.equal(paused.engine.stats().active, 0); assert.equal(paused.engine.stats().routes, 0);
  });
}

for (const boundary of ['empty', 'non-block', 'EOF'] as const) {
  test(`client upload recovers a seeded ${boundary} checkpoint without repeating confirmed DATA`, { timeout: 15000 }, async t => {
    const f = await fixture(t), session = await f.connect(), channel = session.acquireTransferChannel();
    const content = boundary === 'empty' ? Buffer.alloc(0) : Buffer.alloc(524411, 0x45);
    const offset = boundary === 'empty' ? 0 : boundary === 'non-block' ? 65539 : content.length;
    const task = await seedInterrupted(f, content, offset), offsets: number[] = []; let count = 0;
    session.acquireTransferChannel = () => ({ ...channel, event: (type, metadata, options) => {
      if (type === MessageType.DATA) { offsets.push(Number(options.offset)); count += options.payload!.byteLength; }
      return channel.event(type, metadata, options);
    } });
    const engine = new TransferClient(session); t.after(() => engine.close());
    const completed = await engine.resumeUpload(await f.source(content), { task, userId: f.user.userId,
      serverIdentity: channel.serverIdentity! }, { hashPool: f.hashes }).done;
    assert.equal(completed.state, 'COMPLETED'); assert.equal(completed.leaseEpoch, '2'); assert(completed.file);
    assert.equal(count, content.length - offset); assert.equal(offsets[0], count ? offset : undefined);
    const independent = digest(await fs.readFile(join(f.dataDir, 'objects', completed.file.objectId.slice(0, 2), completed.file.objectId)));
    assert.equal(independent, digest(content));
    t.diagnostic(`CLIENT_UPLOAD_RESUME_EVIDENCE ${JSON.stringify({ interruption: `seeded-${boundary}`, transferId: task.transferId,
      totalBytes: content.length, durableOffset: offset, resumedDataBytes: count, firstDataOffset: offsets[0] ?? null,
      resumedConnectionId: channel.connectionId, originalEpoch: task.leaseEpoch, resumedEpoch: completed.leaseEpoch,
      independentSha256: independent, state: completed.state })}`);
  });
}

test('client repeats one RESUME operation while preparation is pending and receives only one new epoch', { timeout: 15000 }, async t => {
  const f = await fixture(t), session = await f.connect(), channel = session.acquireTransferChannel(), content = Buffer.alloc(524411, 0x66);
  const task = await seedInterrupted(f, content, 65539), entered = gate(), proceed = gate(), requests: string[] = [];
  const hash = HashPool.prototype.hash;
  t.mock.method(HashPool.prototype, 'hash', async function (this: HashPool, ...args: Parameters<HashPool['hash']>) {
    if (args[1].mode === 'prefix') { entered.resolve(); await proceed.promise; }
    return hash.apply(this, args);
  });
  session.acquireTransferChannel = () => ({ ...channel, request: (type, metadata, options) => {
    if (type === MessageType.RESUME) requests.push(JSON.stringify(metadata));
    return channel.request(type, metadata, options);
  } });
  const engine = new TransferClient(session); t.after(() => engine.close());
  try {
    const handle = engine.resumeUpload(await f.source(content), { task, userId: f.user.userId, serverIdentity: channel.serverIdentity! }, { hashPool: f.hashes });
    await entered.promise; await until(() => requests.length >= 2);
    assert.equal(handle.snapshot().sentBytes, 65539); assert.equal((await f.task(task.transferId)).leaseEpoch, '1');
    proceed.resolve(); const completed = await handle.done;
    assert.equal(completed.state, 'COMPLETED'); assert.equal(completed.leaseEpoch, '2'); assert.equal(new Set(requests).size, 1);
  } finally { proceed.resolve(); }
});

for (const fault of ['foreign-connection', 'bad-prefix'] as const) {
  test(`client refuses a ${fault} recovery lease before DATA admission`, { timeout: 15000 }, async t => {
    const f = await fixture(t), session = await f.connect(), channel = session.acquireTransferChannel(), content = Buffer.alloc(524411, 0x79);
    const task = await seedInterrupted(f, content, 65539); let data = 0, injected = false;
    session.acquireTransferChannel = () => ({ ...channel,
      request: (type, metadata, options) => channel.request(type, metadata, { ...options, onResponse: frame => {
        if (type === MessageType.RESUME && frame.metadata.lease && !injected) {
          injected = true; const changed = structuredClone(frame);
          const lease = changed.metadata.lease as { connectionId: string };
          const task = changed.metadata.task as { durablePrefixSha256: string };
          if (fault === 'foreign-connection') lease.connectionId = randomUUID(); else task.durablePrefixSha256 = 'a'.repeat(64);
          options?.onResponse?.(changed);
        } else options?.onResponse?.(frame);
      } }),
      event: (type, metadata, options) => { if (type === MessageType.DATA) data += options.payload!.byteLength;
        return channel.event(type, metadata, options); },
    });
    const engine = new TransferClient(session); t.after(() => engine.close());
    const handle = engine.resumeUpload(await f.source(content), { task, userId: f.user.userId,
      serverIdentity: channel.serverIdentity! }, { hashPool: f.hashes });
    await assert.rejects(handle.done, { code: fault === 'foreign-connection' ? 'BAD_FRAME' : 'LOCAL_HASH_MISMATCH' });
    assert(injected); assert.equal(data, 0); assert.equal((await f.task(task.transferId)).file, null);
    assert.equal(engine.stats().active, 0); assert.equal(engine.stats().routes, 0);
  });
}

test('P0 upload pause is denied locally while the original transfer remains usable', { timeout: 15000 }, async t => {
  const f = await fixture(t), session = await f.connect(false), engine = new TransferClient(session); t.after(() => engine.close());
  const handle = engine.upload(await f.source(Buffer.alloc(500001, 0x33)), f.root.dirId, 'p0.bin', { hashPool: f.hashes });
  await assert.rejects(handle.pause(), { code: 'RESUME_DISABLED' });
  assert.equal((await handle.done).state, 'COMPLETED'); assert.equal(handle.snapshot().phase, 'COMPLETED');
});

test('cancellation wins over a pause waiting for DATA and no PAUSE or FINISH overtakes that write', { timeout: 15000 }, async t => {
  const f = await fixture(t), session = await f.connect(), channel = session.acquireTransferChannel(), entered = gate(), proceed = gate(), requests: number[] = [];
  let intercepted = false;
  session.acquireTransferChannel = () => ({ ...channel,
    request: (type, metadata, options) => { requests.push(type); return channel.request(type, metadata, options); },
    event: async (type, metadata, options) => {
      await channel.event(type, metadata, options);
      if (type === MessageType.DATA && !intercepted) { intercepted = true; entered.resolve(); await proceed.promise; }
    },
  });
  const engine = new TransferClient(session); t.after(() => engine.close());
  const handle = engine.upload(await f.source(Buffer.alloc(300001, 0x73)), f.root.dirId, 'cancel-pause.bin', { hashPool: f.hashes });
  try {
    await entered.promise; const paused = handle.pause(); const rejected = assert.rejects(paused, { code: 'TRANSFER_CANCELLED' });
    const cancelled = handle.cancel(); proceed.resolve(); await rejected;
    assert.equal((await cancelled).phase, 'CANCELLED'); assert.equal(handle.snapshot().task?.state, 'CANCELLED');
    assert(!requests.includes(MessageType.PAUSE)); assert(!requests.includes(MessageType.FINISH));
    assert.equal(requests.filter(type => type === MessageType.CANCEL).length, 1);
    await until(() => f.server.stats().transfers?.activeTasks === 0); assert.equal(f.server.stats().transfers?.reservedBytes, 0);
  } finally { proceed.resolve(); }
});

test('pause after FINISH admission is rejected while the original publication completes', { timeout: 15000 }, async t => {
  const f = await fixture(t), session = await f.connect(), channel = session.acquireTransferChannel(), entered = gate(), proceed = gate();
  session.acquireTransferChannel = () => ({ ...channel, request: async (type, metadata, options) => {
    if (type === MessageType.FINISH) { entered.resolve(); await proceed.promise; }
    return channel.request(type, metadata, options);
  } });
  const engine = new TransferClient(session); t.after(() => engine.close());
  const handle = engine.upload(await f.source(Buffer.alloc(100001, 0x75)), f.root.dirId, 'finish-pause.bin', { hashPool: f.hashes });
  try {
    await entered.promise; await assert.rejects(handle.pause(), { code: 'BAD_STATE' });
    proceed.resolve(); assert.equal((await handle.done).state, 'COMPLETED');
  } finally { proceed.resolve(); }
});

test('upload recovery of COMPLETED only observes the original publication without RESUME or DATA', { timeout: 15000 }, async t => {
  const f = await fixture(t), session = await f.connect(), channel = session.acquireTransferChannel(), content = Buffer.alloc(100001, 0x21);
  const engine = new TransferClient(session); t.after(() => engine.close());
  const completed = await engine.upload(await f.source(content), f.root.dirId, 'completed-client.bin', { hashPool: f.hashes }).done;
  const requests: number[] = []; let bytes = 0;
  session.acquireTransferChannel = () => ({ ...channel,
    request: (type, metadata, options) => { requests.push(type); return channel.request(type, metadata, options); },
    event: (type, metadata, options) => { if (type === MessageType.DATA) bytes += options.payload!.byteLength;
      return channel.event(type, metadata, options); },
  });
  const observed = await engine.resumeUpload(await f.source(content), { task: completed, userId: f.user.userId,
    serverIdentity: channel.serverIdentity! }, { hashPool: f.hashes }).done;
  assert.deepEqual(observed, completed); assert.deepEqual(requests, [MessageType.TASK_STATUS]); assert.equal(bytes, 0);
});

test('lost usable RESUME response closes P1 for retention and a new connection uses a new operation', { timeout: 20000 }, async t => {
  const f = await fixture(t), session = await f.connect(), first = session.acquireTransferChannel(), content = Buffer.alloc(524411, 0x48);
  const task = await seedInterrupted(f, content, 65539); let lost = false, bytes = 0;
  session.acquireTransferChannel = () => ({ ...first,
    request: (type, metadata, options) => first.request(type, metadata, { ...options, onResponse: frame => {
      if (type === MessageType.RESUME && frame.metadata.lease && !lost) { lost = true; first.close('CONNECTION_CLOSED'); return; }
      options?.onResponse?.(frame);
    } }),
    event: (type, metadata, options) => { if (type === MessageType.DATA) bytes += options.payload!.byteLength;
      return first.event(type, metadata, options); },
  });
  const engine = new TransferClient(session); t.after(() => engine.close());
  const interrupted = engine.resumeUpload(await f.source(content), { task, userId: f.user.userId,
    serverIdentity: first.serverIdentity! }, { hashPool: f.hashes });
  await assert.rejects(interrupted.done, { code: 'CONNECTION_CLOSED' }); assert(lost); assert.equal(bytes, 0);
  assert.equal(interrupted.snapshot().phase, 'INTERRUPTED');
  await until(async () => (await f.task(task.transferId)).state === 'INTERRUPTED');
  const retained = await f.task(task.transferId); assert.equal(retained.leaseEpoch, '2'); assert.equal(retained.durableOffset, '65539');
  await session.connect(f.connection); await session.loginPassword('alice', password);
  // Restore the real session factory after the deliberate old-channel wrapper.
  session.acquireTransferChannel = SessionClient.prototype.acquireTransferChannel.bind(session);
  const completed = await engine.resumeUpload(await f.source(content), { task: retained as UploadTaskSnapshot,
    userId: f.user.userId, serverIdentity: first.serverIdentity! }, { hashPool: f.hashes }).done;
  assert.equal(completed.state, 'COMPLETED'); assert.equal(completed.leaseEpoch, '3'); assert(completed.file);
  assert.equal(digest(await fs.readFile(join(f.dataDir, 'objects', completed.file.objectId.slice(0, 2), completed.file.objectId))), digest(content));
});
