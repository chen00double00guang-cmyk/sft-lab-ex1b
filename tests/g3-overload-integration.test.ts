import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { connect, type Socket } from 'node:net';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { after, before, test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { SftServer, type ServerOptions } from '../apps/server/src/server.js';
import { SessionClient } from '../packages/client/src/session.js';
import { TransferClient } from '../packages/client/src/transfers.js';
import { EMPTY_SHA256, FrameDecoder, FrameFlag, MessageType, encodeFrame, validateG2Response, type Frame, type JsonObject } from '../packages/protocol/src/index.js';
import type { ResourceOverrides } from '../packages/domain/src/resources.js';
import { PasswordService, connectVerifiedTls, createClientTrust } from '../packages/security/src/index.js';
import { SourceFile } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { createTlsFixture, type TlsFixture } from './helpers/tls-fixture.js';

// Real loopback service, real deadlines, production budgets, no network-permission skip.
// RSS and CPU below cover this combined client/server/Worker process, not a container
// or kernel socket buffers. This is bounded local abuse testing, not Internet DDoS proof.
let identity: TlsFixture, workerUrl: URL, hashWorkerUrl: URL;
let credential: Awaited<ReturnType<PasswordService['hash']>>;
const password = 'g3-overload-disposable-only';
const sha = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
const taskBytes = (id: string): Buffer => Buffer.from(id.replaceAll('-', ''), 'hex');
before(async () => {
  identity = await createTlsFixture();
  await build({ entryPoints: { database: 'apps/server/src/db/worker.ts', hash: 'packages/storage/src/hash-worker.ts' }, outdir: identity.directory,
    outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(join(identity.directory, 'database.mjs')); hashWorkerUrl = pathToFileURL(join(identity.directory, 'hash.mjs'));
  const kdf = new PasswordService(); credential = await kdf.hash(Buffer.from(password)); kdf.close();
});
after(async () => { await identity?.cleanup(); });
async function until(predicate: () => boolean | Promise<boolean>, timeoutMs = 5000): Promise<void> {
  const deadline = performance.now() + timeoutMs;
  while (performance.now() < deadline) { if (await predicate()) return; await delay(10); }
  assert.fail('Expected overload integration condition before deadline');
}

/** Test-only raw sender permits intentionally invalid bytes without weakening production encoders. */
class RawPeer {
  readonly frames: Frame[] = [];
  private readonly decoder = new FrameDecoder();
  private nextId = 1n;
  decodeFailure: unknown = null;
  constructor(readonly socket: Socket) {
    socket.on('error', () => {});
    socket.on('data', (bytes: Buffer) => {
      try {
        let offset = 0;
        while (offset < bytes.length) {
          const result = this.decoder.consume(bytes.subarray(offset)); assert(result.consumed > 0); offset += result.consumed;
          if (result.status === 'frame') { assert(this.frames.length < 256); this.frames.push(result.frame); }
        }
      } catch (error) { this.decodeFailure = error; socket.destroy(); }
    });
  }
  send(type: MessageType, metadata: JsonObject): bigint {
    const requestId = this.nextId; this.nextId += 2n;
    this.socket.write(Buffer.concat(encodeFrame({ type, flags: FrameFlag.REQUEST, requestId, metadata }).parts)); return requestId;
  }
  async request(type: MessageType, metadata: JsonObject): Promise<Frame> {
    const id = this.send(type, metadata);
    await until(() => this.frames.some(frame => frame.header.requestId === id && frame.header.flags === FrameFlag.RESPONSE)
      || this.socket.destroyed, 10_000);
    assert.equal(this.decodeFailure, null);
    const frame = this.frames.find(frame => frame.header.requestId === id && frame.header.flags === FrameFlag.RESPONSE);
    assert(frame, 'Peer closed before expected response'); return frame;
  }
  async hello(): Promise<void> {
    const frame = await this.request(MessageType.HELLO, { version: 1, clientName: 'bounded local test', capabilities: ['password'] });
    assert.equal(frame.header.type, MessageType.HELLO); assert.equal(frame.metadata.ok, true);
  }
}

async function setup(t: TestContext, resources: ResourceOverrides = {}) {
  const directory = await fs.mkdtemp(join(identity.directory, 'overload-')), dataDir = join(directory, 'data');
  const db = new DatabaseClient(join(dataDir, 'metadata/metadata.db'), { workerUrl, resources }), hashes = new HashPool({ workerUrl: hashWorkerUrl });
  const logs: Array<Parameters<NonNullable<ServerOptions['log']>>[0]> = [];
  const server = new SftServer({ identity, database: db, dataDir, hashWorkerUrl, port: 0, log: entry => logs.push(entry) });
  const users = [];
  for (const username of ['healthy', 'attacker']) {
    const user = await db.call('users.create', { username, credential });
    const root = await db.call('directories.create', { parentId: null, name: username });
    await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: root.dirId,
      actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] }); users.push({ user, root });
  }
  const sockets: Socket[] = [], sessions: SessionClient[] = [], engines: TransferClient[] = [];
  const start = performance.now(), cpu = process.cpuUsage(); let rssPeak = process.memoryUsage().rss, peakTasks = 0, peakCredit = 0, peakConnections = 0, peakUnauthenticated = 0;
  let normalAttempts = 0, normalSuccesses = 0;
  const sample = (): void => {
    const stats = server.stats(); rssPeak = Math.max(rssPeak, process.memoryUsage().rss);
    peakTasks = Math.max(peakTasks, stats.transfers?.activeTasks ?? 0); peakCredit = Math.max(peakCredit, stats.transfers?.reservedBytes ?? 0);
    peakConnections = Math.max(peakConnections, stats.admission.connected); peakUnauthenticated = Math.max(peakUnauthenticated, stats.admission.unauthenticated);
    assert((stats.transfers?.reservedBytes ?? 0) <= 32 * 1024 ** 2); assert((stats.transfers?.activeTasks ?? 0) <= 32);
    assert(stats.admission.connected <= 64); assert(stats.admission.unauthenticated <= 8);
  };
  const sampling = setInterval(sample, 25); sampling.unref();
  t.after(async () => {
    clearInterval(sampling); for (const socket of sockets) socket.destroy(); for (const session of sessions) session.disconnect();
    await Promise.allSettled(engines.map(engine => engine.close())); await server.stop(); await hashes.close(); await db.close();
    const stats = server.stats(); assert.equal(stats.admission.connected, 0); assert.equal(stats.authentication.connections, 0);
    assert.equal(stats.transfers?.activeTasks, 0); assert.equal(stats.transfers?.reservedBytes, 0);
    assert(!JSON.stringify(logs).includes(password)); const used = process.cpuUsage(cpu);
    t.diagnostic(JSON.stringify({ scope: 'real loopback; combined process; 25 ms sampled RSS', durationMs: Math.round(performance.now() - start),
      cpuUserMs: used.user / 1000, cpuSystemMs: used.system / 1000, rssPeakBytes: rssPeak, peakTasks, peakCreditBytes: peakCredit,
      peakConnections, peakUnauthenticated, normalAttempts, normalSuccesses,
      finalConnections: stats.admission.connected, finalTasks: stats.transfers?.activeTasks, finalCreditBytes: stats.transfers?.reservedBytes }));
  });
  const address = await server.start(), options = { ...address, servername: 'localhost', trust: createClientTrust({ ca: identity.ca, crl: identity.validCrl }) };
  async function session(username: string): Promise<SessionClient> {
    const value = new SessionClient(); sessions.push(value); await value.connect(options); await value.loginPassword(username, password); return value;
  }
  const healthy = await session('healthy'), engine = new TransferClient(healthy); engines.push(engine);
  const root = users[0]!.root, connectionId = healthy.snapshot().connectionId;
  async function probe(): Promise<void> {
    normalAttempts++; const page = await healthy.listDirectory({ dirId: root.dirId }); assert.equal(page.dirId, root.dirId);
    assert.equal(healthy.snapshot().connectionId, connectionId); assert.equal(healthy.snapshot().state, 'authenticated'); normalSuccesses++;
  }
  async function cycle(label: string): Promise<void> {
    normalAttempts++; const content = randomBytes(1024 * 1024 + 19), expected = sha(content), sourcePath = join(directory, `${label}.source`);
    await fs.writeFile(sourcePath, content); const sourceStat = await fs.stat(sourcePath, { bigint: true });
    const source = await SourceFile.open(sourcePath, { dev: String(sourceStat.dev), ino: String(sourceStat.ino) });
    const uploaded = await engine.upload(source, root.dirId, `${label}.bin`, { hashPool: hashes }).done;
    assert.equal(uploaded.state, 'COMPLETED'); assert(uploaded.file); assert.equal(uploaded.file.sha256, expected);
    const saved = join(directory, `${label}.saved`), parent = await fs.stat(directory, { bigint: true });
    const serverIdentity = healthy.acquireTransferChannel().serverIdentity; assert(serverIdentity);
    const result = await engine.download(uploaded.file, { destinationPath: saved, parentIdentity: { dev: String(parent.dev), ino: String(parent.ino) } },
      { hashPool: hashes, profileId: randomUUID(), serverIdentity }).done;
    assert.equal(result.receiptAcknowledged, true); assert.equal(result.task.state, 'COMPLETED');
    assert.equal(sha(await fs.readFile(saved)), expected);
    assert.equal(sha(await fs.readFile(join(dataDir, 'objects', uploaded.file.objectId.slice(0, 2), uploaded.file.objectId))), expected);
    assert.equal(healthy.snapshot().connectionId, connectionId); normalSuccesses++;
  }
  async function rawTcp(): Promise<Socket> {
    const socket = connect(address); sockets.push(socket); socket.on('error', () => {}); socket.resume();
    await new Promise<void>((resolve, reject) => { socket.once('connect', resolve); socket.once('error', reject); }); return socket;
  }
  async function rawTls(): Promise<RawPeer> {
    const socket = await connectVerifiedTls(options); sockets.push(socket); return new RawPeer(socket);
  }
  return { server, db, logs, healthy, root, users, session, rawTcp, rawTls, probe, cycle, sample, directory, engine, hashes };
}

test('per-IP unauthenticated L=8 rejects L+1 and sustained excess while a normal user transfers; absolute cleanup restores admission', { timeout: 25_000 }, async t => {
  const f = await setup(t), start = performance.now();
  const held: Socket[] = [];
  for (let index = 0; index < 8; index++) held.push(await f.rawTcp());
  held[0]!.write(Buffer.from([0x16, 0x03, 0x03, 0x40, 0x00]));
  const trickle = setInterval(() => { if (!held[0]!.destroyed) held[0]!.write(Buffer.from([0])); }, 500); t.after(() => clearInterval(trickle));
  await until(() => f.server.stats().admission.unauthenticated === 8); f.sample();
  const working = f.cycle('during-handshake-pressure');
  let rejected = 0;
  for (let index = 0; index < 9; index++) {
    const excess = await f.rawTcp(); await until(() => excess.destroyed); rejected++;
    assert.equal(f.server.stats().admission.unauthenticated, 8); await f.probe(); await delay(400);
  }
  await working;
  await until(() => held.every(socket => socket.destroyed), 12_000);
  await until(() => f.server.stats().admission.connected === 1);
  assert(performance.now() - start < 14_000, 'Trickling must not extend the absolute handshake deadline');
  const recovered = await f.session('attacker'); assert.equal(recovered.snapshot().state, 'authenticated');
  await f.cycle('after-handshake-pressure');
  assert(f.logs.filter(log => log.event === 'ADMISSION_REJECTED').length >= rejected);
  t.diagnostic(JSON.stringify({ load: '8 held TCP sockets; 9 excess connections over >=3.6 s; one 0.5 s trickler', rejected, limit: 8 }));
});

test('control request flood is rate-limited and closed independently while a normal user completes verified transfers', { timeout: 20_000 }, async t => {
  const f = await setup(t), attacker = await f.rawTls(); await attacker.hello();
  const started = performance.now(), healthy = f.cycle('during-control-pressure'); let submitted = 0;
  for (let batch = 0; batch < 8 && !attacker.socket.destroyed; batch++) {
    const first = attacker.frames.length;
    for (let index = 0; index < 16; index++) { attacker.send(MessageType.PING, { nonce: randomBytes(16).toString('hex') }); submitted++; }
    await until(() => attacker.frames.length >= first + 16 || attacker.socket.destroyed);
  }
  await until(() => attacker.socket.destroyed); await healthy; await until(() => f.server.stats().admission.connected === 1);
  assert(f.logs.some(log => log.event === 'CONNECTION_CLOSED' && log.code === 'RATE_LIMITED'));
  const rejected = attacker.frames.filter(frame => frame.metadata.code === 'RATE_LIMITED').length;
  assert(rejected >= 1); assert(submitted > 40); await f.cycle('after-control-pressure');
  t.diagnostic(JSON.stringify({ load: '16-request batches without delay', submitted, rejectionResponses: rejected,
    durationMs: Math.round(performance.now() - started), sustainedRatePerSecond: 20, burst: 40 }));
});

test('configured control burst L=3 rejects exactly the next request without consuming a healthy peer budget', { timeout: 10_000 }, async t => {
  const f = await setup(t, { controlRequestRate: 1, controlRequestBurst: 3 }), attacker = await f.rawTls();
  await attacker.hello();
  for (let index = 0; index < 2; index++) {
    const response = await attacker.request(MessageType.PING, { nonce: randomBytes(16).toString('hex') });
    assert.equal(response.header.type, MessageType.PING); assert.equal(response.metadata.ok, true);
  }
  const response = await attacker.request(MessageType.PING, { nonce: randomBytes(16).toString('hex') });
  assert.equal(response.header.type, MessageType.ERROR); assert.equal(response.metadata.code, 'RATE_LIMITED');
  await until(() => attacker.socket.destroyed); await f.probe();
  assert(f.logs.some(log => log.event === 'CONNECTION_CLOSED' && log.code === 'RATE_LIMITED'));
});

for (const flowType of [MessageType.WINDOW, MessageType.CHECKPOINT] as const) {
  test(`configured ${flowType === MessageType.WINDOW ? 'WINDOW' : 'CHECKPOINT'} burst L=4 isolates an authenticated flow flood`, { timeout: 15_000 }, async t => {
    const f = await setup(t, { flowEventRate: 1, flowEventBurst: 4 });
    const content = randomBytes(1024), path = join(f.directory, 'flow-source'); await fs.writeFile(path, content);
    const stat = await fs.stat(path, { bigint: true });
    const open = () => SourceFile.open(path, { dev: String(stat.dev), ino: String(stat.ino) });
    const seeded = await f.engine.upload(await open(), f.root.dirId, 'flow-source.bin', { hashPool: f.hashes }).done;
    assert(seeded.file);
    const attackerUser = f.users[1]!.user;
    await f.db.call('acl.replace', { userId: attackerUser.userId, rules: [{ userId: attackerUser.userId,
      resourceKind: 'directory', resourceId: f.root.dirId, actions: ['LIST', 'READ'], effect: 'ALLOW', inherit: true }] });
    const attacker = await f.rawTls(); await attacker.hello();
    assert.equal((await attacker.request(MessageType.AUTH_PASSWORD, { username: 'attacker', password })).metadata.ok, true);
    const input = { clientOperationId: randomUUID(), fileId: seeded.file.fileId };
    let reply = validateG2Response(await attacker.request(MessageType.DOWNLOAD_BEGIN, input), 'server');
    assert.equal(reply.type, MessageType.DOWNLOAD_BEGIN);
    if (reply.type === MessageType.DOWNLOAD_BEGIN && !reply.metadata.lease) {
      const transferId = reply.metadata.task.transferId;
      await until(async () => (await f.db.call('tasks.get', { userId: attackerUser.userId,
        expectedAuthVersion: attackerUser.authVersion, transferId })).state === 'TRANSFERRING');
      reply = validateG2Response(await attacker.request(MessageType.DOWNLOAD_BEGIN, input), 'server');
    }
    if (reply.type !== MessageType.DOWNLOAD_BEGIN || !reply.metadata.lease) assert.fail('Expected download lease');
    const { task, lease } = reply.metadata;
    const frame = Buffer.concat(encodeFrame({ type: flowType, flags: FrameFlag.EVENT, requestId: 0n,
      transferId: taskBytes(task.transferId), metadata: flowType === MessageType.WINDOW
        ? { leaseEpoch: lease.leaseEpoch, sendLimit: '0' }
        : { leaseEpoch: lease.leaseEpoch, durablePrefixSha256: EMPTY_SHA256 } }).parts);
    const working = (async () => {
      const uploaded = await f.engine.upload(await open(), f.root.dirId, 'during-flow-flood.bin', { hashPool: f.hashes }).done;
      assert.equal(uploaded.state, 'COMPLETED'); assert.equal(uploaded.file?.sha256, sha(content));
    })();
    attacker.socket.write(Buffer.concat([frame, frame, frame, frame]));
    // Round-trip PING proves all four earlier flow events were processed; its
    // separate control budget must not borrow or consume flow-event tokens.
    assert.equal((await attacker.request(MessageType.PING, { nonce: randomBytes(16).toString('hex') })).metadata.ok, true);
    assert.equal(attacker.socket.destroyed, false);
    attacker.socket.write(frame);
    await until(() => attacker.socket.destroyed); await working; await f.probe();
    const rateCloses = f.logs.filter(log => log.event === 'CONNECTION_CLOSED' && log.code === 'RATE_LIMITED');
    assert.equal(rateCloses.length, 1); assert.notEqual(rateCloses[0]!.connectionId, f.healthy.snapshot().connectionId);
    await until(() => f.server.stats().admission.connected === 1 && f.server.stats().transfers?.activeTasks === 0);
    assert.equal(f.server.stats().transfers?.reservedBytes, 0);
  });
}

test('five failed password checks exhaust one account budget while a distinct normal account remains available', { timeout: 20_000 }, async t => {
  const f = await setup(t), attacker = await f.rawTls(); await attacker.hello();
  for (let index = 0; index < 5; index++) {
    const response = await attacker.request(MessageType.AUTH_PASSWORD, { username: 'attacker', password: 'incorrect' });
    assert.equal(response.metadata.code, 'AUTH_FAILED'); await f.probe();
  }
  for (let index = 0; index < 3; index++) {
    const response = await attacker.request(MessageType.AUTH_PASSWORD, { username: 'attacker', password: 'incorrect' });
    assert.equal(response.metadata.code, 'RATE_LIMITED'); assert.equal(response.metadata.retryable, true);
  }
  const secondHealthy = await f.session('healthy'); assert.equal(secondHealthy.snapshot().state, 'authenticated');
  await f.cycle('during-account-throttle'); assert.equal(f.server.stats().authentication.authenticated, 2);
  t.diagnostic(JSON.stringify({ accountLimitPerMinute: 5, invalidPasswords: 5, rateLimitedResponses: 3, otherAccountLogin: 'passed' }));
});

test('per-user active-task L=4 is shared across two connections; L+1 is rejected and cancelled tasks release credit for later work', { timeout: 20_000 }, async t => {
  const f = await setup(t), first = await f.session('attacker'), second = await f.session('attacker');
  const detach = [first.attachTransferHandler(() => {}), second.attachTransferHandler(() => {})]; t.after(() => detach.forEach(fn => fn()));
  const channels = [first.acquireTransferChannel(), second.acquireTransferChannel()], tasks: string[] = [];
  const metadata = (ordinal: number) => ({ clientOperationId: randomUUID(), dirId: f.users[1]!.root.dirId,
    name: `held-${ordinal}.bin`, size: String(2 * 1024 ** 2), sha256: 'a'.repeat(64) });
  for (let index = 0; index < 4; index++) {
    const response = validateG2Response(await channels[index % 2]!.request(MessageType.UPLOAD_BEGIN, metadata(index)), 'server');
    assert.equal(response.type, MessageType.UPLOAD_BEGIN); if (response.type !== MessageType.UPLOAD_BEGIN) assert.fail('Expected task admission');
    tasks.push(response.metadata.task.transferId);
  }
  await until(() => f.server.stats().transfers?.activeTasks === 4); f.sample();
  const excess = validateG2Response(await channels[0]!.request(MessageType.UPLOAD_BEGIN, metadata(5)), 'server');
  assert.equal(excess.type, MessageType.ERROR); if (excess.type !== MessageType.ERROR) assert.fail('Expected task rejection');
  assert.equal(excess.metadata.code, 'TASK_LIMIT'); await f.cycle('during-task-pressure');
  for (let index = 0; index < tasks.length; index++) {
    const options = { transferId: taskBytes(tasks[index]!) };
    const status = validateG2Response(await channels[index % 2]!.request(MessageType.TASK_STATUS, {}, options), 'server');
    assert.equal(status.type, MessageType.TASK_STATUS); if (status.type !== MessageType.TASK_STATUS) assert.fail('Expected current lease');
    const response = validateG2Response(await channels[index % 2]!.request(MessageType.CANCEL, { leaseEpoch: status.metadata.task.leaseEpoch }, options), 'server');
    assert.equal(response.type, MessageType.CANCEL); if (response.type !== MessageType.CANCEL) assert.fail('Expected cancellation');
    assert.equal(response.metadata.task.state, 'CANCELLED');
  }
  await until(() => f.server.stats().transfers?.activeTasks === 0 && f.server.stats().transfers?.reservedBytes === 0);
  assert.equal((await first.listDirectory({ dirId: f.users[1]!.root.dirId })).entries.length, 0);
  await f.cycle('after-task-pressure'); t.diagnostic(JSON.stringify({ activeTaskLimit: 4, connectionsSharingUser: 2, rejectedTaskCount: 1 }));
});

/** Independently construct a minimal 48-byte request header; malformed bodies bypass the encoder. */
function rawHello(json: string, type = 0x01): Buffer {
  const header = Buffer.alloc(48); header.write('SFT1'); header[4] = 1; header[5] = type;
  header.writeUInt32BE(Buffer.byteLength(json), 8); header.writeBigUInt64BE(1n, 16); return Buffer.concat([header, Buffer.from(json)]);
}
test('oversized declarations, duplicate keys, deep JSON, unknown messages and truncation reject only malformed peers while normal work completes', { timeout: 20_000 }, async t => {
  const f = await setup(t), tooLarge = rawHello('{}').subarray(0, 48); tooLarge.writeUInt32BE(16385, 8);
  const payload = rawHello('{}').subarray(0, 48); payload[5] = MessageType.DATA; payload.writeUInt16BE(FrameFlag.EVENT, 6);
  payload.writeBigUInt64BE(0n, 16); payload[24] = 1; payload.writeUInt32BE(65537, 12);
  const deep = `${'{"x":'.repeat(18)}0${'}'.repeat(18)}`;
  const cases = [
    { name: 'metadata-16KiB-plus-one', bytes: tooLarge }, { name: 'DATA-64KiB-plus-one', bytes: payload },
    { name: 'duplicate-key', bytes: rawHello('{"version":1,"version":1}') }, { name: 'deep-json', bytes: rawHello(deep) },
    { name: 'unknown-type', bytes: rawHello('{}', 0x7e) }, { name: 'truncated', bytes: rawHello('{"version":1}').subarray(0, 50), end: true },
  ];
  const healthy = f.cycle('during-malformed-input');
  for (const entry of cases) {
    const peer = await f.rawTls(), before = f.logs.filter(log => log.event === 'CONNECTION_CLOSED').length;
    if (entry.end) peer.socket.end(entry.bytes); else peer.socket.write(entry.bytes);
    await until(() => peer.socket.destroyed); await until(() => f.server.stats().admission.connected === 1); await f.probe();
    const closed = f.logs.filter(log => log.event === 'CONNECTION_CLOSED').slice(before);
    assert(closed.length > 0); assert(closed.every(log => ['LIMIT_EXCEEDED', 'BAD_JSON', 'BAD_FRAME', 'TRUNCATED_FRAME'].includes(log.code)), JSON.stringify(closed));
    t.diagnostic(JSON.stringify({ input: entry.name, sentBytes: entry.bytes.length, closeCodes: closed.map(log => log.code) })); await delay(250);
  }
  await healthy; await f.cycle('after-malformed-input');
});

test('authenticated slow incomplete frame cannot keep a connection alive beyond the real heartbeat deadline or block a normal user', { timeout: 55_000 }, async t => {
  const f = await setup(t), attacker = await f.rawTls(); await attacker.hello();
  const response = await attacker.request(MessageType.AUTH_PASSWORD, { username: 'attacker', password });
  assert.equal(response.metadata.ok, true); const started = performance.now(); let closedAt = 0;
  attacker.socket.once('close', () => { closedAt = performance.now(); });
  // Announce legal-sized metadata, then keep it incomplete. No PONG is sent.
  const partial = rawHello('{}').subarray(0, 48); partial[5] = MessageType.PING; partial.writeBigUInt64BE(5n, 16); partial.writeUInt32BE(16384, 8);
  attacker.socket.write(partial);
  const timer = setInterval(() => { if (!attacker.socket.destroyed) attacker.socket.write(Buffer.from(' ')); }, 1000); t.after(() => clearInterval(timer));
  await f.cycle('during-slow-frame');
  while (!attacker.socket.destroyed && performance.now() - started < 48_000) { await f.probe(); await delay(1000); }
  assert(attacker.socket.destroyed); assert(performance.now() - started < 48_000);
  await until(() => closedAt > 0); const cutoffMs = Math.round(closedAt - started);
  assert(cutoffMs <= 47_000, 'The 45-second heartbeat deadline includes at most 2 seconds scheduling tolerance');
  assert(f.logs.some(log => log.event === 'CONNECTION_CLOSED' && log.code === 'HEARTBEAT_TIMEOUT'));
  await until(() => f.server.stats().admission.connected === 1); await f.cycle('after-slow-frame');
  t.diagnostic(JSON.stringify({ load: 'authenticated partial frame; one body byte/s; no PONG', cutoffMs, deadlineMs: 45000, schedulingToleranceMs: 2000 }));
});
