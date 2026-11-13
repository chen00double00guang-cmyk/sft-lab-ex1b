import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { after, before, test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import Sqlite from 'better-sqlite3';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import type { DbCommand, DbCommands } from '../apps/server/src/db/types.js';
import { SftServer } from '../apps/server/src/server.js';
import { TransferCoordinator } from '../apps/server/src/transfers/coordinator.js';
import { SessionClient, type KeyLoginCredential } from '../packages/client/src/session.js';
import { TransferClient, type TransferClientOptions, type UploadProgress } from '../packages/client/src/transfers.js';
import { KEY_AUTH_EXPORTER_LABEL, KeySigner, PasswordService, connectVerifiedTls, createClientTrust, keyAuthBytes, type KeyEnrollment } from '../packages/security/src/index.js';
import { MessageType, createSuccessMetadata, validateG1Response } from '../packages/protocol/src/index.js';
import { SourceFile } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { WireConnection } from '../packages/transport/src/connection.js';
import { createTlsFixture, type TlsFixture } from './helpers/tls-fixture.js';
import { encryptedKeyFixture } from './helpers/encrypted-key-fixture.js';

let tls: TlsFixture, workerUrl: URL, hashWorkerUrl: URL, keyWorkerUrl: URL, credential: Awaited<ReturnType<PasswordService['hash']>>;
const password = 'key-integration-fixture-password';
before(async () => {
  tls = await createTlsFixture();
  await build({ entryPoints: { db: 'apps/server/src/db/worker.ts', hash: 'packages/storage/src/hash-worker.ts', key: 'packages/security/src/key-worker.ts' }, outdir: tls.directory,
    outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(join(tls.directory, 'db.mjs')); hashWorkerUrl = pathToFileURL(join(tls.directory, 'hash.mjs'));
  keyWorkerUrl = pathToFileURL(join(tls.directory, 'key.mjs'));
  const passwords = new PasswordService(); credential = await passwords.hash(Buffer.from(password)); passwords.close();
});
after(async () => { await tls?.cleanup(); });
function deferred() { let resolve!: () => void; const promise = new Promise<void>(done => { resolve = done; }); return { promise, resolve }; }
async function until(predicate: () => boolean | Promise<boolean>, timeout = 5000): Promise<void> {
  const deadline = performance.now() + timeout;
  while (performance.now() < deadline) { if (await predicate()) return; await delay(10); } assert.fail('Key authentication boundary not reached');
}
async function fixture(t: TestContext, enableKeyAuth = true) {
  const directory = await fs.mkdtemp(join(tls.directory, 'key-net-')), dataDir = join(directory, 'data');
  const db = new DatabaseClient(join(dataDir, 'metadata/metadata.db'), { workerUrl, resources: { maxPayloadBytes: 32771 } });
  const user = await db.call('users.create', { username: 'alice', credential });
  const root = await db.call('directories.create', { parentId: null, name: '公钥传输' });
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: root.dirId,
    actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  const pair = generateKeyPairSync('ed25519'), key = await db.call('keys.register', { userId: user.userId,
    publicKey: pair.publicKey.export({ type: 'spki', format: 'pem' }).toString() });
  const logs: unknown[] = [], sessions: SessionClient[] = [], wires: WireConnection[] = [], engines: TransferClient[] = [];
  const hashes = new HashPool({ workerUrl: hashWorkerUrl });
  const server = new SftServer({ identity: tls, database: db, dataDir, hashWorkerUrl, port: 0, enableResume: true, enableKeyAuth,
    log: entry => logs.push(entry) });
  t.after(async () => {
    sessions.forEach(client => client.disconnect()); wires.forEach(wire => wire.close());
    await Promise.all(engines.map(engine => engine.close())); await server.stop(); await hashes.close(); await db.close();
  });
  const address = await server.start(), options = { ...address, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) };
  const input: KeyLoginCredential = { username: 'alice', userId: user.userId, keyId: key.keyId, fingerprint: key.fingerprint,
    sign: async message => sign(null, message, pair.privateKey) };
  const client = () => { const value = new SessionClient(undefined, { enableResume: true, enableKeyAuth: true }); sessions.push(value); return value; };
  async function raw() {
    const socket = await connectVerifiedTls(options), exporter = socket.exportKeyingMaterial(32, KEY_AUTH_EXPORTER_LABEL, Buffer.alloc(0));
    const wire = new WireConnection(socket, 'client', { onRequest: async (frame, connection) => {
      await connection.respond(frame, frame.header.type === MessageType.PING ? { ...createSuccessMetadata(), nonce: frame.metadata.nonce! } : createSuccessMetadata());
    } }); wires.push(wire);
    const hello = validateG1Response(await wire.request(MessageType.HELLO, { version: 1, clientName: 'key-negative-fixture', capabilities: ['password', 'ed25519', 'resume'] }), 'server');
    assert.equal(hello.type, MessageType.HELLO);
    return { wire, exporter, connectionId: hello.type === MessageType.HELLO ? hello.metadata.connectionId : '' };
  }
  async function begin(wire: WireConnection) {
    const response = validateG1Response(await wire.request(MessageType.AUTH_KEY_BEGIN, { username: 'alice', keyId: key.keyId }), 'server');
    assert.equal(response.type, MessageType.AUTH_KEY_BEGIN); if (response.type !== MessageType.AUTH_KEY_BEGIN) throw new Error('Missing key challenge'); return response.metadata;
  }
  const engine = (client: SessionClient, options: TransferClientOptions = {}) => { const value = new TransferClient(client, options); engines.push(value); return value; };
  return { directory, dataDir, db, user, root, pair, key, server, logs, hashes, options, input, client, raw, begin, engine };
}

test('real TLS key authentication binds the enrolled user and uploads verified content on that session', { timeout: 15000 }, async t => {
  const f = await fixture(t), client = f.client(); const hello = await client.connect(f.options); let signed = 0;
  const authenticated = await client.loginKey({ ...f.input, sign: async (message, signal) => {
    signed++; assert.equal(message.byteLength, 146); assert.equal(signal.aborted, false); return sign(null, message, f.pair.privateKey);
  } });
  assert.equal(signed, 1); assert.equal(authenticated.connectionId, hello.connectionId); assert.equal(authenticated.user?.userId, f.user.userId);
  const principal = f.server.auth.principal(authenticated.connectionId!); assert.equal(principal?.authMethod, 'ed25519');
  assert.equal(principal?.authMethod === 'ed25519' && principal.keyId, f.key.keyId);
  const content = Buffer.alloc(262151, 0x65), path = join(f.directory, 'source.bin'); await fs.writeFile(path, content, { mode: 0o600 });
  const sourceStat = await fs.stat(path, { bigint: true });
  const task = await f.engine(client).upload(await SourceFile.open(path, { dev: String(sourceStat.dev), ino: String(sourceStat.ino) }), f.root.dirId, 'key-upload.bin', { hashPool: f.hashes }).done;
  assert(task.file); const stored = await fs.readFile(join(f.dataDir, 'objects', task.file.objectId.slice(0, 2), task.file.objectId));
  const independentSha256 = createHash('sha256').update(stored).digest('hex'); assert.equal(independentSha256, task.sha256); assert.deepEqual(stored, content);
  assert.equal((await client.listDirectory({ dirId: f.root.dirId })).entries.length, 1);
  assert(!JSON.stringify(f.logs).includes(password));
  t.diagnostic(`KEY_AUTH_EVIDENCE ${JSON.stringify({ scenario: 'key-login-upload', userId: f.user.userId, keyId: f.key.keyId,
    connectionId: authenticated.connectionId, transferId: task.transferId, totalBytes: content.length, independentSha256, state: task.state })}`);
  await client.logout(); assert.equal(client.snapshot().state, 'disconnected');
});

test('a real encrypted-private-key Worker authenticates TLS, transfers both directions and refuses its stale callback', { timeout: 20000 }, async t => {
  const f = await fixture(t), passphrase = 'key-tls-worker-fixture-only', encrypted = await encryptedKeyFixture(Buffer.from(passphrase));
  const key = await f.db.call('keys.register', { userId: f.user.userId, publicKey: encrypted.publicKey.export({ type: 'spki', format: 'pem' }).toString() });
  const enrollment: KeyEnrollment = { schemaVersion: 1, algorithm: 'ed25519', username: 'alice', userId: f.user.userId,
    keyId: key.keyId, fingerprint: key.fingerprint };
  const path = join(f.directory, 'encrypted-key.pem'); await fs.writeFile(path, encrypted.pem, { mode: 0o600 });
  const info = await fs.lstat(path, { bigint: true }), selection = { path, identity: { dev: String(info.dev), ino: String(info.ino) } };
  const signer = new KeySigner({ workerUrl: keyWorkerUrl }); t.after(() => signer.close());
  const secret = Buffer.from(passphrase), unlocked = await signer.unlock(selection, enrollment, secret); assert.equal(unlocked.fingerprint, key.fingerprint);
  assert(secret.every(byte => byte === 0)); const signing = signer.credential(), client = f.client();
  await client.connect(f.options); const loggedIn = await client.loginKey(signing); assert.equal(loggedIn.user?.userId, f.user.userId);
  const engine = f.engine(client), content = Buffer.alloc(262267, 0x63), sourcePath = join(f.directory, 'worker-source.bin');
  await fs.writeFile(sourcePath, content, { mode: 0o600 }); const stat = await fs.stat(sourcePath, { bigint: true });
  const upload = await engine.upload(await SourceFile.open(sourcePath, { dev: String(stat.dev), ino: String(stat.ino) }),
    f.root.dirId, 'worker-upload.bin', { hashPool: f.hashes }).done; assert(upload.file);
  const parent = await fs.stat(f.directory, { bigint: true }), destinationPath = join(f.directory, 'worker-downloaded.bin');
  const download = await engine.download(upload.file, { destinationPath, parentIdentity: { dev: String(parent.dev), ino: String(parent.ino) } },
    { hashPool: f.hashes, profileId: randomUUID(), serverIdentity: client.acquireTransferChannel().serverIdentity! }).done;
  const expected = createHash('sha256').update(content).digest('hex');
  const uploadSha256 = createHash('sha256').update(await fs.readFile(join(f.dataDir, 'objects', upload.file.objectId.slice(0, 2), upload.file.objectId))).digest('hex');
  const downloadSha256 = createHash('sha256').update(await fs.readFile(destinationPath)).digest('hex');
  assert.equal(uploadSha256, expected); assert.equal(downloadSha256, expected); assert(download.receiptAcknowledged);
  await client.logout(); await signer.lock(); assert.equal(signer.stats().workers, 0);
  await client.connect(f.options); await assert.rejects(client.loginKey(signing), { code: 'KEY_LOCKED' }); assert.equal(client.snapshot().state, 'disconnected');
  await signer.unlock(selection, enrollment, Buffer.from(passphrase)); await client.connect(f.options); await client.loginKey(signer.credential());
  assert.equal(client.snapshot().user?.userId, f.user.userId); await client.logout(); await signer.close();
  assert(!JSON.stringify(f.logs).includes(passphrase)); assert(!JSON.stringify(f.logs).includes(encrypted.pem.toString()));
  t.diagnostic(`KEY_SIGNER_EVIDENCE ${JSON.stringify({ scenario: 'real-worker-tls-bidirectional', userId: f.user.userId, keyId: key.keyId,
    upload: { transferId: upload.transferId, state: upload.state, bytes: content.length, independentSha256: uploadSha256 },
    download: { transferId: download.task.transferId, state: download.task.state, bytes: content.length, independentSha256: downloadSha256, receiptAcknowledged: download.receiptAcknowledged },
    staleCallbackRefused: true, sameKeyFreshUnlockLoggedIn: true, workersFinally: signer.stats().workers })}`);
});

test('invalid proof, wrong exporter and replay fail over real TLS and consume each attempted challenge', { timeout: 12000 }, async t => {
  const f = await fixture(t), c = await f.raw(), a = await f.begin(c.wire);
  const correct = sign(null, keyAuthBytes(a, c.exporter), f.pair.privateKey).toString('hex');
  const prove = async (challengeId: string, signature: string) => validateG1Response(await c.wire.request(MessageType.AUTH_KEY_PROOF, { challengeId, signature }), 'server');
  assert.equal((await prove(a.challengeId, '00'.repeat(64))).metadata.code, 'AUTH_FAILED');
  assert.equal((await prove(a.challengeId, correct)).metadata.code, 'AUTH_FAILED');
  const b = await f.begin(c.wire);
  assert.equal((await prove(b.challengeId, sign(null, keyAuthBytes(b, Buffer.alloc(32)), f.pair.privateKey).toString('hex'))).metadata.code, 'AUTH_FAILED');
  const final = await f.begin(c.wire), finalProof = sign(null, keyAuthBytes(final, c.exporter), f.pair.privateKey).toString('hex');
  assert.equal((await prove(final.challengeId, finalProof)).type, MessageType.AUTH_KEY_PROOF);
  assert.equal((await prove(final.challengeId, finalProof)).metadata.code, 'ALREADY_AUTHENTICATED');
  assert(!JSON.stringify(f.logs).includes(finalProof));
});

test('a proof from another verified TLS connection cannot bind the new challenge', { timeout: 12000 }, async t => {
  const f = await fixture(t), a = await f.raw(), b = await f.raw(), ca = await f.begin(a.wire), cb = await f.begin(b.wire);
  assert.notDeepEqual(a.exporter, b.exporter);
  const signature = sign(null, keyAuthBytes(ca, a.exporter), f.pair.privateKey).toString('hex');
  const failure = validateG1Response(await b.wire.request(MessageType.AUTH_KEY_PROOF, { challengeId: cb.challengeId, signature }), 'server');
  assert.equal(failure.metadata.code, 'AUTH_FAILED');
  const success = validateG1Response(await a.wire.request(MessageType.AUTH_KEY_PROOF, { challengeId: ca.challengeId, signature }), 'server');
  assert.equal(success.type, MessageType.AUTH_KEY_PROOF); assert.equal(f.server.auth.principal(b.connectionId), null);
  t.diagnostic(`KEY_AUTH_EVIDENCE ${JSON.stringify({ scenario: 'cross-connection-refused', sourceConnectionId: a.connectionId, targetConnectionId: b.connectionId,
    targetAuthenticated: false, sourceAuthenticated: true, code: failure.metadata.code })}`);
});

test('staged capability negotiation keeps password clients compatible and refuses unnegotiated key login', { timeout: 12000 }, async t => {
  const f = await fixture(t, false), client = f.client(); await client.connect(f.options);
  assert.equal(client.keyAuthenticationAvailable(), false); await assert.rejects(client.loginKey(f.input), { code: 'KEY_AUTH_DISABLED' });
  await client.loginPassword('alice', password); assert.equal(client.snapshot().state, 'authenticated');
});

test('an invalid private signing key fails without falling back to a password', { timeout: 12000 }, async t => {
  const f = await fixture(t), client = f.client(), wrong = generateKeyPairSync('ed25519'); await client.connect(f.options);
  await assert.rejects(client.loginKey({ ...f.input, sign: async message => sign(null, message, wrong.privateKey) }), { code: 'AUTH_FAILED' });
  assert.equal(client.snapshot().state, 'awaiting-auth'); await client.loginKey(f.input); assert.equal(client.snapshot().state, 'authenticated');
});

for (const field of ['username', 'userId', 'keyId', 'fingerprint', 'connectionId', 'expiryUnixSeconds'] as const) {
  test(`client refuses a mismatched challenge ${field} before invoking the signer`, { timeout: 12000 }, async t => {
    const f = await fixture(t), client = f.client(), original = WireConnection.prototype.respond; let signed = 0;
    WireConnection.prototype.respond = function(frame, metadata, options) {
      if (frame.header.type === MessageType.AUTH_KEY_BEGIN && metadata.ok === true) metadata = { ...metadata,
        [field]: field === 'username' ? 'other' : field === 'fingerprint' ? '00'.repeat(32) : field === 'expiryUnixSeconds' ? String(Math.floor(Date.now() / 1000) + 600) : randomUUID() };
      return original.call(this, frame, metadata, options);
    };
    try {
      await client.connect(f.options);
      await assert.rejects(client.loginKey({ ...f.input, sign: async message => { signed++; return sign(null, message, f.pair.privateKey); } }), { code: 'KEY_BINDING_INVALID' });
      assert.equal(signed, 0); assert.equal(client.snapshot().state, 'disconnected');
    } finally { WireConnection.prototype.respond = original; }
  });
}

test('a late signer result cannot authenticate or disconnect a new connection generation', { timeout: 12000 }, async t => {
  const f = await fixture(t), client = f.client(), entered = deferred(), release = deferred(); await client.connect(f.options);
  const pending = client.loginKey({ ...f.input, sign: async message => { const signature = sign(null, message, f.pair.privateKey); entered.resolve(); await release.promise; return signature; } });
  const rejected = assert.rejects(pending, { code: 'CONNECTION_CLOSED' });
  try {
    await entered.promise; client.disconnect(); const next = await client.connect(f.options); release.resolve(); await rejected;
    assert.equal(client.snapshot().state, 'awaiting-auth'); assert.equal(client.snapshot().connectionId, next.connectionId);
    await client.loginKey(f.input); assert.equal(client.snapshot().state, 'authenticated');
  } finally { release.resolve(); }
});

test('key revocation closes its sessions/challenges and preserves a different valid key on the same user', { timeout: 12000 }, async t => {
  const f = await fixture(t), a = f.client(), b = f.client(), other = generateKeyPairSync('ed25519');
  const keyB = await f.db.call('keys.register', { userId: f.user.userId, publicKey: other.publicKey.export({ type: 'spki', format: 'pem' }).toString() });
  await a.connect(f.options); await a.loginKey(f.input); await b.connect(f.options);
  await b.loginKey({ ...f.input, keyId: keyB.keyId, fingerprint: keyB.fingerprint, sign: async message => sign(null, message, other.privateKey) });
  const pending = await f.raw(); await f.begin(pending.wire);
  const revoked = await f.server.auth.revokeKey(f.user.userId, f.key.keyId); assert.equal(revoked.status, 'REVOKED');
  await until(() => a.snapshot().state === 'disconnected' && pending.wire.signal.aborted);
  assert.equal(b.snapshot().state, 'authenticated'); assert.equal((await b.listDirectory({ dirId: f.root.dirId })).entries.length, 0);
  await a.connect(f.options); await assert.rejects(a.loginKey(f.input), { code: 'AUTH_FAILED' });
  t.diagnostic(`KEY_AUTH_EVIDENCE ${JSON.stringify({ scenario: 'key-revocation-isolation', userId: f.user.userId, revokedKeyId: f.key.keyId,
    otherKeyId: keyB.keyId, oldSessionClosed: true, oldChallengeClosed: true, revokedLoginRefused: true, otherSessionAuthenticated: true })}`);
});

test('client validates signer shape and returned proof before sending credentials', { timeout: 12000 }, async t => {
  const f = await fixture(t), client = f.client(); await client.connect(f.options);
  await assert.rejects(client.loginKey({ ...f.input, sign: null } as unknown as KeyLoginCredential), { code: 'KEY_BINDING_INVALID' });
  assert.equal(client.snapshot().state, 'awaiting-auth');
  await assert.rejects(client.loginKey({ ...f.input, sign: async () => 'invalid proof' } as unknown as KeyLoginCredential), { code: 'KEY_INVALID' });
  assert.equal(client.snapshot().state, 'disconnected'); assert.equal(f.server.auth.stats().authenticated, 0);
});

for (const otherCredential of ['password', 'other-key'] as const) {
  test(`revoking an active key drains both directions while same-user ${otherCredential} transfers complete`, { timeout: 25000 }, async t => {
    const f = await fixture(t), a = f.client(), b = f.client(); await a.connect(f.options); await a.loginKey(f.input);
    await b.connect(f.options);
    if (otherCredential === 'password') await b.loginPassword('alice', password);
    else {
      const pair = generateKeyPairSync('ed25519'), key = await f.db.call('keys.register', { userId: f.user.userId,
        publicKey: pair.publicKey.export({ type: 'spki', format: 'pem' }).toString() });
      await b.loginKey({ ...f.input, keyId: key.keyId, fingerprint: key.fingerprint, sign: async bytes => sign(null, bytes, pair.privateKey) });
    }
    const ea = f.engine(a), eb = f.engine(b), content = Buffer.alloc(2 * 1024 ** 2 + 117, 0x36);
    async function source(name: string) {
      const path = join(f.directory, name); await fs.writeFile(path, content, { mode: 0o600 });
      const stat = await fs.stat(path, { bigint: true }); return SourceFile.open(path, { dev: String(stat.dev), ino: String(stat.ino) });
    }
    const seed = await ea.upload(await source('seed.bin'), f.root.dirId, 'seed.bin', { hashPool: f.hashes }).done; assert(seed.file);
    await until(() => f.server.stats().transfers?.activeTasks === 0);
    const parent = await fs.stat(f.directory, { bigint: true });
    const selection = (name: string) => ({ destinationPath: join(f.directory, name), parentIdentity: { dev: String(parent.dev), ino: String(parent.ino) } });
    const da = selection('victim-download.bin'), db = selection('other-download.bin'), sa = await source('victim-source.bin'), sb = await source('other-source.bin');
    const identities = new Set([sa, sb].map(value => `${value.identity.dev}:${value.identity.ino}`)), serverWires = new WeakSet<WireConnection>();
    const bytes = new Map<string, number>(), credits = new Map<string, number>(), waiting = new Set<() => void>(); let released = false;
    const id = (value: Uint8Array) => { const hex = Buffer.from(value).toString('hex'); return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`; };
    const request = TransferCoordinator.prototype.request, incoming = TransferCoordinator.prototype.event,
      outgoing = WireConnection.prototype.event, read = SourceFile.prototype.read;
    async function hold(signal?: AbortSignal) {
      if (released || signal?.aborted) return;
      await new Promise<void>(resolve => {
        const done = () => { waiting.delete(done); signal?.removeEventListener('abort', done); resolve(); };
        waiting.add(done); signal?.addEventListener('abort', done, { once: true }); if (signal?.aborted) done();
      });
    }
    const release = () => { released = true; for (const done of [...waiting]) done(); };
    TransferCoordinator.prototype.request = function(peer, frame) { serverWires.add(peer.wire); return request.call(this, peer, frame); };
    TransferCoordinator.prototype.event = function(peer, frame) {
      const result = incoming.call(this, peer, frame);
      if (frame.header.type === MessageType.DATA) { const key = id(frame.header.transferId); bytes.set(key, (bytes.get(key) ?? 0) + frame.payload.byteLength); }
      return result;
    };
    SourceFile.prototype.read = async function(offset, length, options) {
      if (identities.has(`${this.identity.dev}:${this.identity.ino}`) && offset >= 65542) await hold(options?.signal);
      return read.call(this, offset, length, options);
    };
    WireConnection.prototype.event = async function(type, metadata, options = {}) {
      const key = options.transferId ? id(options.transferId) : '';
      if (serverWires.has(this) && type === MessageType.DATA && Number(options.offset ?? 0) >= 65542) await hold(this.signal);
      await outgoing.call(this, type, metadata, options);
      if (serverWires.has(this) && type === MessageType.DATA) bytes.set(key, (bytes.get(key) ?? 0) + options.payload!.byteLength);
      if (serverWires.has(this) && type === MessageType.WINDOW) credits.set(key, (credits.get(key) ?? 0) + 1);
    };
    try {
      const ua = ea.upload(sa, f.root.dirId, 'victim-upload.bin', { hashPool: f.hashes }), ub = eb.upload(sb, f.root.dirId, 'other-upload.bin', { hashPool: f.hashes });
      const opts = (client: SessionClient) => ({ hashPool: f.hashes, profileId: randomUUID(), serverIdentity: client.acquireTransferChannel().serverIdentity! });
      const ha = ea.download(seed.file, da, opts(a)), hb = eb.download(seed.file, db, opts(b));
      const failed = Promise.all([assert.rejects(ua.done), assert.rejects(ha.done)]); void failed.catch(() => undefined);
      try {
        await until(() => [ua.snapshot(), ub.snapshot()].every(value => value.phase === 'TRANSFERRING' && value.durableOffset > 0)
          && [ha.snapshot(), hb.snapshot()].every(value => value.phase === 'TRANSFERRING' && value.durableOffset > 0));
      } catch (error) { t.diagnostic(JSON.stringify({ uploads: [ua.snapshot(), ub.snapshot()], downloads: [ha.snapshot(), hb.snapshot()], server: f.server.stats(), logs: f.logs })); throw error; }
      assert.equal(f.server.stats().transfers?.activeTasks, 4);
      const ids = [ua.snapshot().transferId!, ha.snapshot().transferId!], allIds = [...ids, ub.snapshot().transferId!, hb.snapshot().transferId!];
      const readPersisted = () => Promise.all(allIds.map(transferId => f.db.call('tasks.get', { userId: f.user.userId, expectedAuthVersion: 1, transferId })));
      let simultaneous = await readPersisted();
      // A download's local checkpoint precedes its CHECKPOINT message and the
      // server transaction. Observe that durable boundary before revoking it.
      await until(async () => {
        simultaneous = await readPersisted();
        return simultaneous.every(task => task.state === 'TRANSFERRING' && BigInt(task.durableOffset) > 0n);
      });
      assert(simultaneous.every(task => task.state === 'TRANSFERRING' && BigInt(task.durableOffset) > 0n));
      await f.server.auth.revokeKey(f.user.userId, f.key.keyId); await failed;
      assert.equal(ea.stats().active, 0); assert.equal(f.server.stats().transfers?.activeTasks, 2); assert.equal(b.snapshot().state, 'authenticated');
      const cancelled = await Promise.all(ids.map(transferId => f.db.call('tasks.get', { userId: f.user.userId, expectedAuthVersion: 1, transferId })));
      assert(cancelled.every(task => task.state === 'CANCELLED' && task.error?.code === 'CREDENTIAL_REVOKED'));
      const stopped = ids.map(transferId => ({ transferId, dataBytes: bytes.get(transferId) ?? 0, windows: credits.get(transferId) ?? 0 }));
      release(); const [completedUpload, completedDownload] = await Promise.all([ub.done, hb.done]); assert(completedUpload.file);
      const stored = await fs.readFile(join(f.dataDir, 'objects', completedUpload.file.objectId.slice(0, 2), completedUpload.file.objectId));
      const local = await fs.readFile(db.destinationPath), digest = createHash('sha256').update(content).digest('hex');
      assert.equal(createHash('sha256').update(stored).digest('hex'), digest); assert.equal(createHash('sha256').update(local).digest('hex'), digest);
      assert.equal(completedDownload.receiptAcknowledged, true); await assert.rejects(fs.access(da.destinationPath));
      assert.equal((await b.listDirectory({ dirId: f.root.dirId })).entries.length, 2);
      assert.deepEqual(ids.map(transferId => ({ transferId, dataBytes: bytes.get(transferId) ?? 0, windows: credits.get(transferId) ?? 0 })), stopped);
      await until(() => f.server.stats().transfers?.activeTasks === 0);
      t.diagnostic(`KEY_AUTH_EVIDENCE ${JSON.stringify({ scenario: `active-revocation-${otherCredential}`, scope: 'Real TLS with controlled source-read/outgoing DATA gates; no bandwidth claim.',
        userId: f.user.userId, revokedKeyId: f.key.keyId, simultaneous: simultaneous.map(task => ({ transferId: task.transferId, direction: task.direction, durableOffset: task.durableOffset, state: task.state })),
        cancelled: cancelled.map(task => ({ transferId: task.transferId, direction: task.direction, state: task.state, code: task.error?.code })),
        stableAfterRevocation: stopped, otherCredential, completed: [completedUpload, completedDownload.task].map(task => ({ transferId: task.transferId, direction: task.direction, state: task.state, independentSha256: digest })),
        victimLocalPublished: false, activeSlotsAfterRevocation: 2, activeSlotsFinally: f.server.stats().transfers?.activeTasks })}`);
    } finally {
      release(); TransferCoordinator.prototype.request = request; TransferCoordinator.prototype.event = incoming;
      WireConnection.prototype.event = outgoing; SourceFile.prototype.read = read;
    }
  });
}

for (const boundary of ['before-commit', 'after-commit', 'audit-failure'] as const) {
  test(`key revocation at upload publication ${boundary} joins local publication and respects durable ordering`, { timeout: 15000 }, async t => {
    const f = await fixture(t), client = f.client(), entered = deferred(), release = deferred(), keyAttempted = deferred();
    await client.connect(f.options); await client.loginKey(f.input);
    const engine = f.engine(client), content = Buffer.alloc(131079, 0x43), path = join(f.directory, 'publication.bin');
    await fs.writeFile(path, content, { mode: 0o600 }); const stat = await fs.stat(path, { bigint: true });
    const call = f.db.call.bind(f.db);
    const mocked = t.mock.method(f.db, 'call', async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
      if (command === 'tasks.commitUpload' && boundary !== 'after-commit') { entered.resolve(); await release.promise; }
      try {
        const result = await call(command, input);
        if (command === 'tasks.commitUpload' && boundary === 'after-commit') { entered.resolve(); await release.promise; }
        return result;
      } finally { if (command === 'keys.revoke') keyAttempted.resolve(); }
    });
    const handle = engine.upload(await SourceFile.open(path, { dev: String(stat.dev), ino: String(stat.ino) }), f.root.dirId, 'publication.bin', { hashPool: f.hashes });
    const clientOutcome = handle.done.then(task => ({ state: task.state }), error => ({ code: (error as { code: string }).code }));
    let sqlite: Sqlite.Database | null = null;
    try {
      await entered.promise; const transferId = handle.snapshot().transferId!;
      if (boundary === 'audit-failure') {
        sqlite = new Sqlite(join(f.dataDir, 'metadata/metadata.db'));
        sqlite.exec("CREATE TRIGGER fail_key_audit BEFORE INSERT ON audit_events WHEN NEW.event='KEY_REVOKED' BEGIN SELECT RAISE(ABORT,'injected key audit failure'); END;");
      }
      let finished = false;
      const revoking = f.server.auth.revokeKey(f.user.userId, f.key.keyId).then(key => { finished = true; return { key }; }, error => { finished = true; return { code: (error as { code: string }).code }; });
      await keyAttempted.promise; assert.equal(finished, false); assert.equal(f.server.auth.principal(client.snapshot().connectionId ?? ''), null);
      release.resolve(); const outcome = await revoking; await clientOutcome;
      if (boundary === 'audit-failure') {
        assert('code' in outcome); assert.equal(outcome.code, 'AUTH_UNAVAILABLE');
        assert.equal((await call('keys.list', { userId: f.user.userId }))[0]!.status, 'ACTIVE');
        assert.equal(f.server.auth.stats().maintenance, true);
        assert.throws(() => f.server.auth.register({ connectionId: randomUUID(), remoteAddress: '127.0.0.1', deadlineMs: performance.now() + 30000 }), { code: 'SERVICE_MAINTENANCE' });
      } else { assert('key' in outcome); assert.equal(outcome.key.status, 'REVOKED'); }
      const task = await call('tasks.get', { userId: f.user.userId, expectedAuthVersion: 1, transferId });
      assert.equal(task.state, boundary === 'after-commit' ? 'COMPLETED' : 'CANCELLED');
      let independentSha256: string | null = null;
      if (task.direction === 'upload' && task.file) {
        const stored = await fs.readFile(join(f.dataDir, 'objects', task.file.objectId.slice(0, 2), task.file.objectId));
        independentSha256 = createHash('sha256').update(stored).digest('hex'); assert.equal(independentSha256, task.sha256);
      } else { assert.equal(task.error?.code, 'CREDENTIAL_REVOKED'); assert.equal(task.direction === 'upload' && task.reservation, 'RELEASED'); }
      assert.equal(f.server.stats().transfers?.activeTasks, 0);
      t.diagnostic(`KEY_AUTH_EVIDENCE ${JSON.stringify({ scenario: `publication-${boundary}`, transferId, state: task.state,
        revocationWaitedForLocalPublication: true, keyPersistedRevoked: boundary !== 'audit-failure', maintenance: f.server.auth.stats().maintenance,
        independentSha256, activeSlotsFinally: f.server.stats().transfers?.activeTasks })}`);
    } finally { release.resolve(); sqlite?.close(); mocked.mock.restore(); }
  });
}

test('key revocation during persisted resume preparation drains the reset before returning', { timeout: 15000 }, async t => {
  const f = await fixture(t), client = f.client(); await client.connect(f.options); await client.loginKey(f.input);
  const channel = client.acquireTransferChannel(), content = Buffer.alloc(524411, 0x71), path = join(f.directory, 'resume.bin');
  await fs.writeFile(path, content, { mode: 0o600 }); const stat = await fs.stat(path, { bigint: true }), identity = { dev: String(stat.dev), ino: String(stat.ino) };
  let pausing: Promise<UploadProgress> | undefined;
  const engine = f.engine(client, { onProgress: value => {
    if (value.phase === 'TRANSFERRING' && value.sentBytes >= 65542 && !pausing) pausing = handle.pause();
  } });
  const handle = engine.upload(await SourceFile.open(path, identity), f.root.dirId, 'resume.bin', { hashPool: f.hashes });
  const paused = await handle.done; await pausing; assert.equal(paused.state, 'PAUSED'); assert(BigInt(paused.durableOffset) > 0n);
  const entered = deferred(), release = deferred(), keyAttempted = deferred(), call = f.db.call.bind(f.db);
  const mock = t.mock.method(f.db, 'call', async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    try {
      const result = await call(command, input);
      if (command === 'tasks.resumePrepare') { entered.resolve(); await release.promise; }
      return result;
    } finally { if (command === 'keys.revoke') keyAttempted.resolve(); }
  });
  const originalEvent = TransferCoordinator.prototype.event; let resumedDataBytes = 0;
  TransferCoordinator.prototype.event = function(peer, frame) {
    if (frame.header.type === MessageType.DATA) resumedDataBytes += frame.payload.byteLength;
    return originalEvent.call(this, peer, frame);
  };
  try {
    const resuming = engine.resumeUpload(await SourceFile.open(path, identity),
      { userId: f.user.userId, serverIdentity: channel.serverIdentity!, task: paused }, { hashPool: f.hashes });
    const refused = assert.rejects(resuming.done); void refused.catch(() => undefined); await entered.promise;
    assert((await call('tasks.recovery', {})).tasks.find(row => row.task.transferId === paused.transferId)?.resetIntent);
    let settled = false;
    const revoking = f.server.auth.revokeKey(f.user.userId, f.key.keyId).then(value => { settled = true; return value; });
    await keyAttempted.promise; assert.equal(settled, false); release.resolve(); await revoking; await refused;
    const final = await call('tasks.get', { userId: f.user.userId, expectedAuthVersion: 1, transferId: paused.transferId });
    assert.equal(final.state, 'CANCELLED'); assert.equal(final.error?.code, 'CREDENTIAL_REVOKED');
    const sqlite = new Sqlite(join(f.dataDir, 'metadata/metadata.db'), { readonly: true });
    try { assert.equal((sqlite.prepare('SELECT COUNT(*) AS n FROM transfer_reset_intents WHERE transfer_id=?').get(paused.transferId) as { n: number }).n, 0); }
    finally { sqlite.close(); }
    assert.equal(resumedDataBytes, 0); assert.equal(f.server.stats().transfers?.activeTasks, 0); assert.equal(engine.stats().active, 0);
    t.diagnostic(`KEY_AUTH_EVIDENCE ${JSON.stringify({ scenario: 'resume-preparation-revoked', transferId: paused.transferId, pausedDurableOffset: paused.durableOffset,
      intentPersistedBeforeRevocation: true, revocationWaitedForPreparation: true, resetIntentFinally: null,
      state: final.state, code: final.error?.code, resumedDataBytes, activeSlotsFinally: f.server.stats().transfers?.activeTasks })}`);
  } finally { release.resolve(); mock.mock.restore(); TransferCoordinator.prototype.event = originalEvent; }
});

test('real 30 second authentication deadline closes a late renewed challenge without extension', { timeout: 40000 }, async t => {
  const f = await fixture(t), c = await f.raw(), first = await f.begin(c.wire), began = performance.now(); let closedAt = 0;
  c.wire.signal.addEventListener('abort', () => { closedAt = performance.now(); }, { once: true });
  await delay(21000); assert.equal(c.wire.signal.aborted, false); const renewed = await f.begin(c.wire);
  assert.equal(renewed.expiryUnixSeconds, first.expiryUnixSeconds);
  await until(() => c.wire.signal.aborted, 12000); const elapsedMs = Math.round(closedAt - began);
  assert(elapsedMs >= 29000 && elapsedMs < 38000);
  await assert.rejects(c.wire.request(MessageType.AUTH_KEY_PROOF, { challengeId: renewed.challengeId,
    signature: sign(null, keyAuthBytes(renewed, c.exporter), f.pair.privateKey).toString('hex') }));
  assert.equal(f.server.auth.principal(c.connectionId), null);
  t.diagnostic(`KEY_AUTH_EVIDENCE ${JSON.stringify({ scenario: 'real-auth-deadline-expiry', connectionId: c.connectionId, elapsedMs,
    renewedAfterMs: 21000, expiryUnchanged: true, connectionClosed: true, authenticated: false, clock: 'actual monotonic elapsed; no injected clock' })}`);
});
