import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { createReadStream } from 'node:fs';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { after, before, test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import type { CatalogDirectory, PublicUser } from '../apps/server/src/db/types.js';
import { SftServer, type ServerOptions } from '../apps/server/src/server.js';
import { SessionClient, type TransferSession } from '../packages/client/src/session.js';
import { TransferClient, type DownloadProgress } from '../packages/client/src/transfers.js';
import { SourceFile, type DownloadSelection } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { PasswordService, createClientTrust } from '../packages/security/src/index.js';
import { MessageType, validateG2Response, type Frame, type TransferFile } from '../packages/protocol/src/index.js';
import { createTlsFixture, type TlsFixture } from './helpers/tls-fixture.js';

let tls: TlsFixture, workerUrl: URL, hashWorkerUrl: URL;
let credential: Awaited<ReturnType<PasswordService['hash']>>;
const password = 'g3-local-isolation-test-only', userCount = 5, minimumBytes = 2 * 1024 ** 2;
const idBytes = (id: string): Buffer => Buffer.from(id.replaceAll('-', ''), 'hex');
before(async () => {
  tls = await createTlsFixture();
  await build({ entryPoints: { database: 'apps/server/src/db/worker.ts', hash: 'packages/storage/src/hash-worker.ts' }, outdir: tls.directory,
    outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(join(tls.directory, 'database.mjs')); hashWorkerUrl = pathToFileURL(join(tls.directory, 'hash.mjs'));
  const service = new PasswordService(); credential = await service.hash(Buffer.from(password)); service.close();
});
after(async () => { await tls?.cleanup(); });
async function until(predicate: () => boolean | Promise<boolean>, timeout = 10_000): Promise<void> {
  const end = performance.now() + timeout;
  while (performance.now() < end) { if (await predicate()) return; await delay(10); }
  assert.fail('Expected multi-user integration condition before deadline');
}
async function diskDigest(path: string): Promise<string> {
  const hash = createHash('sha256'); for await (const chunk of createReadStream(path)) hash.update(chunk); return hash.digest('hex');
}
function gate() { let release!: () => void; const promise = new Promise<void>(resolve => { release = resolve; }); return { promise, release }; }
async function setup(t: TestContext) {
  const directory = await fs.mkdtemp(join(tls.directory, 'g3-isolation-')), dataDir = join(directory, 'data');
  const db = new DatabaseClient(join(dataDir, 'metadata/metadata.db'), { workerUrl });
  const hashes = new HashPool({ workerUrl: hashWorkerUrl });
  const logs: Array<Parameters<NonNullable<ServerOptions['log']>>[0]> = [];
  const server = new SftServer({ identity: tls, database: db, dataDir, hashWorkerUrl, port: 0, log: entry => logs.push(entry) });
  const sessions: SessionClient[] = [], transfers: TransferClient[] = [];
  const progress: Array<((value: DownloadProgress) => void) | null> = Array.from({ length: userCount }, () => null);
  let barrier: ReturnType<typeof gate> | null = null, peakActive = 0, peakBytes = 0, overBudget = false;
  const release = (): void => { const current = barrier; barrier = null; current?.release(); };
  const sample = (): void => {
    const snapshot = server.stats().transfers;
    if (snapshot) {
      peakActive = Math.max(peakActive, snapshot.activeTasks); peakBytes = Math.max(peakBytes, snapshot.reservedBytes);
      if (snapshot.activeTasks > 32 || snapshot.reservedBytes > 32 * 1024 ** 2) overBudget = true;
    }
  };
  const timer = setInterval(sample, 5); timer.unref();
  t.after(async () => {
    clearInterval(timer); release(); for (const session of sessions) session.disconnect();
    await Promise.allSettled(transfers.map(value => value.close())); await server.stop(); await hashes.close(); await db.close();
  });
  const users: Array<{ user: PublicUser; root: CatalogDirectory }> = [];
  for (let index = 0; index < userCount; index++) {
    const user = await db.call('users.create', { username: `user${index}`, credential });
    const root = await db.call('directories.create', { parentId: null, name: `用户${index}独立目录` });
    await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: root.dirId,
      actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
    users.push({ user, root });
  }
  const address = await server.start(); // An inability to listen is a failure, never a skipped security test.
  const connection = { ...address, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) };
  async function connect(index: number): Promise<SessionClient> {
    const session = new SessionClient(); sessions.push(session); await session.connect(connection);
    await session.loginPassword(users[index]!.user.username, password); return session;
  }
  const clients: Array<{ user: PublicUser; root: CatalogDirectory; session: SessionClient; transfer: TransferClient; profileId: string }> = [];
  for (let index = 0; index < userCount; index++) {
    const session = await connect(index);
    const transport: TransferSession = {
      attachTransferHandler: (event, request) => session.attachTransferHandler(event, request),
      acquireTransferChannel: () => {
        const channel = session.acquireTransferChannel();
        return { ...channel, event: async (type, metadata, options) => {
          // Hold the first client DATA/WINDOW so all ten real server tasks can be observed together.
          // After release, every frame uses the real authenticated TLS transport unchanged.
          if (barrier && (type === MessageType.DATA || type === MessageType.WINDOW)) await barrier.promise;
          return channel.event(type, metadata, options);
        } };
      },
    };
    const transfer = new TransferClient(transport, { onDownloadProgress: value => progress[index]?.(value) }); transfers.push(transfer);
    clients.push({ ...users[index]!, session, transfer, profileId: randomUUID() });
  }
  async function source(index: number, suffix: string) {
    const path = join(directory, `${index}-${suffix}.bin`), content = randomBytes(minimumBytes + index * 4096 + 17);
    content.write(`account=${index};file=${suffix};`); await fs.writeFile(path, content);
    const stat = await fs.lstat(path, { bigint: true });
    return { path, size: content.length, source: await SourceFile.open(path, { dev: String(stat.dev), ino: String(stat.ino) }) };
  }
  async function selection(index: number): Promise<DownloadSelection> {
    const parent = await fs.mkdtemp(join(directory, `saved-${index}-`)), stat = await fs.stat(parent, { bigint: true });
    return { destinationPath: join(parent, 'saved.bin'), parentIdentity: { dev: String(stat.dev), ino: String(stat.ino) } };
  }
  const seedSources = await Promise.all(clients.map((_client, index) => source(index, 'seed')));
  const seedTasks = await Promise.all(clients.map((client, index) => client.transfer.upload(seedSources[index]!.source, client.root.dirId,
    'seed.bin', { hashPool: hashes }).done));
  const seeds: TransferFile[] = seedTasks.map(task => { assert(task.file); return task.file; });
  await until(() => server.stats().transfers?.activeTasks === 0);
  async function startWave() {
    const sources = await Promise.all(clients.map((_client, index) => source(index, 'wave')));
    const targets = await Promise.all(clients.map((_client, index) => selection(index)));
    barrier = gate();
    const uploads = clients.map((client, index) => client.transfer.upload(sources[index]!.source, client.root.dirId, 'wave.bin', { hashPool: hashes }));
    const downloads = clients.map((client, index) => {
      const serverIdentity = client.session.acquireTransferChannel().serverIdentity; assert(serverIdentity);
      return client.transfer.download(seeds[index]!, targets[index]!, { hashPool: hashes, profileId: client.profileId, serverIdentity });
    });
    // Attach rejection observers immediately: the revocation scenario intentionally fails one download.
    const uploaded = Promise.allSettled(uploads.map(value => value.done)), downloaded = Promise.allSettled(downloads.map(value => value.done));
    await until(() => (server.stats().transfers?.activeTasks ?? 0) >= 10
      && uploads.every(value => value.snapshot().transferId !== null) && downloads.every(value => value.snapshot().transferId !== null));
    sample(); assert.equal(server.stats().transfers?.users, userCount); assert.equal(server.stats().transfers?.connections, userCount);
    return { sources, targets, uploads, downloads, uploaded, downloaded };
  }
  async function verifyWave(wave: Awaited<ReturnType<typeof startWave>>, rejectedDownload = -1): Promise<void> {
    const [uploaded, downloaded] = await Promise.all([wave.uploaded, wave.downloaded]);
    const allIds = new Set<string>();
    for (let index = 0; index < userCount; index++) {
      const client = clients[index]!, upload = uploaded[index]!, download = downloaded[index]!;
      if (upload.status !== 'fulfilled') throw upload.reason;
      assert(upload.value.file); assert.equal(upload.value.state, 'COMPLETED');
      const object = join(dataDir, 'objects', upload.value.file.objectId.slice(0, 2), upload.value.file.objectId);
      const sourceHash = await diskDigest(wave.sources[index]!.path);
      assert.equal(await diskDigest(object), sourceHash); assert.equal(upload.value.file.sha256, sourceHash);
      assert.equal(Number((await fs.stat(object)).size), wave.sources[index]!.size);
      allIds.add(upload.value.transferId); allIds.add(wave.downloads[index]!.snapshot().transferId!);
      if (index === rejectedDownload) {
        assert.equal(download.status, 'rejected'); await assert.rejects(fs.access(wave.targets[index]!.destinationPath));
      } else {
        if (download.status !== 'fulfilled') throw download.reason;
        assert.equal(download.value.task.state, 'COMPLETED'); assert.equal(download.value.receiptAcknowledged, true);
        const savedHash = await diskDigest(wave.targets[index]!.destinationPath);
        assert.equal(savedHash, await diskDigest(seedSources[index]!.path)); assert.equal(savedHash, seeds[index]!.sha256);
      }
      const page = await client.session.listDirectory({ dirId: client.root.dirId });
      assert.deepEqual(page.entries.map(entry => { assert.equal(entry.kind, 'file'); return entry.kind === 'file' ? entry.file.name : ''; }).sort(),
        index === rejectedDownload ? ['wave.bin'] : ['seed.bin', 'wave.bin']);
      assert.deepEqual(client.session.snapshot().roots.map(root => root.dirId), [client.root.dirId]);
      const own = validateG2Response(await client.session.acquireTransferChannel().request(MessageType.TASK_STATUS, {},
        { transferId: idBytes(upload.value.transferId) }), 'server');
      assert.equal(own.type, MessageType.TASK_STATUS); if (own.type !== MessageType.TASK_STATUS) assert.fail('Expected owned task');
      assert.equal(own.metadata.task.transferId, upload.value.transferId); assert.equal(client.session.snapshot().state, 'authenticated');
    }
    assert.equal(allIds.size, 10);
    await until(() => server.stats().transfers?.activeTasks === 0 && server.stats().transfers?.downloads === 0 && server.stats().transfers?.uploads === 0);
    assert.equal(server.stats().transfers?.reservedBytes, 0); assert(peakActive >= 10); assert(peakBytes > 0); assert.equal(overBudget, false);
    assert.equal(server.stats().admission.connected, userCount); assert.equal(server.stats().admission.unauthenticated, 0);
    assert(!JSON.stringify(logs).includes(password));
  }
  return { db, server, logs, clients, seeds, directory, dataDir, connect, startWave, verifyWave, release, progress };
}

function rejected(frame: Frame, expected = 'RESOURCE_NOT_FOUND') {
  const message = validateG2Response(frame, 'server'); assert.equal(message.type, MessageType.ERROR);
  if (message.type !== MessageType.ERROR) assert.fail('Expected request rejection'); assert.equal(message.metadata.code, expected); return message.metadata;
}

test('five isolated accounts sustain ten concurrent TLS upload/download tasks and independently verified disk contents', { timeout: 45_000 }, async t => {
  const f = await setup(t), wave = await f.startWave(); f.release(); await f.verifyWave(wave);
});

test('foreign LIST, task status, download BEGIN and receipt are denied while five owners continue normally', { timeout: 45_000 }, async t => {
  const f = await setup(t), wave = await f.startWave(), outsider = await f.connect(0);
  const foreign = f.clients[1]!, file = f.seeds[1]!, channel = outsider.acquireTransferChannel();
  await assert.rejects(outsider.listDirectory({ dirId: foreign.root.dirId }), { code: 'RESOURCE_NOT_FOUND' });
  const hidden = rejected(await channel.request(MessageType.TASK_STATUS, {}, { transferId: idBytes(wave.uploads[1]!.snapshot().transferId!) }));
  const missing = rejected(await channel.request(MessageType.TASK_STATUS, {}, { transferId: idBytes(randomUUID()) }));
  assert.deepEqual(hidden, missing);
  rejected(await channel.request(MessageType.DOWNLOAD_BEGIN, { clientOperationId: randomUUID(), fileId: file.fileId }));
  rejected(await channel.request(MessageType.RECEIPT, { receiptId: randomUUID(), objectId: file.objectId, version: file.version, size: file.size, sha256: file.sha256 },
    { transferId: idBytes(wave.downloads[1]!.snapshot().transferId!) }));
  assert.equal(outsider.snapshot().state, 'authenticated'); outsider.disconnect();
  await until(() => f.server.stats().admission.connected === userCount);
  assert(f.clients.every(client => client.session.snapshot().state === 'authenticated'));
  f.release(); await f.verifyWave(wave);
});

test('foreign DATA and wrong-epoch DATA close only the offending second connection during five-user work', { timeout: 45_000 }, async t => {
  const f = await setup(t), wave = await f.startWave();
  const attack = await f.connect(0), attackId = attack.snapshot().connectionId!, target = wave.uploads[1]!.snapshot();
  assert(target.task); assert(target.transferId);
  await attack.acquireTransferChannel().event(MessageType.DATA, { leaseEpoch: target.task.leaseEpoch },
    { transferId: idBytes(target.transferId), offset: 0n, payload: Buffer.from('x') });
  await until(() => attack.snapshot().state === 'disconnected');
  await until(() => f.server.stats().admission.connected === userCount);
  assert(f.logs.some(log => log.event === 'CONNECTION_CLOSED' && log.connectionId === attackId && log.code === 'HANDLER_FAILED'));
  const intact = await f.db.call('tasks.get', { userId: f.clients[1]!.user.userId, expectedAuthVersion: 1, transferId: target.transferId });
  assert.equal(intact.state, 'TRANSFERRING'); assert.equal(intact.durableOffset, '0');
  const wrongEpoch = await f.connect(0), epochConnectionId = wrongEpoch.snapshot().connectionId!;
  const detach = wrongEpoch.attachTransferHandler(() => {}); t.after(detach);
  const channel = wrongEpoch.acquireTransferChannel(), content = Buffer.from('x');
  const reply = validateG2Response(await channel.request(MessageType.UPLOAD_BEGIN, { clientOperationId: randomUUID(), dirId: f.clients[0]!.root.dirId,
    name: 'invalid-epoch.bin', size: '1', sha256: createHash('sha256').update(content).digest('hex') }), 'server');
  if (reply.type !== MessageType.UPLOAD_BEGIN || !reply.metadata.lease) assert.fail('Expected attacker-owned lease');
  await channel.event(MessageType.DATA, { leaseEpoch: String(BigInt(reply.metadata.lease.leaseEpoch) + 1n) },
    { transferId: idBytes(reply.metadata.task.transferId), offset: 0n, payload: content });
  await until(() => wrongEpoch.snapshot().state === 'disconnected');
  await until(() => f.server.stats().admission.connected === userCount);
  assert(f.logs.some(log => log.event === 'CONNECTION_CLOSED' && log.connectionId === epochConnectionId && log.code === 'HANDLER_FAILED'));
  await until(async () => (await f.db.call('tasks.get', { userId: f.clients[0]!.user.userId, expectedAuthVersion: 1,
    transferId: reply.metadata.task.transferId })).state === 'FAILED');
  assert(f.clients.every(client => client.session.snapshot().state === 'authenticated'));
  f.release(); await f.verifyWave(wave);
});

test('revoking one file READ during streaming stops that download while all uploads and four other downloads complete', { timeout: 45_000 }, async t => {
  const f = await setup(t), owner = f.clients[0]!; let revoked: Promise<unknown> | null = null, firstReceived = 0;
  f.progress[0] = progress => {
    if (progress.receivedBytes < 65536 || revoked) return;
    firstReceived = progress.receivedBytes;
    revoked = f.db.call('acl.replace', { userId: owner.user.userId, rules: [
      { userId: owner.user.userId, resourceKind: 'directory', resourceId: owner.root.dirId, actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true },
      { userId: owner.user.userId, resourceKind: 'file', resourceId: f.seeds[0]!.fileId, actions: ['READ'], effect: 'DENY', inherit: false },
    ] });
    void revoked.catch(() => {});
  };
  const wave = await f.startWave(); f.release(); await f.verifyWave(wave, 0); assert(revoked); await revoked;
  assert(firstReceived >= 65536 && firstReceived < Number(f.seeds[0]!.size));
  const failed = await f.db.call('tasks.get', { userId: owner.user.userId, expectedAuthVersion: 1, transferId: wave.downloads[0]!.snapshot().transferId! });
  assert.equal(failed.state, 'FAILED'); assert.equal(failed.error?.code, 'ACCESS_DENIED');
  assert(wave.downloads[0]!.snapshot().receivedBytes < Number(f.seeds[0]!.size));
  const file = f.seeds[0]!;
  rejected(await owner.session.acquireTransferChannel().request(MessageType.RECEIPT,
    { receiptId: randomUUID(), objectId: file.objectId, version: file.version, size: file.size, sha256: file.sha256 },
    { transferId: idBytes(failed.transferId) }), 'BAD_STATE');
  assert.equal(owner.session.snapshot().state, 'authenticated');
});
