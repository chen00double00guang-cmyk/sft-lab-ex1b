import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { createReadStream } from 'node:fs';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { after, before, test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { build } from 'esbuild';
import Database from 'better-sqlite3';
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
  const dataPauses: Array<ReturnType<typeof gate> | null> = Array.from({ length: userCount }, () => null);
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
    clearInterval(timer); release(); for (const pause of dataPauses) pause?.release();
    for (const session of sessions) session.disconnect();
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
      attachTransferHandler: (event, request) => session.attachTransferHandler(frame => {
        const pause = dataPauses[index];
        if (pause && frame.header.type === MessageType.DATA && frame.header.offset > 0n) return pause.promise.then(() => event(frame));
        return event(frame);
      }, request),
      acquireTransferChannel: () => {
        const channel = session.acquireTransferChannel();
        return { ...channel, event: async (type, metadata, options) => {
          // Hold the first client DATA/WINDOW so all ten real server tasks can be observed together.
          // After release, every frame uses the real authenticated TLS transport unchanged.
          if (barrier && (type === MessageType.DATA || type === MessageType.WINDOW)) await barrier.promise;
          const pause = dataPauses[index];
          if (pause && type === MessageType.DATA && (options.offset ?? 0n) > 0n) await pause.promise;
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
  async function verifyWave(wave: Awaited<ReturnType<typeof startWave>>,
    { rejectedDownload = -1, disabledUser = -1 }: { rejectedDownload?: number; disabledUser?: number } = {}): Promise<void> {
    const [uploaded, downloaded] = await Promise.all([wave.uploaded, wave.downloaded]);
    const allIds = new Set<string>();
    for (let index = 0; index < userCount; index++) {
      const client = clients[index]!, upload = uploaded[index]!, download = downloaded[index]!;
      allIds.add(wave.uploads[index]!.snapshot().transferId!); allIds.add(wave.downloads[index]!.snapshot().transferId!);
      if (index === disabledUser) {
        assert.equal(upload.status, 'rejected'); assert.equal(download.status, 'rejected');
        await assert.rejects(fs.access(wave.targets[index]!.destinationPath));
        assert.equal(client.session.snapshot().state, 'disconnected'); continue;
      }
      if (upload.status !== 'fulfilled') throw upload.reason;
      assert(upload.value.file); assert.equal(upload.value.state, 'COMPLETED');
      const object = join(dataDir, 'objects', upload.value.file.objectId.slice(0, 2), upload.value.file.objectId);
      const sourceHash = await diskDigest(wave.sources[index]!.path);
      assert.equal(await diskDigest(object), sourceHash); assert.equal(upload.value.file.sha256, sourceHash);
      assert.equal(Number((await fs.stat(object)).size), wave.sources[index]!.size);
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
    assert.equal(server.stats().admission.connected, userCount - (disabledUser < 0 ? 0 : 1));
    assert.equal(server.stats().admission.unauthenticated, 0);
    assert(!JSON.stringify(logs).includes(password));
  }
  function pauseAfterFirstData(index: number): () => void {
    assert.equal(dataPauses[index], null); const pause = gate(); dataPauses[index] = pause;
    return () => { dataPauses[index] = null; pause.release(); };
  }
  return { db, server, logs, clients, seeds, directory, dataDir, connect, startWave, verifyWave, release, progress, pauseAfterFirstData };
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
  const wave = await f.startWave(); f.release(); await f.verifyWave(wave, { rejectedDownload: 0 }); assert(revoked); await revoked;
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

test('disabling a streaming account closes both sessions and fails both directions while four other owners complete; re-enable never revives old tasks',
  { timeout: 45_000 }, async t => {
    const f = await setup(t), owner = f.clients[0]!, second = await f.connect(0);
    const sessionIds = [owner.session.snapshot().connectionId!, second.snapshot().connectionId!];
    const healthyIds = f.clients.slice(1).map(client => client.session.snapshot().connectionId!);
    assert.equal(f.server.stats().authentication.authenticated, userCount + 1);
    const resume = f.pauseAfterFirstData(0), wave = await f.startWave();
    const uploadId = wave.uploads[0]!.snapshot().transferId!, downloadId = wave.downloads[0]!.snapshot().transferId!;
    const inspect = new Database(join(f.dataDir, 'metadata/metadata.db'), { readonly: true }); t.after(() => inspect.close());
    type StoredTask = { id: string; direction: string; state: string; task_revision: string; connection_id: string | null;
      durable_offset: number; cleanup_pending: number; error_json: string | null };
    const stored = () => inspect.prepare(`SELECT id,direction,state,task_revision,connection_id,durable_offset,cleanup_pending,error_json
      FROM transfers WHERE user_id=? AND id IN (?,?) ORDER BY direction`).all(owner.user.userId, uploadId, downloadId) as StoredTask[];
    f.release();
    // One real DATA frame passes each direction before the test holds later
    // frames. The upload's persisted checkpoint proves server disk progress.
    await until(() => wave.downloads[0]!.snapshot().receivedBytes === 65536
      && stored().some(row => row.direction === 'upload' && row.durable_offset === 65536));
    const before = stored(); assert.equal(before.length, 2);
    assert(before.every(row => row.state === 'TRANSFERRING' && row.connection_id === sessionIds[0]));
    assert.equal(wave.downloads[0]!.snapshot().localCommitted, false);
    assert(f.clients.slice(1).every(client => client.session.snapshot().state === 'authenticated'));
    const started = performance.now(), disabled = await f.server.auth.setEnabled(owner.user.userId, false);
    assert.equal(disabled.enabled, false); assert.equal(disabled.authVersion, owner.user.authVersion + 1);
    await until(() => owner.session.snapshot().state === 'disconnected' && second.snapshot().state === 'disconnected');
    const sessionsClosedMs = performance.now() - started;
    await until(() => stored().every(row => row.state === 'FAILED' && row.connection_id === null));
    const failedBeforeEnable = stored();
    assert(failedBeforeEnable.every(row => row.error_json !== null));
    assert(sessionIds.every(connectionId => f.logs.some(log => log.event === 'CONNECTION_CLOSED'
      && log.connectionId === connectionId && log.code === 'AUTH_FAILED')));
    assert(!f.logs.some(log => log.event === 'CONNECTION_CLOSED' && healthyIds.includes(log.connectionId ?? '')));
    await assert.rejects(f.db.call('tasks.get', { userId: owner.user.userId, expectedAuthVersion: owner.user.authVersion,
      transferId: uploadId }), { code: 'AUTH_REQUIRED' });
    resume(); await f.verifyWave(wave, { disabledUser: 0 });
    assert.equal(f.server.stats().authentication.authenticated, userCount - 1);
    await until(() => stored().every(row => row.cleanup_pending === 0));
    await assert.rejects(fs.access(join(f.dataDir, 'staging', `${uploadId}.part`)));
    const usage = await f.db.call('tasks.usage', { userId: owner.user.userId });
    assert.equal(usage.reservedBytes, '0'); assert.equal(usage.serviceReservedBytes, '0'); assert.equal(usage.serviceCleanupBytes, '0');
    const enabled = await f.server.auth.setEnabled(owner.user.userId, true);
    assert.equal(enabled.enabled, true); assert.equal(enabled.authVersion, disabled.authVersion + 1);
    const fresh = await f.connect(0), channel = fresh.acquireTransferChannel();
    assert(!sessionIds.includes(channel.connectionId));
    assert.deepEqual(stored().map(({ id, state, task_revision }) => ({ id, state, task_revision })),
      failedBeforeEnable.map(({ id, state, task_revision }) => ({ id, state, task_revision })));
    const original = wave.uploads[0]!.snapshot().task; assert(original);
    const uploadReplay = validateG2Response(await channel.request(MessageType.UPLOAD_BEGIN,
      { clientOperationId: wave.uploads[0]!.clientOperationId, dirId: owner.root.dirId, name: original.name,
        size: original.size, sha256: original.sha256 }), 'server');
    const downloadReplay = validateG2Response(await channel.request(MessageType.DOWNLOAD_BEGIN,
      { clientOperationId: wave.downloads[0]!.snapshot().clientOperationId, fileId: f.seeds[0]!.fileId }), 'server');
    for (const [reply, id] of [[uploadReplay, uploadId], [downloadReplay, downloadId]] as const) {
      if (reply.type !== MessageType.UPLOAD_BEGIN && reply.type !== MessageType.DOWNLOAD_BEGIN) assert.fail('Expected original failed task');
      assert.equal(reply.metadata.task.transferId, id); assert.equal(reply.metadata.task.state, 'FAILED'); assert.equal(reply.metadata.lease, null);
    }
    const file = f.seeds[0]!;
    rejected(await channel.request(MessageType.RECEIPT,
      { receiptId: randomUUID(), objectId: file.objectId, version: file.version, size: file.size, sha256: file.sha256 },
      { transferId: idBytes(downloadId) }), 'BAD_STATE');
    const page = await fresh.listDirectory({ dirId: owner.root.dirId });
    assert.deepEqual(page.entries.map(entry => entry.kind === 'file' ? entry.file.name : ''), ['seed.bin']);
    assert.equal(f.server.stats().transfers?.activeTasks, 0); assert.equal(f.server.stats().transfers?.reservedBytes, 0);
    assert.equal(owner.session.snapshot().state, 'disconnected'); assert.equal(second.snapshot().state, 'disconnected');
    await fresh.logout();
    await until(() => f.server.stats().admission.connected === userCount - 1);
    t.diagnostic(JSON.stringify({ scenario: 'account-disable-during-mixed-transfer', accounts: userCount, concurrentTasks: 10,
      targetSessionsClosed: 2, uploadDurableBytesBeforeDisable: 65536, downloadReceivedBytesBeforeDisable: 65536,
      sessionsClosedMs: Math.round(sessionsClosedMs * 100) / 100,
      durableTerminalStatesBeforeReenable: failedBeforeEnable.map(row => ({ direction: row.direction, state: row.state,
        code: (JSON.parse(row.error_json!) as { code: string }).code })),
      unaffectedCompletedUploads: 4, unaffectedCompletedDownloads: 4, unchangedFailedTaskRevisions: true,
      idempotentReplayReturnsFailedWithoutLease: true, oldReceiptRejected: true,
      serverActiveTasks: 0, serverReservedBytes: 0, serviceCleanupBytes: usage.serviceCleanupBytes,
      remainingAuthenticatedConnections: f.server.stats().authentication.authenticated }));
  });
