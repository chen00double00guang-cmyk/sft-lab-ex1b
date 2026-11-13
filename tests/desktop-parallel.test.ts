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
import { TransferCoordinator } from '../apps/server/src/transfers/coordinator.js';
import { DesktopDownloadController } from '../apps/desktop/src/download-controller.js';
import { TaskIndex } from '../apps/desktop/src/download-index.js';
import { DesktopUploadController } from '../apps/desktop/src/upload-controller.js';
import type { AuthorizedDownload, AuthorizedUpload, SelectionScope } from '../apps/desktop/src/shared.js';
import { SessionClient } from '../packages/client/src/session.js';
import { TransferClient } from '../packages/client/src/transfers.js';
import { MessageType, type TransferFile } from '../packages/protocol/src/index.js';
import { createClientTrust, PasswordService } from '../packages/security/src/index.js';
import { SourceFile } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { WireConnection } from '../packages/transport/src/connection.js';
import { createTlsFixture, type TlsFixture } from './helpers/tls-fixture.js';

let tls: TlsFixture, workerUrl: URL, hashWorkerUrl: URL, credential: Awaited<ReturnType<PasswordService['hash']>>;
const password = 'parallel-controller-test-password';
const sha = (data: Uint8Array) => createHash('sha256').update(data).digest('hex');
const uuid = (bytes: Uint8Array): string => {
  const hex = Buffer.from(bytes).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
};
before(async () => {
  tls = await createTlsFixture();
  await build({ entryPoints: { db: 'apps/server/src/db/worker.ts', hash: 'packages/storage/src/hash-worker.ts' }, outdir: tls.directory,
    outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(join(tls.directory, 'db.mjs')); hashWorkerUrl = pathToFileURL(join(tls.directory, 'hash.mjs'));
  const passwords = new PasswordService(); credential = await passwords.hash(Buffer.from(password)); passwords.close();
});
after(async () => { await tls?.cleanup(); });
async function until(predicate: () => boolean | Promise<boolean>, timeout = 10000): Promise<void> {
  const deadline = performance.now() + timeout;
  while (performance.now() < deadline) { if (await predicate()) return; await delay(10); }
  assert.fail('Parallel desktop boundary was not reached');
}
async function fixture(t: TestContext) {
  const directory = await fs.mkdtemp(join(tls.directory, 'parallel-')), dataDir = join(directory, 'data');
  const db = new DatabaseClient(join(dataDir, 'metadata/metadata.db'), { workerUrl, resources: { maxPayloadBytes: 32771 } });
  const user = await db.call('users.create', { username: 'parallel', credential });
  const root = await db.call('directories.create', { parentId: null, name: 'parallel' });
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: root.dirId,
    actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  const hashes = new HashPool({ workerUrl: hashWorkerUrl }), index = await TaskIndex.open(join(directory, 'index'));
  const server = new SftServer({ identity: tls, database: db, dataDir, hashWorkerUrl, port: 0, enableResume: true });
  const address = await server.start(), session = new SessionClient(undefined, { enableResume: true }), profileId = randomUUID();
  const connection = { ...address, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) };
  await session.connect(connection); await session.loginPassword('parallel', password);
  const scope = (): SelectionScope => ({ profileId, userId: user.userId, connectionId: session.snapshot().connectionId!, agentPid: process.pid });
  const identity = () => ({ profileId, userId: user.userId, serverIdentity: session.acquireTransferChannel().serverIdentity! });
  const serverWires = new WeakSet<WireConnection>(), released = new Set<string>(), waiting = new Map<string, () => void>();
  const sourceOperations = new Map<string, string>();
  let enabled = false, allReleased = false;
  const bytes = new Map<string, number>();
  const originalRequest = TransferCoordinator.prototype.request, originalIncoming = TransferCoordinator.prototype.event,
    originalEvent = WireConnection.prototype.event, originalRead = SourceFile.prototype.read;
  TransferCoordinator.prototype.request = function(peer, frame) { serverWires.add(peer.wire); return originalRequest.call(this, peer, frame); };
  TransferCoordinator.prototype.event = function(peer, frame) {
    if (enabled && frame.header.type === MessageType.DATA) {
      const id = uuid(frame.header.transferId); bytes.set(id, (bytes.get(id) ?? 0) + frame.payload.byteLength);
    }
    // Admission stays synchronous; the fixture only holds outgoing delivery.
    return originalIncoming.call(this, peer, frame);
  };
  async function hold(id: string, signal?: AbortSignal): Promise<void> {
    if (allReleased || released.has(id)) return;
    await new Promise<void>(resolve => {
      const done = () => { waiting.delete(id); signal?.removeEventListener('abort', done); resolve(); };
      waiting.set(id, done); signal?.addEventListener('abort', done, { once: true }); if (signal?.aborted) done();
    });
  }
  SourceFile.prototype.read = async function(offset, length, options) {
    const operation = sourceOperations.get(`${this.identity.dev}:${this.identity.ino}`);
    const id = operation ? uploads.snapshot().find(row => row.operationId === operation)?.transferId : null;
    if (enabled && id && offset >= 65542) await hold(id, options?.signal);
    return originalRead.call(this, offset, length, options);
  };
  WireConnection.prototype.event = async function(type, metadata, options = {}) {
    const id = options.transferId ? uuid(options.transferId) : '';
    if (enabled && serverWires.has(this) && type === MessageType.DATA && Number(options.offset ?? 0) >= 65542) await hold(id, this.signal);
    await originalEvent.call(this, type, metadata, options);
    if (enabled && serverWires.has(this) && type === MessageType.DATA) bytes.set(id, (bytes.get(id) ?? 0) + options.payload!.byteLength);
  };
  function release(id?: string): void {
    if (id) { released.add(id); waiting.get(id)?.(); }
    else { allReleased = true; for (const done of [...waiting.values()]) done(); }
  }
  let engine!: TransferClient;
  const uploads = new DesktopUploadController({ scope, identity, index, resumeEnabled: () => true, onChange: () => undefined,
    hashPool: { hash: hashes.hash.bind(hashes), runBounded: hashes.runBounded.bind(hashes), close: async () => undefined },
    createEngine: onProgress => {
      engine = new TransferClient(session, { onProgress, onDownloadProgress: value => downloads.progress(value) }); return engine;
    } });
  const downloads = new DesktopDownloadController({ scope, identity, index, engine, resumeEnabled: () => true, hashPool: hashes, onChange: () => undefined });
  t.after(async () => {
    release(); session.disconnect();
    try { await Promise.all([uploads.close(true), downloads.close(true)]); await engine.close(); }
    finally {
      await index.close(); await server.stop(); await hashes.close(); await db.close();
      TransferCoordinator.prototype.request = originalRequest; TransferCoordinator.prototype.event = originalIncoming;
      WireConnection.prototype.event = originalEvent; SourceFile.prototype.read = originalRead;
    }
  });
  async function uploadInput(n: number): Promise<AuthorizedUpload> {
    const content = Buffer.alloc(2 * 1024 ** 2 + n, 0x40 + n), path = join(directory, `source-${n}.bin`);
    await fs.writeFile(path, content, { mode: 0o600 }); const stat = await fs.stat(path, { bigint: true });
    return { operationId: randomUUID(), dirId: root.dirId, name: `upload-${n}.bin`, path,
      identity: { dev: String(stat.dev), ino: String(stat.ino) }, size: content.length, scope: scope() };
  }
  const seeds: TransferFile[] = [];
  for (const n of [3, 4]) {
    const input = await uploadInput(n), task = await engine.upload(await SourceFile.open(input.path, input.identity), root.dirId, `seed-${n}.bin`, { hashPool: hashes }).done;
    assert(task.file); seeds.push(task.file);
  }
  const parent = await fs.stat(directory, { bigint: true }), inputs = await Promise.all([uploadInput(1), uploadInput(2)]);
  for (const input of inputs) sourceOperations.set(`${input.identity.dev}:${input.identity.ino}`, input.operationId);
  const selected: AuthorizedDownload[] = seeds.map((file, n) => ({ operationId: randomUUID(), file, scope: scope(),
    selection: { destinationPath: join(directory, `download-${n}.bin`), parentIdentity: { dev: String(parent.dev), ino: String(parent.ino) } } }));
  await uploads.restore(); await downloads.restore();
  const rows = () => [...uploads.snapshot(), ...downloads.snapshot()];
  async function start() {
    enabled = true; inputs.forEach(input => uploads.accept(input)); selected.forEach(input => downloads.accept(input));
    try { await until(() => rows().length === 4 && rows().every(row => row.phase === 'TRANSFERRING' && BigInt(row.durableBytes) > 0n)); }
    catch (error) { t.diagnostic(JSON.stringify({ rows: rows(), waiting: [...waiting.keys()], engine: engine.stats() })); throw error; }
    assert.equal(engine.stats().active, 4); assert.equal(engine.stats().queued, 0);
    const simultaneous = { at: new Date().toISOString(), connectionId: session.snapshot().connectionId, userId: user.userId,
      tasks: rows().map(row => ({ operationId: row.operationId, transferId: row.transferId!, direction: row.direction,
        durableBytes: Number(row.durableBytes), sizeBytes: Number(row.sizeBytes), phase: row.phase })) };
    assert.equal(new Set(simultaneous.tasks.map(row => row.transferId)).size, 4); return simultaneous;
  }
  async function verify(except?: string) {
    const result = [];
    for (const row of rows().filter(row => row.operationId !== except)) {
      const task = await db.call('tasks.get', { userId: user.userId, expectedAuthVersion: 1, transferId: row.transferId! });
      assert.equal(task.state, 'COMPLETED');
      const local = row.direction === 'upload' && task.direction === 'upload' && task.file
        ? join(dataDir, 'objects', task.file.objectId.slice(0, 2), task.file.objectId)
        : selected.find(input => input.operationId === row.operationId)!.selection.destinationPath;
      const independentSha256 = sha(await fs.readFile(local)); assert.equal(independentSha256, task.sha256);
      result.push({ transferId: task.transferId, direction: task.direction, state: task.state, independentSha256,
        dataBytes: bytes.get(task.transferId), totalBytes: Number(task.size) });
    }
    return result;
  }
  return { uploads, downloads, engine, index, session, identity, inputs, selected, rows, start, verify, release, bytes, db, user };
}

for (const direction of ['upload', 'download'] as const) {
  test(`one ${direction} cancels while the other three same-user desktop transfers continue`, { timeout: 25000 }, async t => {
    const f = await fixture(t), simultaneous = await f.start();
    const victim = simultaneous.tasks.find(row => row.direction === direction)!;
    const prior = new Map(simultaneous.tasks.map(row => [row.transferId, f.bytes.get(row.transferId) ?? 0]));
    if (direction === 'upload') f.uploads.command({ operationId: victim.operationId, action: 'cancel' });
    else f.downloads.command({ operationId: victim.operationId, action: 'cancel' });
    f.release(victim.transferId);
    await until(() => f.rows().find(row => row.operationId === victim.operationId)?.phase === 'CANCELLED');
    assert.equal(f.session.snapshot().state, 'authenticated');
    const peers = f.rows().filter(row => row.operationId !== victim.operationId);
    assert.equal(peers.length, 3); assert(peers.every(row => row.phase === 'TRANSFERRING'));
    f.release(); await until(() => f.rows().filter(row => row.operationId !== victim.operationId).every(row => row.phase === 'COMPLETED'));
    const completed = await f.verify(victim.operationId);
    assert(completed.every(row => row.dataBytes! > prior.get(row.transferId)!));
    assert(completed.every(row => row.dataBytes === row.totalBytes));
    const cancelled = await f.db.call('tasks.get', { userId: f.user.userId, expectedAuthVersion: 1, transferId: victim.transferId });
    assert.equal(cancelled.state, 'CANCELLED');
    t.diagnostic(`DESKTOP_PARALLEL_EVIDENCE ${JSON.stringify({ scope: 'Real TLS, one session/TransferClient/HashPool/TaskIndex, controlled source-read and outgoing DATA gates; no native GUI or bandwidth claim.',
      simultaneous, cancelled: { transferId: victim.transferId, direction, state: cancelled.state }, completed })}`);
  });
}

test('pausing one upload does not wait for its held peer and the same task resumes', { timeout: 25000 }, async t => {
  const f = await fixture(t), simultaneous = await f.start(), victim = simultaneous.tasks.find(row => row.direction === 'upload')!;
  const pausing = f.uploads.pause(victim.operationId); f.release(victim.transferId);
  let saved = false; void pausing.then(() => { saved = true; }); await until(() => saved, 3000);
  const paused = await pausing; assert.equal(paused.phase, 'PAUSED'); assert(BigInt(paused.durableBytes) > 0n);
  assert(f.rows().filter(row => row.operationId !== victim.operationId).every(row => row.phase === 'TRANSFERRING'));
  assert.equal(f.engine.stats().active, 3);
  f.uploads.resume(f.inputs.find(input => input.operationId === victim.operationId)!); f.release();
  await until(() => f.rows().every(row => row.phase === 'COMPLETED')); await f.verify();
  assert.equal(f.rows().find(row => row.operationId === victim.operationId)!.transferId, victim.transferId);
});

test('a paused upload cannot acquire a second executor while its index finalization is pending', { timeout: 25000 }, async t => {
  const f = await fixture(t), simultaneous = await f.start(), victim = simultaneous.tasks.find(row => row.direction === 'upload')!;
  let release!: () => void, blocked = false;
  const gate = new Promise<void>(resolve => { release = resolve; }), bind = f.index.bindUpload.bind(f.index);
  f.index.bindUpload = async (operationId, task) => {
    if (operationId === victim.operationId && task.state === 'PAUSED') { blocked = true; await gate; }
    await bind(operationId, task);
  };
  const pausing = f.uploads.pause(victim.operationId); void pausing.catch(() => undefined); f.release(victim.transferId);
  try {
    await until(() => blocked);
    const row = f.rows().find(row => row.operationId === victim.operationId)!;
    assert.equal(row.phase, 'PAUSED'); assert.equal(row.direction === 'upload' && row.canResume, false);
    assert.throws(() => f.uploads.resume(f.inputs.find(input => input.operationId === victim.operationId)!), { code: 'BAD_STATE' });
    assert.throws(() => f.uploads.command({ operationId: victim.operationId, action: 'cancel' }), { code: 'BUSY' });
    assert.equal(f.engine.stats().active, 3);
  } finally { release(); await pausing; }
  assert.equal(f.uploads.snapshot().find(row => row.operationId === victim.operationId)!.canResume, true);
});

test('checkpoint exit drains both uploads and both downloads into four persistent pauses', { timeout: 25000 }, async t => {
  const f = await fixture(t), simultaneous = await f.start();
  const saving = Promise.all([f.uploads.quiesce(), f.downloads.quiesce()]); f.release(); await saving;
  assert.equal(f.engine.stats().active, 0); assert.equal(f.rows().length, 4);
  assert(f.rows().every(row => row.phase === 'PAUSED' && BigInt(row.durableBytes) > 0n));
  const entries = [...await f.index.listUploads(f.identity()), ...await f.index.list(f.identity())];
  assert.equal(entries.length, 4); assert(entries.every(entry => entry.state === 'PAUSED'));
  for (const row of simultaneous.tasks) {
    const task = await f.db.call('tasks.get', { userId: f.user.userId, expectedAuthVersion: 1, transferId: row.transferId });
    assert.equal(task.state, 'PAUSED');
    assert.equal(task.durableOffset, f.rows().find(value => value.transferId === row.transferId)!.durableBytes);
  }
  assert.throws(() => f.uploads.accept(f.inputs[0]!), { code: 'UPLOAD_UNAVAILABLE' });
  assert.throws(() => f.downloads.accept(f.selected[0]!), { code: 'DOWNLOAD_UNAVAILABLE' });
});
