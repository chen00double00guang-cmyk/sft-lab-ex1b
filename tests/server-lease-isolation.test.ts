import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID, type Hash } from 'node:crypto';
import { getEventListeners } from 'node:events';
import { mkdir, mkdtemp, readFile, rm, stat, type FileHandle } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { after, before, test, type TestContext } from 'node:test';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { DatabaseError, type DbCommand, type DbCommands, type TaskActor, type TaskLeaseActor, type UploadCommitIntent } from '../apps/server/src/db/types.js';
import { TransferCoordinator } from '../apps/server/src/transfers/coordinator.js';
import type { DownloadCoordinator } from '../apps/server/src/transfers/downloads.js';
import { UploadWriter } from '../apps/server/src/transfers/upload-writer.js';
import { bytes, type TransferPeer } from '../apps/server/src/transfers/common.js';
import { CreditLedger } from '../packages/domain/src/credits.js';
import { ServerFiles, type FileIdentity } from '../packages/storage/src/server-files.js';
import { EMPTY_SHA256, FrameFlag, MessageType, encodeStrictJson, validateG2Response,
  type DownloadTaskSnapshot, type Frame, type JsonObject, type TaskSnapshot } from '../packages/protocol/src/index.js';
import type { WireConnection } from '../packages/transport/src/connection.js';

// These views inspect real lifecycle objects and install replacement leases only in this
// fixture. They are not a RESUME entry point or evidence of network takeover support.
interface UploadRuntime {
  readonly creditId: string; admitted: boolean; peer: TransferPeer; actor: TaskLeaseActor; task: TaskSnapshot;
  writer: UploadWriter; controller: AbortController; durable: number; limit: number; lastProgressAt: number;
  stopping: boolean; publishing: Promise<void> | null; retiring: Promise<void> | null; released: Promise<void> | null;
  terminalDecision: Promise<TaskSnapshot> | null; announced: boolean; drainingOffset: number | null;
  intent: UploadCommitIntent | null; disconnect(): void;
}
interface DownloadRuntime {
  readonly creditId: string; peer: TransferPeer; actor: TaskLeaseActor; task: DownloadTaskSnapshot; controller: AbortController;
  file: FileHandle | null; identity: FileIdentity | null; hash: Hash; points: Map<number, { hash: string; written: Promise<void> }>;
  sent: number; durable: number; seenDurable: number; seenHash: string; limit: number; windowSeen: boolean;
  permitted: boolean; responseReady: boolean; announced: boolean; stopping: boolean; admitted: boolean; detached: boolean; finishSent: boolean; lastProgressAt: number;
  lane: Promise<void>; preparing: Promise<void> | null; pumping: Promise<void> | null; retiring: Promise<void> | null;
  finishExchange: Promise<void> | null;
  decision: Promise<void> | null; disconnect(): void;
}
interface DownloadView {
  downloads: Map<string, DownloadRuntime>; retire(value: DownloadRuntime): void;
  retired: Map<string, { actor: TaskLeaseActor; sent: number; seenDurable: number; seenHash: string; limit: number;
    size: number; points: Map<number, { hash: string; written: Promise<void> }>; expiresAt: number }>;
}
interface CoordinatorView {
  uploads: Map<string, UploadRuntime>; credit: CreditLedger; downloads: DownloadCoordinator;
  retired: Map<string, { connectionId: string; userId: string; expectedAuthVersion: number; leaseEpoch: string;
    offset: number; limit: number; expiresAt: number }>;
  release(value: UploadRuntime): Promise<void>;
  fail(value: UploadRuntime, code: string): Promise<void>;
  check(): Promise<void>;
}

const digest = (value: Uint8Array): string => createHash('sha256').update(value).digest('hex');
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
let root: string, dbWorker: URL, hashWorker: URL, sequence = 0;
before(async () => {
  await mkdir('.runtime', { recursive: true, mode: 0o700 }); root = await mkdtemp(resolve('.runtime/lease-isolation-'));
  const database = join(root, 'db-worker.mjs'), hash = join(root, 'hash-worker.mjs');
  await Promise.all([
    build({ entryPoints: ['apps/server/src/db/worker.ts'], outfile: database, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' }),
    build({ entryPoints: ['packages/storage/src/hash-worker.ts'], outfile: hash, bundle: true, platform: 'node', format: 'esm', target: 'node24' }),
  ]); dbWorker = pathToFileURL(database); hashWorker = pathToFileURL(hash);
});
after(async () => { await rm(root, { recursive: true, force: true }); });
function gate() { let resolve!: () => void; const promise = new Promise<void>(done => { resolve = done; }); return { promise, resolve }; }
function frame(type: MessageType, metadata: JsonObject, transferId?: string, flags: FrameFlag = FrameFlag.REQUEST, requestId = 1n): Frame {
  return { header: { type, flags, requestId, transferId: transferId ? bytes(transferId) : new Uint8Array(16), offset: 0n,
    metadataLength: encodeStrictJson(metadata).length, payloadLength: 0 }, metadata, payload: Buffer.alloc(0) };
}
async function fixture(t: TestContext, content = Buffer.from('immutable download object for lease isolation')) {
  const dir = join(root, `case-${++sequence}`), files = await ServerFiles.open(dir);
  const db = new DatabaseClient(join(dir, 'metadata', 'db.sqlite'), { workerUrl: dbWorker });
  const user = await db.call('users.create', { username: 'alice', credential: { algorithm: 'scrypt-v1', salt: randomBytes(16), hash: randomBytes(32) } });
  const directory = await db.call('directories.create', { parentId: null, name: 'files' });
  const actor: TaskActor = { userId: user.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: directory.dirId,
    actions: ['READ', 'WRITE', 'LIST'], effect: 'ALLOW', inherit: true }] });
  const source = await db.call('tasks.beginUpload', { ...actor, clientOperationId: randomUUID(), dirId: directory.dirId,
    name: 'source.bin', size: String(content.length), sha256: digest(content) });
  const staging = await files.createStaging(source.task.transferId); await staging.writeFile(content); await staging.sync(); await staging.close();
  const ready = await db.call('tasks.ready', { ...actor, transferId: source.task.transferId });
  const sourceActor = { ...actor, transferId: source.task.transferId, leaseEpoch: ready.lease.leaseEpoch };
  await db.call('tasks.start', sourceActor); await db.call('tasks.checkpoint', { ...sourceActor, durableOffset: String(content.length), durablePrefixSha256: digest(content) });
  await db.call('tasks.verifying', sourceActor);
  const evidence = { verifiedSize: String(content.length), verifiedSha256: digest(content) };
  const committing = await db.call('tasks.committing', { ...sourceActor, ...evidence });
  await files.publish(source.task.transferId, committing.intent.objectId);
  const completed = await db.call('tasks.commitUpload', { ...sourceActor, ...evidence, objectId: committing.intent.objectId });
  assert(completed.file); await files.removeStaging(source.task.transferId); await db.call('tasks.cleanupComplete', { transferId: source.task.transferId });
  const responses: Frame[] = [], events: Frame[] = [], logs: Array<[string, string]> = [];
  const controller = new AbortController(), downloadReady = gate(), dataSent = gate();
  const wire = {
    signal: controller.signal,
    respond: async (request: Frame, metadata: JsonObject, options?: { type?: MessageType; transferId?: Uint8Array }) => {
      const response = frame(options?.type ?? request.header.type, metadata, undefined, FrameFlag.RESPONSE, request.header.requestId);
      responses.push({ ...response, header: { ...response.header, transferId: options?.transferId ?? request.header.transferId } });
    },
    event: async (type: MessageType, metadata: JsonObject, options: { transferId?: Uint8Array; offset?: bigint; payload?: Uint8Array } = {}) => {
      const raw = frame(type, metadata, undefined, FrameFlag.EVENT, 0n), payload = Buffer.from(options.payload ?? []);
      const event = { ...raw, payload, header: { ...raw.header, transferId: options.transferId ?? raw.header.transferId,
        offset: options.offset ?? 0n, payloadLength: payload.length } }; events.push(event);
      if (type === MessageType.TASK_EVENT && (metadata.task as TaskSnapshot).direction === 'download') downloadReady.resolve();
      if (type === MessageType.DATA) dataSent.resolve();
    },
    close: () => controller.abort(),
  } as unknown as WireConnection;
  const peer: TransferPeer = { connectionId: actor.connectionId, wire, principal: () => ({ userId: user.userId,
    username: user.username, authVersion: 1, aclVersion: 2, authMethod: 'password' }) };
  const coordinator = await TransferCoordinator.open({ database: db, dataDir: dir, hashWorkerUrl: hashWorker, log: (event, code) => logs.push([event, code]) });
  const view = coordinator as unknown as CoordinatorView, downloads = view.downloads as unknown as DownloadView;
  t.after(async () => { await coordinator.close(); await db.close(); });
  async function upload() {
    const metadata = { clientOperationId: randomUUID(), dirId: directory.dirId, name: `upload-${responses.length}.bin`, size: '1024', sha256: digest(Buffer.alloc(1024)) };
    await coordinator.request(peer, frame(MessageType.UPLOAD_BEGIN, metadata));
    const response = validateG2Response(responses.at(-1)!, 'server'); assert.equal(response.type, MessageType.UPLOAD_BEGIN);
    if (response.type !== MessageType.UPLOAD_BEGIN) throw new Error('Expected upload response');
    const value = view.uploads.get(response.metadata.task.transferId); assert(value); return value;
  }
  async function download() {
    const metadata = { clientOperationId: randomUUID(), fileId: completed.file!.fileId };
    const request = frame(MessageType.DOWNLOAD_BEGIN, metadata);
    await coordinator.request(peer, request); await downloadReady.promise; await coordinator.request(peer, request);
    const response = validateG2Response(responses.at(-1)!, 'server'); assert.equal(response.type, MessageType.DOWNLOAD_BEGIN);
    if (response.type !== MessageType.DOWNLOAD_BEGIN) throw new Error('Expected download response');
    const value = downloads.downloads.get(response.metadata.task.transferId); assert(value); assert(value.file); return value;
  }
  return { dir, files, db, actor, coordinator, view, downloads, peer, content, responses, events, logs, upload, download, dataSent };
}

type Fixture = Awaited<ReturnType<typeof fixture>>;
function transferEvent(type: MessageType, metadata: JsonObject, transferId: string, offset = 0, payload = Buffer.alloc(0)): Frame {
  const base = frame(type, metadata, transferId, FrameFlag.EVENT, 0n);
  return { ...base, payload, header: { ...base.header, offset: BigInt(offset), payloadLength: payload.length } };
}
function foreignPeers(f: Fixture): TransferPeer[] {
  const principal = f.peer.principal(); assert(principal);
  return [
    { ...f.peer, connectionId: randomUUID() },
    { ...f.peer, principal: () => ({ ...principal, userId: randomUUID() }) },
    { ...f.peer, principal: () => ({ ...principal, authVersion: principal.authVersion + 1 }) },
  ];
}
async function replaceUpload(f: Fixture, old: UploadRuntime, epoch: string): Promise<UploadRuntime> {
  const writer = new UploadWriter(await f.files.openStaging(old.task.transferId), Number(old.task.size), { checkpoint: async () => {} });
  writer.grant(old.limit);
  const value: UploadRuntime = { ...old, creditId: randomUUID(), admitted: true, writer, controller: new AbortController(),
    actor: { ...old.actor, leaseEpoch: epoch }, task: { ...old.task, leaseEpoch: epoch }, stopping: false,
    publishing: null, retiring: null, released: null, terminalDecision: null, disconnect: () => {} };
  f.view.credit.admit(value.creditId, value.actor.connectionId, value.actor.userId);
  assert.equal(f.view.credit.reserve(value.creditId, value.limit), true); f.view.uploads.set(value.task.transferId, value);
  f.peer.wire.signal.addEventListener('abort', value.disconnect); return value;
}
async function replaceDownload(f: Fixture, old: DownloadRuntime, epoch: string): Promise<DownloadRuntime> {
  const value: DownloadRuntime = { ...old, creditId: randomUUID(), admitted: true,
    file: await f.files.openObject(old.task.file.objectId), controller: new AbortController(),
    actor: { ...old.actor, leaseEpoch: epoch }, task: { ...old.task, leaseEpoch: epoch }, stopping: false, detached: false,
    hash: old.hash.copy(), points: new Map(old.points), preparing: null, pumping: null, retiring: null, finishExchange: null,
    decision: null, lane: Promise.resolve(), disconnect: () => {} };
  f.view.credit.admit(value.creditId, value.actor.connectionId, value.actor.userId);
  assert.equal(f.view.credit.reserve(value.creditId, 257), true); f.downloads.downloads.set(value.task.transferId, value);
  f.peer.wire.signal.addEventListener('abort', value.disconnect); return value;
}
async function forgetUploads(f: Fixture, values: UploadRuntime[]): Promise<void> {
  for (const value of values) {
    await value.writer.abort(); f.peer.wire.signal.removeEventListener('abort', value.disconnect); f.view.credit.remove(value.creditId);
    if (f.view.uploads.get(value.task.transferId) === value) f.view.uploads.delete(value.task.transferId);
  }
}
async function forgetDownloads(f: Fixture, values: DownloadRuntime[]): Promise<void> {
  for (const value of values) {
    await value.file?.close(); f.peer.wire.signal.removeEventListener('abort', value.disconnect); f.view.credit.remove(value.creditId);
    if (f.downloads.downloads.get(value.task.transferId) === value) f.downloads.downloads.delete(value.task.transferId);
  }
}
const readTask = (f: Fixture, transferId: string) => f.db.call('tasks.get', {
  userId: f.actor.userId, expectedAuthVersion: f.actor.expectedAuthVersion, transferId,
});

test('real upload and download BEGIN allocate independent UUID credit identities', { timeout: 10_000 }, async t => {
  const f = await fixture(t), upload = await f.upload(), download = await f.download();
  for (const value of [upload, download]) {
    assert.equal(typeof value.creditId, 'string', 'Each installed runtime owns a creditId'); assert.match(value.creditId, uuid);
    assert.notEqual(value.creditId, value.task.transferId); assert.equal(value.admitted, true);
    assert.doesNotThrow(() => f.view.credit.available(value.creditId));
    assert.throws(() => f.view.credit.available(value.task.transferId), { code: 'TASK_UNKNOWN' });
  }
  assert.notEqual(upload.creditId, download.creditId); assert.equal(f.view.credit.stats().activeTasks, 2);
  await f.coordinator.close(); assert.deepEqual(f.view.credit.stats(), { activeTasks: 0, reservedBytes: 0, connections: 0, users: 0 });
});

test('late upload release preserves replacement map, credit and shared staging even with an old terminal snapshot', { timeout: 10_000 }, async t => {
  const f = await fixture(t), old = await f.upload(), entered = gate(), proceed = gate();
  const originalAbort = old.writer.abort.bind(old.writer), newCredit = randomUUID(), newController = new AbortController();
  const file = await f.files.openStaging(old.task.transferId), sentinel = Buffer.from('replacement staging must remain linked');
  await file.write(sentinel, 0, sentinel.length, 0); await file.sync();
  const path = join(f.dir, 'staging', `${old.task.transferId}.part`), identity = await stat(path);
  let newAborts = 0, oldAborts = 0;
  const writer = new UploadWriter(file, Number(old.task.size), { checkpoint: async () => {} });
  const newWriterAbort = writer.abort.bind(writer); writer.abort = async () => { newAborts++; await newWriterAbort(); };
  const replacement: UploadRuntime = { ...old, creditId: newCredit, admitted: true, writer, controller: newController,
    actor: { ...old.actor, leaseEpoch: '2' }, task: { ...old.task, leaseEpoch: '2' }, stopping: false,
    publishing: null, retiring: null, released: null, terminalDecision: null, disconnect: () => newController.abort() };
  old.task = { ...old.task, state: 'FAILED' };
  old.writer.abort = async () => { oldAborts++; entered.resolve(); await proceed.promise; await originalAbort(); };
  const releasing = f.view.release(old);
  try {
    await entered.promise;
    f.view.credit.admit(newCredit, replacement.actor.connectionId, replacement.actor.userId); assert.equal(f.view.credit.reserve(newCredit, 257), true);
    f.view.uploads.set(old.task.transferId, replacement); f.peer.wire.signal.addEventListener('abort', replacement.disconnect);
    proceed.resolve(); await releasing;
    assert.deepEqual({ replacementMapped: f.view.uploads.get(old.task.transferId) === replacement,
      stagingLinked: await stat(path).then(value => value.ino === identity.ino, () => false) },
    { replacementMapped: true, stagingLinked: true }, 'Old terminal release must preserve both replacement mapping and shared staging');
    assert.deepEqual(await readFile(path), sentinel); assert.equal((await stat(path)).ino, identity.ino);
    assert.equal(newAborts, 0); assert.equal(newController.signal.aborted, false); assert.equal(oldAborts, 1);
    assert.deepEqual(f.view.credit.stats(), { activeTasks: 1, reservedBytes: 257, connections: 1, users: 1 });
    assert.equal(f.view.credit.available(newCredit), 1024 * 1024 - 257);
    assert.equal(await f.view.release(old), undefined); assert.equal(oldAborts, 1);
    assert.equal(f.view.uploads.get(old.task.transferId), replacement); assert.deepEqual(await readFile(path), sentinel);
    assert.deepEqual(f.logs, []);
  } finally {
    proceed.resolve(); await releasing; await originalAbort(); await newWriterAbort();
    f.peer.wire.signal.removeEventListener('abort', old.disconnect); f.peer.wire.signal.removeEventListener('abort', replacement.disconnect);
    f.view.uploads.delete(old.task.transferId); f.view.credit.remove(old.creditId ?? old.task.transferId); f.view.credit.remove(newCredit);
  }
});

test('late download retire closes only its descriptor and preserves replacement map and credit', { timeout: 10_000 }, async t => {
  const f = await fixture(t), old = await f.download(), entered = gate(), proceed = gate();
  assert(old.file); const oldFile = old.file, originalClose = oldFile.close.bind(oldFile), newCredit = randomUUID();
  const file = await f.files.openObject(old.task.file.objectId), newController = new AbortController(); let oldCloses = 0;
  const replacement: DownloadRuntime = { ...old, creditId: newCredit, admitted: true, detached: false, file, controller: newController,
    actor: { ...old.actor, leaseEpoch: '2' }, task: { ...old.task, leaseEpoch: '2' }, stopping: false,
    preparing: null, pumping: null, retiring: null, finishExchange: null, decision: null, lane: Promise.resolve(), points: new Map(),
    hash: createHash('sha256'), disconnect: () => newController.abort() };
  assert.equal(f.view.credit.reserve(old.creditId ?? old.task.transferId, 113), true);
  oldFile.close = async () => { oldCloses++; entered.resolve(); await proceed.promise; await originalClose(); };
  old.stopping = true; f.downloads.retire(old); const retiring = old.retiring; assert(retiring);
  try {
    await entered.promise;
    f.view.credit.admit(newCredit, replacement.actor.connectionId, replacement.actor.userId); assert.equal(f.view.credit.reserve(newCredit, 257), true);
    f.downloads.downloads.set(old.task.transferId, replacement); f.peer.wire.signal.addEventListener('abort', replacement.disconnect);
    proceed.resolve(); await retiring;
    assert.equal(f.downloads.downloads.get(old.task.transferId) === replacement, true, 'Old retire must compare runtime identity before deleting the map');
    assert.equal(oldCloses, 1); assert.equal(old.file, null); assert.equal(newController.signal.aborted, false);
    const read = Buffer.alloc(f.content.length); assert.equal((await file.read(read, 0, read.length, 0)).bytesRead, read.length); assert.deepEqual(read, f.content);
    assert.deepEqual(f.view.credit.stats(), { activeTasks: 1, reservedBytes: 257, connections: 1, users: 1 });
    assert.equal(f.view.credit.available(newCredit), 1024 * 1024 - 257); assert.deepEqual(f.logs, []);
  } finally {
    proceed.resolve(); await retiring; await originalClose(); await file.close();
    f.peer.wire.signal.removeEventListener('abort', old.disconnect); f.peer.wire.signal.removeEventListener('abort', replacement.disconnect);
    f.downloads.downloads.delete(old.task.transferId); f.view.credit.remove(old.creditId ?? old.task.transferId); f.view.credit.remove(newCredit);
  }
});

test('upload fail drains runtime ownership when the descriptor closes but reports a close failure', { timeout: 10_000 }, async t => {
  const f = await fixture(t), value = await f.upload();
  const { file } = value.writer as unknown as { file: FileHandle }, originalClose = file.close.bind(file); let closes = 0;
  assert.equal(getEventListeners(f.peer.wire.signal, 'abort').length, 1);
  file.close = async () => { closes++; await originalClose(); throw Object.assign(new Error('Injected post-close failure'), { code: 'EIO' }); };
  try {
    // Failure reporting may reject, but it cannot strand the lifecycle owner's resources.
    await f.view.fail(value, 'STORAGE_UNAVAILABLE').catch(() => {});
    await assert.rejects(file.stat(), { code: 'EBADF' }); assert.equal(closes, 1);
    assert.deepEqual({ runtimeMapped: f.view.uploads.has(value.task.transferId), admitted: value.admitted,
      abortListeners: getEventListeners(f.peer.wire.signal, 'abort').length, ...f.view.credit.stats() },
    { runtimeMapped: false, admitted: false, abortListeners: 0, activeTasks: 0, reservedBytes: 0, connections: 0, users: 0 });
    assert.equal((await f.db.call('tasks.get', { userId: f.actor.userId, expectedAuthVersion: f.actor.expectedAuthVersion,
      transferId: value.task.transferId })).state, 'FAILED');
    assert.equal((await stat(join(f.dir, 'staging', `${value.task.transferId}.part`))).isFile(), true,
      'A failed drain must leave shared cleanup to durable recovery');
    assert(f.logs.some(([event, code]) => event === 'TRANSFER_CLEANUP_FAILED' && code === 'STORAGE_CLOSE_UNCERTAIN'));
  } finally {
    file.close = originalClose; await originalClose();
    f.peer.wire.signal.removeEventListener('abort', value.disconnect); f.view.uploads.delete(value.task.transferId); f.view.credit.remove(value.creditId);
  }
});

test('multiple retired upload leases drain their own tuple while a replacement remains active', { timeout: 10_000 }, async t => {
  const f = await fixture(t), first = await f.upload(), values = [first];
  try {
    const second = await replaceUpload(f, first, '2'); values.push(second); await f.view.release(first);
    const current = await replaceUpload(f, second, '3'); values.push(current); await f.view.release(second);
    const retired = () => [...f.view.retired.values()].map(value => ({ epoch: value.leaseEpoch, offset: value.offset, limit: value.limit })).sort((a, b) => a.epoch.localeCompare(b.epoch));
    assert.equal(f.view.retired.size, 2, 'Retiring another epoch must retain the earlier tuple');
    const snapshot = current.writer.snapshot(), budget = f.view.credit.stats(), task = await readTask(f, first.task.transferId), emitted = f.events.length;
    const data = (epoch: string, offset: number, count: number) => transferEvent(MessageType.DATA, { leaseEpoch: epoch }, first.task.transferId, offset, Buffer.alloc(count, 0x61));
    await f.coordinator.event(f.peer, data('1', 0, 3)); await f.coordinator.event(f.peer, data('2', 0, 5));
    assert.deepEqual(retired(), [{ epoch: '1', offset: 3, limit: 1024 }, { epoch: '2', offset: 5, limit: 1024 }]);
    assert.deepEqual(current.writer.snapshot(), snapshot); assert.deepEqual(f.view.credit.stats(), budget);
    assert.equal((await readTask(f, first.task.transferId)).taskRevision, task.taskRevision); assert.equal(f.events.length, emitted);
    assert.equal((await stat(join(f.dir, 'staging', `${first.task.transferId}.part`))).size, 0);
    const beforeRejected = retired();
    for (const peer of foreignPeers(f)) assert.throws(() => f.coordinator.event(peer, data('1', 3, 1)), { code: 'BAD_FRAME' });
    for (const invalid of [data('1', 4, 1), data('1', 3, 1022), data('99', 0, 1)]) {
      assert.throws(() => f.coordinator.event(f.peer, invalid), { code: 'BAD_FRAME' });
    }
    assert.deepEqual(retired(), beforeRejected); assert.deepEqual(current.writer.snapshot(), snapshot); assert.deepEqual(f.view.credit.stats(), budget);
    await f.coordinator.event(f.peer, data('3', 0, 1)); assert.equal(current.writer.snapshot().acceptedOffset, 1);
    assert.deepEqual(retired(), beforeRejected); assert.equal(f.view.uploads.get(first.task.transferId) === current, true);
  } finally { await forgetUploads(f, values); }
});

test('multiple retired download tuples accept only their own bounded hash-bound acknowledgements', { timeout: 10_000 }, async t => {
  const f = await fixture(t, Buffer.alloc(131_073, 0x5a)), first = await f.download(), values = [first];
  const id = first.task.transferId, window = (epoch: string, limit: number) => transferEvent(MessageType.WINDOW, { leaseEpoch: epoch, sendLimit: String(limit) }, id);
  const checkpoint = (epoch: string, offset: number, hash = digest(f.content.subarray(0, offset))) => transferEvent(MessageType.CHECKPOINT,
    { leaseEpoch: epoch, durablePrefixSha256: hash }, id, offset);
  try {
    await f.coordinator.event(f.peer, window('1', 65536)); await f.dataSent.promise; await first.pumping;
    assert.equal(first.sent, 65536); assert(first.points.has(65536));
    const second = await replaceDownload(f, first, '2'); values.push(second); first.stopping = true; f.downloads.retire(first); await first.retiring;
    const current = await replaceDownload(f, second, '3'); values.push(current);
    current.sent = current.durable = current.seenDurable = current.limit = 0; current.seenHash = EMPTY_SHA256;
    current.points = new Map(); current.hash = createHash('sha256'); current.windowSeen = false;
    second.stopping = true; f.downloads.retire(second); await second.retiring;
    assert.equal(f.downloads.retired.size, 2, 'Retiring another epoch must retain the earlier tuple');
    const snapshot = () => ({ sent: current.sent, durable: current.durable, seenDurable: current.seenDurable, limit: current.limit,
      points: [...current.points], windowSeen: current.windowSeen });
    const before = snapshot(), budget = f.view.credit.stats(), task = await readTask(f, id), emitted = f.events.length;
    const retired = () => [...f.downloads.retired.values()].map(value => ({ epoch: value.actor.leaseEpoch, seenDurable: value.seenDurable,
      limit: value.limit, points: [...value.points.keys()] })).sort((a, b) => a.epoch.localeCompare(b.epoch));
    await f.coordinator.event(f.peer, checkpoint('1', 65536)); await f.coordinator.event(f.peer, window('1', 131072));
    await f.coordinator.event(f.peer, checkpoint('2', 65536)); await f.coordinator.event(f.peer, window('2', 131073));
    assert.deepEqual(retired(), [{ epoch: '1', seenDurable: 65536, limit: 131072, points: [] }, { epoch: '2', seenDurable: 65536, limit: 131073, points: [] }]);
    assert.deepEqual(snapshot(), before); assert.deepEqual(f.view.credit.stats(), budget); assert.equal(f.events.length, emitted);
    assert.equal((await readTask(f, id)).taskRevision, task.taskRevision);
    const beforeRejected = retired();
    for (const peer of foreignPeers(f)) assert.throws(() => f.coordinator.event(peer, window('1', 131072)), { code: 'BAD_FRAME' });
    for (const invalid of [window('1', 65535), window('1', 131074), window('99', 0), checkpoint('1', 1),
      checkpoint('1', 65537), checkpoint('1', 65536, 'f'.repeat(64))]) {
      assert.throws(() => f.coordinator.event(f.peer, invalid), { code: 'BAD_FRAME' });
    }
    assert.deepEqual(retired(), beforeRejected); assert.deepEqual(snapshot(), before); assert.deepEqual(f.view.credit.stats(), budget);
    await f.coordinator.event(f.peer, window('3', 0)); await current.pumping;
    assert.equal(current.windowSeen, true); assert.equal(current.sent, 0); assert.deepEqual(retired(), beforeRejected);
    assert.equal(f.downloads.downloads.get(id) === current, true);
    const retained = () => [...f.downloads.retired.entries()].map(([key, value]) => ({ key, epoch: value.actor.leaseEpoch,
      seenDurable: value.seenDurable, seenHash: value.seenHash, limit: value.limit, expiresAt: value.expiresAt,
      points: [...value.points.entries()].map(([offset, point]) => ({ offset, hash: point.hash })) }));
    const beforeRepeatedRetire = retained(); f.downloads.retire(first); await first.retiring;
    assert.deepEqual(retained(), beforeRepeatedRetire, 'Repeated detach must not roll back ACK state, refresh its deadline or replace another tuple');
    assert.deepEqual(f.view.credit.stats(), budget); assert.equal(f.downloads.downloads.get(id) === current, true);
  } finally { await forgetDownloads(f, values); }
});

test('retired upload drain rejects changed authentication version even without an active replacement', { timeout: 10_000 }, async t => {
  const f = await fixture(t), value = await f.upload();
  try {
    await f.view.release(value); assert.equal(f.view.uploads.size, 0);
    const data = transferEvent(MessageType.DATA, { leaseEpoch: value.actor.leaseEpoch }, value.task.transferId, 0, Buffer.from('a'));
    assert.throws(() => f.coordinator.event(foreignPeers(f)[2]!, data), { code: 'BAD_FRAME' });
    assert.equal([...f.view.retired.values()][0]!.offset, 0);
    await f.coordinator.event(f.peer, data); assert.equal([...f.view.retired.values()][0]!.offset, 1);
    assert.equal(f.view.credit.stats().activeTasks, 0);
  } finally { await forgetUploads(f, [value]); }
});

test('late upload FLOW_CONTROL and failed termination cannot close the replacement connection', { timeout: 10_000 }, async t => {
  const f = await fixture(t), old = await f.upload(), values = [old], entered = gate(), proceed = gate();
  const receive = old.writer.receive.bind(old.writer), call = f.db.call.bind(f.db);
  old.writer.receive = async (offset, payload) => { entered.resolve(); await proceed.promise; return receive(offset + 1, payload); };
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    if (command === 'tasks.terminate' && (input as DbCommands['tasks.terminate']['input']).transferId === old.task.transferId) throw new DatabaseError('DB_QUEUE_FULL');
    return call(command, input);
  };
  const job = f.coordinator.event(f.peer, transferEvent(MessageType.DATA, { leaseEpoch: old.actor.leaseEpoch }, old.task.transferId, 0, Buffer.from('a')));
  try {
    await entered.promise; const current = await replaceUpload(f, old, '2'); values.push(current);
    const emitted = f.events.length, snapshot = current.writer.snapshot(); proceed.resolve(); await job;
    assert.equal(f.peer.wire.signal.aborted, false); assert.equal(f.view.uploads.get(old.task.transferId) === current, true);
    assert.deepEqual(current.writer.snapshot(), snapshot); assert.equal(current.controller.signal.aborted, false);
    assert.deepEqual(f.view.credit.stats(), { activeTasks: 1, reservedBytes: 1024, connections: 1, users: 1 });
    assert.equal(f.events.length, emitted); assert.equal((await readTask(f, old.task.transferId)).state, 'TRANSFERRING');
    assert.deepEqual(f.logs, [['TRANSFER_TERMINATION_FAILED', 'DB_QUEUE_FULL'], ['TRANSFER_CLEANUP_FAILED', 'DB_QUEUE_FULL']]);
  } finally { proceed.resolve(); await job; old.writer.receive = receive; f.db.call = call; await forgetUploads(f, values); }
});

test('late download FINISH protocol error and failed stop cannot close the replacement connection', { timeout: 10_000 }, async t => {
  const f = await fixture(t), old = await f.download(), values = [old], entered = gate(), proceed = gate();
  const request = f.peer.wire.request, call = f.db.call.bind(f.db); let finishes = 0;
  f.peer.wire.request = async () => {
    finishes++; entered.resolve(); await proceed.promise;
    return frame(MessageType.FINISH, {}, old.task.transferId, FrameFlag.RESPONSE, 9n);
  };
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    if (command === 'tasks.terminate' && (input as DbCommands['tasks.terminate']['input']).transferId === old.task.transferId) throw new DatabaseError('DB_QUEUE_FULL');
    return call(command, input);
  };
  try {
    await f.coordinator.event(f.peer, transferEvent(MessageType.WINDOW, { leaseEpoch: old.actor.leaseEpoch, sendLimit: old.task.size }, old.task.transferId));
    await entered.promise; assert.equal(old.task.state, 'AWAITING_RECEIPT'); assert.equal(old.file, null);
    const exchange = old.finishExchange, current = await replaceDownload(f, old, '2'); values.push(current); const emitted = f.events.length;
    proceed.resolve(); await exchange; await old.retiring;
    assert.equal(finishes, 1); assert.equal(f.peer.wire.signal.aborted, false); assert.equal(current.controller.signal.aborted, false);
    assert.equal(f.downloads.downloads.get(old.task.transferId) === current, true);
    assert.deepEqual(f.view.credit.stats(), { activeTasks: 1, reservedBytes: 257, connections: 1, users: 1 });
    assert.equal(f.events.length, emitted); assert.deepEqual(f.logs, [['DOWNLOAD_STOP_FAILED', 'DB_QUEUE_FULL']]);
    const output = Buffer.alloc(f.content.length); assert(current.file); await current.file.read(output, 0, output.length, 0); assert.deepEqual(output, f.content);
  } finally {
    proceed.resolve(); await old.finishExchange; await old.retiring;
    f.peer.wire.request = request; f.db.call = call; await forgetDownloads(f, values);
  }
});

test('a real old checkpoint returning after replacement releases only its own credit', { timeout: 10_000 }, async t => {
  const f = await fixture(t, Buffer.alloc(131_073, 0x6b)), old = await f.download(), values = [old], persisted = gate(), proceed = gate();
  const call = f.db.call.bind(f.db); let checkpointCalls = 0;
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    const result = await call(command, input);
    if (command === 'tasks.checkpoint' && (input as DbCommands['tasks.checkpoint']['input']).transferId === old.task.transferId) {
      checkpointCalls++; persisted.resolve(); await proceed.promise;
    }
    return result;
  };
  let job: Promise<void> | null = null;
  try {
    await f.coordinator.event(f.peer, transferEvent(MessageType.WINDOW, { leaseEpoch: old.actor.leaseEpoch, sendLimit: '65536' }, old.task.transferId));
    await f.dataSent.promise; await old.pumping;
    job = f.coordinator.event(f.peer, transferEvent(MessageType.CHECKPOINT, { leaseEpoch: old.actor.leaseEpoch,
      durablePrefixSha256: digest(f.content.subarray(0, 65536)) }, old.task.transferId, 65536));
    await persisted.promise;
    assert.equal((await readTask(f, old.task.transferId)).durableOffset, '65536'); assert.equal(old.durable, 0);
    const current = await replaceDownload(f, old, '2'); values.push(current);
    const snapshot = { durable: current.durable, sent: current.sent, task: current.task, points: [...current.points] }, emitted = f.events.length;
    proceed.resolve(); await job;
    assert.equal(checkpointCalls, 1); assert.equal(old.durable, 65536);
    assert.deepEqual({ durable: current.durable, sent: current.sent, task: current.task, points: [...current.points] }, snapshot);
    assert.equal(f.view.credit.available(old.creditId), 1024 * 1024);
    assert.equal(f.view.credit.available(current.creditId), 1024 * 1024 - 257);
    assert.deepEqual(f.view.credit.stats(), { activeTasks: 2, reservedBytes: 257, connections: 1, users: 1 });
    old.stopping = true; f.downloads.retire(old); await old.retiring;
    assert.deepEqual(f.view.credit.stats(), { activeTasks: 1, reservedBytes: 257, connections: 1, users: 1 });
    assert.equal(f.downloads.downloads.get(old.task.transferId) === current, true); assert.equal(f.events.length, emitted);
    assert.equal(f.peer.wire.signal.aborted, false); assert.deepEqual(f.logs, []);
  } finally { proceed.resolve(); await job; f.db.call = call; await forgetDownloads(f, values); }
});

test('retired upload capacity and expiry stay bounded across epochs without affecting the active lease', { timeout: 10_000 }, async t => {
  const f = await fixture(t), first = await f.upload(), values = [first]; let current = first;
  const data = (epoch: string) => transferEvent(MessageType.DATA, { leaseEpoch: epoch }, first.task.transferId, 0, Buffer.from('a'));
  try {
    for (let epoch = 2; epoch <= 66; epoch++) {
      const next = await replaceUpload(f, current, String(epoch)); values.push(next); await f.view.release(current); current = next;
    }
    const epochs = () => [...f.view.retired.values()].map(value => Number(value.leaseEpoch)).sort((a, b) => a - b);
    assert.deepEqual(epochs(), Array.from({ length: 64 }, (_, index) => index + 2));
    assert.throws(() => f.coordinator.event(f.peer, data('1')), { code: 'BAD_FRAME' });
    await f.coordinator.event(f.peer, data('2'));
    const budget = f.view.credit.stats(), snapshot = current.writer.snapshot();
    for (const value of f.view.retired.values()) if (['2', '64'].includes(value.leaseEpoch)) value.expiresAt = performance.now() - 1;
    await f.view.check(); assert.equal(f.view.retired.size, 62);
    assert.deepEqual(epochs(), Array.from({ length: 64 }, (_, index) => index + 2).filter(epoch => ![2, 64].includes(epoch)));
    for (const epoch of ['2', '64']) assert.throws(() => f.coordinator.event(f.peer, data(epoch)), { code: 'BAD_FRAME' });
    const retained = [...f.view.retired.entries()].map(([key, value]) => ({ key, ...value }));
    await f.view.release(first); await f.view.release(values[63]!);
    assert.deepEqual([...f.view.retired.entries()].map(([key, value]) => ({ key, ...value })), retained,
      'Idempotent release must not resurrect an evicted or expired lease');
    assert.equal(f.view.uploads.get(first.task.transferId) === current, true); assert.deepEqual(current.writer.snapshot(), snapshot);
    assert.deepEqual(f.view.credit.stats(), budget); assert.equal(current.controller.signal.aborted, false); assert.deepEqual(f.logs, []);
    await f.coordinator.event(f.peer, data('66')); assert.equal(current.writer.snapshot().acceptedOffset, 1);
  } finally { await forgetUploads(f, values); }
});

test('retired download capacity and expiry cannot revive detached epochs or alter the active lease', { timeout: 10_000 }, async t => {
  const f = await fixture(t), first = await f.download(), values = [first]; let current = first;
  const window = (epoch: string) => transferEvent(MessageType.WINDOW, { leaseEpoch: epoch, sendLimit: '0' }, first.task.transferId);
  try {
    for (let epoch = 2; epoch <= 66; epoch++) {
      const next = await replaceDownload(f, current, String(epoch)); values.push(next);
      current.stopping = true; f.downloads.retire(current); await current.retiring; current = next;
    }
    const epochs = () => [...f.downloads.retired.values()].map(value => Number(value.actor.leaseEpoch)).sort((a, b) => a - b);
    assert.deepEqual(epochs(), Array.from({ length: 64 }, (_, index) => index + 2));
    assert.throws(() => f.coordinator.event(f.peer, window('1')), { code: 'BAD_FRAME' });
    await f.coordinator.event(f.peer, window('2')); const budget = f.view.credit.stats();
    for (const value of f.downloads.retired.values()) if (['2', '64'].includes(value.actor.leaseEpoch)) value.expiresAt = performance.now() - 1;
    await f.view.downloads.check(); assert.equal(f.downloads.retired.size, 62);
    assert.deepEqual(epochs(), Array.from({ length: 64 }, (_, index) => index + 2).filter(epoch => ![2, 64].includes(epoch)));
    for (const epoch of ['2', '64']) assert.throws(() => f.coordinator.event(f.peer, window(epoch)), { code: 'BAD_FRAME' });
    const retained = [...f.downloads.retired.entries()].map(([key, value]) => ({ key, ...value, actor: { ...value.actor }, points: [...value.points] }));
    f.downloads.retire(first); await first.retiring; f.downloads.retire(values[63]!); await values[63]!.retiring;
    assert.deepEqual([...f.downloads.retired.entries()].map(([key, value]) => ({ key, ...value, actor: { ...value.actor }, points: [...value.points] })), retained,
      'Repeated retire must not resurrect an evicted or expired tuple');
    assert.equal(f.downloads.downloads.get(first.task.transferId) === current, true); assert.equal(current.controller.signal.aborted, false);
    assert.deepEqual(f.view.credit.stats(), budget); assert.deepEqual(f.logs, []);
    assert(current.file); assert.equal((await current.file.stat()).size, f.content.length);
    await f.coordinator.event(f.peer, window('66')); await current.pumping; assert.equal(current.windowSeen, true); assert.equal(current.sent, 0);
  } finally { await forgetDownloads(f, values); }
});
