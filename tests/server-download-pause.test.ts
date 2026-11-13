import assert from 'node:assert/strict';
import { Duplex } from 'node:stream';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, rm, type FileHandle } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { setImmediate } from 'node:timers/promises';
import { after, before, test, type TestContext } from 'node:test';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import type { DbCommand, DbCommands, TaskActor, TaskLeaseActor } from '../apps/server/src/db/types.js';
import { DownloadCoordinator } from '../apps/server/src/transfers/downloads.js';
import { bytes, type TransferPeer } from '../apps/server/src/transfers/common.js';
import { CreditLedger } from '../packages/domain/src/credits.js';
import { ServerFiles } from '../packages/storage/src/server-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { FrameFlag, MessageType, createSuccessMetadata, encodeStrictJson, validateG2Response, validateResumeRequest, validateResumeResponse,
  type DownloadTaskSnapshot, type Frame, type JsonObject, type ReceiptProof, type PauseRequestMetadata } from '../packages/protocol/src/index.js';
import { WireConnection } from '../packages/transport/src/connection.js';

interface DownloadRuntime {
  readonly creditId: string; task: DownloadTaskSnapshot; actor: TaskLeaseActor; peer: TransferPeer;
  file: FileHandle | null; pumping: Promise<void> | null; retiring: Promise<void> | null;
  finishExchange: Promise<void> | null; controller: AbortController; stopping: boolean; admitted: boolean; detached: boolean;
  disconnect(): void;
}
interface CoordinatorView { downloads: Map<string, DownloadRuntime>; pending: Set<Promise<void>>; retire(value: DownloadRuntime): void }
const hash = (value: Uint8Array) => createHash('sha256').update(value).digest('hex');
let root: string, dbWorker: URL, hashWorker: URL, sequence = 0;
before(async () => {
  await mkdir('.runtime', { recursive: true, mode: 0o700 }); root = await mkdtemp(resolve('.runtime/download-pause-'));
  const database = join(root, 'db-worker.mjs'), worker = join(root, 'hash-worker.mjs');
  await Promise.all([
    build({ entryPoints: ['apps/server/src/db/worker.ts'], outfile: database, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' }),
    build({ entryPoints: ['packages/storage/src/hash-worker.ts'], outfile: worker, bundle: true, platform: 'node', format: 'esm', target: 'node24' }),
  ]); dbWorker = pathToFileURL(database); hashWorker = pathToFileURL(worker);
});
after(async () => { await rm(root, { recursive: true, force: true }); });
function gate() { let resolve!: () => void; const promise = new Promise<void>(done => { resolve = done; }); return { promise, resolve }; }
function frame(type: MessageType, metadata: JsonObject, id?: string, flags: FrameFlag = FrameFlag.EVENT, requestId = 0n): Frame {
  return { header: { type, flags, requestId, transferId: id ? bytes(id) : new Uint8Array(16), offset: 0n,
    metadataLength: encodeStrictJson(metadata).length, payloadLength: 0 }, metadata, payload: Buffer.alloc(0) };
}
async function fixture(t: TestContext, resume = false, disconnectPreparing = false) {
  const dir = join(root, `case-${++sequence}`), files = await ServerFiles.open(dir);
  const db = new DatabaseClient(join(dir, 'metadata', 'db.sqlite'), { workerUrl: dbWorker }), hashes = new HashPool({ workerUrl: hashWorker });
  const user = await db.call('users.create', { username: 'alice', credential: { algorithm: 'scrypt-v1', salt: randomBytes(16), hash: randomBytes(32) } });
  const directory = await db.call('directories.create', { parentId: null, name: 'files' });
  const actor: TaskActor = { userId: user.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: directory.dirId,
    actions: ['READ', 'WRITE', 'LIST'], effect: 'ALLOW', inherit: true }] });
  const content = Buffer.alloc(65_549, 0x5b);
  const source = await db.call('tasks.beginUpload', { ...actor, clientOperationId: randomUUID(), dirId: directory.dirId,
    name: 'source.bin', size: String(content.length), sha256: hash(content) });
  const staging = await files.createStaging(source.task.transferId); await staging.writeFile(content); await staging.sync(); await staging.close();
  const ready = await db.call('tasks.ready', { ...actor, transferId: source.task.transferId });
  const sourceActor = { ...actor, transferId: source.task.transferId, leaseEpoch: ready.lease.leaseEpoch };
  await db.call('tasks.start', sourceActor); await db.call('tasks.checkpoint', { ...sourceActor, durableOffset: String(content.length), durablePrefixSha256: hash(content) });
  await db.call('tasks.verifying', sourceActor);
  const evidence = { verifiedSize: String(content.length), verifiedSha256: hash(content) };
  const committing = await db.call('tasks.committing', { ...sourceActor, ...evidence });
  await files.publish(source.task.transferId, committing.intent.objectId);
  const uploaded = await db.call('tasks.commitUpload', { ...sourceActor, ...evidence, objectId: committing.intent.objectId });
  assert(uploaded.file); await files.removeStaging(source.task.transferId); await db.call('tasks.cleanupComplete', { transferId: source.task.transferId });
  const credit = new CreditLedger(), controller = new AbortController(), downloadReady = gate(), finishEntered = gate(), finishRelease = gate();
  const responses: Frame[] = [], data: Frame[] = [], finishes: Frame[] = [], logs: Array<[string, string]> = [];
  let finishResponses = 0, finishReceipt: ReceiptProof | null = null;
  const wire = {
    signal: controller.signal,
    respond: async (request: Frame, metadata: JsonObject, options: { transferId?: Uint8Array } = {}) => {
      const response = frame(request.header.type, metadata, undefined, FrameFlag.RESPONSE, request.header.requestId);
      responses.push({ ...response, header: { ...response.header, transferId: options.transferId ?? request.header.transferId } });
    },
    event: async (type: MessageType, metadata: JsonObject, options: { transferId?: Uint8Array; offset?: bigint; payload?: Uint8Array } = {}) => {
      if (type === MessageType.TASK_EVENT) downloadReady.resolve();
      if (type === MessageType.DATA) {
        const raw = frame(type, metadata), payload = Buffer.from(options.payload ?? []);
        data.push({ ...raw, payload, header: { ...raw.header, transferId: options.transferId ?? raw.header.transferId,
          offset: options.offset ?? 0n, payloadLength: payload.length } });
      }
    },
    request: async (type: MessageType, metadata: JsonObject, options: { transferId?: Uint8Array } = {}) => {
      const raw = frame(type, metadata, undefined, FrameFlag.REQUEST, 2n);
      finishes.push({ ...raw, header: { ...raw.header, transferId: options.transferId ?? raw.header.transferId } });
      finishEntered.resolve(); await finishRelease.promise; finishResponses++;
      const result: JsonObject = finishReceipt ? { ...createSuccessMetadata(), leaseEpoch: metadata.leaseEpoch!, state: 'LOCAL_COMMITTED', receipt: finishReceipt }
        : { ...createSuccessMetadata(), leaseEpoch: metadata.leaseEpoch!, state: 'VERIFYING' };
      const response = frame(type, result, undefined, FrameFlag.RESPONSE, 2n);
      return { ...response, header: { ...response.header, transferId: options.transferId ?? raw.header.transferId } };
    },
    close: () => controller.abort(),
  } as unknown as WireConnection;
  const peer: TransferPeer = { connectionId: actor.connectionId, wire, resume, principal: () => ({ userId: user.userId, username: user.username,
    authVersion: 1, aclVersion: 2, authMethod: 'password' }) };
  const coordinator = new DownloadCoordinator({ database: db, files, hashes, credit, enableResume: resume, log: (event, code) => logs.push([event, code]) });
  const view = coordinator as unknown as CoordinatorView;
  t.after(async () => { finishRelease.resolve(); await coordinator.close(); await hashes.close(); await db.close(); });
  const metadata = { clientOperationId: randomUUID(), fileId: uploaded.file.fileId }, request = frame(MessageType.DOWNLOAD_BEGIN, metadata, undefined, FrameFlag.REQUEST, 1n);
  if (disconnectPreparing) {
    const original = hashes.hash.bind(hashes);
    hashes.hash = async (...args: Parameters<HashPool['hash']>) => {
      peer.principal = () => null; controller.abort(Object.assign(new Error('ended'), { code: 'PEER_ENDED' }));
      return original(...args);
    };
  }
  await coordinator.begin(peer, request, metadata);
  if (!disconnectPreparing) { await downloadReady.promise; await coordinator.begin(peer, request, metadata); }
  const response = validateG2Response(responses.at(-1)!, 'server'); assert.equal(response.type, MessageType.DOWNLOAD_BEGIN);
  if (response.type !== MessageType.DOWNLOAD_BEGIN) throw new Error('Expected download lease');
  const value = view.downloads.get(response.metadata.task.transferId); assert(value); if (!disconnectPreparing) assert(value.file);
  const proof: ReceiptProof = { receiptId: randomUUID(), objectId: uploaded.file.objectId, version: uploaded.file.version,
    size: uploaded.file.size, sha256: uploaded.file.sha256 };
  const read = () => db.call('tasks.get', { userId: actor.userId, expectedAuthVersion: actor.expectedAuthVersion, transferId: value.task.transferId });
  const start = () => coordinator.event(peer, frame(MessageType.WINDOW, { leaseEpoch: value.actor.leaseEpoch, sendLimit: value.task.size }, value.task.transferId));
  const receipt = () => coordinator.receipt(peer, frame(MessageType.RECEIPT, proof, value.task.transferId, FrameFlag.REQUEST, 3n), proof);
  return { coordinator, view, db, files, credit, peer, controller, responses, value, content, proof, data, finishes, logs, finishEntered, finishRelease,
    finishResponses: () => finishResponses, setFinishReceipt: (value: ReceiptProof) => { finishReceipt = value; }, read, start, receipt };
}

test('pending FINISH response does not hold the download data pump or its closed descriptor', { timeout: 10_000 }, async t => {
  const f = await fixture(t), descriptor = f.value.file; assert(descriptor);
  await f.start(); await f.finishEntered.promise;
  // FINISH is now waiting only on our explicit response gate; drain its queued microtasks.
  await setImmediate();
  await assert.rejects(descriptor.stat(), { code: 'EBADF' });
  assert.deepEqual({ pumpActive: f.value.pumping !== null, fileClosed: f.value.file === null,
    state: (await f.read()).state, durableOffset: f.value.task.durableOffset, responses: f.finishResponses(), ...f.credit.stats() },
  { pumpActive: false, fileClosed: true, state: 'AWAITING_RECEIPT', durableOffset: '0', responses: 0,
    activeTasks: 1, reservedBytes: f.content.length, connections: 1, users: 1 });
  assert.equal(f.finishes.length, 1); assert.deepEqual(Buffer.concat(f.data.map(value => value.payload)), f.content);
  assert(f.view.pending.size > 0, 'The independent FINISH exchange must remain globally tracked'); assert.deepEqual(f.logs, []);
});

test('strict file drain remembers a descriptor close fault after runtime removal and rejects later empty drains', { timeout: 10_000 }, async t => {
  const f = await fixture(t), file = f.value.file!, close = file.close.bind(file);
  file.close = async () => { throw Object.assign(new Error('close fault'), { code: 'EIO' }); };
  try {
    await assert.rejects(f.coordinator.fenceFile(f.value.task.file.fileId)(), { code: 'STORAGE_CLOSE_UNCERTAIN' });
    assert.equal(f.view.downloads.size, 0); assert.equal(f.credit.stats().activeTasks, 0);
    assert.throws(() => f.files.assertCloseSafe(), { code: 'STORAGE_CLOSE_UNCERTAIN' });
    await assert.rejects(f.coordinator.fenceFile(f.value.task.file.fileId)(), { code: 'STORAGE_CLOSE_UNCERTAIN' });
    assert.equal((await file.stat()).size, f.content.length);
  } finally { file.close = close; await close(); }
});

test('file retirement drains an awaiting-receipt download without joining its remote FINISH and rejects its late receipt', { timeout: 10_000 }, async t => {
  const f = await fixture(t); f.setFinishReceipt(f.proof); await f.start(); await f.finishEntered.promise; await setImmediate();
  const exchange = f.value.finishExchange; assert(exchange);
  await f.coordinator.fenceFile(f.value.task.file.fileId)();
  assert.equal((await f.read()).state, 'FAILED'); assert.equal((await f.read()).error!.code, 'FILE_RETIRED');
  assert.equal(f.finishResponses(), 0); assert.equal(f.view.downloads.size, 0); assert.equal(f.credit.stats().activeTasks, 0);
  f.finishRelease.resolve(); await exchange; assert.equal(f.finishResponses(), 1); assert.equal((await f.read()).state, 'FAILED');
});

test('independent receipt detaches a completed download while its FINISH response remains blocked', { timeout: 10_000 }, async t => {
  const f = await fixture(t); await f.start(); await f.finishEntered.promise; await setImmediate();
  const exchange = f.value.finishExchange; assert(exchange); assert.equal(f.value.pumping, null);
  await f.receipt(); await f.value.retiring;
  const completed = await f.read(); assert.equal(completed.state, 'COMPLETED'); assert.equal(f.finishResponses(), 0);
  assert.equal(f.value.detached, true); assert.equal(f.view.downloads.size, 0);
  assert.deepEqual(f.credit.stats(), { activeTasks: 0, reservedBytes: 0, connections: 0, users: 0 });
  assert(f.view.pending.size > 0, 'Detached runtime must not discard its pending FINISH exchange');
  f.finishRelease.resolve(); await exchange;
  assert.equal(f.finishResponses(), 1); assert.equal((await f.read()).taskRevision, completed.taskRevision);
  assert.equal(f.view.downloads.size, 0); assert.equal(f.view.pending.size, 0);
  assert.deepEqual(f.credit.stats(), { activeTasks: 0, reservedBytes: 0, connections: 0, users: 0 }); assert.deepEqual(f.logs, []);
});

test('late LOCAL_COMMITTED FINISH response is bound to its original runtime, not a replacement task mapping', { timeout: 10_000 }, async t => {
  const f = await fixture(t); f.setFinishReceipt(f.proof); await f.start(); await f.finishEntered.promise; await setImmediate();
  const exchange = f.value.finishExchange; assert(exchange);
  const file = await f.files.openObject(f.value.task.file.objectId), creditId = randomUUID();
  const replacement: DownloadRuntime = { ...f.value, creditId, actor: { ...f.value.actor, leaseEpoch: '2' },
    task: { ...f.value.task, leaseEpoch: '2', state: 'TRANSFERRING' }, file, pumping: null, retiring: null, finishExchange: null,
    controller: new AbortController(), stopping: false, admitted: true, detached: false, disconnect: () => {} };
  try {
    f.credit.admit(creditId, replacement.actor.connectionId, replacement.actor.userId); assert.equal(f.credit.reserve(creditId, 257), true);
    f.view.downloads.set(replacement.task.transferId, replacement); f.peer.wire.signal.addEventListener('abort', replacement.disconnect);
    const original = await f.read(); f.finishRelease.resolve(); await exchange;
    assert.equal(f.view.downloads.get(replacement.task.transferId) === replacement, true);
    assert.equal(replacement.task.state, 'TRANSFERRING'); assert.equal(replacement.controller.signal.aborted, false);
    assert.equal((await f.read()).taskRevision, original.taskRevision); assert.equal((await f.read()).state, 'AWAITING_RECEIPT');
    assert.deepEqual(f.credit.stats(), { activeTasks: 2, reservedBytes: f.content.length + 257, connections: 1, users: 1 });
    f.value.stopping = true; f.view.retire(f.value); await f.value.retiring;
    assert.deepEqual(f.credit.stats(), { activeTasks: 1, reservedBytes: 257, connections: 1, users: 1 });
    assert.equal(f.view.downloads.get(replacement.task.transferId) === replacement, true); assert.equal((await file.stat()).size, f.content.length);
    assert.equal(f.peer.wire.signal.aborted, false); assert.deepEqual(f.logs, []);
  } finally {
    f.finishRelease.resolve(); await exchange; await file.close(); f.credit.remove(creditId);
    f.peer.wire.signal.removeEventListener('abort', replacement.disconnect); f.view.downloads.delete(replacement.task.transferId);
  }
});

test('download maintenance keeps an active lease alive across transient database queue failures', { timeout: 10_000 }, async t => {
  const f = await fixture(t), call = f.db.call.bind(f.db), view = f.coordinator as unknown as { check(): Promise<void> };
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    if (command === 'tasks.get') throw Object.assign(new Error('queue'), { code: 'DB_QUEUE_FULL' }); return call(command, input);
  };
  try {
    await view.check();
    assert.equal(f.coordinator.stats().downloads, 1); assert.equal(f.credit.stats().activeTasks, 1);
    assert.deepEqual(f.logs, [['DOWNLOAD_CHECK_FAILED', 'DB_QUEUE_FULL']]);
  } finally { f.db.call = call; }
});

const pause = async (f: Awaited<ReturnType<typeof fixture>>, metadata: PauseRequestMetadata) => f.coordinator.pause(f.peer,
  frame(MessageType.PAUSE, metadata, f.value.task.transferId, FrameFlag.REQUEST, 4n), metadata);

async function acknowledgeEof(f: Awaited<ReturnType<typeof fixture>>): Promise<void> {
  await f.value.pumping;
  const event = frame(MessageType.CHECKPOINT, { leaseEpoch: f.value.actor.leaseEpoch, durablePrefixSha256: hash(f.content) }, f.value.task.transferId);
  await f.coordinator.event(f.peer, { ...event, header: { ...event.header, offset: BigInt(f.content.length) } });
}

test('P1 EOF socket success without a durable ACK remains resumable after disconnect', { timeout: 10_000 }, async t => {
  const f = await fixture(t, true); await f.start(); await f.value.pumping;
  assert.equal(f.data.reduce((size, frame) => size + frame.payload.length, 0), f.content.length);
  assert.equal(f.finishes.length, 0); assert.equal((await f.read()).state, 'TRANSFERRING');
  assert.equal((await f.read()).durableOffset, '0');
  f.peer.principal = () => null; f.controller.abort(Object.assign(new Error('closed'), { code: 'SOCKET_CLOSED' }));
  await f.coordinator.close();
  assert.equal((await f.read()).state, 'INTERRUPTED'); assert.equal(f.credit.stats().activeTasks, 0);
});

test('P1 final durable ACK wakes EOF completion and releases outstanding DATA credit', { timeout: 10_000 }, async t => {
  const f = await fixture(t, true); await f.start(); await f.value.pumping;
  assert.equal(f.finishes.length, 0);
  await acknowledgeEof(f); await f.finishEntered.promise;
  assert.equal((await f.read()).state, 'AWAITING_RECEIPT'); assert.equal((await f.read()).durableOffset, String(f.content.length));
  assert.equal(f.credit.stats().reservedBytes, 0); assert.equal(f.finishes.length, 1);
});

test('download PAUSE fences new DATA and waits for the actual pending DATA write before responding', { timeout: 10_000 }, async t => {
  const f = await fixture(t, true), entered = gate(), release = gate(), event = f.peer.wire.event.bind(f.peer.wire);
  f.peer.wire.event = async (...args: Parameters<WireConnection['event']>) => {
    await event(...args); if (args[0] === MessageType.DATA) { entered.resolve(); await release.promise; }
  };
  await f.start(); await entered.promise;
  const before = f.responses.length, request = pause(f, { phase: 'request', leaseEpoch: f.value.actor.leaseEpoch });
  try {
    await setImmediate(); assert.equal(f.responses.length, before);
    release.resolve(); await request;
    assert.equal((await f.read()).state, 'PAUSING'); assert.equal(f.data.length, 1); assert.equal(f.finishes.length, 0);
    const response = f.responses.at(-1)!; assert.equal(response.metadata.task && (response.metadata.task as JsonObject).state, 'PAUSING');
    await pause(f, { phase: 'confirm', leaseEpoch: f.value.actor.leaseEpoch, durableOffset: '65536', durablePrefixSha256: hash(f.content.subarray(0, 65536)) });
    assert.equal((await f.read()).state, 'PAUSED'); assert.equal((await f.read()).durableOffset, '65536');
    assert.equal(f.credit.stats().activeTasks, 0); assert.equal(f.view.downloads.size, 0); assert.deepEqual(f.logs, []);
  } finally { release.resolve(); await request; }
});

test('download rejects pause after AWAITING_RECEIPT without waiting for FINISH response', { timeout: 10_000 }, async t => {
  const f = await fixture(t, true); await f.start(); await acknowledgeEof(f); await f.finishEntered.promise;
  await assert.rejects(pause(f, { phase: 'request', leaseEpoch: f.value.actor.leaseEpoch }), { code: 'BAD_STATE' });
  assert.equal(f.finishResponses(), 0); assert.equal((await f.read()).state, 'AWAITING_RECEIPT');
});

test('P1 download disconnect uses only persisted checkpoints and releases resources without principal', { timeout: 10_000 }, async t => {
  const f = await fixture(t, true);
  await f.coordinator.event(f.peer, frame(MessageType.WINDOW, { leaseEpoch: f.value.actor.leaseEpoch, sendLimit: '65536' }, f.value.task.transferId));
  await f.value.pumping;
  f.peer.principal = () => null; f.controller.abort(Object.assign(new Error('closed'), { code: 'SOCKET_CLOSED' }));
  await f.coordinator.close();
  assert.equal((await f.read()).state, 'INTERRUPTED'); assert.equal((await f.read()).durableOffset, '0');
  assert.equal(f.credit.stats().activeTasks, 0); assert.equal(f.view.downloads.size, 0); assert.deepEqual(f.logs, []);
});

test('download confirm validates its proof and pause timeout has a fixed deadline despite duplicates', { timeout: 10_000 }, async t => {
  const f = await fixture(t, true), epoch = f.value.actor.leaseEpoch;
  await pause(f, { phase: 'request', leaseEpoch: epoch });
  for (const [offset, digest] of [['1', hash(Buffer.from('x'))], ['0', 'a'.repeat(64)]]) {
    await assert.rejects(pause(f, { phase: 'confirm', leaseEpoch: epoch, durableOffset: offset!, durablePrefixSha256: digest! }), { code: 'HASH_MISMATCH' });
  }
  await assert.rejects(pause(f, { phase: 'confirm', leaseEpoch: '2', durableOffset: '0', durablePrefixSha256: hash(Buffer.alloc(0)) }), { code: 'BAD_FRAME' });
  const value = f.value as DownloadRuntime & { pauseDeadline: number };
  value.pauseDeadline = performance.now() - 1;
  await pause(f, { phase: 'request', leaseEpoch: epoch });
  await f.coordinator.check(); await f.coordinator.close();
  assert.equal((await f.read()).state, 'INTERRUPTED'); assert.equal(f.credit.stats().activeTasks, 0);
});


test('download final checkpoint, suspend and descriptor failures cannot claim PAUSED or retain running credit', { timeout: 10_000 }, async t => {
  for (const failure of ['tasks.checkpoint', 'tasks.suspend', 'close']) {
    const f = await fixture(t, true), call = f.db.call.bind(f.db), epoch = f.value.actor.leaseEpoch;
    if (failure === 'close') {
      const file = f.value.file!, close = file.close.bind(file);
      file.close = async () => { await close(); throw Object.assign(new Error('uncertain close'), { code: 'EIO' }); };
    }
    f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
      if (command === failure) throw Object.assign(new Error('busy'), { code: 'DB_BUSY' }); return call(command, input);
    };
    try {
      if (failure === 'close') await assert.rejects(pause(f, { phase: 'request', leaseEpoch: epoch }), { code: 'STORAGE_CLOSE_UNCERTAIN' });
      else {
        await pause(f, { phase: 'request', leaseEpoch: epoch });
        await assert.rejects(pause(f, { phase: 'confirm', leaseEpoch: epoch, durableOffset: '0', durablePrefixSha256: hash(Buffer.alloc(0)) }), { code: 'DB_BUSY' });
      }
      assert.equal((await f.read()).state, 'PAUSING');
      assert.equal(f.credit.stats().activeTasks, 0); assert.equal(f.view.downloads.size, 0);
      if (failure === 'close') assert.throws(() => f.files.assertCloseSafe(), { code: 'STORAGE_CLOSE_UNCERTAIN' });
    } finally { f.db.call = call; }
  }
});


test('P1 download disconnect during preparation retains epoch zero without self-wait', { timeout: 10_000 }, async t => {
  const f = await fixture(t, true, true); await f.coordinator.close();
  assert.equal((await f.read()).state, 'INTERRUPTED'); assert.equal((await f.read()).leaseEpoch, '0');
  assert.equal(f.view.downloads.size, 0); assert.equal(f.credit.stats().activeTasks, 0); assert.deepEqual(f.logs, []);
});


class ControlledSocket extends Duplex {
  peer: ControlledSocket | null = null;
  held: (() => void) | null = null;
  block = false;
  entered = gate();
  constructor() { super({ writableHighWaterMark: 1 }); }
  override _read(): void {}
  override _write(chunk: Uint8Array, _encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
    const bytes = Buffer.from(chunk);
    const deliver = () => { this.peer?.push(bytes); callback(); };
    if (this.block) { this.held = deliver; this.entered.resolve(); } else deliver();
  }
  release(): void { this.block = false; const deliver = this.held; this.held = null; deliver?.(); }
}

test('real WireConnection serializes pending DATA before PAUSING and frees its sole handler for confirm', { timeout: 10_000 }, async t => {
  const f = await fixture(t, true), serverSocket = new ControlledSocket(), clientSocket = new ControlledSocket();
  serverSocket.peer = clientSocket; clientSocket.peer = serverSocket;
  const order: MessageType[] = [], handled = gate();
  const server = new WireConnection(serverSocket, 'server', { maxHandlers: 1,
    onRequest: async request => {
      const parsed = validateResumeRequest(request, 'client'); assert.equal(parsed.type, MessageType.PAUSE);
      if (parsed.type !== MessageType.PAUSE) throw new Error('Expected pause');
      const job = f.coordinator.pause(f.peer, request, parsed.metadata); handled.resolve(); await job;
    }, onEvent: request => f.coordinator.event(f.peer, request),
  });
  const client = new WireConnection(clientSocket, 'client', { onRequest: () => {}, onEvent: event => { order.push(event.header.type); } });
  f.peer.wire = server; serverSocket.block = true;
  try {
    await client.event(MessageType.WINDOW, { leaseEpoch: f.value.actor.leaseEpoch, sendLimit: f.value.task.size }, { transferId: bytes(f.value.task.transferId) });
    await serverSocket.entered.promise;
    const first = client.request(MessageType.PAUSE, { phase: 'request', leaseEpoch: f.value.actor.leaseEpoch }, {
      transferId: bytes(f.value.task.transferId), onResponse: response => { order.push(response.header.type); },
    });
    await handled.promise; assert.deepEqual(order, []);
    serverSocket.release(); const response = validateResumeResponse(await first, 'server');
    assert.equal(response.type, MessageType.PAUSE); assert.deepEqual(order, [MessageType.DATA, MessageType.PAUSE]);
    const confirm = await client.request(MessageType.PAUSE, { phase: 'confirm', leaseEpoch: f.value.actor.leaseEpoch,
      durableOffset: '65536', durablePrefixSha256: hash(f.content.subarray(0, 65536)) }, { transferId: bytes(f.value.task.transferId) });
    assert.equal(validateResumeResponse(confirm, 'server').type, MessageType.PAUSE); assert.equal((await f.read()).state, 'PAUSED');
    assert.equal(f.credit.stats().activeTasks, 0);
  } finally { serverSocket.release(); server.close(); client.close(); serverSocket.destroy(); clientSocket.destroy(); }
});

test('controlled download drain preserves receipt flow without waiting for the remote FINISH exchange', { timeout: 10_000 }, async t => {
  const f = await fixture(t, true); await f.start(); await acknowledgeEof(f); await f.finishEntered.promise;
  await f.coordinator.drain();
  assert.equal((await f.read()).state, 'AWAITING_RECEIPT'); assert.equal(f.finishResponses(), 0);
  assert.equal(f.credit.stats().activeTasks, 0); assert.equal(f.view.downloads.size, 0);
});

test('disconnect during final confirm checkpoint saves INTERRUPTED rather than claiming PAUSED', { timeout: 10_000 }, async t => {
  const f = await fixture(t, true), entered = gate(), release = gate(), call = f.db.call.bind(f.db), epoch = f.value.actor.leaseEpoch;
  await pause(f, { phase: 'request', leaseEpoch: epoch });
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    if (command === 'tasks.checkpoint') { entered.resolve(); await release.promise; } return call(command, input);
  };
  const confirming = pause(f, { phase: 'confirm', leaseEpoch: epoch, durableOffset: '0', durablePrefixSha256: hash(Buffer.alloc(0)) });
  const rejected = assert.rejects(confirming, { code: 'AUTH_REQUIRED' });
  try {
    await entered.promise; f.peer.principal = () => null; f.controller.abort(Object.assign(new Error('closed'), { code: 'SOCKET_CLOSED' }));
    release.resolve(); await rejected; await f.coordinator.close();
    assert.equal((await f.read()).state, 'INTERRUPTED'); assert.equal(f.credit.stats().activeTasks, 0);
  } finally { release.resolve(); await rejected; f.db.call = call; }
});

test('a failed previously accepted checkpoint cannot become a successful disconnect suspension', { timeout: 10_000 }, async t => {
  const f = await fixture(t, true), entered = gate(), release = gate(), call = f.db.call.bind(f.db), epoch = f.value.actor.leaseEpoch;
  await f.coordinator.event(f.peer, frame(MessageType.WINDOW, { leaseEpoch: epoch, sendLimit: '65536' }, f.value.task.transferId)); await f.value.pumping;
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    if (command === 'tasks.checkpoint') { entered.resolve(); await release.promise; throw Object.assign(new Error('busy'), { code: 'DB_BUSY' }); }
    return call(command, input);
  };
  const event = frame(MessageType.CHECKPOINT, { leaseEpoch: epoch, durablePrefixSha256: hash(f.content.subarray(0, 65536)) }, f.value.task.transferId);
  const checkpoint = f.coordinator.event(f.peer, { ...event, header: { ...event.header, offset: 65536n } });
  try {
    await entered.promise; f.controller.abort(Object.assign(new Error('closed'), { code: 'SOCKET_CLOSED' })); release.resolve();
    await checkpoint; await f.coordinator.close();
    assert.equal((await f.read()).state, 'TRANSFERRING'); assert.equal((await f.read()).durableOffset, '0');
    assert.equal(f.credit.stats().activeTasks, 0);
  } finally { release.resolve(); await checkpoint; f.db.call = call; }
});

test('terminal cancellation, revocation and expiry win while download waits for confirm', { timeout: 10_000 }, async t => {
  for (const action of ['cancel', 'revoke', 'expire']) {
    const f = await fixture(t, true), epoch = f.value.actor.leaseEpoch;
    await pause(f, { phase: 'request', leaseEpoch: epoch });
    if (action === 'cancel') {
      const task = await f.db.call('tasks.cancel', f.value.actor); await f.coordinator.cancel(f.peer, task);
    } else if (action === 'revoke') {
      await f.db.call('acl.replace', { userId: f.value.actor.userId, rules: [] }); await f.coordinator.check();
    } else {
      const task = await f.db.call('tasks.terminate', { transferId: f.value.task.transferId, connectionId: f.value.actor.connectionId,
        leaseEpoch: epoch, state: 'EXPIRED', error: { ok: false, code: 'TASK_EXPIRED', message: 'Expired', retryable: false } });
      f.coordinator.expire(task);
    }
    await f.value.retiring;
    assert.equal((await f.read()).state, action === 'cancel' ? 'CANCELLED' : action === 'revoke' ? 'FAILED' : 'EXPIRED');
    assert.equal(f.credit.stats().activeTasks, 0, action); assert.equal(f.view.downloads.size, 0, action);
  }
});

test('concurrent confirms cannot reuse another proof and detached retries remain hash-bound', { timeout: 10_000 }, async t => {
  const f = await fixture(t, true), epoch = f.value.actor.leaseEpoch, entered = gate(), release = gate(), call = f.db.call.bind(f.db);
  await f.coordinator.event(f.peer, frame(MessageType.WINDOW, { leaseEpoch: epoch, sendLimit: '65536' }, f.value.task.transferId)); await f.value.pumping;
  await pause(f, { phase: 'request', leaseEpoch: epoch });
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    if (command === 'tasks.checkpoint') { entered.resolve(); await release.promise; } return call(command, input);
  };
  const first = pause(f, { phase: 'confirm', leaseEpoch: epoch, durableOffset: '0', durablePrefixSha256: hash(Buffer.alloc(0)) });
  try {
    await entered.promise;
    const second = pause(f, { phase: 'confirm', leaseEpoch: epoch, durableOffset: '65536', durablePrefixSha256: hash(f.content.subarray(0, 65536)) });
    const rejected = assert.rejects(second, { code: 'BAD_STATE' });
    release.resolve(); await Promise.all([first, rejected]);
    const snapshot = await f.read(); assert.equal(snapshot.state, 'PAUSED'); assert.equal(snapshot.durableOffset, '0');
    await assert.rejects(pause(f, { phase: 'confirm', leaseEpoch: epoch, durableOffset: '65536', durablePrefixSha256: hash(f.content.subarray(0, 65536)) }), { code: 'HASH_MISMATCH' });
    await pause(f, { phase: 'confirm', leaseEpoch: epoch, durableOffset: '0', durablePrefixSha256: hash(Buffer.alloc(0)) });
    assert.deepEqual(await f.read(), snapshot);
  } finally { release.resolve(); await first; f.db.call = call; }
});

test('final confirm checkpoint failure remains uncertain when transport closes concurrently', { timeout: 10_000 }, async t => {
  const f = await fixture(t, true), epoch = f.value.actor.leaseEpoch, entered = gate(), release = gate(), call = f.db.call.bind(f.db);
  await pause(f, { phase: 'request', leaseEpoch: epoch });
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    if (command === 'tasks.checkpoint') { entered.resolve(); await release.promise; throw Object.assign(new Error('busy'), { code: 'DB_BUSY' }); }
    return call(command, input);
  };
  const confirming = pause(f, { phase: 'confirm', leaseEpoch: epoch, durableOffset: '0', durablePrefixSha256: hash(Buffer.alloc(0)) });
  const rejected = assert.rejects(confirming, { code: 'DB_BUSY' });
  try {
    await entered.promise; f.controller.abort(Object.assign(new Error('closed'), { code: 'SOCKET_CLOSED' }));
    release.resolve(); await rejected; await f.coordinator.close();
    assert.equal((await f.read()).state, 'PAUSING'); assert.equal(f.credit.stats().activeTasks, 0);
  } finally { release.resolve(); await rejected; f.db.call = call; }
});
