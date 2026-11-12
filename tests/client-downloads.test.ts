import assert from 'node:assert/strict';
import { createHash, randomUUID, X509Certificate } from 'node:crypto';
import { access, mkdir, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { Duplex } from 'node:stream';
import { after, afterEach, before, test } from 'node:test';
import { createServer } from 'node:tls';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { TransferClient, type DownloadHandle, type TransferClientOptions } from '../packages/client/src/transfers.js';
import { SessionClient, type AuthenticatedTransferChannel, type TransferSession } from '../packages/client/src/session.js';
import { EMPTY_SHA256, G1_DEFAULT_LIMITS, G1_HEARTBEAT, MessageType, createErrorMetadata, createSuccessMetadata, validateG2Event, validateG2Request,
  validateG2Response, type DownloadTaskSnapshot, type Frame, type TransferFile } from '../packages/protocol/src/index.js';
import { type DownloadBinding, type DownloadSelection, LocalDownload, LocalFileError, SourceFile } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { WireConnection } from '../packages/transport/src/connection.js';
import { createClientTrust, createServerTlsOptions } from '../packages/security/src/index.js';
import { createTlsFixture } from './helpers/tls-fixture.js';

let root: string, hashPool: HashPool, serial = 0;
const fixtures = new Set<Fixture>();
const digest = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
const idBytes = (id: string): Uint8Array => Buffer.from(id.replaceAll('-', ''), 'hex');
const profileId = randomUUID(), userId = randomUUID(), serverIdentity = 'a'.repeat(64);
before(async () => {
  await mkdir('.runtime', { recursive: true, mode: 0o700 }); root = await mkdtemp(resolve('.runtime/client-download-test-'));
  const worker = join(root, 'hash-worker.js');
  await build({ entryPoints: ['packages/storage/src/hash-worker.ts'], outfile: worker, bundle: true, platform: 'node', format: 'esm', target: 'node24' });
  hashPool = new HashPool({ workerUrl: pathToFileURL(worker) });
});
afterEach(async () => {
  for (const fixture of fixtures) fixture.disconnect();
  await Promise.all([...fixtures].map(fixture => fixture.client.close())); fixtures.clear();
});
after(async () => { await hashPool.close(); await rm(root, { recursive: true, force: true }); });
class Socket extends Duplex {
  peer!: Socket;
  callbackDelay = 0;
  constructor() { super({ writableHighWaterMark: 1, allowHalfOpen: true }); }
  override _read(): void { /* peer feeds bytes */ }
  override _write(chunk: Uint8Array, _encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
    if (!this.peer.destroyed) this.peer.push(Uint8Array.from(chunk));
    if (this.callbackDelay) setTimeout(callback, this.callbackDelay); else callback();
  }
  override _destroy(_error: Error | null, callback: (error?: Error | null) => void): void {
    if (!this.peer.destroyed) this.peer.push(null); callback();
  }
}
interface FixtureOptions {
  autoSend?: boolean; autoFinish?: boolean; receiptFails?: boolean; dropReceiptReply?: boolean;
  wrongFinish?: boolean; corruptData?: boolean; beforeCredit?: boolean; preparing?: boolean;
  file?: TransferFile; task?: DownloadTaskSnapshot; userId?: string; serverIdentity?: string; client?: TransferClientOptions;
  holdBegin?: boolean; holdStatus?: boolean; maxPayloadBytes?: number; requestTimeoutMs?: number;
}
class Fixture implements TransferSession {
  readonly connectionId = randomUUID(); readonly userId: string;
  readonly socket = new Socket(); readonly peer = new Socket();
  readonly wire: WireConnection; readonly server: WireConnection; readonly client: TransferClient;
  readonly file: TransferFile; task: DownloadTaskSnapshot | null;
  readonly requests: number[] = []; readonly windows: number[] = []; readonly checkpoints: number[] = [];
  handler: ((frame: Frame) => void | Promise<void>) | null = null;
  requestHandler: ((frame: Frame) => void | Promise<void>) | null = null;
  sent = 0; limit = 0; pumping = false; initialWindow = false; finishStarted = false;
  finishState: string | null = null; sentFrames = 0;
  constructor(readonly content: Buffer, readonly options: FixtureOptions = {}) {
    this.userId = options.userId ?? userId; this.socket.peer = this.peer; this.peer.peer = this.socket;
    this.file = options.file ?? { fileId: randomUUID(), dirId: randomUUID(), objectId: randomUUID(), version: '1',
      name: 'remote.bin', size: String(content.length), sha256: digest(content), committedAtMs: 1 };
    this.task = options.task ? structuredClone(options.task) : null;
    this.wire = new WireConnection(this.socket, 'client', { requestTimeoutMs: options.requestTimeoutMs ?? 300,
      onRequest: frame => { if (!this.requestHandler) throw new Error('No request owner'); return this.requestHandler(frame); },
      onEvent: frame => { if (!this.handler) throw new Error('No event owner'); return this.handler(frame); } });
    this.server = new WireConnection(this.peer, 'server', { requestTimeoutMs: options.requestTimeoutMs ?? 1000,
      onRequest: (frame, wire) => this.request(frame, wire), onEvent: frame => this.event(frame) });
    this.client = new TransferClient(this, options.client); fixtures.add(this);
  }
  acquireTransferChannel(): AuthenticatedTransferChannel {
    return { connectionId: this.connectionId, userId: this.userId, serverIdentity: this.options.serverIdentity ?? serverIdentity, signal: this.wire.signal,
      ...(this.options.maxPayloadBytes === undefined ? {} : { maxPayloadBytes: this.options.maxPayloadBytes }),
      request: (type, metadata, options) => this.wire.request(type, metadata, options),
      event: (type, metadata, options) => this.wire.event(type, metadata, options),
      respond: (frame, metadata, error) => this.wire.respond(frame, metadata, error ? { type: MessageType.ERROR } : {}),
      close: code => this.wire.close(code) };
  }
  attachTransferHandler(handler: (frame: Frame) => void | Promise<void>, onRequest?: (frame: Frame) => void | Promise<void>): () => void {
    assert.equal(this.handler, null); this.handler = handler; this.requestHandler = onRequest ?? null;
    return () => { this.handler = null; this.requestHandler = null; };
  }
  disconnect(): void { this.wire.close('TEST_CLOSE'); this.server.close('TEST_CLOSE'); }
  update(values: Partial<DownloadTaskSnapshot>): void {
    assert(this.task); Object.assign(this.task, values, { taskRevision: String(BigInt(this.task.taskRevision) + 1n), updatedAtMs: this.task.updatedAtMs + 1 });
  }
  async notify(): Promise<void> { assert(this.task); await this.server.event(MessageType.TASK_EVENT, { task: this.task }, { transferId: idBytes(this.task.transferId) }); }
  private async request(frame: Frame, wire: WireConnection): Promise<void> {
    const request = validateG2Request(frame, 'client'); this.requests.push(request.type);
    if (request.type === MessageType.DOWNLOAD_BEGIN) {
      if (this.options.holdBegin) return;
      if (!this.task) this.task = { direction: 'download', transferId: randomUUID(), clientOperationId: request.metadata.clientOperationId,
        state: this.options.preparing ? 'PREPARING' : 'TRANSFERRING', taskRevision: '1', name: this.file.name, size: this.file.size,
        sha256: this.file.sha256, durableOffset: '0', durablePrefixSha256: EMPTY_SHA256, leaseEpoch: this.options.preparing ? '0' : '1',
        createdAtMs: 1, updatedAtMs: 1, expiresAtMs: null, error: null, file: this.file };
      const leased = this.task.state === 'READY' || this.task.state === 'TRANSFERRING';
      await wire.respond(frame, { ...createSuccessMetadata(), task: this.task, lease: leased
        ? { leaseEpoch: this.task.leaseEpoch, connectionId: this.connectionId, startOffset: '0' } : null }, { transferId: idBytes(this.task.transferId) });
      if (this.options.beforeCredit) await wire.event(MessageType.DATA, { leaseEpoch: '1' }, { transferId: idBytes(this.task.transferId), payload: Buffer.from('x') });
      return;
    }
    assert(this.task);
    if (request.type === MessageType.TASK_STATUS) {
      if (!this.options.holdStatus) await wire.respond(frame, { ...createSuccessMetadata(), task: this.task });
    }
    else if (request.type === MessageType.CANCEL) {
      if (this.task.state !== 'COMPLETED') this.update({ state: 'CANCELLED' });
      await wire.respond(frame, { ...createSuccessMetadata(), task: this.task });
    } else if (request.type === MessageType.RECEIPT) {
      if (this.options.receiptFails) {
        await wire.respond(frame, createErrorMetadata({ code: 'TEMPORARY_FAILURE', message: 'retry', retryable: true }), { type: MessageType.ERROR }); return;
      }
      assert.equal(request.metadata.objectId, this.file.objectId); assert.equal(request.metadata.sha256, this.file.sha256);
      if (this.task.state !== 'COMPLETED') this.update({ state: 'COMPLETED', durableOffset: this.file.size, durablePrefixSha256: this.file.sha256 });
      if (!this.options.dropReceiptReply) await wire.respond(frame, { ...createSuccessMetadata(), task: this.task });
    } else assert.fail('Unexpected fixture request');
  }
  private event(frame: Frame): void {
    const message = validateG2Event(frame, 'client'); assert(this.task);
    if (message.type === MessageType.WINDOW) {
      const limit = Number(message.metadata.sendLimit);
      assert(limit >= this.limit && limit <= Math.min(this.content.length, Number(this.task.durableOffset) + 1024 * 1024));
      this.limit = limit; this.initialWindow = true; this.windows.push(limit);
      if (this.options.autoSend !== false) void this.pump().catch(() => undefined);
    } else if (message.type === MessageType.CHECKPOINT) {
      const offset = Number(message.header.offset); assert(offset <= this.sent && offset >= Number(this.task.durableOffset));
      if (!this.options.corruptData) assert.equal(message.metadata.durablePrefixSha256, digest(this.content.subarray(0, offset)));
      this.checkpoints.push(offset);
      if (offset > Number(this.task.durableOffset)) this.update({ durableOffset: String(offset), durablePrefixSha256: message.metadata.durablePrefixSha256 });
    } else assert.fail('Unexpected client event');
  }
  async pump(): Promise<void> {
    if (this.pumping || !this.task || !this.initialWindow) return; this.pumping = true;
    try {
      while (this.sent < this.content.length && this.task.state !== 'CANCELLED') {
        const length = Math.min(this.options.maxPayloadBytes ?? 65536, this.content.length - this.sent); if (this.sent + length > this.limit) return;
        const offset = this.sent, payload = Buffer.from(this.content.subarray(offset, offset + length));
        if (this.options.corruptData && offset === 0) payload[0] = payload[0]! ^ 0xff;
        this.sent += length; this.sentFrames++;
        await this.server.event(MessageType.DATA, { leaseEpoch: this.task.leaseEpoch }, { transferId: idBytes(this.task.transferId), offset: BigInt(offset), payload });
      }
      if (this.options.autoFinish !== false && !this.finishStarted && this.sent === this.content.length) await this.finish();
    } finally {
      this.pumping = false;
      if (this.sent < this.content.length && this.sent + Math.min(this.options.maxPayloadBytes ?? 65536, this.content.length - this.sent) <= this.limit
        && this.task.state !== 'CANCELLED' && !this.server.signal.aborted) void this.pump().catch(() => undefined);
    }
  }
  async finish(): Promise<void> {
    assert(this.task); this.finishStarted = true; this.update({ state: 'AWAITING_RECEIPT' });
    const frame = await this.server.request(MessageType.FINISH, { leaseEpoch: this.task.leaseEpoch, objectId: this.file.objectId,
      version: this.options.wrongFinish ? '2' : this.file.version, size: this.file.size, sha256: this.file.sha256 }, { transferId: idBytes(this.task.transferId) });
    const response = validateG2Response(frame, 'client');
    assert.equal(response.type, MessageType.FINISH);
    if (response.type === MessageType.FINISH && 'state' in response.metadata) this.finishState = response.metadata.state;
  }
}
async function selection(): Promise<DownloadSelection> {
  const directory = join(root, `target-${++serial}`); await mkdir(directory, { mode: 0o700 });
  const parent = await stat(directory, { bigint: true });
  return { destinationPath: join(directory, 'saved.bin'), parentIdentity: { dev: String(parent.dev), ino: String(parent.ino) } };
}
function download(fixture: Fixture, target: DownloadSelection, pool: Pick<HashPool, 'hash'> = hashPool): DownloadHandle {
  return fixture.client.download(fixture.file, target, { hashPool: pool, profileId, serverIdentity });
}
function binding(fixture: Fixture): DownloadBinding {
  assert(fixture.task); return { profileId, serverIdentity, userId: fixture.userId, transferId: fixture.task.transferId,
    clientOperationId: fixture.task.clientOperationId, objectId: fixture.file.objectId, version: fixture.file.version,
    size: Number(fixture.file.size), sha256: fixture.file.sha256 };
}
async function until(condition: () => boolean, timeoutMs = 3000): Promise<void> {
  const deadline = performance.now() + timeoutMs;
  while (!condition()) { if (performance.now() >= deadline) assert.fail('fixture condition timed out'); await delay(2); }
}

test('empty and multi-window binary downloads publish exact bytes and confirm a durable receipt', async () => {
  for (const size of [0, 2 * 1024 * 1024 + 73]) {
    const bytes = Buffer.alloc(size); for (let index = 0; index < size; index++) bytes[index] = index % 251;
    // Normal multi-window transfer uses the production control deadline; the
    // dedicated timeout test below retains a short, deterministic deadline.
    const fixture = new Fixture(bytes, { requestTimeoutMs: 10_000 }), target = await selection(); fixture.peer.callbackDelay = 1;
    const handle = download(fixture, target), result = await handle.done;
    assert.equal(result.receiptAcknowledged, true); assert.equal(result.task.state, 'COMPLETED');
    assert.equal(handle.snapshot().phase, 'COMPLETED'); assert.equal(handle.snapshot().durableOffset, size);
    assert.deepEqual(await readFile(target.destinationPath), bytes);
    const manifest = JSON.parse(await readFile(join(target.destinationPath, '..', `.sft-${result.task.transferId}`, 'state.json'), 'utf8')) as { receiptAcknowledged: boolean };
    assert.equal(manifest.receiptAcknowledged, true); assert.equal(fixture.finishState, 'VERIFYING');
    assert.equal(fixture.windows[0], Math.min(size, 1024 * 1024)); assert.equal(fixture.sentFrames, Math.ceil(size / 65536));
    assert.deepEqual(fixture.client.stats(), { active: 0, queued: 0, routes: 0, prefixDigests: 0, closed: false });
  }
});

test('negotiated 4 KiB burst downloads backpressure slow local writes across multiple windows', { timeout: 10_000 }, async t => {
  const originalWrite = LocalDownload.prototype.write; let writing = 0, peakWrites = 0;
  t.mock.method(LocalDownload.prototype, 'write', async function (this: LocalDownload, offset: number, bytes: Uint8Array) {
    writing++; peakWrites = Math.max(peakWrites, writing);
    try { await delay(3); return await originalWrite.call(this, offset, bytes); }
    finally { writing--; }
  });
  const bytes = Buffer.alloc(1024 * 1024 + 17); for (let index = 0; index < bytes.length; index++) bytes[index] = index % 251;
  // Match the production control deadline while deliberately slowing disk work.
  const fixture = new Fixture(bytes, { maxPayloadBytes: 4096, requestTimeoutMs: 10_000 }), target = await selection();
  const handle = download(fixture, target), result = await handle.done;
  assert.equal(result.receiptAcknowledged, true); assert.equal(result.task.state, 'COMPLETED');
  assert.equal(fixture.sentFrames, 257); assert.equal(peakWrites, 1);
  assert.deepEqual(await readFile(target.destinationPath), bytes);
  assert.equal(handle.snapshot().durableOffset, bytes.length); assert.equal(fixture.wire.stats().closed, false);
  assert.equal(fixture.client.stats().active, 0);
});

test('status timeout fences cleanup from in-flight DATA and retains the original failure code', { timeout: 10_000 }, async t => {
  const fixture = new Fixture(Buffer.alloc(128 * 1024, 0x3a), { autoSend: false, autoFinish: false, holdStatus: true, requestTimeoutMs: 100 });
  const target = await selection(), originalCancel = LocalDownload.prototype.cancel, originalWrite = LocalDownload.prototype.write;
  let entered!: () => void, release!: () => void, writes = 0;
  const ready = new Promise<void>(resolve => { entered = resolve; }), gate = new Promise<void>(resolve => { release = resolve; });
  t.after(() => release());
  t.mock.method(LocalDownload.prototype, 'cancel', async function (this: LocalDownload) {
    const cancellation = originalCancel.call(this); entered(); await gate; return cancellation;
  });
  t.mock.method(LocalDownload.prototype, 'write', function (this: LocalDownload, offset: number, bytes: Uint8Array) {
    writes++; return originalWrite.call(this, offset, bytes);
  });
  const handle = download(fixture, target);
  try {
    await ready;
    assert(fixture.requests.includes(MessageType.TASK_STATUS));
    await fixture.pump(); await until(() => handle.snapshot().receivedBytes === fixture.content.length);
    release(); await assert.rejects(handle.done, { code: 'REQUEST_TIMEOUT' });
    assert.equal(writes, 0); assert.equal(handle.snapshot().phase, 'FAILED');
    assert.equal(fixture.task?.state, 'CANCELLED'); assert.equal(fixture.wire.signal.aborted, false);
    assert.equal(fixture.checkpoints.length, 0); assert.equal(fixture.windows.length, 1);
    assert.deepEqual(fixture.client.stats(), { active: 0, queued: 0, routes: 0, prefixDigests: 0, closed: false });
    await assert.rejects(access(target.destinationPath));
  } finally { release(); }
});

for (const reason of ['cancel', 'write-failure'] as const) {
  test(`negotiated small-frame queued writes drain on ${reason} without publishing or leaking handlers`, { timeout: 10_000 }, async t => {
    const originalWrite = LocalDownload.prototype.write; let writes = 0, started = 0, release!: () => void;
    const gate = new Promise<void>(resolve => { release = resolve; }); t.after(() => release());
    t.mock.method(LocalDownload.prototype, 'write', async function (this: LocalDownload, offset: number, bytes: Uint8Array) {
      writes++; started++;
      try {
        if (offset === 0) { await gate; if (reason === 'write-failure') throw new LocalFileError('DISK_FULL'); }
        return await originalWrite.call(this, offset, bytes);
      } finally { writes--; }
    });
    const fixture = new Fixture(Buffer.alloc(1024 * 1024 + 17, 0x5a), { maxPayloadBytes: 4096, requestTimeoutMs: 10_000 });
    const target = await selection(), handle = download(fixture, target);
    await until(() => handle.snapshot().receivedBytes >= 17 * 4096);
    assert.equal(started, 1, 'Only the first disk write is submitted while later frames wait');
    const cancelled = reason === 'cancel' ? handle.cancel() : null;
    release(); await assert.rejects(handle.done, { code: reason === 'cancel' ? 'TRANSFER_CANCELLED' : 'DISK_FULL' });
    if (cancelled) assert.equal((await cancelled).phase, 'CANCELLED');
    await until(() => fixture.wire.stats().activeHandlers === 0 && fixture.wire.stats().queuedHandlers === 0);
    assert.equal(writes, 0); assert.equal(fixture.client.stats().active, 0); assert.equal(fixture.client.stats().routes, 0);
    assert.equal(fixture.wire.stats().closed, false); await assert.rejects(access(target.destinationPath));
  });
}

test('slow full-file hashing does not delay the FINISH response or claim local success', async () => {
  const fixture = new Fixture(Buffer.alloc(200, 0x7b)), target = await selection();
  let entered = false, release!: () => void; const gate = new Promise<void>(resolve => { release = resolve; });
  const pool: Pick<HashPool, 'hash'> = { hash: async (...args) => { entered = true; await gate; return hashPool.hash(...args); } };
  const handle = download(fixture, target, pool); await until(() => entered && fixture.finishState === 'VERIFYING');
  assert.equal(handle.snapshot().localCommitted, false); await assert.rejects(access(target.destinationPath));
  release(); assert.equal((await handle.done).receiptAcknowledged, true);
});

test('PREPARING requires a fresh explicit BEGIN lease before local credit', async () => {
  const fixture = new Fixture(Buffer.from('prepared'), { preparing: true }), target = await selection();
  const handle = download(fixture, target); await until(() => handle.snapshot().task?.state === 'PREPARING');
  assert.equal(fixture.windows.length, 0); fixture.update({ state: 'TRANSFERRING', leaseEpoch: '1' }); await fixture.notify();
  await handle.done; assert.equal(fixture.requests.filter(type => type === MessageType.DOWNLOAD_BEGIN).length, 2);
});

test('DATA before advertised credit and FINISH with another version fail the owning connection', async () => {
  for (const options of [{ beforeCredit: true }, { wrongFinish: true }]) {
    const fixture = new Fixture(Buffer.from('data'), options), target = await selection();
    const handle = download(fixture, target); await assert.rejects(handle.done); assert.equal(fixture.wire.stats().closed, true);
    await assert.rejects(access(target.destinationPath)); assert.equal(fixture.client.stats().active, 0);
  }
});

test('whole-file mismatch never publishes the selected destination', async () => {
  const fixture = new Fixture(Buffer.alloc(100, 0x1f), { corruptData: true }), target = await selection();
  const handle = download(fixture, target); await assert.rejects(handle.done, { code: 'LOCAL_HASH_MISMATCH' });
  assert.equal(handle.snapshot().phase, 'FAILED'); await assert.rejects(access(target.destinationPath));
  assert(fixture.requests.includes(MessageType.CANCEL));
});

test('a pre-existing destination is preserved and remote task cancellation is confirmed', async () => {
  const fixture = new Fixture(Buffer.from('new')), target = await selection(); await writeFile(target.destinationPath, 'existing');
  const handle = download(fixture, target); await assert.rejects(handle.done, { code: 'LOCAL_CONFLICT' });
  assert.equal(await readFile(target.destinationPath, 'utf8'), 'existing'); assert.equal(fixture.task?.state, 'CANCELLED');
});

test('receipt failure is a saved local result and recovers without BEGIN or DATA replay', async () => {
  const bytes = Buffer.from('saved once'); const fixture = new Fixture(bytes, { receiptFails: true }), target = await selection();
  const handle = download(fixture, target), result = await handle.done;
  assert.equal(result.receiptAcknowledged, false); assert.equal(handle.snapshot().phase, 'LOCAL_COMMITTED');
  assert.deepEqual(await readFile(target.destinationPath), bytes);
  const recovered = new Fixture(bytes, { file: fixture.file, task: fixture.task! });
  const recovery = recovered.client.recoverDownloadReceipt(target, binding(fixture), { hashPool, profileId, serverIdentity });
  const confirmed = await recovery.done;
  assert.equal(confirmed.receiptAcknowledged, true); assert.equal(confirmed.receipt.receiptId, result.receipt.receiptId);
  assert.deepEqual(recovered.requests, [MessageType.TASK_STATUS, MessageType.RECEIPT]); assert.equal(recovered.sentFrames, 0);
});

test('lost receipt reply recovers the same receipt from a server already COMPLETED', async () => {
  const fixture = new Fixture(Buffer.from('reply lost'), { dropReceiptReply: true }), target = await selection();
  const result = await download(fixture, target).done; assert.equal(result.receiptAcknowledged, false); assert.equal(fixture.task?.state, 'COMPLETED');
  const recovered = new Fixture(fixture.content, { file: fixture.file, task: fixture.task! });
  const confirmed = await recovered.client.recoverDownloadReceipt(target, binding(fixture), { hashPool, profileId, serverIdentity }).done;
  assert.equal(confirmed.receipt.receiptId, result.receipt.receiptId); assert.equal(confirmed.receiptAcknowledged, true);
});

test('disconnect after FINISH preserves an in-progress local publication and pending receipt', async () => {
  const fixture = new Fixture(Buffer.from('offline publication')), target = await selection();
  let entered = false, release!: () => void; const gate = new Promise<void>(resolve => { release = resolve; });
  const pool: Pick<HashPool, 'hash'> = { hash: async (...args) => { entered = true; await gate; return hashPool.hash(...args); } };
  const handle = download(fixture, target, pool); await until(() => entered && fixture.finishState === 'VERIFYING');
  fixture.disconnect(); release(); const result = await handle.done;
  assert.equal(result.receiptAcknowledged, false); assert.equal(handle.snapshot().phase, 'LOCAL_COMMITTED');
  assert.deepEqual(await readFile(target.destinationPath), fixture.content);
});

test('data-stage cancellation and disconnect remove partial data and never publish a destination', async () => {
  for (const disconnect of [false, true]) {
    const fixture = new Fixture(Buffer.alloc(128), { autoSend: false }), target = await selection();
    const handle = download(fixture, target); await until(() => fixture.windows.length === 1);
    if (disconnect) { fixture.disconnect(); await assert.rejects(handle.done, { code: 'CONNECTION_CLOSED' }); }
    else { assert.equal((await handle.cancel()).phase, 'CANCELLED'); await assert.rejects(handle.done, { code: 'TRANSFER_CANCELLED' }); }
    await assert.rejects(access(target.destinationPath)); assert.equal(fixture.client.stats().active, 0);
  }
});

test('publication wins a later cancel and the committed destination is never unlinked', async () => {
  const fixture = new Fixture(Buffer.from('commit wins')), target = await selection();
  let entered = false, release!: () => void; const gate = new Promise<void>(resolve => { release = resolve; });
  const pool: Pick<HashPool, 'hash'> = { hash: async (...args) => { entered = true; await gate; return hashPool.hash(...args); } };
  const handle = download(fixture, target, pool); await until(() => entered); const cancel = handle.cancel(); release();
  assert.equal((await cancel).phase, 'COMPLETED'); assert.equal((await handle.done).receiptAcknowledged, true);
  assert.deepEqual(await readFile(target.destinationPath), fixture.content); assert.equal(fixture.requests.includes(MessageType.CANCEL), false);
});

test('receipt recovery rejects a changed local file and mismatching account/server scopes', async () => {
  const fixture = new Fixture(Buffer.from('original'), { receiptFails: true }), target = await selection();
  await download(fixture, target).done; const saved = binding(fixture);
  const other = new Fixture(fixture.content, { file: fixture.file, task: fixture.task!, userId: randomUUID() });
  assert.throws(() => other.client.recoverDownloadReceipt(target, saved, { hashPool, profileId, serverIdentity }), { code: 'DOWNLOAD_SCOPE' });
  assert.throws(() => fixture.client.recoverDownloadReceipt(target, saved, { hashPool, profileId: randomUUID(), serverIdentity }), { code: 'DOWNLOAD_BAD_INPUT' });
  assert.throws(() => fixture.client.recoverDownloadReceipt(target, saved, { hashPool, profileId, serverIdentity: 'b'.repeat(64) }), { code: 'DOWNLOAD_BAD_INPUT' });
  const rotated = new Fixture(fixture.content, { file: fixture.file, task: fixture.task!, serverIdentity: 'b'.repeat(64) });
  assert.throws(() => rotated.client.recoverDownloadReceipt(target, saved, { hashPool, profileId, serverIdentity }), { code: 'DOWNLOAD_SCOPE' });
  assert.throws(() => download(rotated, target), { code: 'DOWNLOAD_SCOPE' });
  await writeFile(target.destinationPath, 'modified');
  const recovered = new Fixture(fixture.content, { file: fixture.file, task: fixture.task! });
  await assert.rejects(recovered.client.recoverDownloadReceipt(target, saved, { hashPool, profileId, serverIdentity }).done);
  assert.equal(recovered.requests.includes(MessageType.RECEIPT), false); assert.equal(await readFile(target.destinationPath, 'utf8'), 'modified');
});

test('upload and download admissions share the four-active twenty-queued limit', async () => {
  const fixture = new Fixture(Buffer.from('bounded'), { autoSend: false, holdBegin: true }); const handles: DownloadHandle[] = [];
  const target = await selection();
  for (let index = 0; index < 24; index++) handles.push(download(fixture, { ...target, destinationPath: join(target.destinationPath, '..', `file-${index}`) }));
  assert.deepEqual([fixture.client.stats().active, fixture.client.stats().queued], [4, 20]);
  const sourcePath = join(root, `source-${++serial}`); await writeFile(sourcePath, 'source'); const info = await stat(sourcePath, { bigint: true });
  const source = await SourceFile.open(sourcePath, { dev: String(info.dev), ino: String(info.ino) });
  assert.throws(() => fixture.client.upload(source, fixture.file.dirId, 'upload.bin', { hashPool }), { code: 'TRANSFER_QUEUE_FULL' });
  await source.verifyUnchanged(); await source.close();
  assert.equal((await handles[23]!.cancel()).phase, 'CANCELLED'); assert.equal(fixture.client.stats().queued, 19);
  fixture.disconnect(); await Promise.all(handles.map(handle => handle.done.catch(() => undefined)));
  assert.equal(fixture.client.stats().active, 0); assert.equal(fixture.client.stats().queued, 0);
});

test('short nonfinal DATA and forged durable task progress close the connection before publication', async () => {
  for (const mode of ['short-data', 'durable', 'binding']) {
    const fixture = new Fixture(Buffer.alloc(128 * 1024), { autoSend: false }), target = await selection();
    const handle = download(fixture, target); await until(() => fixture.windows.length === 1);
    if (mode === 'short-data') await fixture.server.event(MessageType.DATA, { leaseEpoch: '1' },
      { transferId: idBytes(fixture.task!.transferId), payload: Buffer.alloc(1) });
    else {
      if (mode === 'durable') fixture.update({ durableOffset: fixture.file.size, durablePrefixSha256: fixture.file.sha256 });
      else fixture.update({ file: { ...fixture.file, version: '2' } });
      await fixture.notify();
    }
    await assert.rejects(handle.done); assert.equal(fixture.wire.signal.aborted, true);
    await assert.rejects(access(target.destinationPath));
  }
});

test('local verification timeout is bounded and leaves no published destination', async () => {
  const fixture = new Fixture(Buffer.from('verification deadline'), { client: { finalTimeoutMs: 10 } }), target = await selection();
  let readerClosed = false;
  const pool: Pick<HashPool, 'hash'> = { hash: async (reader, _request, options) => {
    try {
      await new Promise<void>(resolve => options?.signal?.addEventListener('abort', () => resolve(), { once: true }));
      throw Object.assign(new Error('aborted'), { code: 'HASH_ABORTED' });
    } finally { await reader.close(); readerClosed = true; }
  } };
  await assert.rejects(download(fixture, target, pool).done, { code: 'DOWNLOAD_FINAL_TIMEOUT' });
  assert.equal(readerClosed, true); await assert.rejects(access(target.destinationPath));
  assert.equal(fixture.task?.state, 'CANCELLED');
});

test('durable recovery registration precedes workspace creation and all receive credit', async () => {
  const fixture = new Fixture(Buffer.from('registered first')), target = await selection();
  let registered: DownloadBinding | null = null, release!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  const handle = fixture.client.download(fixture.file, target, { hashPool, profileId, serverIdentity,
    onBinding: async value => { registered = value; await gate; } });
  await until(() => registered !== null);
  assert.deepEqual(registered, binding(fixture)); assert.equal(fixture.windows.length, 0);
  await assert.rejects(access(join(target.destinationPath, '..', `.sft-${fixture.task!.transferId}`)));
  release(); assert.equal((await handle.done).receiptAcknowledged, true);

  const failed = new Fixture(Buffer.from('index failed')), failedTarget = await selection();
  const rejected = failed.client.download(failed.file, failedTarget, { hashPool, profileId, serverIdentity,
    onBinding: async () => { throw Object.assign(new Error('index unavailable'), { code: 'RECOVERY_INDEX_FAILED' }); } });
  await assert.rejects(rejected.done, { code: 'RECOVERY_INDEX_FAILED' }); assert.equal(failed.windows.length, 0);
  assert.equal(failed.task?.state, 'CANCELLED'); await assert.rejects(access(failedTarget.destinationPath));
});

test('verified TLS leaf rotation changes the trusted session identity and fences old channels', { timeout: 10000 }, async context => {
  const first = await createTlsFixture(), second = await createTlsFixture();
  const session = new SessionClient(), wires = new Set<WireConnection>();
  const server = createServer(createServerTlsOptions(first), socket => {
    const wire = new WireConnection(socket, 'server', { onRequest: async (frame, connection) => {
      if (frame.header.type === MessageType.HELLO) await connection.respond(frame, { ...createSuccessMetadata(), version: 1,
        connectionId: randomUUID(), capabilities: ['password'], limits: G1_DEFAULT_LIMITS, heartbeat: G1_HEARTBEAT });
      else if (frame.header.type === MessageType.AUTH_PASSWORD) await connection.respond(frame, { ...createSuccessMetadata(),
        user: { userId, username: 'tester' }, roots: [], session: { authMethod: 'password', maxConnections: 2 } });
      else assert.fail('Unexpected session request');
    } }); wires.add(wire);
  });
  context.after(async () => {
    session.disconnect(); for (const wire of wires) wire.close();
    await new Promise<void>(resolve => { if (server.listening) server.close(() => resolve()); else resolve(); });
    await first.cleanup(); await second.cleanup();
  });
  try {
    await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', () => resolve()); });
  } catch (error) {
    if (['EPERM', 'EACCES'].includes((error as NodeJS.ErrnoException).code ?? '')) {
      context.skip('Loopback listen not permitted; TLS identity integration NOT executed'); return;
    }
    throw error;
  }
  const address = server.address(); assert(address && typeof address !== 'string');
  const endpoint = { host: '127.0.0.1', port: address.port, servername: 'localhost' };
  await session.connect({ ...endpoint, trust: createClientTrust({ ca: first.ca, crl: first.validCrl }) });
  await session.loginPassword('tester', 'local test only');
  const old = session.acquireTransferChannel();
  assert.equal(old.serverIdentity, digest(Buffer.from(JSON.stringify(['sft-server-identity-v1', endpoint.host, endpoint.port,
    endpoint.servername, digest(new X509Certificate(first.cert).raw)]))));
  session.disconnect(); server.setSecureContext(createServerTlsOptions(second));
  await session.connect({ ...endpoint, trust: createClientTrust({ ca: second.ca, crl: second.validCrl }) });
  await session.loginPassword('tester', 'local test only');
  const current = session.acquireTransferChannel();
  assert.match(current.serverIdentity!, /^[0-9a-f]{64}$/); assert.notEqual(current.serverIdentity, old.serverIdentity);
  await assert.rejects(old.request(MessageType.TASK_STATUS, {}), { code: 'CONNECTION_CLOSED' });
});
