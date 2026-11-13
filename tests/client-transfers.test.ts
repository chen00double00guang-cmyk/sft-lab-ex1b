import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, rm, stat, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { Duplex } from 'node:stream';
import { after, afterEach, before, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { TransferClient, type TransferClientOptions, type UploadHandle } from '../packages/client/src/transfers.js';
import { SessionClient, type AuthenticatedTransferChannel, type TransferSession } from '../packages/client/src/session.js';
import { createErrorMetadata, createSuccessMetadata, EMPTY_SHA256, MessageType, validateG2Request,
  type Frame, type JsonObject, type UploadTaskSnapshot } from '../packages/protocol/src/index.js';
import { SourceFile } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { WireConnection } from '../packages/transport/src/connection.js';

let root: string, hashPool: HashPool, sequence = 0;
const fixtures = new Set<Fixture>();
const sources = new Set<SourceFile>();
const digest = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
const idBytes = (id: string): Uint8Array => Buffer.from(id.replaceAll('-', ''), 'hex');
const headerId = (frame: Frame): string => {
  const hex = Buffer.from(frame.header.transferId).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
};
const dirId = '11111111-1111-4111-8111-111111111111';

before(async () => {
  await mkdir('.runtime', { recursive: true, mode: 0o700 });
  root = await mkdtemp(resolve('.runtime/client-transfer-test-'));
  const worker = join(root, 'hash-worker.js');
  await build({ entryPoints: ['packages/storage/src/hash-worker.ts'], outfile: worker, bundle: true, platform: 'node', format: 'esm', target: 'node24' });
  hashPool = new HashPool({ workerUrl: pathToFileURL(worker) });
});
afterEach(async () => {
  for (const fixture of fixtures) fixture.disconnect();
  await Promise.all([...fixtures].map(fixture => fixture.client.close())); fixtures.clear();
  await Promise.all([...sources].map(source => source.close())); sources.clear();
});
after(async () => { await hashPool.close(); await rm(root, { recursive: true, force: true }); });

class MemorySocket extends Duplex {
  peer!: MemorySocket;
  hold = false;
  coalesce = false;
  callbackDelay = 0;
  readonly pending: { bytes: Uint8Array; callback: (error?: Error | null) => void }[] = [];
  readonly buffered: Uint8Array[] = [];
  constructor() { super({ writableHighWaterMark: 1, allowHalfOpen: true }); }
  override _read(): void { /* the peer supplies bytes */ }
  override _write(chunk: Uint8Array, _encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
    const bytes = Uint8Array.from(chunk);
    if (this.hold) { this.pending.push({ bytes, callback }); return; }
    this.deliver(bytes, callback);
  }
  private deliver(bytes: Uint8Array, callback: (error?: Error | null) => void): void {
    if (this.coalesce) this.buffered.push(bytes);
    else if (!this.peer.destroyed) this.peer.push(bytes);
    if (this.callbackDelay) setTimeout(callback, this.callbackDelay); else callback();
  }
  release(): void { this.hold = false; for (const item of this.pending.splice(0)) this.deliver(item.bytes, item.callback); }
  flush(): void { this.coalesce = false; this.peer.push(Buffer.concat(this.buffered.splice(0))); }
  override _destroy(_error: Error | null, callback: (error?: Error | null) => void): void {
    for (const item of this.pending.splice(0)) item.callback(new Error('fixture closed'));
    if (!this.peer.destroyed) this.peer.push(null); callback();
  }
}

interface FixtureOptions {
  credit?: boolean; checkpoints?: boolean; checkpointAfterFinish?: boolean; complete?: boolean;
  coalescedBegin?: boolean; completedBegin?: boolean; preparingBegin?: boolean; holdData?: boolean;
  cancelFails?: boolean; requestTimeoutMs?: number;
  client?: TransferClientOptions;
}
class Fixture implements TransferSession {
  readonly connectionId = randomUUID();
  readonly userId = randomUUID();
  readonly socket = new MemorySocket();
  readonly peer = new MemorySocket();
  readonly wire: WireConnection;
  readonly server: WireConnection;
  readonly client: TransferClient;
  readonly tasks = new Map<string, UploadTaskSnapshot>();
  readonly chunks = new Map<string, Buffer[]>();
  readonly requests: number[] = [];
  readonly offsets: number[] = [];
  handler: ((frame: Frame) => void) | null = null;
  beginGate: Promise<void> | null = null;
  statusGate: Promise<void> | null = null;
  statusSamples: UploadTaskSnapshot[] = [];
  beginTransform: ((task: UploadTaskSnapshot) => void) | null = null;
  constructor(readonly options: FixtureOptions = {}) {
    this.socket.peer = this.peer; this.peer.peer = this.socket;
    this.wire = new WireConnection(this.socket, 'client', {
      requestTimeoutMs: options.requestTimeoutMs ?? 500,
      onRequest: (frame, wire) => wire.respond(frame, createErrorMetadata({ code: 'UNSUPPORTED_OPERATION', message: 'disabled', retryable: false }), { type: MessageType.ERROR }),
      onEvent: frame => { if (!this.handler) throw new Error('Missing transfer handler'); this.handler(frame); },
    });
    this.server = new WireConnection(this.peer, 'server', {
      onRequest: (frame, wire) => this.request(frame, wire), onEvent: frame => this.data(frame),
    });
    this.client = new TransferClient(this, options.client); fixtures.add(this);
  }
  acquireTransferChannel(): AuthenticatedTransferChannel {
    return { connectionId: this.connectionId, userId: this.userId, signal: this.wire.signal,
      request: (type, metadata, options) => this.wire.request(type, metadata, options),
      event: (type, metadata, options) => this.wire.event(type, metadata, options), close: code => this.wire.close(code) };
  }
  attachTransferHandler(handler: (frame: Frame) => void): () => void {
    assert.equal(this.handler, null); this.handler = handler;
    return () => { if (this.handler === handler) this.handler = null; };
  }
  disconnect(): void { this.wire.close('TEST_CLOSE'); this.server.close('TEST_CLOSE'); }
  first(): UploadTaskSnapshot { return [...this.tasks.values()][0]!; }
  update(task: UploadTaskSnapshot, values: Partial<UploadTaskSnapshot>): void {
    Object.assign(task, values, { taskRevision: String(BigInt(task.taskRevision) + 1n), updatedAtMs: task.updatedAtMs + 1 });
  }
  async event(type: typeof MessageType.WINDOW | typeof MessageType.CHECKPOINT | typeof MessageType.TASK_EVENT,
    task: UploadTaskSnapshot, metadata: JsonObject, offset = 0): Promise<void> {
    await this.server.event(type, metadata, { transferId: idBytes(task.transferId), offset: BigInt(offset) });
  }
  async checkpoint(task: UploadTaskSnapshot, offset: number): Promise<void> {
    const bytes = Buffer.concat(this.chunks.get(task.transferId)!);
    this.update(task, { durableOffset: String(offset), durablePrefixSha256: digest(bytes.subarray(0, offset)) });
    await this.event(MessageType.CHECKPOINT, task, { leaseEpoch: task.leaseEpoch, durablePrefixSha256: task.durablePrefixSha256 }, offset);
  }
  async window(task = this.first(), limit = Math.min(Number(task.size), Number(task.durableOffset) + 1024 * 1024)): Promise<void> {
    await this.event(MessageType.WINDOW, task, { leaseEpoch: task.leaseEpoch, sendLimit: String(limit) });
  }
  async complete(task = this.first(), notify = true): Promise<void> {
    this.update(task, { state: 'COMPLETED', durableOffset: task.size, durablePrefixSha256: task.sha256, reservation: 'CONVERTED',
      file: { fileId: randomUUID(), dirId: task.dirId, objectId: randomUUID(), version: '1', name: task.name, size: task.size, sha256: task.sha256, committedAtMs: 100 } });
    if (notify) await this.event(MessageType.TASK_EVENT, task, { task });
  }
  private async request(frame: Frame, wire: WireConnection): Promise<void> {
    const request = validateG2Request(frame, 'client'); this.requests.push(request.type);
    if (request.type === MessageType.UPLOAD_BEGIN) {
      const input = request.metadata;
      const prior = [...this.tasks.values()].find(task => task.clientOperationId === input.clientOperationId);
      const task: UploadTaskSnapshot = prior ?? { ...input, transferId: randomUUID(), direction: 'upload', state: this.options.preparingBegin ? 'PREPARING' : 'READY', taskRevision: '1',
        durableOffset: '0', durablePrefixSha256: EMPTY_SHA256, leaseEpoch: '1', createdAtMs: 1, updatedAtMs: 1,
        expiresAtMs: null, error: null, file: null, reservation: 'HELD' };
      if (task.state === 'PREPARING') task.leaseEpoch = '0';
      this.tasks.set(task.transferId, task); if (!prior) this.chunks.set(task.transferId, []);
      if (this.options.completedBegin) await this.complete(task, false);
      this.beginTransform?.(task);
      if (this.beginGate) await this.beginGate;
      if (this.options.holdData) this.socket.hold = true;
      if (this.options.coalescedBegin) this.peer.coalesce = true;
      const leased = task.state === 'READY' || task.state === 'TRANSFERRING';
      await wire.respond(frame, { ...createSuccessMetadata(), task,
        lease: leased ? { leaseEpoch: task.leaseEpoch, connectionId: this.connectionId, startOffset: '0' } : null }, { transferId: idBytes(task.transferId) });
      if (this.options.credit !== false && leased) await this.window(task);
      if (this.options.coalescedBegin) this.peer.flush();
      return;
    }
    const task = this.tasks.get(headerId(frame)); assert(task);
    if (request.type === MessageType.FINISH) {
      assert.equal(Buffer.concat(this.chunks.get(task.transferId)!).length, Number(task.size));
      this.update(task, { state: 'VERIFYING' });
      await wire.respond(frame, { ...createSuccessMetadata(), leaseEpoch: task.leaseEpoch, task });
      if (this.options.checkpointAfterFinish) await this.checkpoint(task, Number(task.size));
      if (this.options.complete !== false) await this.complete(task);
    } else if (request.type === MessageType.CANCEL) {
      if (this.options.cancelFails) {
        await wire.respond(frame, createErrorMetadata({ code: 'BUSY', message: 'cannot confirm', retryable: true }), { type: MessageType.ERROR }); return;
      }
      if (task.state !== 'COMPLETED') this.update(task, { state: 'CANCELLED', reservation: 'RELEASED' });
      await wire.respond(frame, { ...createSuccessMetadata(), task });
    } else if (request.type === MessageType.TASK_STATUS) {
      const sampled = structuredClone(task); this.statusSamples.push(sampled);
      if (this.statusGate) await this.statusGate;
      await wire.respond(frame, { ...createSuccessMetadata(), task: sampled });
    } else assert.fail('Unexpected fixture request');
  }
  private async data(frame: Frame): Promise<void> {
    assert.equal(frame.header.type, MessageType.DATA); const task = this.tasks.get(headerId(frame)); assert(task);
    const chunks = this.chunks.get(task.transferId)!;
    assert.equal(Number(frame.header.offset), chunks.reduce((total, bytes) => total + bytes.length, 0));
    assert(frame.payload.length > 0 && frame.payload.length <= 64 * 1024);
    this.offsets.push(Number(frame.header.offset)); chunks.push(Buffer.from(frame.payload));
    if (this.options.checkpoints !== false) {
      await this.checkpoint(task, Number(frame.header.offset) + frame.payload.length); await this.window(task);
    }
  }
}

async function until(condition: () => boolean, timeoutMs = 2500): Promise<void> {
  const deadline = performance.now() + timeoutMs;
  while (!condition()) { if (performance.now() >= deadline) assert.fail('fixture condition timed out'); await delay(2); }
}
async function input(bytes = Buffer.from('upload content')) {
  const path = join(root, `input-${++sequence}`); await writeFile(path, bytes, { flag: 'wx', mode: 0o644 });
  const named = await stat(path, { bigint: true });
  const source = await SourceFile.open(path, { dev: String(named.dev), ino: String(named.ino) }); sources.add(source);
  const observations = { reads: 0, closes: 0 };
  const read = source.read.bind(source), close = source.close.bind(source);
  source.read = (...args) => { observations.reads++; return read(...args); };
  source.close = async () => { observations.closes++; await close(); };
  return { path, source, observations };
}
function upload(fixture: Fixture, source: SourceFile): UploadHandle { return fixture.client.upload(source, dirId, 'content.bin', { hashPool }); }

test('upload persists its normalized hashed request before BEGIN and binding before coalesced WINDOW can send DATA', async () => {
  const fixture = new Fixture({ coalescedBegin: true }), { source, observations } = await input();
  let prepared = false, bound = false, releasePrepared!: () => void, releaseBinding!: () => void;
  const preparedGate = new Promise<void>(resolve => { releasePrepared = resolve; });
  const bindingGate = new Promise<void>(resolve => { releaseBinding = resolve; });
  const handle = fixture.client.upload(source, dirId, 'e\u0301.bin', { hashPool,
    onPrepared: async request => {
      assert.equal(request.clientOperationId, handle.clientOperationId); assert.equal(request.name, 'é.bin');
      assert.equal(request.sha256, digest(Buffer.from('upload content'))); assert.equal(request.size, String(source.size));
      assert(Object.isFrozen(request)); prepared = true; await preparedGate;
    },
    onBinding: async task => { assert.equal(task.name, 'é.bin'); assert(Object.isFrozen(task)); bound = true; await bindingGate; },
  });
  try {
    await until(() => prepared); assert.deepEqual(fixture.requests, []); assert.equal(observations.reads, 0);
    releasePrepared(); await until(() => bound); await delay(20);
    assert.deepEqual(fixture.requests, [MessageType.UPLOAD_BEGIN]); assert.equal(observations.reads, 0); assert.equal(fixture.offsets.length, 0);
    releaseBinding(); assert.equal((await handle.done).state, 'COMPLETED'); assert(fixture.offsets.length > 0);
  } finally { releasePrepared(); releaseBinding(); }
});

test('upload preparation persistence failure sends no BEGIN and closes the owned source', async () => {
  const fixture = new Fixture(), { source, observations } = await input();
  const handle = fixture.client.upload(source, dirId, 'content.bin', { hashPool,
    onPrepared: async () => { throw Object.assign(new Error('disk failure'), { code: 'TASK_INDEX_UNAVAILABLE' }); },
  });
  await assert.rejects(handle.done, { code: 'TASK_INDEX_UNAVAILABLE' });
  assert.deepEqual(fixture.requests, []); assert.equal(observations.reads, 0); assert.equal(observations.closes, 1);
});

test('upload binding persistence failure cancels the known task without sending source DATA', async () => {
  const fixture = new Fixture({ coalescedBegin: true }), { source, observations } = await input();
  const handle = fixture.client.upload(source, dirId, 'content.bin', { hashPool,
    onBinding: async () => { throw Object.assign(new Error('disk failure'), { code: 'TASK_INDEX_UNAVAILABLE' }); },
  });
  await assert.rejects(handle.done, { code: 'TASK_INDEX_UNAVAILABLE' });
  assert.deepEqual(fixture.requests, [MessageType.UPLOAD_BEGIN, MessageType.CANCEL]);
  assert.equal(fixture.first().state, 'CANCELLED'); assert.equal(fixture.offsets.length, 0); assert.equal(observations.reads, 0);
});

test('cancellation while staging is durable prevents BEGIN after staging finishes', async () => {
  const fixture = new Fixture(), { source } = await input();
  let staging = false, release!: () => void; const gate = new Promise<void>(resolve => { release = resolve; });
  const handle = fixture.client.upload(source, dirId, 'content.bin', { hashPool,
    onPrepared: async () => { staging = true; await gate; },
  });
  try { await until(() => staging); const cancelling = handle.cancel(); release();
    assert.equal((await cancelling).phase, 'CANCELLED'); await assert.rejects(handle.done, { code: 'TRANSFER_CANCELLED' });
    assert.deepEqual(fixture.requests, []);
  } finally { release(); }
});

test('empty and binary uploads use real workers, bounded frames and authoritative completion', async () => {
  for (const size of [0, 2 * 1024 * 1024 + 117]) {
    let peakPrefixes = 0;
    const fixture = new Fixture({ coalescedBegin: true, client: { onProgress: () => { peakPrefixes = Math.max(peakPrefixes, fixture.client.stats().prefixDigests); } } });
    fixture.socket.callbackDelay = 1;
    const bytes = Buffer.alloc(size); for (let index = 0; index < size; index++) bytes[index] = index % 251;
    const selected = await input(bytes), handle = upload(fixture, selected.source), task = await handle.done;
    assert.equal(task.state, 'COMPLETED'); assert.equal(task.sha256, digest(bytes));
    assert.deepEqual(Buffer.concat(fixture.chunks.get(task.transferId)!), bytes);
    assert.equal(fixture.requests.filter(type => type === MessageType.FINISH).length, 1);
    assert.equal(selected.observations.closes, 1); assert(peakPrefixes <= 16);
    assert.deepEqual(fixture.client.stats(), { active: 0, queued: 0, routes: 0, prefixDigests: 0, closed: false });
    assert.equal(handle.snapshot().durableOffset, size); assert.equal(fixture.wire.stats().closed, false);
  }
});

test('BEGIN registers its route before an adjacent coalesced WINDOW and reads only after credit', async () => {
  const fixture = new Fixture({ credit: false, coalescedBegin: true }); const selected = await input(Buffer.alloc(70000));
  const handle = upload(fixture, selected.source); await until(() => handle.snapshot().transferId !== null);
  await delay(20); assert.equal(selected.observations.reads, 0); assert.equal(handle.snapshot().sentBytes, 0);
  await fixture.window(); assert.equal((await handle.done).state, 'COMPLETED'); assert.equal(selected.observations.reads, 2);
});

test('VERIFYING and late CHECKPOINT do not resolve success until a COMPLETED event', async () => {
  const fixture = new Fixture({ checkpoints: false, checkpointAfterFinish: true, complete: false });
  const handle = upload(fixture, (await input(Buffer.alloc(72000, 0x6a))).source); let settled = false;
  void handle.done.finally(() => { settled = true; });
  await until(() => handle.snapshot().phase === 'VERIFYING' && handle.snapshot().durableOffset === 72000);
  assert.equal(settled, false); await fixture.complete(); assert.equal((await handle.done).state, 'COMPLETED');
});

test('bounded STATUS polling recovers a lost completion event and single-flights concurrent queries', async () => {
  const fixture = new Fixture({ complete: false, requestTimeoutMs: 2000 }); const handle = upload(fixture, (await input()).source);
  await until(() => handle.snapshot().phase === 'VERIFYING');
  let release!: () => void; fixture.statusGate = new Promise(resolve => { release = resolve; });
  const queries = [handle.status(), handle.status(), handle.status()];
  await until(() => fixture.statusSamples.length === 1); assert.equal(queries[0], queries[1]);
  release(); await Promise.all(queries); fixture.statusGate = null;
  await fixture.complete(undefined, false); assert.equal((await handle.done).state, 'COMPLETED');
  assert.equal(fixture.requests.filter(type => type === MessageType.TASK_STATUS).length, 2);
});

test('a lagging STATUS snapshot cannot roll back a newer verified checkpoint', async () => {
  const fixture = new Fixture({ checkpoints: false, credit: false, complete: false, requestTimeoutMs: 2000 });
  const handle = upload(fixture, (await input(Buffer.alloc(2 * 1024 * 1024))).source); await until(() => handle.snapshot().transferId !== null);
  const task = fixture.first(); fixture.update(task, { state: 'TRANSFERRING' });
  let release!: () => void; fixture.statusGate = new Promise(resolve => { release = resolve; });
  const status = handle.status(); await until(() => fixture.statusSamples.length === 1);
  await fixture.window(); await until(() => handle.snapshot().sentBytes === 1024 * 1024);
  assert.equal(fixture.client.stats().prefixDigests, 16);
  await fixture.checkpoint(task, 1024 * 1024); await until(() => handle.snapshot().durableOffset === 1024 * 1024);
  release(); await status; fixture.statusGate = null;
  assert.equal(handle.snapshot().durableOffset, 1024 * 1024); assert.equal(handle.snapshot().task?.taskRevision, '2');
  assert.equal(fixture.wire.stats().closed, false);
  await fixture.window(); await until(() => handle.snapshot().phase === 'VERIFYING');
  await fixture.complete(); await handle.done;
});

test('PREPARING and READY snapshots do not grant sending permission without a new explicit BEGIN lease', async () => {
  const fixture = new Fixture({ preparingBegin: true, credit: false }); const selected = await input(); const handle = upload(fixture, selected.source);
  await until(() => handle.snapshot().task?.state === 'PREPARING'); assert.equal(selected.observations.reads, 0);
  fixture.update(fixture.first(), { state: 'READY', leaseEpoch: '1' });
  await fixture.event(MessageType.TASK_EVENT, fixture.first(), { task: fixture.first() });
  await until(() => fixture.requests.filter(type => type === MessageType.UPLOAD_BEGIN).length === 2);
  assert.equal(selected.observations.reads, 0); await fixture.window(); await handle.done;
});

test('idempotent completed BEGIN validates content and succeeds without replaying DATA or FINISH', async () => {
  const fixture = new Fixture({ completedBegin: true }); const selected = await input(Buffer.alloc(25));
  const handle = upload(fixture, selected.source); assert.equal((await handle.done).state, 'COMPLETED');
  assert.equal(selected.observations.reads, 0); assert.deepEqual(fixture.requests, [MessageType.UPLOAD_BEGIN]);
});

test('wrong BEGIN content binding closes the wire and leaves no registered route', async () => {
  const fixture = new Fixture(); fixture.beginTransform = task => { task.name = 'other.bin'; };
  const handle = upload(fixture, (await input()).source); await assert.rejects(handle.done);
  assert.equal(fixture.wire.stats().closed, true); assert.equal(fixture.client.stats().routes, 0);
});

test('wrong checkpoint hash, future offset, and stale lease are connection failures', async () => {
  for (const variant of ['hash', 'offset', 'epoch', 'window']) {
    const fixture = new Fixture({ credit: false }); const handle = upload(fixture, (await input(Buffer.alloc(65536))).source);
    await until(() => handle.snapshot().transferId !== null); const task = fixture.first();
    if (variant === 'window') await fixture.event(MessageType.WINDOW, task, { leaseEpoch: '1', sendLimit: '65537' });
    else await fixture.event(MessageType.CHECKPOINT, task,
      { leaseEpoch: variant === 'epoch' ? '2' : '1', durablePrefixSha256: variant === 'hash' ? 'a'.repeat(64) : EMPTY_SHA256 }, variant === 'offset' ? 1 : 0);
    await assert.rejects(handle.done); assert.equal(fixture.wire.stats().closed, true); assert.equal(fixture.client.stats().active, 0);
  }
});

test('checkpoint regression and conflicting task revision close only the owning connection', async () => {
  for (const conflict of ['checkpoint', 'revision']) {
    const fixture = new Fixture({ complete: false }); const handle = upload(fixture, (await input(Buffer.alloc(100))).source);
    await until(() => handle.snapshot().phase === 'VERIFYING');
    const task = fixture.first();
    if (conflict === 'checkpoint') await fixture.event(MessageType.CHECKPOINT, task, { leaseEpoch: '1', durablePrefixSha256: EMPTY_SHA256 });
    else await fixture.event(MessageType.TASK_EVENT, task, { task: { ...task, updatedAtMs: task.updatedAtMs + 1 } });
    await assert.rejects(handle.done); assert.equal(fixture.wire.stats().closed, true);
  }
});

test('terminal snapshots accept a future invalidation epoch but never invent new send credit', async () => {
  const fixture = new Fixture({ complete: false }); const handle = upload(fixture, (await input()).source);
  await until(() => handle.snapshot().phase === 'VERIFYING'); fixture.first().leaseEpoch = '2';
  await fixture.complete(); assert.equal((await handle.done).leaseEpoch, '2');
  assert.equal(fixture.requests.filter(type => type === MessageType.FINISH).length, 1);
});

test('cancellation waits for an in-flight DATA write and then confirms the terminal server state', async () => {
  const fixture = new Fixture({ holdData: true, complete: false }); const selected = await input(Buffer.alloc(200000));
  const handle = upload(fixture, selected.source); await until(() => fixture.socket.pending.length > 0);
  const cancellation = handle.cancel(); await delay(20);
  assert.equal(fixture.requests.includes(MessageType.CANCEL), false); assert.equal(fixture.requests.includes(MessageType.FINISH), false);
  fixture.socket.release(); const result = await cancellation;
  assert.equal(result.phase, 'CANCELLED'); assert.equal(result.task?.state, 'CANCELLED');
  await assert.rejects(handle.done, { code: 'TRANSFER_CANCELLED' }); assert.equal(selected.observations.closes, 1);
  assert.equal(fixture.requests.at(-1), MessageType.CANCEL); assert.equal(fixture.offsets.length, 1);
});

test('cancellation during BEGIN waits for task identity and then issues CANCEL', async () => {
  const fixture = new Fixture(); let release!: () => void; fixture.beginGate = new Promise(resolve => { release = resolve; });
  const handle = upload(fixture, (await input()).source); await until(() => fixture.tasks.size === 1);
  const cancellation = handle.cancel(); await delay(10); assert.equal(fixture.requests.includes(MessageType.CANCEL), false);
  release(); assert.equal((await cancellation).phase, 'CANCELLED'); assert.deepEqual(fixture.offsets, []);
});

test('an unconfirmed timed-out BEGIN closes the connection for P0 cleanup', async () => {
  const fixture = new Fixture({ requestTimeoutMs: 40 }); let release!: () => void;
  fixture.beginGate = new Promise(resolve => { release = resolve; });
  const handle = upload(fixture, (await input()).source);
  await assert.rejects(handle.done, { code: 'UPLOAD_BEGIN_UNCONFIRMED' });
  assert.equal(fixture.wire.stats().closed, true); assert.equal(fixture.client.stats().routes, 0); release();
});

test('cancelling a source read drains that operation before remote CANCEL', async () => {
  const fixture = new Fixture(); const selected = await input(); const read = selected.source.read.bind(selected.source);
  let entered = false, release!: () => void; const gate = new Promise<void>(resolve => { release = resolve; });
  selected.source.read = async (...args) => { entered = true; await gate; return read(...args); };
  const handle = upload(fixture, selected.source); await until(() => entered); const cancelled = handle.cancel();
  await delay(10); assert.equal(fixture.requests.includes(MessageType.CANCEL), false); assert.equal(selected.observations.closes, 0);
  release(); assert.equal((await cancelled).phase, 'CANCELLED'); assert.equal(fixture.offsets.length, 0);
});

test('failed remote cancellation is reported unconfirmed and closes its P0 connection', async () => {
  const fixture = new Fixture({ credit: false, cancelFails: true }); const handle = upload(fixture, (await input()).source);
  await until(() => handle.snapshot().transferId !== null); const cancelled = await handle.cancel();
  assert.equal(cancelled.phase, 'FAILED'); assert.equal(cancelled.code, 'CANCEL_UNCONFIRMED');
  await assert.rejects(handle.done, { code: 'CANCEL_UNCONFIRMED' }); assert.equal(fixture.wire.stats().closed, true);
});

test('authoritative COMPLETED wins cancellation racing server publication', async () => {
  const fixture = new Fixture({ complete: false }); const handle = upload(fixture, (await input()).source);
  await until(() => handle.snapshot().phase === 'VERIFYING'); await fixture.complete(undefined, false);
  assert.equal((await handle.cancel()).phase, 'COMPLETED'); assert.equal((await handle.done).state, 'COMPLETED');
});

test('source mutation after prehash fails safely and closes the admitted source', async () => {
  const fixture = new Fixture({ credit: false }); const selected = await input(Buffer.alloc(100)); const handle = upload(fixture, selected.source);
  await until(() => handle.snapshot().transferId !== null); await writeFile(selected.path, Buffer.alloc(100, 0xff)); await fixture.window();
  await assert.rejects(handle.done, { code: 'LOCAL_CHANGED' }); assert.equal(handle.snapshot().phase, 'FAILED');
  assert.equal(fixture.first().state, 'CANCELLED'); assert.equal(selected.observations.closes, 1); assert.equal(fixture.offsets.length, 0);
});

test('disconnect fails all admitted work and closes sources without resuming on another connection', async () => {
  const fixture = new Fixture({ credit: false }); const selected = await input(); const handle = upload(fixture, selected.source);
  await until(() => handle.snapshot().transferId !== null); fixture.disconnect();
  await assert.rejects(handle.done, { code: 'CONNECTION_CLOSED' }); assert.equal(selected.observations.closes, 1);
  assert.deepEqual(fixture.client.stats(), { active: 0, queued: 0, routes: 0, prefixDigests: 0, closed: false });
});

test('four active and twenty queued admissions are bounded, and queued cancellation releases ownership', async () => {
  const fixture = new Fixture({ credit: false }); const handles: UploadHandle[] = [];
  for (let index = 0; index < 24; index++) handles.push(upload(fixture, (await input()).source));
  assert.deepEqual([fixture.client.stats().active, fixture.client.stats().queued], [4, 20]);
  const rejected = await input(); assert.throws(() => upload(fixture, rejected.source), { code: 'TRANSFER_QUEUE_FULL' });
  assert.equal(rejected.observations.closes, 0); await rejected.source.verifyUnchanged();
  assert.equal((await handles[23]!.cancel()).phase, 'CANCELLED'); assert.equal(fixture.client.stats().queued, 19);
  handles.push(upload(fixture, rejected.source)); assert.equal(fixture.client.stats().queued, 20);
  const close1 = fixture.client.close(), close2 = fixture.client.close(); assert.equal(close1, close2); await close1;
  await Promise.all(handles.map(handle => assert.rejects(handle.done, { code: 'TRANSFER_CANCELLED' })));
  assert.deepEqual(fixture.client.stats(), { active: 0, queued: 0, routes: 0, prefixDigests: 0, closed: true });
});

test('hash rejection closes the independent reader and source before any BEGIN', async () => {
  const fixture = new Fixture(); const selected = await input();
  const pool = new HashPool(); await pool.close();
  const handle = fixture.client.upload(selected.source, dirId, 'content.bin', { hashPool: pool });
  await assert.rejects(handle.done, { code: 'HASH_CLOSED' }); assert.deepEqual(fixture.requests, []);
  assert.equal(selected.observations.closes, 1); assert.equal(fixture.client.stats().active, 0);
});

test('SessionClient closes malformed LIST replies, preserves business errors, and fences old capabilities', async () => {
  for (const kind of ['schema', 'directory', 'business']) {
    const fixture = new Fixture(); const session = new SessionClient();
    // Trusted fixture injection exercises public methods with a real wire
    // without adding TLS or a production authentication bypass.
    Object.assign(session, { wire: fixture.wire, generation: 1, value: {
      state: 'authenticated', connectionId: fixture.connectionId, user: { userId: fixture.userId, username: 'tester' }, roots: [], code: null,
    } });
    fixture.server.close();
    // The wire response path itself is tested below with an independent peer.
    fixture.disconnect();
    const left = new MemorySocket(), right = new MemorySocket(); left.peer = right; right.peer = left;
    const client = new WireConnection(left, 'client', { onRequest: () => undefined });
    const server = new WireConnection(right, 'server', { onRequest: async (frame, wire) => {
      if (kind === 'business') await wire.respond(frame, createErrorMetadata({ code: 'PERMISSION_DENIED', message: 'denied', retryable: false }), { type: MessageType.ERROR });
      else await wire.respond(frame, { ...createSuccessMetadata(), dirId: kind === 'directory' ? randomUUID() : dirId,
        actions: ['LIST'], entries: kind === 'schema' ? 'invalid' : [], nextCursor: null });
    } });
    Object.assign(session, { wire: client });
    const channel = session.acquireTransferChannel();
    await assert.rejects(session.listDirectory({ dirId })); assert.equal(client.stats().closed, kind !== 'business');
    session.disconnect(); await assert.rejects(channel.request(MessageType.TASK_STATUS, {}), { code: 'CONNECTION_CLOSED' });
    server.close();
  }
});
