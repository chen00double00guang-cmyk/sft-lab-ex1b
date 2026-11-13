import assert from 'node:assert/strict';
import { afterEach, test } from 'node:test';
import { Duplex } from 'node:stream';
import { setTimeout as delay } from 'node:timers/promises';
import {
  encodeFrame, FrameDecoder, FrameFlag, MessageType, type Frame,
} from '../packages/protocol/src/index.js';
import { WireConnection, type RequestOptions, type WireConnectionOptions } from '../packages/transport/src/connection.js';

class MemorySocket extends Duplex {
  peer: MemorySocket | undefined;
  hold = false;
  writeDelay = 0;
  fragmentBytes = 0;
  keepAlive: [boolean, number] | undefined;
  readonly writes: Uint8Array[] = [];
  readonly held: { bytes: Uint8Array; callback: (error?: Error | null) => void }[] = [];

  constructor() { super({ readableHighWaterMark: 64 * 1024, writableHighWaterMark: 1, allowHalfOpen: true }); }
  setKeepAlive(enabled: boolean, milliseconds: number): this { this.keepAlive = [enabled, milliseconds]; return this; }
  override _read(): void { /* bytes arrive through the peer */ }
  override _write(chunk: Uint8Array, _encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
    const bytes = Uint8Array.from(chunk);
    this.writes.push(bytes);
    if (this.hold) this.held.push({ bytes, callback });
    else this.deliver(bytes, callback);
  }
  releaseOne(): void {
    const held = this.held.shift();
    if (held) this.deliver(held.bytes, held.callback);
  }
  private deliver(bytes: Uint8Array, callback: (error?: Error | null) => void): void {
    if (this.peer && !this.peer.destroyed) {
      if (this.fragmentBytes > 0) {
        for (let offset = 0; offset < bytes.length; offset += this.fragmentBytes) this.peer.push(bytes.slice(offset, offset + this.fragmentBytes));
      } else this.peer.push(bytes);
    }
    if (this.writeDelay) setTimeout(callback, this.writeDelay);
    else callback();
  }
  override _destroy(_error: Error | null, callback: (error?: Error | null) => void): void {
    for (const held of this.held.splice(0)) held.callback(new Error('fixture closed'));
    if (this.peer && !this.peer.destroyed) this.peer.push(null);
    callback();
  }
}

const wires = new Set<WireConnection>();
const sockets = new Set<MemorySocket>();
afterEach(() => { for (const wire of wires) wire.close(); for (const socket of sockets) socket.destroy(); wires.clear(); sockets.clear(); });

function pair(): [MemorySocket, MemorySocket] {
  const left = new MemorySocket(), right = new MemorySocket();
  left.peer = right; right.peer = left;
  sockets.add(left); sockets.add(right);
  return [left, right];
}

function wire(socket: MemorySocket, role: 'client' | 'server', options: Partial<WireConnectionOptions> = {}): WireConnection {
  const value = new WireConnection(socket, role, { onRequest: async (frame, connection) => connection.respond(frame, { ok: true }), ...options });
  wires.add(value);
  return value;
}

async function until(predicate: () => boolean, timeoutMs = 1500): Promise<void> {
  const until = performance.now() + timeoutMs;
  while (!predicate()) {
    if (performance.now() > until) throw new Error('fixture condition timed out');
    await delay(2);
  }
}

function serialized(type: MessageType, flags: FrameFlag, requestId: bigint, metadata: Record<string, string | number | boolean> = {}, transferId?: Uint8Array): Uint8Array {
  return Buffer.concat(encodeFrame({ type, flags, requestId, metadata, ...(transferId === undefined ? {} : { transferId }) }).parts);
}

function decodeWrites(socket: MemorySocket): Frame[] {
  const decoder = new FrameDecoder();
  const result: Frame[] = [];
  for (const chunk of socket.writes) {
    let offset = 0;
    while (offset < chunk.length) {
      const step = decoder.consume(chunk.subarray(offset));
      offset += step.consumed;
      if (step.status === 'frame') result.push(step.frame);
    }
  }
  decoder.end();
  return result;
}

function gate(): { promise: Promise<void>; release: () => void } {
  let release!: () => void;
  return { promise: new Promise<void>(resolve => { release = resolve; }), release: () => release() };
}

test('receive barrier captures active and queued task handlers before a response hook', { timeout: 3000 }, async () => {
  const [a, b] = pair(), first = gate(), second = gate();
  const task = new Uint8Array(16).fill(1); let calls = 0, settled = false;
  const client = wire(a, 'client', { maxHandlers: 1, onEvent: async () => {
    calls++; await (calls === 1 ? first.promise : second.promise);
  } });
  let barrier: Promise<void> | undefined;
  const request = client.request(MessageType.PING, {}, { onResponse: () => {
    barrier = client.receiveBarrier(task).then(() => { settled = true; });
  } });
  b.write(Buffer.concat([
    serialized(MessageType.TASK_EVENT, FrameFlag.EVENT, 0n, {}, task),
    serialized(MessageType.TASK_EVENT, FrameFlag.EVENT, 0n, {}, task),
    serialized(MessageType.PING, FrameFlag.RESPONSE, 1n),
  ]));
  await request;
  assert.equal(calls, 1); assert.equal(client.stats().queuedHandlers, 1); assert.equal(settled, false);
  first.release(); await until(() => calls === 2); assert.equal(settled, false);
  second.release(); await barrier; assert.equal(settled, true);
});

test('receive barrier excludes other tasks and frames parsed after capture', { timeout: 3000 }, async () => {
  const [a, b] = pair(), first = gate(), other = gate(), later = gate();
  const task = new Uint8Array(16).fill(1), foreign = new Uint8Array(16).fill(2); let calls = 0;
  const client = wire(a, 'client', { onEvent: async frame => {
    calls++; await (frame.header.transferId[0] === 2 ? other.promise : calls === 1 ? first.promise : later.promise);
  } });
  let barrier: Promise<void> | undefined;
  const request = client.request(MessageType.PING, {}, { onResponse: () => { barrier = client.receiveBarrier(task); } });
  b.write(Buffer.concat([
    serialized(MessageType.TASK_EVENT, FrameFlag.EVENT, 0n, {}, task),
    serialized(MessageType.TASK_EVENT, FrameFlag.EVENT, 0n, {}, foreign),
    serialized(MessageType.PING, FrameFlag.RESPONSE, 1n),
    serialized(MessageType.TASK_EVENT, FrameFlag.EVENT, 0n, {}, task),
  ]));
  await request; await until(() => calls === 3);
  first.release(); await barrier;
  assert.equal(client.stats().activeHandlers, 2);
  other.release(); later.release(); await until(() => client.stats().activeHandlers === 0);
});

test('closing a wire rejects a captured receive barrier without waiting on abandoned handlers', { timeout: 3000 }, async () => {
  const [a, b] = pair(), held = gate(), task = new Uint8Array(16).fill(1);
  const client = wire(a, 'client', { maxHandlers: 1, onEvent: () => held.promise });
  b.write(Buffer.concat([serialized(MessageType.TASK_EVENT, FrameFlag.EVENT, 0n, {}, task),
    serialized(MessageType.TASK_EVENT, FrameFlag.EVENT, 0n, {}, task)]));
  await until(() => client.stats().queuedHandlers === 1);
  const rejected = assert.rejects(client.receiveBarrier(task), { code: 'BARRIER_CLOSED' });
  client.close('BARRIER_CLOSED'); await rejected; held.release();
  await assert.rejects(client.receiveBarrier(task), { code: 'BARRIER_CLOSED' });
  assert.equal(client.stats().activeHandlers + client.stats().queuedHandlers, 0);
});

test('tightened inbound lengths reject an L+1 header before allocating or dispatching its absent body', async () => {
  for (const field of ['metadata', 'payload'] as const) {
    const [a, b] = pair(); let handled = 0;
    const receiver = wire(b, 'server', { maxInboundMetadataBytes: 1024, maxInboundPayloadBytes: 4096,
      onRequest: () => { handled++; }, onEvent: () => { handled++; } });
    const header = Buffer.from(encodeFrame({
      type: field === 'metadata' ? MessageType.HELLO : MessageType.DATA,
      flags: field === 'metadata' ? FrameFlag.REQUEST : FrameFlag.EVENT,
      requestId: field === 'metadata' ? 1n : 0n, metadata: {},
      ...(field === 'payload' ? { transferId: new Uint8Array(16).fill(1), payload: new Uint8Array(1) } : {}),
    }).parts[0]!);
    header.writeUInt32BE(field === 'metadata' ? 1025 : 4097, field === 'metadata' ? 8 : 12);
    a.write(header);
    await until(() => receiver.stats().closed);
    assert.equal(receiver.stats().code, 'LIMIT_EXCEEDED'); assert.equal(handled, 0);
    assert(receiver.stats().peakRecvOwnBytes <= 96, 'No declared body is allocated from an over-limit fixed header');
  }
});

test('tightened inbound ceilings accept L and do not shrink outbound response metadata', async () => {
  const [a, b] = pair(); let data = 0;
  const receiver = wire(b, 'server', { maxInboundMetadataBytes: 1024, maxInboundPayloadBytes: 4096,
    onRequest: (frame, connection) => connection.respond(frame, { pad: 'r'.repeat(2048) }), onEvent: frame => { data += frame.payload.length; } });
  const sender = wire(a, 'client');
  const reply = await sender.request(MessageType.HELLO, { pad: 'm'.repeat(1014) });
  assert.equal(reply.header.metadataLength, 2058);
  await sender.event(MessageType.DATA, {}, { transferId: new Uint8Array(16).fill(1), payload: new Uint8Array(4096) });
  await until(() => data === 4096); assert.equal(receiver.stats().closed, false);
});

test('transport matches bidirectional out-of-order responses through fragmented/coalesced input', { timeout: 3000 }, async () => {
  const [a, b] = pair();
  a.fragmentBytes = 1;
  b.fragmentBytes = 3;
  const settled: string[] = [];
  const handler: WireConnectionOptions['onRequest'] = async (frame, connection) => {
    await delay(Number(frame.metadata.wait));
    await connection.respond(frame, { ok: true, value: frame.metadata.value! });
  };
  const left = wire(a, 'client', { onRequest: handler, readChunkBytes: 7 });
  const right = wire(b, 'server', { onRequest: handler, readChunkBytes: 11 });
  const ask = (connection: WireConnection, value: string, wait: number) => connection.request(MessageType.PING, { value, wait }).then(frame => { settled.push(value); return frame; });
  const results = await Promise.all([ask(left, 'left-slow', 40), ask(left, 'left-fast', 1), ask(right, 'right-slow', 40), ask(right, 'right-fast', 1)]);
  assert.deepEqual(results.map(frame => frame.metadata.value), ['left-slow', 'left-fast', 'right-slow', 'right-fast']);
  assert(settled.indexOf('left-fast') < settled.indexOf('left-slow'));
  assert(settled.indexOf('right-fast') < settled.indexOf('right-slow'));
  assert.equal(left.stats().pendingRequests + right.stats().pendingRequests, 0);
  assert.deepEqual(a.keepAlive, [true, 30000]);
  assert.deepEqual(b.keepAlive, [true, 30000]);
});

test('transport continues processing responses while onRequest awaits a request on this connection', { timeout: 2000 }, async () => {
  const [a, b] = pair();
  const left = wire(a, 'client', { maxHandlers: 1, onRequest: async (frame, connection) => connection.respond(frame, { ok: true, nonce: frame.metadata.nonce! }) });
  wire(b, 'server', { maxHandlers: 1, onRequest: async (frame, connection) => {
    const challenge = await connection.request(MessageType.PING, { nonce: 'nested' });
    await connection.respond(frame, { ok: true, nested: challenge.metadata.nonce! });
  } });
  assert.equal((await left.request(MessageType.HELLO, {})).metadata.nested, 'nested');
  assert.equal(left.stats().closed, false);
});

test('transport expires one request, ignores late/duplicate responses, and preserves other requests', { timeout: 3000 }, async () => {
  const [a, b] = pair();
  const client = wire(a, 'client');
  const first = client.request(MessageType.PING, {}, { timeoutMs: 25 });
  const second = client.request(MessageType.HELLO, {}, { timeoutMs: 1000 });
  await assert.rejects(first, { code: 'REQUEST_TIMEOUT' });
  b.write(serialized(MessageType.PING, FrameFlag.RESPONSE, 1n, { ok: true }));
  b.write(serialized(MessageType.HELLO, FrameFlag.RESPONSE, 3n, { ok: true }));
  assert.equal((await second).header.requestId, 3n);
  b.write(serialized(MessageType.HELLO, FrameFlag.RESPONSE, 3n, { ok: true }));
  await until(() => client.stats().duplicateResponses === 1);
  assert.equal(client.stats().lateResponses, 1);
  assert.equal(client.stats().pendingRequests, 0);
  assert.equal(client.stats().closed, false);
});

test('transport closes only the affected connection on an unknown or mismatched response', { timeout: 2000 }, async () => {
  const [a, b] = pair();
  const [c, d] = pair();
  const affected = wire(a, 'client');
  const healthy = wire(c, 'client');
  wire(d, 'server');
  const request = affected.request(MessageType.PING, {});
  b.write(serialized(MessageType.HELLO, FrameFlag.RESPONSE, 1n));
  await assert.rejects(request, { code: 'UNEXPECTED_RESPONSE' });
  assert.equal(affected.stats().closed, true);
  assert.equal((await healthy.request(MessageType.PING, {})).metadata.ok, true);
});

test('transport enforces bounded writer queues without allocating rejected request ledger entries', { timeout: 2000 }, async () => {
  const [a] = pair();
  a.hold = true;
  const client = wire(a, 'client', { maxControlFrames: 1, maxDataFrames: 1 });
  const first = client.request(MessageType.PING, {});
  const firstSettled = assert.rejects(first, { code: 'TEST_CLOSE' });
  await assert.rejects(client.request(MessageType.PING, {}), { code: 'WRITE_QUEUE_FULL' });
  assert.equal(client.stats().pendingRequests, 1);
  const task = new Uint8Array(16).fill(1);
  const data = client.event(MessageType.DATA, { leaseEpoch: '1' }, { transferId: task, payload: new Uint8Array(16) });
  const dataSettled = assert.rejects(data, { code: 'TEST_CLOSE' });
  await assert.rejects(client.event(MessageType.DATA, {}, { transferId: task, payload: new Uint8Array(1) }), { code: 'WRITE_QUEUE_FULL' });
  client.close('TEST_CLOSE');
  await Promise.all([firstSettled, dataSettled]);
  assert.deepEqual([client.stats().controlFrames, client.stats().dataFrames, client.stats().pendingRequests], [0, 0, 0]);
});

test('transport preserves frame boundaries and gives control priority over data not yet started', { timeout: 3000 }, async () => {
  const [a, b] = pair();
  a.hold = true;
  const client = wire(a, 'client');
  const order: number[] = [];
  wire(b, 'server', { onEvent: frame => { order.push(frame.header.type); } });
  const task = new Uint8Array(16).fill(1);
  const one = client.event(MessageType.DATA, { n: 1 }, { transferId: task, payload: new Uint8Array(64).fill(1) });
  await until(() => a.held.length === 1);
  const two = client.event(MessageType.DATA, { n: 2 }, { transferId: task, payload: new Uint8Array(64).fill(2) });
  const control = client.event(MessageType.WINDOW, { sendLimit: '128' }, { transferId: task });
  assert.equal(client.stats().writerPaused, true);
  assert.equal(a.writes.length, 1);
  let finished = false;
  void Promise.all([one, two, control]).then(() => { finished = true; });
  while (!finished) { a.releaseOne(); await delay(2); }
  await until(() => order.length === 3);
  assert.deepEqual(order, [MessageType.DATA, MessageType.WINDOW, MessageType.DATA]);
  const frames = decodeWrites(a);
  assert.deepEqual(frames.map(frame => frame.header.type), order);
  assert(frames[0]!.payload.every(value => value === 1));
  assert(frames[2]!.payload.every(value => value === 2));
  assert.equal(client.stats().writerPaused, false);
});

test('transport write timeout rejects all writers and requests, including a callback that never runs', { timeout: 2000 }, async () => {
  const [a] = pair();
  a.hold = true;
  const client = wire(a, 'client', { writeTimeoutMs: 35 });
  const first = client.request(MessageType.PING, {});
  const second = client.event(MessageType.WINDOW, {}, { transferId: new Uint8Array(16).fill(1) });
  await Promise.all([assert.rejects(first, { code: 'WRITE_TIMEOUT' }), assert.rejects(second, { code: 'WRITE_TIMEOUT' })]);
  assert.equal(client.stats().pendingRequests, 0);
  assert.equal(client.stats().controlBytes, 0);
  assert.equal(client.stats().recvOwnBytes, 0);
  assert.equal(client.signal.aborted, true);
});

test('transport removes requests that time out before writing so they cannot execute later', { timeout: 2000 }, async () => {
  const [a] = pair();
  a.hold = true;
  const client = wire(a, 'client', { writeTimeoutMs: 1000 });
  const block = client.event(MessageType.DATA, {}, { transferId: new Uint8Array(16).fill(1), payload: new Uint8Array(1) });
  const blockSettled = assert.rejects(block, { code: 'TEST_CLOSE' });
  await until(() => a.held.length === 1);
  await assert.rejects(client.request(MessageType.PING, {}, { timeoutMs: 25 }), { code: 'REQUEST_TIMEOUT' });
  assert.equal(client.stats().controlFrames, 0);
  assert.equal(client.stats().pendingRequests, 0);
  client.close('TEST_CLOSE');
  await blockSettled;
  assert.equal(a.writes.length, 1);
});

test('transport bounds handler concurrency, queued frames, input chunks and parser ownership under slow handlers', { timeout: 3000 }, async () => {
  const [a, b] = pair();
  let complete: (() => void) | undefined;
  let events = 0;
  const wait = new Promise<void>(resolve => { complete = resolve; });
  const receiver = wire(a, 'server', { maxHandlers: 1, onEvent: async () => { events++; await wait; } });
  const task = new Uint8Array(16).fill(1);
  const frame = Buffer.concat(encodeFrame({ type: MessageType.DATA, flags: FrameFlag.EVENT, requestId: 0n, transferId: task, metadata: { pad: 'x'.repeat(10_000) }, payload: new Uint8Array(64 * 1024) }).parts);
  for (let index = 0; index < 8; index++) b.write(frame);
  await until(() => receiver.stats().readerPaused);
  assert.equal(receiver.stats().activeHandlers, 1);
  assert(receiver.stats().queuedHandlers > 0);
  assert(receiver.stats().recvOwnBytes <= 256 * 1024);
  assert(receiver.stats().peakRecvOwnBytes <= 256 * 1024);
  assert(a.readableLength > 0);
  complete!();
  await until(() => events === 8 && receiver.stats().activeHandlers === 0);
  assert.equal(receiver.stats().closed, false);
  assert.equal(receiver.stats().recvOwnBytes, 48);
});

test('transport clean half-close and truncated frames reject pending work and release resources', { timeout: 2000 }, async () => {
  for (const truncated of [false, true]) {
    const [a] = pair();
    let calls = 0;
    const client = wire(a, 'client', { onClose: () => { calls++; } });
    const pending = client.request(MessageType.PING, {});
    if (truncated) a.push(serialized(MessageType.PING, FrameFlag.RESPONSE, 1n).slice(0, 20));
    await delay(5);
    a.push(null);
    await assert.rejects(pending, { code: truncated ? 'TRUNCATED_FRAME' : 'PEER_ENDED' });
    client.close();
    assert.equal(calls, 1);
    assert.equal(client.stats().recvOwnBytes, 0);
    assert.equal(client.stats().pendingRequests, 0);
  }
});

test('transport handler rejection/timeout and malformed frames close without hanging caller promises', { timeout: 3000 }, async () => {
  for (const mode of ['throw', 'timeout', 'malformed'] as const) {
    const [a, b] = pair();
    const client = wire(a, 'client');
    const pending = client.request(MessageType.PING, {});
    if (mode === 'malformed') {
      const invalid = serialized(MessageType.PING, FrameFlag.RESPONSE, 1n);
      invalid[0] = 0;
      b.write(invalid);
      await assert.rejects(pending, { code: 'BAD_FRAME' });
    } else {
      const server = wire(b, 'server', { handlerTimeoutMs: 30, onRequest: () => {
        if (mode === 'throw') throw new Error('business failure');
        return new Promise<void>(() => undefined);
      } });
      await assert.rejects(pending, { code: 'PEER_ENDED' });
      assert.equal(server.stats().code, mode === 'throw' ? 'HANDLER_FAILED' : 'HANDLER_TIMEOUT');
      assert.equal(server.stats().activeHandlers, 0);
    }
    assert.equal(client.stats().pendingRequests, 0);
  }
});

test('transport rejects invalid output before ledger admission and enforces control/data byte limits', { timeout: 2000 }, async () => {
  const [a] = pair();
  a.hold = true;
  const client = wire(a, 'client', { maxControlBytes: 100, maxDataBytes: 100 });
  await assert.rejects(client.request(MessageType.DATA, {}), { code: 'BAD_FRAME' });
  await assert.rejects(client.request(MessageType.PING, { pad: 'x'.repeat(100) }), { code: 'WRITE_QUEUE_FULL' });
  await assert.rejects(client.event(MessageType.DATA, {}, { transferId: new Uint8Array(16).fill(1), payload: new Uint8Array(100) }), { code: 'WRITE_QUEUE_FULL' });
  assert.equal(client.stats().pendingRequests, 0);
  assert.equal(client.stats().controlFrames, 0);
  assert.equal(client.stats().dataFrames, 0);
});

test('transport rejects genuinely unknown responses and caps requests independently of writer admission', { timeout: 2000 }, async () => {
  const [a, b] = pair();
  const client = wire(a, 'client', { maxPendingRequests: 1 });
  const pending = client.request(MessageType.PING, {});
  const rejected = assert.rejects(pending, { code: 'UNEXPECTED_RESPONSE' });
  await until(() => client.stats().controlFrames === 0);
  await assert.rejects(client.request(MessageType.HELLO, {}), { code: 'REQUEST_LIMIT' });
  assert.equal(client.stats().pendingRequests, 1);
  b.write(serialized(MessageType.PING, FrameFlag.RESPONSE, 99n));
  await rejected;
  assert.equal(client.stats().pendingRequests, 0);
  assert.equal(client.stats().tombstones, 0);
});

test('transport socket errors release callback/drain waiters and notify closure once', { timeout: 2000 }, async () => {
  const [a] = pair();
  a.hold = true;
  let closures = 0;
  const client = wire(a, 'client', { onClose: () => { closures++; } });
  const request = client.request(MessageType.PING, {});
  const event = client.event(MessageType.WINDOW, {}, { transferId: new Uint8Array(16).fill(1) });
  const rejected = Promise.all([assert.rejects(request, { code: 'SOCKET_ERROR' }), assert.rejects(event, { code: 'SOCKET_ERROR' })]);
  await until(() => client.stats().writerPaused);
  a.emit('error', new Error('fixture network fault'));
  await rejected;
  client.close();
  assert.equal(closures, 1);
  assert.equal(client.stats().writerPaused, false);
  assert.equal(a.listenerCount('drain'), 0);
  assert.equal(a.listenerCount('readable'), 0);
  assert.equal(client.stats().controlBytes, 0);
  assert.equal(client.stats().pendingRequests, 0);
});

test('task responses and ERRORs match the original transfer ID in either request direction', { timeout: 3000 }, async () => {
  const task = new Uint8Array(16).fill(1);
  for (const role of ['client', 'server'] as const) {
    const type = role === 'client' ? MessageType.TASK_STATUS : MessageType.FINISH;
    const requestId = role === 'client' ? 1n : 2n;
    for (const responseType of [type, MessageType.ERROR]) {
      const [a, b] = pair();
      let observed: Frame | undefined;
      const connection = wire(a, role);
      const pending = connection.request(type, {}, { transferId: task, onResponse: frame => { observed = frame; } });
      b.write(serialized(responseType, FrameFlag.RESPONSE, requestId, { ok: responseType !== MessageType.ERROR }, task.slice()));
      const response = await pending;
      assert.equal(response, observed);
      assert.deepEqual(response.header.transferId, task);
      assert.equal(connection.stats().closed, false);
      assert.equal(connection.stats().pendingRequests, 0);
    }
  }
});

test('wrong transfer IDs reject before the response hook and close only the affected connection', { timeout: 3000 }, async () => {
  const task = new Uint8Array(16).fill(1), otherTask = new Uint8Array(16).fill(2);
  const [healthySocket, healthyPeer] = pair();
  const healthy = wire(healthySocket, 'client');
  wire(healthyPeer, 'server');
  for (const responseType of [MessageType.TASK_STATUS, MessageType.ERROR]) {
    for (const receivedId of responseType === MessageType.ERROR ? [otherTask, new Uint8Array(16)] : [otherTask]) {
      const [a, b] = pair();
      let hookCalls = 0, closures = 0;
      const affected = wire(a, 'client', { onClose: () => { closures++; } });
      const pending = affected.request(MessageType.TASK_STATUS, {}, { transferId: task, onResponse: () => { hookCalls++; } });
      const rejected = assert.rejects(pending, { code: 'UNEXPECTED_RESPONSE' });
      b.write(serialized(responseType, FrameFlag.RESPONSE, 1n, { ok: responseType !== MessageType.ERROR }, receivedId));
      await rejected;
      assert.equal(hookCalls, 0);
      assert.equal(closures, 1);
      assert.equal(affected.stats().pendingRequests, 0);
      assert.equal(affected.stats().recvOwnBytes, 0);
      assert.equal((await healthy.request(MessageType.PING, {})).metadata.ok, true);
    }
  }
  // A connection-scoped G1 request cannot receive an ERROR for an unrelated task.
  const [a, b] = pair();
  const client = wire(a, 'client');
  const pending = client.request(MessageType.PING, {});
  const rejected = assert.rejects(pending, { code: 'UNEXPECTED_RESPONSE' });
  b.write(serialized(MessageType.ERROR, FrameFlag.RESPONSE, 1n, { ok: false }, task));
  await rejected;
});

test('pending correlation owns the encoded transfer ID even if the caller mutates a Buffer subview', { timeout: 3000 }, async () => {
  for (const useOriginal of [true, false]) {
    const [a, b] = pair();
    const client = wire(a, 'client');
    const backing = Buffer.alloc(32, 7);
    const task = backing.subarray(8, 24);
    const original = Uint8Array.from(task);
    const pending = client.request(MessageType.TASK_STATUS, {}, { transferId: task });
    const outcome = useOriginal ? pending : assert.rejects(pending, { code: 'UNEXPECTED_RESPONSE' });
    backing.fill(9);
    await until(() => client.stats().controlFrames === 0);
    assert.deepEqual(decodeWrites(a)[0]!.header.transferId, original);
    b.write(serialized(MessageType.TASK_STATUS, FrameFlag.RESPONSE, 1n, { ok: true }, useOriginal ? original : task));
    await outcome;
    assert.equal(client.stats().closed, !useOriginal);
  }
});

test('BEGIN hooks register the returned task before a WINDOW in the same input chunk or Promise continuation', { timeout: 3000 }, async () => {
  for (const type of [MessageType.UPLOAD_BEGIN, MessageType.DOWNLOAD_BEGIN]) {
    const [a, b] = pair();
    const task = new Uint8Array(16).fill(3);
    const routes = new Set<string>(), order: string[] = [];
    const client = wire(a, 'client', { onEvent: frame => {
      assert.equal(frame.header.type, MessageType.WINDOW);
      assert(routes.has(Buffer.from(frame.header.transferId).toString('hex')));
      order.push('window');
    } });
    const pending = client.request(type, {}, { onResponse: frame => {
      routes.add(Buffer.from(frame.header.transferId).toString('hex'));
      order.push('hook');
    } }).then(frame => { order.push('resolved'); return frame; });
    b.write(Buffer.concat([
      serialized(type, FrameFlag.RESPONSE, 1n, { ok: true }, task),
      serialized(MessageType.WINDOW, FrameFlag.EVENT, 0n, { leaseEpoch: '1', sendLimit: '100' }, task),
    ]));
    assert.deepEqual((await pending).header.transferId, task);
    assert.deepEqual(order, ['hook', 'window', 'resolved']);
    assert.equal(client.stats().closed, false);
  }
});

test('BEGIN allows a new task on success but ERROR must retain the zero request transfer ID', { timeout: 3000 }, async () => {
  for (const type of [MessageType.UPLOAD_BEGIN, MessageType.DOWNLOAD_BEGIN]) {
    for (const changedId of [false, true]) {
      const [a, b] = pair();
      let hookCalls = 0;
      const client = wire(a, 'client');
      const pending = client.request(type, {}, { onResponse: frame => {
        // Business rejection remains a normal correlated response, not a hook exception.
        assert.equal(frame.header.type, MessageType.ERROR);
        assert.equal(frame.metadata.code, 'NAME_CONFLICT');
        hookCalls++;
      } });
      const outcome = changedId ? assert.rejects(pending, { code: 'UNEXPECTED_RESPONSE' }) : pending;
      b.write(serialized(MessageType.ERROR, FrameFlag.RESPONSE, 1n, { ok: false, code: 'NAME_CONFLICT' }, new Uint8Array(16).fill(changedId ? 4 : 0)));
      await outcome;
      assert.equal(hookCalls, changedId ? 0 : 1);
      assert.equal(client.stats().closed, changedId);
    }
    const [a, b] = pair();
    const client = wire(a, 'client');
    const pending = client.request(type, {});
    const rejected = assert.rejects(pending, { code: 'BAD_FRAME' });
    const invalid = serialized(type, FrameFlag.RESPONSE, 1n, { ok: true }, new Uint8Array(16).fill(1));
    invalid.fill(0, 24, 40);
    b.write(invalid);
    await rejected;
  }
});

test('a thrown response hook rejects all waiting work and blocks following frames without leaking its exception', { timeout: 3000 }, async () => {
  const [a, b] = pair();
  let events = 0, closures = 0;
  const client = wire(a, 'client', { onEvent: () => { events++; }, onClose: () => { closures++; } });
  const first = client.request(MessageType.UPLOAD_BEGIN, {}, { onResponse: () => { throw new Error('private hook diagnostic'); } });
  const second = client.request(MessageType.PING, {});
  const rejected = Promise.all([
    assert.rejects(first, { code: 'RESPONSE_HOOK_FAILED', message: 'RESPONSE_HOOK_FAILED' }),
    assert.rejects(second, { code: 'RESPONSE_HOOK_FAILED' }),
  ]);
  const task = new Uint8Array(16).fill(5);
  b.write(Buffer.concat([
    serialized(MessageType.UPLOAD_BEGIN, FrameFlag.RESPONSE, 1n, { ok: true }, task),
    serialized(MessageType.WINDOW, FrameFlag.EVENT, 0n, { sendLimit: '10' }, task),
  ]));
  await rejected;
  assert.equal(events, 0);
  assert.equal(closures, 1);
  assert.equal(client.stats().pendingRequests, 0);
  assert.equal(client.stats().activeHandlers, 0);
  assert.equal(client.stats().recvOwnBytes, 0);
  assert.equal(client.signal.aborted, true);
});

test('async response hooks and custom thenables are rejected synchronously without unhandled rejections', { timeout: 3000 }, async () => {
  const outcomes: Array<() => unknown> = [
    () => Promise.resolve(),
    () => Promise.reject(new Error('async hook rejected')),
    () => ({ then: (_resolve: (value?: unknown) => void, reject: (error: Error) => void) => reject(new Error('thenable rejected')) }),
    () => Object.assign(() => {}, { then: (resolve: (value?: unknown) => void) => resolve() }),
  ];
  for (const onResponse of outcomes) {
    const [a, b] = pair();
    let events = 0;
    const client = wire(a, 'client', { onEvent: () => { events++; } });
    const pending = client.request(MessageType.PING, {}, { onResponse });
    const rejected = assert.rejects(pending, { code: 'ASYNC_RESPONSE_HOOK' });
    b.write(Buffer.concat([
      serialized(MessageType.PING, FrameFlag.RESPONSE, 1n, { ok: true }),
      serialized(MessageType.WINDOW, FrameFlag.EVENT, 0n, {}, new Uint8Array(16).fill(1)),
    ]));
    await rejected;
    await delay(2);
    assert.equal(events, 0);
    assert.equal(client.stats().pendingRequests, 0);
  }
});

test('a throwing then getter and a hook that closes its wire both reject instead of resolving', { timeout: 3000 }, async () => {
  for (const closes of [false, true]) {
    const [a, b] = pair();
    const client = wire(a, 'client');
    const pending = client.request(MessageType.PING, {}, { onResponse: () => {
      if (closes) { client.close('HOOK_CLOSED'); return; }
      return { get then(): unknown { throw new Error('getter failed'); } };
    } });
    const rejected = assert.rejects(pending, { code: closes ? 'HOOK_CLOSED' : 'RESPONSE_HOOK_FAILED' });
    b.write(serialized(MessageType.PING, FrameFlag.RESPONSE, 1n, { ok: true }));
    await rejected;
    assert.equal(client.stats().pendingRequests, 0);
    assert.equal(client.stats().closed, true);
  }
});

test('response hooks are captured at admission, run once, and do not run for late or duplicate responses', { timeout: 3000 }, async () => {
  const [a, b] = pair();
  let accepted = 0, late = 0;
  const client = wire(a, 'client');
  const timedOut = client.request(MessageType.PING, {}, { timeoutMs: 25, onResponse: () => { late++; } });
  await assert.rejects(timedOut, { code: 'REQUEST_TIMEOUT' });
  const options = { onResponse: () => { accepted++; } };
  const pending = client.request(MessageType.HELLO, {}, options);
  options.onResponse = () => { throw new Error('caller replaced hook after admission'); };
  b.write(Buffer.concat([
    serialized(MessageType.PING, FrameFlag.RESPONSE, 1n, { ok: true }),
    serialized(MessageType.HELLO, FrameFlag.RESPONSE, 3n, { ok: true }),
    serialized(MessageType.HELLO, FrameFlag.RESPONSE, 3n, { ok: true }),
  ]));
  await pending;
  await until(() => client.stats().duplicateResponses === 1);
  assert.equal(accepted, 1);
  assert.equal(late, 0);
  assert.equal(client.stats().lateResponses, 1);
  assert.equal(client.stats().closed, false);
});

test('invalid response hook options fail before admission without consuming a request ID', { timeout: 2000 }, async () => {
  const [a, b] = pair();
  const client = wire(a, 'client');
  wire(b, 'server');
  for (const onResponse of [null, 1, 'hook', {}, []]) {
    await assert.rejects(client.request(MessageType.PING, {}, { onResponse } as unknown as RequestOptions), { code: 'INVALID_RESPONSE_HOOK' });
  }
  assert.equal(client.stats().pendingRequests, 0);
  assert.equal(client.stats().controlFrames, 0);
  assert.equal((await client.request(MessageType.PING, {})).header.requestId, 1n);
  assert.equal(client.stats().closed, false);
});
