import assert from 'node:assert/strict';
import { afterEach, test } from 'node:test';
import { Duplex } from 'node:stream';
import { setTimeout as delay } from 'node:timers/promises';
import {
  encodeFrame, FrameDecoder, FrameFlag, MessageType, type Frame,
} from '../packages/protocol/src/index.js';
import { WireConnection, type WireConnectionOptions } from '../packages/transport/src/connection.js';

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

function serialized(type: MessageType, flags: FrameFlag, requestId: bigint, metadata: Record<string, string | number | boolean> = {}): Uint8Array {
  return Buffer.concat(encodeFrame({ type, flags, requestId, metadata }).parts);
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
