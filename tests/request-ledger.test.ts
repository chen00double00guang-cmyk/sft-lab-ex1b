import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  FrameFlag, MAX_UINT64, MessageType, ProtocolError, RequestLedger,
  type ProtocolErrorCode,
} from '../packages/protocol/src/index.js';

function throwsCode(operation: () => unknown, code: ProtocolErrorCode): void {
  assert.throws(operation, (error: unknown) => error instanceof ProtocolError && error.code === code);
}
function request(requestId: bigint, type: MessageType = MessageType.PING) {
  return { requestId, type, flags: FrameFlag.REQUEST };
}
function response(requestId: bigint, type: MessageType = MessageType.PING) {
  return { requestId, type, flags: FrameFlag.RESPONSE };
}

test('each endpoint allocates its own parity without sharing the peer high-water mark', () => {
  const client = new RequestLedger('client');
  const server = new RequestLedger('server');
  assert.deepEqual([client.allocate(MessageType.PING), client.allocate(MessageType.PING)], [1n, 3n]);
  assert.deepEqual([server.allocate(MessageType.PING), server.allocate(MessageType.PING)], [2n, 4n]);
  client.acceptRequest(request(2n));
  client.acceptRequest(request(4n));
  server.acceptRequest(request(1n));
  server.acceptRequest(request(3n));
  assert.equal(client.allocate(MessageType.PING), 5n);
  assert.equal(server.allocate(MessageType.PING), 6n);
});

test('peer requests require nonzero increasing IDs with the peer role parity', () => {
  const server = new RequestLedger('server');
  server.acceptRequest(request(5n));
  for (const id of [0n, -1n, 2n, 3n, 5n, MAX_UINT64 + 1n]) {
    throwsCode(() => server.acceptRequest(request(id)), 'BAD_REQUEST_ID');
  }
  server.acceptRequest(request(7n));
  throwsCode(() => server.acceptRequest(response(9n)), 'BAD_FRAME');
  throwsCode(() => server.acceptRequest(request(9n, MessageType.DATA)), 'BAD_FRAME');
  throwsCode(() => server.acceptRequest(request(9n, MessageType.ERROR)), 'BAD_FRAME');
  server.acceptRequest(request(9n));
});

test('responses can arrive out of order and correlate by the originating role', () => {
  const ledger = new RequestLedger('client', { now: () => 0 });
  for (let count = 0; count < 3; count++) ledger.allocate(MessageType.PING);
  for (const id of [5n, 1n, 3n]) {
    const result = ledger.acceptResponse(response(id));
    assert.equal(result.status, 'matched');
    if (result.status !== 'matched') throw new Error('Expected match');
    assert.equal(result.request.requestId, id);
  }
  assert.equal(ledger.pendingCount, 0);
  assert.equal(ledger.tombstoneCount, 3);
});

test('ERROR matches a pending request, but a wrong response never consumes it', () => {
  const ledger = new RequestLedger('client');
  const id = ledger.allocate(MessageType.HELLO);
  throwsCode(() => ledger.acceptResponse(response(id, MessageType.PING)), 'UNEXPECTED_RESPONSE');
  assert.equal(ledger.pendingCount, 1);
  assert.equal(ledger.acceptResponse(response(id, MessageType.ERROR)).status, 'matched');
  assert.equal(ledger.pendingCount, 0);
  assert.equal(ledger.acceptResponse(response(id, MessageType.HELLO)).status, 'duplicate');
  throwsCode(() => ledger.acceptResponse(response(id, MessageType.PING)), 'UNEXPECTED_RESPONSE');
});

test('duplicate and unknown responses cannot settle another request', () => {
  const ledger = new RequestLedger('client');
  const first = ledger.allocate(MessageType.PING);
  const second = ledger.allocate(MessageType.PING);
  assert.equal(ledger.acceptResponse(response(first)).status, 'matched');
  assert.deepEqual(ledger.acceptResponse(response(first)), { status: 'duplicate', requestId: first });
  assert.equal(ledger.pendingCount, 1);
  throwsCode(() => ledger.acceptResponse(response(99n)), 'UNEXPECTED_RESPONSE');
  throwsCode(() => ledger.acceptResponse(response(0n)), 'BAD_REQUEST_ID');
  throwsCode(() => ledger.acceptResponse(response(2n)), 'BAD_REQUEST_ID');
  throwsCode(() => ledger.acceptResponse(request(second)), 'BAD_FRAME');
  assert.equal(ledger.acceptResponse(response(second)).status, 'matched');
});

test('timeouts release capacity once and late responses remain distinguishable', () => {
  let now = 100;
  const ledger = new RequestLedger('client', { now: () => now, maxPending: 1 });
  const id = ledger.allocate(MessageType.PING, 10);
  now = 109;
  assert.deepEqual(ledger.expire(), []);
  now = 110;
  assert.deepEqual(ledger.expire(), [{ requestId: id, type: MessageType.PING, deadlineMs: 110 }]);
  assert.deepEqual(ledger.expire(), []);
  assert.equal(ledger.pendingCount, 0);
  assert.deepEqual(ledger.acceptResponse(response(id)), { status: 'late', requestId: id });
  assert.deepEqual(ledger.acceptResponse(response(id)), { status: 'late', requestId: id });
  assert.equal(ledger.allocate(MessageType.PING), 3n);
});

test('response-first ordering at the deadline settles exactly once', () => {
  let now = 0;
  const ledger = new RequestLedger('client', { now: () => now });
  const id = ledger.allocate(MessageType.PING, 10);
  now = 10;
  assert.equal(ledger.acceptResponse(response(id)).status, 'matched');
  assert.deepEqual(ledger.expire(), []);
  assert.equal(ledger.acceptResponse(response(id)).status, 'duplicate');
});

test('tombstones have bounded capacity and TTL without allowing ID reuse', () => {
  let now = 0;
  const ledger = new RequestLedger('client', { now: () => now, maxTombstones: 2, tombstoneTtlMs: 10 });
  for (const expected of [1n, 3n, 5n]) {
    const id = ledger.allocate(MessageType.PING);
    assert.equal(id, expected);
    ledger.acceptResponse(response(id));
  }
  assert.equal(ledger.tombstoneCount, 2);
  throwsCode(() => ledger.acceptResponse(response(1n)), 'UNEXPECTED_RESPONSE');
  assert.equal(ledger.acceptResponse(response(3n)).status, 'duplicate');
  now = 10;
  assert.equal(ledger.tombstoneCount, 0);
  throwsCode(() => ledger.acceptResponse(response(5n)), 'UNEXPECTED_RESPONSE');
  assert.equal(ledger.allocate(MessageType.PING), 7n);
});

test('pending budget rejects excess allocation without consuming an ID', () => {
  const ledger = new RequestLedger('client', { maxPending: 1 });
  assert.equal(ledger.allocate(MessageType.PING), 1n);
  throwsCode(() => ledger.allocate(MessageType.PING), 'REQUEST_LIMIT');
  ledger.acceptResponse(response(1n));
  assert.equal(ledger.allocate(MessageType.PING), 3n);
  const defaults = new RequestLedger('server');
  for (let index = 0; index < 32; index++) defaults.allocate(MessageType.PING);
  assert.equal(defaults.pendingCount, 32);
  throwsCode(() => defaults.allocate(MessageType.PING), 'REQUEST_LIMIT');
});

test('ID exhaustion never wraps for either role', () => {
  for (const [role, last] of [['client', MAX_UINT64], ['server', MAX_UINT64 - 1n]] as const) {
    const ledger = new RequestLedger(role, { initialRequestId: last });
    assert.equal(ledger.allocate(MessageType.PING), last);
    assert.equal(ledger.acceptResponse(response(last)).status, 'matched');
    throwsCode(() => ledger.allocate(MessageType.PING), 'REQUEST_ID_EXHAUSTED');
  }
  assert.equal(new RequestLedger('client').allocate(MessageType.PING), 1n);
});

test('ledger rejects invalid configuration and non-request types', () => {
  for (const maxPending of [0, -1, 1.5, 33, Infinity]) {
    assert.throws(() => new RequestLedger('client', { maxPending }), RangeError);
  }
  assert.throws(() => new RequestLedger('client', { maxTombstones: 129 }), RangeError);
  assert.throws(() => new RequestLedger('client', { tombstoneTtlMs: 30_001 }), RangeError);
  for (const id of [0n, 2n, -1n, MAX_UINT64 + 1n]) {
    throwsCode(() => new RequestLedger('client', { initialRequestId: id }), 'BAD_REQUEST_ID');
  }
  const ledger = new RequestLedger('client');
  for (const type of [MessageType.DATA, MessageType.CHECKPOINT, MessageType.WINDOW, MessageType.TASK_EVENT, MessageType.ERROR]) {
    throwsCode(() => ledger.allocate(type), 'BAD_FRAME');
  }
  for (const timeout of [0, -1, 0.5, Infinity]) assert.throws(() => ledger.allocate(MessageType.PING, timeout), RangeError);
  assert.throws(() => new RequestLedger('client', { now: () => NaN }).allocate(MessageType.PING), RangeError);
  assert.equal(ledger.allocate(MessageType.PING), 1n);
});
