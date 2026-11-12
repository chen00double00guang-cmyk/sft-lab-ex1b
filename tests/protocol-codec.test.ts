import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  encodeFrame, encodeStrictJson, FrameDecoder, FrameFlag, HEADER_BYTES,
  MAX_FRAME_BYTES, MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_METADATA_BYTES,
  MAX_PAYLOAD_BYTES, MAX_UINT64, MessageType, parseStrictJson, parseUInt64,
  ProtocolError, type Frame, type FrameInput, type JsonObject, type ProtocolErrorCode,
} from '../packages/protocol/src/index.js';

// Hand-written independent vectors. Do not generate these with the production encoder.
const helloGolden = Buffer.from([
  '53465431', '01', '01', '0000', '00000002', '00000000', '0000000000000001',
  '00000000000000000000000000000000', '0000000000000000', '7b7d',
].join(''), 'hex');
const dataGolden = Buffer.from([
  '53465431', '01', '22', '0002', '00000002', '00000003', '0000000000000000',
  '00112233445566778899aabbccddeeff', '0102030405060708', '7b7d', '00ff01',
].join(''), 'hex');
const transferId = Uint8Array.from(Buffer.from('00112233445566778899aabbccddeeff', 'hex'));
const helloInput: FrameInput = {
  type: MessageType.HELLO, flags: FrameFlag.REQUEST, requestId: 1n, metadata: {},
};

function throwsCode(operation: () => unknown, code: ProtocolErrorCode): void {
  assert.throws(operation, (error: unknown) => error instanceof ProtocolError && error.code === code);
}

function packed(input: FrameInput): Buffer {
  return Buffer.concat(encodeFrame(input).parts);
}

function decode(bytes: Uint8Array): Frame {
  const decoder = new FrameDecoder();
  const result = decoder.consume(bytes);
  assert.equal(result.status, 'frame');
  assert.equal(result.consumed, bytes.byteLength);
  if (result.status !== 'frame') throw new Error('Expected frame');
  decoder.end();
  return result.frame;
}

function rawJson(value: string | Uint8Array): Buffer {
  const body = typeof value === 'string' ? Buffer.from(value) : Buffer.from(value);
  const header = Buffer.from(helloGolden.subarray(0, HEADER_BYTES));
  header.writeUInt32BE(body.byteLength, 8);
  return Buffer.concat([header, body]);
}

function json(value: string): JsonObject { return parseStrictJson(Buffer.from(value)); }

test('golden HELLO has the exact 48-byte header and object metadata', () => {
  assert.equal(helloGolden.byteLength, 50);
  assert.deepEqual(packed(helloInput), helloGolden);
  const frame = decode(helloGolden);
  assert.equal(frame.header.type, MessageType.HELLO);
  assert.equal(frame.header.flags, FrameFlag.REQUEST);
  assert.equal(frame.header.requestId, 1n);
  assert.equal(frame.header.offset, 0n);
  assert.equal(frame.header.metadataLength, 2);
  assert.equal(frame.payload.byteLength, 0);
  assert.equal(Object.getPrototypeOf(frame.metadata), null);
});

test('golden DATA preserves binary payload, UUID and 64-bit big-endian offset', () => {
  const frame = decode(dataGolden);
  assert.deepEqual(frame.header.transferId, transferId);
  assert.equal(frame.header.offset, 0x0102030405060708n);
  assert.equal(frame.header.requestId, 0n);
  assert.deepEqual([...frame.payload], [0, 255, 1]);
  assert.deepEqual(packed({
    type: MessageType.DATA, flags: FrameFlag.EVENT, requestId: 0n,
    transferId, offset: 0x0102030405060708n, metadata: {}, payload: new Uint8Array([0, 255, 1]),
  }), dataGolden);
});

test('every split boundary and byte-wise feeding preserve Unicode and binary data', () => {
  const bytes = packed({
    type: MessageType.DATA, flags: FrameFlag.EVENT, requestId: 0n, transferId,
    metadata: { leaseEpoch: '1', name: '中文😀', escaped: '"\\\n' },
    payload: new Uint8Array([0, 1, 0xff, 0x53, 0x46, 0x54, 0x31]),
  });
  for (let cut = 1; cut < bytes.byteLength; cut++) {
    const decoder = new FrameDecoder();
    const first = decoder.consume(bytes.subarray(0, cut));
    assert.equal(first.status, 'need-more', `cut ${cut}`);
    assert.equal(first.consumed, cut);
    const second = decoder.consume(bytes.subarray(cut));
    assert.equal(second.status, 'frame', `cut ${cut}`);
    if (second.status !== 'frame') throw new Error('Expected frame');
    assert.equal(second.frame.metadata.name, '中文😀');
    assert.deepEqual([...second.frame.payload], [0, 1, 255, 83, 70, 84, 49]);
    decoder.end();
  }
  const decoder = new FrameDecoder();
  for (let index = 0; index < bytes.byteLength; index++) {
    const result = decoder.consume(bytes.subarray(index, index + 1));
    assert.equal(result.consumed, 1);
    assert.equal(result.status, index === bytes.byteLength - 1 ? 'frame' : 'need-more');
  }
  decoder.end();
});

test('coalesced frames return exactly one frame and never retain the large input', () => {
  const input = Buffer.concat([dataGolden, ...Array.from({ length: 1000 }, () => helloGolden)]);
  const decoder = new FrameDecoder();
  const first = decoder.consume(input);
  assert.equal(first.status, 'frame');
  assert.equal(first.consumed, dataGolden.byteLength);
  if (first.status !== 'frame') throw new Error('Expected frame');
  assert.equal(first.frame.payload.buffer.byteLength, 3);
  assert.equal(first.frame.header.transferId.buffer.byteLength, 16);
  assert.equal(decoder.bufferedBytes, 0);
  assert.equal(decoder.allocatedBytes, HEADER_BYTES);
  input.fill(0, 0, first.consumed);
  assert.deepEqual([...first.frame.payload], [0, 255, 1]);
  let cursor = first.consumed;
  let frames = 1;
  while (cursor < input.byteLength) {
    const result = decoder.consume(input.subarray(cursor));
    assert.equal(result.status, 'frame');
    assert.equal(result.consumed, helloGolden.byteLength);
    cursor += result.consumed;
    frames++;
  }
  assert.equal(frames, 1001);
  assert.deepEqual(decoder.consume(new Uint8Array()), { status: 'need-more', consumed: 0 });
  decoder.end();
});

test('a full frame followed by a partial frame reports exact consumed bytes', () => {
  const decoder = new FrameDecoder();
  const bytes = Buffer.concat([helloGolden, dataGolden.subarray(0, 49)]);
  const first = decoder.consume(bytes);
  assert.equal(first.status, 'frame');
  assert.equal(first.consumed, 50);
  assert.deepEqual(decoder.consume(bytes.subarray(first.consumed)), { status: 'need-more', consumed: 49 });
  const last = decoder.consume(dataGolden.subarray(49));
  assert.equal(last.status, 'frame');
  assert.equal(last.consumed, dataGolden.byteLength - 49);
  decoder.end();
});

test('maximum metadata and payload fit with bounded parser ownership', () => {
  const value = '中'.repeat(Math.floor((MAX_METADATA_BYTES - 8) / 3))
    + 'x'.repeat((MAX_METADATA_BYTES - 8) % 3);
  const metadata = { x: value };
  assert.equal(encodeStrictJson(metadata).byteLength, MAX_METADATA_BYTES);
  const bytes = packed({
    type: MessageType.DATA, flags: FrameFlag.EVENT, requestId: 0n, transferId,
    metadata, payload: new Uint8Array(MAX_PAYLOAD_BYTES).fill(0xa5),
  });
  assert.equal(bytes.byteLength, MAX_FRAME_BYTES);
  const decoder = new FrameDecoder();
  const head = decoder.consume(bytes.subarray(0, HEADER_BYTES));
  assert.equal(head.status, 'need-more');
  assert.equal(decoder.bufferedBytes, HEADER_BYTES);
  assert.equal(decoder.allocatedBytes, MAX_FRAME_BYTES + 16);
  const result = decoder.consume(bytes.subarray(HEADER_BYTES));
  assert.equal(result.status, 'frame');
  if (result.status !== 'frame') throw new Error('Expected frame');
  assert.equal(result.frame.metadata.x, value);
  assert.equal(result.frame.payload.byteLength, MAX_PAYLOAD_BYTES);
  assert.equal(decoder.allocatedBytes, HEADER_BYTES);
  throwsCode(() => encodeStrictJson({ x: `${value}x` }), 'LIMIT_EXCEEDED');
});

test('invalid announced lengths fail after the header, before body allocation', () => {
  for (const [position, length] of [[8, 0], [8, 1], [8, 16385], [8, 0xffffffff], [12, 65537], [12, 0xffffffff]]) {
    const header = Buffer.from(dataGolden.subarray(0, HEADER_BYTES));
    header.writeUInt32BE(length!, position!);
    const decoder = new FrameDecoder();
    throwsCode(() => decoder.consume(header), 'LIMIT_EXCEEDED');
    assert.equal(decoder.failed, true);
    assert.equal(decoder.allocatedBytes, HEADER_BYTES);
    throwsCode(() => decoder.consume(helloGolden), 'DECODER_CLOSED');
  }
});

test('bad header fields and illegal flag/ID/payload combinations are rejected', () => {
  const cases: Array<(bytes: Buffer) => void> = [
    bytes => { bytes[0] = 0; },
    bytes => { bytes[5] = 0xfe; },
    bytes => { bytes.writeUInt16BE(3, 6); },
    bytes => { bytes.writeUInt16BE(2, 6); },
    bytes => { bytes.writeBigUInt64BE(0n, 16); },
    bytes => { bytes[24] = 1; },
    bytes => { bytes.writeBigUInt64BE(1n, 40); },
    bytes => { bytes.writeUInt32BE(1, 12); },
  ];
  for (const mutate of cases) {
    const bytes = Buffer.from(helloGolden);
    mutate(bytes);
    throwsCode(() => new FrameDecoder().consume(bytes), 'BAD_FRAME');
  }
  const version = Buffer.from(helloGolden);
  version[4] = 2;
  throwsCode(() => new FrameDecoder().consume(version), 'UNSUPPORTED_VERSION');
  for (const mutate of [
    (bytes: Buffer) => { bytes.writeUInt16BE(0, 6); },
    (bytes: Buffer) => { bytes.writeBigUInt64BE(1n, 16); },
    (bytes: Buffer) => { bytes.fill(0, 24, 40); },
    (bytes: Buffer) => { bytes.writeUInt32BE(0, 12); },
    (bytes: Buffer) => { bytes.writeBigUInt64BE(MAX_UINT64, 40); },
  ]) {
    const bytes = Buffer.from(dataGolden);
    mutate(bytes);
    throwsCode(() => new FrameDecoder().consume(bytes), 'BAD_FRAME');
  }
});

test('ERROR flags and BEGIN task identifiers obey framing scope', () => {
  for (const flags of [FrameFlag.RESPONSE, FrameFlag.EVENT]) {
    const frame = decode(packed({
      type: MessageType.ERROR, flags, requestId: flags === FrameFlag.EVENT ? 0n : 1n, metadata: {},
    }));
    assert.equal(frame.header.type, MessageType.ERROR);
  }
  throwsCode(() => encodeFrame({ ...helloInput, type: MessageType.ERROR }), 'BAD_FRAME');
  assert.equal(decode(packed({ ...helloInput, type: MessageType.UPLOAD_BEGIN })).header.transferId.every(x => x === 0), true);
  throwsCode(() => encodeFrame({ ...helloInput, type: MessageType.UPLOAD_BEGIN, transferId }), 'BAD_FRAME');
  throwsCode(() => encodeFrame({ ...helloInput, type: MessageType.UPLOAD_BEGIN, flags: FrameFlag.RESPONSE }), 'BAD_FRAME');
  decode(packed({ ...helloInput, type: MessageType.UPLOAD_BEGIN, flags: FrameFlag.RESPONSE, transferId }));
});

test('uint64 values retain precision and canonical decimal parsing rejects aliases', () => {
  for (const value of [0n, (1n << 53n) - 1n, 1n << 53n, (1n << 53n) + 1n, MAX_UINT64]) {
    assert.equal(parseUInt64(value.toString()), value);
    const frame = decode(packed({
      type: MessageType.CHECKPOINT, flags: FrameFlag.EVENT, requestId: 0n, transferId,
      offset: value, metadata: {},
    }));
    assert.equal(frame.header.offset, value);
  }
  assert.equal(decode(packed({ ...helloInput, requestId: MAX_UINT64 })).header.requestId, MAX_UINT64);
  for (const value of ['', '-1', '+1', '01', '1.0', '1e3', ' 1', '1 ', '１', '18446744073709551616', '9'.repeat(100), 1, null]) {
    throwsCode(() => parseUInt64(value), 'BAD_FRAME');
  }
  for (const id of [-1n, MAX_UINT64 + 1n]) throwsCode(() => encodeFrame({ ...helloInput, requestId: id }), 'BAD_FRAME');
  throwsCode(() => encodeFrame({ ...helloInput, transferId: new Uint8Array(15) }), 'BAD_FRAME');
});

test('EOF accepts only a complete frame boundary and closes the decoder', () => {
  for (let length = 1; length < dataGolden.byteLength; length++) {
    const decoder = new FrameDecoder();
    decoder.consume(dataGolden.subarray(0, length));
    throwsCode(() => decoder.end(), 'TRUNCATED_FRAME');
    assert.equal(decoder.failed, true);
    assert.equal(decoder.allocatedBytes, HEADER_BYTES);
  }
  const empty = new FrameDecoder();
  assert.deepEqual(empty.consume(new Uint8Array()), { status: 'need-more', consumed: 0 });
  empty.end();
  throwsCode(() => empty.consume(helloGolden), 'DECODER_CLOSED');
  throwsCode(() => empty.end(), 'DECODER_CLOSED');
});

test('strict JSON rejects decoded duplicate keys without confusing scopes or values', () => {
  for (const source of ['{"a":1,"a":2}', '{"x":{"a":1,"a":2}}', '{"a":1,"\\u0061":2}', '{"a":1,"a":2,"secret":"never echo"}']) {
    throwsCode(() => json(source), 'BAD_JSON');
  }
  const result = json('{"x":{"a":1},"y":{"a":2},"s":"\\"a\\":3","__proto__":{"polluted":true}}');
  assert.equal(Object.getPrototypeOf(result), null);
  assert.equal(Object.hasOwn(result, '__proto__'), true);
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
  assert.equal(result.s, '"a":3');
  assert.equal(Object.getPrototypeOf(result.x), null);
});

test('strict UTF-8 rejects malformed sequences and BOM, including through framing', () => {
  const invalid = [
    [0xc0, 0xaf], [0x80], [0xe4, 0xb8], [0xed, 0xa0, 0x80], [0xf4, 0x90, 0x80, 0x80],
  ];
  for (const bytes of invalid) {
    throwsCode(() => parseStrictJson(new Uint8Array(bytes)), 'BAD_UTF8');
    const decoder = new FrameDecoder();
    throwsCode(() => decoder.consume(rawJson(new Uint8Array([0x7b, ...bytes, 0x7d]))), 'BAD_UTF8');
    assert.equal(decoder.failed, true);
  }
  throwsCode(() => parseStrictJson(Buffer.from('\ufeff{}')), 'BAD_JSON');
  assert.equal(json('{"name":"中文😀"}').name, '中文😀');
});

test('JSON grammar, non-object roots, unsafe numbers and unpaired surrogates are rejected', () => {
  for (const source of [
    '', ' ', '[]', 'null', '1', 'true', '"x"', '{}{}', '{} trailing', '{/*x*/}', '{"a":1,}',
    '{a:1}', '{"a":01}', '{"a":+1}', '{"a":.5}', '{"a":1.}', '{"a":1e}',
    '{"a":NaN}', '{"a":Infinity}', '{"a":1e309}', '{"a":9007199254740992}',
    '{"a":"unterminated}', '{"a":"\\x00"}', '{"a":"\\u12"}', '{"a":"\n"}',
    '{"a":"\\ud800"}', '{"a":"\\udc00"}', '{"a":"\\ud800x"}',
    '{"a":[1,]}', '{"a":falsex}', '{"a":}', '{"a" 1}',
  ]) throwsCode(() => json(source), 'BAD_JSON');
  assert.equal(json('{"n":-1.25e2,"yes":true,"no":false,"none":null}').n, -125);
  assert.equal(json('{"s":"\\ud83d\\ude00"}').s, '😀');
});

test('JSON depth and node budgets accept the boundary and reject one more', () => {
  const nested = (depth: number): string => '{"a":'.repeat(depth - 1) + '{}' + '}'.repeat(depth - 1);
  json(nested(MAX_JSON_DEPTH));
  throwsCode(() => json(nested(MAX_JSON_DEPTH + 1)), 'LIMIT_EXCEEDED');
  json(JSON.stringify({ a: Array.from({ length: MAX_JSON_NODES - 2 }, () => null) }));
  throwsCode(() => json(JSON.stringify({ a: Array.from({ length: MAX_JSON_NODES - 1 }, () => null) })), 'LIMIT_EXCEEDED');
  assert.deepEqual(Object.keys(parseStrictJson(Buffer.from('{}'), { maxDepth: 1, maxNodes: 1 })), []);
  throwsCode(() => parseStrictJson(Buffer.from('{"a":1}'), { maxDepth: 1 }), 'LIMIT_EXCEEDED');
});

test('encoder rejects values stringify would drop or transform and never calls getters', () => {
  const invalid: unknown[] = [
    { a: undefined }, { a: () => 1 }, { a: 1n }, { a: NaN }, { a: Infinity },
    { a: new Date() }, { a: '\ud800' }, { a: new Array(1) }, { a: Symbol('x') },
    { a: 9007199254740992 }, [], null,
  ];
  const cycle: Record<string, unknown> = {};
  cycle.self = cycle;
  invalid.push(cycle);
  let called = false;
  invalid.push(Object.defineProperty({}, 'a', { enumerable: true, get() { called = true; return 1; } }));
  for (const value of invalid) throwsCode(() => encodeStrictJson(value as JsonObject), 'BAD_JSON');
  assert.equal(called, false);
  const valid = json('{"a":[true,false,null,1.5,"中文😀"],"__proto__":{}}');
  assert.deepEqual(parseStrictJson(encodeStrictJson(valid)), valid);
});

test('configurations can reduce budgets but cannot disable protocol caps', () => {
  for (const maxBytes of [0, -1, 1.5, Infinity, MAX_METADATA_BYTES + 1]) {
    assert.throws(() => new FrameDecoder({ maxBytes }), RangeError);
  }
  assert.throws(() => new FrameDecoder({ maxDepth: MAX_JSON_DEPTH + 1 }), RangeError);
  assert.throws(() => new FrameDecoder({ maxNodes: MAX_JSON_NODES + 1 }), RangeError);
  assert.throws(() => new FrameDecoder({ maxPayloadBytes: MAX_PAYLOAD_BYTES + 1 }), RangeError);
  throwsCode(() => new FrameDecoder({ maxPayloadBytes: 2 }).consume(dataGolden), 'LIMIT_EXCEEDED');
});

test('fixed-seed random fragmentation and malformed byte inputs stay bounded', () => {
  let state = 0x12345678;
  const random = (): number => {
    state ^= state << 13; state ^= state >>> 17; state ^= state << 5;
    return state >>> 0;
  };
  for (let round = 0; round < 100; round++) {
    const bytes = packed({ ...helloInput, requestId: BigInt(round * 2 + 1), metadata: { n: round, x: '中'.repeat(random() % 20) } });
    const decoder = new FrameDecoder();
    let cursor = 0;
    while (cursor < bytes.byteLength) {
      const end = Math.min(cursor + (random() % 17) + 1, bytes.byteLength);
      const result = decoder.consume(bytes.subarray(cursor, end));
      assert.ok(result.consumed > 0);
      cursor += result.consumed;
      assert.ok(decoder.allocatedBytes <= MAX_FRAME_BYTES + 16);
      if (result.status === 'frame') assert.equal(result.frame.metadata.n, round);
    }
    decoder.end();
  }
  for (let round = 0; round < 200; round++) {
    const bytes = Uint8Array.from({ length: (random() % 120) + 1 }, () => random() & 0xff);
    const decoder = new FrameDecoder();
    assert.throws(() => { decoder.consume(bytes); decoder.end(); }, ProtocolError);
    assert.ok(decoder.allocatedBytes <= MAX_FRAME_BYTES + 16);
  }
});
