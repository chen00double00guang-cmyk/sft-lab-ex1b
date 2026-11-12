import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  EMPTY_SHA256, encodeFrame, FrameDecoder, FrameFlag, MAX_METADATA_BYTES, MAX_UINT64, MessageType,
  parseResumeRequestMetadata, ProtocolError, validateG2Request, validateG2Response, validateResumeRequest, validateResumeResponse,
  type EndpointRole, type Frame, type JsonObject, type JsonValue,
} from '../packages/protocol/src/index.js';

const taskId = '00112233-4455-6677-8899-aabbccddeeff';
const dirId = '11112233-4455-6677-8899-aabbccddeeff';
const fileId = '22112233-4455-6677-8899-aabbccddeeff';
const objectId = '33112233-4455-6677-8899-aabbccddeeff';
const clientOperationId = '44112233-4455-6677-8899-aabbccddeeff';
const resumeOperationId = '55112233-4455-6677-8899-aabbccddeeff';
const connectionId = '66112233-4455-6677-8899-aabbccddeeff';
const transferId = Uint8Array.from(Buffer.from(taskId.replaceAll('-', ''), 'hex'));
const hash = 'a'.repeat(64), prefix = 'b'.repeat(64);
const success = { ok: true, code: 'OK', message: '', retryable: false };
const failure = { ok: false, code: 'STALE_LEASE', message: '任务租约已更新', retryable: true };
const file = { fileId, dirId, objectId, version: '1', name: '断点文件.txt', size: '1024', sha256: hash, committedAtMs: 10 };
const commonTask = { transferId: taskId, clientOperationId, state: 'READY', taskRevision: '2', name: file.name,
  size: file.size, sha256: hash, durableOffset: '512', durablePrefixSha256: prefix, leaseEpoch: '2',
  createdAtMs: 0, updatedAtMs: 10, expiresAtMs: 1000, error: null };
const upload = { ...commonTask, direction: 'upload', dirId, file: null, reservation: 'HELD' };
const download = { ...commonTask, direction: 'download', file };
const lease = { leaseEpoch: '2', connectionId, startOffset: '512' };
const resumeCommon = { resumeOperationId, expectedLeaseEpoch: '1', clientOperationId, size: '1024', sha256: hash };
const uploadRequest = { ...resumeCommon, direction: 'upload' };
const downloadRequest = { ...resumeCommon, direction: 'download', objectId, version: '1', durableOffset: '512', durablePrefixSha256: prefix };

interface Fixture { label: string; type: MessageType; flags: FrameFlag; metadata: JsonObject }
const fixtures: Fixture[] = [
  { label: 'PAUSE request', type: MessageType.PAUSE, flags: FrameFlag.REQUEST, metadata: { phase: 'request', leaseEpoch: '1' } },
  { label: 'PAUSE confirm', type: MessageType.PAUSE, flags: FrameFlag.REQUEST, metadata: { phase: 'confirm', leaseEpoch: '1', durableOffset: '512', durablePrefixSha256: prefix } },
  { label: 'upload PAUSE response', type: MessageType.PAUSE, flags: FrameFlag.RESPONSE, metadata: { ...success, task: { ...upload, state: 'PAUSED' } } },
  { label: 'download PAUSE barrier', type: MessageType.PAUSE, flags: FrameFlag.RESPONSE, metadata: { ...success, task: { ...download, state: 'PAUSING' } } },
  { label: 'upload RESUME request', type: MessageType.RESUME, flags: FrameFlag.REQUEST, metadata: uploadRequest },
  { label: 'download RESUME request', type: MessageType.RESUME, flags: FrameFlag.REQUEST, metadata: downloadRequest },
  { label: 'upload RESUME response', type: MessageType.RESUME, flags: FrameFlag.RESPONSE, metadata: { ...success, resumeOperationId, task: upload, lease } },
  { label: 'download RESUME response', type: MessageType.RESUME, flags: FrameFlag.RESPONSE, metadata: { ...success, resumeOperationId, task: download, lease } },
  { label: 'ERROR response', type: MessageType.ERROR, flags: FrameFlag.RESPONSE, metadata: failure },
];
function fixture(label: string): Fixture {
  const result = fixtures.find(item => item.label === label);
  assert(result, label);
  return result;
}
function make(input: Fixture, metadata = input.metadata, sender: EndpointRole = input.flags === FrameFlag.REQUEST ? 'client' : 'server'): Frame {
  const origin = input.flags === FrameFlag.RESPONSE ? (sender === 'client' ? 'server' : 'client') : sender;
  const bytes = Buffer.concat(encodeFrame({ type: input.type, flags: input.flags, requestId: origin === 'client' ? 1n : 2n,
    transferId, metadata }).parts);
  const decoded = new FrameDecoder().consume(bytes);
  assert.equal(decoded.status, 'frame');
  if (decoded.status !== 'frame') throw new Error('Incomplete fixture');
  return decoded.frame;
}
function check(input: Fixture, metadata = input.metadata, frame = make(input, metadata)) {
  return input.flags === FrameFlag.REQUEST ? validateResumeRequest(frame, 'client') : validateResumeResponse(frame, 'server');
}
function bad(run: () => unknown): void { assert.throws(run, (error: unknown) => error instanceof ProtocolError); }
type Path = Array<string | number>;
function objectPaths(value: JsonValue, path: Path = []): Path[] {
  if (value === null || typeof value !== 'object') return [];
  if (Array.isArray(value)) return value.flatMap((item, index) => objectPaths(item, [...path, index]));
  return [path, ...Object.entries(value).flatMap(([key, item]) => objectPaths(item, [...path, key]))];
}
function at(root: JsonObject, path: Path): JsonObject {
  let value: JsonValue = root;
  for (const part of path) {
    if (value === null || typeof value !== 'object') throw new Error('Invalid fixture path');
    value = Array.isArray(value) ? value[Number(part)]! : value[String(part)]!;
  }
  if (value === null || Array.isArray(value) || typeof value !== 'object') throw new Error('Expected fixture object');
  return value;
}

for (const input of fixtures) test(`${input.label} survives the real codec and returns validated metadata`, () => {
  assert.deepEqual(check(input).metadata, input.metadata);
});

test('every object rejects missing fields, unknown fields and incompatible scalar/container types', () => {
  for (const input of fixtures) for (const path of objectPaths(input.metadata)) {
    const extra = structuredClone(input.metadata);
    at(extra, path).__unknown = true;
    bad(() => check(input, extra));
    for (const [key, value] of Object.entries(at(input.metadata, path))) {
      const missing = structuredClone(input.metadata);
      delete at(missing, path)[key];
      bad(() => check(input, missing));
      const changed = structuredClone(input.metadata);
      at(changed, path)[key] = value === null ? [] : typeof value === 'number' ? '1' : typeof value === 'boolean' ? 'false' : 1;
      bad(() => check(input, changed));
    }
  }
});

test('PAUSE/RESUME require client requests and server responses even with valid reversed request parity', () => {
  for (const input of fixtures) {
    const sender = input.flags === FrameFlag.REQUEST ? 'server' : 'client';
    const frame = make(input, input.metadata, sender);
    bad(() => input.flags === FrameFlag.REQUEST ? validateResumeRequest(frame, sender) : validateResumeResponse(frame, sender));
  }
});

test('constructed control frames cannot bypass flags, request IDs, task IDs, zero offsets and byte budgets', () => {
  for (const input of fixtures) {
    const frame = make(input);
    const changes = [
      { flags: 99 }, { flags: FrameFlag.EVENT }, { requestId: 0n }, { requestId: 2n }, { requestId: -1n }, { requestId: MAX_UINT64 + 1n },
      { transferId: new Uint8Array(15) }, { offset: 1n }, { offset: -1n }, { offset: MAX_UINT64 + 1n },
      { metadataLength: 1 }, { metadataLength: MAX_METADATA_BYTES + 1 }, { metadataLength: 2.5 },
      { payloadLength: 1 }, { payloadLength: -1 },
    ];
    for (const change of changes) bad(() => check(input, input.metadata, { ...frame, header: { ...frame.header, ...change } } as Frame));
    if (input.type !== MessageType.ERROR) bad(() => check(input, input.metadata, { ...frame, header: { ...frame.header, transferId: new Uint8Array(16) } }));
    bad(() => check(input, input.metadata, { ...frame, header: { ...frame.header, payloadLength: 1 }, payload: new Uint8Array([42]) }));
  }
});

test('independent schemas leave G2 routes unchanged and reject unrelated messages or wrong frame classes', () => {
  for (const input of fixtures) {
    const frame = make(input);
    if (input.type !== MessageType.ERROR) bad(() => input.flags === FrameFlag.REQUEST ? validateG2Request(frame, 'client') : validateG2Response(frame, 'server'));
    bad(() => input.flags === FrameFlag.REQUEST ? validateResumeResponse(frame, 'server') : validateResumeRequest(frame, 'client'));
  }
  for (const type of [MessageType.HELLO, MessageType.AUTH_PASSWORD, MessageType.TASK_STATUS, MessageType.CANCEL, MessageType.FINISH, MessageType.TASK_EVENT]) {
    const request = make(fixture('PAUSE request')), response = make(fixture('upload PAUSE response'));
    bad(() => validateResumeRequest({ ...request, header: { ...request.header, type } }, 'client'));
    bad(() => validateResumeResponse({ ...response, header: { ...response.header, type } }, 'server'));
  }
});

test('PAUSE request phases have exclusive fields and confirm validates its zero-prefix checkpoint', () => {
  const request = fixture('PAUSE request'), confirm = fixture('PAUSE confirm');
  for (const phase of ['', 'REQUEST', 'paused', 1, null]) bad(() => check(request, { ...request.metadata, phase }));
  for (const key of ['durableOffset', 'durablePrefixSha256', 'transferId', 'size']) bad(() => check(request, { ...request.metadata, [key]: '0' }));
  check(confirm, { ...confirm.metadata, durableOffset: '0', durablePrefixSha256: EMPTY_SHA256 });
  bad(() => check(confirm, { ...confirm.metadata, durableOffset: '0' }));
  // Task size/direction are not present in this frame: the coordinator must bind the confirmation.
  check(confirm, { ...confirm.metadata, durableOffset: MAX_UINT64.toString() });
  for (const input of [request, confirm]) bad(() => check(input, { ...input.metadata, leaseEpoch: '0' }));
});

test('RESUME variants keep task identity in the header and reject upload offsets and opposite-direction fields', () => {
  const up = fixture('upload RESUME request'), down = fixture('download RESUME request');
  for (const direction of ['', 'UPLOAD', 1, null]) bad(() => check(up, { ...up.metadata, direction }));
  for (const key of ['objectId', 'version', 'durableOffset', 'durablePrefixSha256', 'dirId', 'leaseEpoch', 'transferId']) {
    bad(() => check(up, { ...up.metadata, [key]: '1' }));
  }
  for (const key of ['dirId', 'fileId', 'leaseEpoch', 'transferId', 'name']) bad(() => check(down, { ...down.metadata, [key]: '1' }));
  bad(() => check(down, { ...down.metadata, direction: 'upload' }));
  bad(() => check(up, { ...up.metadata, direction: 'download' }));
});

test('the standalone RESUME parser enforces the same strict contract at durable command boundaries', () => {
  for (const request of [uploadRequest, downloadRequest]) {
    assert.deepEqual(parseResumeRequestMetadata(request), request);
    assert.deepEqual(parseResumeRequestMetadata({ ...request, resumeOperationId: resumeOperationId.toUpperCase() }), request);
    for (const key of Object.keys(request)) {
      const missing: JsonObject = { ...request };
      delete missing[key];
      bad(() => parseResumeRequestMetadata(missing));
    }
    bad(() => parseResumeRequestMetadata({ ...request, extra: true }));
    bad(() => parseResumeRequestMetadata(Object.assign(Object.create({ hidden: true }) as JsonObject, request)));
    bad(() => parseResumeRequestMetadata({ ...request, size: 1024 }));
    bad(() => parseResumeRequestMetadata({ ...request, sha256: 'a'.repeat(MAX_METADATA_BYTES) }));
  }
  for (const value of [null, undefined, true, 1, 'upload', [], new Date()]) bad(() => parseResumeRequestMetadata(value));
  let getterCalls = 0;
  const accessor = { ...uploadRequest };
  Object.defineProperty(accessor, 'direction', { get() { getterCalls++; return 'upload'; }, enumerable: true });
  bad(() => parseResumeRequestMetadata(accessor));
  assert.equal(getterCalls, 0);
});

test('all counters are canonical uint64 strings, expected epoch permits zero and active epochs/version are positive', () => {
  const cases = [
    [fixture('PAUSE request'), 'leaseEpoch'], [fixture('PAUSE confirm'), 'durableOffset'],
    [fixture('upload RESUME request'), 'expectedLeaseEpoch'], [fixture('upload RESUME request'), 'size'],
    [fixture('download RESUME request'), 'version'],
  ] as const;
  for (const [input, key] of cases) {
    for (const value of ['1', '9007199254740993', MAX_UINT64.toString()]) assert.equal((check(input, { ...input.metadata, [key]: value }).metadata as JsonObject)[key], value);
    for (const value of [0, 1, '', '-1', '01', ' 1', '+1', '1.0', '1e3', '18446744073709551616', false, null]) bad(() => check(input, { ...input.metadata, [key]: value }));
  }
  for (const input of [fixture('upload RESUME request'), fixture('download RESUME request')]) check(input, { ...input.metadata, expectedLeaseEpoch: '0' });
  bad(() => check(fixture('download RESUME request'), { ...downloadRequest, version: '0' }));
  for (const value of ['9007199254740993', MAX_UINT64.toString()]) check(fixture('download RESUME request'), { ...downloadRequest, size: value, durableOffset: value });
  // The 2 GiB configured ceiling is enforced by business admission, matching existing BEGIN schemas.
  for (const size of ['2147483648', '2147483649']) check(fixture('upload RESUME request'), { ...uploadRequest, size });
});

test('resume UUIDs are complete, non-nil and normalized without changing operation identity', () => {
  for (const label of ['upload RESUME request', 'download RESUME request', 'upload RESUME response']) {
    const input = fixture(label);
    const fields = label.endsWith('request') ? ['resumeOperationId', 'clientOperationId', ...(label.startsWith('download') ? ['objectId'] : [])] : ['resumeOperationId'];
    for (const key of fields) {
      const normalized = check(input, { ...input.metadata, [key]: resumeOperationId.toUpperCase() });
      assert.equal((normalized.metadata as JsonObject)[key], resumeOperationId);
      for (const id of ['', taskId.replaceAll('-', ''), `${taskId}0`, '00000000-0000-0000-0000-000000000000', 'x'.repeat(36), null]) bad(() => check(input, { ...input.metadata, [key]: id }));
    }
  }
});

test('hashes are exact lower-case hex, empty content uses the empty digest and download checkpoints cannot exceed size', () => {
  const up = fixture('upload RESUME request'), down = fixture('download RESUME request'), confirm = fixture('PAUSE confirm');
  for (const [input, key] of [[up, 'sha256'], [down, 'sha256'], [down, 'durablePrefixSha256'], [confirm, 'durablePrefixSha256']] as const) {
    for (const value of ['', 'a'.repeat(63), 'a'.repeat(65), 'A'.repeat(64), 'g'.repeat(64), null]) bad(() => check(input, { ...input.metadata, [key]: value }));
  }
  check(up, { ...uploadRequest, size: '0', sha256: EMPTY_SHA256 });
  bad(() => check(up, { ...uploadRequest, size: '0' }));
  check(down, { ...downloadRequest, size: '0', sha256: EMPTY_SHA256, durableOffset: '0', durablePrefixSha256: EMPTY_SHA256 });
  check(down, { ...downloadRequest, durableOffset: '0', durablePrefixSha256: EMPTY_SHA256 });
  check(down, { ...downloadRequest, durableOffset: '1024', durablePrefixSha256: hash });
  bad(() => check(down, { ...downloadRequest, durableOffset: '0' }));
  bad(() => check(down, { ...downloadRequest, durableOffset: '1025' }));
  bad(() => check(down, { ...downloadRequest, size: '0', sha256: EMPTY_SHA256 }));
});

test('PAUSE success permits paused/terminal tasks and only downloads may return the PAUSING barrier', () => {
  const input = fixture('upload PAUSE response');
  for (const snapshot of [upload, download]) {
    check(input, { ...success, task: { ...snapshot, state: 'PAUSED' } });
    for (const state of ['FAILED', 'CANCELLED', 'EXPIRED']) check(input, { ...success, task: { ...snapshot, state, ...(snapshot.direction === 'upload' ? { reservation: 'RELEASED' } : {}) } });
    check(input, { ...success, task: { ...snapshot, state: 'COMPLETED', durableOffset: file.size, durablePrefixSha256: hash,
      ...(snapshot.direction === 'upload' ? { file, reservation: 'CONVERTED' } : {}) } });
    for (const state of ['PREPARING', 'READY', 'TRANSFERRING', 'VERIFYING', 'COMMITTING', 'AWAITING_RECEIPT', 'INTERRUPTED']) bad(() => check(input, { ...success, task: { ...snapshot, state } }));
  }
  check(input, { ...success, task: { ...download, state: 'PAUSING' } });
  bad(() => check(input, { ...success, task: { ...upload, state: 'PAUSING' } }));
  bad(() => check(input, { ...input.metadata, lease }));
});

test('RESUME accepts pending preparation/terminal snapshots without inventing a lease', () => {
  const input = fixture('upload RESUME response');
  for (const snapshot of [upload, download]) {
    for (const state of ['PREPARING', 'PAUSED', 'INTERRUPTED']) check(input, { ...success, resumeOperationId, task: { ...snapshot, state }, lease: null });
    for (const state of ['FAILED', 'CANCELLED', 'EXPIRED']) check(input, { ...success, resumeOperationId, task: { ...snapshot, state,
      ...(snapshot.direction === 'upload' ? { reservation: 'RELEASED' } : {}) }, lease: null });
    check(input, { ...success, resumeOperationId, task: { ...snapshot, state: 'COMPLETED', durableOffset: file.size, durablePrefixSha256: hash,
      ...(snapshot.direction === 'upload' ? { file, reservation: 'CONVERTED' } : {}) }, lease: null });
  }
  check(input, { ...success, resumeOperationId, task: { ...upload, state: 'PREPARING', leaseEpoch: '0' }, lease: null });
  check(input, { ...input.metadata, lease: null });
});

test('RESUME retains base lease consistency: epoch, connection, checkpoint and non-lease states', () => {
  const input = fixture('upload RESUME response');
  for (const change of [{ leaseEpoch: '0' }, { leaseEpoch: '1' }, { leaseEpoch: '3' }, { startOffset: '513' }, { connectionId: taskId.replaceAll('-', '') }]) bad(() => check(input, { ...input.metadata, lease: { ...lease, ...change } }));
  for (const state of ['PREPARING', 'PAUSED', 'INTERRUPTED']) bad(() => check(input, { ...input.metadata, task: { ...upload, state } }));
  for (const state of ['FAILED', 'CANCELLED', 'EXPIRED']) bad(() => check(input, { ...input.metadata, task: { ...upload, state, reservation: 'RELEASED' } }));
  bad(() => check(input, { ...input.metadata, task: { ...upload, state: 'COMPLETED', file, reservation: 'CONVERTED', durableOffset: file.size, durablePrefixSha256: hash } }));
  const large = '9007199254740993';
  const result = check(input, { ...input.metadata, task: { ...upload, leaseEpoch: large }, lease: { ...lease, leaseEpoch: large } });
  assert.equal(((result.metadata as JsonObject).lease as JsonObject).leaseEpoch, large);
});

test('RESUME grants a lease only for a ready/active reset snapshot at its exact durable checkpoint', () => {
  const input = fixture('upload RESUME response');
  for (const snapshot of [upload, download]) {
    for (const state of ['READY', 'TRANSFERRING']) {
      const metadata = { ...success, resumeOperationId, task: { ...snapshot, state }, lease };
      check(input, metadata);
      for (const startOffset of ['0', '511', '513']) bad(() => check(input, { ...metadata, lease: { ...lease, startOffset } }));
    }
    const states = ['PREPARING', 'PAUSING', 'PAUSED', 'INTERRUPTED', 'VERIFYING', 'COMMITTING',
      ...(snapshot.direction === 'download' ? ['AWAITING_RECEIPT'] : [])];
    for (const state of states) {
      const metadata = { ...success, resumeOperationId, task: { ...snapshot, state }, lease };
      bad(() => check(input, metadata));
      check(input, { ...metadata, lease: null });
    }
  }
  check(input, { ...success, resumeOperationId, task: { ...upload, durableOffset: '0', durablePrefixSha256: EMPTY_SHA256 },
    lease: { ...lease, startOffset: '0' } });
});

test('RESUME-specific lease restrictions leave the existing BEGIN replay contract unchanged', () => {
  for (const snapshot of [upload, download]) {
    const type = snapshot.direction === 'upload' ? MessageType.UPLOAD_BEGIN : MessageType.DOWNLOAD_BEGIN;
    for (const state of ['READY', 'TRANSFERRING', 'VERIFYING']) {
      const metadata = { ...success, task: { ...snapshot, state }, lease: { ...lease, startOffset: '0' } };
      const frame = make({ label: 'BEGIN replay', type, flags: FrameFlag.RESPONSE, metadata });
      assert.deepEqual(validateG2Response(frame, 'server').metadata, metadata);
    }
  }
});

test('PAUSE/RESUME bind snapshots to header and reuse task content/publication invariants', () => {
  for (const input of [fixture('upload PAUSE response'), fixture('upload RESUME response')]) {
    const task = input.metadata.task as JsonObject;
    for (const change of [{ transferId: objectId }, { durableOffset: '1025' }, { durableOffset: '0' }, { taskRevision: '0' }, { file }, { reservation: 'CONVERTED' }]) bad(() => check(input, { ...input.metadata, task: { ...task, ...change } }));
  }
  const input = fixture('download RESUME response');
  bad(() => check(input, { ...input.metadata, task: { ...download, file: null } }));
  bad(() => check(input, { ...input.metadata, task: { ...download, file: { ...file, size: '512' } } }));
});

test('success/error envelopes preserve bounded strict messages and reject hidden or duplicate JSON fields', () => {
  for (const input of fixtures.filter(item => item.flags === FrameFlag.RESPONSE && item.type !== MessageType.ERROR)) {
    for (const change of [{ ok: false }, { code: 'COMPLETED' }, { retryable: true }, { message: 'x'.repeat(513) }]) bad(() => check(input, { ...input.metadata, ...change }));
  }
  const input = fixture('ERROR response');
  check(input, { ...failure, retryAfterMs: 300_000 });
  for (const change of [{ details: {} }, { retryAfterMs: -1 }, { retryAfterMs: 300_001 }, { code: 'bad' }]) bad(() => check(input, { ...failure, ...change }));
  const request = fixture('PAUSE request'), frame = make(request);
  bad(() => check(request, request.metadata, { ...frame, metadata: Object.assign(Object.create({ hidden: true }) as JsonObject, request.metadata) }));
  const source = Buffer.concat(encodeFrame({ type: request.type, flags: request.flags, requestId: 1n, transferId, metadata: request.metadata }).parts);
  const duplicate = Buffer.from('{"phase":"request","leaseEpoch":"1","leaseEpoch":"2"}');
  source.writeUInt32BE(duplicate.byteLength, 8);
  bad(() => new FrameDecoder().consume(Buffer.concat([source.subarray(0, 48), duplicate])));
});
