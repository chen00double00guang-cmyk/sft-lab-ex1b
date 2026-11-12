import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  EMPTY_SHA256, encodeFrame, FrameDecoder, FrameFlag, MAX_METADATA_BYTES, MAX_UINT64, MessageType, normalizeName,
  ProtocolError, validateG2Request, validateG2Response, validateG2Event, type EndpointRole, type Frame,
  type JsonObject, type JsonValue,
} from '../packages/protocol/src/index.js';

const taskId = '00112233-4455-6677-8899-aabbccddeeff';
const dirId = '11112233-4455-6677-8899-aabbccddeeff';
const fileId = '22112233-4455-6677-8899-aabbccddeeff';
const otherId = '33112233-4455-6677-8899-aabbccddeeff';
const transferId = Uint8Array.from(Buffer.from(taskId.replaceAll('-', ''), 'hex'));
const hash = 'a'.repeat(64);
const success = { ok: true, code: 'OK', message: '', retryable: false };
const failure = { ok: false, code: 'HASH_MISMATCH', message: '摘要不一致', retryable: false };
const file = { fileId, dirId, objectId: otherId, version: '1', name: '中文 空格.txt', size: '1024', sha256: hash, committedAtMs: 10 };
const common = { transferId: taskId, clientOperationId: otherId, state: 'READY', taskRevision: '1', name: file.name,
  size: file.size, sha256: hash, durableOffset: '0', durablePrefixSha256: EMPTY_SHA256, leaseEpoch: '1',
  createdAtMs: 0, updatedAtMs: 10, expiresAtMs: null, error: null };
const upload = { ...common, direction: 'upload', dirId, file: null, reservation: 'HELD' };
const download = { ...common, direction: 'download', file };
const completeUpload = { ...upload, state: 'COMPLETED', durableOffset: '1024', durablePrefixSha256: hash, file, reservation: 'CONVERTED' };
const completeDownload = { ...download, state: 'COMPLETED', durableOffset: '1024', durablePrefixSha256: hash };
const cancelled = { ...upload, state: 'CANCELLED', reservation: 'RELEASED' };
const lease = { leaseEpoch: '1', connectionId: otherId, startOffset: '0' };
const receipt = { receiptId: dirId, objectId: otherId, version: '1', size: '1024', sha256: hash };

interface Fixture { label: string; type: MessageType; flags: FrameFlag; sender: EndpointRole; metadata: JsonObject }
const fixtures: Fixture[] = [
  { label: 'LIST request', type: MessageType.LIST, flags: FrameFlag.REQUEST, sender: 'client', metadata: { dirId } },
  { label: 'UPLOAD_BEGIN request', type: MessageType.UPLOAD_BEGIN, flags: FrameFlag.REQUEST, sender: 'client', metadata: { clientOperationId: otherId, dirId, name: file.name, size: file.size, sha256: hash } },
  { label: 'DOWNLOAD_BEGIN request', type: MessageType.DOWNLOAD_BEGIN, flags: FrameFlag.REQUEST, sender: 'client', metadata: { clientOperationId: otherId, fileId } },
  { label: 'upload FINISH request', type: MessageType.FINISH, flags: FrameFlag.REQUEST, sender: 'client', metadata: { leaseEpoch: '1', size: '1024', sha256: hash } },
  { label: 'download FINISH request', type: MessageType.FINISH, flags: FrameFlag.REQUEST, sender: 'server', metadata: { leaseEpoch: '1', objectId: otherId, version: '1', size: '1024', sha256: hash } },
  { label: 'RECEIPT request', type: MessageType.RECEIPT, flags: FrameFlag.REQUEST, sender: 'client', metadata: receipt },
  { label: 'STATUS request', type: MessageType.TASK_STATUS, flags: FrameFlag.REQUEST, sender: 'client', metadata: {} },
  { label: 'TASK_LIST request', type: MessageType.TASK_LIST, flags: FrameFlag.REQUEST, sender: 'client', metadata: {} },
  { label: 'CANCEL request', type: MessageType.CANCEL, flags: FrameFlag.REQUEST, sender: 'client', metadata: {} },
  { label: 'LIST response', type: MessageType.LIST, flags: FrameFlag.RESPONSE, sender: 'server', metadata: { ...success, dirId, actions: ['LIST', 'READ', 'WRITE'], entries: [
    { kind: 'directory', dirId: otherId, name: '子目录', actions: ['LIST'] }, { kind: 'file', file, actions: ['READ'] },
  ], nextCursor: null } },
  { label: 'UPLOAD_BEGIN response', type: MessageType.UPLOAD_BEGIN, flags: FrameFlag.RESPONSE, sender: 'server', metadata: { ...success, task: upload, lease } },
  { label: 'DOWNLOAD_BEGIN response', type: MessageType.DOWNLOAD_BEGIN, flags: FrameFlag.RESPONSE, sender: 'server', metadata: { ...success, task: download, lease } },
  { label: 'upload FINISH response', type: MessageType.FINISH, flags: FrameFlag.RESPONSE, sender: 'server', metadata: { ...success, leaseEpoch: '1', task: completeUpload } },
  { label: 'download FINISH processing', type: MessageType.FINISH, flags: FrameFlag.RESPONSE, sender: 'client', metadata: { ...success, leaseEpoch: '1', state: 'VERIFYING' } },
  { label: 'download FINISH committed', type: MessageType.FINISH, flags: FrameFlag.RESPONSE, sender: 'client', metadata: { ...success, leaseEpoch: '1', state: 'LOCAL_COMMITTED', receipt } },
  { label: 'RECEIPT response', type: MessageType.RECEIPT, flags: FrameFlag.RESPONSE, sender: 'server', metadata: { ...success, task: completeDownload } },
  { label: 'STATUS response', type: MessageType.TASK_STATUS, flags: FrameFlag.RESPONSE, sender: 'server', metadata: { ...success, task: upload } },
  { label: 'TASK_LIST response', type: MessageType.TASK_LIST, flags: FrameFlag.RESPONSE, sender: 'server', metadata: { ...success, tasks: [upload], nextCursor: null } },
  { label: 'CANCEL response', type: MessageType.CANCEL, flags: FrameFlag.RESPONSE, sender: 'server', metadata: { ...success, task: cancelled } },
  { label: 'ERROR response', type: MessageType.ERROR, flags: FrameFlag.RESPONSE, sender: 'server', metadata: failure },
  { label: 'DATA event', type: MessageType.DATA, flags: FrameFlag.EVENT, sender: 'client', metadata: { leaseEpoch: '1' } },
  { label: 'CHECKPOINT event', type: MessageType.CHECKPOINT, flags: FrameFlag.EVENT, sender: 'server', metadata: { leaseEpoch: '1', durablePrefixSha256: EMPTY_SHA256 } },
  { label: 'WINDOW event', type: MessageType.WINDOW, flags: FrameFlag.EVENT, sender: 'server', metadata: { leaseEpoch: '1', sendLimit: '1024' } },
  { label: 'TASK_EVENT', type: MessageType.TASK_EVENT, flags: FrameFlag.EVENT, sender: 'server', metadata: { task: upload } },
  { label: 'ERROR event', type: MessageType.ERROR, flags: FrameFlag.EVENT, sender: 'server', metadata: failure },
];
function fixture(label: string): Fixture {
  const result = fixtures.find(item => item.label === label);
  assert(result, label);
  return result;
}
function make(input: Fixture, metadata = input.metadata): Frame {
  const nonTask = input.type === MessageType.LIST || input.type === MessageType.TASK_LIST
    || (input.flags === FrameFlag.REQUEST && (input.type === MessageType.UPLOAD_BEGIN || input.type === MessageType.DOWNLOAD_BEGIN));
  const origin = input.flags === FrameFlag.RESPONSE ? (input.sender === 'client' ? 'server' : 'client') : input.sender;
  const requestId = input.flags === FrameFlag.EVENT ? 0n : origin === 'client' ? 1n : 2n;
  const bytes = Buffer.concat(encodeFrame({ type: input.type, flags: input.flags, requestId, metadata,
    transferId: nonTask ? new Uint8Array(16) : transferId, ...(input.type === MessageType.DATA ? { payload: new Uint8Array([42]) } : {}),
  }).parts);
  const result = new FrameDecoder().consume(bytes);
  assert.equal(result.status, 'frame');
  if (result.status !== 'frame') throw new Error('Bad fixture');
  return result.frame;
}
function check(input: Fixture, metadata = input.metadata, frame = make(input, metadata)) {
  if (input.flags === FrameFlag.REQUEST) return validateG2Request(frame, input.sender);
  if (input.flags === FrameFlag.RESPONSE) return validateG2Response(frame, input.sender);
  return validateG2Event(frame, input.sender);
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
    if (value === null || typeof value !== 'object') throw new Error('Bad fixture path');
    value = Array.isArray(value) ? value[Number(part)]! : value[String(part)]!;
  }
  if (value === null || Array.isArray(value) || typeof value !== 'object') throw new Error('Expected object');
  return value;
}

for (const input of fixtures) {
  test(`${input.label} survives the actual codec and returns typed metadata`, () => {
    assert.deepEqual(check(input).metadata, input.metadata);
  });
}

test('every G2 object depth rejects missing required fields and unknown fields', () => {
  for (const input of fixtures) for (const path of objectPaths(input.metadata)) {
    const extra = structuredClone(input.metadata);
    at(extra, path).__unknown = true;
    bad(() => check(input, extra));
    for (const key of Object.keys(at(input.metadata, path))) {
      const missing = structuredClone(input.metadata);
      delete at(missing, path)[key];
      bad(() => check(input, missing));
    }
  }
});

test('malformed containers and scalar types cannot masquerade as task, file, lease or receipt fields', () => {
  for (const input of fixtures) for (const path of objectPaths(input.metadata)) {
    for (const [key, value] of Object.entries(at(input.metadata, path))) {
      const changed = structuredClone(input.metadata);
      at(changed, path)[key] = value === null ? [] : typeof value === 'number' ? '1' : typeof value === 'boolean' ? 'false' : 1;
      bad(() => check(input, changed));
    }
  }
});

test('all G2 schemas independently enforce header flags, parity, IDs, lengths and payload ownership', () => {
  for (const input of fixtures) {
    const original = make(input);
    const headers = [
      { flags: 99 }, { requestId: -1n }, { requestId: MAX_UINT64 + 1n }, { requestId: original.header.requestId === 0n ? 1n : original.header.requestId + 1n },
      { transferId: new Uint8Array(15) }, { offset: -1n }, { offset: MAX_UINT64 + 1n },
      { payloadLength: original.header.payloadLength + 1 }, { metadataLength: 1 }, { metadataLength: MAX_METADATA_BYTES + 1 },
    ];
    for (const header of headers) bad(() => check(input, input.metadata, { ...original, header: { ...original.header, ...header } } as Frame));
    if (input.type !== MessageType.ERROR) {
      const wrongId = original.header.transferId.some(byte => byte !== 0) ? new Uint8Array(16) : transferId;
      bad(() => check(input, input.metadata, { ...original, header: { ...original.header, transferId: wrongId } }));
    }
    if (![MessageType.DATA, MessageType.CHECKPOINT].some(type => type === input.type)) {
      bad(() => check(input, input.metadata, { ...original, header: { ...original.header, offset: 1n } }));
    }
    if (input.type !== MessageType.DATA) bad(() => check(input, input.metadata, { ...original, payload: new Uint8Array([1]), header: { ...original.header, payloadLength: 1 } }));
  }
});

test('client-only requests/server-only responses enforce direction, and download FINISH uses even requests', () => {
  for (const input of fixtures.filter(item => item.type !== MessageType.ERROR && ![MessageType.DATA, MessageType.CHECKPOINT, MessageType.WINDOW].some(type => type === item.type))) {
    const reversed: Fixture = { ...input, sender: input.sender === 'client' ? 'server' : 'client' };
    bad(() => check(reversed));
  }
  assert.equal(make(fixture('download FINISH request')).header.requestId, 2n);
  assert.equal(make(fixture('download FINISH committed')).header.requestId, 2n);
  for (const label of ['DATA event', 'CHECKPOINT event', 'WINDOW event', 'ERROR response', 'ERROR event']) {
    const input = fixture(label);
    check({ ...input, sender: input.sender === 'client' ? 'server' : 'client' });
  }
});

test('G1 and P1 messages remain unsupported by the G2 entry points', () => {
  for (const type of [MessageType.HELLO, MessageType.AUTH_PASSWORD, MessageType.AUTH_KEY_BEGIN, MessageType.PAUSE, MessageType.RESUME, MessageType.PING]) {
    const base = make(fixture('STATUS request'));
    bad(() => validateG2Request({ ...base, header: { ...base.header, type } }, 'client'));
  }
  for (const input of fixtures) {
    const frame = make(input);
    if (input.flags !== FrameFlag.REQUEST) bad(() => validateG2Request(frame, input.sender));
    if (input.flags !== FrameFlag.RESPONSE) bad(() => validateG2Response(frame, input.sender));
    if (input.flags !== FrameFlag.EVENT) bad(() => validateG2Event(frame, input.sender));
  }
});

test('decimal strings retain the entire uint64 range without Number conversion', () => {
  const request = fixture('UPLOAD_BEGIN request');
  const window = fixture('WINDOW event');
  for (const number of ['1', '9007199254740993', MAX_UINT64.toString()]) {
    const result = validateG2Request(make(request, { ...request.metadata, size: number }), 'client');
    if (result.type !== MessageType.UPLOAD_BEGIN) throw new Error('Expected UPLOAD_BEGIN');
    assert.equal(result.metadata.size, number);
    check(window, { leaseEpoch: number, sendLimit: number });
  }
  for (const number of [0, 1, '', '-1', '01', ' 1', '+1', '1.0', '1e3', '18446744073709551616', '0'.repeat(21), false, null]) {
    bad(() => check(request, { ...request.metadata, size: number }));
    bad(() => check(window, { leaseEpoch: '1', sendLimit: number }));
    bad(() => check(window, { leaseEpoch: number, sendLimit: '0' }));
  }
  check(window, { leaseEpoch: '1', sendLimit: '0' });
  bad(() => check(window, { leaseEpoch: '0', sendLimit: '0' }));
});

test('logical names normalize before validation and canonical server names are required', () => {
  assert.equal(normalizeName('Cafe\u0301.txt'), 'Café.txt');
  assert.equal(normalizeName('e\u0301'.repeat(127)), 'é'.repeat(127));
  for (const name of ['a', 'a'.repeat(255), '中'.repeat(85), '😀'.repeat(63), '  文件  ']) assert.equal(normalizeName(name), name);
  for (const name of ['', '.', '..', 'a/b', 'a\\b', 'a\0b', 'a\u001fb', 'a\u007fb', 'a\u0085b', 'a\u009fb', 'a'.repeat(256), '中'.repeat(86), '\ud800', '\udfff']) bad(() => normalizeName(name));
  const input = fixture('UPLOAD_BEGIN request');
  const normalized = validateG2Request(make(input, { ...input.metadata, name: 'Cafe\u0301.txt' }), 'client');
  if (normalized.type !== MessageType.UPLOAD_BEGIN) throw new Error('Expected UPLOAD_BEGIN');
  assert.equal(normalized.metadata.name, 'Café.txt');
  bad(() => check(fixture('STATUS response'), { ...success, task: { ...upload, name: 'Cafe\u0301.txt' } }));
});

test('UUIDs are non-nil, complete and normalized; hashes are exact lower-case hex', () => {
  const input = fixture('DOWNLOAD_BEGIN request');
  const normalized = validateG2Request(make(input, { clientOperationId: otherId.toUpperCase(), fileId: fileId.toUpperCase() }), 'client');
  if (normalized.type !== MessageType.DOWNLOAD_BEGIN) throw new Error('Expected DOWNLOAD_BEGIN');
  assert.equal(normalized.metadata.fileId, fileId);
  for (const id of ['', taskId.replaceAll('-', ''), `${taskId}0`, '00000000-0000-0000-0000-000000000000', 'x'.repeat(36)]) {
    bad(() => check(input, { clientOperationId: id, fileId }));
    bad(() => check(input, { clientOperationId: otherId, fileId: id }));
  }
  const begin = fixture('UPLOAD_BEGIN request');
  for (const sha256 of ['', 'a'.repeat(63), 'a'.repeat(65), 'A'.repeat(64), 'g'.repeat(64), ` ${'a'.repeat(63)}`]) bad(() => check(begin, { ...begin.metadata, sha256 }));
});

test('LIST validates pagination, nested entries, actions, duplicate IDs and file directory binding', () => {
  const request = fixture('LIST request'), response = fixture('LIST response');
  for (const limit of [1, 20]) check(request, { dirId, cursor: 'A_-0', limit });
  for (const limit of [0, 21, 1.5, '20', null]) bad(() => check(request, { dirId, limit }));
  for (const cursor of ['', 'a=', 'a+b', 'a/b', '中', 'a'.repeat(2049), null]) bad(() => check(request, { dirId, cursor }));
  check(request, { dirId, cursor: 'a'.repeat(2048) });
  for (const actions of [['LIST', 'LIST'], ['DELETE'], [true], 'LIST', null]) bad(() => check(response, { ...response.metadata, actions }));
  check(response, { ...response.metadata, entries: [], nextCursor: null });
  bad(() => check(response, { ...response.metadata, entries: [{ kind: 'file', file: { ...file, dirId: otherId }, actions: ['READ'] }] }));
  bad(() => check(response, { ...response.metadata, entries: [{ kind: 'directory', dirId, name: 'self', actions: ['LIST'] }] }));
  const repeated = { kind: 'directory', dirId: otherId, name: 'child', actions: ['LIST'] };
  bad(() => check(response, { ...response.metadata, entries: [repeated, repeated] }));
  bad(() => check(response, { ...response.metadata, entries: Array.from({ length: 21 }, () => repeated) }));
});

test('BEGIN binds snapshot identity, direction and explicit lease without treating historical epoch as permission', () => {
  const input = fixture('UPLOAD_BEGIN response');
  check(input, { ...success, task: upload, lease: null });
  check(input, { ...success, task: completeUpload, lease: null });
  check(input, { ...success, task: { ...upload, leaseEpoch: '0', state: 'PREPARING' }, lease: null });
  for (const change of [{ leaseEpoch: '2' }, { startOffset: '1' }, { connectionId: 'invalid' }]) bad(() => check(input, { ...success, task: upload, lease: { ...lease, ...change } }));
  bad(() => check(input, { ...success, task: completeUpload, lease }));
  bad(() => check(input, { ...success, task: { ...upload, state: 'PREPARING' }, lease }));
  bad(() => check(input, { ...success, task: { ...upload, transferId: otherId }, lease }));
  bad(() => check(input, { ...success, task: download, lease }));
  bad(() => check(fixture('DOWNLOAD_BEGIN response'), { ...success, task: upload, lease }));
});

test('task/file consistency rejects incomplete publication but preserves a real HASH_MISMATCH failure', () => {
  const input = fixture('STATUS response');
  for (const change of [{ durableOffset: '1025' }, { taskRevision: '0' }, { updatedAtMs: -1 }, { createdAtMs: 11 }, { expiresAtMs: -1 }, { state: 'LOCAL_COMMITTED' }]) {
    bad(() => check(input, { ...success, task: { ...upload, ...change } }));
  }
  for (const change of [{ file }, { reservation: 'CONVERTED' }, { state: 'AWAITING_RECEIPT' }, { durablePrefixSha256: hash }]) {
    bad(() => check(input, { ...success, task: { ...upload, ...change } }));
  }
  for (const change of [{ file: null }, { reservation: 'HELD' }, { durableOffset: '100' }, { durablePrefixSha256: 'b'.repeat(64) }, { error: failure }]) {
    bad(() => check(input, { ...success, task: { ...completeUpload, ...change } }));
  }
  for (const fileChange of [{ name: 'other.txt' }, { size: '1000' }, { sha256: 'b'.repeat(64) }, { dirId: otherId }]) {
    bad(() => check(input, { ...success, task: { ...completeUpload, file: { ...file, ...fileChange } } }));
  }
  bad(() => check(input, { ...success, task: { ...download, file: null } }));
  check(input, { ...success, task: { ...upload, state: 'FAILED', reservation: 'RELEASED', durableOffset: '1024', durablePrefixSha256: 'b'.repeat(64), error: failure } });
});

test('DATA payload boundaries and CHECKPOINT offsets stay in the header while WINDOW stays at offset zero', () => {
  const dataFixture = fixture('DATA event'), original = make(dataFixture);
  for (const size of [1, 65_536]) {
    const payload = new Uint8Array(size);
    const frame = { ...original, payload, header: { ...original.header, offset: 4n, payloadLength: size } };
    const result = validateG2Event(frame, 'client');
    if (result.type !== MessageType.DATA) throw new Error('Expected DATA');
    assert.equal(result.payload, payload);
    assert.equal(result.header.offset, 4n);
  }
  for (const size of [0, 65_537]) bad(() => validateG2Event({ ...original, payload: new Uint8Array(size), header: { ...original.header, payloadLength: size } }, 'client'));
  bad(() => validateG2Event({ ...original, header: { ...original.header, offset: MAX_UINT64 } }, 'client'));
  const checkpoint = make(fixture('CHECKPOINT event'), { leaseEpoch: '1', durablePrefixSha256: hash });
  const result = validateG2Event({ ...checkpoint, header: { ...checkpoint.header, offset: MAX_UINT64 } }, 'server');
  assert.equal(result.header.offset, MAX_UINT64);
  bad(() => check(fixture('CHECKPOINT event'), { leaseEpoch: '1', durablePrefixSha256: hash }));
  bad(() => check(fixture('WINDOW event'), { leaseEpoch: '1', sendLimit: '100', offset: '100' }));
});

test('empty files use zero WINDOW then FINISH, with no empty DATA and the actual empty digest', () => {
  const input = fixture('UPLOAD_BEGIN request');
  check(input, { ...input.metadata, size: '0', sha256: EMPTY_SHA256 });
  bad(() => check(input, { ...input.metadata, size: '0', sha256: hash }));
  check(fixture('WINDOW event'), { leaseEpoch: '1', sendLimit: '0' });
  check(fixture('upload FINISH request'), { leaseEpoch: '1', size: '0', sha256: EMPTY_SHA256 });
  check(fixture('download FINISH request'), { leaseEpoch: '1', objectId: otherId, version: '1', size: '0', sha256: EMPTY_SHA256 });
});

test('FINISH accepts processing states without completion and requires proof only for LOCAL_COMMITTED', () => {
  const uploadResponse = fixture('upload FINISH response');
  for (const state of ['VERIFYING', 'COMMITTING']) check(uploadResponse, { ...success, leaseEpoch: '1', task: { ...upload, state } });
  bad(() => check(uploadResponse, { ...success, leaseEpoch: '1', task: upload }));
  bad(() => check(uploadResponse, { ...success, leaseEpoch: '2', task: completeUpload }));
  const clientResponse = fixture('download FINISH processing');
  check(clientResponse, { ...success, leaseEpoch: '1', state: 'COMMITTING' });
  bad(() => check(clientResponse, { ...success, leaseEpoch: '1', state: 'VERIFYING', receipt }));
  bad(() => check(clientResponse, { ...success, leaseEpoch: '1', state: 'LOCAL_COMMITTED' }));
  bad(() => check(clientResponse, { ...success, leaseEpoch: '1', state: 'COMPLETED', receipt }));
  bad(() => check(fixture('download FINISH committed'), { ...success, code: 'COMPLETED', leaseEpoch: '1', state: 'LOCAL_COMMITTED', receipt }));
});

test('RECEIPT is lease-free, version-bound and succeeds only with a completed download snapshot', () => {
  const input = fixture('RECEIPT request');
  check(input);
  bad(() => check(input, { ...receipt, leaseEpoch: '1' }));
  bad(() => check(input, { ...receipt, version: '0' }));
  const output = fixture('RECEIPT response');
  bad(() => check(output, { ...success, task: { ...download, state: 'AWAITING_RECEIPT' } }));
  bad(() => check(output, { ...success, task: completeUpload }));
  bad(() => check(output, { ...success, task: { ...completeDownload, file: { ...file, sha256: 'b'.repeat(64) } } }));
});

test('STATUS/LIST/EVENT provide snapshots without leases and CANCEL returns only existing terminal outcomes', () => {
  const input = fixture('CANCEL request');
  check(input); check(input, { leaseEpoch: '1' });
  bad(() => check(input, { leaseEpoch: null }));
  bad(() => check(input, { leaseEpoch: '0' }));
  for (const state of ['FAILED', 'CANCELLED', 'EXPIRED']) check(fixture('CANCEL response'), { ...success, task: { ...cancelled, state } });
  check(fixture('CANCEL response'), { ...success, task: completeUpload });
  bad(() => check(fixture('CANCEL response'), { ...success, task: upload }));
  bad(() => check(fixture('STATUS request'), { leaseEpoch: '1' }));
  bad(() => check(fixture('STATUS response'), { ...success, task: upload, lease }));
  bad(() => check(fixture('TASK_LIST response'), { ...success, tasks: [upload, upload], nextCursor: null }));
  check(fixture('TASK_LIST response'), { ...success, tasks: [upload, { ...download, transferId: otherId }], nextCursor: 'next' });
  bad(() => check(fixture('TASK_EVENT'), { task: { ...upload, transferId: otherId } }));
});

test('G2 response envelopes retain G1 success/error rules without unrestricted details', () => {
  for (const input of fixtures.filter(item => item.flags === FrameFlag.RESPONSE && item.type !== MessageType.ERROR)) {
    for (const change of [{ ok: false }, { code: 'COMPLETED' }, { retryable: true }, { message: 'x'.repeat(513) }]) bad(() => check(input, { ...input.metadata, ...change }));
  }
  for (const label of ['ERROR response', 'ERROR event']) {
    const input = fixture(label);
    check(input, { ...failure, retryAfterMs: 300_000 });
    for (const change of [{ details: {} }, { retryAfterMs: -1 }, { retryAfterMs: 300_001 }, { code: 'bad' }, { retryable: 'false' }]) bad(() => check(input, { ...failure, ...change }));
    const frame = make(input);
    check(input, input.metadata, { ...frame, header: { ...frame.header, transferId: new Uint8Array(16) } });
  }
});

test('constructed frames cannot bypass strict JSON budgets, container validation or duplicate-key decoding', () => {
  const input = fixture('STATUS response'), base = make(input);
  bad(() => check(input, input.metadata, { ...base, metadata: { ...success, task: { ...upload, name: 'x'.repeat(17000) } } }));
  bad(() => check(input, input.metadata, { ...base, metadata: Object.assign(Object.create({ hidden: true }) as JsonObject, input.metadata) }));
  const source = Buffer.concat(encodeFrame({ type: MessageType.CANCEL, flags: FrameFlag.REQUEST, requestId: 1n, transferId, metadata: {} }).parts);
  const duplicate = Buffer.from('{"leaseEpoch":"1","leaseEpoch":"2"}');
  source.writeUInt32BE(duplicate.byteLength, 8);
  bad(() => new FrameDecoder().consume(Buffer.concat([source.subarray(0, 48), duplicate])));
});

test('task revision/version/epoch remain exact above 2^53, with positive counters and bounded timestamps', () => {
  const large = '9007199254740993';
  const task = { ...completeDownload, taskRevision: large, leaseEpoch: large, file: { ...file, version: large } };
  const result = validateG2Response(make(fixture('STATUS response'), { ...success, task }), 'server');
  if (result.type !== MessageType.TASK_STATUS || result.metadata.task.direction !== 'download') throw new Error('Expected download status');
  assert.equal(result.metadata.task.taskRevision, large);
  assert.equal(result.metadata.task.file.version, large);
  for (const invalid of ['0', '01', 1, null, '18446744073709551616']) {
    bad(() => check(fixture('STATUS response'), { ...success, task: { ...task, taskRevision: invalid } }));
    bad(() => check(fixture('STATUS response'), { ...success, task: { ...task, file: { ...file, version: invalid } } }));
  }
  check(fixture('STATUS response'), { ...success, task: { ...upload, createdAtMs: Number.MAX_SAFE_INTEGER, updatedAtMs: Number.MAX_SAFE_INTEGER, expiresAtMs: Number.MAX_SAFE_INTEGER } });
  for (const timestamp of [-1, 0.5, Number.MAX_SAFE_INTEGER + 1, '0', true]) {
    bad(() => check(fixture('STATUS response'), { ...success, task: { ...upload, updatedAtMs: timestamp } }));
  }
});

test('LIST and TASK_LIST use full metadata byte budgets, not only page item counts', () => {
  const page = fixture('LIST response');
  const entries = Array.from({ length: 20 }, (_, index) => ({ kind: 'directory',
    dirId: `${String(index + 100).padStart(8, '0')}-4455-6677-8899-aabbccddeeff`, name: '中'.repeat(85), actions: ['LIST'] }));
  check(page, { ...success, dirId, actions: ['LIST'], entries, nextCursor: 'next' });
  bad(() => check(page, { ...success, dirId, actions: ['LIST'], entries: [...entries, { ...entries[0]!, dirId: taskId }], nextCursor: null }));
  const tasks = Array.from({ length: 20 }, (_, index) => ({ ...completeUpload,
    transferId: `${String(index + 100).padStart(8, '0')}-4455-6677-8899-aabbccddeeff`, name: '中'.repeat(85), file: { ...file, name: '中'.repeat(85) } }));
  bad(() => check(fixture('TASK_LIST response'), { ...success, tasks, nextCursor: 'next' }));
});
