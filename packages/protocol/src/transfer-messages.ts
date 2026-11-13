import { FrameFlag, MAX_METADATA_BYTES, MAX_PAYLOAD_BYTES, MAX_UINT64, MessageType } from './constants.js';
import { createErrorMetadata, createSuccessMetadata, type ErrorMetadata, type SuccessMetadata } from './messages.js';
import { encodeStrictJson } from './strict-json.js';
import { parseUInt64, ProtocolError, type EndpointRole, type Frame, type FrameHeader, type JsonObject } from './types.js';

/** Validated wire strings remain strings; convert with parseUInt64 when doing arithmetic. */
export type UInt64String = string;
export type TransferAction = 'LIST' | 'READ' | 'WRITE';
export type TransferDirection = 'upload' | 'download';
export type TaskState = 'PREPARING' | 'READY' | 'TRANSFERRING' | 'VERIFYING' | 'COMMITTING'
  | 'AWAITING_RECEIPT' | 'PAUSING' | 'PAUSED' | 'INTERRUPTED' | 'COMPLETED' | 'FAILED' | 'CANCELLED' | 'EXPIRED';
export const EMPTY_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

export type TransferFile = {
  fileId: string; dirId: string; objectId: string; version: UInt64String;
  name: string; size: UInt64String; sha256: string; committedAtMs: number;
};
export type TransferLease = { leaseEpoch: UInt64String; connectionId: string; startOffset: UInt64String };
export type ReceiptProof = { receiptId: string; objectId: string; version: UInt64String; size: UInt64String; sha256: string };
type TaskCommon = {
  transferId: string; clientOperationId: string; state: TaskState; taskRevision: UInt64String;
  name: string; size: UInt64String; sha256: string; durableOffset: UInt64String; durablePrefixSha256: string;
  leaseEpoch: UInt64String; createdAtMs: number; updatedAtMs: number; expiresAtMs: number | null; error: ErrorMetadata | null;
};
export type UploadTaskSnapshot = TaskCommon & {
  direction: 'upload'; dirId: string; file: TransferFile | null; reservation: 'HELD' | 'CONVERTED' | 'RELEASED';
};
export type DownloadTaskSnapshot = TaskCommon & { direction: 'download'; file: TransferFile };
export type TaskSnapshot = UploadTaskSnapshot | DownloadTaskSnapshot;
export type DirectoryEntry = { kind: 'directory'; dirId: string; name: string; actions: TransferAction[] }
  | { kind: 'file'; file: TransferFile; actions: TransferAction[] };
export type PaginationRequest = { cursor?: string; limit?: number };
export type ListRequestMetadata = PaginationRequest & { dirId: string };
export type ListResponseMetadata = SuccessMetadata & { dirId: string; actions: TransferAction[]; entries: DirectoryEntry[]; nextCursor: string | null };
export type UploadBeginRequestMetadata = { clientOperationId: string; dirId: string; name: string; size: UInt64String; sha256: string };
export type DownloadBeginRequestMetadata = { clientOperationId: string; fileId: string };
export type UploadBeginResponseMetadata = SuccessMetadata & { task: UploadTaskSnapshot; lease: TransferLease | null };
export type DownloadBeginResponseMetadata = SuccessMetadata & { task: DownloadTaskSnapshot; lease: TransferLease | null };
export type DataMetadata = { leaseEpoch: UInt64String };
export type CheckpointMetadata = DataMetadata & { durablePrefixSha256: string };
export type WindowMetadata = DataMetadata & { sendLimit: UInt64String };
export type UploadFinishRequestMetadata = DataMetadata & { size: UInt64String; sha256: string };
export type DownloadFinishRequestMetadata = UploadFinishRequestMetadata & { objectId: string; version: UInt64String };
export type UploadFinishResponseMetadata = SuccessMetadata & { leaseEpoch: UInt64String; task: UploadTaskSnapshot };
export type DownloadFinishResponseMetadata = SuccessMetadata & { leaseEpoch: UInt64String } & (
  { state: 'VERIFYING' | 'COMMITTING' } | { state: 'LOCAL_COMMITTED'; receipt: ReceiptProof }
);
export type TaskResponseMetadata = SuccessMetadata & { task: TaskSnapshot };
export type ReceiptResponseMetadata = SuccessMetadata & { task: DownloadTaskSnapshot };
export type TaskListResponseMetadata = SuccessMetadata & { tasks: TaskSnapshot[]; nextCursor: string | null };
export type CancelRequestMetadata = { leaseEpoch?: UInt64String };
export type TaskEventMetadata = { task: TaskSnapshot };
export type PauseRequestMetadata =
  | (DataMetadata & { phase: 'request' })
  | (CheckpointMetadata & { phase: 'confirm'; durableOffset: UInt64String });
export type PauseResponseMetadata = TaskResponseMetadata;
type ResumeRequestCommon = {
  resumeOperationId: string; expectedLeaseEpoch: UInt64String; clientOperationId: string;
  size: UInt64String; sha256: string;
};
export type UploadResumeRequestMetadata = ResumeRequestCommon & { direction: 'upload' };
export type DownloadResumeRequestMetadata = ResumeRequestCommon & {
  direction: 'download'; objectId: string; version: UInt64String;
  durableOffset: UInt64String; durablePrefixSha256: string;
};
export type ResumeRequestMetadata = UploadResumeRequestMetadata | DownloadResumeRequestMetadata;
export type ResumeResponseMetadata = SuccessMetadata & {
  resumeOperationId: string; task: TaskSnapshot; lease: TransferLease | null;
};

type Message<T extends MessageType, M extends JsonObject> = { readonly type: T; readonly header: FrameHeader; readonly metadata: M };
/** These schemas are separate from G2 until the resume capability is implemented. */
export type ResumeRequest =
  | Message<typeof MessageType.PAUSE, PauseRequestMetadata>
  | Message<typeof MessageType.RESUME, ResumeRequestMetadata>;
export type ResumeResponse =
  | Message<typeof MessageType.PAUSE, PauseResponseMetadata>
  | Message<typeof MessageType.RESUME, ResumeResponseMetadata>
  | Message<typeof MessageType.ERROR, ErrorMetadata>;
export type G2Request =
  | Message<typeof MessageType.LIST, ListRequestMetadata>
  | Message<typeof MessageType.UPLOAD_BEGIN, UploadBeginRequestMetadata>
  | Message<typeof MessageType.DOWNLOAD_BEGIN, DownloadBeginRequestMetadata>
  | Message<typeof MessageType.FINISH, UploadFinishRequestMetadata | DownloadFinishRequestMetadata>
  | Message<typeof MessageType.RECEIPT, ReceiptProof>
  | Message<typeof MessageType.TASK_STATUS, Record<string, never>>
  | Message<typeof MessageType.TASK_LIST, PaginationRequest>
  | Message<typeof MessageType.CANCEL, CancelRequestMetadata>;
export type G2Response =
  | Message<typeof MessageType.LIST, ListResponseMetadata>
  | Message<typeof MessageType.UPLOAD_BEGIN, UploadBeginResponseMetadata>
  | Message<typeof MessageType.DOWNLOAD_BEGIN, DownloadBeginResponseMetadata>
  | Message<typeof MessageType.FINISH, UploadFinishResponseMetadata | DownloadFinishResponseMetadata>
  | Message<typeof MessageType.RECEIPT, ReceiptResponseMetadata>
  | Message<typeof MessageType.TASK_STATUS, TaskResponseMetadata>
  | Message<typeof MessageType.TASK_LIST, TaskListResponseMetadata>
  | Message<typeof MessageType.CANCEL, TaskResponseMetadata>
  | Message<typeof MessageType.ERROR, ErrorMetadata>;
export type G2Event =
  | (Message<typeof MessageType.DATA, DataMetadata> & { readonly payload: Uint8Array })
  | Message<typeof MessageType.CHECKPOINT, CheckpointMetadata>
  | Message<typeof MessageType.WINDOW, WindowMetadata>
  | Message<typeof MessageType.TASK_EVENT, TaskEventMetadata>
  | Message<typeof MessageType.ERROR, ErrorMetadata>;

const successKeys = ['ok', 'code', 'message', 'retryable'] as const;
const fileKeys = ['fileId', 'dirId', 'objectId', 'version', 'name', 'size', 'sha256', 'committedAtMs'] as const;
const receiptKeys = ['receiptId', 'objectId', 'version', 'size', 'sha256'] as const;
const taskKeys = ['transferId', 'clientOperationId', 'direction', 'state', 'taskRevision', 'name', 'size', 'sha256',
  'durableOffset', 'durablePrefixSha256', 'leaseEpoch', 'createdAtMs', 'updatedAtMs', 'expiresAtMs', 'error'] as const;
const states: readonly TaskState[] = ['PREPARING', 'READY', 'TRANSFERRING', 'VERIFYING', 'COMMITTING', 'AWAITING_RECEIPT',
  'PAUSING', 'PAUSED', 'INTERRUPTED', 'COMPLETED', 'FAILED', 'CANCELLED', 'EXPIRED'];
const terminalStates: readonly TaskState[] = ['COMPLETED', 'FAILED', 'CANCELLED', 'EXPIRED'];
const encoder = new TextEncoder();

function invalid(field: string): never {
  // Only schema-owned paths appear in errors, never hostile field names or values.
  throw new ProtocolError('BAD_FRAME', `Invalid G2 field: ${field}`);
}
function object(value: unknown, required: readonly string[], optional: readonly string[] = []): JsonObject {
  if (value === null || Array.isArray(value) || typeof value !== 'object') invalid('object');
  for (const key of required) if (!Object.hasOwn(value, key)) invalid('required field');
  const allowed = new Set([...required, ...optional]);
  if (Object.keys(value).some(key => !allowed.has(key))) invalid('unknown field');
  return value as JsonObject;
}
function text(value: unknown, field: string, min: number, max: number): string {
  if (typeof value !== 'string') invalid(field);
  const bytes = encoder.encode(value).byteLength;
  if (bytes < min || bytes > max || /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(value)) invalid(field);
  return value;
}
function integer(value: unknown, field: string, min: number, max: number): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < min || value > max) invalid(field);
  return value;
}
function choice<T extends string>(value: unknown, values: readonly T[], field: string): T {
  if (typeof value !== 'string' || !values.includes(value as T)) invalid(field);
  return value as T;
}
function uuid(value: unknown, field: string): string {
  if (typeof value !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)
    || value === '00000000-0000-0000-0000-000000000000') invalid(field);
  return value.toLowerCase();
}
function decimal(value: unknown, positive = false): UInt64String {
  const parsed = parseUInt64(value);
  if (positive && parsed === 0n) invalid('positive uint64');
  return value as string;
}
function hash(value: unknown): string {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value)) invalid('sha256');
  return value;
}
function sizeHash(size: string, sha256: string): void {
  if (size === '0' && sha256 !== EMPTY_SHA256) invalid('empty content hash');
}
/** Names are logical leaf names, never filesystem paths. Normalization precedes the byte limit. */
export function normalizeName(value: unknown): string {
  if (typeof value !== 'string') invalid('name');
  const normalized = text(value.normalize('NFC'), 'name', 1, 255);
  if (normalized === '.' || normalized === '..' || /[/\\\p{Cc}]/u.test(normalized)) invalid('name');
  return normalized;
}
function wireName(value: unknown): string {
  const result = normalizeName(value);
  if (result !== value) invalid('noncanonical name');
  return result;
}
function cursor(value: unknown): string {
  const result = text(value, 'cursor', 1, 2048);
  if (!/^[A-Za-z0-9_-]+$/.test(result)) invalid('cursor');
  return result;
}
function pagination(value: JsonObject): PaginationRequest {
  return {
    ...(Object.hasOwn(value, 'cursor') ? { cursor: cursor(value.cursor) } : {}),
    ...(Object.hasOwn(value, 'limit') ? { limit: integer(value.limit, 'limit', 1, 20) } : {}),
  };
}
function nextCursor(value: unknown): string | null { return value === null ? null : cursor(value); }
function actions(value: unknown): TransferAction[] {
  if (!Array.isArray(value) || value.length > 3) invalid('actions');
  const result = value.map(item => choice(item, ['LIST', 'READ', 'WRITE'] as const, 'action'));
  if (new Set(result).size !== result.length) invalid('duplicate actions');
  return result;
}
function success(value: JsonObject): SuccessMetadata {
  if (value.ok !== true || value.code !== 'OK' || value.retryable !== false) invalid('success');
  return createSuccessMetadata(text(value.message, 'message', 0, 512));
}
function error(value: unknown): ErrorMetadata {
  const data = object(value, successKeys, ['retryAfterMs']);
  if (data.ok !== false || typeof data.retryable !== 'boolean') invalid('error');
  const code = text(data.code, 'code', 1, 64);
  if (!/^[A-Z][A-Z0-9_]*$/.test(code)) invalid('code');
  return createErrorMetadata({ code, message: text(data.message, 'message', 0, 512), retryable: data.retryable,
    ...(Object.hasOwn(data, 'retryAfterMs') ? { retryAfterMs: integer(data.retryAfterMs, 'retryAfterMs', 0, 300_000) } : {}),
  });
}
function file(value: unknown): TransferFile {
  const data = object(value, fileKeys);
  const result: TransferFile = {
    fileId: uuid(data.fileId, 'fileId'), dirId: uuid(data.dirId, 'dirId'), objectId: uuid(data.objectId, 'objectId'),
    version: decimal(data.version, true), name: wireName(data.name), size: decimal(data.size), sha256: hash(data.sha256),
    committedAtMs: integer(data.committedAtMs, 'committedAtMs', 0, Number.MAX_SAFE_INTEGER),
  };
  sizeHash(result.size, result.sha256);
  return result;
}
function receipt(value: unknown): ReceiptProof {
  const data = object(value, receiptKeys);
  const result: ReceiptProof = { receiptId: uuid(data.receiptId, 'receiptId'), objectId: uuid(data.objectId, 'objectId'),
    version: decimal(data.version, true), size: decimal(data.size), sha256: hash(data.sha256) };
  sizeHash(result.size, result.sha256);
  return result;
}
function headerTaskId(header: FrameHeader): string {
  const hex = Array.from(header.transferId, byte => byte.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
export function parseTaskSnapshot(value: unknown, header?: FrameHeader): TaskSnapshot {
  if (value === null || Array.isArray(value) || typeof value !== 'object') invalid('task');
  const direction = choice((value as JsonObject).direction, ['upload', 'download'] as const, 'direction');
  const data = object(value, [...taskKeys, ...(direction === 'upload' ? ['dirId', 'file', 'reservation'] : ['file'])]);
  const common: TaskCommon = {
    transferId: uuid(data.transferId, 'transferId'), clientOperationId: uuid(data.clientOperationId, 'clientOperationId'),
    state: choice(data.state, states, 'state'), taskRevision: decimal(data.taskRevision, true),
    name: wireName(data.name), size: decimal(data.size), sha256: hash(data.sha256), durableOffset: decimal(data.durableOffset),
    durablePrefixSha256: hash(data.durablePrefixSha256), leaseEpoch: decimal(data.leaseEpoch),
    createdAtMs: integer(data.createdAtMs, 'createdAtMs', 0, Number.MAX_SAFE_INTEGER),
    updatedAtMs: integer(data.updatedAtMs, 'updatedAtMs', 0, Number.MAX_SAFE_INTEGER),
    expiresAtMs: data.expiresAtMs === null ? null : integer(data.expiresAtMs, 'expiresAtMs', 0, Number.MAX_SAFE_INTEGER),
    error: data.error === null ? null : error(data.error),
  };
  if (header && common.transferId !== headerTaskId(header)) invalid('task/header identity');
  if (common.updatedAtMs < common.createdAtMs || (common.expiresAtMs !== null && common.expiresAtMs < common.createdAtMs)) invalid('task time order');
  if (parseUInt64(common.durableOffset) > parseUInt64(common.size)) invalid('durableOffset');
  sizeHash(common.size, common.sha256);
  sizeHash(common.durableOffset, common.durablePrefixSha256);
  // Before completion an actual durable prefix can disagree with the expected
  // hash: HASH_MISMATCH must remain representable in a failed task snapshot.
  if (common.state === 'COMPLETED' && (common.durableOffset !== common.size
    || common.durablePrefixSha256 !== common.sha256 || common.error !== null)) invalid('completed content');
  const content = data.file === null ? null : file(data.file);
  if (content && (content.name !== common.name || content.size !== common.size || content.sha256 !== common.sha256)) invalid('task/file content');
  if (direction === 'download') {
    if (!content) invalid('download file');
    return { ...common, direction, file: content };
  }
  const dirId = uuid(data.dirId, 'dirId');
  if (common.state === 'AWAITING_RECEIPT') invalid('upload receipt state');
  const reservation = choice(data.reservation, ['HELD', 'CONVERTED', 'RELEASED'] as const, 'reservation');
  const expected = common.state === 'COMPLETED' ? 'CONVERTED' : terminalStates.includes(common.state) ? 'RELEASED' : 'HELD';
  if (reservation !== expected || (content !== null) !== (common.state === 'COMPLETED')) invalid('upload publication');
  if (content && content.dirId !== dirId) invalid('task/file directory');
  return { ...common, direction, dirId, file: content, reservation };
}
const task = parseTaskSnapshot;
function uploadTask(value: unknown, header: FrameHeader): UploadTaskSnapshot {
  const result = task(value, header);
  if (result.direction !== 'upload') invalid('upload task');
  return result;
}
function downloadTask(value: unknown, header: FrameHeader): DownloadTaskSnapshot {
  const result = task(value, header);
  if (result.direction !== 'download') invalid('download task');
  return result;
}
function lease(value: unknown, snapshot: TaskSnapshot): TransferLease | null {
  if (value === null) return null;
  const data = object(value, ['leaseEpoch', 'connectionId', 'startOffset']);
  const result = { leaseEpoch: decimal(data.leaseEpoch, true), connectionId: uuid(data.connectionId, 'connectionId'), startOffset: decimal(data.startOffset) };
  if (result.leaseEpoch !== snapshot.leaseEpoch || parseUInt64(result.startOffset) > parseUInt64(snapshot.durableOffset)
    || ['PREPARING', 'PAUSED', 'INTERRUPTED', ...terminalStates].includes(snapshot.state)) invalid('lease/task consistency');
  return result;
}
function entry(value: unknown, dirId: string): DirectoryEntry {
  if (value === null || Array.isArray(value) || typeof value !== 'object') invalid('entry');
  const kind = choice((value as JsonObject).kind, ['directory', 'file'] as const, 'kind');
  if (kind === 'directory') {
    const data = object(value, ['kind', 'dirId', 'name', 'actions']);
    const childId = uuid(data.dirId, 'dirId');
    if (childId === dirId) invalid('self directory entry');
    return { kind, dirId: childId, name: wireName(data.name), actions: actions(data.actions) };
  }
  const data = object(value, ['kind', 'file', 'actions']);
  const content = file(data.file);
  if (content.dirId !== dirId) invalid('entry directory');
  return { kind, file: content, actions: actions(data.actions) };
}
function array(value: unknown, field: string): unknown[] {
  if (!Array.isArray(value) || value.length > 20) invalid(field);
  return value;
}
function senderIs(sender: EndpointRole, expected: EndpointRole): void { if (sender !== expected) invalid('sender direction'); }

/** Recheck constructed frames too, without copying/retaining binary payloads. */
function prepare(frame: Frame, sender: EndpointRole, flags: FrameFlag): JsonObject {
  if (sender !== 'client' && sender !== 'server') throw new RangeError('Unknown endpoint role');
  const h = frame.header;
  if (h.flags !== flags) invalid('flags');
  if (typeof h.requestId !== 'bigint' || h.requestId < 0n || h.requestId > MAX_UINT64) invalid('requestId');
  if (flags === FrameFlag.EVENT) {
    if (h.requestId !== 0n) invalid('event requestId');
  } else {
    const origin = flags === FrameFlag.RESPONSE ? (sender === 'client' ? 'server' : 'client') : sender;
    if (h.requestId === 0n || h.requestId % 2n !== (origin === 'client' ? 1n : 0n)) invalid('request parity');
  }
  if (!(h.transferId instanceof Uint8Array) || h.transferId.byteLength !== 16) invalid('transferId');
  const nonTask = h.type === MessageType.LIST || h.type === MessageType.TASK_LIST
    || ((h.type === MessageType.UPLOAD_BEGIN || h.type === MessageType.DOWNLOAD_BEGIN) && flags === FrameFlag.REQUEST);
  const nil = h.transferId.every(byte => byte === 0);
  if (h.type !== MessageType.ERROR && nil !== nonTask) invalid('transferId presence');
  if (typeof h.offset !== 'bigint' || h.offset < 0n || h.offset > MAX_UINT64
    || (h.offset !== 0n && h.type !== MessageType.DATA && h.type !== MessageType.CHECKPOINT)) invalid('offset');
  if (!(frame.payload instanceof Uint8Array) || !Number.isSafeInteger(h.payloadLength) || h.payloadLength !== frame.payload.byteLength
    || h.payloadLength < 0 || h.payloadLength > MAX_PAYLOAD_BYTES) invalid('payload length');
  if (h.type === MessageType.DATA ? h.payloadLength === 0 : h.payloadLength !== 0) invalid('payload type');
  if (h.offset + BigInt(h.payloadLength) > MAX_UINT64) invalid('offset overflow');
  integer(h.metadataLength, 'metadataLength', 2, MAX_METADATA_BYTES);
  // Whitespace in received JSON may make the original wire length larger; re-encoding
  // validates values/budgets, but must not demand equality with that wire length.
  encodeStrictJson(frame.metadata);
  return frame.metadata;
}

/** Shared with the durable command boundary; it validates the full intent before an idempotency fingerprint is built. */
export function parseResumeRequestMetadata(value: unknown): ResumeRequestMetadata {
  if (value === null || Array.isArray(value) || typeof value !== 'object') invalid('resume request');
  encodeStrictJson(value as JsonObject);
  const direction = choice((value as JsonObject).direction, ['upload', 'download'] as const, 'resume direction');
  const data = object(value, ['resumeOperationId', 'expectedLeaseEpoch', 'clientOperationId', 'direction', 'size', 'sha256',
    ...(direction === 'download' ? ['objectId', 'version', 'durableOffset', 'durablePrefixSha256'] : [])]);
  const common: ResumeRequestCommon = {
    resumeOperationId: uuid(data.resumeOperationId, 'resumeOperationId'), expectedLeaseEpoch: decimal(data.expectedLeaseEpoch),
    clientOperationId: uuid(data.clientOperationId, 'clientOperationId'), size: decimal(data.size), sha256: hash(data.sha256),
  };
  sizeHash(common.size, common.sha256);
  if (direction === 'upload') return { ...common, direction };
  const durableOffset = decimal(data.durableOffset), durablePrefixSha256 = hash(data.durablePrefixSha256);
  if (parseUInt64(durableOffset) > parseUInt64(common.size)) invalid('resume durableOffset');
  sizeHash(durableOffset, durablePrefixSha256);
  return { ...common, direction, objectId: uuid(data.objectId, 'objectId'), version: decimal(data.version, true),
    durableOffset, durablePrefixSha256 };
}

/** Shape checks only: ownership, stored checkpoints, file limits and request correlation belong to the coordinator. */
export function validateResumeRequest(frame: Frame, sender: EndpointRole): ResumeRequest {
  const metadata = prepare(frame, sender, FrameFlag.REQUEST), header = frame.header;
  senderIs(sender, 'client');
  switch (header.type) {
    case MessageType.PAUSE: {
      const phase = choice(metadata.phase, ['request', 'confirm'] as const, 'pause phase');
      const data = object(metadata, ['phase', 'leaseEpoch', ...(phase === 'confirm' ? ['durableOffset', 'durablePrefixSha256'] : [])]);
      const leaseEpoch = decimal(data.leaseEpoch, true);
      if (phase === 'request') return { type: header.type, header, metadata: { phase, leaseEpoch } };
      const durableOffset = decimal(data.durableOffset), durablePrefixSha256 = hash(data.durablePrefixSha256);
      sizeHash(durableOffset, durablePrefixSha256);
      return { type: header.type, header, metadata: { phase, leaseEpoch, durableOffset, durablePrefixSha256 } };
    }
    case MessageType.RESUME:
      return { type: header.type, header, metadata: parseResumeRequestMetadata(metadata) };
    default: throw new ProtocolError('BAD_FRAME', 'Message is not supported by resume request schemas');
  }
}

/** A lease is usable only after the operation owner completes durable reset and checks the response connection. */
export function validateResumeResponse(frame: Frame, sender: EndpointRole): ResumeResponse {
  const metadata = prepare(frame, sender, FrameFlag.RESPONSE), header = frame.header;
  senderIs(sender, 'server');
  switch (header.type) {
    case MessageType.PAUSE: {
      const data = object(metadata, [...successKeys, 'task']);
      const snapshot = task(data.task, header);
      if (!['PAUSING', 'PAUSED', ...terminalStates].includes(snapshot.state)
        || (snapshot.direction === 'upload' && snapshot.state === 'PAUSING')) invalid('pause state');
      return { type: header.type, header, metadata: { ...success(data), task: snapshot } };
    }
    case MessageType.RESUME: {
      const data = object(metadata, [...successKeys, 'resumeOperationId', 'task', 'lease']);
      const snapshot = task(data.task, header), granted = lease(data.lease, snapshot);
      // Reset commits persist this exact snapshot for replay, rather than combining an old lease with later progress.
      if (granted && (!['READY', 'TRANSFERRING'].includes(snapshot.state)
        || granted.startOffset !== snapshot.durableOffset)) invalid('resume lease/reset consistency');
      return { type: header.type, header, metadata: { ...success(data), resumeOperationId: uuid(data.resumeOperationId, 'resumeOperationId'),
        task: snapshot, lease: granted } };
    }
    case MessageType.ERROR:
      return { type: header.type, header, metadata: error(metadata) };
    default: throw new ProtocolError('BAD_FRAME', 'Message is not supported by resume response schemas');
  }
}

/** G2 requests only; HELLO/auth remain in the unchanged G1 validators. */
export function validateG2Request(frame: Frame, sender: EndpointRole): G2Request {
  const metadata = prepare(frame, sender, FrameFlag.REQUEST), header = frame.header;
  if (header.type !== MessageType.FINISH) senderIs(sender, 'client');
  switch (header.type) {
    case MessageType.LIST: {
      const data = object(metadata, ['dirId'], ['cursor', 'limit']);
      return { type: header.type, header, metadata: { dirId: uuid(data.dirId, 'dirId'), ...pagination(data) } };
    }
    case MessageType.UPLOAD_BEGIN: {
      const data = object(metadata, ['clientOperationId', 'dirId', 'name', 'size', 'sha256']);
      const result = { clientOperationId: uuid(data.clientOperationId, 'clientOperationId'), dirId: uuid(data.dirId, 'dirId'),
        name: normalizeName(data.name), size: decimal(data.size), sha256: hash(data.sha256) };
      sizeHash(result.size, result.sha256);
      return { type: header.type, header, metadata: result };
    }
    case MessageType.DOWNLOAD_BEGIN: {
      const data = object(metadata, ['clientOperationId', 'fileId']);
      return { type: header.type, header, metadata: { clientOperationId: uuid(data.clientOperationId, 'clientOperationId'), fileId: uuid(data.fileId, 'fileId') } };
    }
    case MessageType.FINISH: {
      const data = object(metadata, ['leaseEpoch', 'size', 'sha256', ...(sender === 'server' ? ['objectId', 'version'] : [])]);
      const result = { leaseEpoch: decimal(data.leaseEpoch, true), size: decimal(data.size), sha256: hash(data.sha256) };
      sizeHash(result.size, result.sha256);
      return { type: header.type, header, metadata: sender === 'client' ? result
        : { ...result, objectId: uuid(data.objectId, 'objectId'), version: decimal(data.version, true) } };
    }
    case MessageType.RECEIPT:
      return { type: header.type, header, metadata: receipt(metadata) };
    case MessageType.TASK_STATUS:
      object(metadata, []);
      return { type: header.type, header, metadata: {} };
    case MessageType.TASK_LIST: {
      const data = object(metadata, [], ['cursor', 'limit']);
      return { type: header.type, header, metadata: pagination(data) };
    }
    case MessageType.CANCEL: {
      const data = object(metadata, [], ['leaseEpoch']);
      return { type: header.type, header, metadata: Object.hasOwn(data, 'leaseEpoch') ? { leaseEpoch: decimal(data.leaseEpoch, true) } : {} };
    }
    default: throw new ProtocolError('BAD_FRAME', 'Message is not supported by G2 request schemas');
  }
}

/** Correlation with the original request/connection remains the operation owner's responsibility. */
export function validateG2Response(frame: Frame, sender: EndpointRole): G2Response {
  const metadata = prepare(frame, sender, FrameFlag.RESPONSE), header = frame.header;
  if (header.type !== MessageType.FINISH && header.type !== MessageType.ERROR) senderIs(sender, 'server');
  switch (header.type) {
    case MessageType.LIST: {
      const data = object(metadata, [...successKeys, 'dirId', 'actions', 'entries', 'nextCursor']);
      const dirId = uuid(data.dirId, 'dirId');
      const entries = array(data.entries, 'entries').map(item => entry(item, dirId));
      const ids = entries.map(item => item.kind === 'directory' ? `directory:${item.dirId}` : `file:${item.file.fileId}`);
      if (new Set(ids).size !== ids.length) invalid('duplicate entries');
      return { type: header.type, header, metadata: { ...success(data), dirId, actions: actions(data.actions), entries, nextCursor: nextCursor(data.nextCursor) } };
    }
    case MessageType.UPLOAD_BEGIN: {
      const data = object(metadata, [...successKeys, 'task', 'lease']);
      const snapshot = uploadTask(data.task, header);
      return { type: header.type, header, metadata: { ...success(data), task: snapshot, lease: lease(data.lease, snapshot) } };
    }
    case MessageType.DOWNLOAD_BEGIN: {
      const data = object(metadata, [...successKeys, 'task', 'lease']);
      const snapshot = downloadTask(data.task, header);
      return { type: header.type, header, metadata: { ...success(data), task: snapshot, lease: lease(data.lease, snapshot) } };
    }
    case MessageType.FINISH: {
      if (sender === 'server') {
        const data = object(metadata, [...successKeys, 'leaseEpoch', 'task']);
        const snapshot = uploadTask(data.task, header), epoch = decimal(data.leaseEpoch, true);
        if (!['VERIFYING', 'COMMITTING', 'COMPLETED'].includes(snapshot.state) || snapshot.leaseEpoch !== epoch) invalid('upload finish state/lease');
        return { type: header.type, header, metadata: { ...success(data), leaseEpoch: epoch, task: snapshot } };
      }
      const state = choice(metadata.state, ['VERIFYING', 'COMMITTING', 'LOCAL_COMMITTED'] as const, 'download finish state');
      const data = object(metadata, [...successKeys, 'leaseEpoch', 'state', ...(state === 'LOCAL_COMMITTED' ? ['receipt'] : [])]);
      const common = { ...success(data), leaseEpoch: decimal(data.leaseEpoch, true) };
      return { type: header.type, header, metadata: state === 'LOCAL_COMMITTED'
        ? { ...common, state, receipt: receipt(data.receipt) } : { ...common, state } };
    }
    case MessageType.RECEIPT: {
      const data = object(metadata, [...successKeys, 'task']);
      const snapshot = downloadTask(data.task, header);
      if (snapshot.state !== 'COMPLETED') invalid('receipt completion');
      return { type: header.type, header, metadata: { ...success(data), task: snapshot } };
    }
    case MessageType.TASK_STATUS:
    case MessageType.CANCEL: {
      const data = object(metadata, [...successKeys, 'task']);
      const snapshot = task(data.task, header);
      if (header.type === MessageType.CANCEL && !terminalStates.includes(snapshot.state)) invalid('cancel terminal state');
      return { type: header.type, header, metadata: { ...success(data), task: snapshot } };
    }
    case MessageType.TASK_LIST: {
      const data = object(metadata, [...successKeys, 'tasks', 'nextCursor']);
      const tasks = array(data.tasks, 'tasks').map(item => task(item));
      if (new Set(tasks.map(item => item.transferId)).size !== tasks.length) invalid('duplicate tasks');
      return { type: header.type, header, metadata: { ...success(data), tasks, nextCursor: nextCursor(data.nextCursor) } };
    }
    case MessageType.ERROR:
      return { type: header.type, header, metadata: error(metadata) };
    default: throw new ProtocolError('BAD_FRAME', 'Message is not supported by G2 response schemas');
  }
}

/** Stream events never consume request-ledger slots; task direction is checked by the coordinator. */
export function validateG2Event(frame: Frame, sender: EndpointRole): G2Event {
  const metadata = prepare(frame, sender, FrameFlag.EVENT), header = frame.header;
  switch (header.type) {
    case MessageType.DATA: {
      const data = object(metadata, ['leaseEpoch']);
      return { type: header.type, header, metadata: { leaseEpoch: decimal(data.leaseEpoch, true) }, payload: frame.payload };
    }
    case MessageType.CHECKPOINT: {
      const data = object(metadata, ['leaseEpoch', 'durablePrefixSha256']);
      const prefix = hash(data.durablePrefixSha256);
      sizeHash(header.offset.toString(), prefix);
      return { type: header.type, header, metadata: { leaseEpoch: decimal(data.leaseEpoch, true), durablePrefixSha256: prefix } };
    }
    case MessageType.WINDOW: {
      const data = object(metadata, ['leaseEpoch', 'sendLimit']);
      return { type: header.type, header, metadata: { leaseEpoch: decimal(data.leaseEpoch, true), sendLimit: decimal(data.sendLimit) } };
    }
    case MessageType.TASK_EVENT: {
      senderIs(sender, 'server');
      const data = object(metadata, ['task']);
      return { type: header.type, header, metadata: { task: task(data.task, header) } };
    }
    case MessageType.ERROR:
      return { type: header.type, header, metadata: error(metadata) };
    default: throw new ProtocolError('BAD_FRAME', 'Message is not supported by G2 event schemas');
  }
}
