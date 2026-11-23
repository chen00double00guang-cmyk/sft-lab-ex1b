import {
  FrameFlag, HEADER_BYTES, isMessageType, isStreamType, MAGIC, MAX_PAYLOAD_BYTES,
  MAX_UINT64, MessageType, VERSION,
} from './constants.js';
import { encodeStrictJson, parseStrictJson, resolveJsonLimits } from './strict-json.js';
import {
  ProtocolError, type CodecLimits, type DecodeStep, type EncodedFrame,
  type FrameHeader, type FrameInput,
} from './types.js';

const magicBytes = new TextEncoder().encode(MAGIC);
const nonTaskTypes = new Set<number>([
  MessageType.HELLO, MessageType.AUTH_PASSWORD, MessageType.AUTH_KEY_BEGIN,
  MessageType.AUTH_KEY_PROOF, MessageType.LIST, MessageType.FILE_CONTROL, MessageType.TASK_LIST,
  MessageType.PING, MessageType.GOAWAY, MessageType.LOGOUT,
]);

function resolveLimits(options: Partial<CodecLimits>): CodecLimits {
  const maxPayloadBytes = options.maxPayloadBytes ?? MAX_PAYLOAD_BYTES;
  if (!Number.isSafeInteger(maxPayloadBytes) || maxPayloadBytes < 1 || maxPayloadBytes > MAX_PAYLOAD_BYTES) {
    throw new RangeError('Payload limit must be a positive integer within the protocol limit');
  }
  return { ...resolveJsonLimits(options), maxPayloadBytes };
}

function badFrame(message: string): never {
  throw new ProtocolError('BAD_FRAME', message);
}

function validateHeader(header: FrameHeader, limits: CodecLimits): void {
  if (!isMessageType(header.type)) badFrame('Unknown message type');
  if (![FrameFlag.REQUEST, FrameFlag.RESPONSE, FrameFlag.EVENT].includes(header.flags)) {
    badFrame('Unknown frame flags');
  }
  if (isStreamType(header.type)) {
    if (header.flags !== FrameFlag.EVENT) badFrame('Stream messages require event flags');
  } else if (header.type === MessageType.ERROR) {
    if (header.flags === FrameFlag.REQUEST) badFrame('ERROR cannot be a request');
  } else if (header.flags === FrameFlag.EVENT) {
    badFrame('Request messages cannot use event flags');
  }
  if (typeof header.requestId !== 'bigint' || header.requestId < 0n || header.requestId > MAX_UINT64) {
    badFrame('Invalid request identifier');
  }
  if ((header.flags === FrameFlag.EVENT) !== (header.requestId === 0n)) {
    badFrame('Request identifier does not match frame flags');
  }
  if (typeof header.offset !== 'bigint' || header.offset < 0n || header.offset > MAX_UINT64) {
    badFrame('Invalid file offset');
  }
  if (header.offset !== 0n && header.type !== MessageType.DATA && header.type !== MessageType.CHECKPOINT) {
    badFrame('This message cannot carry a file offset');
  }
  if (!(header.transferId instanceof Uint8Array) || header.transferId.byteLength !== 16) {
    badFrame('Transfer identifier must contain 16 bytes');
  }
  const zeroTransfer = header.transferId.every(byte => byte === 0);
  const begin = header.type === MessageType.UPLOAD_BEGIN || header.type === MessageType.DOWNLOAD_BEGIN;
  if (nonTaskTypes.has(header.type) || (begin && header.flags === FrameFlag.REQUEST)) {
    if (!zeroTransfer) badFrame('This message cannot carry a transfer identifier');
  } else if (header.type !== MessageType.ERROR && zeroTransfer) {
    badFrame('Task messages require a transfer identifier');
  }
  if (!Number.isSafeInteger(header.metadataLength) || header.metadataLength < 2 || header.metadataLength > limits.maxBytes) {
    throw new ProtocolError('LIMIT_EXCEEDED', 'Invalid metadata length');
  }
  if (!Number.isSafeInteger(header.payloadLength) || header.payloadLength < 0 || header.payloadLength > limits.maxPayloadBytes) {
    throw new ProtocolError('LIMIT_EXCEEDED', 'Invalid payload length');
  }
  if (header.type !== MessageType.DATA && header.payloadLength !== 0) {
    badFrame('Only DATA can carry binary payload');
  }
  if (header.type === MessageType.DATA && header.payloadLength === 0) {
    badFrame('DATA payload must not be empty');
  }
  if (header.offset + BigInt(header.payloadLength) > MAX_UINT64) badFrame('File offset overflow');
}

function readHeader(bytes: Uint8Array, limits: CodecLimits): FrameHeader {
  if (!magicBytes.every((byte, index) => bytes[index] === byte)) badFrame('Invalid protocol magic');
  if (bytes[4] !== VERSION) {
    throw new ProtocolError('UNSUPPORTED_VERSION', 'Unsupported protocol version');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, HEADER_BYTES);
  const header: FrameHeader = {
    type: view.getUint8(5) as MessageType,
    flags: view.getUint16(6, false) as FrameFlag,
    metadataLength: view.getUint32(8, false),
    payloadLength: view.getUint32(12, false),
    requestId: view.getBigUint64(16, false),
    transferId: bytes.slice(24, 40),
    offset: view.getBigUint64(40, false),
  };
  validateHeader(header, limits);
  return Object.freeze(header);
}

export function encodeFrame(input: FrameInput, options: Partial<CodecLimits> = {}): EncodedFrame {
  const limits = resolveLimits(options);
  const metadata = encodeStrictJson(input.metadata, limits);
  const payload = input.payload ?? new Uint8Array(0);
  if (!(payload instanceof Uint8Array)) badFrame('Binary payload must be a Uint8Array');
  const header: FrameHeader = {
    type: input.type,
    flags: input.flags,
    requestId: input.requestId,
    transferId: input.transferId ?? new Uint8Array(16),
    offset: input.offset ?? 0n,
    metadataLength: metadata.byteLength,
    payloadLength: payload.byteLength,
  };
  validateHeader(header, limits);
  const bytes = new Uint8Array(HEADER_BYTES);
  bytes.set(magicBytes);
  const view = new DataView(bytes.buffer);
  view.setUint8(4, VERSION);
  view.setUint8(5, header.type);
  view.setUint16(6, header.flags, false);
  view.setUint32(8, header.metadataLength, false);
  view.setUint32(12, header.payloadLength, false);
  view.setBigUint64(16, header.requestId, false);
  bytes.set(header.transferId, 24);
  view.setBigUint64(40, header.offset, false);
  return Object.freeze({
    parts: Object.freeze([bytes, metadata, payload]),
    byteLength: HEADER_BYTES + metadata.byteLength + payload.byteLength,
  });
}

/** Incremental, pull-based decoding: one result at a time, never an unbounded frame array. */
export class FrameDecoder {
  private readonly limits: CodecLimits;
  private readonly headerBytes = new Uint8Array(HEADER_BYTES);
  private headerUsed = 0;
  private header: FrameHeader | undefined;
  private metadataBytes = new Uint8Array(0);
  private metadataUsed = 0;
  private payloadBytes = new Uint8Array(0);
  private payloadUsed = 0;
  private broken = false;
  private ended = false;

  constructor(options: Partial<CodecLimits> = {}) { this.limits = resolveLimits(options); }

  get failed(): boolean { return this.broken; }
  get bufferedBytes(): number { return this.headerUsed + this.metadataUsed + this.payloadUsed; }
  /** Owned byte-array capacity, excluding a completed frame transferred to the caller. */
  get allocatedBytes(): number {
    return HEADER_BYTES + (this.header?.transferId.byteLength ?? 0)
      + this.metadataBytes.byteLength + this.payloadBytes.byteLength;
  }

  consume(input: Uint8Array): DecodeStep {
    if (this.broken || this.ended) throw new ProtocolError('DECODER_CLOSED', 'Decoder is closed');
    let consumed = 0;
    try {
      if (!(input instanceof Uint8Array)) badFrame('Input must be a Uint8Array');
      if (this.header === undefined) {
        const count = Math.min(HEADER_BYTES - this.headerUsed, input.byteLength);
        this.headerBytes.set(input.subarray(0, count), this.headerUsed);
        this.headerUsed += count;
        consumed += count;
        if (this.headerUsed !== HEADER_BYTES) return { status: 'need-more', consumed };
        this.header = readHeader(this.headerBytes, this.limits);
        // No body allocation happens until every fixed-header constraint passes.
        this.metadataBytes = new Uint8Array(this.header.metadataLength);
        this.payloadBytes = new Uint8Array(this.header.payloadLength);
      }
      const metadataCount = Math.min(this.metadataBytes.byteLength - this.metadataUsed, input.byteLength - consumed);
      this.metadataBytes.set(input.subarray(consumed, consumed + metadataCount), this.metadataUsed);
      this.metadataUsed += metadataCount;
      consumed += metadataCount;
      const payloadCount = Math.min(this.payloadBytes.byteLength - this.payloadUsed, input.byteLength - consumed);
      this.payloadBytes.set(input.subarray(consumed, consumed + payloadCount), this.payloadUsed);
      this.payloadUsed += payloadCount;
      consumed += payloadCount;
      if (this.metadataUsed !== this.metadataBytes.byteLength || this.payloadUsed !== this.payloadBytes.byteLength) {
        return { status: 'need-more', consumed };
      }
      const frame = Object.freeze({
        header: this.header,
        metadata: parseStrictJson(this.metadataBytes, this.limits),
        payload: this.payloadBytes,
      });
      this.resetFrame();
      return { status: 'frame', consumed, frame };
    } catch (error) {
      this.broken = true;
      this.resetFrame();
      throw error;
    }
  }

  end(): void {
    if (this.broken || this.ended) throw new ProtocolError('DECODER_CLOSED', 'Decoder is closed');
    this.ended = true;
    if (this.bufferedBytes !== 0) {
      this.broken = true;
      this.resetFrame();
      throw new ProtocolError('TRUNCATED_FRAME', 'Connection ended within a frame');
    }
  }

  private resetFrame(): void {
    this.headerUsed = 0;
    this.header = undefined;
    this.metadataBytes = new Uint8Array(0);
    this.metadataUsed = 0;
    this.payloadBytes = new Uint8Array(0);
    this.payloadUsed = 0;
  }
}
