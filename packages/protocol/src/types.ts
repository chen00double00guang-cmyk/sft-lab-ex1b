import { MAX_UINT64, type FrameFlag, type MessageType } from './constants.js';

export type EndpointRole = 'client' | 'server';
export type JsonValue = null | boolean | number | string | JsonValue[] | JsonObject;
export interface JsonObject { [key: string]: JsonValue }

export interface FrameHeader {
  readonly type: MessageType;
  readonly flags: FrameFlag;
  readonly requestId: bigint;
  readonly transferId: Uint8Array;
  readonly offset: bigint;
  readonly metadataLength: number;
  readonly payloadLength: number;
}

/** The codec validates framing, not business fields, authorization, or task state. */
export interface Frame {
  readonly header: FrameHeader;
  readonly metadata: JsonObject;
  readonly payload: Uint8Array;
}

export interface FrameInput {
  readonly type: MessageType;
  readonly flags: FrameFlag;
  readonly requestId: bigint;
  readonly transferId?: Uint8Array;
  readonly offset?: bigint;
  readonly metadata: JsonObject;
  readonly payload?: Uint8Array;
}

export interface EncodedFrame {
  /** The payload is borrowed; do not mutate it before the transport finishes writing. */
  readonly parts: readonly Uint8Array[];
  readonly byteLength: number;
}

export type DecodeStep =
  | { readonly status: 'need-more'; readonly consumed: number }
  | { readonly status: 'frame'; readonly consumed: number; readonly frame: Frame };

export interface JsonLimits {
  readonly maxBytes: number;
  readonly maxDepth: number;
  readonly maxNodes: number;
}

export interface CodecLimits extends JsonLimits {
  readonly maxPayloadBytes: number;
}

export type ProtocolErrorCode =
  | 'BAD_FRAME' | 'UNSUPPORTED_VERSION' | 'BAD_UTF8' | 'BAD_JSON'
  | 'LIMIT_EXCEEDED' | 'TRUNCATED_FRAME' | 'DECODER_CLOSED'
  | 'BAD_REQUEST_ID' | 'UNEXPECTED_RESPONSE' | 'REQUEST_LIMIT'
  | 'REQUEST_ID_EXHAUSTED';

export class ProtocolError extends Error {
  constructor(readonly code: ProtocolErrorCode, message: string) {
    super(message);
    this.name = 'ProtocolError';
  }
}

/** Decimal wire values must be canonical and must never pass through Number. */
export function parseUInt64(value: unknown): bigint {
  if (typeof value !== 'string' || value.length > 20 || !/^(0|[1-9][0-9]*)$/.test(value)) {
    throw new ProtocolError('BAD_FRAME', 'Expected a canonical unsigned decimal string');
  }
  const result = BigInt(value);
  if (result > MAX_UINT64) {
    throw new ProtocolError('BAD_FRAME', 'Unsigned integer exceeds 64 bits');
  }
  return result;
}
