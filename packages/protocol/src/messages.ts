import { FrameFlag, MAX_METADATA_BYTES, MAX_PAYLOAD_BYTES, MAX_UINT64, MessageType } from './constants.js';
import { encodeStrictJson } from './strict-json.js';
import { ProtocolError, type EndpointRole, type Frame, type FrameHeader, type JsonObject } from './types.js';

export const G1_DEFAULT_LIMITS = Object.freeze({
  metadataBytes: MAX_METADATA_BYTES,
  payloadBytes: MAX_PAYLOAD_BYTES,
  taskWindowBytes: 1024 * 1024,
  connectionWindowBytes: 4 * 1024 * 1024,
});
export const G1_HEARTBEAT = Object.freeze({ intervalMs: 15_000 as const, timeoutMs: 45_000 as const });

export type SuccessMetadata = { ok: true; code: 'OK'; message: string; retryable: false };
export type ErrorMetadata = {
  ok: false; code: string; message: string; retryable: boolean; retryAfterMs?: number;
};
export type HelloRequestMetadata = { version: 1; clientName: string; capabilities: string[] };
export type HelloResponseMetadata = SuccessMetadata & {
  version: 1;
  connectionId: string;
  capabilities: string[];
  limits: { metadataBytes: number; payloadBytes: number; taskWindowBytes: number; connectionWindowBytes: number };
  heartbeat: { intervalMs: 15_000; timeoutMs: 45_000 };
};
export type AuthPasswordRequestMetadata = { username: string; password: string };
export type AuthPasswordResponseMetadata = SuccessMetadata & {
  user: { userId: string; username: string };
  roots: Array<{ dirId: string; name: string }>;
  session: { authMethod: 'password'; maxConnections: number };
};
export type AuthKeyBeginRequestMetadata = { username: string; keyId: string };
export type AuthKeyBeginResponseMetadata = SuccessMetadata & {
  challengeId: string; userId: string; username: string; keyId: string; fingerprint: string;
  connectionId: string; nonce: string; expiryUnixSeconds: string;
};
export type AuthKeyProofRequestMetadata = { challengeId: string; signature: string };
export type AuthKeyProofResponseMetadata = Omit<AuthPasswordResponseMetadata, 'session'> & {
  session: { authMethod: 'ed25519'; keyId: string; fingerprint: string; maxConnections: number };
};
export type PingRequestMetadata = { nonce: string };
export type PingResponseMetadata = SuccessMetadata & PingRequestMetadata;
export type LogoutRequestMetadata = Record<string, never>;
export type GoawayRequestMetadata = { reason: string; retryAfterMs: number };

type Message<T extends MessageType, M extends JsonObject> = {
  readonly type: T;
  readonly header: FrameHeader;
  readonly metadata: M;
};

export type G1Request =
  | Message<typeof MessageType.HELLO, HelloRequestMetadata>
  | Message<typeof MessageType.AUTH_PASSWORD, AuthPasswordRequestMetadata>
  | Message<typeof MessageType.AUTH_KEY_BEGIN, AuthKeyBeginRequestMetadata>
  | Message<typeof MessageType.AUTH_KEY_PROOF, AuthKeyProofRequestMetadata>
  | Message<typeof MessageType.PING, PingRequestMetadata>
  | Message<typeof MessageType.LOGOUT, LogoutRequestMetadata>
  | Message<typeof MessageType.GOAWAY, GoawayRequestMetadata>;

/** ERROR may be a correlated response or a requestId=0 connection event. */
export type G1Response =
  | Message<typeof MessageType.HELLO, HelloResponseMetadata>
  | Message<typeof MessageType.AUTH_PASSWORD, AuthPasswordResponseMetadata>
  | Message<typeof MessageType.AUTH_KEY_BEGIN, AuthKeyBeginResponseMetadata>
  | Message<typeof MessageType.AUTH_KEY_PROOF, AuthKeyProofResponseMetadata>
  | Message<typeof MessageType.PING, PingResponseMetadata>
  | Message<typeof MessageType.LOGOUT, SuccessMetadata>
  | Message<typeof MessageType.GOAWAY, SuccessMetadata>
  | Message<typeof MessageType.ERROR, ErrorMetadata>;

const encoder = new TextEncoder();
const successKeys = ['ok', 'code', 'message', 'retryable'] as const;
const upperIdentifier = /^[A-Z][A-Z0-9_]{0,63}$/;
const capabilityIdentifier = /^[a-z][a-z0-9_-]{0,31}$/;
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const nilUuid = '00000000-0000-0000-0000-000000000000';

function invalid(field: string): never {
  // Field paths come from the schema, never from attacker-controlled field names or values.
  throw new ProtocolError('BAD_FRAME', `Invalid G1 field: ${field}`);
}

function object(value: unknown, required: readonly string[], optional: readonly string[] = []): JsonObject {
  if (value === null || Array.isArray(value) || typeof value !== 'object') invalid('object');
  for (const key of required) if (!Object.hasOwn(value, key)) invalid('required field');
  const allowed = new Set([...required, ...optional]);
  if (Object.keys(value).some(key => !allowed.has(key))) invalid('unknown field');
  return value as JsonObject;
}

function text(value: unknown, field: string, minimum: number, maximum: number): string {
  if (typeof value !== 'string') invalid(field);
  const bytes = encoder.encode(value).byteLength;
  if (bytes < minimum || bytes > maximum) invalid(field);
  return value;
}

function integer(value: unknown, field: string, minimum: number, maximum: number): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < minimum || value > maximum) invalid(field);
  return value;
}

function uuid(value: unknown, field: string): string {
  if (typeof value !== 'string' || !uuidPattern.test(value) || value === nilUuid) invalid(field);
  return value;
}

function username(value: unknown): string {
  const result = text(value, 'username', 1, 64);
  for (const character of result) {
    const code = character.charCodeAt(0);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) invalid('username');
  }
  return result;
}

function capabilities(value: unknown): string[] {
  if (!Array.isArray(value) || value.length > 16) invalid('capabilities');
  return value.map(item => {
    if (typeof item !== 'string' || !capabilityIdentifier.test(item)) invalid('capabilities');
    return item;
  });
}

function nonce(value: unknown): string {
  if (typeof value !== 'string' || !/^[0-9a-f]{32}$/.test(value)) invalid('nonce');
  return value;
}

function hex(value: unknown, field: string, length: number): string {
  if (typeof value !== 'string' || value.length !== length || !/^[0-9a-f]+$/.test(value)) invalid(field);
  return value;
}
function expiry(value: unknown): string {
  if (typeof value !== 'string' || !/^[1-9][0-9]{0,19}$/.test(value) || BigInt(value) > MAX_UINT64) invalid('expiryUnixSeconds');
  return value;
}

function success(metadata: JsonObject): SuccessMetadata {
  if (metadata.ok !== true || metadata.code !== 'OK' || metadata.retryable !== false) invalid('success response');
  return { ok: true, code: 'OK', message: text(metadata.message, 'message', 0, 512), retryable: false };
}

function error(metadata: JsonObject): ErrorMetadata {
  const value = object(metadata, successKeys, ['retryAfterMs']);
  if (value.ok !== false || typeof value.retryable !== 'boolean') invalid('error response');
  if (typeof value.code !== 'string' || !upperIdentifier.test(value.code)) invalid('code');
  const result: ErrorMetadata = {
    ok: false,
    code: value.code,
    message: text(value.message, 'message', 0, 512),
    retryable: value.retryable,
  };
  if (Object.hasOwn(value, 'retryAfterMs')) result.retryAfterMs = integer(value.retryAfterMs, 'retryAfterMs', 0, 300_000);
  return result;
}

function expectedSender(sender: EndpointRole, expected: EndpointRole): void {
  if (sender !== expected) invalid('sender direction');
}

function prepare(frame: Frame, sender: EndpointRole, response: boolean): JsonObject {
  if (sender !== 'client' && sender !== 'server') throw new RangeError('Unknown endpoint role');
  const header = frame.header;
  const event = response && header.type === MessageType.ERROR && header.flags === FrameFlag.EVENT;
  if (header.flags !== (event ? FrameFlag.EVENT : response ? FrameFlag.RESPONSE : FrameFlag.REQUEST)) invalid('flags');
  if (!(frame.payload instanceof Uint8Array) || frame.payload.byteLength !== 0 || header.payloadLength !== 0 || header.offset !== 0n) {
    invalid('control payload');
  }
  if (!(header.transferId instanceof Uint8Array) || header.transferId.byteLength !== 16
    || (header.type !== MessageType.ERROR && header.transferId.some(byte => byte !== 0))) invalid('transferId');
  if (typeof header.requestId !== 'bigint' || header.requestId < 0n || header.requestId > MAX_UINT64) invalid('requestId');
  if (event) {
    if (header.requestId !== 0n) invalid('requestId');
  } else {
    const requestSender = response ? (sender === 'client' ? 'server' : 'client') : sender;
    const parity = requestSender === 'client' ? 1n : 0n;
    if (header.requestId === 0n || header.requestId % 2n !== parity) invalid('requestId');
  }
  integer(header.metadataLength, 'metadataLength', 2, MAX_METADATA_BYTES);
  // Decoded frames already meet these rules. Rechecking also protects callers constructing frames locally.
  encodeStrictJson(frame.metadata);
  return frame.metadata;
}

/** sender is the peer that put this request on the wire; connection ordering belongs to the session. */
export function validateG1Request(frame: Frame, sender: EndpointRole): G1Request {
  const metadata = prepare(frame, sender, false);
  const header = frame.header;
  switch (header.type) {
    case MessageType.HELLO: {
      expectedSender(sender, 'client');
      const value = object(metadata, ['version', 'clientName', 'capabilities']);
      if (value.version !== 1) invalid('version');
      return { type: header.type, header, metadata: {
        version: 1, clientName: text(value.clientName, 'clientName', 1, 64), capabilities: capabilities(value.capabilities),
      } };
    }
    case MessageType.AUTH_PASSWORD: {
      expectedSender(sender, 'client');
      const value = object(metadata, ['username', 'password']);
      return { type: header.type, header, metadata: { username: username(value.username), password: text(value.password, 'password', 1, 1024) } };
    }
    case MessageType.AUTH_KEY_BEGIN: {
      expectedSender(sender, 'client');
      const value = object(metadata, ['username', 'keyId']);
      return { type: header.type, header, metadata: { username: username(value.username), keyId: uuid(value.keyId, 'keyId').toLowerCase() } };
    }
    case MessageType.AUTH_KEY_PROOF: {
      expectedSender(sender, 'client');
      const value = object(metadata, ['challengeId', 'signature']);
      return { type: header.type, header, metadata: { challengeId: uuid(value.challengeId, 'challengeId').toLowerCase(), signature: hex(value.signature, 'signature', 128) } };
    }
    case MessageType.PING: {
      const value = object(metadata, ['nonce']);
      return { type: header.type, header, metadata: { nonce: nonce(value.nonce) } };
    }
    case MessageType.LOGOUT:
      expectedSender(sender, 'client');
      object(metadata, []);
      return { type: header.type, header, metadata: {} };
    case MessageType.GOAWAY: {
      expectedSender(sender, 'server');
      const value = object(metadata, ['reason', 'retryAfterMs']);
      if (typeof value.reason !== 'string' || !upperIdentifier.test(value.reason)) invalid('reason');
      return { type: header.type, header, metadata: { reason: value.reason, retryAfterMs: integer(value.retryAfterMs, 'retryAfterMs', 0, 300_000) } };
    }
    default:
      throw new ProtocolError('BAD_FRAME', 'Message is not supported by G1 request schemas');
  }
}

/** ERROR events are accepted here too; they do not enter the request ledger as responses. */
export function validateG1Response(frame: Frame, sender: EndpointRole): G1Response {
  const metadata = prepare(frame, sender, true);
  const header = frame.header;
  switch (header.type) {
    case MessageType.HELLO: {
      expectedSender(sender, 'server');
      const value = object(metadata, [...successKeys, 'version', 'connectionId', 'capabilities', 'limits', 'heartbeat']);
      if (value.version !== 1) invalid('version');
      const limits = object(value.limits, Object.keys(G1_DEFAULT_LIMITS));
      const heartbeat = object(value.heartbeat, ['intervalMs', 'timeoutMs']);
      if (heartbeat.intervalMs !== G1_HEARTBEAT.intervalMs || heartbeat.timeoutMs !== G1_HEARTBEAT.timeoutMs) invalid('heartbeat');
      return { type: header.type, header, metadata: {
        ...success(value), version: 1, connectionId: uuid(value.connectionId, 'connectionId'),
        capabilities: capabilities(value.capabilities),
        limits: {
          metadataBytes: integer(limits.metadataBytes, 'metadataBytes', 1, G1_DEFAULT_LIMITS.metadataBytes),
          payloadBytes: integer(limits.payloadBytes, 'payloadBytes', 1, G1_DEFAULT_LIMITS.payloadBytes),
          taskWindowBytes: integer(limits.taskWindowBytes, 'taskWindowBytes', 1, G1_DEFAULT_LIMITS.taskWindowBytes),
          connectionWindowBytes: integer(limits.connectionWindowBytes, 'connectionWindowBytes', 1, G1_DEFAULT_LIMITS.connectionWindowBytes),
        },
        heartbeat: { ...G1_HEARTBEAT },
      } };
    }
    case MessageType.AUTH_PASSWORD:
    case MessageType.AUTH_KEY_PROOF: {
      expectedSender(sender, 'server');
      const value = object(metadata, [...successKeys, 'user', 'roots', 'session']);
      const user = object(value.user, ['userId', 'username']);
      const key = header.type === MessageType.AUTH_KEY_PROOF;
      const session = object(value.session, ['authMethod', 'maxConnections', ...(key ? ['keyId', 'fingerprint'] : [])]);
      if (session.authMethod !== (key ? 'ed25519' : 'password') || !Array.isArray(value.roots) || value.roots.length > 64) invalid('authentication session');
      const roots = value.roots.map(item => {
        const root = object(item, ['dirId', 'name']);
        return { dirId: uuid(root.dirId, 'dirId'), name: text(root.name, 'root name', 1, 255) };
      });
      const common = { ...success(value), user: { userId: uuid(user.userId, 'userId'), username: username(user.username) }, roots };
      const maxConnections = integer(session.maxConnections, 'maxConnections', 1, 2);
      if (header.type === MessageType.AUTH_KEY_PROOF) return { type: header.type, header, metadata: { ...common,
        session: { authMethod: 'ed25519', keyId: uuid(session.keyId, 'keyId').toLowerCase(), fingerprint: hex(session.fingerprint, 'fingerprint', 64), maxConnections } } };
      return { type: header.type, header, metadata: { ...common, session: { authMethod: 'password', maxConnections } } };
    }
    case MessageType.AUTH_KEY_BEGIN: {
      expectedSender(sender, 'server');
      const value = object(metadata, [...successKeys, 'challengeId', 'userId', 'username', 'keyId', 'fingerprint', 'connectionId', 'nonce', 'expiryUnixSeconds']);
      return { type: header.type, header, metadata: { ...success(value), challengeId: uuid(value.challengeId, 'challengeId').toLowerCase(),
        userId: uuid(value.userId, 'userId').toLowerCase(), username: username(value.username), keyId: uuid(value.keyId, 'keyId').toLowerCase(),
        fingerprint: hex(value.fingerprint, 'fingerprint', 64), connectionId: uuid(value.connectionId, 'connectionId').toLowerCase(),
        nonce: hex(value.nonce, 'nonce', 64), expiryUnixSeconds: expiry(value.expiryUnixSeconds) } };
    }
    case MessageType.PING: {
      const value = object(metadata, [...successKeys, 'nonce']);
      return { type: header.type, header, metadata: { ...success(value), nonce: nonce(value.nonce) } };
    }
    case MessageType.LOGOUT:
      expectedSender(sender, 'server');
      object(metadata, successKeys);
      return { type: header.type, header, metadata: success(metadata) };
    case MessageType.GOAWAY:
      expectedSender(sender, 'client');
      object(metadata, successKeys);
      return { type: header.type, header, metadata: success(metadata) };
    case MessageType.ERROR:
      return { type: header.type, header, metadata: error(metadata) };
    default:
      throw new ProtocolError('BAD_FRAME', 'Message is not supported by G1 response schemas');
  }
}

export function createSuccessMetadata(message = ''): SuccessMetadata {
  const value = { ok: true, code: 'OK', message, retryable: false };
  encodeStrictJson(value);
  return success(value);
}

export function createErrorMetadata(input: Omit<ErrorMetadata, 'ok'>): ErrorMetadata {
  const value = { ...input, ok: false };
  encodeStrictJson(value);
  return error(value);
}
