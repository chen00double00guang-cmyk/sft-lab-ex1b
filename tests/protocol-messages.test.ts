import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  createErrorMetadata, createSuccessMetadata, encodeFrame, FrameDecoder, FrameFlag,
  G1_DEFAULT_LIMITS, G1_HEARTBEAT, MessageType, ProtocolError,
  validateG1Request, validateG1Response,
  type EndpointRole, type Frame, type JsonObject, type JsonValue,
} from '../packages/protocol/src/index.js';

const id = '00112233-4455-6677-8899-aabbccddeeff';
const pingNonce = '0123456789abcdef0123456789abcdef';
const success: JsonObject = { ok: true, code: 'OK', message: '', retryable: false };
const hello: JsonObject = { version: 1, clientName: '实验客户端', capabilities: ['password', 'keepalive'] };
const helloResponse: JsonObject = {
  ...success, version: 1, connectionId: id, capabilities: ['password', 'keepalive'],
  limits: { metadataBytes: 16384, payloadBytes: 65536, taskWindowBytes: 1048576, connectionWindowBytes: 4194304 },
  heartbeat: { intervalMs: 15000, timeoutMs: 45000 },
};
const auth: JsonObject = { username: '实验用户', password: '  keep all spaces  ' };
const authResponse: JsonObject = {
  ...success, user: { userId: id, username: '实验用户' }, roots: [{ dirId: id, name: '实验目录' }],
  session: { authMethod: 'password', maxConnections: 2 },
};
const failure: JsonObject = { ok: false, code: 'AUTH_FAILED', message: '登录失败', retryable: false };

interface Fixture {
  type: MessageType;
  metadata: JsonObject;
  flags: FrameFlag;
  sender: EndpointRole;
}

const fixtures: Fixture[] = [
  { type: MessageType.HELLO, metadata: hello, flags: FrameFlag.REQUEST, sender: 'client' },
  { type: MessageType.AUTH_PASSWORD, metadata: auth, flags: FrameFlag.REQUEST, sender: 'client' },
  { type: MessageType.PING, metadata: { nonce: pingNonce }, flags: FrameFlag.REQUEST, sender: 'client' },
  { type: MessageType.LOGOUT, metadata: {}, flags: FrameFlag.REQUEST, sender: 'client' },
  { type: MessageType.GOAWAY, metadata: { reason: 'SERVER_STOPPING', retryAfterMs: 1000 }, flags: FrameFlag.REQUEST, sender: 'server' },
  { type: MessageType.HELLO, metadata: helloResponse, flags: FrameFlag.RESPONSE, sender: 'server' },
  { type: MessageType.AUTH_PASSWORD, metadata: authResponse, flags: FrameFlag.RESPONSE, sender: 'server' },
  { type: MessageType.PING, metadata: { ...success, nonce: pingNonce }, flags: FrameFlag.RESPONSE, sender: 'server' },
  { type: MessageType.LOGOUT, metadata: success, flags: FrameFlag.RESPONSE, sender: 'server' },
  { type: MessageType.GOAWAY, metadata: success, flags: FrameFlag.RESPONSE, sender: 'client' },
  { type: MessageType.ERROR, metadata: failure, flags: FrameFlag.RESPONSE, sender: 'server' },
];

function frame(type: MessageType, metadata: JsonObject, flags: FrameFlag = FrameFlag.REQUEST, sender: EndpointRole = 'client'): Frame {
  const origin = flags === FrameFlag.RESPONSE ? (sender === 'client' ? 'server' : 'client') : sender;
  const requestId = flags === FrameFlag.EVENT ? 0n : origin === 'client' ? 1n : 2n;
  const bytes = Buffer.concat(encodeFrame({ type, metadata, flags, requestId }).parts);
  const result = new FrameDecoder().consume(bytes);
  if (result.status !== 'frame') throw new Error('Expected complete fixture frame');
  return result.frame;
}

function validate(fixture: Fixture, metadata: JsonObject = fixture.metadata) {
  const input = frame(fixture.type, metadata, fixture.flags, fixture.sender);
  return fixture.flags === FrameFlag.REQUEST
    ? validateG1Request(input, fixture.sender)
    : validateG1Response(input, fixture.sender);
}

function bad(operation: () => unknown): void {
  assert.throws(operation, (error: unknown) => error instanceof ProtocolError);
}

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

test('every G1 request and response passes a real frame round trip with typed metadata', () => {
  for (const fixture of fixtures) {
    const result = validate(fixture);
    assert.equal(result.type, fixture.type);
    assert.equal(JSON.stringify(result.metadata), JSON.stringify(fixture.metadata));
  }
  const result = validateG1Request(frame(MessageType.AUTH_PASSWORD, auth), 'client');
  if (result.type !== MessageType.AUTH_PASSWORD) throw new Error('Expected auth request');
  // This access must typecheck without a cast or Record<string, unknown>.
  assert.equal(result.metadata.password, '  keep all spaces  ');
  const response = validateG1Response(frame(MessageType.HELLO, helloResponse, FrameFlag.RESPONSE, 'server'), 'server');
  if (response.type !== MessageType.HELLO) throw new Error('Expected HELLO response');
  assert.equal(response.metadata.limits.taskWindowBytes, 1048576);
  assert.deepEqual(response.metadata.heartbeat, G1_HEARTBEAT);
});

test('all mandatory fields are required at every object depth', () => {
  for (const fixture of fixtures) {
    for (const path of objectPaths(fixture.metadata)) {
      for (const key of Object.keys(at(fixture.metadata, path))) {
        const changed = structuredClone(fixture.metadata);
        delete at(changed, path)[key];
        bad(() => validate(fixture, changed));
      }
    }
  }
});

test('unknown fields are rejected in roots, user, session, limits, heartbeat and top-level metadata', () => {
  for (const fixture of fixtures) {
    for (const path of objectPaths(fixture.metadata)) {
      const changed = structuredClone(fixture.metadata);
      at(changed, path).__unknown = true;
      bad(() => validate(fixture, changed));
    }
  }
  const withPrototypeKey = JSON.parse('{"nonce":"0123456789abcdef0123456789abcdef","__proto__":{}}') as JsonObject;
  bad(() => validateG1Request(frame(MessageType.PING, withPrototypeKey), 'client'));
});

test('null or the wrong container type never substitutes for a required field', () => {
  for (const fixture of fixtures) {
    for (const path of objectPaths(fixture.metadata)) {
      for (const key of Object.keys(at(fixture.metadata, path))) {
        const changed = structuredClone(fixture.metadata);
        at(changed, path)[key] = null;
        bad(() => validate(fixture, changed));
      }
    }
  }
  for (const capabilities of [{}, 'password', 1, [true]]) {
    bad(() => validateG1Request(frame(MessageType.HELLO, { ...hello, capabilities }), 'client'));
  }
  for (const roots of [{}, 'root', [1], [null], [[]]]) {
    bad(() => validateG1Response(frame(MessageType.AUTH_PASSWORD, { ...authResponse, roots }, FrameFlag.RESPONSE, 'server'), 'server'));
  }
});

test('HELLO version, client-name UTF-8 boundaries and capability identifier budgets are exact', () => {
  for (const version of [0, 2, '1', true]) bad(() => validateG1Request(frame(MessageType.HELLO, { ...hello, version }), 'client'));
  for (const clientName of ['a', 'a'.repeat(64), `${'中'.repeat(21)}a`]) {
    validateG1Request(frame(MessageType.HELLO, { ...hello, clientName }), 'client');
  }
  for (const clientName of ['', 'a'.repeat(65), `${'中'.repeat(21)}aa`]) {
    bad(() => validateG1Request(frame(MessageType.HELLO, { ...hello, clientName }), 'client'));
  }
  for (const capabilities of [[], Array.from({ length: 16 }, (_, index) => `cap_${index}`), ['a', 'a'.repeat(32), 'data-v1_test']]) {
    validateG1Request(frame(MessageType.HELLO, { ...hello, capabilities }), 'client');
  }
  for (const capabilities of [Array.from({ length: 17 }, () => 'cap'), [''], ['a'.repeat(33)], ['A'], ['1cap'], ['has space'], ['_x'], ['中文'], ['a\n']]) {
    bad(() => validateG1Request(frame(MessageType.HELLO, { ...hello, capabilities }), 'client'));
  }
});

test('passwords are preserved, byte-limited and never trimmed; usernames reject control characters', () => {
  for (const username of ['u', 'u'.repeat(64), `${'中'.repeat(21)}a`]) {
    validateG1Request(frame(MessageType.AUTH_PASSWORD, { ...auth, username }), 'client');
  }
  for (const username of ['', 'a'.repeat(65), `${'中'.repeat(21)}aa`, 'a\0b', 'a\nb', 'a\u007fb', 'a\u0085b']) {
    bad(() => validateG1Request(frame(MessageType.AUTH_PASSWORD, { ...auth, username }), 'client'));
  }
  for (const password of [' ', '  x\n\0  ', '😀'.repeat(256)]) {
    const result = validateG1Request(frame(MessageType.AUTH_PASSWORD, { ...auth, password }), 'client');
    if (result.type !== MessageType.AUTH_PASSWORD) throw new Error('Expected password request');
    assert.equal(result.metadata.password, password);
  }
  for (const password of ['', 'a'.repeat(1025), `${'😀'.repeat(256)}x`]) {
    bad(() => validateG1Request(frame(MessageType.AUTH_PASSWORD, { ...auth, password }), 'client'));
  }
});

test('success base values and message UTF-8 boundary are checked on every response', () => {
  for (const fixture of fixtures.filter(item => item.flags === FrameFlag.RESPONSE && item.type !== MessageType.ERROR)) {
    for (const change of [{ ok: false }, { code: 'AUTH_FAILED' }, { retryable: true }, { message: 1 }]) {
      bad(() => validate(fixture, { ...fixture.metadata, ...change }));
    }
    validate(fixture, { ...fixture.metadata, message: `${'中'.repeat(170)}ab` });
    bad(() => validate(fixture, { ...fixture.metadata, message: `${'中'.repeat(170)}abc` }));
  }
});

test('HELLO limit negotiation can reduce positive integers but cannot exceed hard caps', () => {
  assert.deepEqual(G1_DEFAULT_LIMITS, helloResponse.limits);
  const fixture = fixtures.find(item => item.type === MessageType.HELLO && item.flags === FrameFlag.RESPONSE)!;
  for (const [key, maximum] of Object.entries(G1_DEFAULT_LIMITS)) {
    for (const value of [1, maximum]) {
      validate(fixture, { ...helloResponse, limits: { ...G1_DEFAULT_LIMITS, [key]: value } });
    }
    for (const value of [0, -1, 1.5, maximum + 1, '1', true]) {
      bad(() => validate(fixture, { ...helloResponse, limits: { ...G1_DEFAULT_LIMITS, [key]: value } }));
    }
  }
  for (const heartbeat of [{ intervalMs: 14999, timeoutMs: 45000 }, { intervalMs: 15000, timeoutMs: 45001 }, { intervalMs: '15000', timeoutMs: 45000 }]) {
    bad(() => validate(fixture, { ...helloResponse, heartbeat }));
  }
});

test('UUIDs are complete non-nil identifiers and session/root constraints are enforced', () => {
  const helloFixture = fixtures.find(item => item.type === MessageType.HELLO && item.flags === FrameFlag.RESPONSE)!;
  const authFixture = fixtures.find(item => item.type === MessageType.AUTH_PASSWORD && item.flags === FrameFlag.RESPONSE)!;
  validate(helloFixture, { ...helloResponse, connectionId: id.toUpperCase() });
  for (const invalidId of ['', id.replaceAll('-', ''), `{${id}}`, `${id}x`, 'zz112233-4455-6677-8899-aabbccddeeff', '00000000-0000-0000-0000-000000000000']) {
    bad(() => validate(helloFixture, { ...helloResponse, connectionId: invalidId }));
    bad(() => validate(authFixture, { ...authResponse, user: { userId: invalidId, username: 'user' } }));
    bad(() => validate(authFixture, { ...authResponse, roots: [{ dirId: invalidId, name: 'root' }] }));
  }
  for (const maxConnections of [1, 2]) validate(authFixture, { ...authResponse, session: { authMethod: 'password', maxConnections } });
  for (const maxConnections of [0, 3, 1.5, '2', true]) {
    bad(() => validate(authFixture, { ...authResponse, session: { authMethod: 'password', maxConnections } }));
  }
  bad(() => validate(authFixture, { ...authResponse, session: { authMethod: 'key', maxConnections: 1 } }));
  validate(authFixture, { ...authResponse, roots: [] });
  validate(authFixture, { ...authResponse, roots: [{ dirId: id, name: '中'.repeat(85) }] });
  for (const name of ['', `${'中'.repeat(85)}a`]) {
    bad(() => validate(authFixture, { ...authResponse, roots: [{ dirId: id, name }] }));
  }
});

test('PING requires exactly 32 lower-case hex characters on requests and responses', () => {
  for (const nonce of ['', pingNonce.slice(1), `${pingNonce}0`, pingNonce.toUpperCase(), 'g'.repeat(32), ` ${pingNonce.slice(1)}`]) {
    bad(() => validateG1Request(frame(MessageType.PING, { nonce }), 'client'));
    bad(() => validateG1Response(frame(MessageType.PING, { ...success, nonce }, FrameFlag.RESPONSE, 'server'), 'server'));
  }
});

test('GOAWAY and ERROR identifier/retry boundaries are exact', () => {
  for (const code of ['A', 'TLS13_REJECTED', 'A'.repeat(64)]) {
    for (const retryAfterMs of [0, 300000]) {
      validateG1Request(frame(MessageType.GOAWAY, { reason: code, retryAfterMs }, FrameFlag.REQUEST, 'server'), 'server');
      validateG1Response(frame(MessageType.ERROR, { ...failure, code, retryAfterMs }, FrameFlag.RESPONSE, 'server'), 'server');
    }
  }
  for (const code of ['', '1BAD', '_BAD', 'lower', 'HAS SPACE', 'A'.repeat(65), '中文']) {
    bad(() => validateG1Request(frame(MessageType.GOAWAY, { reason: code, retryAfterMs: 0 }, FrameFlag.REQUEST, 'server'), 'server'));
    bad(() => validateG1Response(frame(MessageType.ERROR, { ...failure, code }, FrameFlag.RESPONSE, 'server'), 'server'));
  }
  for (const retryAfterMs of [-1, 300001, 0.5, '1', false]) {
    bad(() => validateG1Request(frame(MessageType.GOAWAY, { reason: 'STOPPING', retryAfterMs }, FrameFlag.REQUEST, 'server'), 'server'));
    bad(() => validateG1Response(frame(MessageType.ERROR, { ...failure, retryAfterMs }, FrameFlag.RESPONSE, 'server'), 'server'));
  }
  for (const retryable of [true, false]) validateG1Response(frame(MessageType.ERROR, { ...failure, retryable }, FrameFlag.RESPONSE, 'server'), 'server');
  for (const change of [{ ok: true }, { retryable: 'false' }, { message: 'x'.repeat(513) }, { details: {} }]) {
    bad(() => validateG1Response(frame(MessageType.ERROR, { ...failure, ...change }, FrameFlag.RESPONSE, 'server'), 'server'));
  }
});

test('G1 directions enforce client operations and server GOAWAY while PING and ERROR work both ways', () => {
  for (const fixture of fixtures.filter(item => item.type !== MessageType.PING && item.type !== MessageType.ERROR)) {
    const opposite = fixture.sender === 'client' ? 'server' : 'client';
    bad(() => validate({ ...fixture, sender: opposite }));
  }
  for (const sender of ['client', 'server'] as const) {
    validateG1Request(frame(MessageType.PING, { nonce: pingNonce }, FrameFlag.REQUEST, sender), sender);
    validateG1Response(frame(MessageType.PING, { ...success, nonce: pingNonce }, FrameFlag.RESPONSE, sender), sender);
    for (const flags of [FrameFlag.RESPONSE, FrameFlag.EVENT]) {
      const result = validateG1Response(frame(MessageType.ERROR, failure, flags, sender), sender);
      assert.equal(result.type, MessageType.ERROR);
      assert.equal(result.header.flags, flags);
    }
  }
});

test('schema entry points also reject inconsistent locally constructed envelopes', () => {
  const original = frame(MessageType.HELLO, hello);
  for (const header of [
    { ...original.header, flags: FrameFlag.RESPONSE },
    { ...original.header, flags: FrameFlag.EVENT, requestId: 0n },
    { ...original.header, requestId: 0n },
    { ...original.header, requestId: 2n },
    { ...original.header, offset: 1n },
    { ...original.header, transferId: new Uint8Array(16).fill(1) },
    { ...original.header, payloadLength: 1 },
    { ...original.header, metadataLength: 16385 },
  ]) bad(() => validateG1Request({ ...original, header }, 'client'));
  bad(() => validateG1Request({ ...original, payload: new Uint8Array(1) }, 'client'));
  const event = frame(MessageType.ERROR, failure, FrameFlag.EVENT, 'server');
  bad(() => validateG1Response({ ...event, header: { ...event.header, requestId: 1n } }, 'server'));
});

test('known messages outside G1 remain explicitly unsupported', () => {
  for (const type of [MessageType.LIST, MessageType.AUTH_KEY_BEGIN, MessageType.AUTH_KEY_PROOF, MessageType.TASK_LIST]) {
    assert.throws(() => validateG1Request(frame(type, {}), 'client'), /not supported by G1/);
    assert.throws(() => validateG1Response(frame(type, {}, FrameFlag.RESPONSE, 'server'), 'server'), /not supported by G1/);
  }
  const event = frame(MessageType.ERROR, failure, FrameFlag.EVENT, 'server');
  bad(() => validateG1Request(event, 'server'));
});

test('strict JSON and total metadata budgets still apply to schema validation', () => {
  const original = frame(MessageType.AUTH_PASSWORD, auth);
  bad(() => validateG1Request({ ...original, metadata: { username: 'user', password: '\ud800' } }, 'client'));
  const authFixture = fixtures.find(item => item.type === MessageType.AUTH_PASSWORD && item.flags === FrameFlag.RESPONSE)!;
  const oversized = { ...authResponse, roots: Array.from({ length: 100 }, () => ({ dirId: id, name: 'x'.repeat(255) })) };
  bad(() => validate(authFixture, oversized));
  const response = frame(MessageType.AUTH_PASSWORD, authResponse, FrameFlag.RESPONSE, 'server');
  bad(() => validateG1Response({ ...response, metadata: oversized }, 'server'));
});

test('response construction helpers validate rather than silently normalize values', () => {
  assert.deepEqual(createSuccessMetadata(), success);
  assert.deepEqual(createSuccessMetadata('成功'), { ...success, message: '成功' });
  assert.deepEqual(createErrorMetadata({ code: 'TLS13_REJECTED', message: '失败', retryable: true, retryAfterMs: 10 }), {
    ok: false, code: 'TLS13_REJECTED', message: '失败', retryable: true, retryAfterMs: 10,
  });
  assert.equal(Object.hasOwn(createErrorMetadata({ code: 'FAIL', message: '', retryable: false }), 'retryAfterMs'), false);
  bad(() => createSuccessMetadata('x'.repeat(513)));
  bad(() => createSuccessMetadata('\ud800'));
  bad(() => createErrorMetadata({ code: 'bad', message: '', retryable: false }));
  bad(() => createErrorMetadata({ code: 'FAIL', message: '', retryable: false, retryAfterMs: -1 }));
});
