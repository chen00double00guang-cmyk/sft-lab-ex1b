import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { test } from 'node:test';
import { keyAuthBytes, readEd25519PublicKey, verifyKeyProof, type KeyChallenge } from '../packages/security/src/key-auth.js';
import { encodeFrame, FrameDecoder, FrameFlag, MessageType, validateG1Request, validateG1Response, type JsonObject } from '../packages/protocol/src/index.js';

const challenge: KeyChallenge = { challengeId: '11111111-1111-1111-1111-111111111111', userId: '22222222-2222-2222-2222-222222222222',
  keyId: '33333333-3333-3333-3333-333333333333', connectionId: '44444444-4444-4444-4444-444444444444',
  nonce: '55'.repeat(32), expiryUnixSeconds: '72623859790382856' };
const exporter = Buffer.alloc(32, 0x66), pair = generateKeyPairSync('ed25519');
const pem = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
const success = { ok: true, code: 'OK', message: '', retryable: false };
function frame(type: MessageType, metadata: JsonObject, response = false) {
  const bytes = Buffer.concat(encodeFrame({ type, metadata, flags: response ? FrameFlag.RESPONSE : FrameFlag.REQUEST, requestId: 1n }).parts);
  const result = new FrameDecoder().consume(bytes); assert.equal(result.status, 'frame');
  if (result.status !== 'frame') throw new Error('Missing frame'); return result.frame;
}

test('Ed25519 signs the specified raw 146 bytes and every field participates', () => {
  const expected = Buffer.from('534654312d4155544800' + '11'.repeat(16) + '22'.repeat(16) + '33'.repeat(16) + '44'.repeat(16)
    + '55'.repeat(32) + '0102030405060708' + '66'.repeat(32), 'hex');
  assert.equal(expected.length, 146); assert.deepEqual(keyAuthBytes(challenge, exporter), expected);
  const signature = sign(null, expected, pair.privateKey).toString('hex');
  assert(verifyKeyProof(pair.publicKey, challenge, exporter, signature));
  for (const field of ['challengeId', 'userId', 'keyId', 'connectionId', 'nonce', 'expiryUnixSeconds'] as const) {
    const value = challenge[field], changed = value.replace(/^./, value[0] === '7' ? '8' : '7');
    assert.equal(verifyKeyProof(pair.publicKey, { ...challenge, [field]: changed }, exporter, signature), false, field);
  }
  assert.equal(verifyKeyProof(pair.publicKey, challenge, Buffer.alloc(32, 0x67), signature), false);
  assert.equal(verifyKeyProof(generateKeyPairSync('ed25519').publicKey, challenge, exporter, signature), false);
  assert.equal(verifyKeyProof(pair.publicKey, challenge, exporter, signature.slice(2)), false);
  assert.equal(verifyKeyProof(pair.publicKey, challenge, exporter, signature.toUpperCase()), false);
});

test('signature encoding rejects ambiguous or out-of-range bindings', () => {
  for (const bad of [
    { userId: '00000000-0000-0000-0000-000000000000' }, { keyId: 'not-a-uuid' }, { nonce: 'a'.repeat(63) }, { nonce: 'AB'.repeat(32) },
    { expiryUnixSeconds: '01' }, { expiryUnixSeconds: '-1' }, { expiryUnixSeconds: '18446744073709551616' },
  ]) assert.throws(() => keyAuthBytes({ ...challenge, ...bad }, exporter), { code: 'KEY_BINDING_INVALID' });
  assert.throws(() => keyAuthBytes(challenge, exporter.subarray(1)), { code: 'KEY_BINDING_INVALID' });
});

test('public key import is Ed25519 SPKI only and canonical fingerprint is stable', () => {
  const key = readEd25519PublicKey(pem);
  assert.equal(key.pem, pem); assert.match(key.fingerprint, /^[a-f0-9]{64}$/);
  assert.equal(readEd25519PublicKey(pem.replaceAll('\n', '\r\n')).fingerprint, key.fingerprint);
  for (const invalid of [pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(), pem + pem, pem + 'trailing',
    generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey.export({ type: 'spki', format: 'pem' }).toString(), 'x'.repeat(4097)]) {
    assert.throws(() => readEd25519PublicKey(invalid), { code: 'KEY_INVALID' });
  }
});

test('public-key requests enforce direction, fields and exact proof length', () => {
  const begin = { username: 'alice', keyId: challenge.keyId };
  assert.equal(validateG1Request(frame(MessageType.AUTH_KEY_BEGIN, begin), 'client').type, MessageType.AUTH_KEY_BEGIN);
  for (const metadata of [{ ...begin, extra: true }, { ...begin, keyId: 'bad' }, { ...begin, username: '' }]) {
    assert.throws(() => validateG1Request(frame(MessageType.AUTH_KEY_BEGIN, metadata), 'client'), { code: 'BAD_FRAME' });
  }
  const proof = { challengeId: challenge.challengeId, signature: 'ab'.repeat(64) };
  assert.equal(validateG1Request(frame(MessageType.AUTH_KEY_PROOF, proof), 'client').type, MessageType.AUTH_KEY_PROOF);
  for (const metadata of [{ ...proof, signature: 'ab'.repeat(63) }, { ...proof, signature: 'AB'.repeat(64) }, { ...proof, keyId: challenge.keyId }]) {
    assert.throws(() => validateG1Request(frame(MessageType.AUTH_KEY_PROOF, metadata), 'client'), { code: 'BAD_FRAME' });
  }
  assert.throws(() => validateG1Request(frame(MessageType.AUTH_KEY_PROOF, proof), 'server'), { code: 'BAD_FRAME' });
});

test('public-key responses bind the challenge and authenticated credential without accepting password substitutes', () => {
  const begin = { ...success, ...challenge, username: 'alice', fingerprint: 'ab'.repeat(32) };
  assert.equal(validateG1Response(frame(MessageType.AUTH_KEY_BEGIN, begin, true), 'server').type, MessageType.AUTH_KEY_BEGIN);
  for (const patch of [{ nonce: 'ab'.repeat(16) }, { expiryUnixSeconds: '01' }, { expiryUnixSeconds: '18446744073709551616' }, { fingerprint: 'bad' }]) {
    assert.throws(() => validateG1Response(frame(MessageType.AUTH_KEY_BEGIN, { ...begin, ...patch }, true), 'server'), { code: 'BAD_FRAME' });
  }
  const response = { ...success, user: { userId: challenge.userId, username: 'alice' }, roots: [],
    session: { authMethod: 'ed25519', keyId: challenge.keyId, fingerprint: 'ab'.repeat(32), maxConnections: 2 } };
  assert.equal(validateG1Response(frame(MessageType.AUTH_KEY_PROOF, response, true), 'server').type, MessageType.AUTH_KEY_PROOF);
  assert.throws(() => validateG1Response(frame(MessageType.AUTH_PASSWORD, response, true), 'server'), { code: 'BAD_FRAME' });
  assert.throws(() => validateG1Response(frame(MessageType.AUTH_KEY_PROOF, { ...response,
    session: { authMethod: 'password', maxConnections: 2 } }, true), 'server'), { code: 'BAD_FRAME' });
});
