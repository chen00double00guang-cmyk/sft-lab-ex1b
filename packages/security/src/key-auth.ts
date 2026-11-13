import { createHash, createPublicKey, verify, type KeyObject } from 'node:crypto';

export const KEY_AUTH_EXPORTER_LABEL = 'EXPORTER-SFT1-AUTH';
export const KEY_AUTH_CHALLENGE_MS = 30_000;
export interface KeyChallenge {
  challengeId: string;
  userId: string;
  keyId: string;
  connectionId: string;
  nonce: string;
  expiryUnixSeconds: string;
}

export class KeyAuthError extends Error {
  constructor(readonly code: 'KEY_INVALID' | 'KEY_BINDING_INVALID') { super(code); this.name = 'KeyAuthError'; }
}

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
function uuidBytes(value: unknown): Buffer {
  if (typeof value !== 'string' || !uuidPattern.test(value) || value === '00000000-0000-0000-0000-000000000000') {
    throw new KeyAuthError('KEY_BINDING_INVALID');
  }
  return Buffer.from(value.replaceAll('-', ''), 'hex');
}

/** Product design §8.1: exactly 146 bytes; no JSON serialization or prehash. */
export function keyAuthBytes(challenge: KeyChallenge, exporter: Uint8Array): Buffer {
  if (!(exporter instanceof Uint8Array) || exporter.byteLength !== 32 || typeof challenge.nonce !== 'string'
    || !/^[0-9a-f]{64}$/.test(challenge.nonce) || typeof challenge.expiryUnixSeconds !== 'string'
    || !/^[1-9][0-9]{0,19}$/.test(challenge.expiryUnixSeconds)) throw new KeyAuthError('KEY_BINDING_INVALID');
  const seconds = BigInt(challenge.expiryUnixSeconds);
  if (seconds > (1n << 64n) - 1n) throw new KeyAuthError('KEY_BINDING_INVALID');
  const expiry = Buffer.alloc(8); expiry.writeBigUInt64BE(seconds);
  return Buffer.concat([Buffer.from('SFT1-AUTH\0', 'ascii'), uuidBytes(challenge.challengeId), uuidBytes(challenge.userId),
    uuidBytes(challenge.keyId), uuidBytes(challenge.connectionId), Buffer.from(challenge.nonce, 'hex'), expiry, Buffer.from(exporter)]);
}

/** Accept only public SPKI PEM; canonicalize before fingerprinting or persistence. */
export function readEd25519PublicKey(input: unknown): { publicKey: KeyObject; pem: string; fingerprint: string } {
  if (typeof input !== 'string' || Buffer.byteLength(input) > 4096
    || !/^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END PUBLIC KEY-----\r?\n?$/.test(input)) throw new KeyAuthError('KEY_INVALID');
  try {
    const publicKey = createPublicKey({ key: input, format: 'pem', type: 'spki' });
    if (publicKey.asymmetricKeyType !== 'ed25519') throw new KeyAuthError('KEY_INVALID');
    const der = publicKey.export({ format: 'der', type: 'spki' });
    if (der.length !== 44 || !der.subarray(0, 12).equals(Buffer.from('302a300506032b6570032100', 'hex'))) throw new KeyAuthError('KEY_INVALID');
    // Reject additional PEM blocks, trailing DER objects and noncanonical key encodings.
    const supplied = input.replace(/-----[A-Z ]+-----|\s/g, '');
    if (supplied !== der.toString('base64')) throw new KeyAuthError('KEY_INVALID');
    return { publicKey, pem: publicKey.export({ format: 'pem', type: 'spki' }).toString(),
      fingerprint: createHash('sha256').update(der).digest('hex') };
  } catch { throw new KeyAuthError('KEY_INVALID'); }
}

export function verifyKeyProof(publicKey: KeyObject, challenge: KeyChallenge, exporter: Uint8Array, signature: string): boolean {
  if (publicKey.type !== 'public' || publicKey.asymmetricKeyType !== 'ed25519'
    || typeof signature !== 'string' || !/^[0-9a-f]{128}$/.test(signature)) return false;
  return verify(null, keyAuthBytes(challenge, exporter), publicKey, Buffer.from(signature, 'hex'));
}
