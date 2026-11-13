import { constants, type BigIntStats } from 'node:fs';
import fs from 'node:fs/promises';
import { isAbsolute } from 'node:path';
import { parseStrictJson } from '../../protocol/src/strict-json.js';

export type KeyMaterialCode = 'KEY_BAD_INPUT' | 'KEY_FILE_UNREADABLE' | 'KEY_FILE_UNSAFE' | 'KEY_TOO_LARGE'
  | 'KEY_FORMAT_INVALID' | 'KEY_PARAMETERS_INVALID' | 'KEY_ENROLLMENT_INVALID' | 'KEY_UNLOCK_FAILED'
  | 'KEY_TYPE_INVALID' | 'KEY_FINGERPRINT_MISMATCH' | 'KEY_BUSY' | 'KEY_LOCKED' | 'KEY_ABORTED'
  | 'KEY_CLOSED' | 'KEY_TIMEOUT' | 'KEY_WORKER_FAILED' | 'KEY_BINDING_INVALID';
export class KeyMaterialError extends Error {
  constructor(readonly code: KeyMaterialCode) { super(code); this.name = 'KeyMaterialError'; }
}
export interface KeyEnrollment {
  readonly schemaVersion: 1; readonly algorithm: 'ed25519'; readonly username: string;
  readonly userId: string; readonly keyId: string; readonly fingerprint: string;
}
/** Trusted native selection only. A renderer must never supply this path. */
export interface KeyFileSelection { readonly path: string; readonly identity: { readonly dev: string; readonly ino: string } }
export const MAX_ENCRYPTED_KEY_BYTES = 16 * 1024;
const uuid = (value: unknown): value is string => typeof value === 'string'
  && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value)
  && value !== '00000000-0000-0000-0000-000000000000';

export function parseKeyEnrollment(input: unknown): Readonly<KeyEnrollment> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new KeyMaterialError('KEY_ENROLLMENT_INVALID');
  const value = input as Record<string, unknown>, fields = ['schemaVersion', 'algorithm', 'username', 'userId', 'keyId', 'fingerprint'];
  if (Object.keys(value).length !== fields.length || fields.some(field => !Object.hasOwn(value, field))
    || value.schemaVersion !== 1 || value.algorithm !== 'ed25519' || typeof value.username !== 'string'
    || Buffer.byteLength(value.username) < 1 || Buffer.byteLength(value.username) > 64 || /[\p{C}]/u.test(value.username)
    || !uuid(value.userId) || !uuid(value.keyId) || typeof value.fingerprint !== 'string' || !/^[a-f0-9]{64}$/.test(value.fingerprint)) {
    throw new KeyMaterialError('KEY_ENROLLMENT_INVALID');
  }
  return Object.freeze({ schemaVersion: 1, algorithm: 'ed25519', username: value.username,
    userId: value.userId, keyId: value.keyId, fingerprint: value.fingerprint });
}

export function validKeySelection(value: unknown): value is KeyFileSelection {
  if (!value || typeof value !== 'object') return false;
  const item = value as KeyFileSelection;
  return typeof item.path === 'string' && isAbsolute(item.path) && Buffer.byteLength(item.path) <= 4096 && !/[\p{C}]/u.test(item.path)
    && !!item.identity && [item.identity.dev, item.identity.ino].every(id => typeof id === 'string' && /^[0-9]{1,40}$/.test(id));
}
export function snapshotKeySelection(value: unknown): KeyFileSelection {
  if (!validKeySelection(value)) throw new KeyMaterialError('KEY_BAD_INPUT');
  return Object.freeze({ path: value.path, identity: Object.freeze({ dev: value.identity.dev, ino: value.identity.ino }) });
}
function safeFile(stat: BigIntStats, selection: KeyFileSelection, privateKey: boolean): void {
  if (!stat.isFile() || stat.uid !== BigInt(process.geteuid!()) || stat.nlink !== 1n
    || String(stat.dev) !== selection.identity.dev || String(stat.ino) !== selection.identity.ino
    || (privateKey ? (stat.mode & 0o7777n) !== 0o600n : (stat.mode & 0o7022n) !== 0n)) throw new KeyMaterialError('KEY_FILE_UNSAFE');
}
async function readSelectedFile(input: KeyFileSelection, privateKey: boolean): Promise<Buffer> {
  const selection = snapshotKeySelection(input);
  const maximum = privateKey ? MAX_ENCRYPTED_KEY_BYTES : 4096;
  let file: Awaited<ReturnType<typeof fs.open>> | undefined, bytes: Buffer | undefined;
  try {
    safeFile(await fs.lstat(selection.path, { bigint: true }), selection, privateKey);
    file = await fs.open(selection.path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const before = await file.stat({ bigint: true }); safeFile(before, selection, privateKey);
    if (before.size > BigInt(maximum)) throw new KeyMaterialError('KEY_TOO_LARGE');
    if (before.size < 1n) throw new KeyMaterialError('KEY_FORMAT_INVALID');
    bytes = Buffer.alloc(Number(before.size) + 1); let offset = 0;
    while (offset < bytes.length) {
      const read = await file.read(bytes, offset, bytes.length - offset, offset); if (!read.bytesRead) break; offset += read.bytesRead;
    }
    const after = await file.stat({ bigint: true }), path = await fs.lstat(selection.path, { bigint: true });
    safeFile(after, selection, privateKey); safeFile(path, selection, privateKey);
    if (BigInt(offset) !== before.size || [after, path].some(stat => stat.size !== before.size
      || stat.mtimeNs !== before.mtimeNs || stat.ctimeNs !== before.ctimeNs)) throw new KeyMaterialError('KEY_FILE_UNSAFE');
    await file.close(); file = undefined;
    return bytes.subarray(0, offset);
  } catch (error) {
    bytes?.fill(0);
    if (error instanceof KeyMaterialError) throw error;
    throw new KeyMaterialError('KEY_FILE_UNREADABLE');
  } finally { await file?.close().catch(() => undefined); }
}

export async function readKeyEnrollment(selection: KeyFileSelection): Promise<Readonly<KeyEnrollment>> {
  const bytes = await readSelectedFile(selection, false);
  try { return parseKeyEnrollment(parseStrictJson(bytes, { maxBytes: 4096, maxDepth: 2, maxNodes: 32 })); }
  catch { throw new KeyMaterialError('KEY_ENROLLMENT_INVALID'); }
  finally { bytes.fill(0); }
}
export async function readEncryptedPrivateKey(selection: KeyFileSelection): Promise<Buffer> {
  const bytes = await readSelectedFile(selection, true);
  try { validateEncryptedPkcs8(bytes); return bytes; }
  catch (error) { bytes.fill(0); throw error; }
}

/** A small, bounded DER reader for the one approved encrypted envelope. */
class Der {
  private at = 0;
  constructor(private readonly bytes: Buffer) {}
  get ended(): boolean { return this.at === this.bytes.length; }
  peek(): number | undefined { return this.bytes[this.at]; }
  end(): void { if (!this.ended) throw new KeyMaterialError('KEY_PARAMETERS_INVALID'); }
  read(tag: number): Buffer {
    if (this.bytes[this.at++] !== tag) throw new KeyMaterialError('KEY_PARAMETERS_INVALID');
    let length = this.bytes[this.at++];
    if (length === undefined) throw new KeyMaterialError('KEY_PARAMETERS_INVALID');
    if (length >= 128) {
      const count = length & 127;
      if (count < 1 || count > 2 || this.bytes[this.at] === 0) throw new KeyMaterialError('KEY_PARAMETERS_INVALID');
      length = 0;
      for (let n = 0; n < count; n++) { const next = this.bytes[this.at++]; if (next === undefined) throw new KeyMaterialError('KEY_PARAMETERS_INVALID'); length = length * 256 + next; }
      if (length < 128 || count === 2 && length < 256) throw new KeyMaterialError('KEY_PARAMETERS_INVALID');
    }
    const end = this.at + length;
    if (end > this.bytes.length) throw new KeyMaterialError('KEY_PARAMETERS_INVALID');
    const value = this.bytes.subarray(this.at, end); this.at = end; return value;
  }
  sequence(): Der { return new Der(this.read(0x30)); }
  oid(hex: string): void { if (this.read(6).toString('hex') !== hex) throw new KeyMaterialError('KEY_PARAMETERS_INVALID'); }
  integer(expected: number): void {
    const value = this.read(2);
    if (value.length < 1 || value.length > 4 || value[0]! >= 128 || value.length > 1 && value[0] === 0 && value[1]! < 128
      || value.readUIntBE(0, value.length) !== expected) throw new KeyMaterialError('KEY_PARAMETERS_INVALID');
  }
  octets(length: number): void { if (this.read(4).length !== length) throw new KeyMaterialError('KEY_PARAMETERS_INVALID'); }
}

/** Validate before asking OpenSSL to decrypt: untrusted KDF costs never run. */
export function validateEncryptedPkcs8(input: Uint8Array): void {
  if (!(input instanceof Uint8Array) || input.byteLength < 1 || input.byteLength > MAX_ENCRYPTED_KEY_BYTES) throw new KeyMaterialError('KEY_FORMAT_INVALID');
  let pem: string;
  try { pem = new TextDecoder('utf-8', { fatal: true }).decode(input); }
  catch { throw new KeyMaterialError('KEY_FORMAT_INVALID'); }
  const match = /^-----BEGIN ENCRYPTED PRIVATE KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END ENCRYPTED PRIVATE KEY-----\r?\n?$/.exec(pem);
  if (!match) throw new KeyMaterialError('KEY_FORMAT_INVALID');
  const encoded = match[1]!.replace(/[\r\n]/g, ''), bytes = Buffer.from(encoded, 'base64');
  try {
    if (!encoded || bytes.toString('base64') !== encoded) throw new KeyMaterialError('KEY_FORMAT_INVALID');
    const document = new Der(bytes), envelope = document.sequence(); document.end();
    const algorithm = envelope.sequence(); algorithm.oid('2a864886f70d01050d'); // PBES2
    const parameters = algorithm.sequence(); algorithm.end();
    const kdf = parameters.sequence(); kdf.oid('2a864886f70d01050c'); // PBKDF2
    const pbkdf = kdf.sequence(); kdf.end(); pbkdf.octets(16); pbkdf.integer(600000);
    if (pbkdf.peek() === 2) pbkdf.integer(32);
    const prf = pbkdf.sequence(); pbkdf.end(); prf.oid('2a864886f70d0209'); // HMAC-SHA256
    if (prf.read(5).length !== 0) throw new KeyMaterialError('KEY_PARAMETERS_INVALID'); prf.end();
    const cipher = parameters.sequence(); parameters.end(); cipher.oid('60864801650304012a'); // AES-256-CBC
    cipher.octets(16); cipher.end();
    const ciphertext = envelope.read(4); envelope.end();
    if (ciphertext.length < 16 || ciphertext.length > 4096 || ciphertext.length % 16 !== 0) throw new KeyMaterialError('KEY_PARAMETERS_INVALID');
  } finally { bytes.fill(0); }
}
