import { createHash, createPrivateKey, createPublicKey, sign, type KeyObject } from 'node:crypto';
import { parentPort } from 'node:worker_threads';
import { KeyMaterialError, parseKeyEnrollment, readEncryptedPrivateKey, type KeyEnrollment } from './key-material.js';
import type { KeyWorkerRequest } from './key-signer.js';

if (!parentPort) throw new Error('Key worker requires a parent port');
const port = parentPort;
let privateKey: KeyObject | undefined, enrollment: Readonly<KeyEnrollment> | undefined, busy = false;

async function unlock(job: Extract<KeyWorkerRequest, { type: 'unlock' }>): Promise<Readonly<KeyEnrollment>> {
  privateKey = undefined; enrollment = undefined;
  let encrypted: Buffer | undefined;
  try {
    if (!(job.passphrase instanceof Uint8Array) || !(job.passphrase.buffer instanceof ArrayBuffer)
      || job.passphrase.byteLength < 1 || job.passphrase.byteLength > 1024) throw new KeyMaterialError('KEY_BAD_INPUT');
    const receipt = parseKeyEnrollment(job.enrollment);
    encrypted = await readEncryptedPrivateKey(job.selection);
    let key: KeyObject;
    try { key = createPrivateKey({ key: encrypted, format: 'pem', type: 'pkcs8',
      passphrase: Buffer.from(job.passphrase.buffer, job.passphrase.byteOffset, job.passphrase.byteLength) }); }
    catch { throw new KeyMaterialError('KEY_UNLOCK_FAILED'); }
    if (key.asymmetricKeyType !== 'ed25519') throw new KeyMaterialError('KEY_TYPE_INVALID');
    const publicBytes = createPublicKey(key).export({ format: 'der', type: 'spki' });
    const fingerprint = createHash('sha256').update(publicBytes).digest('hex');
    if (fingerprint !== receipt.fingerprint) throw new KeyMaterialError('KEY_FINGERPRINT_MISMATCH');
    privateKey = key; enrollment = receipt;
    return receipt;
  } finally { encrypted?.fill(0); if (job.passphrase instanceof Uint8Array) job.passphrase.fill(0); }
}

function proof(message: Uint8Array): Uint8Array<ArrayBuffer> {
  if (!privateKey || !enrollment) throw new KeyMaterialError('KEY_LOCKED');
  if (!(message instanceof Uint8Array) || message.byteLength !== 146) throw new KeyMaterialError('KEY_BINDING_INVALID');
  const bytes = Buffer.from(message.buffer, message.byteOffset, message.byteLength), now = BigInt(Math.floor(Date.now() / 1000));
  const user = Buffer.from(enrollment.userId.replaceAll('-', ''), 'hex'), key = Buffer.from(enrollment.keyId.replaceAll('-', ''), 'hex');
  if (!bytes.subarray(0, 10).equals(Buffer.from('SFT1-AUTH\0', 'ascii')) || !bytes.subarray(26, 42).equals(user)
    || !bytes.subarray(42, 58).equals(key) || [10, 58].some(at => bytes.subarray(at, at + 16).every(value => value === 0))
    || bytes.readBigUInt64BE(106) <= now || bytes.readBigUInt64BE(106) > now + 30n) throw new KeyMaterialError('KEY_BINDING_INVALID');
  const signature = sign(null, bytes, privateKey), result = new Uint8Array(signature.length);
  result.set(signature); signature.fill(0); return result;
}

port.on('message', (value: unknown) => {
  if (!value || typeof value !== 'object') { port.close(); return; }
  const job = value as KeyWorkerRequest;
  if (job.version !== 1 || !Number.isSafeInteger(job.id) || job.id < 1 || !['unlock', 'sign'].includes(job.type)) { port.close(); return; }
  void (async () => {
    const admitted = !busy;
    if (admitted) busy = true;
    try {
      if (!admitted) throw new KeyMaterialError('KEY_BUSY');
      if (job.type === 'unlock') port.postMessage({ version: 1, type: 'result', id: job.id, ok: true, result: await unlock(job) });
      else {
        const result = proof(job.message);
        port.postMessage({ version: 1, type: 'result', id: job.id, ok: true, result }, [result.buffer]);
      }
    } catch (error) {
      privateKey = undefined; enrollment = undefined;
      port.postMessage({ version: 1, type: 'result', id: job.id, ok: false,
        code: error instanceof KeyMaterialError ? error.code : 'KEY_WORKER_FAILED' });
    } finally {
      if (job.type === 'unlock' && job.passphrase instanceof Uint8Array) job.passphrase.fill(0);
      if (job.type === 'sign' && job.message instanceof Uint8Array) job.message.fill(0);
      if (admitted) busy = false;
    }
  })();
});
port.postMessage({ version: 1, type: 'ready' });
