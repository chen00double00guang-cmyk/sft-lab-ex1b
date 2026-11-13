import { spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, type KeyObject } from 'node:crypto';

const openssl = '/opt/homebrew/opt/openssl@3/bin/openssl';
/** Real OpenSSL envelope; clear private bytes and the passphrase use pipes only. */
export async function encryptedKeyFixture(passphrase: Uint8Array, options: {
  iterations?: number; saltBytes?: number; cipher?: string; prf?: string; type?: 'ed25519' | 'ec';
} = {}): Promise<{ pem: Buffer; publicKey: KeyObject; fingerprint: string }> {
  const pair = options.type === 'ec' ? generateKeyPairSync('ec', { namedCurve: 'prime256v1' }) : generateKeyPairSync('ed25519');
  const plain = pair.privateKey.export({ format: 'der', type: 'pkcs8' }), password = Buffer.concat([passphrase, Buffer.from('\n')]);
  try {
    const child = spawn(openssl, ['pkcs8', '-topk8', '-inform', 'DER', '-v2', options.cipher ?? 'aes-256-cbc',
      '-v2prf', options.prf ?? 'hmacWithSHA256', '-iter', String(options.iterations ?? 600000),
      '-saltlen', String(options.saltBytes ?? 16), '-passout', 'fd:3'], { stdio: ['pipe', 'pipe', 'pipe', 'pipe'] });
    const output: Buffer[] = []; let size = 0;
    child.stdout!.on('data', (value: Buffer) => { size += value.length; if (size > 16 * 1024) child.kill('SIGKILL'); else output.push(value); });
    child.stderr!.resume(); child.stdin!.on('error', () => undefined);
    const secretPipe = child.stdio[3] as import('node:stream').Writable; secretPipe.on('error', () => undefined);
    const done = new Promise<void>((resolve, reject) => {
      child.once('error', () => reject(new Error('Key fixture process unavailable')));
      child.once('exit', code => { if (code === 0) resolve(); else reject(new Error('Key fixture encryption failed; output withheld')); });
    });
    child.stdin!.end(plain); secretPipe.end(password); await done;
    return { pem: Buffer.concat(output), publicKey: pair.publicKey,
      fingerprint: createHash('sha256').update(pair.publicKey.export({ type: 'spki', format: 'der' })).digest('hex') };
  } finally { plain.fill(0); password.fill(0); }
}
