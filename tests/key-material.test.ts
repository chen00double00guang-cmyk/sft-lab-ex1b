import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { after, before, test } from 'node:test';
import { parseKeyEnrollment, readKeyEnrollment, readEncryptedPrivateKey, validateEncryptedPkcs8, type KeyFileSelection } from '../packages/security/src/key-material.js';
import { encryptedKeyFixture } from './helpers/encrypted-key-fixture.js';

let root: string, valid: Awaited<ReturnType<typeof encryptedKeyFixture>>;
before(async () => {
  await fs.mkdir('.runtime', { recursive: true, mode: 0o700 }); root = await fs.mkdtemp(resolve('.runtime/key-material-'));
  valid = await encryptedKeyFixture(Buffer.from('key-material-fixture-only'));
});
after(async () => { await fs.rm(root, { recursive: true, force: true }); });
async function selected(path: string): Promise<KeyFileSelection> {
  const info = await fs.lstat(path, { bigint: true }); return { path, identity: { dev: String(info.dev), ino: String(info.ino) } };
}
async function file(content: Uint8Array | string, mode = 0o600) {
  const path = join(root, randomUUID()); await fs.writeFile(path, content, { mode }); await fs.chmod(path, mode); return selected(path);
}
const enrollment = () => ({ schemaVersion: 1, algorithm: 'ed25519', username: 'alice', userId: randomUUID(), keyId: randomUUID(), fingerprint: valid.fingerprint });

test('accepts real OpenSSL approved envelope, CRLF and explicit valid enrollment', async () => {
  validateEncryptedPkcs8(valid.pem); validateEncryptedPkcs8(Buffer.from(valid.pem.toString().replaceAll('\n', '\r\n')));
  assert.deepEqual(await readEncryptedPrivateKey(await file(valid.pem)), valid.pem);
  const receipt = enrollment(), loaded = await readKeyEnrollment(await file(JSON.stringify(receipt)));
  assert.deepEqual(loaded, receipt); assert(Object.isFrozen(loaded));
});

for (const [name, options] of [
  ['iteration-cost', { iterations: 1 }], ['salt-length', { saltBytes: 8 }],
  ['cipher', { cipher: 'aes-128-cbc' }], ['PRF', { prf: 'hmacWithSHA1' }],
] as const) test(`rejects a real encrypted envelope with unapproved ${name} before decryption`, async () => {
  const input = await encryptedKeyFixture(Buffer.from('fixture-only'), options);
  assert.throws(() => validateEncryptedPkcs8(input.pem), { code: 'KEY_PARAMETERS_INVALID' });
});

test('strict PEM and DER reject trailing blocks, unencrypted labels, bad base64 and noncanonical lengths', () => {
  const pem = valid.pem.toString(), base64 = pem.replace(/-----[^\n]+-----|\s/g, ''), der = Buffer.from(base64, 'base64');
  const wrap = (bytes: Uint8Array) => Buffer.from(`-----BEGIN ENCRYPTED PRIVATE KEY-----\n${Buffer.from(bytes).toString('base64')}\n-----END ENCRYPTED PRIVATE KEY-----\n`);
  for (const value of [pem + pem, pem + 'extra', pem.replaceAll('ENCRYPTED PRIVATE KEY', 'PRIVATE KEY'),
    pem.replace(base64.slice(0, 16), '!!!!'), pem.replace('-----BEGIN', 'x-----BEGIN')]) {
    assert.throws(() => validateEncryptedPkcs8(Buffer.from(value)), { code: 'KEY_FORMAT_INVALID' });
  }
  const indefinite = Buffer.from(der); indefinite[1] = 0x80;
  for (const value of [der.subarray(0, der.length - 1), Buffer.concat([der, Buffer.from([0])]), indefinite,
    Buffer.from([0x30, 0x82, 0, 1, 0]), Buffer.from([0x30, 0x83, 1, 0, 0])]) {
    assert.throws(() => validateEncryptedPkcs8(wrap(value)), { code: 'KEY_PARAMETERS_INVALID' });
  }
  assert.throws(() => validateEncryptedPkcs8(Buffer.alloc(16385)), { code: 'KEY_FORMAT_INVALID' });
});

test('the envelope parser rejects algorithm tampering and extra ASN.1 fields with bounded work', () => {
  const der = Buffer.from(valid.pem.toString().replace(/-----[^\n]+-----|\s/g, ''), 'base64');
  const wrap = (bytes: Buffer) => Buffer.from(`-----BEGIN ENCRYPTED PRIVATE KEY-----\n${bytes.toString('base64')}\n-----END ENCRYPTED PRIVATE KEY-----\n`);
  for (const oid of ['2a864886f70d01050d', '2a864886f70d01050c', '2a864886f70d0209', '60864801650304012a']) {
    const modified = Buffer.from(der), at = modified.indexOf(Buffer.from(oid, 'hex')); assert(at > 0); modified[at] = modified[at]! ^ 1;
    assert.throws(() => validateEncryptedPkcs8(wrap(modified)), { code: 'KEY_PARAMETERS_INVALID' });
  }
  for (let at = 0; at < Math.min(der.length, 128); at++) {
    const modified = Buffer.from(der); modified[at] = modified[at]! ^ 0xff;
    try { validateEncryptedPkcs8(wrap(modified)); }
    catch (error) { assert(['KEY_PARAMETERS_INVALID', 'KEY_FORMAT_INVALID'].includes((error as { code: string }).code)); }
  }
});

test('private key selections require exact 0600, regular private files and the native inode', async () => {
  for (const mode of [0o400, 0o644, 0o660, 0o700, 0o1600]) await assert.rejects(readEncryptedPrivateKey(await file(valid.pem, mode)), { code: 'KEY_FILE_UNSAFE' });
  const original = await file(valid.pem), link = join(root, randomUUID()); await fs.symlink(original.path, link);
  await assert.rejects(readEncryptedPrivateKey({ ...original, path: link }), { code: 'KEY_FILE_UNSAFE' });
  const hard = join(root, randomUUID()); await fs.link(original.path, hard);
  await assert.rejects(readEncryptedPrivateKey(original), { code: 'KEY_FILE_UNSAFE' }); await fs.unlink(hard);
  await assert.rejects(readEncryptedPrivateKey({ ...original, identity: { ...original.identity, ino: '1' } }), { code: 'KEY_FILE_UNSAFE' });
  await assert.rejects(readEncryptedPrivateKey(await selected(root)), { code: 'KEY_FILE_UNSAFE' });
  const fifo = join(root, randomUUID());
  const { execFileSync } = await import('node:child_process'); execFileSync('mkfifo', ['-m', '600', fifo]);
  await assert.rejects(readEncryptedPrivateKey(await selected(fifo)), { code: 'KEY_FILE_UNSAFE' });
  await assert.rejects(readEncryptedPrivateKey(await file(Buffer.alloc(16385))), { code: 'KEY_TOO_LARGE' });
});

test('a changed file or substituted path is rejected after the bounded read', async t => {
  for (const substitution of [false, true]) {
    const input = await file(valid.pem), original = fs.open.bind(fs), replacement = await file(valid.pem);
    const mock = t.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
      const handle = await original(...args);
      if (args[0] === input.path) {
        const read = handle.read.bind(handle); let changed = false;
        handle.read = (async (buffer: Uint8Array, offset: number, length: number, position: number) => {
          const result = await read(buffer, offset, length, position);
          if (!changed) {
            changed = true;
            if (substitution) await fs.rename(replacement.path, input.path);
            else await fs.appendFile(input.path, '\n');
          }
          return result;
        }) as typeof handle.read;
      }
      return handle;
    });
    try { await assert.rejects(readEncryptedPrivateKey(input), { code: 'KEY_FILE_UNSAFE' }); }
    finally { mock.mock.restore(); }
  }
});

test('enrollment parser rejects extra/duplicate identity fields, wrong types and unsafe files', async () => {
  const input = enrollment();
  for (const value of [{ ...input, privateKey: 'forbidden' }, { ...input, username: 'a\n' }, { ...input, username: '汉'.repeat(22) },
    { ...input, userId: '00000000-0000-0000-0000-000000000000' }, { ...input, algorithm: 'rsa' },
    { ...input, keyId: input.keyId.toUpperCase() }, { ...input, fingerprint: '0'.repeat(63) }, { ...input, schemaVersion: 2 }]) {
    assert.throws(() => parseKeyEnrollment(value), { code: 'KEY_ENROLLMENT_INVALID' });
  }
  await assert.rejects(readKeyEnrollment(await file(`{"username":"other",${JSON.stringify(input).slice(1)}`)), { code: 'KEY_ENROLLMENT_INVALID' });
  await assert.rejects(readKeyEnrollment(await file(JSON.stringify(input), 0o666)), { code: 'KEY_FILE_UNSAFE' });
  await assert.rejects(readKeyEnrollment(await file('x'.repeat(4097))), { code: 'KEY_TOO_LARGE' });
});

test('native selection is snapshotted before the first asynchronous file check', async t => {
  const original = await file(valid.pem), other = await file('not an encrypted key');
  const mutable = { path: original.path, identity: { ...original.identity } }, lstat = fs.lstat.bind(fs);
  const mock = t.mock.method(fs, 'lstat', (async (...args: Parameters<typeof fs.lstat>) => {
    if (args[0] === original.path) { mutable.path = other.path; mutable.identity = { ...other.identity }; }
    return lstat(...args);
  }) as typeof fs.lstat);
  try { assert.deepEqual(await readEncryptedPrivateKey(mutable), valid.pem); }
  finally { mock.mock.restore(); }
});

test('file-close failures return only a safe code and retry descriptor cleanup', async t => {
  const input = await file(valid.pem), open = fs.open.bind(fs); let attempts = 0;
  const mock = t.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
    const handle = await open(...args), close = handle.close.bind(handle);
    if (args[0] === input.path) handle.close = async () => { if (++attempts === 1) throw new Error(input.path); await close(); };
    return handle;
  });
  try {
    await assert.rejects(readEncryptedPrivateKey(input), { code: 'KEY_FILE_UNREADABLE', message: 'KEY_FILE_UNREADABLE' });
    assert.equal(attempts, 2);
  } finally { mock.mock.restore(); }
});
