import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { access, stat } from 'node:fs/promises';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { before, test } from 'node:test';

const execute = promisify(execFile);
const tool = fileURLToPath(new URL('../tools/g0-storage-crypto.mjs', import.meta.url));
let result;
let output;
let exitCode;

before(async () => {
  try {
    output = await execute(process.execPath, [tool], { timeout: 60_000, maxBuffer: 1024 * 1024 });
    exitCode = 0;
  } catch (error) {
    if (![1, 2].includes(error.code)) throw error;
    output = error;
    exitCode = error.code;
  }
  assert.equal(output.stderr, '', 'Probe should report only redacted JSON');
  result = JSON.parse(output.stdout);
  assert.notEqual(result.status, 'failed', JSON.stringify(result));
});

test('G0 verifies no-overwrite publication, link rejection and actual readback', () => {
  const check = result.checks.storage;
  assert.equal(check.status, 'passed');
  for (const property of ['exclusiveCreate', 'symlinkRejected', 'noOverwrite',
    'hardLinkIdentity', 'fileSync', 'directorySync', 'readbackAfterUnlink']) {
    assert.equal(check[property], true, property);
  }
  assert.equal(check.fileMode, '0600');
});

test('G0 verifies password correctness and public-key signature failure cases', () => {
  const check = result.checks.crypto;
  assert.equal(check.status, 'passed');
  assert.equal(check.scrypt.N, 2 ** 17);
  assert.equal(check.scrypt.correctPasswordAccepted, true);
  assert.equal(check.scrypt.wrongPasswordRejected, true);
  assert(check.scrypt.deriveMs > 0);
  assert.deepEqual(check.ed25519, {
    validAccepted: true, modifiedMessageRejected: true, wrongKeyRejected: true,
  });
});

test('G0 validates local CA/CRL fixtures without emitting private material', () => {
  const check = result.checks.certificates;
  assert.equal(check.status, 'passed');
  assert.equal(check.privateFilePermissions, true);
  assert.equal(check.emptyCrlVerified, true);
  assert.equal(check.serverChainAndHostnameVerified, true);
  assert.match(result.artifactDirectory, /^\.runtime\/g0\/storage-crypto-/);
  assert.doesNotMatch(output.stdout, /-----BEGIN|PRIVATE KEY|"(?:password|signature|exporter|privateKey)"\s*:/);
});

test('G0 reads back PKCS#8 parameters and imports the encrypted Ed25519 key', async () => {
  const check = result.checks.pkcs8;
  assert.equal(check.status, 'passed');
  assert.equal(check.keyType, 'ed25519');
  assert.deepEqual(check.parameters, {
    scheme: 'PBES2', kdf: 'PBKDF2', prf: 'hmacWithSHA256', cipher: 'aes-256-cbc',
    iterations: 600000, saltBytes: 16, ivBytes: 16,
    evidence: 'openssl asn1parse of generated encrypted envelope',
  });
  for (const property of ['publicKeyMatched', 'signatureVerified', 'modifiedMessageRejected',
    'wrongPassphraseRejected', 'sourcePrivateKeyRemoved']) assert.equal(check[property], true);
  assert(check.encryptionMs > 0);
  assert(check.importMs > 0);
  assert.equal(check.secretInput, 'stdin only');
  assert.equal(check.fileMode, '0600');
  const fixture = new URL(`../${result.artifactDirectory}/pkcs8/`, import.meta.url);
  assert.equal((await stat(new URL('ed25519-encrypted.pem', fixture))).mode & 0o777, 0o600);
  await assert.rejects(access(new URL('ed25519-source.key', fixture)), { code: 'ENOENT' });
});

test('G0 uses real TLS 1.3 and rejects wrong CA and SAN', (context) => {
  const check = result.checks.tls;
  if (check.status === 'blocked') {
    assert.equal(exitCode, 2);
    assert(['EPERM', 'EACCES'].includes(check.code));
    context.skip('Local listen permission required; TLS has not passed yet');
    return;
  }
  assert.equal(exitCode, 0);
  assert.equal(check.status, 'passed');
  assert.equal(check.dns.protocol, 'TLSv1.3');
  assert.equal(check.dns.exporterMatched, true);
  assert.equal(check.ip.authorized, true);
  assert.equal(check.wrongCaRejected, true);
  assert.equal(check.wrongSanRejected, true);
});
