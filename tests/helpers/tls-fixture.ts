import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import * as fs from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execute = promisify(execFile);
const openssl = '/opt/homebrew/opt/openssl@3/bin/openssl';

export interface TlsFixture {
  directory: string;
  ca: Buffer;
  wrongCa: Buffer;
  cert: Buffer;
  key: Buffer;
  validCrl: Buffer;
  revokedCrl: Buffer;
  expiredCrl: Buffer;
  badSignatureCrl: Buffer;
  cleanup(): Promise<void>;
}

async function run(args: string[]): Promise<string> {
  try {
    const { stdout } = await execute(openssl, args, { timeout: 15_000, maxBuffer: 1024 * 1024 });
    return stdout;
  } catch {
    throw new Error(`Test fixture OpenSSL ${args[0]} failed; output withheld`);
  }
}

export async function createTlsFixture(): Promise<TlsFixture> {
  assert.match(await run(['version']), /^OpenSSL 3\.6\.2 /);
  const runtime = fileURLToPath(new URL('../../.runtime/', import.meta.url));
  await fs.mkdir(runtime, { mode: 0o700 }).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== 'EEXIST') throw error;
  });
  const runtimeStat = await fs.lstat(runtime);
  assert(runtimeStat.isDirectory() && !runtimeStat.isSymbolicLink());
  assert.equal(runtimeStat.mode & 0o077, 0);
  const directory = await fs.mkdtemp(join(runtime, 'g1-tls-test-'));
  const oldMask = process.umask(0o077);
  const filename = (name: string): string => join(directory, name);
  try {
    await fs.mkdir(filename('newcerts'), { mode: 0o700 });
    await fs.writeFile(filename('index.txt'), '', { mode: 0o600 });
    await fs.writeFile(filename('serial'), '1000\n', { mode: 0o600 });
    await fs.writeFile(filename('crlnumber'), '1000\n', { mode: 0o600 });
    assert(!/[\r\n"\\]/.test(directory));
    await fs.writeFile(filename('ca.cnf'), `[ca]\ndefault_ca=CA_default\n[CA_default]\ndir="${directory}"\n`
      + 'database=$dir/index.txt\nnew_certs_dir=$dir/newcerts\ncertificate=$dir/ca.pem\n'
      + 'private_key=$dir/ca.key\nserial=$dir/serial\ncrlnumber=$dir/crlnumber\n'
      + 'default_days=2\ndefault_crl_days=1\ndefault_md=sha256\npolicy=policy_any\n'
      + 'unique_subject=no\nx509_extensions=server_cert\ncrl_extensions=crl_ext\n'
      + '[policy_any]\ncommonName=supplied\n[server_cert]\nbasicConstraints=critical,CA:FALSE\n'
      + 'keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=@alt\n'
      + 'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n'
      + '[alt]\nDNS.1=localhost\nIP.1=127.0.0.1\n[crl_ext]\nauthorityKeyIdentifier=keyid:always\n', { mode: 0o600 });
    await run(['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', filename('ca.key')]);
    await run(['req', '-new', '-x509', '-key', filename('ca.key'), '-out', filename('ca.pem'),
      '-days', '2', '-sha256', '-subj', '/CN=SFT G1 Test CA',
      '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
      '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-addext', 'subjectKeyIdentifier=hash']);
    await run(['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', filename('server.key')]);
    await run(['req', '-new', '-key', filename('server.key'), '-out', filename('server.csr'), '-subj', '/CN=localhost']);
    await run(['ca', '-batch', '-config', filename('ca.cnf'), '-in', filename('server.csr'), '-out', filename('server.pem'), '-notext']);
    await run(['ca', '-gencrl', '-config', filename('ca.cnf'), '-out', filename('valid-crl.pem')]);
    await run(['ca', '-gencrl', '-config', filename('ca.cnf'), '-out', filename('expired-crl.pem'),
      '-crl_lastupdate', '20200101000000Z', '-crl_nextupdate', '20200102000000Z']);
    await run(['ca', '-config', filename('ca.cnf'), '-revoke', filename('server.pem')]);
    await run(['ca', '-gencrl', '-config', filename('ca.cnf'), '-out', filename('revoked-crl.pem')]);
    await run(['req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc',
      '-keyout', filename('wrong-ca.key'), '-out', filename('wrong-ca.pem'), '-days', '2',
      '-subj', '/CN=SFT G1 Untrusted CA', '-addext', 'basicConstraints=critical,CA:TRUE']);
    const ca = await fs.readFile(filename('ca.pem'));
    const cert = await fs.readFile(filename('server.pem'));
    const key = await fs.readFile(filename('server.key'));
    const validCrl = await fs.readFile(filename('valid-crl.pem'));
    const encoded = validCrl.toString('ascii').replace(/-----[^\n]+-----|\s/g, '');
    const der = Buffer.from(encoded, 'base64');
    der[der.length - 1] = der[der.length - 1]! ^ 1;
    const badSignatureCrl = Buffer.from(`-----BEGIN X509 CRL-----\n${der.toString('base64').match(/.{1,64}/g)!.join('\n')}\n-----END X509 CRL-----\n`);
    for (const entry of await fs.readdir(directory, { withFileTypes: true })) {
      const stat = await fs.lstat(filename(entry.name));
      assert(!stat.isSymbolicLink());
      assert.equal(stat.mode & 0o777, entry.isDirectory() ? 0o700 : 0o600);
    }
    return { directory, ca, cert, key, validCrl, badSignatureCrl,
      wrongCa: await fs.readFile(filename('wrong-ca.pem')),
      revokedCrl: await fs.readFile(filename('revoked-crl.pem')),
      expiredCrl: await fs.readFile(filename('expired-crl.pem')),
      cleanup: async () => { key.fill(0); await fs.rm(directory, { recursive: true, force: true }); } };
  } catch (error) {
    await fs.rm(directory, { recursive: true, force: true });
    throw error;
  } finally { process.umask(oldMask); }
}
