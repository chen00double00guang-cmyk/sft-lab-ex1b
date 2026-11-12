import assert from 'node:assert/strict';
import { constants } from 'node:fs';
import * as fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import {
  createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, scrypt, sign,
  timingSafeEqual, verify,
} from 'node:crypto';
import tls from 'node:tls';
import { performance } from 'node:perf_hooks';

const execute = promisify(execFile);
const derive = promisify(scrypt);
const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const openssl = '/opt/homebrew/opt/openssl@3/bin/openssl';
const kdf = { N: 2 ** 17, r: 8, p: 1, maxmem: 192 * 1024 * 1024 };
const milliseconds = (start) => Math.round((performance.now() - start) * 10) / 10;

async function privateDirectory(directory) {
  await fs.mkdir(directory, { mode: 0o700 }).catch((error) => {
    if (error.code !== 'EEXIST') throw error;
  });
  const stat = await fs.lstat(directory);
  assert(stat.isDirectory() && !stat.isSymbolicLink(), 'Private directory must not be a link');
  assert.equal(stat.mode & 0o077, 0, 'Private directory grants access to other users');
}

async function privateFile(filename, content) {
  const file = await fs.open(filename, constants.O_WRONLY | constants.O_CREAT
    | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try {
    await file.writeFile(content);
    await file.sync();
  } finally {
    await file.close();
  }
}

async function syncDirectory(directory) {
  const file = await fs.open(directory, constants.O_RDONLY | constants.O_DIRECTORY);
  try { await file.sync(); } finally { await file.close(); }
}

async function storageProbe(directory) {
  await privateDirectory(directory);
  const source = path.join(directory, 'source.part');
  const target = path.join(directory, 'published.bin');
  const occupied = path.join(directory, 'occupied.bin');
  const symlink = path.join(directory, 'link.bin');
  const bytes = randomBytes(128 * 1024);
  await privateFile(source, bytes);
  await assert.rejects(privateFile(source, Buffer.from('replacement')), { code: 'EEXIST' });
  await privateFile(occupied, Buffer.from('keep-existing'));
  await assert.rejects(fs.link(source, occupied), { code: 'EEXIST' });
  assert.equal(await fs.readFile(occupied, 'utf8'), 'keep-existing');
  await fs.symlink(source, symlink);
  await assert.rejects(async () => {
    const handle = await fs.open(symlink, constants.O_RDONLY | constants.O_NOFOLLOW);
    await handle.close();
  }, (error) => ['ELOOP', 'EMLINK'].includes(error.code));
  await fs.unlink(symlink);
  await fs.link(source, target);
  await syncDirectory(directory);
  const [sourceStat, targetStat] = await Promise.all([fs.stat(source), fs.stat(target)]);
  assert.equal(sourceStat.ino, targetStat.ino);
  await fs.unlink(source);
  await syncDirectory(directory);
  assert.deepEqual(await fs.readFile(target), bytes);
  assert.equal((await fs.stat(target)).mode & 0o777, 0o600);
  return {
    status: 'passed', bytes: bytes.length, exclusiveCreate: true, symlinkRejected: true,
    noOverwrite: true, hardLinkIdentity: true, fileSync: true, directorySync: true,
    readbackAfterUnlink: true, fileMode: '0600', directoryMode: '0700',
    scope: 'local filesystem behavior; not a power-loss durability proof',
  };
}

async function cryptoProbe() {
  const password = randomBytes(32);
  const salt = randomBytes(16);
  let start = performance.now();
  const expected = await derive(password, salt, 32, kdf);
  const deriveMs = milliseconds(start);
  start = performance.now();
  const actual = await derive(password, salt, 32, kdf);
  const verifyMs = milliseconds(start);
  assert(timingSafeEqual(expected, actual));
  const wrong = await derive(randomBytes(32), salt, 32, kdf);
  assert(!timingSafeEqual(expected, wrong));
  password.fill(0);
  expected.fill(0);
  actual.fill(0);
  wrong.fill(0);
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const message = Buffer.from('SFT1-G0-signature-probe');
  const signature = sign(null, message, privateKey);
  assert(verify(null, message, publicKey, signature));
  assert(!verify(null, Buffer.from('SFT1-G0-altered-message'), publicKey, signature));
  const other = generateKeyPairSync('ed25519');
  assert(!verify(null, message, other.publicKey, signature));
  return {
    status: 'passed', scrypt: { ...kdf, saltBytes: 16, outputBytes: 32, deriveMs,
      verifyMs, correctPasswordAccepted: true, wrongPasswordRejected: true },
    ed25519: { validAccepted: true, modifiedMessageRejected: true, wrongKeyRejected: true },
  };
}

async function opensslRun(args, stdin) {
  try {
    const command = execute(openssl, args, { timeout: 15_000, maxBuffer: 1024 * 1024 });
    // Secret input uses the pipe, never argv or environment variables.
    command.child.stdin.on('error', () => {});
    command.child.stdin.end(stdin);
    return await command;
  } catch (cause) {
    // OpenSSL output may include generated material. Never forward it to the report.
    const error = new Error(`OpenSSL ${args[0]} failed`);
    error.code = typeof cause.code === 'string' ? cause.code : 'OPENSSL_FAILED';
    throw error;
  }
}

async function pkcs8Probe(directory) {
  await privateDirectory(directory);
  const plain = path.join(directory, 'ed25519-source.key');
  const encrypted = path.join(directory, 'ed25519-encrypted.pem');
  const publicFile = path.join(directory, 'ed25519-public.pem');
  const passphrase = Buffer.from(randomBytes(32).toString('base64'));
  const input = Buffer.concat([passphrase, Buffer.from('\n')]);
  try {
    await opensslRun(['genpkey', '-algorithm', 'ED25519', '-out', plain]);
    await opensslRun(['pkey', '-in', plain, '-pubout', '-out', publicFile]);
    const startEncryption = performance.now();
    await opensslRun(['pkcs8', '-topk8', '-in', plain, '-out', encrypted,
      '-v2', 'aes-256-cbc', '-v2prf', 'hmacWithSHA256', '-iter', '600000',
      '-saltlen', '16', '-passout', 'stdin'], input);
    const encryptionMs = milliseconds(startEncryption);
    for (const filename of [plain, encrypted, publicFile]) {
      assert.equal((await fs.stat(filename)).mode & 0o777, 0o600);
    }

    // Parse only the encrypted envelope. Whitelist parameter values for the report;
    // neither the ASN.1 dump nor its salt/IV/ciphertext is forwarded to stdout.
    const { stdout } = await opensslRun(['asn1parse', '-inform', 'PEM', '-in', encrypted]);
    const algorithms = [...stdout.matchAll(/prim:\s+OBJECT\s*:\s*(\S+)/g)].map((item) => item[1]);
    const integers = [...stdout.matchAll(/prim:\s+INTEGER\s*:\s*([0-9A-F]+)/g)]
      .map((item) => Number.parseInt(item[1], 16));
    const octetLengths = [...stdout.matchAll(/\bl=\s*(\d+)\s+prim:\s+OCTET STRING/g)]
      .map((item) => Number(item[1]));
    assert.deepEqual(algorithms, ['PBES2', 'PBKDF2', 'hmacWithSHA256', 'aes-256-cbc']);
    assert.equal(integers[0], 600000);
    assert.equal(octetLengths[0], 16);
    assert.equal(octetLengths[1], 16);
    const encoded = await fs.readFile(encrypted);
    const startImport = performance.now();
    const imported = createPrivateKey({ key: encoded, format: 'pem', passphrase });
    const importMs = milliseconds(startImport);
    assert.equal(imported.asymmetricKeyType, 'ed25519');
    const expectedPublic = createPublicKey(await fs.readFile(publicFile));
    assert.deepEqual(createPublicKey(imported).export({ type: 'spki', format: 'der' }),
      expectedPublic.export({ type: 'spki', format: 'der' }));
    const message = Buffer.from('SFT1-G0-encrypted-key-import-probe');
    const signature = sign(null, message, imported);
    assert(verify(null, message, expectedPublic, signature));
    assert(!verify(null, Buffer.from('SFT1-G0-altered-import-probe'), expectedPublic, signature));
    const startWrongImport = performance.now();
    assert.throws(() => createPrivateKey({ key: encoded, format: 'pem',
      passphrase: Buffer.from('G0-deliberately-wrong-passphrase') }));
    const wrongPassphraseMs = milliseconds(startWrongImport);
    await syncDirectory(directory);
    return {
      status: 'passed', keyType: 'ed25519', format: 'encrypted PKCS#8 PEM',
      parameters: { scheme: algorithms[0], kdf: algorithms[1], prf: algorithms[2],
        cipher: algorithms[3], iterations: integers[0], saltBytes: octetLengths[0],
        ivBytes: octetLengths[1], evidence: 'openssl asn1parse of generated encrypted envelope' },
      encryptionMs, importMs, wrongPassphraseMs, publicKeyMatched: true,
      signatureVerified: true, modifiedMessageRejected: true, wrongPassphraseRejected: true,
      secretInput: 'stdin only', fileMode: '0600', sourcePrivateKeyRemoved: true,
    };
  } finally {
    passphrase.fill(0);
    input.fill(0);
    // Keep only the encrypted fixture and public key; no clear test private key.
    await fs.unlink(plain).catch((error) => { if (error.code !== 'ENOENT') throw error; });
    await syncDirectory(directory);
  }
}

async function certificateProbe(directory) {
  const { stdout } = await opensslRun(['version']);
  const version = stdout.trim();
  assert.match(version, /^OpenSSL 3\.6\.2 /, 'G0 requires the explicitly selected OpenSSL 3.6.2');
  await privateDirectory(directory);
  await privateDirectory(path.join(directory, 'newcerts'));
  const names = {
    caKey: 'ca.key', caCert: 'ca-cert.pem', serverKey: 'server.key',
    serverCert: 'server-cert.pem', csr: 'server.csr', crl: 'empty-crl.pem',
    wrongCaKey: 'wrong-ca.key', wrongCaCert: 'wrong-ca-cert.pem', config: 'ca.cnf',
  };
  const files = Object.fromEntries(Object.entries(names).map(([key, value]) => [key, path.join(directory, value)]));
  assert(!/[\r\n"\\]/.test(directory), 'Unsupported OpenSSL configuration path');
  const config = `[ca]\ndefault_ca = CA_default\n[CA_default]\ndir = "${directory}"\n`
    + 'database = $dir/index.txt\nnew_certs_dir = $dir/newcerts\ncertificate = $dir/ca-cert.pem\n'
    + 'private_key = $dir/ca.key\nserial = $dir/serial\ncrlnumber = $dir/crlnumber\n'
    + 'default_days = 2\ndefault_crl_days = 1\ndefault_md = sha256\npolicy = policy_any\n'
    + 'unique_subject = no\nx509_extensions = server_cert\ncrl_extensions = crl_ext\n'
    + '[policy_any]\ncommonName = supplied\n[server_cert]\nbasicConstraints = critical,CA:FALSE\n'
    + 'keyUsage = critical,digitalSignature\nextendedKeyUsage = serverAuth\nsubjectAltName = @alt_names\n'
    + 'subjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid,issuer\n'
    + '[alt_names]\nDNS.1 = localhost\nIP.1 = 127.0.0.1\n[crl_ext]\nauthorityKeyIdentifier = keyid:always\n';
  await privateFile(files.config, config);
  await privateFile(path.join(directory, 'index.txt'), '');
  await privateFile(path.join(directory, 'serial'), '1000\n');
  await privateFile(path.join(directory, 'crlnumber'), '1000\n');
  await opensslRun(['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', files.caKey]);
  await opensslRun(['req', '-new', '-x509', '-key', files.caKey, '-out', files.caCert,
    '-days', '2', '-sha256', '-subj', '/CN=SFT1 G0 Local Test CA',
    '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-addext', 'subjectKeyIdentifier=hash']);
  await opensslRun(['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', files.serverKey]);
  await opensslRun(['req', '-new', '-key', files.serverKey, '-out', files.csr, '-subj', '/CN=localhost']);
  await opensslRun(['ca', '-batch', '-config', files.config, '-in', files.csr, '-out', files.serverCert, '-notext']);
  await opensslRun(['ca', '-gencrl', '-config', files.config, '-out', files.crl]);
  await opensslRun(['req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
    '-noenc', '-keyout', files.wrongCaKey, '-out', files.wrongCaCert, '-days', '2',
    '-subj', '/CN=SFT1 G0 Untrusted Test CA', '-addext', 'basicConstraints=critical,CA:TRUE']);
  await opensslRun(['crl', '-in', files.crl, '-noout', '-verify', '-CAfile', files.caCert]);
  await opensslRun(['verify', '-CAfile', files.caCert, '-CRLfile', files.crl, '-crl_check',
    '-purpose', 'sslserver', '-verify_hostname', 'localhost', files.serverCert]);
  const modes = [];
  async function checkModes(dir) {
    for (const item of await fs.readdir(dir, { withFileTypes: true })) {
      const file = path.join(dir, item.name);
      const stat = await fs.lstat(file);
      assert(!stat.isSymbolicLink());
      assert.equal(stat.mode & 0o777, item.isDirectory() ? 0o700 : 0o600);
      modes.push(item.isDirectory() ? '0700' : '0600');
      if (item.isDirectory()) await checkModes(file);
    }
  }
  await checkModes(directory);
  await syncDirectory(directory);
  return {
    report: { status: 'passed', version, executable: openssl, privateFilePermissions: true,
      checkedEntries: modes.length, emptyCrlVerified: true, serverChainAndHostnameVerified: true,
      san: ['DNS:localhost', 'IP:127.0.0.1'], purpose: 'short-lived local G0 fixtures only' },
    files,
  };
}

async function tlsProbe(files) {
  const [key, cert, ca, crl, wrongCa] = await Promise.all([
    files.serverKey, files.serverCert, files.caCert, files.crl, files.wrongCaCert,
  ].map((filename) => fs.readFile(filename)));
  const sockets = new Set();
  const server = tls.createServer({ key, cert, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3',
    handshakeTimeout: 5000 }, (socket) => {
    socket.on('error', () => {});
    socket.end(socket.exportKeyingMaterial(32, 'EXPORTER-SFT1-G0', Buffer.alloc(0)));
  });
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    socket.on('error', () => {});
  });
  server.on('tlsClientError', () => {});
  try {
    await new Promise((resolve, reject) => {
      const onError = (error) => { server.off('listening', onListen); reject(error); };
      const onListen = () => { server.off('error', onError); resolve(); };
      server.once('error', onError);
      server.once('listening', onListen);
      server.listen({ host: '127.0.0.1', port: 0 });
    });
    const port = server.address().port;
    async function connect(overrides = {}) {
      return new Promise((resolve, reject) => {
        const options = { host: '127.0.0.1', port, ca, crl, minVersion: 'TLSv1.3',
          maxVersion: 'TLSv1.3', ...overrides };
        // Keep rejectUnauthorized and checkServerIdentity at their secure defaults.
        const socket = tls.connect(options);
        let clientExporter;
        let received = Buffer.alloc(0);
        let protocol;
        socket.setTimeout(5000, () => socket.destroy(Object.assign(new Error('TLS probe timeout'), { code: 'PROBE_TIMEOUT' })));
        socket.once('secureConnect', () => {
          protocol = socket.getProtocol();
          clientExporter = socket.exportKeyingMaterial(32, 'EXPORTER-SFT1-G0', Buffer.alloc(0));
        });
        socket.on('data', (chunk) => {
          received = Buffer.concat([received, chunk]);
          if (received.length > 32) socket.destroy(new Error('Unexpected TLS probe payload'));
        });
        socket.once('error', reject);
        socket.once('end', () => {
          try {
            assert.equal(protocol, 'TLSv1.3');
            assert(socket.authorized);
            assert.equal(received.length, 32);
            assert(timingSafeEqual(clientExporter, received));
            resolve({ protocol, authorized: true, exporterMatched: true });
          } catch (error) { reject(error); }
        });
      });
    }
    const dns = await connect({ servername: 'localhost' });
    const ip = await connect();
    let wrongCaError;
    await assert.rejects(connect({ servername: 'localhost', ca: wrongCa }), (error) => {
      wrongCaError = error.code;
      return ['UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
        'SELF_SIGNED_CERT_IN_CHAIN', 'CERT_UNTRUSTED'].includes(error.code);
    });
    let wrongSanError;
    await assert.rejects(connect({ servername: 'not-localhost.invalid' }), (error) => {
      wrongSanError = error.code;
      return error.code === 'ERR_TLS_CERT_ALTNAME_INVALID';
    });
    return { status: 'passed', dns, ip, wrongCaRejected: true, wrongCaError,
      wrongSanRejected: true, wrongSanError, scope: 'real loopback TLS; not the application protocol' };
  } finally {
    for (const socket of sockets) socket.destroy();
    if (server.listening) await new Promise((resolve) => server.close(resolve));
    key.fill(0);
  }
}

export async function runG0() {
  const started = performance.now();
  const report = { schemaVersion: 1, status: 'running', node: process.version,
    platform: process.platform, architecture: process.arch, checks: {} };
  const oldMask = process.umask(0o077);
  let stage = 'prepare';
  try {
    const runtime = path.join(projectRoot, '.runtime');
    await privateDirectory(runtime);
    const root = path.join(runtime, 'g0');
    await privateDirectory(root);
    const directory = await fs.mkdtemp(path.join(root, 'storage-crypto-'));
    report.artifactDirectory = path.relative(projectRoot, directory);
    stage = 'storage';
    report.checks.storage = await storageProbe(path.join(directory, 'storage'));
    stage = 'crypto';
    report.checks.crypto = await cryptoProbe();
    stage = 'certificates';
    const fixture = await certificateProbe(path.join(directory, 'pki'));
    report.checks.certificates = fixture.report;
    stage = 'pkcs8';
    report.checks.pkcs8 = await pkcs8Probe(path.join(directory, 'pkcs8'));
    stage = 'tls';
    report.checks.tls = await tlsProbe(fixture.files);
    report.status = 'passed';
  } catch (error) {
    const blocked = stage === 'tls' && ['EPERM', 'EACCES'].includes(error.code);
    report.status = blocked ? 'blocked' : 'failed';
    report.checks[stage] = { status: report.status, code: error.code ?? error.name,
      message: blocked ? 'Loopback listen denied; rerun with local network permission.'
        : `G0 ${stage} check failed; inspect implementation and environment.` };
  } finally {
    process.umask(oldMask);
    report.durationMs = milliseconds(started);
  }
  return report;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const result = await runG0();
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  process.exitCode = result.status === 'passed' ? 0 : result.status === 'blocked' ? 2 : 1;
}
