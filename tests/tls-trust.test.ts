import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { chmod, symlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import tls from 'node:tls';
import type { Socket } from 'node:net';
import { connectVerifiedTls, createClientTrust, createServerTlsOptions,
  loadClientTrust, loadServerIdentity } from '../packages/security/src/index.js';
import { createTlsFixture } from './helpers/tls-fixture.js';
import type { TlsFixture } from './helpers/tls-fixture.js';

let fixture: TlsFixture;
let server: tls.Server;
let port = 0;
let blocked = false;
const sockets = new Set<Socket>();

before(async () => {
  fixture = await createTlsFixture();
  server = tls.createServer(createServerTlsOptions(fixture), socket => { socket.on('error', () => {}); });
  server.on('connection', socket => {
    sockets.add(socket);
    socket.on('error', () => {});
    socket.on('close', () => sockets.delete(socket));
  });
  server.on('tlsClientError', () => {});
  try {
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen({ host: '127.0.0.1', port: 0 }, resolve);
    });
    const address = server.address();
    assert(address && typeof address !== 'string');
    port = address.port;
  } catch (error) {
    if (['EPERM', 'EACCES'].includes((error as NodeJS.ErrnoException).code ?? '')) blocked = true;
    else throw error;
  }
});

after(async () => {
  for (const socket of sockets) socket.destroy();
  if (server?.listening) await new Promise<void>(resolve => server.close(() => resolve()));
  await fixture?.cleanup();
});

test('TLS trust requires a CRL and rejects missing or malformed material before connection', () => {
  assert.throws(() => createClientTrust({ ca: fixture.ca, crl: Buffer.alloc(0) }), { code: 'TLS_TRUST_MISSING' });
  assert.throws(() => createClientTrust({ ca: Buffer.alloc(0), crl: fixture.validCrl }), { code: 'TLS_TRUST_MISSING' });
  assert.throws(() => createClientTrust({ ca: fixture.ca, crl: Buffer.from('not a CRL') }), { code: 'TLS_CONFIG_INVALID' });
  assert.throws(() => createClientTrust({ ca: Buffer.from('-----BEGIN CERTIFICATE-----\ngarbage\n-----END CERTIFICATE-----'),
    crl: fixture.validCrl }), { code: 'TLS_CONFIG_INVALID' });
  assert.throws(() => createClientTrust({ ca: fixture.cert, crl: fixture.validCrl }), { code: 'TLS_CONFIG_INVALID' });
});

test('TLS file loading rejects symlinks, overlong files, and publicly readable private keys', async () => {
  const name = (filename: string): string => join(fixture.directory, filename);
  const trust = await loadClientTrust({ caFile: name('ca.pem'), crlFile: name('valid-crl.pem') });
  assert.deepEqual(trust.ca, fixture.ca);
  const identity = await loadServerIdentity({ certFile: name('server.pem'), keyFile: name('server.key') });
  assert.deepEqual(identity.cert, fixture.cert);
  identity.key.fill(0);
  await symlink(name('ca.pem'), name('ca-link.pem'));
  await assert.rejects(loadClientTrust({ caFile: name('ca-link.pem'), crlFile: name('valid-crl.pem') }));
  await writeFile(name('oversized.pem'), Buffer.alloc(1024 * 1024 + 1), { mode: 0o600 });
  await assert.rejects(loadClientTrust({ caFile: name('oversized.pem'), crlFile: name('valid-crl.pem') }), { code: 'TLS_FILE_UNSAFE' });
  await chmod(name('server.key'), 0o644);
  try {
    await assert.rejects(loadServerIdentity({ certFile: name('server.pem'), keyFile: name('server.key') }), { code: 'TLS_FILE_UNSAFE' });
  } finally { await chmod(name('server.key'), 0o600); }
});

test('TLS connect rejects invalid configuration asynchronously and respects pre-aborted requests', async () => {
  await assert.rejects(connectVerifiedTls({ host: '127.0.0.1', port: 7443,
    trust: { ca: fixture.ca, crl: Buffer.alloc(0) } }), { code: 'TLS_TRUST_MISSING' });
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(connectVerifiedTls({ host: '127.0.0.1', port: 7443,
    trust: createClientTrust({ ca: fixture.ca, crl: fixture.validCrl }), signal: controller.signal }), { code: 'ABORT_ERR' });
});

test('TLS handshake rejects an early close even when the socket emits no error', async context => {
  const socket = new EventEmitter() as tls.TLSSocket;
  context.mock.method(tls, 'connect', () => socket);
  const connected = connectVerifiedTls({ host: '127.0.0.1', port: 7443,
    trust: createClientTrust({ ca: fixture.ca, crl: fixture.validCrl }) });
  socket.emit('close');
  await assert.rejects(connected, { code: 'TLS_CLOSED' });
  assert.equal(socket.listenerCount('error'), 0);
  assert.equal(socket.listenerCount('secureConnect'), 0);
});

test('verified TLS uses 1.3 with default DNS and IP identity validation', async context => {
  if (blocked) return context.skip('Loopback listen blocked by sandbox; TLS checks NOT executed');
  const trust = createClientTrust({ ca: fixture.ca, crl: fixture.validCrl });
  for (const servername of ['localhost', undefined]) {
    const options = { host: '127.0.0.1', port, trust, ...(servername === undefined ? {} : { servername }) };
    const socket = await connectVerifiedTls(options);
    assert.equal(socket.getProtocol(), 'TLSv1.3');
    assert.equal(socket.authorized, true);
    socket.destroy();
  }
});

for (const scenario of [
  { name: 'revoked certificate', material: 'revokedCrl', codes: ['CERT_REVOKED'] },
  { name: 'expired CRL', material: 'expiredCrl', codes: ['CRL_HAS_EXPIRED'] },
  { name: 'invalid CRL signature', material: 'badSignatureCrl', codes: ['CRL_SIGNATURE_FAILURE'] },
] as const) {
  test(`TLS rejects ${scenario.name}`, async context => {
    if (blocked) return context.skip('Loopback listen blocked by sandbox; TLS rejection NOT executed');
    const trust = createClientTrust({ ca: fixture.ca, crl: fixture[scenario.material] });
    await assert.rejects(connectVerifiedTls({ host: '127.0.0.1', port, servername: 'localhost', trust }),
      (error: unknown) => (scenario.codes as readonly string[]).includes((error as NodeJS.ErrnoException).code ?? ''));
  });
}

test('TLS rejects wrong SAN', async context => {
  if (blocked) return context.skip('Loopback listen blocked by sandbox; TLS rejection NOT executed');
  await assert.rejects(connectVerifiedTls({ host: '127.0.0.1', port, servername: 'wrong.invalid',
    trust: createClientTrust({ ca: fixture.ca, crl: fixture.validCrl }) }), { code: 'ERR_TLS_CERT_ALTNAME_INVALID' });
});

test('TLS rejects wrong CA', async context => {
  if (blocked) return context.skip('Loopback listen blocked by sandbox; TLS rejection NOT executed');
  await assert.rejects(connectVerifiedTls({ host: '127.0.0.1', port, servername: 'localhost',
    trust: createClientTrust({ ca: fixture.wrongCa, crl: fixture.validCrl }) }),
  (error: unknown) => ['UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
    'SELF_SIGNED_CERT_IN_CHAIN', 'CERT_UNTRUSTED'].includes((error as NodeJS.ErrnoException).code ?? ''));
});
