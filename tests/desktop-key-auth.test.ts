import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { after, before, test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { AgentSessionController } from '../apps/desktop/src/session-controller.js';
import type { AuthorizedKey, DesktopSession } from '../apps/desktop/src/shared.js';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { SftServer } from '../apps/server/src/server.js';
import { SessionClient } from '../packages/client/src/session.js';
import type { ClientProfile } from '../packages/config/src/config.js';
import { KeySigner, PasswordService, createClientTrust, type KeyEnrollment } from '../packages/security/src/index.js';
import { MessageType } from '../packages/protocol/src/index.js';
import { WireConnection } from '../packages/transport/src/connection.js';
import { encryptedKeyFixture } from './helpers/encrypted-key-fixture.js';
import { createTlsFixture, type TlsFixture } from './helpers/tls-fixture.js';

let tls: TlsFixture, dbWorkerUrl: URL, keyWorkerUrl: URL, hashWorkerUrl: URL;
let encrypted: Awaited<ReturnType<typeof encryptedKeyFixture>>, passwordCredential: Awaited<ReturnType<PasswordService['hash']>>;
const password = 'desktop-key-password-fixture-only', passphrase = 'desktop-key-encryption-fixture-only';
before(async () => {
  tls = await createTlsFixture();
  await build({ entryPoints: { db: 'apps/server/src/db/worker.ts', key: 'packages/security/src/key-worker.ts', hash: 'packages/storage/src/hash-worker.ts' }, outdir: tls.directory,
    outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  dbWorkerUrl = pathToFileURL(join(tls.directory, 'db.mjs')); keyWorkerUrl = pathToFileURL(join(tls.directory, 'key.mjs')); hashWorkerUrl = pathToFileURL(join(tls.directory, 'hash.mjs'));
  encrypted = await encryptedKeyFixture(Buffer.from(passphrase));
  const passwords = new PasswordService(); passwordCredential = await passwords.hash(Buffer.from(password)); passwords.close();
});
after(async () => { await tls?.cleanup(); });
function deferred() { let resolve!: () => void; const promise = new Promise<void>(done => { resolve = done; }); return { promise, resolve }; }
async function until(probe: () => boolean, ms = 5000): Promise<void> {
  const deadline = performance.now() + ms;
  while (performance.now() < deadline) { if (probe()) return; await delay(10); }
  assert.fail('Desktop key lifecycle boundary not reached');
}
async function fixture(t: TestContext, options: { clientKeyAuth?: boolean; serverKeyAuth?: boolean } = {}) {
  const directory = await fs.mkdtemp(join(tls.directory, 'desktop-key-')), dataDir = join(directory, 'data');
  const db = new DatabaseClient(join(dataDir, 'metadata/metadata.db'), { workerUrl: dbWorkerUrl });
  const user = await db.call('users.create', { username: 'alice', credential: passwordCredential });
  const key = await db.call('keys.register', { userId: user.userId, publicKey: encrypted.publicKey.export({ type: 'spki', format: 'pem' }).toString() });
  const server = new SftServer({ identity: tls, database: db, dataDir, hashWorkerUrl, port: 0, enableResume: true, enableKeyAuth: options.serverKeyAuth !== false, log: () => undefined });
  const address = await server.start(), profile: ClientProfile = { schemaVersion: 1, id: randomUUID(), displayName: '公钥生命周期测试',
    host: '127.0.0.1', port: address.port, servername: 'localhost', caFile: '/private/unused-test-ca', crlFile: '/private/unused-test-crl' };
  const signer = new KeySigner({ workerUrl: keyWorkerUrl }), states: DesktopSession[] = [];
  let session!: SessionClient;
  const controller = new AgentSessionController(value => states.push(value), { enableResume: true, enableKeyAuth: options.clientKeyAuth !== false, keySigner: signer,
    createSession: listener => { session = new SessionClient(listener, { enableResume: true, enableKeyAuth: options.clientKeyAuth !== false }); return session; },
    loadTrust: async () => createClientTrust({ ca: tls.ca, crl: tls.validCrl }), random: () => 0.5 });
  t.after(async () => { controller.disconnect(); await controller.close(); await signer.close(); await server.stop(); await db.close(); });
  const path = join(directory, 'encrypted-private-key.pem'); await fs.writeFile(path, encrypted.pem, { mode: 0o600 });
  const info = await fs.lstat(path, { bigint: true }), enrollment: KeyEnrollment = { schemaVersion: 1, algorithm: 'ed25519', username: 'alice',
    userId: user.userId, keyId: key.keyId, fingerprint: key.fingerprint };
  const authorized = (): AuthorizedKey => ({ selection: { path, identity: { dev: String(info.dev), ino: String(info.ino) } }, enrollment: { ...enrollment },
    scope: { profileId: profile.id, connectionId: controller.snapshot().connectionId!, agentPid: process.pid } });
  return { controller, signer, session, states, server, db, profile, authorized, user, key, path };
}

test('the desktop controller unlocks and logs in over real TLS, then releases the Worker on logout', { timeout: 15000 }, async t => {
  const f = await fixture(t); await f.controller.connect(f.profile); const connectionId = f.controller.snapshot().connectionId;
  assert.equal(f.controller.snapshot().keyAuthentication.available, true); assert.equal(f.controller.snapshot().keyAuthentication.state, 'locked');
  const secret = Buffer.from(passphrase); await f.controller.unlockKey(f.authorized(), secret); assert(secret.every(value => value === 0));
  const unlocked = f.controller.snapshot().keyAuthentication; assert.equal(unlocked.state, 'unlocked'); assert.equal(unlocked.enrollment?.keyId, f.key.keyId);
  await f.controller.loginKey(); assert.equal(f.controller.snapshot().state, 'authenticated'); assert.equal(f.controller.snapshot().connectionId, connectionId);
  assert.equal(f.controller.snapshot().user?.userId, f.user.userId); assert.equal(f.signer.stats().workers, 1);
  const loggingOut = f.controller.logout(); assert.equal(f.controller.snapshot().keyAuthentication.enrollment, null);
  await loggingOut; assert.equal(f.controller.snapshot().state, 'disconnected'); assert.equal(f.signer.stats().workers, 0);
  const publicStates = JSON.stringify(f.states); assert(!publicStates.includes(passphrase)); assert(!publicStates.includes(f.path)); assert(!publicStates.includes(encrypted.pem.toString()));
  t.diagnostic(`DESKTOP_KEY_EVIDENCE ${JSON.stringify({ scenario: 'controller-tls-login-logout', connectionId, userId: f.user.userId, keyId: f.key.keyId,
    sameConnectionAuthenticated: true, callerPasswordCleared: true, snapshotsExcludeSecretsAndPaths: true, logoutDisconnected: true, workersFinally: f.signer.stats().workers,
    scope: 'Real TLS and encrypted-key Worker through AgentSessionController in a Node test process; native GUI/utility-process acceptance is separate.' })}`);
});

for (const mismatch of ['profile', 'connection', 'process'] as const) test(`desktop unlock rejects an authorization from another ${mismatch} before creating a Worker`, { timeout: 15000 }, async t => {
  const f = await fixture(t); await f.controller.connect(f.profile); const authorized = f.authorized();
  if (mismatch === 'profile') authorized.scope.profileId = randomUUID();
  if (mismatch === 'connection') authorized.scope.connectionId = randomUUID();
  if (mismatch === 'process') authorized.scope.agentPid++;
  const secret = Buffer.from(passphrase);
  await assert.rejects(f.controller.unlockKey(authorized, secret), { code: 'SELECTION_SCOPE' });
  assert(secret.every(value => value === 0)); assert.equal(f.signer.stats().workers, 0); assert.equal(f.controller.snapshot().keyAuthentication.enrollment, null);
});

for (const disabled of ['client', 'server'] as const) test(`desktop key operations stay disabled without ${disabled} opt-in and clear rejected input`, { timeout: 15000 }, async t => {
  const f = await fixture(t, disabled === 'client' ? { clientKeyAuth: false } : { serverKeyAuth: false }); await f.controller.connect(f.profile);
  const secret = Buffer.from(passphrase); await assert.rejects(f.controller.unlockKey(f.authorized(), secret), { code: 'KEY_AUTH_DISABLED' });
  await assert.rejects(f.controller.loginKey(), { code: 'KEY_AUTH_DISABLED' }); assert(secret.every(value => value === 0)); assert.equal(f.signer.stats().workers, 0);
  await f.controller.login('alice', password); assert.equal(f.controller.snapshot().state, 'authenticated');
});

test('a delayed unlock completion cannot cross logout, reconnect and a fresh same-key unlock', { timeout: 15000 }, async t => {
  const f = await fixture(t), entered = deferred(), release = deferred(); await f.controller.connect(f.profile);
  const original = f.signer.unlock.bind(f.signer); let calls = 0;
  const mock = t.mock.method(f.signer, 'unlock', async (...args: Parameters<KeySigner['unlock']>) => {
    const result = await original(...args); if (++calls === 1) { entered.resolve(); await release.promise; } return result;
  });
  try {
    const old = f.authorized(), pending = f.controller.unlockKey(old, Buffer.from(passphrase));
    const refused = assert.rejects(pending, { code: 'KEY_ABORTED' }); void refused.catch(() => undefined); await entered.promise;
    await f.controller.logout(); assert.equal(f.signer.stats().workers, 0); assert.equal(f.controller.snapshot().state, 'disconnected');
    await f.controller.connect(f.profile); assert.notEqual(f.controller.snapshot().connectionId, old.scope.connectionId);
    await assert.rejects(f.controller.unlockKey(old, Buffer.from(passphrase)), { code: 'SELECTION_SCOPE' });
    await f.controller.unlockKey(f.authorized(), Buffer.from(passphrase)); assert.equal(f.controller.snapshot().keyAuthentication.state, 'unlocked');
    release.resolve(); await refused; assert.equal(f.controller.snapshot().keyAuthentication.enrollment?.keyId, f.key.keyId);
    await f.controller.loginKey(); assert.equal(f.controller.snapshot().user?.userId, f.user.userId);
    await f.controller.logout(); assert.equal(f.signer.stats().workers, 0);
    t.diagnostic(`DESKTOP_KEY_EVIDENCE ${JSON.stringify({ scenario: 'late-controller-unlock', scope: 'Real encrypted-key unlock and Worker exit, with a controlled public-result Promise gate after cryptographic completion.',
      oldGrantRefusedAfterReconnect: true, lateUnlockRefused: true, freshSameKeyIdentityPreserved: true, freshLoginAuthenticated: true, workersFinally: f.signer.stats().workers })}`);
  } finally { release.resolve(); mock.mock.restore(); }
});

test('explicit password login cancels key unlocking and waits for the real Worker to exit', { timeout: 15000 }, async t => {
  const f = await fixture(t), entered = deferred(), release = deferred(); await f.controller.connect(f.profile);
  const unlock = f.signer.unlock.bind(f.signer), login = f.session.loginPassword.bind(f.session);
  let checked = false;
  const unlockMock = t.mock.method(f.signer, 'unlock', async (...args: Parameters<KeySigner['unlock']>) => { const result = await unlock(...args); entered.resolve(); await release.promise; return result; });
  const loginMock = t.mock.method(f.session, 'loginPassword', async (...args: Parameters<SessionClient['loginPassword']>) => {
    assert.equal(f.signer.stats().workers, 0); checked = true; return login(...args);
  });
  try {
    const pending = f.controller.unlockKey(f.authorized(), Buffer.from(passphrase)), refused = assert.rejects(pending, { code: 'KEY_ABORTED' });
    void refused.catch(() => undefined); await entered.promise; await f.controller.login('alice', password);
    assert(checked); assert.equal(f.controller.snapshot().state, 'authenticated'); assert.equal(f.controller.snapshot().keyAuthentication.enrollment, null);
    release.resolve(); await refused; assert.equal(f.controller.snapshot().state, 'authenticated'); assert.equal(f.signer.stats().workers, 0);
  } finally { release.resolve(); unlockMock.mock.restore(); loginMock.mock.restore(); }
});

test('a late Alice unlock cannot replace a freshly unlocked Bob identity', { timeout: 15000 }, async t => {
  const f = await fixture(t), entered = deferred(), release = deferred(); await f.controller.connect(f.profile);
  const other = await encryptedKeyFixture(Buffer.from(passphrase)), bob = await f.db.call('users.create', { username: 'bob', credential: passwordCredential });
  const key = await f.db.call('keys.register', { userId: bob.userId, publicKey: other.publicKey.export({ type: 'spki', format: 'pem' }).toString() });
  const path = join(tls.directory, `${randomUUID()}.pem`); await fs.writeFile(path, other.pem, { mode: 0o600 }); const info = await fs.lstat(path, { bigint: true });
  const original = f.signer.unlock.bind(f.signer); let calls = 0;
  const mock = t.mock.method(f.signer, 'unlock', async (...args: Parameters<KeySigner['unlock']>) => {
    const result = await original(...args); if (++calls === 1) { entered.resolve(); await release.promise; } return result;
  });
  try {
    const pending = f.controller.unlockKey(f.authorized(), Buffer.from(passphrase)), refused = assert.rejects(pending, { code: 'KEY_ABORTED' });
    void refused.catch(() => undefined); await entered.promise; await f.controller.logout(); await f.controller.connect(f.profile);
    const authorization = f.authorized(); authorization.selection = { path, identity: { dev: String(info.dev), ino: String(info.ino) } };
    authorization.enrollment = { schemaVersion: 1, algorithm: 'ed25519', username: 'bob', userId: bob.userId, keyId: key.keyId, fingerprint: key.fingerprint };
    await f.controller.unlockKey(authorization, Buffer.from(passphrase)); assert.equal(f.controller.snapshot().keyAuthentication.enrollment?.userId, bob.userId);
    release.resolve(); await refused; assert.equal(f.controller.snapshot().keyAuthentication.enrollment?.userId, bob.userId);
    await f.controller.loginKey(); assert.equal(f.controller.snapshot().user?.userId, bob.userId); assert.equal(f.controller.snapshot().user?.username, 'bob');
    await f.controller.logout();
    t.diagnostic(`DESKTOP_KEY_EVIDENCE ${JSON.stringify({ scenario: 'late-controller-other-user', oldUserId: f.user.userId, newUserId: bob.userId,
      scope: 'Real Alice/Bob encrypted keys and Workers, with a controlled public-result Promise gate after Alice unlock.',
      lateOldIdentityRefused: true, newIdentityPreserved: true, newIdentityAuthenticated: true, workersFinally: f.signer.stats().workers })}`);
  } finally { release.resolve(); mock.mock.restore(); }
});

test('logout during a delayed signature closes its TLS connection and prevents a late proof', { timeout: 15000 }, async t => {
  const f = await fixture(t), entered = deferred(), release = deferred(); await f.controller.connect(f.profile);
  await f.controller.unlockKey(f.authorized(), Buffer.from(passphrase));
  const credential = f.signer.credential.bind(f.signer), request = WireConnection.prototype.request;
  let proofs = 0, lateSignature: Uint8Array | undefined;
  const signerMock = t.mock.method(f.signer, 'credential', () => {
    const original = credential(); return { ...original, sign: async (...args: Parameters<typeof original.sign>) => {
      const signature = await original.sign(...args); lateSignature = signature; entered.resolve(); await release.promise; return signature;
    } };
  });
  const proofMock = t.mock.method(WireConnection.prototype, 'request', function(this: WireConnection, ...args: Parameters<WireConnection['request']>) {
    if (args[0] === MessageType.AUTH_KEY_PROOF) proofs++; return request.apply(this, args);
  });
  try {
    const pending = f.controller.loginKey(), refused = assert.rejects(pending, { code: 'KEY_LOCKED' }); void refused.catch(() => undefined);
    await entered.promise; await f.controller.logout(); assert.equal(f.signer.stats().workers, 0);
    release.resolve(); await refused; assert(lateSignature?.every(value => value === 0));
    assert.equal(proofs, 0); assert.equal(f.controller.snapshot().state, 'disconnected'); assert.equal(f.server.auth.stats().authenticated, 0);
    t.diagnostic(`DESKTOP_KEY_EVIDENCE ${JSON.stringify({ scenario: 'logout-during-signature', scope: 'Real Worker signature with a controlled Promise gate before return to the scoped callback.',
      tlsClosedBeforeLateResult: true, lateSignatureCleared: true, proofRequests: proofs, authenticatedFinally: f.server.auth.stats().authenticated, workersFinally: f.signer.stats().workers })}`);
  } finally { release.resolve(); signerMock.mock.restore(); proofMock.mock.restore(); }
});

test('real connection loss locks the key and reconnects without replaying credentials', { timeout: 15000 }, async t => {
  const f = await fixture(t); await f.controller.connect(f.profile); const old = f.authorized();
  await f.controller.unlockKey(old, Buffer.from(passphrase)); await f.controller.loginKey();
  f.session.disconnect('ECONNRESET'); assert.equal(f.controller.snapshot().keyAuthentication.enrollment, null);
  await until(() => f.controller.snapshot().state === 'awaiting-auth');
  const recovered = f.controller.snapshot(); assert.notEqual(recovered.connectionId, old.scope.connectionId); assert(recovered.requiresLoginAgain);
  assert.equal(recovered.keyAuthentication.state, 'locked'); assert.equal(f.signer.stats().workers, 0); assert.equal(f.server.auth.stats().authenticated, 0);
  await assert.rejects(f.controller.loginKey(), { code: 'KEY_LOCKED' });
  await assert.rejects(f.controller.unlockKey(old, Buffer.from(passphrase)), { code: 'SELECTION_SCOPE' });
  await f.controller.unlockKey(f.authorized(), Buffer.from(passphrase)); await f.controller.loginKey(); assert.equal(f.controller.snapshot().user?.userId, f.user.userId);
  await f.controller.logout();
  t.diagnostic(`DESKTOP_KEY_EVIDENCE ${JSON.stringify({ scenario: 'controller-reconnect', oldConnectionId: old.scope.connectionId, newConnectionId: recovered.connectionId,
    scope: 'Actual TLS connections; controlled client-side connection close labeled ECONNRESET triggers the normal 1-second reconnect.',
    oldGrantRefused: true, requiredExplicitFreshUnlockAndLogin: true, autoAuthenticated: false, freshLoginAuthenticated: true, workersFinally: f.signer.stats().workers })}`);
});

test('a rejected revoked key login releases the Worker without attempting password fallback', { timeout: 15000 }, async t => {
  const f = await fixture(t); await f.controller.connect(f.profile); await f.controller.unlockKey(f.authorized(), Buffer.from(passphrase));
  await f.server.auth.revokeKey(f.user.userId, f.key.keyId);
  const passwordMock = t.mock.method(f.session, 'loginPassword', () => { assert.fail('Unexpected password fallback'); });
  try {
    await assert.rejects(f.controller.loginKey(), { code: 'AUTH_FAILED' }); assert.equal(passwordMock.mock.callCount(), 0);
    assert.equal(f.signer.stats().workers, 0); assert.equal(f.controller.snapshot().keyAuthentication.enrollment, null); assert.equal(f.server.auth.stats().authenticated, 0);
  } finally { passwordMock.mock.restore(); }
});

for (const action of ['save', 'close'] as const) test(`desktop ${action} releases an authenticated key and prevents reuse`, { timeout: 15000 }, async t => {
  const f = await fixture(t); await f.controller.connect(f.profile); await f.controller.unlockKey(f.authorized(), Buffer.from(passphrase)); await f.controller.loginKey();
  const credential = f.signer.credential();
  if (action === 'save') { const result = await f.controller.saveForExit(); assert.equal(result.saved, true); }
  else { const first = f.controller.close(); assert.equal(f.controller.close(), first); await first; await assert.rejects(f.controller.connect(f.profile), { code: 'APP_EXITING' }); }
  assert.equal(f.signer.stats().workers, 0); assert.equal(f.controller.snapshot().keyAuthentication.enrollment, null);
  await assert.rejects(credential.sign(Buffer.alloc(146), new AbortController().signal), { code: action === 'save' ? 'KEY_LOCKED' : 'KEY_CLOSED' });
});
