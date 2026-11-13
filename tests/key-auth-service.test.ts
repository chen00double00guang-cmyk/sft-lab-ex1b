import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { after, before, test, type TestContext } from 'node:test';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import Sqlite from 'better-sqlite3';
import { AuthService, type AuthServiceOptions } from '../apps/server/src/auth/service.js';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import type { DbCommand, DbCommands } from '../apps/server/src/db/types.js';
import { createDummyCredential, keyAuthBytes, type KeyChallenge } from '../packages/security/src/index.js';

let root: string, workerUrl: URL;
before(async () => {
  await fs.mkdir('.runtime', { recursive: true, mode: 0o700 }); root = await fs.mkdtemp(resolve('.runtime/key-auth-service-'));
  const file = join(root, 'database-worker.mjs');
  await build({ entryPoints: ['apps/server/src/db/worker.ts'], outfile: file, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(file);
});
after(async () => { await fs.rm(root, { recursive: true, force: true }); });
function deferred() { let resolve!: () => void; const promise = new Promise<void>(done => { resolve = done; }); return { promise, resolve }; }
async function fixture(t: TestContext, options: Omit<Partial<AuthServiceOptions>, 'database'> = {},
  decorate?: (db: DatabaseClient) => Pick<DatabaseClient, 'call'>) {
  const path = join(root, randomUUID(), 'metadata.db'), db = new DatabaseClient(path, { workerUrl });
  const user = await db.call('users.create', { username: 'alice', credential: createDummyCredential() });
  const pair = generateKeyPairSync('ed25519'), key = await db.call('keys.register', { userId: user.userId,
    publicKey: pair.publicKey.export({ type: 'spki', format: 'pem' }).toString() });
  const invalidated: { id: string; code: string }[] = [];
  const service = new AuthService({ database: decorate?.(db) ?? db, passwords: { verify: async () => true },
    onInvalidated: (id, code) => { invalidated.push({ id, code }); }, ...options });
  t.after(async () => { service.close(); await db.close(); });
  const register = (deadlineMs = (options.now?.() ?? performance.now()) + 30000, exporter = randomBytes(32)) => {
    const id = randomUUID(); service.register({ connectionId: id, remoteAddress: '127.0.0.1', deadlineMs, exporter }); return { id, exporter };
  };
  const begin = (id: string) => service.beginKey(id, { username: 'alice', keyId: key.keyId });
  const proof = (challenge: KeyChallenge, exporter: Uint8Array) => ({ challengeId: challenge.challengeId,
    signature: sign(null, keyAuthBytes(challenge, exporter), pair.privateKey).toString('hex') });
  return { path, db, user, pair, key, invalidated, service, register, begin, proof };
}

test('key binding uses a copied exporter and shares the password session cap', async t => {
  const f = await fixture(t), connection = f.register(), original = Buffer.from(connection.exporter); connection.exporter.fill(0);
  const challenge = await f.begin(connection.id), principal = await f.service.proveKey(connection.id, f.proof(challenge, original));
  assert.equal(principal.authMethod, 'ed25519'); assert.equal(principal.authMethod === 'ed25519' && principal.keyId, f.key.keyId);
  principal.username = 'mutated'; assert.equal(f.service.principal(connection.id)?.username, 'alice');
  await f.service.loginPassword(f.register().id, { username: 'alice', password: Buffer.from('unused-stub-verifier') });
  const third = f.register(), next = await f.begin(third.id);
  await assert.rejects(f.service.proveKey(third.id, f.proof(next, third.exporter)), { code: 'SESSION_LIMIT' });
  assert.equal(f.service.stats().authenticated, 2);
});

test('unknown, wrong-owner, disabled and revoked key claims fail uniformly', async t => {
  const f = await fixture(t), id = f.register().id, bob = await f.db.call('users.create', { username: 'bob', credential: createDummyCredential() });
  const other = await f.db.call('keys.register', { userId: bob.userId, publicKey: generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }).toString() });
  for (const input of [{ username: 'unknown', keyId: f.key.keyId }, { username: 'alice', keyId: randomUUID() }, { username: 'alice', keyId: other.keyId }]) {
    await assert.rejects(f.service.beginKey(id, input), { code: 'AUTH_FAILED' });
  }
  await f.service.setEnabled(f.user.userId, false);
  await assert.rejects(f.begin(f.register().id), { code: 'AUTH_FAILED' });
  await f.service.setEnabled(f.user.userId, true); await f.service.revokeKey(f.user.userId, f.key.keyId);
  await assert.rejects(f.begin(f.register().id), { code: 'AUTH_FAILED' });
});

test('wrong proof consumes a challenge and a later BEGIN invalidates its predecessor', async t => {
  const f = await fixture(t), c = f.register(), a = await f.begin(c.id);
  await assert.rejects(f.service.proveKey(c.id, { challengeId: a.challengeId, signature: '00'.repeat(64) }), { code: 'AUTH_FAILED' });
  await assert.rejects(f.service.proveKey(c.id, f.proof(a, c.exporter)), { code: 'AUTH_FAILED' });
  const b = await f.begin(c.id), next = await f.begin(c.id);
  assert.notEqual(b.challengeId, next.challengeId); assert.notEqual(b.nonce, next.nonce);
  await assert.rejects(f.service.proveKey(c.id, f.proof(b, c.exporter)), { code: 'AUTH_FAILED' });
  await assert.rejects(f.service.proveKey(c.id, f.proof(next, c.exporter)), { code: 'AUTH_FAILED' });
  const final = await f.begin(c.id); assert(await f.service.proveKey(c.id, f.proof(final, c.exporter)));
});

test('cross-connection and wrong exporter signatures cannot authenticate or preserve the attempted challenge', async t => {
  const f = await fixture(t), a = f.register(), b = f.register(), ca = await f.begin(a.id), cb = await f.begin(b.id);
  await assert.rejects(f.service.proveKey(b.id, { ...f.proof(ca, a.exporter), challengeId: cb.challengeId }), { code: 'AUTH_FAILED' });
  await assert.rejects(f.service.proveKey(b.id, f.proof(cb, b.exporter)), { code: 'AUTH_FAILED' });
  await assert.rejects(f.service.proveKey(a.id, f.proof(ca, b.exporter)), { code: 'AUTH_FAILED' });
  const next = await f.begin(a.id); assert(await f.service.proveKey(a.id, f.proof(next, a.exporter)));
});

for (const clock of ['monotonic', 'wall'] as const) test(`${clock} expiry consumes proof without extending the authentication deadline`, async t => {
  let now = 0, wall = 1800000000000;
  const f = await fixture(t, { now: () => now, wallNow: () => wall }), c = f.register(60000), a = await f.begin(c.id);
  assert.equal(a.expiryUnixSeconds, String(wall / 1000 + 30));
  if (clock === 'monotonic') { now = 30000; wall -= 10000; } else wall += 30000;
  await assert.rejects(f.service.proveKey(c.id, f.proof(a, c.exporter)), { code: 'AUTH_FAILED' });
  await assert.rejects(f.service.proveKey(c.id, f.proof(a, c.exporter)), { code: 'AUTH_FAILED' });
});

test('a late BEGIN is bounded by the original connection deadline', async t => {
  let now = 0; const wall = 1800000000000;
  const f = await fixture(t, { now: () => now, wallNow: () => wall + now }), c = f.register(30000);
  now = 20000; const a = await f.begin(c.id); assert.equal(a.expiryUnixSeconds, String(wall / 1000 + 30));
  now = 30001; await assert.rejects(f.service.proveKey(c.id, f.proof(a, c.exporter)), { code: 'AUTH_TIMEOUT' });
  assert.equal(f.service.stats().connections, 0);
});

test('a rejected password attempt clears an existing key challenge before retry', async t => {
  const f = await fixture(t, { passwords: { verify: async () => false } }), c = f.register(), challenge = await f.begin(c.id);
  await assert.rejects(f.service.loginPassword(c.id, { username: 'alice', password: Buffer.from('wrong') }), { code: 'AUTH_FAILED' });
  await assert.rejects(f.service.proveKey(c.id, f.proof(challenge, c.exporter)), { code: 'AUTH_FAILED' });
  const next = await f.begin(c.id); assert(await f.service.proveKey(c.id, f.proof(next, c.exporter)));
});

test('a damaged persisted public key fails closed and enters maintenance', async t => {
  const f = await fixture(t), c = f.register(), sqlite = new Sqlite(f.path);
  try {
    sqlite.prepare('UPDATE user_keys SET public_key=? WHERE id=?').run('damaged key', f.key.keyId);
    const challenge = await f.begin(c.id);
    await assert.rejects(f.service.proveKey(c.id, f.proof(challenge, c.exporter)), { code: 'AUTH_UNAVAILABLE' });
    assert.equal(f.service.stats().maintenance, true); assert.equal(f.service.principal(c.id), null);
    assert.throws(() => f.register(), { code: 'SERVICE_MAINTENANCE' });
  } finally { sqlite.close(); }
});

test('password and key BEGIN attempts consume the same account limiter before lookup/crypto', async t => {
  const f = await fixture(t), c = f.register(); for (let n = 0; n < 4; n++) await f.begin(c.id);
  await f.service.loginPassword(c.id, { username: 'alice', password: Buffer.from('stub') });
  await assert.rejects(f.begin(f.register().id), { code: 'RATE_LIMITED' });
});

test('revocation during challenge lookup stays ordered and cannot issue a stale challenge', async t => {
  const entered = deferred(), release = deferred();
  const f = await fixture(t, {}, db => ({ call: async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    const result = await db.call(command, input); if (command === 'auth.lookupKey') { entered.resolve(); await release.promise; } return result;
  } }));
  const c = f.register(), attempt = f.begin(c.id), rejected = assert.rejects(attempt, { code: 'AUTH_FAILED' });
  await entered.promise; const revoking = f.service.revokeKey(f.user.userId, f.key.keyId); release.resolve();
  await Promise.all([rejected, revoking]); assert.equal(f.service.principal(c.id), null);
});

test('revocation while confirmation replies fences binding and awaits actual local drain', async t => {
  const entered = deferred(), release = deferred(), drained = deferred(); let draining = false;
  const f = await fixture(t, { onKeyRevoked: async () => { draining = true; await drained.promise; } }, db => ({
    call: async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
      const result = await db.call(command, input); if (command === 'auth.confirmKey') { entered.resolve(); await release.promise; } return result;
    },
  }));
  const c = f.register(), a = await f.begin(c.id), attempt = f.service.proveKey(c.id, f.proof(a, c.exporter));
  const rejected = assert.rejects(attempt, { code: 'CREDENTIAL_REVOKED' });
  await entered.promise; let finished = false;
  const revoking = f.service.revokeKey(f.user.userId, f.key.keyId).then(value => { finished = true; return value; });
  assert(draining); assert.equal(f.service.principal(c.id), null); release.resolve(); await rejected;
  assert.equal(finished, false); drained.resolve(); assert.equal((await revoking).status, 'REVOKED');
});

test('revocation closes only its key sessions and old challenges, preserving same-user password login', async t => {
  const f = await fixture(t), c = f.register(), a = await f.begin(c.id); await f.service.proveKey(c.id, f.proof(a, c.exporter));
  const other = f.register(); await f.service.loginPassword(other.id, { username: 'alice', password: Buffer.from('stub') });
  const pending = f.register(); await f.begin(pending.id);
  await f.service.revokeKey(f.user.userId, f.key.keyId);
  assert.equal(f.service.principal(c.id), null); assert.equal(f.service.principal(other.id)?.authMethod, 'password');
  assert.equal(f.invalidated.length, 2); assert(f.invalidated.every(row => row.code === 'CREDENTIAL_REVOKED'));
  assert.deepEqual(new Set(f.invalidated.map(row => row.id)), new Set([c.id, pending.id]));
});

for (const phase of ['confirmation', 'failure', 'revocation'] as const) test(`${phase} audit failure preserves its audit gate and security boundary`, async t => {
  const f = await fixture(t), c = f.register(), a = await f.begin(c.id);
  if (phase === 'revocation') await f.service.proveKey(c.id, f.proof(a, c.exporter));
  const sqlite = new Sqlite(f.path); sqlite.exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'injected failure'); END;");
  try {
    if (phase === 'revocation') await assert.rejects(f.service.revokeKey(f.user.userId, f.key.keyId), { code: 'AUTH_UNAVAILABLE' });
    else await assert.rejects(f.service.proveKey(c.id, phase === 'failure' ? { challengeId: a.challengeId, signature: '00'.repeat(64) } : f.proof(a, c.exporter)), { code: 'AUTH_UNAVAILABLE' });
    assert.equal(f.service.principal(c.id), null); assert.equal(f.service.stats().maintenance, phase === 'revocation');
    assert.equal((await f.db.call('maintenance.auditStatus', {})).blocked, true);
    if (phase === 'revocation') {
      assert.throws(() => f.register(), { code: 'SERVICE_MAINTENANCE' });
      assert.equal((await f.db.call('keys.list', { userId: f.user.userId }))[0]!.status, 'ACTIVE');
    } else {
      const fresh = f.register();
      await assert.rejects(f.service.proveKey(fresh.id, { challengeId: a.challengeId, signature: '00'.repeat(64) }), { code: 'AUTH_UNAVAILABLE' });
      assert.equal(f.service.principal(fresh.id), null);
    }
  } finally { sqlite.close(); }
});
