import assert from 'node:assert/strict';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { after, before, test, type TestContext } from 'node:test';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import Sqlite from 'better-sqlite3';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { createDummyCredential } from '../packages/security/src/index.js';

let root: string, workerUrl: URL;
const publicKey = () => generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }).toString();
before(async () => {
  await fs.mkdir('.runtime', { recursive: true, mode: 0o700 }); root = await fs.mkdtemp(resolve('.runtime/key-registry-'));
  const file = join(root, 'database-worker.mjs');
  await build({ entryPoints: ['apps/server/src/db/worker.ts'], outfile: file, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(file);
});
after(async () => { await fs.rm(root, { recursive: true, force: true }); });
async function fixture(t: TestContext) {
  const path = join(root, randomUUID(), 'metadata.db'), db = new DatabaseClient(path, { workerUrl }); t.after(() => db.close());
  const user = await db.call('users.create', { username: 'alice', credential: createDummyCredential() });
  return { path, db, user };
}

test('registry persists multiple unique public keys and revocation tombstones across restart', async t => {
  const { path, db, user } = await fixture(t), pem = publicKey();
  const a = await db.call('keys.register', { userId: user.userId, publicKey: pem });
  const b = await db.call('keys.register', { userId: user.userId, publicKey: publicKey() });
  assert.equal(a.status, 'ACTIVE'); assert.equal(a.userId, user.userId); assert.equal(a.revokedAtMs, null);
  const other = await db.call('users.create', { username: 'bob', credential: createDummyCredential() });
  await assert.rejects(db.call('keys.register', { userId: other.userId, publicKey: pem.replaceAll('\n', '\r\n') }), { code: 'DB_CONFLICT' });
  const revoked = await db.call('keys.revoke', { userId: user.userId, keyId: a.keyId });
  assert.equal(revoked.status, 'REVOKED'); assert(revoked.revokedAtMs! >= revoked.createdAtMs);
  const auditCount = (await db.call('health', {})).auditEvents;
  assert.deepEqual(await db.call('keys.revoke', { userId: user.userId, keyId: a.keyId }), revoked);
  assert.equal((await db.call('health', {})).auditEvents, auditCount);
  await assert.rejects(db.call('keys.register', { userId: user.userId, publicKey: pem }), { code: 'DB_CONFLICT' });
  await assert.rejects(db.call('keys.revoke', { userId: other.userId, keyId: b.keyId }), { code: 'DB_NOT_FOUND' });
  assert.equal(await db.call('auth.lookupKey', { username: 'bob', keyId: b.keyId }), null);
  await db.close(); const next = new DatabaseClient(path, { workerUrl }); t.after(() => next.close());
  assert.deepEqual(new Set((await next.call('keys.list', { userId: user.userId })).map(row => row.keyId)), new Set([a.keyId, b.keyId]));
  assert.equal((await next.call('auth.lookupKey', { username: 'alice', keyId: a.keyId }))?.key.status, 'REVOKED');
});

test('confirmation atomically rechecks user version, key owner/status/fingerprint and audits key identity', async t => {
  const { path, db, user } = await fixture(t), key = await db.call('keys.register', { userId: user.userId, publicKey: publicKey() });
  const input = { userId: user.userId, keyId: key.keyId, fingerprint: key.fingerprint, expectedAuthVersion: 1, attemptId: randomUUID(), connectionId: randomUUID() };
  const principal = await db.call('auth.confirmKey', input); assert.equal(principal?.authMethod, 'ed25519');
  assert.equal(principal?.authMethod === 'ed25519' && principal.keyId, key.keyId);
  assert.equal(await db.call('auth.confirmKey', { ...input, fingerprint: '00'.repeat(32) }), null);
  await db.call('users.setEnabled', { userId: user.userId, enabled: false });
  assert.equal(await db.call('auth.confirmKey', input), null);
  await db.call('users.setEnabled', { userId: user.userId, enabled: true });
  assert.equal(await db.call('auth.confirmKey', input), null);
  assert(await db.call('auth.confirmKey', { ...input, expectedAuthVersion: 3 }));
  await db.call('keys.revoke', { userId: user.userId, keyId: key.keyId });
  assert.equal(await db.call('auth.confirmKey', { ...input, expectedAuthVersion: 3 }), null);
  const sqlite = new Sqlite(path, { readonly: true });
  try {
    const row = sqlite.prepare("SELECT key_id FROM audit_events WHERE event='AUTH_CONFIRMED' LIMIT 1").get() as { key_id: string };
    assert.equal(row.key_id, key.keyId);
  } finally { sqlite.close(); }
});

test('registry validates type/owner and enforces a per-user limit including tombstones', async t => {
  const { db, user } = await fixture(t);
  const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey.export({ type: 'spki', format: 'pem' }).toString();
  for (const value of [ec, 'garbage', 'x'.repeat(4097)]) await assert.rejects(db.call('keys.register', { userId: user.userId, publicKey: value }), { code: 'DB_BAD_REQUEST' });
  await assert.rejects(db.call('keys.register', { userId: randomUUID(), publicKey: publicKey() }), { code: 'DB_NOT_FOUND' });
  for (let n = 0; n < 32; n++) {
    const key = await db.call('keys.register', { userId: user.userId, publicKey: publicKey() });
    await db.call('keys.revoke', { userId: user.userId, keyId: key.keyId });
  }
  await assert.rejects(db.call('keys.register', { userId: user.userId, publicKey: publicKey() }), { code: 'KEY_LIMIT' });
  assert.equal((await db.call('keys.list', { userId: user.userId })).length, 32);
});

test('failed key audit rolls back registration and revocation instead of claiming persistence', async t => {
  const { path, db, user } = await fixture(t), key = await db.call('keys.register', { userId: user.userId, publicKey: publicKey() });
  const sqlite = new Sqlite(path);
  try {
    sqlite.exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'injected audit failure'); END;");
    await assert.rejects(db.call('keys.revoke', { userId: user.userId, keyId: key.keyId }));
    await assert.rejects(db.call('keys.register', { userId: user.userId, publicKey: publicKey() }));
    await assert.rejects(db.call('auth.confirmKey', { userId: user.userId, keyId: key.keyId, fingerprint: key.fingerprint,
      expectedAuthVersion: 1, attemptId: randomUUID(), connectionId: randomUUID() }));
    const keys = await db.call('keys.list', { userId: user.userId }); assert.equal(keys.length, 1); assert.equal(keys[0]!.status, 'ACTIVE');
  } finally { sqlite.close(); }
});

test('schema 5 upgrade preserves existing identities and tasks after a verified private backup', async t => {
  const { path, db, user } = await fixture(t);
  const directory = await db.call('directories.create', { parentId: null, name: 'migration' });
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: directory.dirId,
    effect: 'ALLOW', actions: ['LIST', 'READ', 'WRITE'], inherit: true }] });
  const actor = { userId: user.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
  const before = await db.call('tasks.beginUpload', { ...actor, clientOperationId: randomUUID(), dirId: directory.dirId, name: 'preserved',
    size: '17', sha256: 'ab'.repeat(32), resumable: true });
  const beforeUser = await db.call('users.get', { userId: user.userId }); await db.close();
  const sqlite = new Sqlite(path);
  sqlite.exec('DROP TABLE user_keys; ALTER TABLE audit_events DROP COLUMN key_id; PRAGMA user_version=5;'); sqlite.close();
  const next = new DatabaseClient(path, { workerUrl }); t.after(() => next.close());
  assert.equal((await next.call('health', {})).schemaVersion, 6); assert.deepEqual(await next.call('users.get', { userId: user.userId }), beforeUser);
  assert.deepEqual(await next.call('tasks.get', { userId: user.userId, expectedAuthVersion: 1, transferId: before.task.transferId }), before.task);
  assert.equal((await next.call('tasks.recovery', {})).tasks[0]!.resumable, true);
  assert.equal((await next.call('tasks.usage', { userId: user.userId })).reservedBytes, '17');
  const backups = (await fs.readdir(join(path, '..'))).filter(file => file.includes('.pre-v6-') && file.endsWith('.bak'));
  assert.equal(backups.length, 1); const backup = join(path, '..', backups[0]!); assert.equal((await fs.stat(backup)).mode & 0o777, 0o600);
  const previous = new Sqlite(backup, { readonly: true });
  try { assert.equal(previous.pragma('user_version', { simple: true }), 5); assert.equal(previous.pragma('quick_check', { simple: true }), 'ok'); }
  finally { previous.close(); }
});

test('global registry capacity rejects a new owner before allocating another key', async t => {
  const { path, db, user } = await fixture(t), other = await db.call('users.create', { username: 'bulk-owner', credential: createDummyCredential() });
  const sqlite = new Sqlite(path), pem = publicKey();
  try {
    const insert = sqlite.prepare("INSERT INTO user_keys(id,user_id,public_key,fingerprint,status,created_at_ms,revoked_at_ms) VALUES(?,?,?,?,'ACTIVE',?,NULL)");
    sqlite.transaction(() => { for (let n = 0; n < 4096; n++) insert.run(randomUUID(), other.userId, pem, n.toString(16).padStart(64, '0'), Date.now()); })();
  } finally { sqlite.close(); }
  await assert.rejects(db.call('keys.register', { userId: user.userId, publicKey: publicKey() }), { code: 'KEY_LIMIT' });
  assert.deepEqual(await db.call('keys.list', { userId: user.userId }), []);
});
