import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { after, before, test } from 'node:test';
import { chmod, copyFile, mkdir, mkdtemp, readdir, rm, stat } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import Database from 'better-sqlite3';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { CatalogStore } from '../apps/server/src/db/catalog.js';
import { migrateCatalog } from '../apps/server/src/db/migrations.js';
import type { CatalogActor, CatalogDirectory, PasswordCredential } from '../apps/server/src/db/types.js';
import type { AccessRule, Action } from '../packages/domain/src/access.js';
import { createSuccessMetadata } from '../packages/protocol/src/messages.js';
import { encodeStrictJson } from '../packages/protocol/src/strict-json.js';

let root: string, workerUrl: URL;
const clients = new Set<DatabaseClient>();
const secret = (): PasswordCredential => ({ algorithm: 'scrypt-v1', salt: randomBytes(16), hash: randomBytes(32) });
before(async () => {
  await mkdir('.runtime', { recursive: true, mode: 0o700 });
  root = await mkdtemp(resolve('.runtime/catalog-test-'));
  const worker = join(root, 'database-worker.mjs');
  await build({ entryPoints: ['apps/server/src/db/worker.ts'], outfile: worker, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(worker);
});
after(async () => { await Promise.all([...clients].map(client => client.terminate())); await rm(root, { recursive: true, force: true }); });
function filename(testName: string): string { return join(root, testName, 'metadata.db'); }
function clientFor(testName: string, options: { ordinaryLimit?: number; criticalLimit?: number } = {}): DatabaseClient {
  const client = new DatabaseClient(filename(testName), { workerUrl, ...options }); clients.add(client); return client;
}
async function fixture(testName: string): Promise<{ client: DatabaseClient; actor: CatalogActor; dir: CatalogDirectory }> {
  const client = clientFor(testName);
  const user = await client.call('users.create', { username: 'alice', credential: secret() });
  const dir = await client.call('directories.create', { parentId: null, name: '共享目录' });
  return { client, actor: { userId: user.userId, expectedAuthVersion: 1 }, dir };
}
function allow(actor: CatalogActor, dirId: string, actions: Action[] = ['LIST', 'READ', 'WRITE']): AccessRule {
  return { userId: actor.userId, resourceKind: 'directory', resourceId: dirId, actions, effect: 'ALLOW', inherit: true };
}
function denyFile(actor: CatalogActor, fileId: string): AccessRule {
  return { userId: actor.userId, resourceKind: 'file', resourceId: fileId, actions: ['READ'], effect: 'DENY', inherit: false };
}
function insertFiles(testName: string, actor: CatalogActor, dirId: string, names: string[], status = 'AVAILABLE'): string[] {
  // Test-only fixture: production exposes no general file insertion command.
  const db = new Database(filename(testName));
  try {
    const insert = db.prepare('INSERT INTO files(id,dir_id,name,name_key,object_id,version,size,sha256,owner_id,committed_at_ms,status) VALUES(?,?,?,?,?,?,?,?,?,?,?)');
    return db.transaction(() => names.map(name => {
      const id = randomUUID();
      insert.run(id, dirId, name, name, randomUUID(), '1', '17', 'a'.repeat(64), actor.userId, Date.now(), status);
      return id;
    }))();
  } finally { db.close(); }
}

async function versionOne(testName: string): Promise<{ db: Database.Database; userId: string; credential: PasswordCredential }> {
  await mkdir(join(root, testName), { mode: 0o700 });
  const db = new Database(filename(testName));
  await chmod(filename(testName), 0o600);
  db.pragma('journal_mode=WAL'); db.pragma('wal_autocheckpoint=0');
  db.exec(`CREATE TABLE users (
    id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, algorithm TEXT NOT NULL CHECK(algorithm='scrypt-v1'),
    salt BLOB NOT NULL CHECK(length(salt)=16),password_hash BLOB NOT NULL CHECK(length(password_hash)=32),
    enabled INTEGER NOT NULL CHECK(enabled IN(0,1)),auth_version INTEGER NOT NULL CHECK(auth_version>0),acl_version INTEGER NOT NULL CHECK(acl_version>0),
    quota_bytes INTEGER NOT NULL CHECK(quota_bytes>=0),upload_bps INTEGER NOT NULL CHECK(upload_bps BETWEEN 65536 AND 67108864),download_bps INTEGER NOT NULL CHECK(download_bps BETWEEN 65536 AND 67108864));
    CREATE TABLE audit_events(id INTEGER PRIMARY KEY,occurred_at INTEGER NOT NULL,event TEXT NOT NULL,user_id TEXT,attempt_id TEXT,connection_id TEXT,code TEXT NOT NULL);
    CREATE INDEX audit_events_time ON audit_events(occurred_at); PRAGMA user_version=1;`);
  const userId = randomUUID(), credential = secret();
  db.prepare('INSERT INTO users VALUES(?,?,?,?,?,1,7,4,1024,65536,65536)').run(userId, 'legacy用户', credential.algorithm, credential.salt, credential.hash);
  return { db, userId, credential };
}

test('v1 migration backs up committed WAL data before upgrading and preserves usable accounts', async () => {
  const legacy = await versionOne('migrate');
  assert((await stat(`${filename('migrate')}-wal`)).size > 0);
  const client = clientFor('migrate');
  try {
    assert.equal((await client.call('health', {})).schemaVersion, 8);
    const user = await client.call('auth.lookupPassword', { username: 'legacy用户' });
    assert.equal(user?.userId, legacy.userId); assert.equal(user.authVersion, 7); assert.equal(user.aclVersion, 4);
    assert.deepEqual(Buffer.from(user.credential.hash), Buffer.from(legacy.credential.hash));
    const backups = (await readdir(join(root, 'migrate'))).filter(file => file.endsWith('.bak'));
    assert.equal(backups.length, 1);
    const backupPath = join(root, 'migrate', backups[0]!);
    assert.equal((await stat(backupPath)).mode & 0o777, 0o600);
    const backup = new Database(backupPath, { readonly: true });
    try {
      assert.equal(backup.pragma('user_version', { simple: true }), 1);
      assert.equal(backup.pragma('quick_check', { simple: true }), 'ok');
      assert.equal((backup.prepare('SELECT id FROM users').get() as { id: string }).id, legacy.userId);
      assert.equal(backup.prepare("SELECT 1 FROM sqlite_master WHERE name='directories'").get(), undefined);
    } finally { backup.close(); }
    await mkdir(join(root, 'restore'), { mode: 0o700 });
    await copyFile(backupPath, filename('restore'));
    const restored = clientFor('restore');
    assert.equal((await restored.call('users.get', { userId: legacy.userId }))?.authVersion, 7);
    await restored.close();
  } finally { await client.close(); legacy.db.close(); }
  const restarted = clientFor('migrate'); await restarted.call('health', {}); await restarted.close();
  assert.equal((await readdir(join(root, 'migrate'))).filter(file => file.endsWith('.bak')).length, 1);
});

test('failed backup or migration does not advance schema or alter existing users', async () => {
  const failed = await versionOne('failed-migration');
  failed.db.exec('CREATE TABLE directories(incompatible TEXT)');
  const client = clientFor('failed-migration');
  await assert.rejects(client.call('health', {}), { code: 'DB_UNAVAILABLE' });
  assert.equal(failed.db.pragma('user_version', { simple: true }), 1);
  assert.equal(failed.db.prepare("SELECT 1 FROM sqlite_master WHERE name='files'").get(), undefined);
  assert.equal((failed.db.prepare('SELECT id FROM users').get() as { id: string }).id, failed.userId);
  assert.equal((await readdir(join(root, 'failed-migration'))).filter(file => file.endsWith('.bak')).length, 1);
  failed.db.close();
  const noBackup = await versionOne('failed-backup');
  await assert.rejects(migrateCatalog(noBackup.db, join(root, 'missing-parent/metadata.db'), true), { code: 'DB_BACKUP_FAILED' });
  assert.equal(noBackup.db.pragma('user_version', { simple: true }), 1);
  assert.equal(noBackup.db.prepare("SELECT 1 FROM sqlite_master WHERE name='directories'").get(), undefined);
  noBackup.db.close();
});

test('directory creation canonicalizes NFC, preserves case, and rejects invalid IDs, names and conflicts', async () => {
  const { client, actor, dir } = await fixture('names');
  const canonical = await client.call('directories.create', { parentId: dir.dirId, name: 'e\u0301' });
  assert.equal(canonical.name, 'é');
  await assert.rejects(client.call('directories.create', { parentId: dir.dirId, name: 'é' }), { code: 'DB_CONFLICT' });
  await client.call('directories.create', { parentId: dir.dirId, name: 'É' });
  insertFiles('names', actor, dir.dirId, ['taken']);
  await assert.rejects(client.call('directories.create', { parentId: dir.dirId, name: 'taken' }), { code: 'DB_CONFLICT' });
  for (const bad of ['', '.', '..', '../secret', '/tmp/x', 'a\\b', 'x\0y', 'x\ny', '中'.repeat(86)]) {
    await assert.rejects(client.call('directories.create', { parentId: dir.dirId, name: bad }), { code: 'DB_BAD_REQUEST' });
  }
  for (const id of ['x', randomUUID().toUpperCase(), '00000000-0000-0000-0000-000000000000']) {
    await assert.rejects(client.call('directories.create', { parentId: id, name: 'safe' }), { code: 'DB_BAD_REQUEST' });
  }
  await assert.rejects(client.call('directories.create', { parentId: randomUUID(), name: 'safe' }), { code: 'DB_NOT_FOUND' });
  // Names remain bound data, including strings that resemble SQL.
  const injected = await client.call('directories.create', { parentId: null, name: "x' OR 1=1;--" });
  assert.equal(injected.name, "x' OR 1=1;--");
  // @ts-expect-error Only internal task commits may create files in a later implementation stage.
  await assert.rejects(client.call('files.commit', {}), { code: 'DB_BAD_REQUEST' });
  await client.close();
});

test('directory depth is 32 nodes, file lineage remains valid, and cycles fail closed', async () => {
  const { client, actor, dir } = await fixture('depth');
  let current = dir;
  for (let depth = 2; depth <= 32; depth++) current = await client.call('directories.create', { parentId: current.dirId, name: `level-${depth}` });
  await assert.rejects(client.call('directories.create', { parentId: current.dirId, name: 'too-deep' }), { code: 'DIRECTORY_DEPTH_LIMIT' });
  await client.call('acl.replace', { userId: actor.userId, rules: [allow(actor, dir.dirId)] });
  const [fileId] = insertFiles('depth', actor, current.dirId, ['bottom']);
  const result = await client.call('catalog.authorize', { ...actor, resourceKind: 'file', resourceId: fileId!, action: 'READ' });
  assert.equal(result.resource.ancestorDirectoryIds.length, 32);
  assert.equal(result.resource.ancestorDirectoryIds[0], current.dirId);
  const db = new Database(filename('depth'));
  assert.throws(() => db.prepare('UPDATE directories SET parent_id=? WHERE id=?').run(current.dirId, dir.dirId));
  db.exec('DROP TRIGGER directory_tree_immutable');
  db.prepare('UPDATE directories SET parent_id=? WHERE id=?').run(current.dirId, dir.dirId);
  await assert.rejects(client.call('catalog.list', { ...actor, dirId: dir.dirId }), { code: 'DB_CORRUPT' });
  db.close(); await client.close();
});

test('roots hide unauthorized ancestors and LIST honors inherited grants, denies, and AVAILABLE status', async () => {
  const { client, actor, dir } = await fixture('visibility');
  const child = await client.call('directories.create', { parentId: dir.dirId, name: 'allowed' });
  const readable = await client.call('directories.create', { parentId: child.dirId, name: 'visible-child' });
  const hidden = await client.call('directories.create', { parentId: child.dirId, name: 'hidden-child' });
  const [visibleFile, hiddenFile] = insertFiles('visibility', actor, child.dirId, ['visible.txt', 'secret.txt']);
  const [unavailable] = insertFiles('visibility', actor, child.dirId, ['incomplete.txt'], 'UNAVAILABLE');
  await client.call('acl.replace', { userId: actor.userId, rules: [allow(actor, child.dirId, ['LIST', 'READ']), denyFile(actor, hiddenFile!),
    { ...allow(actor, hidden.dirId, ['LIST', 'READ']), effect: 'DENY' }] });
  const roots = await client.call('catalog.roots', actor);
  assert.deepEqual(roots, { aclVersion: 2, roots: [{ dirId: child.dirId, name: 'allowed' }] });
  assert(!JSON.stringify(roots).includes(dir.dirId));
  const page = await client.call('catalog.list', { ...actor, dirId: child.dirId });
  assert.deepEqual(page.actions, ['LIST', 'READ']); assert.equal(page.entries.length, 2);
  assert.deepEqual(page.entries.map(entry => entry.kind === 'directory' ? entry.dirId : entry.file.fileId), [readable.dirId, visibleFile]);
  for (const resourceId of [hiddenFile!, unavailable!, randomUUID()]) {
    await assert.rejects(client.call('catalog.authorize', { ...actor, resourceKind: 'file', resourceId, action: 'READ' }), { code: 'RESOURCE_NOT_FOUND' });
  }
  for (const dirId of [dir.dirId, hidden.dirId, randomUUID()]) {
    await assert.rejects(client.call('catalog.list', { ...actor, dirId }), { code: 'RESOURCE_NOT_FOUND' });
  }
  const authorized = await client.call('catalog.authorize', { ...actor, resourceKind: 'directory', resourceId: readable.dirId, action: 'READ' });
  assert.deepEqual(authorized.resource.ancestorDirectoryIds, [child.dirId, dir.dirId]);
  await assert.rejects(client.call('catalog.authorize', { ...actor, resourceKind: 'directory', resourceId: child.dirId, action: 'WRITE' }), { code: 'RESOURCE_NOT_FOUND' });
  await client.close();
});

test('ACL replacement and version/audit are atomic, bounded, and reject invalid file grants', async () => {
  const { client, actor, dir } = await fixture('acl-atomic');
  const rule = allow(actor, dir.dirId);
  const changed = await client.call('acl.replace', { userId: actor.userId, rules: [rule], expectedAclVersion: 1 });
  assert.equal(changed.aclVersion, 2);
  await assert.rejects(client.call('acl.replace', { userId: actor.userId, rules: [], expectedAclVersion: 1 }), { code: 'ACL_VERSION_CONFLICT' });
  await assert.rejects(client.call('acl.replace', { userId: actor.userId, rules: [rule, rule] }), { code: 'DB_CONFLICT' });
  await assert.rejects(client.call('acl.replace', { userId: actor.userId, rules: [{ ...rule, resourceKind: 'file' }] }), { code: 'DB_BAD_REQUEST' });
  await assert.rejects(client.call('acl.replace', { userId: actor.userId, rules: [{ ...rule, userId: randomUUID() }] }), { code: 'DB_BAD_REQUEST' });
  await assert.rejects(client.call('acl.replace', { userId: actor.userId, rules: [{ ...rule, resourceId: randomUUID() }] }), { code: 'DB_NOT_FOUND' });
  const db = new Database(filename('acl-atomic'));
  db.exec("CREATE TRIGGER fail_catalog_audit BEFORE INSERT ON audit_events WHEN NEW.event='ACL_REPLACED' BEGIN SELECT RAISE(ABORT,'injected failure'); END");
  await assert.rejects(client.call('acl.replace', { userId: actor.userId, rules: [] }), { code: 'AUDIT_WRITE_FAILED' });
  assert.equal((await client.call('users.get', { userId: actor.userId }))?.aclVersion, 2);
  assert.equal((await client.call('catalog.roots', actor)).roots.length, 1);
  db.exec('DROP TRIGGER fail_catalog_audit'); db.close();
  await client.call('acl.replace', { userId: actor.userId, rules: [] });
  assert.deepEqual((await client.call('catalog.roots', actor)).roots, []);
  await client.close();
});

test('roots cap rejects whole ACL changes and directory creation that would introduce root 21', async () => {
  const { client, actor, dir } = await fixture('root-cap');
  for (let i = 0; i < 20; i++) await client.call('directories.create', { parentId: dir.dirId, name: `root-${i}` });
  const rules: AccessRule[] = [allow(actor, dir.dirId), { ...allow(actor, dir.dirId, ['LIST']), effect: 'DENY', inherit: false }];
  await client.call('acl.replace', { userId: actor.userId, rules });
  assert.equal((await client.call('catalog.roots', actor)).roots.length, 20);
  await assert.rejects(client.call('directories.create', { parentId: dir.dirId, name: 'root-21' }), { code: 'ROOT_LIMIT' });
  await client.call('acl.replace', { userId: actor.userId, rules: [] });
  await client.call('directories.create', { parentId: dir.dirId, name: 'root-21' });
  await assert.rejects(client.call('acl.replace', { userId: actor.userId, rules }), { code: 'ROOT_LIMIT' });
  assert.deepEqual((await client.call('catalog.roots', actor)).roots, []);
  await client.close();
});

test('keyset pagination returns every visible entry once and remains stable across new earlier entries', async () => {
  const { client, actor, dir } = await fixture('pagination');
  await client.call('acl.replace', { userId: actor.userId, rules: [allow(actor, dir.dirId)] });
  const ids = insertFiles('pagination', actor, dir.dirId, Array.from({ length: 45 }, (_, i) => `file-${String(i).padStart(3, '0')}`));
  let page = await client.call('catalog.list', { ...actor, dirId: dir.dirId, limit: 7 });
  assert.equal(page.entries.length, 7); assert(page.nextCursor);
  insertFiles('pagination', actor, dir.dirId, ['aaa-before-cursor']);
  const seen = page.entries.map(entry => entry.kind === 'file' ? entry.file.fileId : entry.dirId);
  while (page.nextCursor) {
    page = await client.call('catalog.list', { ...actor, dirId: dir.dirId, cursor: page.nextCursor, limit: 7 });
    assert(page.entries.length <= 7);
    seen.push(...page.entries.map(entry => entry.kind === 'file' ? entry.file.fileId : entry.dirId));
  }
  assert.deepEqual(seen, ids); assert.equal(new Set(seen).size, 45);
  await client.close();
});

test('directory-first pagination crosses into files without duplicates and survives catalog restart', async () => {
  const { client, actor, dir } = await fixture('mixed-pages');
  const expected: string[] = [];
  for (const name of ['z-dir', 'a-dir', 'b-dir', 'c-dir']) {
    const created = await client.call('directories.create', { parentId: dir.dirId, name });
    expected.push(created.name);
  }
  expected.sort(); expected.push('a-file', 'b-file', 'c-file');
  insertFiles('mixed-pages', actor, dir.dirId, ['c-file', 'b-file', 'a-file']);
  await client.call('acl.replace', { userId: actor.userId, rules: [allow(actor, dir.dirId)] });
  await client.close();
  const restarted = clientFor('mixed-pages');
  assert.deepEqual((await restarted.call('catalog.roots', actor)).roots, [{ dirId: dir.dirId, name: dir.name }]);
  const names: string[] = [];
  let cursor: string | undefined;
  do {
    const page = await restarted.call('catalog.list', { ...actor, dirId: dir.dirId, limit: 3, ...(cursor ? { cursor } : {}) });
    names.push(...page.entries.map(entry => entry.kind === 'directory' ? entry.name : entry.file.name));
    cursor = page.nextCursor ?? undefined;
  } while (cursor);
  assert.deepEqual(names, expected);
  await restarted.close();
});

test('opaque cursor rejects tampering, cross-user/directory reuse, ACL change, stale sessions, expiry and restart', async () => {
  const { client, actor, dir } = await fixture('cursor');
  const otherDir = await client.call('directories.create', { parentId: null, name: 'second' });
  const other = await client.call('users.create', { username: 'bob', credential: secret() });
  const otherActor = { userId: other.userId, expectedAuthVersion: 1 };
  const rules = [allow(actor, dir.dirId), allow(actor, otherDir.dirId)];
  await client.call('acl.replace', { userId: actor.userId, rules });
  await client.call('acl.replace', { userId: other.userId, rules: [allow(otherActor, dir.dirId)] });
  insertFiles('cursor', actor, dir.dirId, ['a', 'b']);
  const first = await client.call('catalog.list', { ...actor, dirId: dir.dirId, limit: 1 });
  const cursor = first.nextCursor!; assert(cursor);
  assert(!Buffer.from(cursor, 'base64url').toString('utf8').includes(actor.userId));
  const mutated = (cursor[0] === 'A' ? 'B' : 'A') + cursor.slice(1);
  for (const bad of ['!', 'a'.repeat(2049), mutated, `${cursor}=`]) {
    await assert.rejects(client.call('catalog.list', { ...actor, dirId: dir.dirId, cursor: bad }), { code: 'CURSOR_INVALID' });
  }
  await assert.rejects(client.call('catalog.list', { ...otherActor, dirId: dir.dirId, cursor }), { code: 'CURSOR_INVALID' });
  await assert.rejects(client.call('catalog.list', { ...actor, dirId: otherDir.dirId, cursor }), { code: 'CURSOR_INVALID' });
  await client.call('acl.replace', { userId: actor.userId, rules });
  await assert.rejects(client.call('catalog.list', { ...actor, dirId: dir.dirId, cursor }), { code: 'CURSOR_EXPIRED' });
  await assert.rejects(client.call('catalog.roots', { ...actor, expectedAuthVersion: 2 }), { code: 'AUTH_REQUIRED' });
  await client.call('users.setEnabled', { userId: other.userId, enabled: false });
  await assert.rejects(client.call('catalog.roots', otherActor), { code: 'AUTH_REQUIRED' });
  const renewed = await client.call('catalog.list', { ...actor, dirId: dir.dirId, limit: 1 });
  await client.close();
  const restarted = clientFor('cursor');
  await assert.rejects(restarted.call('catalog.list', { ...actor, dirId: dir.dirId, cursor: renewed.nextCursor! }), { code: 'CURSOR_INVALID' });
  await restarted.close();
  const db = new Database(filename('cursor'));
  const catalog = new CatalogStore(db, () => undefined);
  const local = catalog.list({ ...actor, dirId: dir.dirId, limit: 1 });
  const originalNow = Date.now;
  try {
    const future = originalNow() + 6 * 60_000; Date.now = () => future;
    assert.throws(() => catalog.list({ ...actor, dirId: dir.dirId, cursor: local.nextCursor }), { code: 'CURSOR_EXPIRED' });
  } finally { Date.now = originalNow; db.close(); }
});

test('bounded sparse scans advance through filtered rows without disclosing them in entries or cursor', async () => {
  const { client, actor, dir } = await fixture('sparse');
  const ids = insertFiles('sparse', actor, dir.dirId, Array.from({ length: 221 }, (_, i) => `private-name-${String(i).padStart(3, '0')}`));
  await client.call('acl.replace', { userId: actor.userId, rules: [allow(actor, dir.dirId), ...ids.slice(0, 220).map(id => denyFile(actor, id))] });
  const first = await client.call('catalog.list', { ...actor, dirId: dir.dirId });
  assert.deepEqual(first.entries, []); assert(first.nextCursor);
  assert(!Buffer.from(first.nextCursor, 'base64url').toString('utf8').includes('private-name'));
  const next = await client.call('catalog.list', { ...actor, dirId: dir.dirId, cursor: first.nextCursor });
  assert.equal(next.entries.length, 1); assert.equal(next.nextCursor, null);
  assert.equal(next.entries[0]?.kind, 'file');
  if (next.entries[0]?.kind === 'file') assert.equal(next.entries[0].file.fileId, ids[220]);
  await client.close();
});

test('LIST budgets the full JSON envelope and cursor, even for maximally escaped names', async () => {
  const { client, actor, dir } = await fixture('budget');
  const ids = insertFiles('budget', actor, dir.dirId, Array.from({ length: 35 }, (_, i) => '"'.repeat(252) + String(i).padStart(3, '0')));
  await client.call('acl.replace', { userId: actor.userId, rules: [allow(actor, dir.dirId)] });
  let cursor: string | undefined, count = 0, reduced = false;
  do {
    const page = await client.call('catalog.list', { ...actor, dirId: dir.dirId, ...(cursor ? { cursor } : {}) });
    const wire = { ...createSuccessMetadata('"'.repeat(512)), dirId: page.dirId, actions: page.actions, entries: page.entries, nextCursor: page.nextCursor };
    assert(encodeStrictJson(wire).byteLength <= 16 * 1024); assert(page.entries.length <= 20);
    if (page.nextCursor && page.entries.length < 20) reduced = true;
    count += page.entries.length; cursor = page.nextCursor ?? undefined;
  } while (cursor);
  assert.equal(count, ids.length); assert(reduced);
  // @ts-expect-error Runtime input boundary must reject invalid optional limits.
  await assert.rejects(client.call('catalog.list', { ...actor, dirId: dir.dirId, limit: null }), { code: 'DB_BAD_REQUEST' });
  await assert.rejects(client.call('catalog.list', { ...actor, dirId: dir.dirId, limit: 21 }), { code: 'DB_BAD_REQUEST' });
  await client.close();
});

test('ACL updates use a reserved queue slot when ordinary catalog admission is exhausted', async () => {
  const client = clientFor('acl-reserve', { ordinaryLimit: 1, criticalLimit: 1 });
  const ordinary = client.call('health', {});
  await assert.rejects(client.call('health', {}), { code: 'DB_QUEUE_FULL' });
  await assert.rejects(client.call('acl.replace', { userId: randomUUID(), rules: [] }), { code: 'DB_NOT_FOUND' });
  await ordinary; await client.close();
});
