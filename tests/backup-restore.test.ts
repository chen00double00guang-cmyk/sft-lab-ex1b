import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { connect, createServer } from 'node:net';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { after, before, test, type TestContext } from 'node:test';
import { build } from 'esbuild';
import Sqlite from 'better-sqlite3';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { SecurityReceipts, type SecurityChange } from '../apps/server/src/admin/receipts.js';
import { SnapshotRepository } from '../apps/server/src/backup/repository.js';
import { readRestoreState } from '../apps/server/src/backup/restore-state.js';
import { metadataStateDigest } from '../apps/server/src/backup/replay.js';
import type { ServerConfig } from '../packages/config/src/config.js';
import type { AccessRule } from '../packages/domain/src/access.js';
import { PasswordService } from '../packages/security/src/password.js';
import { ServerFiles, writeAll } from '../packages/storage/src/server-files.js';
import { callAdmin } from '../apps/server/src/admin/client.js';
import { createTlsFixture } from './helpers/tls-fixture.js';

const hash = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex');
let root: string, dbWorker: URL, snapshotWorker: URL, closeWorker: URL, replaceWorker: URL, activationCloseWorker: URL, crashPath: string;
before(async () => {
  root = await fs.mkdtemp(resolve('.runtime/restore-foundation-'));
  await build({ entryPoints: { database: 'apps/server/src/db/worker.ts', snapshot: 'apps/server/src/backup/worker.ts',
    close: 'tests/helpers/restore-close-worker.ts', replace: 'tests/helpers/restore-replace-worker.ts', activationClose: 'tests/helpers/activation-close-worker.ts', crash: 'tests/helpers/crash-restore.ts' }, outdir: root,
    outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  dbWorker = pathToFileURL(join(root, 'database.mjs')); snapshotWorker = pathToFileURL(join(root, 'snapshot.mjs'));
  closeWorker = pathToFileURL(join(root, 'close.mjs')); replaceWorker = pathToFileURL(join(root, 'replace.mjs')); crashPath = join(root, 'crash.mjs');
  activationCloseWorker = pathToFileURL(join(root, 'activationClose.mjs'));
  await build({ entryPoints: { main: 'apps/server/src/main.ts', 'database-worker': 'apps/server/src/db/worker.ts',
    'hash-worker': 'packages/storage/src/hash-worker.ts', 'snapshot-worker': 'apps/server/src/backup/worker.ts' }, outdir: join(root, 'service'),
    bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
});
after(() => fs.rm(root, { recursive: true, force: true }));
async function fixture(t: TestContext) {
  const directory = await fs.mkdtemp(join(root, 'case-')), dataDir = join(directory, 'source'), databasePath = join(dataDir, 'metadata/metadata.db');
  const files = await ServerFiles.open(dataDir), db = new DatabaseClient(databasePath, { workerUrl: dbWorker });
  const passwords = new PasswordService(), password = Buffer.from('restore-fixture-old-password'), credential = await passwords.hash(password);
  t.after(async () => { try { await db.close(); files.assertCloseSafe(); } finally { passwords.close(); password.fill(0); } });
  const users = [];
  for (const name of ['normal', 'disabled', 'password', 'key', 'tightened', 'unproven', 'missing', 'initially-disabled'])
    users.push(await db.call('users.create', { username: name, credential }));
  const dir = await db.call('directories.create', { parentId: null, name: '恢复核对' });
  const rules = (userId: string, actions: AccessRule['actions'] = ['LIST', 'READ', 'WRITE'], resourceId = dir.dirId): AccessRule[] =>
    [{ userId, resourceKind: 'directory', resourceId, actions, effect: 'ALLOW', inherit: true }];
  for (const user of users) await db.call('acl.replace', { userId: user.userId, rules: rules(user.userId) });
  await db.call('users.setEnabled', { userId: users[7]!.userId, enabled: false });
  const key = await db.call('keys.register', { userId: users[3]!.userId, publicKey: generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }).toString() });
  const securityDir = join(directory, 'security'), receipts = await SecurityReceipts.forData(dataDir, securityDir), checkpoint = receipts.checkpoint(); await receipts.close();
  const writer = new Sqlite(databasePath); t.after(() => writer.close());
  const content = Buffer.alloc(131117, 0x53), objectId = randomUUID(), objectRelative = `objects/${objectId.slice(0, 2)}/${objectId}`, fileId = randomUUID();
  await fs.mkdir(join(dataDir, 'objects', objectId.slice(0, 2)), { mode: 0o700 }); await fs.writeFile(join(dataDir, objectRelative), content, { mode: 0o600 });
  writer.prepare('INSERT INTO files VALUES(?,?,?,?,?,?,?,?,?,?,?)').run(fileId, dir.dirId, 'restored.bin', 'restored.bin', objectId, '1', String(content.length), hash(content), users[0]!.userId, Date.now(), 'AVAILABLE');
  const actor = { userId: users[0]!.userId, expectedAuthVersion: users[0]!.authVersion, connectionId: randomUUID() }, prefix = Buffer.alloc(65536, 0x70);
  const task = (await db.call('tasks.beginUpload', { ...actor, clientOperationId: randomUUID(), dirId: dir.dirId, name: 'prefix.bin',
    size: '131072', sha256: hash(Buffer.concat([prefix, prefix])), resumable: true })).task;
  const staging = await files.createStaging(task.transferId); try { await writeAll(staging, Buffer.concat([prefix, Buffer.alloc(4096)]), 0); await staging.sync(); } finally { await files.closeOwned(staging); }
  const ready = await db.call('tasks.ready', { ...actor, transferId: task.transferId }), lease = { ...actor, transferId: task.transferId, leaseEpoch: ready.lease.leaseEpoch };
  await db.call('tasks.start', lease); await db.call('tasks.checkpoint', { ...lease, durableOffset: String(prefix.length), durablePrefixSha256: hash(prefix) });
  await db.call('tasks.pauseBegin', lease); await db.call('tasks.suspend', { ...lease, state: 'PAUSED' });
  const repositoryRoot = join(directory, 'backups'), config: ServerConfig = { schemaVersion: 1, host: '127.0.0.1', port: 7443,
    dataDir, securityStateDir: securityDir, backupDir: repositoryRoot, certFile: join(directory, 'old-cert.pem'), keyFile: join(directory, 'old-key.pem') };
  await fs.writeFile(config.certFile, 'old cert stays outside snapshots', { mode: 0o600 }); await fs.writeFile(config.keyFile, 'old key stays outside snapshots', { mode: 0o600 });
  const targetConfig: ServerConfig = { ...config, dataDir: join(directory, 'restored'), certFile: join(directory, 'current-cert.pem'), keyFile: join(directory, 'current-key.pem') };
  await fs.writeFile(targetConfig.certFile, 'current external cert', { mode: 0o600 }); await fs.writeFile(targetConfig.keyFile, 'current external key', { mode: 0o600 });
  const repository = new SnapshotRepository(repositoryRoot, { workerUrl: snapshotWorker }); t.after(() => repository.close());
  return { directory, dataDir, databasePath, db, writer, passwords, password, credential, users, dir, rules, key, securityDir, checkpoint,
    content, objectRelative, prefix, task, config, targetConfig, repositoryRoot, repository, create: () => repository.create(dataDir, config, checkpoint) };
}
type Fixture = Awaited<ReturnType<typeof fixture>>;
async function safety(f: Fixture, changes: { change: SecurityChange; apply?: () => Promise<unknown>; pending?: boolean }[]) {
  const ledger = await SecurityReceipts.open(f.securityDir, { create: false });
  try { for (const item of changes) { const id = await ledger.begin(item.change); await item.apply?.(); if (!item.pending) await ledger.complete(id); } return ledger.checkpoint(); }
  finally { await ledger.close(); }
}
async function directoryHashes(path: string) {
  const result: Record<string, string> = {}; for (const name of (await fs.readdir(path)).sort()) { if (name !== 'owner.lock' && name !== 'owner.mutex') result[name] = hash(await fs.readFile(join(path, name))); } return result;
}

test('offline restore replays current safety facts, burns old reset credentials, pins denials and copies independent objects and exact upload prefixes', async t => {
  const f = await fixture(t), snapshot = await f.create(), id = (n: number) => f.users[n]!.userId;
  const laterDir = await f.db.call('directories.create', { parentId: null, name: '快照后目录' });
  const replacement = await f.passwords.hash(Buffer.from('restore-fixture-new-password'));
  const cp = await safety(f, [
    { change: { kind: 'USER_DISABLED', userId: id(1) }, apply: () => f.db.call('users.setEnabled', { userId: id(1), enabled: false }) },
    { change: { kind: 'USER_ENABLED', userId: id(1) }, apply: () => f.db.call('users.setEnabled', { userId: id(1), enabled: true }) },
    { change: { kind: 'PASSWORD_RESET', userId: id(2) }, apply: () => f.db.call('users.setPassword', { userId: id(2), credential: replacement }) },
    { change: { kind: 'USER_ENABLED', userId: id(2) } },
    { change: { kind: 'KEY_REVOKED', userId: id(3), keyId: f.key.keyId }, apply: () => f.db.call('keys.revoke', { userId: id(3), keyId: f.key.keyId }) },
    ...[4, 5].map(n => ({ change: { kind: 'ACL_REPLACED' as const, userId: id(n), rules: f.rules(id(n), ['LIST', 'READ']) },
      apply: () => f.db.call('acl.replace', { userId: id(n), rules: f.rules(id(n), ['LIST', 'READ']) }) })),
    { change: { kind: 'ACL_REPLACED', userId: id(5), rules: f.rules(id(5)) }, apply: () => f.db.call('acl.replace', { userId: id(5), rules: f.rules(id(5)) }) },
    { change: { kind: 'USER_ENABLED', userId: id(5) } },
    { change: { kind: 'ACL_REPLACED', userId: id(6), rules: f.rules(id(6), ['LIST'], laterDir.dirId) },
      apply: () => f.db.call('acl.replace', { userId: id(6), rules: f.rules(id(6), ['LIST'], laterDir.dirId) }) },
    { change: { kind: 'USER_ENABLED', userId: id(7) }, apply: () => f.db.call('users.setEnabled', { userId: id(7), enabled: true }) },
  ]);
  const ledgerBefore = await directoryHashes(f.securityDir), snapshotBefore = await fs.readFile(join(f.repositoryRoot, snapshot.snapshot.snapshotId, 'manifest.jsonl'));
  let ticks = 0; const timer = setInterval(() => ticks++, 2);
  const restored = await f.repository.restore(snapshot.snapshot.snapshotId, f.targetConfig).finally(() => clearInterval(timer));
  assert(ticks > 0); assert.equal(restored.maintenanceRequired, true); assert.deepEqual(restored.securityCheckpoint, cp);
  assert.deepEqual(restored.changes, { intents: 11, disabledUsers: 4, passwordsDestroyed: 1, revokedKeys: 1, aclReplacements: 2, pendingIntents: 0 });
  const state = readRestoreState(f.targetConfig); assert(state); assert.equal(state.header.securityCheckpoint.sequence, 22);
  const path = join(f.targetConfig.dataDir, 'metadata/metadata.db'), db = new Sqlite(path, { readonly: true });
  try {
    const rows = db.prepare('SELECT id,enabled,salt,password_hash FROM users ORDER BY username').all() as { id: string; enabled: number; salt: Buffer; password_hash: Buffer }[];
    for (const n of [1, 2, 5, 6, 7]) assert.equal(rows.find(row => row.id === id(n))!.enabled, 0);
    for (const n of [0, 3, 4]) assert.equal(rows.find(row => row.id === id(n))!.enabled, 1);
    const burned = rows.find(row => row.id === id(2))!; assert.notDeepEqual(burned.password_hash, f.credential.hash);
    assert.equal(await f.passwords.verify(f.password, { algorithm: 'scrypt-v1', salt: burned.salt, hash: burned.password_hash }), false);
    assert.equal(await f.passwords.verify(f.password, { algorithm: 'scrypt-v1', salt: rows.find(row => row.id === id(0))!.salt, hash: rows.find(row => row.id === id(0))!.password_hash }), true);
    assert.equal((db.prepare('SELECT status FROM user_keys WHERE id=?').get(f.key.keyId) as { status: string }).status, 'REVOKED');
    assert.equal((db.prepare('SELECT actions FROM acl_rules WHERE user_id=?').get(id(4)) as { actions: string }).actions, '["LIST","READ"]');
    assert.equal(db.prepare('SELECT user_id FROM acl_rules WHERE user_id IN (?,?)').all(id(5), id(6)).length, 0);
    assert.equal(db.pragma('quick_check', { simple: true }), 'ok'); assert.equal((db.pragma('foreign_key_check') as unknown[]).length, 0);
    assert.equal(metadataStateDigest(db), state.header.metadataStateSha256);
    assert.equal((db.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event='RESTORE_SECURITY_REPLAY'").get() as { n: number }).n, 1);
  } finally { db.close(); }
  const object = join(f.targetConfig.dataDir, f.objectRelative); assert.equal(hash(await fs.readFile(object)), hash(f.content));
  assert.notEqual((await fs.stat(object)).ino, (await fs.stat(join(f.repositoryRoot, snapshot.snapshot.snapshotId, 'data', f.objectRelative))).ino);
  assert.deepEqual(await fs.readFile(join(f.targetConfig.dataDir, 'staging', `${f.task.transferId}.part`)), f.prefix);
  for (const entry of state.entries) { const p = join(f.targetConfig.dataDir, entry.path), bytes = await fs.readFile(p); assert.equal(bytes.length, entry.bytes); assert.equal(hash(bytes), entry.sha256); assert.equal((await fs.stat(p)).mode & 0o7777, 0o600); }
  assert.equal((await fs.stat(f.targetConfig.dataDir)).mode & 0o7777, 0o700);
  await assert.rejects(fs.stat(join(f.targetConfig.dataDir, 'config')), { code: 'ENOENT' });
  assert.equal(await fs.readFile(f.targetConfig.keyFile, 'utf8'), 'current external key');
  assert.deepEqual(await directoryHashes(f.securityDir), ledgerBefore); assert.deepEqual(await fs.readFile(join(f.repositoryRoot, snapshot.snapshot.snapshotId, 'manifest.jsonl')), snapshotBefore);
  assert.throws(() => readRestoreState({ ...f.targetConfig, certFile: f.config.certFile }), { code: 'RESTORE_CONFIG_MISMATCH' });
  t.diagnostic(`OFFLINE_RESTORE_EVIDENCE ${JSON.stringify({ scenario: 'safety-replay', intents: 11, ledgerSequence: 22, disabledUsers: 4,
    oldPasswordDerivationDestroyed: true, enablesCannotUndoDenial: true, initiallyDisabledPreserved: true, revokedKeys: 1, aclTightenings: 2,
    unprovenOrMissingAclDisabled: 2, objects: 1, durablePrefixBytes: f.prefix.length, independentHashesAndInodes: true,
    currentExternalIdentityRetained: true, independentLedgerUnchanged: true, maintenanceHold: true, durationMs: restored.durationMs, bytes: restored.bytes, eventLoopTicks: ticks })}`);
});

test('existing directories, files, links and overlapping business/security/repository paths are never replaced', async t => {
  const f = await fixture(t), snapshot = await f.create(), existing = join(f.directory, 'existing'), leaf = join(f.directory, 'existing-file'), link = join(f.directory, 'existing-link');
  await fs.mkdir(existing, { mode: 0o700 }); await fs.writeFile(join(existing, 'sentinel'), 'preserve existing directory', { mode: 0o600 });
  await fs.writeFile(leaf, 'preserve existing file', { mode: 0o600 }); await fs.symlink(existing, link);
  for (const dataDir of [existing, leaf, link]) await assert.rejects(f.repository.restore(snapshot.snapshot.snapshotId, { ...f.targetConfig, dataDir }), { code: 'RESTORE_TARGET_EXISTS' });
  for (const dataDir of [f.dataDir, join(f.dataDir, 'nested'), f.securityDir, join(f.securityDir, 'nested'), f.repositoryRoot, join(f.repositoryRoot, 'nested')])
    await assert.rejects(f.repository.restore(snapshot.snapshot.snapshotId, { ...f.targetConfig, dataDir }), { code: 'BACKUP_UNSAFE_PATH' });
  await assert.rejects(f.repository.restore(snapshot.snapshot.snapshotId, { ...f.targetConfig, keyFile: join(f.targetConfig.dataDir, 'old.key') }), { code: 'BACKUP_UNSAFE_PATH' });
  assert.equal(await fs.readFile(join(existing, 'sentinel'), 'utf8'), 'preserve existing directory'); assert.equal(await fs.readFile(leaf, 'utf8'), 'preserve existing file'); assert((await fs.lstat(link)).isSymbolicLink());
  await assert.rejects(fs.stat(f.targetConfig.dataDir), { code: 'ENOENT' }); await f.repository.verify(snapshot.snapshot.snapshotId);
  t.diagnostic('OFFLINE_RESTORE_EVIDENCE {"scenario":"new-directory-only","existingDirectoryFileAndSymlinkPreserved":true,"overlapRefused":true,"identityInsideTargetRefused":true,"noTargetCreated":true}');
});

test('a missing, wrong, busy or unanchored current ledger is refused before any target is created', async t => {
  const f = await fixture(t), snapshot = await f.create();
  await assert.rejects(f.repository.restore(snapshot.snapshot.snapshotId, { ...f.targetConfig, securityStateDir: join(f.directory, 'missing-ledger') }));
  const wrong = join(f.directory, 'wrong-ledger'), other = await SecurityReceipts.open(wrong); await other.close();
  await assert.rejects(f.repository.restore(snapshot.snapshot.snapshotId, { ...f.targetConfig, securityStateDir: wrong }), { code: 'RECEIPT_CHECKPOINT_MISMATCH' });
  const live = await SecurityReceipts.open(f.securityDir, { create: false });
  try { await assert.rejects(f.repository.restore(snapshot.snapshot.snapshotId, f.targetConfig), { code: 'RECEIPT_IN_USE' }); } finally { await live.close(); }
  const head = await fs.readFile(join(f.securityDir, 'head.json'));
  await safety(f, [{ change: { kind: 'USER_DISABLED', userId: f.users[1]!.userId } }]);
  await fs.writeFile(join(f.securityDir, 'head.json'), head);
  await assert.rejects(f.repository.restore(snapshot.snapshot.snapshotId, f.targetConfig), { code: 'RESTORE_LEDGER_UNANCHORED' });
  await assert.rejects(fs.stat(f.targetConfig.dataDir), { code: 'ENOENT' });
  t.diagnostic('OFFLINE_RESTORE_EVIDENCE {"scenario":"current-ledger-required","missingWrongBusyAndUnanchoredRefused":true,"noTargetCreated":true,"noEmptyLedgerSubstitution":true}');
});

test('an anchored unfinished security intent is replayed conservatively and still prevents activation', async t => {
  const f = await fixture(t), snapshot = await f.create();
  await safety(f, [{ change: { kind: 'PASSWORD_RESET', userId: f.users[2]!.userId }, pending: true }]);
  const result = await f.repository.restore(snapshot.snapshot.snapshotId, f.targetConfig); assert.equal(result.changes.pendingIntents, 1);
  assert.equal(result.changes.passwordsDestroyed, 1); assert.equal(result.changes.disabledUsers, 1); assert.equal(result.maintenanceRequired, true);
  const db = new Sqlite(join(f.targetConfig.dataDir, 'metadata/metadata.db'), { readonly: true });
  try { const row = db.prepare('SELECT enabled,password_hash FROM users WHERE id=?').get(f.users[2]!.userId) as { enabled: number; password_hash: Buffer };
    assert.equal(row.enabled, 0); assert.notDeepEqual(row.password_hash, f.credential.hash); }
  finally { db.close(); }
  const ledger = await SecurityReceipts.open(f.securityDir, { create: false });
  try { assert.equal(ledger.stats().maintenanceRequired, true); assert.equal(ledger.stats().pendingIntents, 1); } finally { await ledger.close(); }
  t.diagnostic('OFFLINE_RESTORE_EVIDENCE {"scenario":"pending-intent","oldCredentialBurned":true,"subjectDisabled":true,"pendingFactPreserved":true,"maintenanceRequired":true}');
});

test('changed payload, partial completion, duplicate paths, extra leaves and extra links are rejected before target creation', async t => {
  const f = await fixture(t), snapshot = await f.create(), directory = join(f.repositoryRoot, snapshot.snapshot.snapshotId), object = join(directory, 'data', f.objectRelative);
  await fs.writeFile(object, Buffer.alloc(f.content.length, 0x22)); await assert.rejects(f.repository.restore(snapshot.snapshot.snapshotId, f.targetConfig), { code: 'BACKUP_INVALID_SNAPSHOT' });
  await fs.writeFile(object, f.content);
  const complete = await fs.readFile(join(directory, 'COMPLETE.json')); await fs.unlink(join(directory, 'COMPLETE.json'));
  await assert.rejects(f.repository.restore(snapshot.snapshot.snapshotId, f.targetConfig)); await fs.writeFile(join(directory, 'COMPLETE.json'), complete, { mode: 0o600 });
  const extra = join(directory, 'unrecognized'); await fs.writeFile(extra, 'preserve unknown leaf', { mode: 0o600 });
  await assert.rejects(f.repository.restore(snapshot.snapshot.snapshotId, f.targetConfig), { code: 'BACKUP_INVALID_SNAPSHOT' }); assert.equal(await fs.readFile(extra, 'utf8'), 'preserve unknown leaf'); await fs.unlink(extra);
  const alias = join(f.directory, 'extra-link'); await fs.link(object, alias); await assert.rejects(f.repository.restore(snapshot.snapshot.snapshotId, f.targetConfig), { code: 'BACKUP_UNSAFE_PATH' }); await fs.unlink(alias);
  const original = await fs.readFile(join(directory, 'manifest.jsonl')), lines = original.toString('utf8').trimEnd().split('\n'); lines.push(lines[1]!);
  const duplicate = Buffer.from(lines.join('\n') + '\n'); await fs.writeFile(join(directory, 'manifest.jsonl'), duplicate);
  await fs.writeFile(join(directory, 'COMPLETE.json'), JSON.stringify({ version: 1, snapshotId: snapshot.snapshot.snapshotId, manifestSha256: hash(duplicate) }) + '\n');
  await assert.rejects(f.repository.restore(snapshot.snapshot.snapshotId, f.targetConfig), { code: 'BACKUP_INVALID_SNAPSHOT' });
  await fs.writeFile(join(directory, 'manifest.jsonl'), original); await fs.writeFile(join(directory, 'COMPLETE.json'), complete);
  await assert.rejects(fs.stat(f.targetConfig.dataDir), { code: 'ENOENT' }); await f.repository.verify(snapshot.snapshot.snapshotId);
  t.diagnostic('OFFLINE_RESTORE_EVIDENCE {"scenario":"snapshot-refusals","badHashPartialDuplicateExtraLeafAndLinkRefused":true,"noTargetCreated":true,"unknownLeafPreserved":true}');
});

test('critical replay audit failure rolls back security changes and leaves the restored payload held and incomplete', async t => {
  const f = await fixture(t);
  f.writer.exec("CREATE TRIGGER fail_restore_audit BEFORE INSERT ON audit_events WHEN NEW.event LIKE 'RESTORE_%' BEGIN SELECT RAISE(ABORT,'restore audit failure'); END");
  const snapshot = await f.create(); await safety(f, [{ change: { kind: 'USER_DISABLED', userId: f.users[1]!.userId } }]);
  await assert.rejects(f.repository.restore(snapshot.snapshot.snapshotId, f.targetConfig), { code: 'AUDIT_WRITE_FAILED' });
  assert((await fs.stat(join(f.targetConfig.dataDir, 'restore-hold.json'))).isFile());
  await assert.rejects(fs.stat(join(f.targetConfig.dataDir, 'restore-complete.json')), { code: 'ENOENT' });
  assert.throws(() => readRestoreState(f.targetConfig), { code: 'RESTORE_INCOMPLETE' });
  const db = new Sqlite(join(f.targetConfig.dataDir, 'metadata/metadata.db'), { readonly: true });
  try { assert.equal((db.prepare('SELECT enabled FROM users WHERE id=?').get(f.users[1]!.userId) as { enabled: number }).enabled, 1); }
  finally { db.close(); }
  await f.repository.verify(snapshot.snapshot.snapshotId);
  t.diagnostic('OFFLINE_RESTORE_EVIDENCE {"scenario":"audit-failure","actualSqlTrigger":true,"replayRolledBack":true,"holdDurable":true,"completionAbsent":true,"startupRefused":true,"snapshotPreserved":true}');
});

test('real SIGKILL after the first payload leaves a durable hold; retry never overwrites that partial directory', async t => {
  const f = await fixture(t), snapshot = await f.create(), request = join(f.directory, 'restore-request.json');
  await fs.writeFile(request, JSON.stringify({ command: 'restore', root: f.repositoryRoot, snapshotId: snapshot.snapshot.snapshotId, config: f.targetConfig }), { mode: 0o600 });
  const child = spawn(process.execPath, [crashPath, request], { stdio: ['ignore', 'pipe', 'pipe'] }); let output = '', errors = '';
  child.stdout.on('data', bytes => { output += bytes; }); child.stderr.on('data', bytes => { errors += bytes; });
  const exited = await new Promise(resolveExit => child.once('exit', (code, signal) => resolveExit({ code, signal })));
  assert.deepEqual(exited, { code: null, signal: 'SIGKILL' }, errors); assert(output.includes('RESTORE_PAYLOAD_AFTER_DURABLE_HOLD'));
  const hold = await fs.readFile(join(f.targetConfig.dataDir, 'restore-hold.json')); assert(hold.length > 0);
  assert((await fs.stat(join(f.targetConfig.dataDir, 'metadata/metadata.db'))).isFile()); assert.throws(() => readRestoreState(f.targetConfig), { code: 'RESTORE_INCOMPLETE' });
  await assert.rejects(f.repository.restore(snapshot.snapshot.snapshotId, f.targetConfig), { code: 'RESTORE_TARGET_EXISTS' });
  assert.deepEqual(await fs.readFile(join(f.targetConfig.dataDir, 'restore-hold.json')), hold);
  const retry = { ...f.targetConfig, dataDir: join(f.directory, 'fresh-retry') }, result = await f.repository.restore(snapshot.snapshot.snapshotId, retry);
  assert.equal(result.objects, 1); assert(readRestoreState(retry)); await f.repository.verify(snapshot.snapshot.snapshotId);
  t.diagnostic('OFFLINE_RESTORE_EVIDENCE {"scenario":"crash","actualSignal":"SIGKILL","holdBeforePayload":true,"partialPreserved":true,"sameTargetRefused":true,"freshTargetSucceeded":true,"deadOwnerReclaimed":true}');
});

test('a real close followed by unknown outcome cannot create the completion proof or release the failed repository instance', async t => {
  for (const target of ['target', 'source', 'ledger']) {
    const f = await fixture(t), snapshot = await f.create(), url = new URL(closeWorker); url.searchParams.set('target', target);
    const fault = new SnapshotRepository(f.repositoryRoot, { workerUrl: url }); t.after(() => fault.close());
    await assert.rejects(fault.restore(snapshot.snapshot.snapshotId, f.targetConfig), { code: 'BACKUP_CLOSE_UNCERTAIN' });
    assert.equal(fault.stats().active, false); assert.equal(fault.stats().failed, true);
    await assert.rejects(fs.stat(join(f.targetConfig.dataDir, 'restore-complete.json')), { code: 'ENOENT' });
    assert.throws(() => readRestoreState(f.targetConfig), { code: 'RESTORE_INCOMPLETE' }); await assert.rejects(fault.verify(snapshot.snapshot.snapshotId), { code: 'BACKUP_UNAVAILABLE' });
    await f.repository.verify(snapshot.snapshot.snapshotId);
  }
  t.diagnostic('OFFLINE_RESTORE_EVIDENCE {"scenario":"close-uncertain","targets":["target","source","ledger"],"actualWorkerExitJoined":true,"completionAbsent":true,"holdPreserved":true,"sameInstanceFailed":true}');
});

test('a checkpoint inside an unfinished intent or beyond the current ledger cannot authorize a restored volume', async t => {
  const f = await fixture(t), pending = await safety(f, [{ change: { kind: 'USER_DISABLED', userId: f.users[1]!.userId }, pending: true }]);
  const snapshot = await f.repository.create(f.dataDir, f.config, pending);
  await assert.rejects(f.repository.restore(snapshot.snapshot.snapshotId, f.targetConfig), { code: 'RESTORE_UNSAFE_CHECKPOINT' });
  const future = await f.repository.create(f.dataDir, f.config, { ...pending, sequence: 4 });
  await assert.rejects(f.repository.restore(future.snapshot.snapshotId, f.targetConfig), { code: 'RECEIPT_CHECKPOINT_MISMATCH' });
  await assert.rejects(fs.stat(f.targetConfig.dataDir), { code: 'ENOENT' });
  t.diagnostic('OFFLINE_RESTORE_EVIDENCE {"scenario":"checkpoint-anchor","pendingSnapshotPrefixRefused":true,"checkpointBeyondCurrentLedgerRefused":true,"noTargetCreated":true}');
});

test('same-content source inode replacement after initial verification is detected before restore completion', async t => {
  const f = await fixture(t), snapshot = await f.create(), replaced = new SnapshotRepository(f.repositoryRoot, { workerUrl: replaceWorker }); t.after(() => replaced.close());
  await assert.rejects(replaced.restore(snapshot.snapshot.snapshotId, f.targetConfig), { code: 'BACKUP_UNSAFE_PATH' });
  assert.equal(hash(await fs.readFile(join(f.directory, 'replaced-source-object'))), hash(f.content));
  assert.throws(() => readRestoreState(f.targetConfig), { code: 'RESTORE_INCOMPLETE' });
  await assert.rejects(fs.stat(join(f.targetConfig.dataDir, 'restore-complete.json')), { code: 'ENOENT' });
  await f.repository.verify(snapshot.snapshot.snapshotId);
  t.diagnostic('OFFLINE_RESTORE_EVIDENCE {"scenario":"source-replacement","actualSameContentNewInode":true,"originalIdentityRechecked":true,"completionAbsent":true,"oldInodePreserved":true}');
});

test('a complete restored volume boots only its maintenance socket, refuses writes and TLS, and incomplete or advanced-ledger startup fails', { timeout: 20000 }, async t => {
  const f = await fixture(t), tls = await createTlsFixture(); t.after(() => tls.cleanup());
  const socketRoot = await fs.mkdtemp(join(await fs.realpath('/tmp'), 'sft-restore-')); t.after(() => fs.rm(socketRoot, { recursive: true, force: true }));
  const probe = createServer(); await new Promise<void>(done => probe.listen(0, '127.0.0.1', done)); const address = probe.address(); assert(address && typeof address !== 'string');
  await new Promise<void>(done => probe.close(() => done()));
  const config: ServerConfig = { ...f.targetConfig, port: address.port, adminSocketFile: join(socketRoot, 'admin.sock'),
    certFile: join(tls.directory, 'server.pem'), keyFile: join(tls.directory, 'server.key') };
  const snapshot = await f.create(); await f.repository.restore(snapshot.snapshot.snapshotId, config);
  const configFile = join(f.directory, 'restored-server.json'); await fs.writeFile(configFile, JSON.stringify(config), { mode: 0o600 });
  const start = () => {
    const child = spawn(process.execPath, [join(root, 'service/main.js'), '--config', configFile], { stdio: ['ignore', 'pipe', 'pipe'] }); let output = '', errors = '';
    child.stdout.on('data', bytes => { output += bytes; }); child.stderr.on('data', bytes => { errors += bytes; });
    const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>(done => child.once('exit', (code, signal) => done({ code, signal })));
    t.after(async () => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL'); await exited; });
    return { child, exited, output: () => output, errors: () => errors };
  };
  const live = start(), until = performance.now() + 10000;
  while (!live.output().includes('SERVER_MAINTENANCE')) { assert(performance.now() < until && live.child.exitCode === null, live.errors()); await delay(10); }
  const health = await callAdmin(config.adminSocketFile!, 'health', {}); assert.equal(health.phase, 'MAINTENANCE'); assert.equal(health.healthy, false); assert.equal(health.ready, false);
  const users = await callAdmin(config.adminSocketFile!, 'users.list', {}); assert.equal((users.users as unknown[]).length, 8);
  await assert.rejects(callAdmin(config.adminSocketFile!, 'users.setQuota', { userId: f.users[0]!.userId, quotaBytes: 9000000 }), { code: 'ADMIN_MAINTENANCE_REQUIRED' });
  await new Promise<void>((done, reject) => { const socket = connect(config.port, '127.0.0.1'); socket.once('connect', () => { socket.destroy(); reject(new Error('restored volume opened TLS before activation')); }); socket.once('error', error => { assert.equal((error as NodeJS.ErrnoException).code, 'ECONNREFUSED'); done(); }); });
  live.child.kill('SIGTERM'); assert.deepEqual(await live.exited, { code: 0, signal: null }); await assert.rejects(fs.stat(config.adminSocketFile!), { code: 'ENOENT' });
  const complete = await fs.readFile(join(config.dataDir, 'restore-complete.json')); await fs.unlink(join(config.dataDir, 'restore-complete.json'));
  const incomplete = start(); assert.deepEqual(await incomplete.exited, { code: 1, signal: null }); assert(incomplete.errors().includes('RESTORE_INCOMPLETE')); assert(!incomplete.output().includes('SERVER_READY'));
  await fs.writeFile(join(config.dataDir, 'restore-complete.json'), complete, { mode: 0o600 });
  await safety(f, [{ change: { kind: 'USER_DISABLED', userId: f.users[0]!.userId } }]);
  const advanced = start(); assert.deepEqual(await advanced.exited, { code: 1, signal: null }); assert(advanced.errors().includes('RECEIPT_CHECKPOINT_MISMATCH')); assert(!advanced.output().includes('SERVER_READY'));
  t.diagnostic('OFFLINE_RESTORE_EVIDENCE {"scenario":"startup-hold","realBuiltProcesses":3,"maintenanceSocketReadable":true,"maintenanceWritesRefused":true,"tlsConnectionRefused":true,"normalExit":0,"incompleteExit":1,"advancedLedgerExit":1,"socketRemoved":true,"noLateReady":true}');
});

async function forActivation(t: TestContext) {
  const f = await fixture(t), tls = await createTlsFixture(); t.after(() => tls.cleanup());
  const config = { ...f.targetConfig, certFile: join(tls.directory, 'server.pem'), keyFile: join(tls.directory, 'server.key') };
  const snapshot = await f.create(); await f.repository.restore(snapshot.snapshot.snapshotId, config); return { ...f, config, snapshot };
}

test('offline verification reads every object/prefix and policy; only explicit repeated verification and activation grants admission', async t => {
  const f = await forActivation(t), checked = await f.repository.checkRestored(f.config);
  assert.equal(checked.objects, 1); assert.equal(checked.uploads, 1); assert.equal(checked.users, 8); assert.equal(checked.aclRules, 8);
  assert.equal(checked.activated, false); assert.equal(checked.activationAllowed, true); assert.equal(readRestoreState(f.config)!.activated, false);
  const activated = await f.repository.activateRestored(f.config); assert.equal(activated.activated, true); assert.equal(readRestoreState(f.config)!.activated, true);
  await assert.rejects(fs.stat(join(f.config.dataDir, 'restore-activating.json')), { code: 'ENOENT' });
  assert((await fs.stat(join(f.config.dataDir, 'restore-hold.json'))).isFile());
  await assert.rejects(f.repository.checkRestored(f.config), { code: 'RESTORE_ALREADY_ACTIVATED' });
  await assert.rejects(f.repository.activateRestored(f.config), { code: 'RESTORE_ALREADY_ACTIVATED' });
  const db = new Sqlite(join(f.config.dataDir, 'metadata/metadata.db'), { readonly: true });
  try { assert.equal((db.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event='RESTORE_ACTIVATION_CHECKED'").get() as { n: number }).n, 1); }
  finally { db.close(); }
  t.diagnostic('RESTORE_ACTIVATION_EVIDENCE {"scenario":"explicit-activation","allObjectsAndPrefixesChecked":true,"policyAndLedgerRechecked":true,"verifyDoesNotGrantAdmission":true,"criticalAuditSaved":true,"explicitActivationOnly":true,"originalHoldRetained":true}');
});

test('activation rechecks corruption after a prior success, rejects altered metadata/links/extras, and retries a held attempt only after fresh checks', async t => {
  const f = await forActivation(t), object = join(f.config.dataDir, f.objectRelative), alias = join(f.directory, 'activation-alias');
  await f.repository.checkRestored(f.config); await fs.writeFile(object, Buffer.alloc(f.content.length, 0x18));
  await assert.rejects(f.repository.activateRestored(f.config), { code: 'RESTORE_VERIFICATION_FAILED' }); assert.equal(readRestoreState(f.config)!.activated, false); assert.equal(readRestoreState(f.config)!.activating, true);
  await fs.writeFile(object, f.content); await fs.link(object, alias);
  await assert.rejects(f.repository.checkRestored(f.config), { code: 'BACKUP_UNSAFE_PATH' }); assert.equal(hash(await fs.readFile(alias)), hash(f.content)); await fs.unlink(alias);
  const extra = join(f.config.dataDir, 'extra'); await fs.writeFile(extra, 'preserve target extra', { mode: 0o600 });
  await assert.rejects(f.repository.checkRestored(f.config), { code: 'BACKUP_UNSAFE_PATH' }); assert.equal(await fs.readFile(extra, 'utf8'), 'preserve target extra'); await fs.unlink(extra);
  const db = new Sqlite(join(f.config.dataDir, 'metadata/metadata.db'));
  try { db.prepare('UPDATE users SET enabled=0 WHERE id=?').run(f.users[0]!.userId);
    await assert.rejects(f.repository.checkRestored(f.config), { code: 'RESTORE_VERIFICATION_FAILED' }); db.prepare('UPDATE users SET enabled=1 WHERE id=?').run(f.users[0]!.userId);
  } finally { db.close(); }
  await f.repository.activateRestored(f.config); assert.equal(readRestoreState(f.config)!.activated, true);
  t.diagnostic('RESTORE_ACTIVATION_EVIDENCE {"scenario":"fresh-rechecks","postVerifyCorruptionRefused":true,"changedPolicyRefused":true,"extraLinkAndLeafPreserved":true,"failedAttemptHeld":true,"retryReverified":true}');
});

test('an advanced ledger or unresolved current intent cannot use a previously checked restore as activation permission', async t => {
  const f = await forActivation(t); await f.repository.checkRestored(f.config);
  await safety(f, [{ change: { kind: 'USER_DISABLED', userId: f.users[0]!.userId } }]);
  await assert.rejects(f.repository.activateRestored(f.config), { code: 'RECEIPT_CHECKPOINT_MISMATCH' }); assert.equal(readRestoreState(f.config)!.activated, false);
  const g = await fixture(t), tls = await createTlsFixture(); t.after(() => tls.cleanup());
  const config = { ...g.targetConfig, certFile: join(tls.directory, 'server.pem'), keyFile: join(tls.directory, 'server.key') }, snapshot = await g.create();
  await safety(g, [{ change: { kind: 'USER_DISABLED', userId: g.users[0]!.userId }, pending: true }]); await g.repository.restore(snapshot.snapshot.snapshotId, config);
  assert.equal((await g.repository.checkRestored(config)).activationAllowed, false);
  await assert.rejects(g.repository.activateRestored(config), { code: 'RECEIPT_MAINTENANCE_REQUIRED' }); assert.equal(readRestoreState(config)!.activated, false);
  t.diagnostic('RESTORE_ACTIVATION_EVIDENCE {"scenario":"ledger-fence","advancedAfterCheckRefused":true,"unresolvedIntentRefused":true,"holdPreserved":true}');
});

test('activation audit failure is atomic, preserves its pending hold and never clears audit or WAL pressure latches', async t => {
  const f = await forActivation(t), db = new Sqlite(join(f.config.dataDir, 'metadata/metadata.db'));
  db.exec("CREATE TRIGGER fail_activation BEFORE INSERT ON audit_events WHEN NEW.event='RESTORE_ACTIVATION_CHECKED' BEGIN SELECT RAISE(ABORT,'activation audit failure'); END"); db.close();
  await assert.rejects(f.repository.activateRestored(f.config), { code: 'AUDIT_WRITE_FAILED' }); assert.equal(readRestoreState(f.config)!.activated, false);
  const repaired = new Sqlite(join(f.config.dataDir, 'metadata/metadata.db')); repaired.exec('DROP TRIGGER fail_activation'); repaired.close();
  const walPressure = join(f.config.dataDir, 'metadata/wal-pressure.json');
  await fs.writeFile(walPressure, '{"version":1,"reason":"wrong"}\n', { mode: 0o600 });
  await assert.rejects(f.repository.checkRestored(f.config), { code: 'RESTORE_VERIFICATION_FAILED' });
  await fs.writeFile(walPressure, '{"version":1,"reason":"WAL_LIMIT"}\n');
  await f.repository.activateRestored(f.config); assert.equal(readRestoreState(f.config)!.activated, true);
  assert.equal(await fs.readFile(join(f.config.dataDir, 'metadata/audit-pressure.json'), 'utf8'), '{"version":1,"reason":"AUDIT_BLOCKED"}\n');
  assert.equal(await fs.readFile(walPressure, 'utf8'), '{"version":1,"reason":"WAL_LIMIT"}\n');
  t.diagnostic('RESTORE_ACTIVATION_EVIDENCE {"scenario":"audit-failure","realSqlFailureRefused":true,"pendingHoldPreserved":true,"explicitRetryChecked":true,"auditFailureLatchNotCleared":true,"walPressureLatchNotCleared":true,"malformedPressureRefused":true}');
});

test('target or ledger close uncertainty after writing an activation proof leaves its durable pending hold until a separately verified retry', async t => {
  for (const target of ['target', 'ledger']) {
    const f = await forActivation(t), url = new URL(activationCloseWorker); url.searchParams.set('target', target);
    const fault = new SnapshotRepository(f.repositoryRoot, { workerUrl: url }); t.after(() => fault.close());
    await assert.rejects(fault.activateRestored(f.config), { code: 'BACKUP_CLOSE_UNCERTAIN' }); assert.equal(fault.stats().failed, true); assert.equal(fault.stats().active, false);
    const state = readRestoreState(f.config); assert(state); assert.equal(state.activated, false); assert.equal(state.activating, true);
    assert((await fs.stat(join(f.config.dataDir, 'restore-activated.json'))).isFile());
    await f.repository.activateRestored(f.config); assert.equal(readRestoreState(f.config)!.activated, true);
  }
  t.diagnostic('RESTORE_ACTIVATION_EVIDENCE {"scenario":"close-uncertain","targets":["target","ledger"],"actualCloseAndWorkerExitJoined":true,"proofAloneInsufficient":true,"pendingHoldPreserved":true,"freshRetryRequired":true}');
});
