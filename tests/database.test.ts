import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { after, before, test } from 'node:test';
import { chmod, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { Worker } from 'node:worker_threads';
import { build } from 'esbuild';
import Database from 'better-sqlite3';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import type { PasswordCredential } from '../apps/server/src/db/types.js';

let root: string;
let workerUrl: URL;
const clients = new Set<DatabaseClient>();
const secret = (): PasswordCredential => ({ algorithm: 'scrypt-v1', salt: randomBytes(16), hash: randomBytes(32) });

before(async () => {
  await mkdir('.runtime', { recursive: true, mode: 0o700 });
  root = await mkdtemp(resolve('.runtime/db-test-'));
  const workerFile = join(root, 'database-worker.mjs');
  await build({ entryPoints: ['apps/server/src/db/worker.ts'], outfile: workerFile, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(workerFile);
});
after(async () => { await Promise.all([...clients].map(client => client.terminate())); await rm(root, { recursive: true, force: true }); });

function clientFor(name: string, options: { ordinaryLimit?: number; criticalLimit?: number; timeoutMs?: number; workerUrl?: URL } = {}): DatabaseClient {
  const client = new DatabaseClient(join(root, name, 'metadata.db'), { workerUrl, ...options });
  clients.add(client);
  return client;
}

test('DB Worker uses WAL/FULL, persists identities through restart and exposes no credential in public results', async () => {
  const client = clientFor('persistence');
  const credential = secret();
  const created = await client.call('users.create', { username: '实验用户', credential });
  assert.equal(created.enabled, true);
  assert.equal(created.authVersion, 1);
  assert.equal(created.quotaBytes, 8 * 1024 ** 3);
  assert(!('credential' in created));
  assert.deepEqual(await client.call('health', {}), { schemaVersion: 8, journalMode: 'wal', synchronous: 2, integrity: 'ok', users: 1, auditEvents: 1 });
  await client.close();
  const restarted = clientFor('persistence');
  assert.deepEqual(await restarted.call('users.get', { userId: created.userId }), created);
  const record = await restarted.call('auth.lookupPassword', { username: '实验用户' });
  assert(record);
  assert.deepEqual(Buffer.from(record.credential.hash), Buffer.from(credential.hash));
  assert.deepEqual(Buffer.from(record.credential.salt), Buffer.from(credential.salt));
  assert.equal(record.credential.algorithm, 'scrypt-v1');
  await restarted.close();
});

test('bandwidth adjustments persist atomically with audit and reject out-of-range input', async () => {
  const client = clientFor('bandwidth'), user = await client.call('users.create', { username: 'bandwidth', credential: secret() });
  for (const value of [65535, 67108865, 1.5]) await assert.rejects(client.call('users.setBandwidth', { userId: user.userId, uploadBps: value, downloadBps: 65536 }), { code: 'DB_BAD_REQUEST' });
  const adjusted = await client.call('users.setBandwidth', { userId: user.userId, uploadBps: 65536, downloadBps: 67108864 });
  assert.equal(adjusted.authVersion, user.authVersion); assert.equal(adjusted.uploadBps, 65536); assert.equal(adjusted.downloadBps, 67108864);
  await client.close(); const restarted = clientFor('bandwidth'); assert.deepEqual(await restarted.call('users.get', { userId: user.userId }), adjusted);
  assert.equal((await restarted.call('health', {})).auditEvents, 2); await restarted.close();
  const db = new Database(join(root, 'bandwidth/metadata.db'), { readonly: true });
  try { assert.equal((db.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event='BANDWIDTH_CHANGED'").get() as { n: number }).n, 1); } finally { db.close(); }
});

test('DB confirmation rechecks disable/reset versions and writes safe audit atomically', async () => {
  const client = clientFor('versions');
  const user = await client.call('users.create', { username: 'alice', credential: secret() });
  const request = { userId: user.userId, expectedAuthVersion: 1, attemptId: randomUUID(), connectionId: randomUUID() };
  const principal = await client.call('auth.confirmPassword', request);
  assert.equal(principal?.userId, user.userId);
  assert.equal(principal?.authMethod, 'password');
  const disabled = await client.call('users.setEnabled', { userId: user.userId, enabled: false });
  assert.equal(disabled.authVersion, 2);
  assert.equal(await client.call('auth.confirmPassword', { ...request, attemptId: randomUUID() }), null);
  await client.call('users.setEnabled', { userId: user.userId, enabled: true });
  const reset = await client.call('users.setPassword', { userId: user.userId, credential: secret() });
  assert.equal(reset.authVersion, 4);
  assert.equal(await client.call('auth.confirmPassword', { ...request, attemptId: randomUUID(), expectedAuthVersion: 3 }), null);
  assert.equal((await client.call('auth.confirmPassword', { ...request, attemptId: randomUUID(), expectedAuthVersion: 4 }))?.authVersion, 4);
  const health = await client.call('health', {});
  assert.equal(health.auditEvents, 8);
  await client.close();
  const db = new Database(join(root, 'versions/metadata.db'), { readonly: true });
  try {
    const columns = db.pragma('table_info(audit_events)') as { name: string }[];
    assert.deepEqual(columns.map(column => column.name), ['id', 'occurred_at', 'event', 'user_id', 'attempt_id', 'connection_id', 'code', 'key_id', 'file_id']);
    const schema = db.prepare("SELECT sql FROM sqlite_master WHERE name='users'").get() as { sql: string };
    assert.doesNotMatch(schema.sql, /\bpassword\b/);
  } finally { db.close(); }
});

test('DB uses bound names, validates inputs and rejects arbitrary commands', async () => {
  const client = clientFor('inputs');
  const injection = "x' OR 1=1; DROP TABLE users;--";
  const user = await client.call('users.create', { username: injection, credential: secret() });
  assert.equal((await client.call('auth.lookupPassword', { username: injection }))?.userId, user.userId);
  assert.equal(await client.call('auth.lookupPassword', { username: "' OR 1=1--" }), null);
  assert.equal((await client.call('health', {})).users, 1);
  await assert.rejects(client.call('users.create', { username: injection, credential: secret() }), { code: 'DB_CONFLICT' });
  await assert.rejects(client.call('users.create', { username: 'bad\nname', credential: secret() }), { code: 'DB_BAD_REQUEST' });
  await assert.rejects(client.call('users.create', { username: 'other', credential: { ...secret(), salt: new Uint8Array(1) } }), { code: 'DB_BAD_REQUEST' });
  await assert.rejects(client.call('users.create', { username: 'other', credential: secret(), quotaBytes: -1 }), { code: 'DB_BAD_REQUEST' });
  // Intentionally bypass TypeScript to exercise the Worker boundary at runtime.
  // @ts-expect-error Unknown commands must not become executable SQL.
  await assert.rejects(client.call('sql', { query: 'DROP TABLE users' }), { code: 'DB_BAD_REQUEST' });
  assert.equal((await client.call('health', {})).auditEvents, 1);
  await client.close();
});

test('DB leaves reserve for security commands even when normal admission is full before ready', async () => {
  const client = clientFor('admission', { ordinaryLimit: 2, criticalLimit: 1 });
  const first = client.call('health', {}), second = client.call('health', {});
  await assert.rejects(client.call('health', {}), { code: 'DB_QUEUE_FULL' });
  const reserved = client.call('users.setEnabled', { userId: randomUUID(), enabled: false });
  await assert.rejects(client.call('users.setEnabled', { userId: randomUUID(), enabled: false }), { code: 'DB_QUEUE_FULL' });
  await assert.rejects(reserved, { code: 'DB_NOT_FOUND' });
  await Promise.all([first, second]);
  assert.deepEqual(client.stats(), { ordinary: 0, critical: 0, pending: 0, failed: false });
  await client.close();
});

test('DB Worker startup/schema failure rejects every waiter without exposing SQL or paths', async () => {
  await mkdir(join(root, 'future'), { mode: 0o700 });
  const filename = join(root, 'future/metadata.db');
  const db = new Database(filename);
  db.pragma('user_version=999'); db.close(); await chmod(filename, 0o600);
  const client = clientFor('future');
  const results = await Promise.allSettled([client.call('health', {}), client.call('users.get', { userId: randomUUID() })]);
  for (const result of results) { assert.equal(result.status, 'rejected'); if (result.status === 'rejected') assert.equal(result.reason.code, 'DB_SCHEMA_UNSUPPORTED'); }
  assert.equal(client.stats().pending, 0);
  const after = new Database(filename, { readonly: true });
  assert.equal(after.pragma('user_version', { simple: true }), 999); after.close();
});

test('DB request timeout/worker death rejects in-flight work instead of hanging or reusing connection', async () => {
  const hanging = join(root, 'hanging.mjs');
  await writeFile(hanging, "import {parentPort} from 'node:worker_threads'; parentPort.postMessage({ready:true}); parentPort.on('message',()=>{});\n");
  // Allow the inherited TS loader to start under the concurrent suite, then
  // exercise an unanswered request rather than an accidental startup timeout.
  const client = clientFor('timeout', { workerUrl: pathToFileURL(hanging), timeoutMs: 2000 });
  await assert.rejects(client.call('health', {}), { code: 'DB_REQUEST_TIMEOUT' });
  assert.equal(client.stats().pending, 0);
  await assert.rejects(client.call('health', {}), { code: 'DB_REQUEST_TIMEOUT' });
  const crash = join(root, 'crash.mjs');
  await writeFile(crash, "import {parentPort} from 'node:worker_threads'; parentPort.postMessage({ready:true}); parentPort.on('message',()=>process.exit(1));\n");
  const failing = clientFor('death', { workerUrl: pathToFileURL(crash) });
  await assert.rejects(failing.call('health', {}), { code: 'DB_WORKER_EXITED' });
});

test('DB refuses symlink or permissive database files and malformed envelopes', async () => {
  await mkdir(join(root, 'links'), { mode: 0o700 });
  const target = join(root, 'target');
  await writeFile(target, 'do not modify', { mode: 0o600 });
  await symlink(target, join(root, 'links/metadata.db'));
  await assert.rejects(clientFor('links').call('health', {}), { code: 'DB_UNSAFE_FILE' });
  assert.equal(await readFile(target, 'utf8'), 'do not modify');
  const raw = new Worker(workerUrl, { workerData: { path: join(root, 'raw/metadata.db') } });
  const messages: unknown[] = [];
  raw.on('message', value => { messages.push(value); if (messages.length === 1) raw.postMessage({ sql: 'SELECT 1' }); });
  await new Promise<void>((resolveDone, reject) => { raw.once('exit', () => resolveDone()); raw.once('error', reject); });
  assert.deepEqual(messages, [{ ready: true }, { fatal: 'DB_BAD_REQUEST' }]);
});

test('DB rollback includes account mutation when audit insert fails', async () => {
  const client = clientFor('audit');
  const user = await client.call('users.create', { username: 'audit-check', credential: secret() });
  // Controlled fixture fault: a trigger makes the audit insert fail inside the transaction.
  const db = new Database(join(root, 'audit/metadata.db'));
  db.exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected failure'); END;");
  try {
    await assert.rejects(client.call('users.setEnabled', { userId: user.userId, enabled: false }), { code: 'AUDIT_WRITE_FAILED' });
    assert.deepEqual(await client.call('users.get', { userId: user.userId }), user);
    assert.equal((await client.call('maintenance.auditStatus', {})).blocked, true);
  } finally { db.close(); await client.close(); }
});

test('DB concurrent close shares completion and a full security queue cannot prevent shutdown', async () => {
  const delayed = join(root, 'delayed-close.mjs');
  await writeFile(delayed, `import {parentPort} from 'node:worker_threads';
    parentPort.postMessage({ready:true});
    parentPort.on('message', request => setTimeout(() => {
      parentPort.postMessage({id:request.id,ok:true,result:null});
      if(request.command==='close')parentPort.close();
    },100));\n`);
  const client = clientFor('close', { workerUrl: pathToFileURL(delayed), criticalLimit: 1 });
  const securityWrite = client.call('users.setEnabled', { userId: randomUUID(), enabled: false });
  const first = client.close(), second = client.close();
  assert.equal(first, second);
  await assert.rejects(client.call('health', {}), { code: 'DB_CLOSED' });
  let completed = false;
  void second.then(() => { completed = true; });
  await Promise.resolve();
  assert.equal(completed, false);
  await Promise.all([securityWrite, first, second]);
  assert.equal(client.stats().pending, 0);
});
