import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { getEventListeners } from 'node:events';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { after, before, test } from 'node:test';
import type { TestContext } from 'node:test';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import Database from 'better-sqlite3';
import { AuthError, AuthService } from '../apps/server/src/auth/service.js';
import type { AuthServiceOptions } from '../apps/server/src/auth/service.js';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import type { DbCommand, DbCommands, PasswordCredential } from '../apps/server/src/db/types.js';
import { PasswordError, PasswordService, createDummyCredential } from '../packages/security/src/index.js';
import { resolveResources } from '../packages/domain/src/resources.js';

let root: string;
let workerUrl: URL;
let credential: PasswordCredential;
const passwords = new PasswordService();
const password = Buffer.from('auth-service-local-password');

before(async () => {
  await mkdir('.runtime', { recursive: true, mode: 0o700 });
  root = await mkdtemp(resolve('.runtime/auth-test-'));
  const workerFile = join(root, 'database-worker.mjs');
  await build({ entryPoints: ['apps/server/src/db/worker.ts'], outfile: workerFile,
    bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(workerFile);
  credential = await passwords.hash(password);
});
after(async () => { passwords.close(); await rm(root, { recursive: true, force: true }); });

function deferred<T>(): { promise: Promise<T>; resolve(value: T): void } {
  let resolveValue!: (value: T) => void;
  const promise = new Promise<T>(resolve => { resolveValue = resolve; });
  return { promise, resolve: resolveValue };
}

interface Verification {
  credential: PasswordCredential;
  signal: AbortSignal | undefined;
  resolve(value: boolean): void;
}

/** Intentionally ignores cancellation so stale-completion rejection is tested. */
class ControlledVerifier {
  readonly calls: Verification[] = [];
  private readonly waiters = new Map<number, ReturnType<typeof deferred<Verification>>>();

  verify(_password: Uint8Array, secret: PasswordCredential, options: { signal?: AbortSignal } = {}): Promise<boolean> {
    const result = deferred<boolean>();
    const call = { credential: secret, signal: options.signal, resolve: result.resolve };
    this.calls.push(call);
    this.waiters.get(this.calls.length)?.resolve(call);
    return result.promise;
  }

  waitFor(count: number): Promise<Verification> {
    const call = this.calls[count - 1];
    if (call) return Promise.resolve(call);
    const waiter = deferred<Verification>();
    this.waiters.set(count, waiter);
    return waiter.promise;
  }
}

async function fixture(context: TestContext, overrides: Omit<Partial<AuthServiceOptions>, 'database'> = {},
  decorate?: (database: DatabaseClient) => Pick<DatabaseClient, 'call'>) {
  const directory = join(root, randomUUID());
  const database = new DatabaseClient(join(directory, 'metadata.db'), { workerUrl });
  const service = new AuthService({ database: decorate?.(database) ?? database, passwords, ...overrides });
  context.after(async () => { service.close(); await database.close(); });
  const user = await database.call('users.create', { username: 'alice', credential });
  return { service, database, user, filename: join(directory, 'metadata.db') };
}

function register(service: AuthService, options: { signal?: AbortSignal; deadlineMs?: number } = {}): string {
  const connectionId = randomUUID();
  service.register({ connectionId, remoteAddress: '127.0.0.1', deadlineMs: performance.now() + 30_000, ...options });
  return connectionId;
}

function outcome<T>(promise: Promise<T>): Promise<{ value: T; error?: never } | { error: AuthError; value?: never }> {
  return promise.then(value => ({ value }), (error: unknown) => ({ error: error as AuthError }));
}

test('tightened database connection and user session budgets serialize L+1 logins and permit reuse', async context => {
  const resources = resolveResources({ maxConnections: 3, maxUserConnections: 1 });
  const { service } = await fixture(context, { passwords: { verify: async () => true } }, database => ({
    call: database.call.bind(database), resources,
  }));
  const ids = Array.from({ length: 3 }, () => register(service));
  assert.throws(() => register(service), { code: 'SERVER_BUSY' });
  const results = await Promise.all(ids.slice(0, 2).map(id => outcome(service.loginPassword(id, { username: 'alice', password }))));
  assert.equal(results.filter(result => result.value).length, 1);
  assert.deepEqual(results.filter(result => result.error).map(result => result.error?.code), ['SESSION_LIMIT']);
  const winner = ids[results.findIndex(result => result.value)]!;
  service.disconnect(winner);
  const replacement = register(service);
  assert.equal(service.stats().connections, 3);
  assert.equal((await service.loginPassword(replacement, { username: 'alice', password })).username, 'alice');
  assert.equal(service.stats().authenticated, 1);
});

test('real DB and scrypt authenticate only valid enabled users and audit uniform failures', async context => {
  const { service, database, user, filename } = await fixture(context);
  const connectionId = register(service);
  const principal = await service.loginPassword(connectionId, { username: 'alice', password });
  assert.deepEqual(principal, { userId: user.userId, username: 'alice', authVersion: 1, aclVersion: 1, authMethod: 'password' });
  principal.username = 'tampered-client-copy';
  assert.equal(service.principal(connectionId)?.username, 'alice');
  await assert.rejects(service.loginPassword(connectionId, { username: 'alice', password }), { code: 'ALREADY_AUTHENTICATED' });
  await assert.rejects(service.loginPassword(register(service), { username: 'alice', password: Buffer.from('wrong') }), { code: 'AUTH_FAILED' });
  await assert.rejects(service.loginPassword(register(service), { username: 'unknown', password }), { code: 'AUTH_FAILED' });
  await service.setEnabled(user.userId, false);
  assert.equal(service.principal(connectionId), null);
  await assert.rejects(service.loginPassword(register(service), { username: 'alice', password }), { code: 'AUTH_FAILED' });
  const db = new Database(filename, { readonly: true });
  try {
    const failures = db.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE event='AUTH_FAILED'").get() as { count: number };
    assert.equal(failures.count, 3);
  } finally { db.close(); }
  assert.equal((await database.call('users.get', { userId: user.userId }))?.enabled, false);
});

test('concurrent logins share the two-session limit and one connection admits one login', { timeout: 5000 }, async context => {
  const verifier = new ControlledVerifier();
  const { service } = await fixture(context, { passwords: verifier });
  const connections = Array.from({ length: 3 }, () => register(service));
  const attempts = connections.map(id => outcome(service.loginPassword(id, { username: 'alice', password })));
  await verifier.waitFor(3);
  await assert.rejects(service.loginPassword(connections[0]!, { username: 'alice', password }), { code: 'AUTH_IN_PROGRESS' });
  for (const call of verifier.calls) call.resolve(true);
  const results = await Promise.all(attempts);
  assert.equal(results.filter(result => result.value).length, 2);
  assert.deepEqual(results.filter(result => result.error).map(result => result.error?.code), ['SESSION_LIMIT']);
  assert.equal(service.stats().authenticated, 2);
  const successfulIndex = results.findIndex(result => result.value);
  service.disconnect(connections[successfulIndex]!);
  const next = outcome(service.loginPassword(register(service), { username: 'alice', password }));
  (await verifier.waitFor(4)).resolve(true);
  assert((await next).value);
  assert.equal(service.stats().authenticated, 2);
});

for (const change of ['disable', 'reset'] as const) {
  test(`${change} during KDF invalidates the attempt before stale verification can bind`, { timeout: 5000 }, async context => {
    const verifier = new ControlledVerifier();
    const notifications: string[] = [];
    const { service, user, database } = await fixture(context, { passwords: verifier,
      onInvalidated: id => { notifications.push(id); throw new Error('consumer notification failure'); } });
    const connectionId = register(service);
    const attempt = outcome(service.loginPassword(connectionId, { username: 'alice', password }));
    const call = await verifier.waitFor(1);
    const replacement = createDummyCredential();
    const originalHash = Buffer.from(replacement.hash);
    const changing = change === 'disable' ? service.setEnabled(user.userId, false) : service.setPassword(user.userId, replacement);
    assert.equal(service.principal(connectionId), null);
    assert.equal(service.stats().connections, 0);
    assert.equal(call.signal?.aborted, true);
    call.resolve(true);
    await changing;
    assert.equal((await attempt).error?.code, 'AUTH_FAILED');
    assert.deepEqual(notifications, [connectionId]);
    assert.equal((await database.call('users.get', { userId: user.userId }))?.authVersion, 2);
    assert.deepEqual(Buffer.from(replacement.hash), originalHash);
  });
}

test('disabled and unknown accounts run the verifier with dummy credentials', { timeout: 5000 }, async context => {
  const verifier = new ControlledVerifier();
  const { service, user } = await fixture(context, { passwords: verifier });
  await service.setEnabled(user.userId, false);
  const disabled = outcome(service.loginPassword(register(service), { username: 'alice', password }));
  const first = await verifier.waitFor(1);
  assert.notDeepEqual(Buffer.from(first.credential.hash), Buffer.from(credential.hash));
  first.resolve(true);
  assert.equal((await disabled).error?.code, 'AUTH_FAILED');
  const missing = outcome(service.loginPassword(register(service), { username: 'missing', password }));
  const second = await verifier.waitFor(2);
  assert.equal(first.credential, second.credential);
  second.resolve(true);
  assert.equal((await missing).error?.code, 'AUTH_FAILED');
});

test('revocation arriving during DB confirmation blocks binding and follows the same gate', { timeout: 5000 }, async context => {
  const confirmed = deferred<void>();
  const release = deferred<void>();
  const { service, user, database } = await fixture(context, { passwords: { verify: async () => true } }, client => ({
    call: async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
      const result = await client.call(command, input);
      if (command === 'auth.confirmPassword') { confirmed.resolve(); await release.promise; }
      return result;
    },
  }));
  const connectionId = register(service);
  const attempt = outcome(service.loginPassword(connectionId, { username: 'alice', password }));
  await confirmed.promise;
  const disabling = service.setEnabled(user.userId, false);
  assert.equal(service.principal(connectionId), null);
  assert.equal(service.stats().pendingSecurity, 1);
  release.resolve();
  await disabling;
  assert.equal((await attempt).error?.code, 'AUTH_FAILED');
  assert.equal(service.principal(connectionId), null);
  assert.equal((await database.call('users.get', { userId: user.userId }))?.enabled, false);
});

for (const action of ['disconnect', 'abort', 'close', 'deadline'] as const) {
  test(`${action} during verification prevents binding and cleans abort listeners`, { timeout: 5000 }, async context => {
    const verifier = new ControlledVerifier();
    let now = performance.now();
    const { service } = await fixture(context, { passwords: verifier, now: () => now });
    const controller = new AbortController();
    const connectionId = register(service, { signal: controller.signal, deadlineMs: now + 30_000 });
    const attempt = outcome(service.loginPassword(connectionId, { username: 'alice', password }));
    const call = await verifier.waitFor(1);
    if (action === 'disconnect') service.disconnect(connectionId);
    if (action === 'abort') controller.abort();
    if (action === 'close') service.close();
    if (action === 'deadline') now += 30_001;
    call.resolve(true);
    const expected = action === 'close' ? 'SERVICE_CLOSED' : action === 'deadline' ? 'AUTH_TIMEOUT' : 'CONNECTION_CLOSED';
    assert.equal((await attempt).error?.code, expected);
    assert.equal(service.principal(connectionId), null);
    assert.equal(service.stats().connections, 0);
    assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
  });
}

test('authentication deadline ends at binding while lifetime signal remains active', async context => {
  let now = performance.now();
  const { service } = await fixture(context, { passwords: { verify: async () => true }, now: () => now });
  const controller = new AbortController();
  const connectionId = register(service, { signal: controller.signal, deadlineMs: now + 30_000 });
  await service.loginPassword(connectionId, { username: 'alice', password });
  now += 60_000;
  assert(service.principal(connectionId));
  assert.equal(getEventListeners(controller.signal, 'abort').length, 1);
  controller.abort();
  assert.equal(service.principal(connectionId), null);
  assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
});

test('failed security persistence leaves sessions revoked and maintenance blocks further login', async context => {
  const { service, database, user, filename } = await fixture(context, { passwords: { verify: async () => true } });
  const connectionId = register(service);
  await service.loginPassword(connectionId, { username: 'alice', password });
  const db = new Database(filename);
  db.exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END;");
  try {
    await assert.rejects(service.setEnabled(user.userId, false), { code: 'AUTH_UNAVAILABLE' });
    assert.equal((await database.call('users.get', { userId: user.userId }))?.enabled, true);
    assert.equal(service.principal(connectionId), null);
    assert.equal(service.stats().maintenance, true);
    assert.throws(() => register(service), { code: 'SERVICE_MAINTENANCE' });
    await assert.rejects(service.loginPassword(connectionId, { username: 'alice', password }), { code: 'SERVICE_MAINTENANCE' });
  } finally { db.close(); }
});

for (const matches of [false, true]) {
  test(`audit failure during ${matches ? 'confirmation' : 'failure recording'} durably gates new writes without binding`, async context => {
    const { service, filename, database } = await fixture(context, { passwords: { verify: async () => matches } });
    const db = new Database(filename);
    db.exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END;");
    try {
      const connectionId = register(service);
      await assert.rejects(service.loginPassword(connectionId, { username: 'alice', password }), { code: 'AUTH_UNAVAILABLE' });
      assert.equal(service.principal(connectionId), null);
      assert.equal(service.stats().maintenance, false);
      assert.equal((await database.call('maintenance.auditStatus', {})).blocked, true);
      db.exec('DROP TRIGGER fail_audit');
      await assert.rejects(service.loginPassword(connectionId, { username: 'alice', password }), { code: 'AUTH_UNAVAILABLE' });
      await database.call('maintenance.auditRecover', {});
    } finally { db.close(); }
  });
}

test('Worker failure is unavailable rather than a password failure', async context => {
  const { service, database } = await fixture(context);
  const connectionId = register(service);
  await database.terminate();
  await assert.rejects(service.loginPassword(connectionId, { username: 'alice', password }), { code: 'AUTH_UNAVAILABLE' });
  assert.equal(service.stats().maintenance, true);
});

test('KDF saturation maps to SERVER_BUSY and attempts are limited before verification', async context => {
  let calls = 0;
  const { service } = await fixture(context, { passwords: { verify: async () => { calls++; throw new PasswordError('KDF_BUSY'); } } });
  const connectionId = register(service);
  for (let attempt = 0; attempt < 5; attempt++) {
    await assert.rejects(service.loginPassword(connectionId, { username: 'alice', password }), { code: 'SERVER_BUSY' });
  }
  await assert.rejects(service.loginPassword(connectionId, { username: 'alice', password }), { code: 'RATE_LIMITED' });
  assert.equal(calls, 5);
  assert.equal(service.stats().maintenance, false);
});

test('connection admission is capped at 64 and close removes all lifetime listeners', async context => {
  const { service } = await fixture(context);
  const controllers = Array.from({ length: 64 }, () => new AbortController());
  for (const controller of controllers) register(service, { signal: controller.signal });
  assert.equal(service.stats().connections, 64);
  assert.throws(() => register(service), { code: 'SERVER_BUSY' });
  service.close();
  assert.equal(service.stats().connections, 0);
  for (const controller of controllers) assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
});

test('security gate admits one active and 32 queued writes; overload retains a deny barrier', { timeout: 5000 }, async context => {
  const entered = deferred<void>();
  const release = deferred<void>();
  let first = true;
  const { service, user } = await fixture(context, {}, client => ({
    call: async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
      if (command === 'users.setEnabled' && first) { first = false; entered.resolve(); await release.promise; }
      return client.call(command, input);
    },
  }));
  const pending = [outcome(service.setEnabled(user.userId, false))];
  await entered.promise;
  for (let index = 0; index < 32; index++) pending.push(outcome(service.setEnabled(user.userId, false)));
  assert.equal(service.stats().pendingSecurity, 32);
  await assert.rejects(service.setEnabled(user.userId, false), { code: 'AUTH_UNAVAILABLE' });
  assert.equal(service.stats().maintenance, true);
  assert.throws(() => register(service), { code: 'SERVICE_MAINTENANCE' });
  release.resolve();
  assert((await Promise.all(pending)).every(result => result.value));
  assert.equal(service.stats().pendingSecurity, 0);
  assert.equal(service.stats().maintenance, true);
});
