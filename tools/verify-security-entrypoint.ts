import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import fs from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import Sqlite from 'better-sqlite3';
import { adminSocketPath } from '../apps/server/src/admin/location.js';
import { callAdmin } from '../apps/server/src/admin/client.js';
import { SessionClient } from '../packages/client/src/session.js';
import { createClientTrust } from '../packages/security/src/tls.js';
import type { JsonObject } from '../packages/protocol/src/types.js';
import { createBandwidthFixture } from '../tests/helpers/bandwidth-fixture.js';

const f = await createBandwidthFixture({ retain: true }); await f.stopLocalService();
const configPath = join(f.directory, 'security-server.json'), socketPath = await adminSocketPath(f.serverConfig);
await fs.writeFile(configPath, JSON.stringify(f.serverConfig), { mode: 0o600 });
async function until(probe: () => boolean, limit = 15000) {
  const end = performance.now() + limit; while (!probe()) { assert(performance.now() < end, 'production security deadline exceeded'); await delay(10); }
}
interface ManagedService {
  child: ReturnType<typeof spawn>; done: Promise<{ code: number | null; signal: NodeJS.Signals | null }>;
  output(): string; ready(maintenance?: boolean): Promise<void>; stop(): Promise<{ code: number | null; signal: NodeJS.Signals | null }>;
}
const processes: ManagedService[] = [];
function launch(label: string): ManagedService {
  const child = spawn(process.execPath, ['dist/server/main.js', '--config', configPath], { stdio: ['ignore', 'pipe', 'pipe'] });
  let logs = '', exited = false;
  for (const stream of [child.stdout!, child.stderr!]) stream.on('data', bytes => { logs = (logs + bytes).slice(-1024 * 1024); });
  const done = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolveExit, reject) => {
    child.once('error', reject); child.once('exit', (code, signal) => { exited = true; resolveExit({ code, signal }); });
  });
  const value = { child, done, output: () => logs, ready: async (maintenance = false) => {
    await until(() => exited || logs.includes(maintenance ? 'SERVER_MAINTENANCE' : 'SERVER_LISTENING'));
    assert(!exited); assert(logs.includes('ADMIN_READY'));
    if (maintenance) { assert(!logs.includes('SERVER_READY')); assert(!logs.includes('SERVER_LISTENING')); }
  }, stop: async () => { if (!exited) child.kill('SIGTERM');
    await until(() => exited, 23000).catch(() => { child.kill('SIGKILL'); });
    const status = await done; await fs.writeFile(join(f.directory, `${label}.log`), logs, { mode: 0o600 }); return status;
  } };
  processes.push(value); return value;
}
let cliRuns = 0;
async function cli(command: string, input?: JsonObject, expected = 0): Promise<JsonObject> {
  const path = join(f.directory, `security-input-${randomUUID()}.json`), args = ['dist/tools/admin.js', '--config', configPath, command];
  if (input) { await fs.writeFile(path, JSON.stringify(input), { mode: 0o600 }); args.push('--input-file', path); }
  try {
    return await new Promise<JsonObject>((resolveResult, reject) => {
      const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] }); let output = '', errors = '';
      child.stdout!.on('data', bytes => { output += bytes; }); child.stderr!.on('data', bytes => { errors += bytes; }); child.once('error', reject);
      child.once('exit', code => { try { assert.equal(code, expected); cliRuns++; resolveResult(JSON.parse(code === 0 ? output : errors)); } catch (error) { reject(error); } });
    });
  } finally { if (input) await fs.unlink(path); }
}
const trust = createClientTrust({ ca: await fs.readFile(join(dirname(f.serverConfig.certFile), 'ca.pem')), crl: await fs.readFile(join(dirname(f.serverConfig.certFile), 'valid-crl.pem')) });
const session = new SessionClient(undefined, { enableKeyAuth: true }), startedAt = new Date().toISOString();
const connect = () => session.connect({ host: f.serverConfig.host, port: f.serverConfig.port, servername: 'localhost', trust });
try {
  const normal = launch('security-normal'); await normal.ready();
  const firstPassword = randomBytes(24).toString('base64url'), nextPassword = randomBytes(24).toString('base64url');
  const user = (await cli('users.create', { username: '正式安全维护账号', password: firstPassword })).user as { userId: string; username: string };
  await connect(); await session.loginPassword(user.username, firstPassword);
  await cli('users.setEnabled', { userId: user.userId, enabled: false }); await until(() => session.snapshot().state === 'disconnected');
  await cli('users.setEnabled', { userId: user.userId, enabled: true });
  await cli('users.resetPassword', { userId: user.userId, password: nextPassword });
  await connect(); await assert.rejects(session.loginPassword(user.username, firstPassword), { code: 'AUTH_FAILED' });
  await session.loginPassword(user.username, nextPassword); await session.logout();
  const pair = generateKeyPairSync('ed25519'), key = (await cli('keys.register', { userId: user.userId,
    publicKey: pair.publicKey.export({ type: 'spki', format: 'pem' }).toString() })).key as { keyId: string; fingerprint: string };
  await connect(); await session.loginKey({ username: user.username, userId: user.userId, ...key, sign: async message => sign(null, message, pair.privateKey) });
  await cli('keys.revoke', { userId: user.userId, keyId: key.keyId }); await until(() => session.snapshot().state === 'disconnected');
  await connect(); await assert.rejects(session.loginKey({ username: user.username, userId: user.userId, ...key, sign: async message => sign(null, message, pair.privateKey) }), { code: 'AUTH_FAILED' });
  await session.logout();
  const security = await cli('security.status'); assert.equal(security.sequence, 8); assert.equal(security.pendingIntents, 0);
  assert.equal((await cli('health')).healthy, true); assert(!JSON.stringify([user, key, security]).includes(firstPassword));
  assert(!normal.output().includes(firstPassword)); assert(!normal.output().includes(nextPassword));
  assert.deepEqual(await normal.stop(), { code: 0, signal: null });
  const restart = launch('security-restart'); await restart.ready();
  assert.equal((await cli('security.status')).sequence, 8); await connect(); await session.loginPassword(user.username, nextPassword);
  const sqlite = new Sqlite(join(f.dataDir, 'metadata/metadata.db'));
  try {
    sqlite.exec("CREATE TRIGGER production_disable_audit_failure BEFORE INSERT ON audit_events WHEN NEW.event='USER_DISABLED' BEGIN SELECT RAISE(ABORT,'controlled safety audit failure'); END;");
    assert.equal((await cli('users.setEnabled', { userId: user.userId, enabled: false }, 1)).code, 'ADMIN_MAINTENANCE_REQUIRED');
    assert.equal((sqlite.prepare('SELECT enabled FROM users WHERE id=?').get(user.userId) as { enabled: number }).enabled, 1);
  } finally { sqlite.close(); }
  await until(() => session.snapshot().state === 'disconnected');
  const pending = await cli('security.status'); assert.equal(pending.sequence, 9); assert.equal(pending.pendingIntents, 1);
  assert.equal((await cli('health')).phase, 'MAINTENANCE'); assert.deepEqual(await restart.stop(), { code: 0, signal: null });
  const latched = launch('security-latched-restart'); await latched.ready(true);
  const health = await callAdmin(socketPath, 'health'); assert.equal(health.healthy, false); assert.equal(health.phase, 'MAINTENANCE');
  assert.equal((await cli('security.status')).pendingIntents, 1);
  await assert.rejects(connect()); assert.equal(session.snapshot().state, 'disconnected');
  assert.equal((await cli('users.setEnabled', { userId: user.userId, enabled: true }, 1)).code, 'ADMIN_MAINTENANCE_REQUIRED');
  assert.deepEqual(await latched.stop(), { code: 0, signal: null });
  for (const value of processes) assert.throws(() => process.kill(value.child.pid!, 0), { code: 'ESRCH' });
  await assert.rejects(fs.stat(socketPath), { code: 'ENOENT' });
  const evidence = { schemaVersion: 1, stage: 'g5b3b-production', status: 'passed', startedAt, finishedAt: new Date().toISOString(),
    observed: { cliRuns, builtServerRuns: 3, disableEnableResetAndKeyRevocation: true, passwordAndKeyAuthenticatedOverTls: true,
      oldPasswordAndRevokedKeyRejected: true, independentAppliedReceipts: 4, sequenceBeforeFault: 8, sequenceAfterFault: 9,
      auditFailureRollback: true, durableUnfinishedIntent: 1, restartKeepsMaintenance: true, publicListenerNotOpened: true,
      readHealthAvailable: true, normalRestartWithCompleteReceipts: true, allProcessExitsConfirmed: true, socketRemoved: true },
    scope: 'Actual built CLI/service account and key safety flows, durable receipts and startup fail-closed. ACL, retirement, cleanup and old-snapshot replay remain separate.' };
  await fs.writeFile('.runtime/g5b3b-production-evidence.json', JSON.stringify(evidence, null, 2) + '\n', { mode: 0o600 });
  process.stdout.write(`G5B3B_PRODUCTION_EVIDENCE ${JSON.stringify(evidence)}\n`);
} finally { session.disconnect(); for (const value of processes) await value.stop(); await f.close(); }
