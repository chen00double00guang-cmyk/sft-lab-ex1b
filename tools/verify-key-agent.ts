import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import net from 'node:net';
import { join, resolve } from 'node:path';
import type { Writable } from 'node:stream';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import electron from 'electron';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { SftServer } from '../apps/server/src/server.js';
import { createDummyCredential } from '../packages/security/src/password.js';
import type { KeyAgentFixture } from '../tests/helpers/key-agent-harness.js';
import { encryptedKeyFixture } from '../tests/helpers/encrypted-key-fixture.js';
import { createTlsFixture } from '../tests/helpers/tls-fixture.js';

assert(process.argv.slice(2).every(value => value === '--production-server'));
const productionServer = process.argv.includes('--production-server');
const root = resolve(import.meta.dirname, '..'), directory = await fs.mkdtemp(join(root, '.runtime/e03d-agent-'));
const tls = await createTlsFixture(), secret = Buffer.from(randomBytes(32).toString('base64url'));
const db = new DatabaseClient(join(directory, 'data/metadata/metadata.db'), { workerUrl: pathToFileURL(join(root, 'dist/server/database-worker.js')) });
let server: SftServer | undefined;
let production: { child: ReturnType<typeof spawn>; done: Promise<{ code: number | null; signal: NodeJS.Signals | null }>; output: string; exited: boolean } | undefined;
async function until(probe: () => boolean | Promise<boolean>, timeout = 20000): Promise<void> {
  const deadline = performance.now() + timeout;
  while (!await probe()) { assert(performance.now() < deadline, 'KEY_ENTRYPOINT_DEADLINE'); await delay(20); }
}
async function stopProduction(): Promise<void> {
  if (!production || production.exited) return;
  production.child.kill('SIGTERM');
  const deadline = performance.now() + 22000;
  while (!production.exited && performance.now() < deadline) await delay(20);
  if (!production.exited) production.child.kill('SIGKILL');
  await production.done;
}
try {
  const encrypted = await encryptedKeyFixture(secret);
  const user = await db.call('users.create', { username: 'key-agent', credential: createDummyCredential() });
  const key = await db.call('keys.register', { userId: user.userId, publicKey: encrypted.publicKey.export({ type: 'spki', format: 'pem' }).toString() });
  const enrollment = { schemaVersion: 1, algorithm: 'ed25519', username: 'key-agent', userId: user.userId, keyId: key.keyId, fingerprint: key.fingerprint };
  let port: number;
  if (productionServer) {
    await db.close();
    const listener = net.createServer(); await new Promise<void>(done => listener.listen(0, '127.0.0.1', done));
    port = (listener.address() as net.AddressInfo).port; await new Promise<void>(done => listener.close(() => done()));
    const config = join(directory, 'server.json');
    await fs.writeFile(config, JSON.stringify({ schemaVersion: 1, host: '127.0.0.1', port, dataDir: join(directory, 'data'),
      certFile: join(tls.directory, 'server.pem'), keyFile: join(tls.directory, 'server.key') }), { mode: 0o600 });
    const child = spawn(process.execPath, [join(root, 'dist/server/main.js'), '--config', config], { cwd: root, stdio: ['ignore', 'pipe', 'pipe'] });
    const done = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((yes, no) => {
      child.once('error', no); child.once('exit', (code, signal) => { production!.exited = true; yes({ code, signal }); });
    });
    production = { child, done, output: '', exited: false };
    for (const output of [child.stdout!, child.stderr!]) output.on('data', value => { production!.output = (production!.output + value).slice(-1024 * 1024); });
    await until(() => production!.exited || production!.output.includes('SERVER_LISTENING')); assert.equal(production.exited, false);
  } else {
    server = new SftServer({ identity: tls, database: db, dataDir: join(directory, 'data'), port: 0, enableResume: true, enableKeyAuth: true, log: () => undefined });
    port = (await server.start()).port;
  }
  const fixture: KeyAgentFixture = { agentEntry: join(root, 'dist/desktop/agent.js'), taskIndex: join(directory, 'task-index'),
    privateKey: join(directory, 'encrypted-key.pem'), receipt: join(directory, 'receipt.json'),
    profile: { schemaVersion: 1, id: randomUUID(), displayName: 'utility-Agent 公钥验收', host: '127.0.0.1', port,
      servername: 'localhost', caFile: join(tls.directory, 'ca.pem'), crlFile: join(tls.directory, 'valid-crl.pem') } };
  await fs.writeFile(fixture.privateKey, encrypted.pem, { mode: 0o600 }); await fs.writeFile(fixture.receipt, JSON.stringify(enrollment), { mode: 0o600 });
  const fixturePath = join(directory, 'fixture.json'), harnessPath = join(directory, 'harness.mjs');
  await fs.writeFile(fixturePath, JSON.stringify(fixture), { mode: 0o600 });
  await build({ entryPoints: ['tests/helpers/key-agent-harness.ts'], outfile: harnessPath, bundle: true, platform: 'node', format: 'esm', target: 'node24', external: ['electron'], logLevel: 'silent' });
  const env = { ...process.env }; delete env.SFT_KEY_AUTH_STAGED;
  const child = spawn(electron as unknown as string, [harnessPath, `--key-fixture=${fixturePath}`, `--user-data-dir=${join(directory, 'desktop')}`],
    { cwd: root, env, stdio: ['ignore', 'pipe', 'pipe', 'pipe'] });
  let output = '', errors = '', exited = false;
  child.stdout!.on('data', value => { output = (output + value).slice(-1024 * 1024); });
  child.stderr!.on('data', value => { errors = (errors + value).slice(-1024 * 1024); });
  const done = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((yes, no) => {
    child.once('error', no); child.once('exit', (code, signal) => { exited = true; yes({ code, signal }); });
  });
  const secretPipe = child.stdio[3] as Writable; secretPipe.on('error', () => undefined); secretPipe.end(secret);
  const deadline = setTimeout(() => { if (!exited) child.kill('SIGKILL'); }, 100000);
  let result;
  try { result = await done; } finally { clearTimeout(deadline); }
  await fs.writeFile(join(directory, 'desktop.log'), output + errors, { mode: 0o600 });
  assert(!Buffer.from(output + errors).includes(secret), 'PUBLIC_OUTPUT_CONTAINS_SECRET');
  assert.deepEqual(result, { code: 0, signal: null });
  const lines = output.split('\n').filter(value => value.startsWith('KEY_AGENT_EVIDENCE ')); assert.equal(lines.length, 1);
  const evidence = JSON.parse(lines[0]!.slice('KEY_AGENT_EVIDENCE '.length)); assert.equal(evidence.status, 'passed');
  if (server) { await until(() => server!.auth.stats().authenticated === 0, 5000); assert.equal(server.auth.stats().authenticated, 0); }
  if (production) {
    const authenticationClosed = async (): Promise<boolean> => {
      const text = await fs.readFile(join(directory, 'data/logs/server.jsonl'), 'utf8');
      const entries = text.split('\n').slice(0, -1).filter(value => value.startsWith('{')).map(value => JSON.parse(value));
      const authenticated = entries.filter(value => value.event === 'AUTHENTICATED');
      return authenticated.length === 2 && authenticated.every(value => entries.some(entry => entry.event === 'CONNECTION_CLOSED' && entry.connectionId === value.connectionId));
    };
    await until(authenticationClosed, 5000); assert(await authenticationClosed());
    await stopProduction(); assert.deepEqual(await production.done, { code: 0, signal: null });
    assert.throws(() => process.kill(production!.child.pid!, 0), { code: 'ESRCH' });
    assert(!Buffer.from(production.output).includes(secret), 'SERVER_OUTPUT_CONTAINS_SECRET');
    assert(!(await fs.readFile(join(directory, 'data/logs/server.jsonl'))).includes(secret), 'SERVER_LOG_CONTAINS_SECRET');
  }
  for (const pid of [evidence.normalAgentPid, evidence.crashedAgentPid, evidence.restartedAgentPid]) assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' });
  const verified = { ...evidence, serverAuthenticatedFinally: 0, desktopExit: result, recordedAt: new Date().toISOString(),
    productionServer, capabilityEnvironmentSwitch: false,
    ...(production ? { scope: 'Actual built server --config entrypoint and default utility-Agent over real TLS. No key capability argv/env switch, native dialogs are covered separately.',
      serverPid: production.child.pid, serverExit: await production.done, serverExitConfirmed: true, authenticatedConnections: 2,
      authenticatedConnectionsClosedBeforeStop: true, serverLogSource: 'private-jsonl' } : {}) };
  await fs.writeFile(join(directory, 'evidence.json'), `${JSON.stringify(verified, null, 2)}\n`, { mode: 0o600 });
  process.stdout.write(`KEY_AGENT_EVIDENCE ${JSON.stringify(verified)}\n`);
} finally {
  secret.fill(0); await stopProduction(); await server?.stop(); await db.close();
  if (production) await fs.writeFile(join(directory, 'server.log'), production.output, { mode: 0o600 });
  await tls.cleanup();
}
