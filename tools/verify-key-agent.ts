import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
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

const root = resolve(import.meta.dirname, '..'), directory = await fs.mkdtemp(join(root, '.runtime/e03c2b-agent-'));
const tls = await createTlsFixture(), secret = Buffer.from(randomBytes(32).toString('base64url'));
const db = new DatabaseClient(join(directory, 'data/metadata/metadata.db'), { workerUrl: pathToFileURL(join(root, 'dist/server/database-worker.js')) });
let server: SftServer | undefined;
try {
  const encrypted = await encryptedKeyFixture(secret);
  const user = await db.call('users.create', { username: 'key-agent', credential: createDummyCredential() });
  const key = await db.call('keys.register', { userId: user.userId, publicKey: encrypted.publicKey.export({ type: 'spki', format: 'pem' }).toString() });
  const enrollment = { schemaVersion: 1, algorithm: 'ed25519', username: 'key-agent', userId: user.userId, keyId: key.keyId, fingerprint: key.fingerprint };
  server = new SftServer({ identity: tls, database: db, dataDir: join(directory, 'data'), port: 0, enableResume: true, enableKeyAuth: true, log: () => undefined });
  const address = await server.start();
  const fixture: KeyAgentFixture = { agentEntry: join(root, 'dist/desktop/agent.js'), taskIndex: join(directory, 'task-index'),
    privateKey: join(directory, 'encrypted-key.pem'), receipt: join(directory, 'receipt.json'),
    profile: { schemaVersion: 1, id: randomUUID(), displayName: 'utility-Agent 公钥验收', host: '127.0.0.1', port: address.port,
      servername: 'localhost', caFile: join(tls.directory, 'ca.pem'), crlFile: join(tls.directory, 'valid-crl.pem') } };
  await fs.writeFile(fixture.privateKey, encrypted.pem, { mode: 0o600 }); await fs.writeFile(fixture.receipt, JSON.stringify(enrollment), { mode: 0o600 });
  const fixturePath = join(directory, 'fixture.json'), harnessPath = join(directory, 'harness.mjs');
  await fs.writeFile(fixturePath, JSON.stringify(fixture), { mode: 0o600 });
  await build({ entryPoints: ['tests/helpers/key-agent-harness.ts'], outfile: harnessPath, bundle: true, platform: 'node', format: 'esm', target: 'node24', external: ['electron'], logLevel: 'silent' });
  const child = spawn(electron as unknown as string, [harnessPath, `--key-fixture=${fixturePath}`, `--user-data-dir=${join(directory, 'desktop')}`],
    { cwd: root, stdio: ['ignore', 'pipe', 'pipe', 'pipe'] });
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
  const limit = performance.now() + 5000;
  while (server.auth.stats().authenticated !== 0 && performance.now() < limit) await delay(10);
  assert.equal(server.auth.stats().authenticated, 0);
  for (const pid of [evidence.normalAgentPid, evidence.crashedAgentPid, evidence.restartedAgentPid]) assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' });
  const verified = { ...evidence, serverAuthenticatedFinally: 0, desktopExit: result, recordedAt: new Date().toISOString() };
  await fs.writeFile(join(directory, 'evidence.json'), `${JSON.stringify(verified, null, 2)}\n`, { mode: 0o600 });
  process.stdout.write(`KEY_AGENT_EVIDENCE ${JSON.stringify(verified)}\n`);
} finally { secret.fill(0); await server?.stop(); await db.close(); await tls.cleanup(); }
