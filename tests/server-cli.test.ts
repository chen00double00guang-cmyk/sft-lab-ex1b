import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { createServer } from 'node:net';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { test } from 'node:test';
import { build } from 'esbuild';
import { initLocal } from '../tools/init-local.js';
import { loadClientProfile } from '../packages/config/src/config.js';
import { loadClientTrust } from '../packages/security/src/index.js';
import { SessionClient } from '../packages/client/src/session.js';

async function availablePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  const address = server.address();
  assert(address && typeof address !== 'string');
  await new Promise<void>(resolve => server.close(() => resolve()));
  return address.port;
}

function run(filename: string, config: string) {
  const child = spawn(process.execPath, [filename, '--config', config], { stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '';
  let resolveReady!: () => void, rejectReady!: (error: Error) => void;
  const ready = new Promise<void>((resolve, reject) => { resolveReady = resolve; rejectReady = reject; });
  const timer = setTimeout(() => { child.kill('SIGKILL'); rejectReady(new Error('CLI startup timeout')); }, 10_000);
  child.stdout.on('data', bytes => {
    output += String(bytes);
    assert(output.length < 64 * 1024, 'bounded CLI diagnostic capture');
    if (output.includes('"event":"SERVER_LISTENING"')) { clearTimeout(timer); resolveReady(); }
  });
  child.stderr.on('data', bytes => { output += String(bytes); });
  child.once('error', rejectReady);
  const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>(resolve => {
    child.once('exit', (code, signal) => {
      clearTimeout(timer); rejectReady(new Error('CLI exited before ready')); resolve({ code, signal });
    });
  });
  void ready.catch(() => {});
  return { child, ready, exited, output: () => output };
}

test('built service CLI uses generated local identity, shuts down cleanly and restarts with persistent accounts', { timeout: 25_000 }, async context => {
  let port: number;
  try { port = await availablePort(); }
  catch (error) {
    if (['EPERM', 'EACCES'].includes((error as NodeJS.ErrnoException).code ?? '')) { context.skip('Loopback permission unavailable; CLI integration NOT executed'); return; }
    throw error;
  }
  await mkdir('.runtime', { recursive: true, mode: 0o700 });
  const root = await mkdtemp(resolve('.runtime/server-cli-'));
  const children: ChildProcess[] = [];
  const client = new SessionClient();
  context.after(async () => {
    client.disconnect();
    for (const child of children) if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    await rm(root, { recursive: true, force: true });
  });
  const outdir = join(root, 'server');
  await build({ entryPoints: { main: 'apps/server/src/main.ts', 'database-worker': 'apps/server/src/db/worker.ts' },
    outdir, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  const environment = await initLocal({ directory: join(root, 'local'), port, workerUrl: pathToFileURL(join(outdir, 'database-worker.js')) });
  const profile = await loadClientProfile(environment.clientProfileFile);
  const trust = await loadClientTrust(profile);
  const accounts = JSON.parse(await readFile(environment.accountsFile, 'utf8')) as { accounts: { username: string; password: string }[] };
  const account = accounts.accounts[0]!;
  let userId: string | undefined;
  for (let index = 0; index < 2; index++) {
    const service = run(join(outdir, 'main.js'), environment.serverConfigFile);
    children.push(service.child);
    await service.ready;
    await client.connect({ ...profile, trust });
    const session = await client.loginPassword(account.username, account.password);
    if (index === 0) userId = session.user?.userId;
    assert.equal(session.user?.userId, userId);
    const disconnected = new Promise<void>(resolve => {
      const check = setInterval(() => { if (client.snapshot().state === 'disconnected') { clearInterval(check); resolve(); } }, 5);
      context.after(() => clearInterval(check));
    });
    service.child.kill('SIGTERM');
    assert.deepEqual(await service.exited, { code: 0, signal: null });
    await disconnected;
    assert(service.output().includes('SERVER_STOPPED'));
    for (const item of accounts.accounts) assert(!service.output().includes(item.password));
  }
  const invalid = run(join(outdir, 'main.js'), join(root, 'missing.json'));
  children.push(invalid.child);
  await assert.rejects(invalid.ready);
  assert.deepEqual(await invalid.exited, { code: 1, signal: null });
  assert(invalid.output().includes('CONFIG_UNREADABLE'));
});
