import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { lstat, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { after, before, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { loadClientProfile, loadServerConfig } from '../packages/config/src/config.js';
import { PasswordService, loadClientTrust, loadServerIdentity } from '../packages/security/src/index.js';
import { initLocal } from '../tools/init-local.js';
import type { LocalEnvironment } from '../tools/init-local.js';

const execute = promisify(execFile);
const openssl = '/opt/homebrew/opt/openssl@3/bin/openssl';
let root: string;
let workerUrl: URL;
let cli: string;
let environment: LocalEnvironment;

before(async () => {
  await mkdir('.runtime', { recursive: true, mode: 0o700 });
  root = await mkdtemp(resolve('.runtime/init-test-'));
  const workerFile = join(root, 'server/database-worker.js');
  cli = join(root, 'tools/init-local.js');
  await build({ entryPoints: ['apps/server/src/db/worker.ts'], outfile: workerFile,
    bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  await build({ entryPoints: ['tools/init-local.ts'], outfile: cli,
    bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(workerFile);
  environment = await initLocal({ directory: join(root, 'local'), workerUrl, port: 17443 });
});
after(async () => { await rm(root, { recursive: true, force: true }); });

async function privateTree(directory: string): Promise<void> {
  assert.equal((await lstat(directory)).mode & 0o777, 0o700);
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    const stat = await lstat(path);
    assert(!stat.isSymbolicLink());
    if (stat.isDirectory()) await privateTree(path);
    else { assert(stat.isFile()); assert.equal(stat.mode & 0o777, 0o600); }
  }
}

test('real initialization separates authority, server identity and client trust with private permissions', async () => {
  await privateTree(environment.directory);
  assert.deepEqual((await readdir(join(environment.directory, 'server-secrets'))).sort(), ['server.key', 'server.pem']);
  assert.deepEqual((await readdir(join(environment.directory, 'client-trust'))).sort(), ['ca.pem', 'crl.pem']);
  assert((await lstat(join(environment.directory, 'authority/ca.key'))).isFile());
  assert.equal(await readFile(join(environment.directory, '.gitignore'), 'utf8'), '*\n');
  const server = await loadServerConfig(environment.serverConfigFile);
  const client = await loadClientProfile(environment.clientProfileFile);
  assert.equal(server.port, 17443);
  assert.equal(client.port, 17443);
  assert.equal(server.dataDir, join(environment.directory, 'data'));
  const trust = await loadClientTrust(client);
  const identity = await loadServerIdentity(server);
  try {
    const ca = new X509Certificate(trust.ca), certificate = new X509Certificate(identity.cert);
    assert(ca.ca);
    assert(!certificate.ca);
    assert(certificate.verify(ca.publicKey));
    assert.equal(certificate.checkHost('localhost'), 'localhost');
    assert.equal(certificate.checkIP('127.0.0.1'), '127.0.0.1');
    assert.equal(certificate.checkIP('::1'), '::1');
    assert.equal((Date.parse(ca.validTo) - Date.parse(ca.validFrom)) / 86_400_000, 365);
    assert.equal((Date.parse(certificate.validTo) - Date.parse(certificate.validFrom)) / 86_400_000, 30);
    await execute(openssl, ['verify', '-CAfile', client.caFile, '-CRLfile', client.crlFile, '-crl_check',
      '-verify_ip', '::1', server.certFile]);
    const { stdout } = await execute(openssl, ['crl', '-in', client.crlFile, '-noout', '-lastupdate', '-nextupdate']);
    const dates = stdout.trim().split('\n').map(line => Date.parse(line.slice(line.indexOf('=') + 1)));
    assert.equal((dates[1]! - dates[0]!) / 86_400_000, 30);
  } finally { identity.key.fill(0); }
});

test('five temporary accounts have distinct random passwords that match real stored scrypt credentials', async () => {
  const stored: unknown = JSON.parse(await readFile(environment.accountsFile, 'utf8'));
  assert(stored && typeof stored === 'object' && 'accounts' in stored && Array.isArray(stored.accounts));
  const accounts = stored.accounts as { username: string; password: string }[];
  assert.deepEqual(accounts.map(account => account.username), ['alice', 'bob', 'carol', 'dave', 'eve']);
  assert.equal(new Set(accounts.map(account => account.password)).size, 5);
  const database = new DatabaseClient(join(environment.directory, 'data/metadata/metadata.db'), { workerUrl });
  const passwords = new PasswordService();
  try {
    for (const account of accounts) {
      assert(/^[A-Za-z0-9_-]{32}$/.test(account.password), 'temporary password has 192 bits of random input');
      const record = await database.call('auth.lookupPassword', { username: account.username });
      assert(record?.enabled);
      assert(await passwords.verify(Buffer.from(account.password), record.credential));
      assert(!JSON.stringify(environment).includes(account.password), 'initialization results contain no passwords');
    }
    assert.equal((await database.call('health', {})).users, 5);
  } finally { passwords.close(); await database.close(); }
});

test('reinitialization refuses the existing directory without changing secrets or accounts', async () => {
  const files = [environment.accountsFile, join(environment.directory, 'authority/ca.key'),
    join(environment.directory, 'server-secrets/server.key')];
  const hashes = await Promise.all(files.map(async file => createHash('sha256').update(await readFile(file)).digest('hex')));
  await assert.rejects(initLocal({ directory: environment.directory, workerUrl }), { code: 'INIT_DIRECTORY_EXISTS' });
  const afterward = await Promise.all(files.map(async file => createHash('sha256').update(await readFile(file)).digest('hex')));
  assert.deepEqual(afterward, hashes);
});

test('bundled manual CLI initializes using its relative Worker and never prints account passwords', async () => {
  const directory = join(root, 'cli-local');
  const { stdout, stderr } = await execute(process.execPath, [cli, '--directory', directory, '--port', '17444'], { timeout: 15_000 });
  assert.equal(stderr, '');
  assert(stdout.includes(directory));
  const accounts = JSON.parse(await readFile(join(directory, 'accounts.local.json'), 'utf8')) as { accounts: { password: string }[] };
  for (const account of accounts.accounts) assert(!stdout.includes(account.password), 'console excludes passwords');
  assert.equal((await loadServerConfig(join(directory, 'configs/server.json'))).port, 17444);
  await privateTree(directory);
});

test('a Worker startup failure removes only the newly created incomplete environment', async () => {
  const brokenWorker = join(root, 'broken-worker.js');
  const directory = join(root, 'failed-local');
  await writeFile(brokenWorker, 'throw new Error("injected Worker failure");\n', { flag: 'wx', mode: 0o600 });
  await assert.rejects(initLocal({ directory, workerUrl: pathToFileURL(brokenWorker) }), { code: 'INIT_FAILED' });
  await assert.rejects(lstat(directory), { code: 'ENOENT' });
  assert((await lstat(environment.accountsFile)).isFile());
});
