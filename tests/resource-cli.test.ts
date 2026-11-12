import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { randomBytes, randomUUID, createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { test } from 'node:test';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { SessionClient } from '../packages/client/src/session.js';
import { TransferClient } from '../packages/client/src/transfers.js';
import { PasswordService, createClientTrust } from '../packages/security/src/index.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { SourceFile } from '../packages/storage/src/client-files.js';
import { createTlsFixture } from './helpers/tls-fixture.js';

test('built CLI applies file budgets and negotiated payload from operator JSON to real bidirectional transfers', { timeout: 20000 }, async t => {
  const tls = await createTlsFixture();
  t.after(() => tls.cleanup());
  const outdir = join(tls.directory, 'built');
  await build({ entryPoints: { main: 'apps/server/src/main.ts', 'database-worker': 'apps/server/src/db/worker.ts',
    'hash-worker': 'packages/storage/src/hash-worker.ts' }, outdir, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  const workerUrl = pathToFileURL(join(outdir, 'database-worker.js')), hashWorkerUrl = pathToFileURL(join(outdir, 'hash-worker.js'));
  const dataDir = join(tls.directory, 'data'), db = new DatabaseClient(join(dataDir, 'metadata/metadata.db'), { workerUrl });
  const passwords = new PasswordService(), password = 'cli-budget-isolated-local-only';
  let userId: string, dirId: string;
  try {
    const user = await db.call('users.create', { username: 'owner', credential: await passwords.hash(Buffer.from(password)) });
    const root = await db.call('directories.create', { parentId: null, name: '配置验收' });
    userId = user.userId; dirId = root.dirId;
    await db.call('acl.replace', { userId, rules: [{ userId, resourceKind: 'directory', resourceId: dirId,
      actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  } finally { passwords.close(); await db.close(); }
  const probe = createServer();
  await new Promise<void>((resolve, reject) => { probe.once('error', reject); probe.listen(0, '127.0.0.1', resolve); });
  const address = probe.address(); assert(address && typeof address !== 'string');
  await new Promise<void>(resolve => probe.close(() => resolve()));
  const config = join(tls.directory, 'server.json');
  await fs.writeFile(config, JSON.stringify({ schemaVersion: 1, host: '127.0.0.1', port: address.port, dataDir,
    certFile: join(tls.directory, 'server.pem'), keyFile: join(tls.directory, 'server.key'),
    resources: { maxPayloadBytes: 4096, maxInboundMetadataBytes: 8192, maxFileBytes: 65537, dataBudgetBytes: 131074 } }), { mode: 0o600 });
  const child = spawn(process.execPath, [join(outdir, 'main.js'), '--config', config], { stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '';
  let ready!: () => void, fail!: (error: Error) => void;
  const started = new Promise<void>((resolve, reject) => { ready = resolve; fail = reject; });
  const timer = setTimeout(() => { child.kill('SIGKILL'); fail(new Error('CLI startup timeout')); }, 10000);
  for (const stream of [child.stdout, child.stderr]) stream.on('data', bytes => {
    output += String(bytes);
    if (output.length > 64 * 1024) { child.kill('SIGKILL'); fail(new Error('CLI diagnostic budget')); }
    if (output.includes('"event":"SERVER_LISTENING"')) { clearTimeout(timer); ready(); }
  });
  const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve, reject) => {
    child.once('error', error => { fail(error); reject(error); });
    child.once('exit', (code, signal) => { clearTimeout(timer); fail(new Error(`CLI exited: ${output}`)); resolve({ code, signal }); });
  });
  const session = new SessionClient(), hashes = new HashPool({ workerUrl: hashWorkerUrl }), transfers = new TransferClient(session);
  t.after(async () => {
    session.disconnect(); await transfers.close(); await hashes.close();
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    await exited; assert(!output.includes(password));
  });
  await started;
  await session.connect({ host: '127.0.0.1', port: address.port, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) });
  await session.loginPassword('owner', password);
  const channel = session.acquireTransferChannel();
  assert.equal(channel.maxPayloadBytes, 4096);
  async function source(content: Uint8Array) {
    const filename = join(tls.directory, randomUUID()); await fs.writeFile(filename, content, { mode: 0o600 });
    const stat = await fs.lstat(filename, { bigint: true });
    return SourceFile.open(filename, { dev: String(stat.dev), ino: String(stat.ino) });
  }
  const tooLarge = transfers.upload(await source(randomBytes(65538)), dirId!, '超限.bin', { hashPool: hashes });
  await assert.rejects(tooLarge.done, { code: 'FILE_TOO_LARGE' });
  const content = randomBytes(65537), uploaded = await transfers.upload(await source(content), dirId!, '边界 中文.bin', { hashPool: hashes }).done;
  assert(uploaded.file); assert.equal(uploaded.state, 'COMPLETED');
  const parent = await fs.lstat(tls.directory, { bigint: true }), destinationPath = join(tls.directory, '保存 文件.bin');
  assert(channel.serverIdentity);
  const result = await transfers.download(uploaded.file, { destinationPath, parentIdentity: { dev: String(parent.dev), ino: String(parent.ino) } },
    { hashPool: hashes, profileId: randomUUID(), serverIdentity: channel.serverIdentity }).done;
  assert.equal(result.receiptAcknowledged, true);
  const saved = await fs.readFile(destinationPath); assert.deepEqual(saved, content);
  assert.equal(createHash('sha256').update(saved).digest('hex'), uploaded.file.sha256);
  assert.equal(session.snapshot().connectionId, channel.connectionId);
  assert.equal((await session.listDirectory({ dirId: dirId! })).entries.length, 1);
  await session.logout(); child.kill('SIGTERM'); assert.deepEqual(await exited, { code: 0, signal: null });
});
