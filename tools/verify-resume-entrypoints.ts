import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import net from 'node:net';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import electron from 'electron';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { SessionClient } from '../packages/client/src/session.js';
import { TransferClient, type UploadProgress } from '../packages/client/src/transfers.js';
import { MessageType } from '../packages/protocol/src/index.js';
import { PasswordService, createClientTrust } from '../packages/security/src/index.js';
import { SourceFile } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { createTlsFixture } from '../tests/helpers/tls-fixture.js';

const root = resolve(import.meta.dirname, '..'), directory = await fs.mkdtemp(join(root, '.runtime/e01d4-entrypoints-'));
const tls = await createTlsFixture(), dataDir = join(directory, 'data');
const password = `Entrypoint-${randomUUID()}`, passwords = new PasswordService();
const db = new DatabaseClient(join(dataDir, 'metadata/metadata.db'), { workerUrl: pathToFileURL(join(root, 'dist/server/database-worker.js')) });
const user = await db.call('users.create', { username: 'entrypoint', credential: await passwords.hash(Buffer.from(password)) }); passwords.close();
const target = await db.call('directories.create', { parentId: null, name: '正式入口验收' });
await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: target.dirId,
  actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] }); await db.close();
const listener = net.createServer(); await new Promise<void>(done => listener.listen(0, '127.0.0.1', done));
const port = (listener.address() as net.AddressInfo).port; await new Promise<void>(done => listener.close(() => done()));
const serverConfig = join(directory, 'server.json'), profile = join(directory, 'client.json'), accounts = join(directory, 'accounts.json');
await fs.writeFile(serverConfig, JSON.stringify({ schemaVersion: 1, host: '127.0.0.1', port, dataDir,
  certFile: join(tls.directory, 'server.pem'), keyFile: join(tls.directory, 'server.key'), resources: { maxPayloadBytes: 32771 } }), { mode: 0o600 });
await fs.writeFile(profile, JSON.stringify({ schemaVersion: 1, id: randomUUID(), displayName: '正式入口验收', host: '127.0.0.1', port,
  servername: 'localhost', caFile: join(tls.directory, 'ca.pem'), crlFile: join(tls.directory, 'valid-crl.pem') }), { mode: 0o600 });
await fs.writeFile(accounts, JSON.stringify({ schemaVersion: 1, accounts: [{ username: 'entrypoint', password }] }), { mode: 0o600 });
function launch(command: string, args: string[], env: NodeJS.ProcessEnv = process.env) {
  const child = spawn(command, args, { cwd: root, env, stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '', errors = '', exited = false;
  child.stdout.on('data', value => { output = (output + value).slice(-1024 * 1024); });
  child.stderr.on('data', value => { errors = (errors + value).slice(-1024 * 1024); });
  const done = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((yes, no) => {
    child.once('error', no); child.once('exit', (code, signal) => { exited = true; yes({ code, signal }); });
  });
  return { child, done, get output() { return output; }, get errors() { return errors; }, get exited() { return exited; } };
}
async function until(predicate: () => boolean, deadline = 20000) {
  const limit = performance.now() + deadline;
  while (!predicate()) { if (performance.now() >= limit) throw new Error('ENTRYPOINT_TIMEOUT'); await delay(20); }
}
async function stop(child: ChildProcess, done: Promise<unknown>, exited: () => boolean) {
  if (exited()) return;
  child.kill('SIGTERM'); const limit = performance.now() + 20000;
  while (!exited() && performance.now() < limit) await delay(20);
  if (!exited()) child.kill('SIGKILL'); await done;
}
const server = launch(process.execPath, [join(root, 'dist/server/main.js'), '--config', serverConfig]);
const session = new SessionClient(undefined, { enableResume: true }), p0 = new SessionClient();
const hashes = new HashPool({ workerUrl: pathToFileURL(join(root, 'dist/desktop/hash-worker.js')) });
let engine: TransferClient | undefined, desktop: ReturnType<typeof launch> | undefined;
try {
  await until(() => server.exited || server.output.includes('SERVER_LISTENING')); assert.equal(server.exited, false);
  const connection = { host: '127.0.0.1', port, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) };
  await p0.connect(connection); await p0.loginPassword('entrypoint', password);
  assert.notEqual(p0.acquireTransferChannel().resume, true); await p0.logout();
  await session.connect(connection); await session.loginPassword('entrypoint', password);
  const channel = session.acquireTransferChannel(); assert.equal(channel.resume, true); assert(channel.serverIdentity);
  let resumedDataBytes = 0, counting = false;
  const acquire = session.acquireTransferChannel.bind(session);
  session.acquireTransferChannel = () => { const current = acquire(); return { ...current,
    event: (type, metadata, options) => {
      if (counting && type === MessageType.DATA) resumedDataBytes += options.payload!.byteLength;
      return current.event(type, metadata, options);
    } }; };
  const content = Buffer.alloc(2097275, 0x64), digest = createHash('sha256').update(content).digest('hex');
  const sourcePath = join(directory, 'source.bin'); await fs.writeFile(sourcePath, content, { mode: 0o600 });
  const stat = await fs.stat(sourcePath, { bigint: true }), identity = { dev: String(stat.dev), ino: String(stat.ino) };
  let pausing: Promise<UploadProgress> | undefined;
  engine = new TransferClient(session, { onProgress: value => {
    if (value.phase === 'TRANSFERRING' && value.sentBytes >= 65542 && !pausing) pausing = upload.pause();
  } });
  const upload = engine.upload(await SourceFile.open(sourcePath, identity), target.dirId, '正式入口续传.bin', { hashPool: hashes });
  const paused = await upload.done; assert.equal(paused.state, 'PAUSED'); await pausing;
  const offset = Number(paused.durableOffset); assert(offset > 0 && offset < content.length); counting = true;
  const completed = await engine.resumeUpload(await SourceFile.open(sourcePath, identity),
    { task: paused, userId: user.userId, serverIdentity: channel.serverIdentity }, { hashPool: hashes }).done;
  assert.equal(completed.state, 'COMPLETED'); assert.equal(resumedDataBytes, content.length - offset); assert(completed.file);
  const parent = await fs.stat(directory, { bigint: true }), destination = join(directory, 'download.bin');
  const downloaded = await engine.download(completed.file, { destinationPath: destination,
    parentIdentity: { dev: String(parent.dev), ino: String(parent.ino) } },
  { profileId: randomUUID(), serverIdentity: channel.serverIdentity, hashPool: hashes }).done;
  assert.equal(downloaded.task.state, 'COMPLETED'); assert.equal(downloaded.receiptAcknowledged, true);
  assert.equal(createHash('sha256').update(await fs.readFile(destination)).digest('hex'), digest);
  await engine.close(); await session.logout();
  const env: NodeJS.ProcessEnv = { ...process.env, SFT_SMOKE: 'g1', SFT_SMOKE_PROFILE: profile, SFT_SMOKE_ACCOUNTS: accounts };
  delete env.SFT_RESUME_ACCEPTANCE;
  desktop = launch(electron as unknown as string, [join(root, 'dist/desktop/main.js'), `--user-data-dir=${join(directory, 'desktop')}`], env);
  await until(() => desktop!.exited, 30000); assert.deepEqual(await desktop.done, { code: 0, signal: null });
  const line = desktop.output.split('\n').find(value => value.startsWith('SFT_SMOKE ')); assert(line);
  const smoke = JSON.parse(line.slice('SFT_SMOKE '.length)); assert.equal(smoke.result, 'g1-login-reload-logout'); assert.equal(smoke.resumeNegotiated, true);
  assert.throws(() => process.kill(smoke.agentPid, 0), { code: 'ESRCH' });
  await stop(server.child, server.done, () => server.exited); assert.deepEqual(await server.done, { code: 0, signal: null });
  const evidence = { status: 'passed', scope: 'Actual built server --config entrypoint and actual Electron utility Agent with no resume acceptance environment switch.',
    recordedAt: new Date().toISOString(), serverPid: server.child.pid, desktopPid: desktop.child.pid,
    p0NegotiatedResume: false, p1NegotiatedResume: true, desktopSmoke: smoke,
    transfer: { transferId: completed.transferId, originalEpoch: paused.leaseEpoch, resumedEpoch: completed.leaseEpoch,
      totalBytes: content.length, durableOffset: offset, resumedDataBytes, independentSha256: digest, state: completed.state },
    download: { transferId: downloaded.task.transferId, receiptAcknowledged: downloaded.receiptAcknowledged, independentSha256: digest },
    serverExit: await server.done, desktopExit: await desktop.done };
  await fs.writeFile(join(directory, 'evidence.json'), `${JSON.stringify(evidence, null, 2)}\n`, { mode: 0o600 });
  process.stdout.write(`RESUME_ENTRYPOINT_EVIDENCE ${JSON.stringify(evidence)}\n`);
} finally {
  p0.disconnect(); session.disconnect(); await engine?.close(); await hashes.close();
  if (desktop) await stop(desktop.child, desktop.done, () => desktop!.exited);
  await stop(server.child, server.done, () => server.exited);
  await fs.writeFile(join(directory, 'server.log'), server.output, { mode: 0o600 });
  if (desktop) await fs.writeFile(join(directory, 'desktop.log'), desktop.output + desktop.errors, { mode: 0o600 });
  await tls.cleanup();
}
