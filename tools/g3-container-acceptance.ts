/** Real macOS client -> isolated Linux business server; run after init-container. */
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import * as fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { setTimeout as delay } from 'node:timers/promises';
import { SessionClient } from '../packages/client/src/session.js';
import { TransferClient } from '../packages/client/src/transfers.js';
import { loadClientProfile } from '../packages/config/src/config.js';
import { loadClientTrust } from '../packages/security/src/index.js';
import { SourceFile, type DownloadSelection } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';

const execute = promisify(execFile), composeArgs = ['compose', '-f', 'deploy/compose.yaml'];
const directory = resolve('.runtime/container'), evidencePath = resolve('docs/验收证据/G3-业务容器.json');
const bytes = 8 * 1024 ** 2 + 17;
async function docker(args: string[]): Promise<string> {
  return (await execute('docker', args, { timeout: 60_000, maxBuffer: 2 * 1024 ** 2 })).stdout.trim();
}
async function healthy(): Promise<string> {
  const id = await docker([...composeArgs, 'ps', '-q', 'server']); assert(id);
  const deadline = performance.now() + 60_000;
  for (;;) {
    const status = JSON.parse(await docker(['inspect', '--format', '{{json .State}}', id]));
    assert(status.Running, 'Server exited before health check');
    if (status.Health?.Status === 'healthy') return id;
    assert(performance.now() < deadline, 'Private runtime health check timed out');
    await delay(500);
  }
}
async function digest(path: string): Promise<{ size: number; sha256: string }> {
  const file = await fs.open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  const chunk = Buffer.alloc(65536), hash = createHash('sha256'); let size = 0;
  try { for (;;) { const result = await file.read(chunk, 0, chunk.length, size); if (!result.bytesRead) break; hash.update(chunk.subarray(0, result.bytesRead)); size += result.bytesRead; } }
  finally { await file.close(); }
  return { size, sha256: hash.digest('hex') };
}
async function main(): Promise<void> {
  const startedAt = new Date().toISOString(), start = performance.now(), phases: Record<string, unknown> = {};
  let status = 'failed', failure: string | null = null, failureStage: string | null = null, stage = 'startup', session: SessionClient | undefined;
  let transfers: TransferClient | undefined, hashes: HashPool | undefined, source: SourceFile | undefined;
  const scratch = await fs.mkdtemp(join(directory, 'acceptance-'));
  const profile = await loadClientProfile(join(directory, 'configs/client.json'));
  const trust = await loadClientTrust(profile);
  const accounts = JSON.parse(await fs.readFile(join(directory, 'accounts.local.json'), 'utf8')) as { accounts: { username: string; password: string }[] };
  const account = accounts.accounts.find(value => value.username === 'alice'); assert(account);
  let containerId: string | undefined;
  try {
    await docker([...composeArgs, 'up', '-d', '--no-build', 'server']); containerId = await healthy();
    console.log(JSON.stringify({ stage: 'container-ready' }));
    stage = 'deployment-inspection';
    const inspect = JSON.parse(await docker(['inspect', containerId]))[0];
    const capturedSources = await fs.readFile(join(directory, 'build-source.json'), 'utf8').then(value => JSON.parse(value)).catch(() => null);
    assert.equal(inspect.Config.User, '10001:10001'); assert.equal(inspect.HostConfig.ReadonlyRootfs, true);
    assert.deepEqual(inspect.HostConfig.CapDrop, ['ALL']); assert(inspect.HostConfig.SecurityOpt.includes('no-new-privileges:true'));
    assert.equal(inspect.HostConfig.Memory, 1024 ** 3); assert.equal(inspect.HostConfig.NanoCpus, 2 * 10 ** 9);
    assert.equal(inspect.HostConfig.PidsLimit, 128); assert.equal(inspect.HostConfig.RestartPolicy.Name, 'on-failure');
    assert.equal(inspect.HostConfig.RestartPolicy.MaximumRetryCount, 5); assert.equal(inspect.Config.StopTimeout, 30);
    assert.deepEqual(inspect.HostConfig.PortBindings, { '7443/tcp': [{ HostIp: '127.0.0.1', HostPort: '7443' }] });
    assert.equal(inspect.HostConfig.LogConfig.Config['max-size'], '10m'); assert.equal(inspect.HostConfig.LogConfig.Config['max-file'], '5');
    const mounts = inspect.Mounts.map((value: { Type: string; Destination: string; RW: boolean }) => ({ type: value.Type, destination: value.Destination, writable: value.RW }));
    assert.deepEqual(mounts.sort((a: { destination: string }, b: { destination: string }) => a.destination.localeCompare(b.destination)),
      [{ type: 'volume', destination: '/backups', writable: true }, { type: 'volume', destination: '/data', writable: true }, { type: 'volume', destination: '/run/secrets/sft', writable: false },
        { type: 'volume', destination: '/security', writable: true }]);
    phases.deployment = { imageId: inspect.Image, image: inspect.Config.Image, uid: inspect.Config.User,
      sourceCapture: capturedSources?.imageId === inspect.Image ? capturedSources : null,
      readOnlyRoot: true, capabilitiesDropped: inspect.HostConfig.CapDrop, securityOpt: inspect.HostConfig.SecurityOpt,
      memoryBytes: inspect.HostConfig.Memory, nanoCpus: inspect.HostConfig.NanoCpus, pids: inspect.HostConfig.PidsLimit,
      restartPolicy: inspect.HostConfig.RestartPolicy, stopTimeoutSeconds: inspect.Config.StopTimeout,
      portBindings: inspect.HostConfig.PortBindings, mounts, logging: inspect.HostConfig.LogConfig,
      healthScope: 'Private maintenance socket with actual database/storage/event-loop and resource samples' };
    stage = 'isolation-probe';
    phases.isolation = JSON.parse(await docker([...composeArgs, 'exec', '-T', 'server', 'node', 'tools/container-isolation.mjs']));
    stage = 'upload';
    const sourcePath = join(scratch, '容器上传 样本.bin'), destination = join(scratch, '容器下载 样本.bin');
    const fixture = await fs.open(sourcePath, 'wx', 0o600), chunk = Buffer.alloc(65536);
    try {
      for (let offset = 0; offset < bytes;) {
        chunk.fill(Math.floor(offset / 65536) % 251); const length = Math.min(chunk.length, bytes - offset);
        let written = 0;
        while (written < length) { const result = await fixture.write(chunk, written, length - written, offset + written); assert(result.bytesWritten > 0); written += result.bytesWritten; }
        offset += length;
      }
      await fixture.sync();
    } finally { await fixture.close(); }
    const expected = await digest(sourcePath); assert.equal(expected.size, bytes);
    session = new SessionClient(); hashes = new HashPool({ workerUrl: pathToFileURL(resolve('dist/server/hash-worker.js')) });
    transfers = new TransferClient(session);
    await session.connect({ host: profile.host, port: profile.port, servername: profile.servername, trust });
    const login = await session.loginPassword(account.username, account.password), root = login.roots[0]; assert(root);
    const info = await fs.stat(sourcePath, { bigint: true }); source = await SourceFile.open(sourcePath, { dev: String(info.dev), ino: String(info.ino) });
    const upload = transfers.upload(source, root.dirId, `容器验收 ${randomUUID()}.bin`, { hashPool: hashes }); source = undefined;
    const uploaded = await upload.done; assert.equal(uploaded.state, 'COMPLETED'); assert(uploaded.file);
    assert.equal(uploaded.file.sha256, expected.sha256); assert.equal(uploaded.file.size, String(bytes));
    const isolationWithObject = JSON.parse(await docker([...composeArgs, 'exec', '-T', 'server', 'node', 'tools/container-isolation.mjs', uploaded.file.objectId]));
    assert.deepEqual(isolationWithObject.object, expected);
    phases.upload = { size: bytes, sha256: expected.sha256, state: uploaded.state, serverReadback: isolationWithObject.object };
    console.log(JSON.stringify({ stage: 'upload-and-independent-server-readback-passed', bytes }));
    await transfers.close(); transfers = undefined; await session.logout(); session = undefined;
    stage = 'restart';
    const restartAt = performance.now(); await docker([...composeArgs, 'restart', 'server']); await healthy();
    session = new SessionClient(); transfers = new TransferClient(session);
    await session.connect({ host: profile.host, port: profile.port, servername: profile.servername, trust });
    const afterRestart = await session.loginPassword(account.username, account.password); assert.equal(afterRestart.user?.userId, login.user?.userId);
    const listing = await session.listDirectory({ dirId: root.dirId });
    const entry = listing.entries.find(value => value.kind === 'file' && value.file.fileId === uploaded.file!.fileId);
    assert(entry?.kind === 'file'); assert.deepEqual(entry.file, uploaded.file);
    phases.restart = { durationMs: Math.round(performance.now() - restartAt), accountAndAclPersisted: true, publishedObjectStillListed: true };
    stage = 'download-after-restart';
    const parent = await fs.stat(scratch, { bigint: true });
    const selection: DownloadSelection = { destinationPath: destination, parentIdentity: { dev: String(parent.dev), ino: String(parent.ino) } };
    const channel = session.acquireTransferChannel(); assert(channel.serverIdentity);
    const download = transfers.download(entry.file, selection, { hashPool: hashes, profileId: profile.id, serverIdentity: channel.serverIdentity,
      onBinding: async binding => {
        const index = await fs.open(join(scratch, 'recovery-index.json'), 'wx', 0o600);
        try { await index.writeFile(JSON.stringify({ selection, binding })); await index.sync(); } finally { await index.close(); }
        const parentHandle = await fs.open(scratch, constants.O_RDONLY | constants.O_DIRECTORY);
        try { await parentHandle.sync(); } finally { await parentHandle.close(); }
      } });
    const downloaded = await download.done; assert.equal(downloaded.task.state, 'COMPLETED'); assert.equal(downloaded.receiptAcknowledged, true);
    const local = await digest(destination); assert.deepEqual(local, expected);
    phases.downloadAfterRestart = { state: downloaded.task.state, receiptAcknowledged: true, localReadback: local, sourceServerDownloadSha256Equal: true };
    await transfers.close(); transfers = undefined; await session.logout(); session = undefined;
    stage = 'final-isolation';
    phases.finalIsolation = JSON.parse(await docker([...composeArgs, 'exec', '-T', 'server', 'node', 'tools/container-isolation.mjs', uploaded.file.objectId]));
    status = 'passed';
  } catch (error) {
    failureStage = stage;
    const value = (error as { code?: unknown }).code;
    failure = typeof value === 'string' && /^[A-Z0-9_]{1,64}$/.test(value) ? value : 'CONTAINER_ACCEPTANCE_FAILED';
    console.error(JSON.stringify({ status: 'failed', stage, code: failure, detail: error instanceof assert.AssertionError ? error.message : undefined }));
  } finally {
    await source?.close(); await transfers?.close(); session?.disconnect(); await hashes?.close();
    try {
      const stopAt = performance.now(); await docker([...composeArgs, 'stop', 'server']);
      if (containerId) {
        const state = JSON.parse(await docker(['inspect', '--format', '{{json .State}}', containerId]));
        assert.equal(state.Running, false); assert.equal(state.ExitCode, 0); assert.equal(state.OOMKilled, false);
        phases.gracefulStop = { durationMs: Math.round(performance.now() - stopAt), exitCode: state.ExitCode, oomKilled: state.OOMKilled };
      }
    } catch { status = 'failed'; failure ??= 'CONTAINER_STOP_FAILED'; }
    await fs.rm(scratch, { recursive: true, force: true });
  }
  const evidence = { schemaVersion: 1, status, startedAt, finishedAt: new Date().toISOString(), durationMs: Math.round(performance.now() - start),
    command: 'node --import tsx tools/g3-container-acceptance.ts',
    scope: 'macOS client with real TLS -> Linux business container: isolation, upload, restart persistence, download, graceful stop. Not G3 overall or G5 stability acceptance.',
    client: { node: process.version, platform: process.platform, arch: process.arch }, phases, failureCode: failure, failureStage };
  await fs.mkdir(resolve('docs/验收证据'), { recursive: true }); await fs.writeFile(evidencePath, JSON.stringify(evidence, null, 2) + '\n');
  console.log(JSON.stringify({ status, evidence: 'docs/验收证据/G3-业务容器.json' }));
  if (status !== 'passed') process.exitCode = 1;
}
void main().catch(() => { console.error('CONTAINER_ACCEPTANCE_SETUP_FAILED'); process.exitCode = 1; });
