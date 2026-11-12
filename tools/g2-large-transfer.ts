/** Standalone acceptance: node --import tsx tools/g2-large-transfer.ts
 * Uses disposable local TLS material and streams exactly 1 GiB in each direction.
 * Deliberately excluded from the tests/*.test.* quick regression glob.
 */
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import * as fs from 'node:fs/promises';
import os from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { setTimeout as delay } from 'node:timers/promises';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { SftServer } from '../apps/server/src/server.js';
import { SessionClient } from '../packages/client/src/session.js';
import { TransferClient } from '../packages/client/src/transfers.js';
import { LIMITS } from '../packages/domain/src/limits.js';
import { PasswordService, createClientTrust } from '../packages/security/src/index.js';
import { SourceFile, type DownloadBinding, type DownloadSelection } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { createTlsFixture, type TlsFixture } from '../tests/helpers/tls-fixture.js';

const project = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const evidencePath = join(project, 'docs/验收证据/G2-1GiB-双向.json');
const execute = promisify(execFile);
const bytes = 1024 ** 3, chunkBytes = 64 * 1024;
const command = 'node --import tsx tools/g2-large-transfer.ts';
const elapsed = (since: number): number => Math.round((performance.now() - since) * 100) / 100;
const errorCode = (error: unknown): string => {
  const value = (error as { code?: unknown } | null)?.code;
  return typeof value === 'string' && /^[A-Z][A-Z0-9_]{0,63}$/.test(value) ? value : 'ACCEPTANCE_FAILED';
};
async function fingerprint(): Promise<{ sha256: string; fileCount: number; gitCommit: string | null }> {
  const files: string[] = [];
  async function visit(path: string): Promise<void> {
    const info = await fs.lstat(path); assert(!info.isSymbolicLink());
    if (info.isDirectory()) for (const name of (await fs.readdir(path)).sort()) await visit(join(path, name));
    else if (info.isFile() && /\.(ts|json)$/.test(path)) files.push(path);
  }
  for (const part of ['apps/server/src', 'packages/client/src', 'packages/domain/src', 'packages/protocol/src',
    'packages/security/src', 'packages/storage/src', 'packages/transport/src', 'tools/g2-large-transfer.ts',
    'tests/helpers/tls-fixture.ts', 'package.json', 'package-lock.json']) await visit(join(project, part));
  const hash = createHash('sha256');
  for (const path of files.sort()) { hash.update(relative(project, path)); hash.update('\0'); hash.update(await fs.readFile(path)); hash.update('\0'); }
  let gitCommit: string | null = null;
  try { gitCommit = (await execute('git', ['rev-parse', 'HEAD'], { cwd: project })).stdout.trim(); } catch { /* Digest still binds local sources. */ }
  return { sha256: hash.digest('hex'), fileCount: files.length, gitCommit };
}
async function createFixture(path: string, signal: AbortSignal): Promise<string> {
  const file = await fs.open(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600);
  const chunk = Buffer.alloc(chunkBytes), hash = createHash('sha256');
  for (let index = 0; index < chunk.length; index++) chunk[index] = index % 251;
  try {
    for (let offset = 0; offset < bytes; offset += chunkBytes) {
      signal.throwIfAborted(); chunk.writeBigUInt64LE(BigInt(offset / chunkBytes), 0);
      let position = 0;
      while (position < chunk.length) {
        const result = await file.write(chunk, position, chunk.length - position, offset + position);
        assert(result.bytesWritten > 0); position += result.bytesWritten;
      }
      hash.update(chunk);
    }
    await file.sync(); assert.equal((await file.stat()).size, bytes);
    return hash.digest('hex');
  } finally { chunk.fill(0); await file.close(); }
}
/** Independent sequential readback, separate from both protocol and HashPool. */
async function independentDigest(path: string, signal: AbortSignal): Promise<{ size: number; sha256: string }> {
  const file = await fs.open(path, constants.O_RDONLY | constants.O_NOFOLLOW), chunk = Buffer.alloc(chunkBytes), hash = createHash('sha256');
  try {
    const before = await file.stat({ bigint: true }); assert(before.isFile()); let offset = 0;
    for (;;) {
      signal.throwIfAborted(); const { bytesRead } = await file.read(chunk, 0, chunk.length, offset);
      if (!bytesRead) break;
      offset += bytesRead; assert(offset <= bytes); hash.update(chunk.subarray(0, bytesRead));
    }
    const after = await file.stat({ bigint: true });
    for (const key of ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs'] as const) assert.equal(after[key], before[key]);
    assert.equal(offset, bytes); return { size: offset, sha256: hash.digest('hex') };
  } finally { chunk.fill(0); await file.close(); }
}
async function until(predicate: () => boolean, timeout = 10_000): Promise<void> {
  const deadline = performance.now() + timeout;
  while (!predicate()) { assert(performance.now() < deadline, 'Cleanup did not settle'); await delay(20); }
}
async function main(): Promise<void> {
  process.chdir(project);
  const runStart = performance.now(), startedAt = new Date().toISOString(), controller = new AbortController();
  let tls: TlsFixture | undefined, database: DatabaseClient | undefined, server: SftServer | undefined;
  let session: SessionClient | undefined, transfers: TransferClient | undefined, hashes: HashPool | undefined, source: SourceFile | undefined;
  let stage = 'preflight', status = 'failed', failure: string | null = null, progress = 0;
  const phases: Record<string, unknown> = {}, cleanup: Record<string, unknown> = {}, cleanupErrors: string[] = [];
  const logCounts: Record<string, number> = {};
  const code = await fingerprint();
  const peaks = { rssBytes: 0, mainHeapUsedBytes: 0, mainExternalBytes: 0, mainArrayBuffersBytes: 0 };
  const byStage: Record<string, typeof peaks & { samples: number }> = {};
  function sample(): void {
    const memory = process.memoryUsage(), record = byStage[stage] ??= { rssBytes: 0, mainHeapUsedBytes: 0, mainExternalBytes: 0, mainArrayBuffersBytes: 0, samples: 0 };
    const values = { rssBytes: memory.rss, mainHeapUsedBytes: memory.heapUsed, mainExternalBytes: memory.external, mainArrayBuffersBytes: memory.arrayBuffers };
    for (const key of Object.keys(values) as (keyof typeof values)[]) { peaks[key] = Math.max(peaks[key], values[key]); record[key] = Math.max(record[key], values[key]); }
    record.samples++;
  }
  const memoryTimer = setInterval(sample, 250);
  const progressTimer = setInterval(() => console.log(JSON.stringify({ stage, progressBytes: progress, totalBytes: bytes, elapsedMs: elapsed(runStart) })), 10_000);
  const stop = (): void => { controller.abort(); session?.disconnect('ACCEPTANCE_INTERRUPTED'); };
  process.once('SIGINT', stop); process.once('SIGTERM', stop);
  const deadline = setTimeout(stop, 15 * 60_000);
  let diskBefore: { availableBytes: number; requiredBytes: number } | null = null;
  const setStage = (value: string): void => { sample(); stage = value; progress = 0; sample(); console.log(JSON.stringify({ stage })); };
  try {
    await fs.mkdir('.runtime', { recursive: true, mode: 0o700 });
    const runtime = await fs.lstat('.runtime'); assert(runtime.isDirectory() && !runtime.isSymbolicLink()); assert.equal(runtime.mode & 0o077, 0);
    const disk = await fs.statfs('.runtime'), availableBytes = disk.bavail * disk.bsize, requiredBytes = bytes * 3 + LIMITS.diskReserveBytes + 512 * 1024 ** 2;
    diskBefore = { availableBytes, requiredBytes }; assert(availableBytes >= requiredBytes, 'Insufficient disposable test space');
    tls = await createTlsFixture();
    await build({ entryPoints: { database: 'apps/server/src/db/worker.ts', hash: 'packages/storage/src/hash-worker.ts' },
      outdir: tls.directory, outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
    const databaseWorker = pathToFileURL(join(tls.directory, 'database.mjs')), hashWorker = pathToFileURL(join(tls.directory, 'hash.mjs'));
    const dataDir = join(tls.directory, 'server-data'), sourcePath = join(tls.directory, 'source-1GiB.bin'), destination = join(tls.directory, 'download-1GiB.bin');
    setStage('fixture-generation'); let start = performance.now();
    const expectedSha256 = await createFixture(sourcePath, controller.signal);
    phases.fixture = { bytes, chunkBytes, pattern: 'byte[i]=i%251; first eight bytes in each 64KiB chunk replaced with little-endian uint64 chunk index', sha256: expectedSha256, durationMs: elapsed(start) };
    setStage('server-and-authentication'); start = performance.now();
    database = new DatabaseClient(join(dataDir, 'metadata/metadata.db'), { workerUrl: databaseWorker });
    const passwords = new PasswordService(), secret = randomBytes(32).toString('base64url');
    let credential: Awaited<ReturnType<PasswordService['hash']>>;
    try { credential = await passwords.hash(Buffer.from(secret)); } finally { passwords.close(); }
    const user = await database.call('users.create', { username: 'large-test-user', credential });
    const directory = await database.call('directories.create', { parentId: null, name: '大文件验收目录' });
    await database.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: directory.dirId,
      actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
    server = new SftServer({ identity: tls, database, dataDir, hashWorkerUrl: hashWorker, port: 0,
      log: entry => { const key = `${entry.event}:${entry.code}`; logCounts[key] = (logCounts[key] ?? 0) + 1; } });
    session = new SessionClient(); hashes = new HashPool({ workerUrl: hashWorker });
    transfers = new TransferClient(session, { onProgress: value => { if (stage === 'upload') progress = value.durableOffset; },
      onDownloadProgress: value => { if (stage === 'download') progress = value.durableOffset; } });
    const address = await server.start();
    await session.connect({ ...address, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) });
    await session.loginPassword('large-test-user', secret);
    const initialConnectionId = session.snapshot().connectionId, channel = session.acquireTransferChannel(); assert(channel.serverIdentity);
    phases.connection = { durationMs: elapsed(start), transport: 'TLSv1.3 on loopback', verifiedLeafAndEndpointBinding: true, passwordAuthentication: true };
    setStage('upload'); start = performance.now();
    const info = await fs.stat(sourcePath, { bigint: true });
    source = await SourceFile.open(sourcePath, { dev: String(info.dev), ino: String(info.ino) });
    const upload = transfers.upload(source, directory.dirId, '一 GiB 验收文件.bin', { hashPool: hashes }); source = undefined;
    const uploaded = await upload.done; assert(uploaded.file); assert.equal(uploaded.state, 'COMPLETED');
    assert.equal(uploaded.file.size, String(bytes)); assert.equal(uploaded.file.sha256, expectedSha256); assert.equal(uploaded.durableOffset, String(bytes));
    phases.upload = { durationMs: elapsed(start), state: uploaded.state, size: Number(uploaded.file.size), sha256: uploaded.file.sha256,
      durableBytes: Number(uploaded.durableOffset), serverPublicationConfirmed: true };
    setStage('directory-listing'); start = performance.now();
    const listing = await session.listDirectory({ dirId: directory.dirId });
    const entry = listing.entries.find(value => value.kind === 'file' && value.file.fileId === uploaded.file!.fileId);
    assert(entry?.kind === 'file'); assert.deepEqual(entry.file, uploaded.file);
    phases.list = { durationMs: elapsed(start), fileCount: listing.entries.length, exactUploadedMetadata: true };
    setStage('download'); start = performance.now();
    const parent = await fs.stat(tls.directory, { bigint: true });
    const selection: DownloadSelection = { destinationPath: destination, parentIdentity: { dev: String(parent.dev), ino: String(parent.ino) } };
    let registered: DownloadBinding | null = null;
    const download = transfers.download(entry.file, selection, { hashPool: hashes, profileId: randomUUID(), serverIdentity: channel.serverIdentity,
      onBinding: async binding => {
        const index = await fs.open(join(tls!.directory, 'recovery-index.json'), 'wx', 0o600);
        try { await index.writeFile(JSON.stringify({ selection, binding })); await index.sync(); } finally { await index.close(); }
        const parentHandle = await fs.open(tls!.directory, constants.O_RDONLY | constants.O_DIRECTORY);
        try { await parentHandle.sync(); } finally { await parentHandle.close(); }
        registered = binding;
      } });
    const downloaded = await download.done;
    assert(registered); assert.equal(downloaded.task.state, 'COMPLETED'); assert.equal(downloaded.receiptAcknowledged, true);
    assert.equal(downloaded.receipt.sha256, expectedSha256); assert.equal(download.snapshot().durableOffset, bytes);
    const manifest = JSON.parse(await fs.readFile(join(tls.directory, `.sft-${downloaded.task.transferId}`, 'state.json'), 'utf8'));
    assert.equal(manifest.state, 'LOCAL_COMMITTED'); assert.equal(manifest.receiptAcknowledged, true); assert.equal(manifest.receiptId, downloaded.receipt.receiptId);
    const authoritative = await database.call('tasks.get', { userId: user.userId, expectedAuthVersion: user.authVersion, transferId: downloaded.task.transferId });
    assert.equal(authoritative.state, 'COMPLETED');
    phases.download = { durationMs: elapsed(start), size: bytes, state: downloaded.task.state, receiptAcknowledged: true,
      durableBytes: download.snapshot().durableOffset, durableLocalManifest: true, authoritativeServerReceipt: true };
    setStage('independent-readback'); start = performance.now();
    const local = await independentDigest(destination, controller.signal); assert.equal(local.sha256, expectedSha256);
    const remote = await independentDigest(join(dataDir, 'objects', uploaded.file.objectId.slice(0, 2), uploaded.file.objectId), controller.signal);
    assert.equal(remote.sha256, expectedSha256);
    phases.independentReadback = { durationMs: elapsed(start), reader: 'separate FileHandle.read with one 64KiB buffer; not HashPool or transfer metadata',
      sourceSha256AtCreation: expectedSha256, serverObject: remote, localDestination: local, allThreeSha256Equal: true };
    setStage('quiescence');
    await until(() => server!.stats().transfers?.activeTasks === 0 && server!.stats().transfers?.uploads === 0 && server!.stats().transfers?.downloads === 0);
    assert.equal(session.snapshot().connectionId, initialConnectionId); assert.equal(session.snapshot().state, 'authenticated');
    const transferStats = server.stats().transfers, clientStats = transfers.stats(), hashStats = hashes.stats();
    assert.equal(transferStats?.reservedBytes, 0); assert.equal(clientStats.active, 0); assert.equal(clientStats.queued, 0); assert.equal(clientStats.routes, 0);
    assert.equal(hashStats.pending, 0); assert.equal(hashStats.active, 0); assert.equal(hashStats.queued, 0);
    const stagingEntries = (await fs.readdir(join(dataDir, 'staging'))).length; assert.equal(stagingEntries, 0);
    const usage = await database.call('tasks.usage', { userId: user.userId });
    assert.equal(usage.reservedBytes, '0'); assert.equal(usage.serviceCleanupBytes, '0');
    const databaseHealth = await database.call('health', {}); assert.equal(databaseHealth.integrity, 'ok');
    phases.quiescence = { sameAuthenticatedConnectionThroughout: true, serverTransfers: transferStats, clientTransfers: clientStats,
      clientHashPool: hashStats, stagingEntries, storageUsage: usage, databaseHealth };
    status = 'passed';
  } catch (error) { failure = errorCode(error); console.error(JSON.stringify({ status: 'failed', stage, code: failure })); }
  finally {
    setStage('cleanup'); clearTimeout(deadline); process.removeListener('SIGINT', stop); process.removeListener('SIGTERM', stop);
    const attempt = async (name: string, operation: () => Promise<unknown>): Promise<void> => {
      try { await operation(); cleanup[name] = true; } catch (error) { cleanup[name] = false; cleanupErrors.push(`${name}:${errorCode(error)}`); }
    };
    await attempt('sourceClosed', async () => source?.close());
    await attempt('clientTransfersClosed', async () => transfers?.close()); session?.disconnect();
    await attempt('serverStopped', async () => server?.stop());
    await attempt('clientHashPoolClosed', async () => hashes?.close());
    await attempt('databaseClosed', async () => database?.close());
    if (server) { const value = server.stats(); cleanup.serverAfterStop = { ready: value.ready, admission: value.admission, authentication: value.authentication, transfers: value.transfers, peerCount: value.peers.length }; }
    if (hashes) cleanup.clientHashPoolAfterClose = hashes.stats();
    if (tls) {
      await attempt('disposableDirectoryRemoved', async () => tls!.cleanup());
      await attempt('directoryAbsent', async () => {
        const absent = await fs.lstat(tls!.directory).then(() => false, error => { if (error.code === 'ENOENT') return true; throw error; });
        assert(absent, 'Disposable directory still exists');
      });
    }
    sample(); clearInterval(memoryTimer); clearInterval(progressTimer);
    if (cleanupErrors.length) status = 'failed';
  }
  const endCode = await fingerprint();
  const evidence = { schemaVersion: 1, status, startedAt, finishedAt: new Date().toISOString(), durationMs: elapsed(runStart), command,
    scope: 'G2 serial 1GiB upload and download on one authenticated loopback TLS connection; no claim of long-duration stability or P1 data resumption',
    runtime: { node: process.versions.node, opensslLinkedToNode: process.versions.openssl, platform: process.platform, arch: process.arch,
      osRelease: os.release(), cpuModel: os.cpus()[0]?.model ?? null, logicalCpus: os.cpus().length, totalMemoryBytes: os.totalmem() },
    codeAtStart: code, codeAtEnd: endCode, sourceDigestUnchangedDuringRun: code.sha256 === endCode.sha256,
    expectedBytesPerDirection: bytes, chunkBytes, diskBefore, phases,
    memory: { sampleIntervalMs: 250, peaks, byStage,
      measurementScope: 'RSS covers this Node process including client, server, SQLite/hash workers; heap/external/arrayBuffers cover the main isolate only. Excludes transient OpenSSL/esbuild subprocesses and OS disk cache; sampled peaks are not continuous maxima.' },
    cleanup: { ...cleanup, errors: cleanupErrors }, serverLogCounts: logCounts, failureCode: failure };
  await fs.mkdir(dirname(evidencePath), { recursive: true });
  await fs.writeFile(evidencePath, `${JSON.stringify(evidence, null, 2)}\n`);
  console.log(JSON.stringify({ status, evidence: relative(project, evidencePath), durationMs: evidence.durationMs, peakRssBytes: peaks.rssBytes }));
  if (status !== 'passed') process.exitCode = 1;
}
await main().catch(error => { console.error(JSON.stringify({ status: 'failed', code: errorCode(error) })); process.exitCode = 1; });
