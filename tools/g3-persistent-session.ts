/** Independent real-time acceptance: node --import tsx tools/g3-persistent-session.ts
 * One authenticated TLS connection for >= 600 s, including >= 300 s with only
 * bidirectional heartbeat traffic. No fake clock and no shortened test mode.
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
import { MessageType } from '../packages/protocol/src/index.js';
import { PasswordService, createClientTrust } from '../packages/security/src/index.js';
import { SourceFile } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { WireConnection } from '../packages/transport/src/connection.js';
import { createTlsFixture, type TlsFixture } from '../tests/helpers/tls-fixture.js';

const project = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const evidencePath = join(project, 'docs/验收证据/G3-长连接.json');
const execute = promisify(execFile), totalMinimumMs = 600_000, idleMinimumMs = 300_000, chunkBytes = 64 * 1024;
const round = (value: number): number => Math.round(value * 100) / 100;
const digest = (value: Uint8Array | string): string => createHash('sha256').update(value).digest('hex');
function safeCode(error: unknown): string {
  const value = (error as { code?: unknown } | null)?.code;
  return typeof value === 'string' && /^[A-Z][A-Z0-9_]{0,63}$/.test(value) ? value : 'ACCEPTANCE_FAILED';
}
async function fingerprint() {
  const files: string[] = [];
  async function visit(path: string): Promise<void> {
    const value = await fs.lstat(path); assert(!value.isSymbolicLink());
    if (value.isDirectory()) for (const name of (await fs.readdir(path)).sort()) await visit(join(path, name));
    else if (value.isFile() && /\.(ts|json)$/.test(path)) files.push(path);
  }
  for (const part of ['apps/server/src', 'packages/client/src', 'packages/domain/src', 'packages/protocol/src',
    'packages/security/src', 'packages/storage/src', 'packages/transport/src', 'tools/g3-persistent-session.ts',
    'tests/helpers/tls-fixture.ts', 'package.json', 'package-lock.json']) await visit(join(project, part));
  const hash = createHash('sha256');
  for (const path of files.sort()) { hash.update(relative(project, path)); hash.update('\0'); hash.update(await fs.readFile(path)); hash.update('\0'); }
  let gitCommit: string | null = null;
  try { gitCommit = (await execute('git', ['rev-parse', 'HEAD'], { cwd: project })).stdout.trim(); } catch { /* Source digest remains available. */ }
  return { sha256: hash.digest('hex'), fileCount: files.length, gitCommit };
}
async function writeFixture(path: string, size: number, tag: number): Promise<string> {
  const file = await fs.open(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600);
  const buffer = Buffer.alloc(chunkBytes), hash = createHash('sha256');
  try {
    for (let offset = 0; offset < size; offset += chunkBytes) {
      const count = Math.min(chunkBytes, size - offset);
      for (let index = 0; index < count; index++) buffer[index] = (offset / chunkBytes + index + tag) % 251;
      let written = 0;
      while (written < count) { const result = await file.write(buffer, written, count - written, offset + written); assert(result.bytesWritten > 0); written += result.bytesWritten; }
      hash.update(buffer.subarray(0, count));
    }
    await file.sync(); return hash.digest('hex');
  } finally { buffer.fill(0); await file.close(); }
}
async function independentReadback(path: string, expectedSize: number): Promise<string> {
  const file = await fs.open(path, constants.O_RDONLY | constants.O_NOFOLLOW), buffer = Buffer.alloc(chunkBytes), hash = createHash('sha256');
  try {
    const before = await file.stat({ bigint: true }); assert.equal(before.size, BigInt(expectedSize)); let offset = 0;
    for (;;) {
      const { bytesRead } = await file.read(buffer, 0, buffer.length, offset); if (!bytesRead) break;
      offset += bytesRead; assert(offset <= expectedSize); hash.update(buffer.subarray(0, bytesRead));
    }
    const after = await file.stat({ bigint: true }); assert.equal(offset, expectedSize);
    for (const key of ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs'] as const) assert.equal(after[key], before[key]);
    return hash.digest('hex');
  } finally { buffer.fill(0); await file.close(); }
}
async function main(): Promise<void> {
  process.chdir(project); const runStart = performance.now(), startedAt = new Date().toISOString(), sourceAtStart = await fingerprint();
  let tls: TlsFixture | undefined, db: DatabaseClient | undefined, server: SftServer | undefined;
  let session: SessionClient | undefined, transfers: TransferClient | undefined, hashes: HashPool | undefined;
  let phase = 'setup', sessionStart = 0, status = 'failed', failureCode: string | null = null, interruption = false;
  let expectedConnectionId: string | null = null, expectedUserId: string | null = null;
  const cycles: unknown[] = [], idleWindows: unknown[] = [], observations: unknown[] = [], cleanup: Record<string, unknown> = {}, cleanupErrors: string[] = [];
  const logCounts: Record<string, number> = {};
  const counters = { businessRequests: 0, businessResponses: 0, businessEvents: 0, pingRequests: 0, pingResponses: 0 };
  const request = WireConnection.prototype.request, respond = WireConnection.prototype.respond, event = WireConnection.prototype.event;
  // Observe type counts only; forwarding preserves arguments, result and timing.
  // No payload, credentials or response contents are retained.
  WireConnection.prototype.request = function(...args) {
    if (args[0] === MessageType.PING) counters.pingRequests++; else counters.businessRequests++;
    return request.apply(this, args);
  };
  WireConnection.prototype.respond = function(...args) {
    if ((args[2]?.type ?? args[0].header.type) === MessageType.PING) counters.pingResponses++; else counters.businessResponses++;
    return respond.apply(this, args);
  };
  WireConnection.prototype.event = function(...args) { counters.businessEvents++; return event.apply(this, args); };
  const stop = (): void => { interruption = true; session?.disconnect('ACCEPTANCE_INTERRUPTED'); };
  process.once('SIGINT', stop); process.once('SIGTERM', stop);
  const overallDeadline = setTimeout(stop, 15 * 60_000);
  const progressTimer = setInterval(() => {
    console.log(JSON.stringify({ phase, elapsedSessionMs: sessionStart ? round(performance.now() - sessionStart) : null,
      clientHeartbeat: session?.snapshot().heartbeat ?? null, serverHeartbeat: server?.stats().peers[0]?.heartbeat ?? null }));
  }, 15_000);
  function checkSession(): void {
    assert(!interruption, 'Acceptance interrupted'); assert(session && server);
    const current = session.snapshot(), peers = server.stats().peers;
    assert.equal(current.state, 'authenticated'); assert.equal(current.connectionId, expectedConnectionId); assert.equal(current.user?.userId, expectedUserId);
    assert.equal(peers.length, 1); assert.equal(peers[0]?.connectionId, expectedConnectionId);
    assert.equal(server.stats().authentication.authenticated, 1);
  }
  function snapshot() {
    checkSession();
    const current = session!.snapshot(), state = server!.stats();
    return { at: new Date().toISOString(), elapsedSessionMs: round(performance.now() - sessionStart),
      connectionFingerprint: digest(current.connectionId!), userFingerprint: digest(current.user!.userId), authenticated: true,
      clientHeartbeat: current.heartbeat, serverHeartbeat: state.peers[0]!.heartbeat,
      counters: { ...counters }, transfers: state.transfers };
  }
  async function realWait(deadline: number): Promise<void> {
    while (performance.now() < deadline) {
      checkSession(); await delay(Math.min(1_000, Math.max(1, deadline - performance.now())));
    }
    checkSession();
  }
  async function waitQuiescent(): Promise<void> {
    const deadline = performance.now() + 10_000;
    while (server!.stats().transfers?.activeTasks !== 0 || server!.stats().transfers?.pending !== 0
      || server!.stats().transfers?.uploads !== 0 || server!.stats().transfers?.downloads !== 0) {
      checkSession(); assert(performance.now() < deadline, 'Transfers did not quiesce'); await delay(20);
    }
    assert.equal(server!.stats().transfers?.reservedBytes, 0);
    assert.deepEqual(transfers!.stats(), { active: 0, queued: 0, routes: 0, prefixDigests: 0, closed: false });
  }
  try {
    tls = await createTlsFixture();
    await build({ entryPoints: { database: 'apps/server/src/db/worker.ts', hash: 'packages/storage/src/hash-worker.ts' },
      outdir: tls.directory, outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
    const dataDir = join(tls.directory, 'data'), workerUrl = pathToFileURL(join(tls.directory, 'database.mjs')), hashWorkerUrl = pathToFileURL(join(tls.directory, 'hash.mjs'));
    db = new DatabaseClient(join(dataDir, 'metadata/metadata.db'), { workerUrl });
    const password = randomBytes(32).toString('base64url'), kdf = new PasswordService();
    let credential: Awaited<ReturnType<PasswordService['hash']>>;
    try { credential = await kdf.hash(Buffer.from(password)); } finally { kdf.close(); }
    const user = await db.call('users.create', { username: 'persistent-test-user', credential });
    const root = await db.call('directories.create', { parentId: null, name: '长连接验收' });
    await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: root.dirId,
      actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
    server = new SftServer({ identity: tls, database: db, dataDir, hashWorkerUrl, port: 0,
      log: entry => { const key = `${entry.event}:${entry.code}`; logCounts[key] = (logCounts[key] ?? 0) + 1; } });
    session = new SessionClient(); hashes = new HashPool({ workerUrl: hashWorkerUrl }); transfers = new TransferClient(session);
    const address = await server.start();
    await session.connect({ ...address, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) });
    await session.loginPassword('persistent-test-user', password);
    sessionStart = performance.now(); expectedConnectionId = session.snapshot().connectionId; expectedUserId = user.userId;
    const profileId = randomUUID(); observations.push({ point: 'authenticated', ...snapshot() });
    async function exercise(label: string, ordinal: number): Promise<void> {
      phase = label; checkSession(); const start = performance.now(), size = 1024 * 1024 + ordinal;
      const sourcePath = join(tls!.directory, `source-${ordinal}.bin`), destinationPath = join(tls!.directory, `saved-${ordinal}.bin`);
      const expectedSha256 = await writeFixture(sourcePath, size, ordinal), stat = await fs.stat(sourcePath, { bigint: true });
      const source = await SourceFile.open(sourcePath, { dev: String(stat.dev), ino: String(stat.ino) });
      let upload;
      try { upload = transfers!.upload(source, root.dirId, `${label} 中文 文件.bin`, { hashPool: hashes! }); }
      catch (error) { await source.close(); throw error; }
      const uploaded = await upload.done; assert(uploaded.file); assert.equal(uploaded.state, 'COMPLETED'); assert.equal(uploaded.file.sha256, expectedSha256);
      const list = await session!.listDirectory({ dirId: root.dirId }), entry = list.entries.find(value => value.kind === 'file' && value.file.fileId === uploaded.file!.fileId);
      assert(entry?.kind === 'file'); assert.deepEqual(entry.file, uploaded.file);
      const parent = await fs.stat(tls!.directory, { bigint: true }), serverIdentity = session!.acquireTransferChannel().serverIdentity; assert(serverIdentity);
      const downloaded = await transfers!.download(entry.file, { destinationPath, parentIdentity: { dev: String(parent.dev), ino: String(parent.ino) } },
        { hashPool: hashes!, profileId, serverIdentity }).done;
      assert.equal(downloaded.task.state, 'COMPLETED'); assert.equal(downloaded.receiptAcknowledged, true);
      const localSha256 = await independentReadback(destinationPath, size);
      const remoteSha256 = await independentReadback(join(dataDir, 'objects', uploaded.file.objectId.slice(0, 2), uploaded.file.objectId), size);
      assert.equal(localSha256, expectedSha256); assert.equal(remoteSha256, expectedSha256);
      await waitQuiescent(); checkSession();
      cycles.push({ label, ordinal, elapsedSessionMsAtStart: round(start - sessionStart), durationMs: round(performance.now() - start), size,
        uploadState: uploaded.state, downloadState: downloaded.task.state, receiptAcknowledged: true, listedExactUploadedFile: true,
        expectedSha256, serverObjectSha256: remoteSha256, localDownloadSha256: localSha256, hashesEqual: true,
        sameConnectionAndUser: true, resourcesAfter: server!.stats().transfers });
      observations.push({ point: label, ...snapshot() });
      console.log(JSON.stringify({ phase, status: 'cycle-passed', elapsedSessionMs: round(performance.now() - sessionStart) }));
    }
    await exercise('initial', 1);
    phase = 'idle-heartbeats-only'; await waitQuiescent();
    const idleStart = performance.now(), beforeIdle = snapshot();
    await realWait(idleStart + idleMinimumMs + 50);
    const idleDuration = performance.now() - idleStart, afterIdle = snapshot();
    assert(idleDuration >= idleMinimumMs);
    for (const key of ['businessRequests', 'businessResponses', 'businessEvents'] as const) assert.equal(afterIdle.counters[key], beforeIdle.counters[key]);
    assert(afterIdle.clientHeartbeat!.received - beforeIdle.clientHeartbeat!.received >= 19);
    assert(afterIdle.serverHeartbeat!.received - beforeIdle.serverHeartbeat!.received >= 19);
    idleWindows.push({ label: 'mandatory-300-second-business-idle', durationMs: round(idleDuration), before: beforeIdle, after: afterIdle,
      businessRequestDelta: 0, businessResponseDelta: 0, businessEventDelta: 0, bidirectionalHeartbeatContinued: true });
    await exercise('after-idle', 2);
    phase = 'maintaining-original-session';
    await realWait(sessionStart + totalMinimumMs + 100);
    await exercise('after-600-seconds', 3);
    const final = snapshot(); assert(final.elapsedSessionMs >= totalMinimumMs);
    assert(final.clientHeartbeat!.received >= 39); assert(final.serverHeartbeat!.received >= 39);
    assert.equal(logCounts['TLS_CONNECTED:OK'], 1); assert.equal(logCounts['AUTHENTICATED:OK'], 1);
    assert.equal((await fs.readdir(join(dataDir, 'staging'))).length, 0);
    const usage = await db.call('tasks.usage', { userId: user.userId }); assert.equal(usage.reservedBytes, '0'); assert.equal(usage.serviceCleanupBytes, '0');
    const health = await db.call('health', {}); assert.equal(health.integrity, 'ok');
    observations.push({ point: 'final', ...final, stagingEntries: 0, storageUsage: usage, databaseHealth: health });
    status = 'passed';
  } catch (error) { failureCode = safeCode(error); console.error(JSON.stringify({ phase, status: 'failed', code: failureCode })); }
  finally {
    phase = 'cleanup'; clearTimeout(overallDeadline); process.removeListener('SIGINT', stop); process.removeListener('SIGTERM', stop);
    const attempt = async (name: string, operation: () => Promise<unknown>): Promise<void> => {
      try { await operation(); cleanup[name] = true; } catch (error) { cleanup[name] = false; cleanupErrors.push(`${name}:${safeCode(error)}`); }
    };
    await attempt('transfersClosed', async () => transfers?.close()); session?.disconnect();
    await attempt('serverStopped', async () => server?.stop()); await attempt('hashPoolClosed', async () => hashes?.close()); await attempt('databaseClosed', async () => db?.close());
    if (server) { const value = server.stats(); cleanup.serverAfterStop = { ready: value.ready, peerCount: value.peers.length, authentication: value.authentication, transfers: value.transfers }; }
    if (hashes) cleanup.clientHashPoolAfterClose = hashes.stats();
    if (tls) {
      await attempt('disposableDirectoryRemoved', async () => tls!.cleanup());
      await attempt('directoryAbsent', async () => { const absent = await fs.lstat(tls!.directory).then(() => false, error => { if (error.code === 'ENOENT') return true; throw error; }); assert(absent); });
    }
    clearInterval(progressTimer);
    WireConnection.prototype.request = request; WireConnection.prototype.respond = respond; WireConnection.prototype.event = event;
    if (cleanupErrors.length) status = 'failed';
  }
  const sourceAtEnd = await fingerprint();
  const evidence = { schemaVersion: 1, status, startedAt, finishedAt: new Date().toISOString(), totalRunDurationMs: round(performance.now() - runStart),
    command: 'node --import tsx tools/g3-persistent-session.ts', requiredAuthenticatedDurationMs: totalMinimumMs, requiredBusinessIdleMs: idleMinimumMs,
    timing: 'real monotonic performance.now deadlines and real setTimeout waits; no fake clock or shortened mode',
    scope: 'single authenticated loopback TLS session, three serial functional cycles, one uninterrupted business-idle interval; not a two-hour mixed-load stability result',
    runtime: { node: process.versions.node, opensslLinkedToNode: process.versions.openssl, platform: process.platform, arch: process.arch,
      osRelease: os.release(), cpuModel: os.cpus()[0]?.model ?? null },
    sourceAtStart, sourceAtEnd, sourceDigestUnchangedDuringRun: sourceAtStart.sha256 === sourceAtEnd.sha256,
    observationMethod: 'forward-only wrappers count all WireConnection request/respond/event types from both endpoints; bodies are not retained. Local stats reads and DB maintenance do not create business network traffic.',
    cycles, idleWindows, observations, serverLogCounts: logCounts, finalWireTypeCounters: counters, cleanup: { ...cleanup, errors: cleanupErrors }, failureCode };
  await fs.mkdir(dirname(evidencePath), { recursive: true }); await fs.writeFile(evidencePath, `${JSON.stringify(evidence, null, 2)}\n`);
  console.log(JSON.stringify({ status, evidence: relative(project, evidencePath), totalRunDurationMs: evidence.totalRunDurationMs }));
  if (status !== 'passed') process.exitCode = 1;
}
await main().catch(error => { console.error(JSON.stringify({ status: 'failed', code: safeCode(error) })); process.exitCode = 1; });
