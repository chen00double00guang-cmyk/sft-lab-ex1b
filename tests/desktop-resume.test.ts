import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { after, before, test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { SftServer } from '../apps/server/src/server.js';
import { TaskIndex } from '../apps/desktop/src/download-index.js';
import { DesktopUploadController } from '../apps/desktop/src/upload-controller.js';
import { DesktopDownloadController } from '../apps/desktop/src/download-controller.js';
import type { AuthorizedDownload, AuthorizedUpload, SelectionScope, UploadTaskView, DownloadTaskView } from '../apps/desktop/src/shared.js';
import { SessionClient } from '../packages/client/src/session.js';
import { TransferClient, type UploadProgress, type DownloadProgress } from '../packages/client/src/transfers.js';
import { MessageType, type TransferFile, type UploadTaskSnapshot } from '../packages/protocol/src/index.js';
import { PasswordService, createClientTrust } from '../packages/security/src/index.js';
import { SourceFile } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { createTlsFixture, type TlsFixture } from './helpers/tls-fixture.js';
import type { DesktopCrashConfig } from './helpers/crash-desktop-client.js';

let tls: TlsFixture, workerUrl: URL, hashWorkerUrl: URL, credential: Awaited<ReturnType<PasswordService['hash']>>;
const password = 'desktop-index-fixture-password';
const digest = (value: Uint8Array) => createHash('sha256').update(value).digest('hex');
before(async () => {
  tls = await createTlsFixture();
  await build({ entryPoints: { db: 'apps/server/src/db/worker.ts', hash: 'packages/storage/src/hash-worker.ts', client: 'tests/helpers/crash-desktop-client.ts' },
    outdir: tls.directory, outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(join(tls.directory, 'db.mjs')); hashWorkerUrl = pathToFileURL(join(tls.directory, 'hash.mjs'));
  const passwords = new PasswordService(); credential = await passwords.hash(Buffer.from(password)); passwords.close();
});
after(async () => { await tls?.cleanup(); });
async function until(predicate: () => boolean | Promise<boolean>, timeout = 7000): Promise<void> {
  const deadline = performance.now() + timeout;
  while (performance.now() < deadline) { if (await predicate()) return; await delay(10); }
  assert.fail('Desktop upload did not reach the expected persistent boundary');
}
async function fixture(t: TestContext) {
  const directory = await fs.mkdtemp(join(tls.directory, 'desktop-resume-')), dataDir = join(directory, 'data');
  const db = new DatabaseClient(join(dataDir, 'metadata/metadata.db'), { workerUrl, resources: { maxPayloadBytes: 32771 } });
  const user = await db.call('users.create', { username: 'alice', credential });
  const root = await db.call('directories.create', { parentId: null, name: 'desktop resume' });
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: root.dirId,
    actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  const hashes = new HashPool({ workerUrl: hashWorkerUrl });
  const server = new SftServer({ identity: tls, database: db, dataDir, hashWorkerUrl, port: 0, enableResume: true });
  const address = await server.start(), session = new SessionClient(undefined, { enableResume: true }), profileId = randomUUID();
  const connection = { ...address, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) };
  let index = await TaskIndex.open(join(directory, 'index')), openCalls = 0;
  const controls = { dropBeginReply: false, dataBytes: 0, begins: 0, resumes: 0, downloadBegins: 0, downloadDataBytes: 0, downloadWindows: 0 };
  const acquire = session.acquireTransferChannel.bind(session);
  session.acquireTransferChannel = () => {
    const channel = acquire(); return { ...channel,
      request: (type, metadata, options) => {
        if (type === MessageType.UPLOAD_BEGIN) controls.begins++;
        if (type === MessageType.DOWNLOAD_BEGIN) controls.downloadBegins++;
        if (type === MessageType.RESUME) controls.resumes++;
        return channel.request(type, metadata, { ...options, onResponse: frame => {
          if (type === MessageType.UPLOAD_BEGIN && frame.header.type !== MessageType.ERROR && controls.dropBeginReply) {
            controls.dropBeginReply = false; session.disconnect('CONNECTION_CLOSED'); return;
          }
          options?.onResponse?.(frame);
        } });
      },
      event: (type, metadata, options) => {
        if (type === MessageType.DATA) controls.dataBytes += options.payload!.byteLength;
        if (type === MessageType.WINDOW) controls.downloadWindows++;
        return channel.event(type, metadata, options);
      },
    };
  };
  const attach = session.attachTransferHandler.bind(session);
  session.attachTransferHandler = (handler, request) => attach(frame => {
    if (frame.header.type === MessageType.DATA) controls.downloadDataBytes += frame.payload.byteLength;
    return handler(frame);
  }, request);
  const controllers: DesktopUploadController[] = [], engines: TransferClient[] = [];
  const downloadControllers: DesktopDownloadController[] = [];
  const identity = () => ({ profileId, userId: user.userId, serverIdentity: acquire().serverIdentity! });
  const scope = (): SelectionScope | null => session.snapshot().state === 'authenticated'
    ? { profileId, userId: user.userId, connectionId: session.snapshot().connectionId!, agentPid: process.pid } : null;
  function controller(observer?: (value: UploadProgress) => void) {
    const value = new DesktopUploadController({ scope, identity, index, resumeEnabled: () => acquire().resume === true,
      onChange: () => undefined, hashPool: { hash: hashes.hash.bind(hashes), runBounded: hashes.runBounded.bind(hashes), close: async () => undefined },
      openSource: async (...args) => { openCalls++; return SourceFile.open(...args); },
      createEngine: onProgress => {
        const engine = new TransferClient(session, { onProgress: value => { onProgress(value); observer?.(value); } });
        engines.push(engine); return engine;
      } });
    controllers.push(value); return value;
  }
  function downloadController(observer?: (value: DownloadProgress) => void) {
    const engine = new TransferClient(session, { onDownloadProgress: progress => { value.progress(progress); observer?.(progress); } });
    const value = new DesktopDownloadController({ scope, identity, engine, index, hashPool: hashes, resumeEnabled: () => acquire().resume === true,
      onChange: () => undefined });
    downloadControllers.push(value); engines.push(engine); return { controller: value, engine };
  }
  async function login() { await session.connect(connection); await session.loginPassword('alice', password); }
  async function input(content: Buffer, operationId: string = randomUUID(), name = `${randomUUID()}.bin`): Promise<AuthorizedUpload> {
    const path = join(directory, randomUUID()); await fs.writeFile(path, content, { mode: 0o600 });
    const info = await fs.stat(path, { bigint: true });
    return { operationId, name, dirId: root.dirId, path, identity: { dev: String(info.dev), ino: String(info.ino) }, size: content.length, scope: scope()! };
  }
  async function downloadInput(file: TransferFile): Promise<AuthorizedDownload> {
    const parent = await fs.mkdtemp(join(directory, 'saved-')), info = await fs.stat(parent, { bigint: true });
    return { operationId: randomUUID(), file, scope: scope()!, selection: { destinationPath: join(parent, 'saved.bin'),
      parentIdentity: { dev: String(info.dev), ino: String(info.ino) } } };
  }
  async function seedFile(engine: TransferClient, content: Buffer): Promise<TransferFile> {
    const selected = await input(content), source = await SourceFile.open(selected.path, selected.identity);
    const completed = await engine.upload(source, root.dirId, selected.name, { hashPool: hashes }).done; assert(completed.file); return completed.file;
  }
  async function reopen() { await index.close(); index = await TaskIndex.open(join(directory, 'index')); }
  const task = (transferId: string) => db.call('tasks.get', { userId: user.userId, expectedAuthVersion: 1, transferId });
  t.after(async () => { session.disconnect(); await Promise.all(controllers.map(value => value.close()));
    await Promise.all(downloadControllers.map(value => value.close()));
    await Promise.all(engines.map(value => value.close())); await index.close(); await server.stop(); await hashes.close(); await db.close(); });
  await login();
  return { directory, dataDir, db, server, hashes, user, root, session, identity, scope, connection, controls, controller, downloadController, downloadInput, seedFile, input, login, reopen, task,
    get index() { return index; }, get openCalls() { return openCalls; } };
}
async function paused(f: Awaited<ReturnType<typeof fixture>>, content = Buffer.alloc(524411, 0x61)) {
  let pausing: Promise<UploadTaskView> | undefined;
  const controller = f.controller(value => {
    if (value.phase === 'TRANSFERRING' && value.sentBytes >= 65542 && !pausing) pausing = controller.pause(value.clientOperationId);
  });
  await controller.restore(); const input = await f.input(content); controller.accept(input);
  await until(() => !!pausing); const view = await pausing!;
  assert.equal(view.phase, 'PAUSED'); const entry = (await f.index.listUploads(f.identity()))[0]!;
  assert.equal(entry.serverTask?.state, 'PAUSED'); assert.equal(entry.serverTask?.durableOffset, '65542');
  return { controller, input, content, entry };
}

test('desktop upload reopens the real index and resumes the original task only after a fresh source grant', { timeout: 20000 }, async t => {
  const f = await fixture(t), original = await paused(f), originalConnectionId = f.session.snapshot().connectionId;
  assert.equal(JSON.stringify(original.entry).includes(original.input.path), false);
  await original.controller.close(); await f.reopen(); await f.session.logout(); await f.login();
  const opens = f.openCalls, controller = f.controller(); await controller.restore();
  assert.equal(f.openCalls, opens); assert.equal(controller.snapshot()[0]?.phase, 'PAUSED');
  assert.equal(JSON.stringify(controller.snapshot()).includes(original.input.path), false);
  assert.throws(() => controller.resume(original.input), { code: 'SELECTION_SCOPE' });
  f.controls.dataBytes = 0;
  const fresh = await f.input(original.content, original.input.operationId, original.input.name); controller.resume(fresh);
  await until(() => controller.snapshot()[0]?.phase === 'COMPLETED');
  const completed = await f.task(original.entry.serverTask!.transferId) as UploadTaskSnapshot; assert(completed.file);
  const independent = digest(await fs.readFile(join(f.dataDir, 'objects', completed.file.objectId.slice(0, 2), completed.file.objectId)));
  assert.equal(independent, digest(original.content)); assert.equal(f.controls.begins, 1); assert.equal(f.controls.dataBytes, original.content.length - 65542);
  await until(async () => (await f.index.listUploads(f.identity())).length === 0);
  t.diagnostic(`DESKTOP_UPLOAD_INDEX_EVIDENCE ${JSON.stringify({ transferId: completed.transferId,
    interruption: 'controller-and-index-reopen', originalConnectionId, resumedConnectionId: f.session.snapshot().connectionId,
    originalEpoch: original.entry.serverTask!.leaseEpoch, resumedEpoch: completed.leaseEpoch, durableOffset: 65542,
    totalBytes: original.content.length, resumedDataBytes: f.controls.dataBytes, independentSha256: independent, state: completed.state })}`);
});

test('a lost BEGIN reply is discovered by original operation key and does not create a second remote task', { timeout: 20000 }, async t => {
  const f = await fixture(t), controller = f.controller(); await controller.restore();
  const selected = await f.input(Buffer.alloc(524411, 0x72)), identity = f.identity(); f.controls.dropBeginReply = true; controller.accept(selected);
  await until(() => f.session.snapshot().state === 'disconnected');
  await until(async () => (await f.index.listUploads(identity))[0]?.state === 'RECOVERY_REQUIRED');
  const disk = JSON.parse(await fs.readFile(join(f.directory, 'index/tasks-index.json'), 'utf8'));
  assert.equal(disk.entries[0].serverTask, null); assert.equal(f.controls.dataBytes, 0);
  await controller.close(); await f.reopen(); await f.login();
  const recovered = f.controller(); await recovered.restore(); const row = recovered.snapshot()[0]!;
  assert.equal(row.operationId, selected.operationId); assert(row.transferId); assert.equal(f.controls.begins, 1);
  recovered.resume(await f.input(Buffer.alloc(524411, 0x72), selected.operationId, selected.name));
  await until(() => recovered.snapshot()[0]?.phase === 'COMPLETED'); assert.equal(f.controls.begins, 1);
  assert.equal((await f.task(row.transferId)).clientOperationId, selected.operationId);
});

test('a changed newly authorized source is rejected without DATA and preserves the original recoverable task', { timeout: 20000 }, async t => {
  const f = await fixture(t), original = await paused(f); f.controls.dataBytes = 0;
  original.controller.resume(await f.input(Buffer.alloc(original.content.length, 0x7a), original.input.operationId, original.input.name));
  await until(() => original.controller.snapshot()[0]?.phase === 'FAILED');
  assert.equal(original.controller.snapshot()[0]?.code, 'SOURCE_CHANGED'); assert.equal(f.controls.dataBytes, 0);
  assert.equal(original.controller.snapshot()[0]?.durableBytes, original.entry.serverTask!.durableOffset);
  assert.equal(original.controller.snapshot()[0]?.transferId, original.entry.serverTask!.transferId);
  assert.equal(original.controller.snapshot()[0]?.canCancel, true);
  await until(async () => (await f.index.listUploads(f.identity()))[0]?.serverTask?.state === 'PAUSED');
  assert.equal((await f.task(original.entry.serverTask!.transferId)).state, 'PAUSED');
  original.controller.resume(await f.input(original.content, original.input.operationId, original.input.name));
  await until(() => original.controller.snapshot()[0]?.phase === 'COMPLETED');
});

test('a source validation failure still permits explicit cancellation of the original paused upload', { timeout: 20000 }, async t => {
  const f = await fixture(t), original = await paused(f); f.controls.dataBytes = 0;
  original.controller.resume(await f.input(Buffer.alloc(original.content.length, 0x7a), original.input.operationId, original.input.name));
  await until(() => original.controller.snapshot()[0]?.canResume === true && original.controller.snapshot()[0]?.code === 'SOURCE_CHANGED');
  const opens = f.openCalls;
  original.controller.command({ operationId: original.input.operationId, action: 'cancel' });
  await until(() => original.controller.snapshot()[0]?.phase === 'CANCELLED');
  await until(async () => (await f.index.listUploads(f.identity())).length === 0);
  assert.equal((await f.task(original.entry.serverTask!.transferId)).state, 'CANCELLED');
  assert.equal(f.openCalls, opens); assert.equal(f.controls.dataBytes, 0);
});

test('reset during an ordinary disconnect preserves the old identity index and never cancels its task', { timeout: 20000 }, async t => {
  const f = await fixture(t); let disconnected = false;
  const controller = f.controller(value => {
    if (value.phase === 'TRANSFERRING' && value.sentBytes >= 65542 && !disconnected) {
      disconnected = true; f.session.disconnect('CONNECTION_CLOSED'); controller.reset(true);
    }
  });
  await controller.restore(); const identity = f.identity(), selected = await f.input(Buffer.alloc(1048593, 0x55)); controller.accept(selected);
  await until(async () => (await f.index.listUploads(identity))[0]?.state === 'RECOVERY_REQUIRED');
  const entry = (await f.index.listUploads(identity))[0]!; assert(entry.serverTask); assert.deepEqual(controller.snapshot(), []);
  await until(async () => (await f.task(entry.serverTask!.transferId)).state === 'INTERRUPTED');
  for (const changed of [{ ...identity, profileId: randomUUID() }, { ...identity, userId: randomUUID() }, { ...identity, serverIdentity: '0'.repeat(64) }]) {
    assert.deepEqual(await f.index.listUploads(changed), []);
  }
});

test('desktop download keeps its paused manifest and reopens the original binding on a new connection', { timeout: 20000 }, async t => {
  const f = await fixture(t), content = Buffer.alloc(2097275, 0x29); let pausing: Promise<DownloadTaskView> | undefined;
  const original = f.downloadController(value => {
    if (value.phase === 'TRANSFERRING' && value.receivedBytes >= 65542 && !pausing) pausing = original.controller.pause(value.clientOperationId);
  });
  const file = await f.seedFile(original.engine, content), selected = await f.downloadInput(file);
  await original.controller.restore(); const originalConnectionId = f.session.snapshot().connectionId;
  original.controller.accept(selected); await until(() => !!pausing); const paused = await pausing!;
  assert.equal(paused.phase, 'PAUSED'); assert.equal(paused.canRecover, true);
  const entry = (await f.index.list(f.identity()))[0]!; assert.equal(entry.state, 'PAUSED'); assert(entry.binding);
  const before = JSON.parse(await fs.readFile(join(selected.selection.destinationPath, '..', `.sft-${entry.binding.transferId}`, 'state.json'), 'utf8'));
  assert.equal(before.state, 'SUSPENDED'); assert(Number(before.durableOffset) > 0);
  await original.controller.close(); await original.engine.close(); await f.reopen(); await f.session.logout(); await f.login();
  const recovered = f.downloadController(); await recovered.controller.restore();
  assert.equal(recovered.controller.snapshot()[0]?.phase, 'PAUSED'); f.controls.downloadDataBytes = 0;
  const originalBegins = f.controls.downloadBegins;
  recovered.controller.command({ action: 'recover', operationId: selected.operationId });
  await until(() => recovered.controller.snapshot()[0]?.phase === 'COMPLETED');
  const independent = digest(await fs.readFile(selected.selection.destinationPath)); assert.equal(independent, digest(content));
  assert.equal(f.controls.downloadBegins, originalBegins); assert.equal(f.controls.downloadDataBytes, content.length - Number(before.durableOffset));
  await until(async () => (await f.index.list(f.identity())).length === 0);
  const completed = await f.task(entry.binding.transferId);
  t.diagnostic(`DESKTOP_DOWNLOAD_INDEX_EVIDENCE ${JSON.stringify({ transferId: entry.binding.transferId,
    interruption: 'controller-and-index-reopen', originalConnectionId, resumedConnectionId: f.session.snapshot().connectionId,
    originalEpoch: before.leaseEpoch, resumedEpoch: completed.leaseEpoch, durableOffset: Number(before.durableOffset),
    totalBytes: content.length, resumedDataBytes: f.controls.downloadDataBytes, independentSha256: independent, state: completed.state })}`);
});

test('desktop download reset drains a network interruption and retains the manifest instead of P0 cleanup', { timeout: 20000 }, async t => {
  const f = await fixture(t), content = Buffer.alloc(2097275, 0x37); let disconnected = false;
  const original = f.downloadController(value => {
    if (value.phase === 'TRANSFERRING' && value.receivedBytes >= 65542 && !disconnected) {
      disconnected = true; f.session.disconnect('CONNECTION_CLOSED'); original.controller.reset(true);
    }
  });
  const file = await f.seedFile(original.engine, content), selected = await f.downloadInput(file), identity = f.identity();
  await original.controller.restore(); original.controller.accept(selected);
  await until(async () => (await f.index.list(identity))[0]?.state === 'INTERRUPTED');
  const entry = (await f.index.list(identity))[0]!; assert(entry.binding); assert.deepEqual(original.controller.snapshot(), []);
  const record = JSON.parse(await fs.readFile(join(selected.selection.destinationPath, '..', `.sft-${entry.binding.transferId}`, 'state.json'), 'utf8'));
  assert.equal(record.state, 'SUSPENDED'); assert(Number(record.durableOffset) >= 65542);
  await original.controller.close(); await original.engine.close(); await f.reopen(); await f.login();
  const recovered = f.downloadController(); await recovered.controller.restore(); const originalBegins = f.controls.downloadBegins;
  recovered.controller.command({ action: 'recover', operationId: entry.operationId });
  await until(() => recovered.controller.snapshot()[0]?.phase === 'COMPLETED');
  assert.equal(digest(await fs.readFile(selected.selection.destinationPath)), digest(content)); assert.equal(f.controls.downloadBegins, originalBegins);
});

for (const fault of ['revoke', 'expire'] as const) {
  test(`desktop ${fault} download stops offering resume and explicitly cleans its intact local checkpoint`, { timeout: 20000 }, async t => {
    const f = await fixture(t), content = Buffer.alloc(1048699, 0x29); let pausing: Promise<DownloadTaskView> | undefined;
    const original = f.downloadController(value => {
      if (value.phase === 'TRANSFERRING' && value.receivedBytes >= 65542 && !pausing) pausing = original.controller.pause(value.clientOperationId);
    });
    const file = await f.seedFile(original.engine, content), selected = await f.downloadInput(file);
    await original.controller.restore(); original.controller.accept(selected); await until(() => !!pausing); await pausing!;
    const entry = (await f.index.list(f.identity()))[0]!; assert(entry.binding);
    if (fault === 'revoke') await f.db.call('acl.replace', { userId: f.user.userId, rules: [] });
    else {
      const Database = (await import('better-sqlite3')).default, raw = new Database(join(f.dataDir, 'metadata/metadata.db'));
      try { raw.prepare('UPDATE transfers SET expires_at_ms=created_at_ms WHERE id=?').run(entry.binding.transferId); } finally { raw.close(); }
    }
    f.controls.downloadDataBytes = 0;
    original.controller.command({ action: 'recover', operationId: selected.operationId });
    const code = fault === 'revoke' ? 'ACCESS_DENIED' : 'TASK_EXPIRED';
    await until(() => original.controller.snapshot()[0]?.code === code && original.controller.snapshot()[0]?.canCancel === true);
    const failed = original.controller.snapshot()[0]!;
    assert.equal(failed.phase, 'FAILED'); assert.equal(failed.canRecover, false);
    assert.throws(() => original.controller.command({ action: 'recover', operationId: selected.operationId }), { code: 'BAD_STATE' });
    // Trigger the same bounded collector used by the formal ten-minute schedule.
    // The ERROR alone must not be mistaken for a persisted terminal tombstone.
    if (fault === 'expire') {
      assert.equal((await f.server.collectGarbage()).expiredTasks, 1);
      assert.equal((await f.task(entry.binding.transferId)).state, 'EXPIRED');
    }
    const neighbor = join(selected.selection.destinationPath, '..', 'preserved-neighbor.bin'); await fs.writeFile(neighbor, 'keep neighbor');
    original.controller.command({ action: 'cancel', operationId: selected.operationId });
    await until(async () => (await f.index.list(f.identity())).length === 0);
    assert.equal(original.controller.snapshot()[0]?.phase, 'FAILED');
    assert.equal(original.controller.snapshot()[0]?.code, code);
    assert.equal(original.controller.snapshot()[0]?.canRecover, false);
    assert.equal(original.controller.snapshot()[0]?.canCancel, false);
    assert.equal(f.controls.downloadDataBytes, 0);
    assert.equal((await f.task(entry.binding.transferId)).state, fault === 'revoke' ? 'FAILED' : 'EXPIRED');
    await assert.rejects(fs.access(selected.selection.destinationPath));
    await assert.rejects(fs.access(join(selected.selection.destinationPath, '..', `.sft-${entry.binding.transferId}`)));
    assert.equal(await fs.readFile(neighbor, 'utf8'), 'keep neighbor');
  });
}

for (const fault of ['corrupt', 'status-unavailable'] as const) {
  test(`desktop terminal checkpoint cleanup retains evidence when ${fault}`, { timeout: 20000 }, async t => {
    const f = await fixture(t), content = Buffer.alloc(1048699, 0x39); let pausing: Promise<DownloadTaskView> | undefined;
    const original = f.downloadController(value => {
      if (value.phase === 'TRANSFERRING' && value.receivedBytes >= 65542 && !pausing) pausing = original.controller.pause(value.clientOperationId);
    });
    const file = await f.seedFile(original.engine, content), selected = await f.downloadInput(file);
    await original.controller.restore(); original.controller.accept(selected); await until(() => !!pausing); await pausing!;
    const identity = f.identity(), entry = (await f.index.list(identity))[0]!; assert(entry.binding);
    await f.db.call('acl.replace', { userId: f.user.userId, rules: [] });
    original.controller.command({ action: 'recover', operationId: selected.operationId });
    await until(() => original.controller.snapshot()[0]?.code === 'ACCESS_DENIED' && original.controller.snapshot()[0]?.canCancel === true);
    const workspace = join(selected.selection.destinationPath, '..', `.sft-${entry.binding.transferId}`);
    const partPath = join(workspace, 'content.part'), manifestPath = join(workspace, 'state.json');
    if (fault === 'corrupt') {
      const part = await fs.open(partPath, 'r+');
      try { await part.write(Buffer.from([0]), 0, 1, 0); await part.sync(); } finally { await part.close(); }
    } else {
      const acquire = f.session.acquireTransferChannel.bind(f.session);
      f.session.acquireTransferChannel = () => { const channel = acquire(); return { ...channel,
        request: (type, metadata, options) => type === MessageType.TASK_STATUS
          ? Promise.reject(Object.assign(new Error('injected status timeout'), { code: 'REQUEST_TIMEOUT' }))
          : channel.request(type, metadata, options) }; };
    }
    const beforePart = digest(await fs.readFile(partPath)), beforeManifest = await fs.readFile(manifestPath, 'utf8');
    f.controls.downloadDataBytes = 0; original.controller.command({ action: 'cancel', operationId: selected.operationId });
    const code = fault === 'corrupt' ? 'LOCAL_HASH_MISMATCH' : 'REQUEST_TIMEOUT';
    await until(() => original.controller.snapshot()[0]?.code === code && original.controller.snapshot()[0]?.phase !== 'CANCELLING');
    assert.equal((await f.index.list(identity)).length, 1);
    assert.equal(digest(await fs.readFile(partPath)), beforePart);
    assert.equal(await fs.readFile(manifestPath, 'utf8'), beforeManifest);
    assert.equal((await f.task(entry.binding.transferId)).state, 'FAILED');
    assert.equal(f.controls.downloadDataBytes, 0);
    await assert.rejects(fs.access(selected.selection.destinationPath));
  });
}

test('desktop download retains a failed publication intent and recovers its original receipt without DATA', { timeout: 20000 }, async t => {
  const f = await fixture(t), original = f.downloadController(), content = Buffer.alloc(65539, 0x49);
  const file = await f.seedFile(original.engine, content), selected = await f.downloadInput(file);
  const link = fs.link.bind(fs), mock = t.mock.method(fs, 'link', async (...args: Parameters<typeof fs.link>) => {
    if (args[1] === selected.selection.destinationPath) throw Object.assign(new Error('publication failure'), { code: 'EIO' });
    return link(...args);
  });
  await original.controller.restore(); original.controller.accept(selected);
  await until(async () => (await f.index.list(f.identity()))[0]?.state === 'RECOVERY_REQUIRED'); mock.mock.restore();
  const entry = (await f.index.list(f.identity()))[0]!; assert(entry.binding); assert.equal(original.controller.snapshot()[0]?.canRecover, true);
  const record = JSON.parse(await fs.readFile(join(selected.selection.destinationPath, '..', `.sft-${entry.binding.transferId}`, 'state.json'), 'utf8'));
  assert.equal(record.state, 'COMMITTING'); assert.equal((await f.task(entry.binding.transferId)).state, 'AWAITING_RECEIPT');
  f.controls.downloadDataBytes = 0; original.controller.command({ action: 'recover', operationId: entry.operationId });
  await until(() => original.controller.snapshot()[0]?.phase === 'COMPLETED');
  assert.equal(f.controls.downloadDataBytes, 0); assert.equal(digest(await fs.readFile(selected.selection.destinationPath)), digest(content));
  assert.equal((await f.task(entry.binding.transferId)).state, 'COMPLETED');
});

test('upload exit drain pauses active DATA and stops queued sources before opening them', { timeout: 20000 }, async t => {
  const f = await fixture(t); let saving: Promise<void> | undefined;
  const controller = f.controller(value => {
    if (value.phase === 'TRANSFERRING' && value.sentBytes >= 65542 && !saving) saving = controller.quiesce();
  });
  await controller.restore(); const first = await f.input(Buffer.alloc(2097275, 0x51)), second = await f.input(Buffer.alloc(2097275, 0x52)),
    queued = await f.input(Buffer.alloc(20, 0x53));
  controller.accept(first); controller.accept(second); controller.accept(queued); await until(() => !!saving); await saving!;
  assert.equal(f.openCalls, 2); assert.equal(controller.snapshot().find(row => row.operationId === first.operationId)?.phase, 'PAUSED');
  assert(['PAUSED', 'CANCELLED'].includes(controller.snapshot().find(row => row.operationId === second.operationId)!.phase));
  assert.equal(controller.snapshot().find(row => row.operationId === queued.operationId)?.phase, 'CANCELLED');
  const entries = await f.index.listUploads(f.identity()); assert(entries.length >= 1 && entries.every(entry => entry.serverTask?.state === 'PAUSED'));
  assert.throws(() => controller.accept(queued), { code: 'UPLOAD_UNAVAILABLE' });
});

test('download exit drain saves the real accepted checkpoint and retains its restart locator', { timeout: 20000 }, async t => {
  const f = await fixture(t), content = Buffer.alloc(2097275, 0x61); let saving: Promise<void> | undefined;
  const original = f.downloadController(value => {
    if (value.phase === 'TRANSFERRING' && value.receivedBytes >= 65542 && !saving) saving = original.controller.quiesce();
  });
  const file = await f.seedFile(original.engine, content), selected = await f.downloadInput(file);
  await original.controller.restore(); original.controller.accept(selected); await until(() => !!saving); await saving!;
  const entry = (await f.index.list(f.identity()))[0]!; assert.equal(entry.state, 'PAUSED'); assert(entry.binding);
  const record = JSON.parse(await fs.readFile(join(selected.selection.destinationPath, '..', `.sft-${entry.binding.transferId}`, 'state.json'), 'utf8'));
  assert.equal(record.state, 'SUSPENDED'); assert(Number(record.durableOffset) > 0);
  assert.equal((await f.task(entry.binding.transferId)).durableOffset, String(record.durableOffset));
  assert.throws(() => original.controller.accept(selected), { code: 'DOWNLOAD_UNAVAILABLE' });
});

test('a BOUND download with a removed workspace cannot use the initialization exception to create fresh evidence', { timeout: 20000 }, async t => {
  const f = await fixture(t); let saving: Promise<DownloadTaskView> | undefined;
  const original = f.downloadController(value => {
    if (value.phase === 'TRANSFERRING' && value.receivedBytes >= 65542 && !saving) saving = original.controller.pause(value.clientOperationId);
  });
  const file = await f.seedFile(original.engine, Buffer.alloc(2097275, 0x72)), selected = await f.downloadInput(file);
  await original.controller.restore(); original.controller.accept(selected); await until(() => !!saving); await saving!;
  const entry = (await f.index.list(f.identity()))[0]!; assert(entry.binding); assert.equal(entry.state, 'PAUSED');
  const workspace = join(selected.selection.destinationPath, '..', `.sft-${entry.binding.transferId}`);
  await fs.rm(workspace, { recursive: true }); f.controls.downloadDataBytes = 0;
  original.controller.command({ action: 'recover', operationId: entry.operationId });
  await until(() => original.controller.snapshot()[0]?.phase === 'RECOVERY_REQUIRED');
  assert.equal(original.controller.snapshot()[0]?.code, 'LOCAL_NOT_FOUND'); assert.equal(f.controls.downloadDataBytes, 0);
  await assert.rejects(fs.lstat(workspace), { code: 'ENOENT' });
  assert.equal((await f.task(entry.binding.transferId)).state, 'PAUSED');
});

test('a settled paused upload cancels its detached server task without reopening a source or resuming DATA', { timeout: 20000 }, async t => {
  const f = await fixture(t), original = await paused(f), opened = f.openCalls;
  f.controls.dataBytes = 0; const resumes = f.controls.resumes;
  assert.equal(original.controller.snapshot()[0]!.canCancel, true);
  original.controller.command({ action: 'cancel', operationId: original.input.operationId });
  await until(async () => original.controller.snapshot()[0]?.phase === 'CANCELLED' && (await f.index.listUploads(f.identity())).length === 0);
  assert.equal((await f.task(original.entry.serverTask!.transferId)).state, 'CANCELLED');
  assert.equal(f.openCalls, opened); assert.equal(f.controls.dataBytes, 0); assert.equal(f.controls.resumes, resumes);
});

test('the upload pause command acknowledges before persistence and exposes resume only after settling', { timeout: 20000 }, async t => {
  const f = await fixture(t); let requested = false, elapsed = 0, offeredTooSoon = false;
  const controller = f.controller(value => {
    if (value.phase === 'TRANSFERRING' && value.sentBytes >= 65542 && !requested) {
      requested = true; const before = performance.now(); controller.command({ operationId: value.clientOperationId, action: 'pause' });
      elapsed = performance.now() - before; offeredTooSoon = controller.snapshot()[0]!.canResume;
    }
  });
  await controller.restore(); const selected = await f.input(Buffer.alloc(2097275, 0x76)); controller.accept(selected);
  await until(() => requested && controller.snapshot()[0]?.phase === 'PAUSED' && controller.snapshot()[0]?.canResume === true);
  assert(elapsed < 300); assert.equal(offeredTooSoon, false); assert.equal(controller.snapshot()[0]!.canPause, false);
  assert.equal((await f.index.listUploads(f.identity()))[0]!.serverTask?.state, 'PAUSED');
});

test('the download pause command acknowledges promptly and recovery is offered only after the saved boundary', { timeout: 20000 }, async t => {
  const f = await fixture(t); let requested = false, elapsed = 0, offeredTooSoon = false;
  const original = f.downloadController(value => {
    if (value.phase === 'TRANSFERRING' && value.receivedBytes >= 65542 && !requested) {
      requested = true; const before = performance.now(); original.controller.command({ operationId: value.clientOperationId, action: 'pause' });
      elapsed = performance.now() - before; offeredTooSoon = original.controller.snapshot()[0]!.canRecover;
    }
  });
  const file = await f.seedFile(original.engine, Buffer.alloc(2097275, 0x77)), selected = await f.downloadInput(file);
  await original.controller.restore(); original.controller.accept(selected);
  await until(() => requested && original.controller.snapshot()[0]?.phase === 'PAUSED' && original.controller.snapshot()[0]?.canRecover === true);
  assert(elapsed < 300); assert.equal(offeredTooSoon, false); assert.equal(original.controller.snapshot()[0]!.canPause, false);
  assert.equal((await f.index.list(f.identity()))[0]!.state, 'PAUSED');
});

test('a settled paused download confirms cancellation and removes only its owned temporary checkpoint', { timeout: 20000 }, async t => {
  const f = await fixture(t); let saving: Promise<DownloadTaskView> | undefined;
  const original = f.downloadController(value => {
    if (value.phase === 'TRANSFERRING' && value.receivedBytes >= 65542 && !saving) saving = original.controller.pause(value.clientOperationId);
  });
  const file = await f.seedFile(original.engine, Buffer.alloc(2097275, 0x73)), selected = await f.downloadInput(file);
  await original.controller.restore(); original.controller.accept(selected); await until(() => !!saving); await saving!;
  const entry = (await f.index.list(f.identity()))[0]!; assert(entry.binding);
  const sibling = join(selected.selection.destinationPath, '..', 'unrelated.bin'); await fs.writeFile(sibling, 'keep');
  const windows = f.controls.downloadWindows, resumes = f.controls.resumes; f.controls.downloadDataBytes = 0;
  assert.equal(original.controller.snapshot()[0]!.canCancel, true);
  original.controller.command({ action: 'cancel', operationId: entry.operationId });
  await until(async () => original.controller.snapshot()[0]?.phase === 'CANCELLED' && (await f.index.list(f.identity())).length === 0);
  assert.equal((await f.task(entry.binding.transferId)).state, 'CANCELLED');
  await assert.rejects(fs.lstat(join(selected.selection.destinationPath, '..', `.sft-${entry.binding.transferId}`)), { code: 'ENOENT' });
  assert.equal(await fs.readFile(sibling, 'utf8'), 'keep');
  assert.equal(f.controls.downloadDataBytes, 0); assert.equal(f.controls.downloadWindows, windows); assert.equal(f.controls.resumes, resumes);
});

for (const existing of ['partial-directory', 'malformed-manifest']) {
  test(`INITIALIZING recovery never replaces an existing ${existing} or grants receive credit`, { timeout: 20000 }, async t => {
    const f = await fixture(t), initial = f.downloadController(), file = await f.seedFile(initial.engine, Buffer.alloc(524411, 0x75));
    const selected = await f.downloadInput(file), timestamp = Date.now(), identity = f.identity();
    await f.index.stage({ ...identity, operationId: selected.operationId, selection: selected.selection, file, binding: null,
      state: 'STAGED', code: null, createdAtMs: timestamp, updatedAtMs: timestamp });
    const interrupted = initial.engine.download(file, selected.selection, { hashPool: f.hashes,
      profileId: identity.profileId, serverIdentity: identity.serverIdentity, clientOperationId: selected.operationId,
      onBinding: async binding => { await f.index.bind(selected.operationId, binding, 'INITIALIZING'); f.session.disconnect('CONNECTION_CLOSED'); } });
    await assert.rejects(interrupted.done, { code: 'CONNECTION_CLOSED' });
    const entry = (await f.index.list(identity))[0]!; assert(entry.binding); assert.equal(entry.state, 'INITIALIZING');
    await until(async () => (await f.task(entry.binding!.transferId)).state === 'INTERRUPTED');
    const workspace = join(selected.selection.destinationPath, '..', `.sft-${entry.binding.transferId}`);
    await fs.mkdir(workspace, { mode: 0o700 }); await fs.writeFile(join(workspace, 'content.part'), 'preserve partial evidence', { mode: 0o600 });
    if (existing === 'malformed-manifest') await fs.writeFile(join(workspace, 'state.json'), '{invalid', { mode: 0o600 });
    const before = await fs.stat(join(workspace, 'content.part'), { bigint: true });
    await initial.controller.close(true); await initial.engine.close(); await f.reopen(); await f.login();
    const restarted = f.downloadController(); await restarted.controller.restore();
    const windows = f.controls.downloadWindows; f.controls.downloadDataBytes = 0;
    restarted.controller.command({ action: 'recover', operationId: entry.operationId });
    await until(() => ['FAILED', 'RECOVERY_REQUIRED'].includes(restarted.controller.snapshot()[0]?.phase ?? '')
      && restarted.controller.snapshot()[0]?.canCancel === true && restarted.controller.snapshot()[0]?.code !== null);
    const remote = await f.task(entry.binding.transferId);
    assert.equal(restarted.controller.snapshot()[0]?.canRecover, !['FAILED', 'CANCELLED', 'EXPIRED'].includes(remote.state));
    assert.notEqual(restarted.controller.snapshot()[0]?.code, null);
    assert.equal(f.controls.downloadWindows, windows); assert.equal(f.controls.downloadDataBytes, 0);
    const after = await fs.stat(join(workspace, 'content.part'), { bigint: true });
    assert.equal(after.ino, before.ino); assert.equal(await fs.readFile(join(workspace, 'content.part'), 'utf8'), 'preserve partial evidence');
    assert.deepEqual((await fs.readdir(workspace)).sort(), existing === 'malformed-manifest' ? ['content.part', 'state.json'] : ['content.part']);
    assert.equal((await f.index.list(f.identity())).length, 1);
  });
}

interface ChildMessage {
  kind: 'boundary' | 'result'; pid: number; name?: string; ok?: boolean; code?: string; connectionId?: string;
  transferId?: string; epoch?: string; state?: string; dataBytes?: number; firstDataOffset?: number | null; independentSha256?: string;
}
function startClient(configPath: string, mode: string) {
  const child = spawn(process.execPath, [join(tls.directory, 'client.mjs'), configPath, mode], { stdio: ['ignore', 'pipe', 'pipe', 'ipc'] });
  let output = '', exit: { code: number | null; signal: NodeJS.Signals | null } | null = null;
  const messages: ChildMessage[] = [];
  for (const stream of [child.stdout!, child.stderr!]) stream.on('data', (value: Buffer) => { output += value;
    if (Buffer.byteLength(output) > 65536) child.kill('SIGKILL'); });
  child.on('message', value => { if (messages.length < 4) messages.push(value as ChildMessage); else child.kill('SIGKILL'); });
  const exited = new Promise<void>((resolve, reject) => { child.once('error', reject); child.once('exit', (code, signal) => { exit = { code, signal }; resolve(); }); });
  return { child, exited, get exit() { return exit; }, async message(kind: ChildMessage['kind']) {
    await until(() => !!messages.find(value => value.kind === kind) || exit !== null, 15000);
    const message = messages.find(value => value.kind === kind);
    assert(message, `Child exited before ${kind}: ${output}; ${JSON.stringify(messages)}`); assert.equal(message.pid, child.pid); return message;
  } };
}
for (const boundary of ['upload-stage', 'upload-bound', 'upload-data', 'download-stage', 'download-bound', 'download-checkpoint']) {
  test(`real client SIGKILL at ${boundary} reopens its persistent locator in a second process`, { timeout: 40000 }, async t => {
    const children: ReturnType<typeof startClient>[] = [];
    t.after(async () => { for (const item of children) {
      if (!item.exit) item.child.kill('SIGKILL'); await item.exited;
    } });
    const f = await fixture(t), identity = f.identity(), content = Buffer.alloc(2097275, 0x68), selected = await f.input(content);
    let downloadInput: AuthorizedDownload | undefined;
    if (boundary.startsWith('download')) {
      const seed = f.downloadController(), file = await f.seedFile(seed.engine, content);
      downloadInput = await f.downloadInput(file);
      f.session.disconnect(); await seed.controller.close(); await seed.engine.close();
    }
    // The two child processes own the crash/recovery sessions. Keep the verified
    // immutable index identity; a detached seed owner cannot own late events.
    f.session.disconnect();
    const operationId = downloadInput?.operationId ?? selected.operationId;
    const config: DesktopCrashConfig = { host: f.connection.host, port: f.connection.port, servername: 'localhost',
      ca: Buffer.from(tls.ca).toString('base64'), crl: Buffer.from(tls.validCrl).toString('base64'), username: 'alice', password,
      profileId: identity.profileId, userId: f.user.userId, dirId: f.root.dirId, operationId,
      name: selected.name, sourcePath: selected.path, indexRoot: join(f.directory, 'index'), hashWorkerUrl: hashWorkerUrl.href,
      ...(downloadInput ? { file: downloadInput.file, selection: downloadInput.selection } : {}) };
    const configPath = join(f.directory, 'client-fixture.json'); await fs.writeFile(configPath, JSON.stringify(config), { mode: 0o600 });
    await f.index.close(); const crashing = startClient(configPath, boundary); children.push(crashing);
    const point = await crashing.message('boundary'); assert.equal(point.name, boundary);
    await f.reopen();
    const entry = downloadInput ? (await f.index.list(identity))[0]! : (await f.index.listUploads(identity))[0]!;
    const transferId = 'binding' in entry ? entry.binding?.transferId : entry.serverTask?.transferId;
    if (boundary === 'upload-data') await until(async () => Number((await f.task(transferId!)).durableOffset) > 0);
    crashing.child.kill('SIGKILL'); await crashing.exited; assert.deepEqual(crashing.exit, { code: null, signal: 'SIGKILL' });
    assert.throws(() => process.kill(crashing.child.pid!, 0), { code: 'ESRCH' });
    let offset = 0, originalEpoch: string | null = null;
    if (transferId) {
      await until(async () => (await f.task(transferId)).state === 'INTERRUPTED');
      const task = await f.task(transferId); offset = Number(task.durableOffset); originalEpoch = task.leaseEpoch;
    }
    await f.index.close(); const recovered = startClient(configPath, downloadInput ? 'recover-download' : 'recover-upload'); children.push(recovered);
    const result = await recovered.message('result'); assert.equal(result.ok, true, result.code); await recovered.exited;
    assert.deepEqual(recovered.exit, { code: 0, signal: null }); assert.equal(result.state, 'COMPLETED');
    assert.notEqual(result.connectionId, point.connectionId); if (transferId) assert.equal(result.transferId, transferId);
    assert.equal(result.dataBytes, content.length - offset); assert.equal(result.firstDataOffset, offset);
    const task = await f.task(result.transferId!); let independent: string;
    if (downloadInput) independent = digest(await fs.readFile(downloadInput.selection.destinationPath));
    else { assert(task.direction === 'upload' && task.file); independent = digest(await fs.readFile(join(f.dataDir, 'objects', task.file.objectId.slice(0, 2), task.file.objectId))); }
    assert.equal(independent, digest(content)); await f.reopen();
    assert.equal((await f.index.listUploads(identity)).length + (await f.index.list(identity)).length, 0);
    t.diagnostic(`DESKTOP_PROCESS_RESUME_EVIDENCE ${JSON.stringify({ boundary, originalPid: crashing.child.pid, recoveredPid: recovered.child.pid,
      originalExitConfirmed: true, signal: 'SIGKILL', transferId: result.transferId, originalEpoch, resumedEpoch: result.epoch,
      totalBytes: content.length, durableOffset: offset, resumedDataBytes: result.dataBytes, independentSha256: independent, state: result.state })}`);
  });
}
