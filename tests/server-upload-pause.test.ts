import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, type FileHandle } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { after, before, test, type TestContext } from 'node:test';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { build } from 'esbuild';
import Database from 'better-sqlite3';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { DatabaseError, type DbCommand, type DbCommands } from '../apps/server/src/db/types.js';
import { TransferCoordinator } from '../apps/server/src/transfers/coordinator.js';
import type { UploadWriter } from '../apps/server/src/transfers/upload-writer.js';
import { bytes, type TransferPeer } from '../apps/server/src/transfers/common.js';
import { FrameFlag, MessageType, encodeStrictJson, validateG2Response, validateResumeResponse,
  type Frame, type JsonObject } from '../packages/protocol/src/index.js';
import type { WireConnection } from '../packages/transport/src/connection.js';
import { StorageError } from '../packages/storage/src/server-files.js';

const digest = (value: Uint8Array) => createHash('sha256').update(value).digest('hex');
let root: string, workerUrl: URL, hashWorkerUrl: URL, sequence = 0;
before(async () => {
  await mkdir('.runtime', { recursive: true, mode: 0o700 }); root = await mkdtemp(resolve('.runtime/upload-pause-'));
  await build({ entryPoints: { db: 'apps/server/src/db/worker.ts', hash: 'packages/storage/src/hash-worker.ts' },
    outdir: root, outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(join(root, 'db.mjs')); hashWorkerUrl = pathToFileURL(join(root, 'hash.mjs'));
});
after(async () => { await rm(root, { recursive: true, force: true }); });
function frame(type: MessageType, metadata: JsonObject, transferId?: string, payload = Buffer.alloc(0), offset = 0): Frame {
  return { header: { type, flags: type === MessageType.DATA ? FrameFlag.EVENT : FrameFlag.REQUEST,
    requestId: type === MessageType.DATA ? 0n : 1n, transferId: transferId ? bytes(transferId) : new Uint8Array(16),
    offset: BigInt(offset), metadataLength: encodeStrictJson(metadata).length, payloadLength: payload.length }, metadata, payload };
}
function gate() { let resolve!: () => void; const promise = new Promise<void>(done => { resolve = done; }); return { promise, resolve }; }
async function fixture(t: TestContext, content = Buffer.from('a file which will be paused'), enabled = true, negotiated = true, duringBegin?: (db: DatabaseClient, peer: TransferPeer, abort: AbortController) => void) {
  const dataDir = join(root, String(++sequence));
  const db = new DatabaseClient(join(dataDir, 'metadata', 'db.sqlite'), { workerUrl });
  const user = await db.call('users.create', { username: 'alice', credential: { algorithm: 'scrypt-v1', salt: randomBytes(16), hash: randomBytes(32) } });
  const directory = await db.call('directories.create', { parentId: null, name: 'files' });
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: directory.dirId,
    actions: ['READ', 'WRITE', 'LIST'], effect: 'ALLOW', inherit: true }] });
  const controller = new AbortController(), responses: Frame[] = [], events: Array<{ type: MessageType; metadata: JsonObject }> = [];
  const wire = { signal: controller.signal,
    respond: async (request: Frame, metadata: JsonObject, options?: { type?: MessageType; transferId?: Uint8Array }) => {
      responses.push({ header: { ...request.header, type: options?.type ?? request.header.type, flags: FrameFlag.RESPONSE,
        metadataLength: encodeStrictJson(metadata).length, transferId: options?.transferId ?? request.header.transferId }, metadata, payload: Buffer.alloc(0) });
    },
    event: async (type: MessageType, metadata: JsonObject) => { events.push({ type, metadata }); },
    close: () => controller.abort(),
  } as unknown as WireConnection;
  const peer: TransferPeer = { connectionId: randomUUID(), wire, resume: negotiated,
    principal: () => ({ userId: user.userId, username: user.username, authVersion: 1, aclVersion: 2, authMethod: 'password' }) };
  const logs: Array<[string, string]> = [];
  const coordinator = await TransferCoordinator.open({ database: db, dataDir, hashWorkerUrl, enableResume: enabled,
    log: (event, code) => logs.push([event, code]) });
  t.after(async () => { await coordinator.close(); await db.close(); });
  const metadata = { clientOperationId: randomUUID(), dirId: directory.dirId, name: 'paused.bin', size: String(content.length), sha256: digest(content) };
  duringBegin?.(db, peer, controller);
  await coordinator.request(peer, frame(MessageType.UPLOAD_BEGIN, metadata));
  if (!responses.length && controller.signal.aborted) {
    const task = (await db.call('tasks.list', { userId: user.userId, expectedAuthVersion: 1, limit: 20 })).tasks[0]!;
    return { db, dataDir, user, directory, coordinator, peer, controller, content, responses, events, task, epoch: task.leaseEpoch,
      readTask: () => db.call('tasks.get', { userId: user.userId, expectedAuthVersion: 1, transferId: task.transferId }), logs };
  }
  const result = validateG2Response(responses.pop()!, 'server'); assert.equal(result.type, MessageType.UPLOAD_BEGIN);
  if (result.type !== MessageType.UPLOAD_BEGIN || !result.metadata.lease) throw new Error('Missing lease');
  const task = result.metadata.task, epoch = result.metadata.lease.leaseEpoch;
  const readTask = () => db.call('tasks.get', { userId: user.userId, expectedAuthVersion: 1, transferId: task.transferId });
  return { db, dataDir, user, directory, coordinator, peer, controller, content, responses, events, task, epoch, readTask, logs };
}

test('upload PAUSE durably retains an incomplete file and releases its running lease', { timeout: 10_000 }, async t => {
  const f = await fixture(t, Buffer.alloc(100_001, 0x61)), part = f.content.subarray(0, 32_771);
  await f.coordinator.event(f.peer, frame(MessageType.DATA, { leaseEpoch: f.epoch }, f.task.transferId, part));
  await f.coordinator.request(f.peer, frame(MessageType.PAUSE, { phase: 'request', leaseEpoch: f.epoch }, f.task.transferId));
  const result = validateResumeResponse(f.responses.at(-1)!, 'server'); assert.equal(result.type, MessageType.PAUSE);
  if (result.type !== MessageType.PAUSE || result.metadata.task.direction !== 'upload') throw new Error('Missing paused upload');
  assert.equal(result.metadata.task.state, 'PAUSED'); assert.equal(result.metadata.task.durableOffset, String(part.length));
  assert.equal(result.metadata.task.durablePrefixSha256, digest(part)); assert.equal(result.metadata.task.reservation, 'HELD');
  assert.deepEqual(await readFile(join(f.dataDir, 'staging', `${f.task.transferId}.part`)), part);
  assert.equal(f.coordinator.stats().uploads, 0); assert.equal(f.coordinator.stats().activeTasks, 0); assert.equal(f.coordinator.stats().reservedBytes, 0);
  assert.deepEqual(await f.readTask(), result.metadata.task);
  const recovered = await f.db.call('tasks.recovery', { limit: 20 });
  assert.equal(recovered.tasks[0]?.resumable, true); assert.equal(recovered.tasks[0]?.connectionId, null);
  assert.equal((await f.db.call('tasks.usage', { userId: f.user.userId })).reservedBytes, String(f.content.length));
  assert.deepEqual(f.logs, []);
});

test('disconnect while a durable checkpoint ACK is pending retains P1 without poisoning the writer', { timeout: 10_000 }, async t => {
  const f = await fixture(t, Buffer.alloc(300_001, 0x73)), entered = gate(), proceed = gate(), part = f.content.subarray(0, 65539);
  const event = f.peer.wire.event.bind(f.peer.wire); let intercepted = false;
  t.mock.method(f.peer.wire, 'event', async (...args: Parameters<WireConnection['event']>) => {
    if (args[0] === MessageType.CHECKPOINT && !intercepted) {
      intercepted = true; entered.resolve(); await proceed.promise;
      throw Object.assign(new Error('closed during durable ACK'), { code: 'PEER_ENDED' });
    }
    return event(...args);
  });
  for (let offset = 0; offset < part.length; offset += 32771) {
    await f.coordinator.event(f.peer, frame(MessageType.DATA, { leaseEpoch: f.epoch }, f.task.transferId,
      part.subarray(offset, Math.min(part.length, offset + 32771)), offset));
  }
  try {
    await entered.promise; assert.equal((await f.readTask()).durableOffset, String(part.length));
    f.controller.abort(Object.assign(new Error('lost'), { code: 'PEER_ENDED' })); proceed.resolve();
    for (let i = 0; i < 300 && f.coordinator.stats().uploads; i++) await delay(10);
    assert.equal(f.coordinator.stats().uploads, 0);
    const task = await f.readTask(); assert.equal(task.state, 'INTERRUPTED'); assert.equal(task.durableOffset, String(part.length));
    assert.deepEqual(await readFile(join(f.dataDir, 'staging', `${task.transferId}.part`)), part);
    assert.equal(f.coordinator.stats().reservedBytes, 0); assert.deepEqual(f.logs, []);
  } finally { proceed.resolve(); }
});


test('upload pause waits for the real final checkpoint and fences DATA, credit and FINISH immediately', { timeout: 10_000 }, async t => {
  const f = await fixture(t, Buffer.alloc(100_001, 0x62)), part = f.content.subarray(0, 12_345), entered = gate(), proceed = gate();
  await f.coordinator.event(f.peer, frame(MessageType.DATA, { leaseEpoch: f.epoch }, f.task.transferId, part));
  const call = f.db.call.bind(f.db); let checkpoints = 0;
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    if (command === 'tasks.checkpoint') { checkpoints++; entered.resolve(); await proceed.promise; }
    return call(command, input);
  };
  const windows = f.events.filter(value => value.type === MessageType.WINDOW).length;
  const pausing = f.coordinator.request(f.peer, frame(MessageType.PAUSE, { phase: 'request', leaseEpoch: f.epoch }, f.task.transferId));
  try {
    await entered.promise; assert.equal(f.responses.length, 0); assert.equal((await f.readTask()).state, 'PAUSING');
    assert.equal((await f.readTask()).durableOffset, '0');
    assert.throws(() => f.coordinator.event(f.peer, frame(MessageType.DATA, { leaseEpoch: f.epoch }, f.task.transferId, Buffer.from('x'), part.length)), { code: 'BAD_FRAME' });
    await f.coordinator.request(f.peer, frame(MessageType.FINISH, { leaseEpoch: f.epoch, size: String(f.content.length), sha256: digest(f.content) }, f.task.transferId));
    assert.equal(validateG2Response(f.responses.pop()!, 'server').type, MessageType.ERROR);
    assert.equal(f.responses.length, 0); proceed.resolve(); await pausing;
    assert.equal(checkpoints, 1); assert.equal((await f.readTask()).state, 'PAUSED');
    assert.equal(f.events.filter(value => value.type === MessageType.WINDOW).length, windows);
    assert.equal(f.events.filter(value => value.type === MessageType.CHECKPOINT).length, 0);
    assert.equal(f.coordinator.stats().activeTasks, 0); assert.deepEqual(f.logs, []);
  } finally { proceed.resolve(); await pausing; f.db.call = call; }
});

test('duplicate upload pauses share one checkpoint and preserve revision and expiry after detach', { timeout: 10_000 }, async t => {
  const f = await fixture(t), call = f.db.call.bind(f.db), entered = gate(), proceed = gate(); let checkpoints = 0;
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    if (command === 'tasks.checkpoint') { checkpoints++; entered.resolve(); await proceed.promise; }
    return call(command, input);
  };
  const request = frame(MessageType.PAUSE, { phase: 'request', leaseEpoch: f.epoch }, f.task.transferId);
  const first = f.coordinator.request(f.peer, request); let second: Promise<void> | null = null;
  try {
    await entered.promise; second = f.coordinator.request(f.peer, request); proceed.resolve(); await Promise.all([first, second]);
    assert.equal(checkpoints, 1); assert.deepEqual(f.responses[0]?.metadata, f.responses[1]?.metadata);
    const task = await f.readTask(); assert.equal(task.state, 'PAUSED'); assert.equal(task.expiresAtMs, f.task.expiresAtMs);
    await f.coordinator.request(f.peer, request); assert.deepEqual(await f.readTask(), task);
    assert.deepEqual(f.responses[2]?.metadata, f.responses[0]?.metadata); assert.deepEqual(f.logs, []);
  } finally { proceed.resolve(); await Promise.all([first, second]); f.db.call = call; }
});

test('zero-length and EOF upload pauses retain staging without publishing', { timeout: 10_000 }, async t => {
  for (const content of [Buffer.alloc(0), Buffer.from('complete bytes, paused before FINISH')]) {
    const f = await fixture(t, content);
    if (content.length) await f.coordinator.event(f.peer, frame(MessageType.DATA, { leaseEpoch: f.epoch }, f.task.transferId, content));
    await f.coordinator.request(f.peer, frame(MessageType.PAUSE, { phase: 'request', leaseEpoch: f.epoch }, f.task.transferId));
    const task = await f.readTask(); assert.equal(task.state, 'PAUSED'); assert.equal(task.durableOffset, String(content.length));
    assert.equal(task.file, null); assert(task.direction === 'upload'); assert.equal(task.reservation, 'HELD');
    assert.deepEqual(await readFile(join(f.dataDir, 'staging', `${task.transferId}.part`)), content);
    const listing = await f.db.call('catalog.list', { userId: f.user.userId, expectedAuthVersion: 1, dirId: f.directory.dirId });
    assert.equal(listing.entries.length, 0); assert.deepEqual(f.logs, []);
  }
});

test('upload pause requires opt-in and the captured resumable policy before touching the writer', { timeout: 10_000 }, async t => {
  for (const [enabled, negotiated] of [[false, true], [true, false]] as const) {
    const f = await fixture(t, Buffer.alloc(1024), enabled, negotiated);
    if (enabled) f.peer.resume = true; // A later claim cannot turn this already-created P0 task into P1.
    await f.coordinator.request(f.peer, frame(MessageType.PAUSE, { phase: 'request', leaseEpoch: f.epoch }, f.task.transferId));
    const response = validateResumeResponse(f.responses.pop()!, 'server'); assert.equal(response.type, MessageType.ERROR);
    if (response.type === MessageType.ERROR) assert.equal(response.metadata.code, enabled ? 'RESUME_DISABLED' : 'UNSUPPORTED_OPERATION');
    assert.equal((await f.readTask()).state, 'TRANSFERRING'); assert.equal(f.coordinator.stats().uploads, 1);
    await f.coordinator.event(f.peer, frame(MessageType.DATA, { leaseEpoch: f.epoch }, f.task.transferId, Buffer.from('a')));
    assert.deepEqual(f.logs, []);
  }
});


type Fixture = Awaited<ReturnType<typeof fixture>>;
function runtime(f: Fixture) {
  const view = f.coordinator as unknown as { uploads: Map<string, { writer: UploadWriter; publishing: Promise<void> | null }> };
  const value = view.uploads.get(f.task.transferId); assert(value); return value;
}

test('checkpoint and pause state persistence failures preserve disk evidence without a false PAUSED', { timeout: 10_000 }, async t => {
  for (const failure of ['tasks.pauseBegin', 'tasks.checkpoint', 'tasks.suspend'] as const) {
    const f = await fixture(t, Buffer.alloc(100_001, 0x63)), part = f.content.subarray(0, 17_123), call = f.db.call.bind(f.db);
    await f.coordinator.event(f.peer, frame(MessageType.DATA, { leaseEpoch: f.epoch }, f.task.transferId, part));
    f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
      if (command === failure) throw new DatabaseError('DB_QUEUE_FULL'); return call(command, input);
    };
    try {
      await f.coordinator.request(f.peer, frame(MessageType.PAUSE, { phase: 'request', leaseEpoch: f.epoch }, f.task.transferId));
      const result = validateResumeResponse(f.responses.pop()!, 'server'); assert.equal(result.type, MessageType.ERROR);
      if (result.type === MessageType.ERROR) assert.equal(result.metadata.code, 'DB_QUEUE_FULL');
      const task = await f.readTask(); assert.equal(task.state, failure === 'tasks.pauseBegin' ? 'TRANSFERRING' : 'PAUSING');
      assert.equal(task.durableOffset, failure === 'tasks.checkpoint' ? '0' : String(part.length));
      assert.deepEqual(await readFile(join(f.dataDir, 'staging', `${task.transferId}.part`)), part);
      assert.equal(f.coordinator.stats().uploads, 0); assert.equal(f.coordinator.stats().activeTasks, 0); assert.equal(f.coordinator.stats().reservedBytes, 0);
      assert.equal(f.controller.signal.aborted, false); assert.deepEqual(f.logs, [['TRANSFER_PAUSE_FAILED', 'DB_QUEUE_FULL']]);
    } finally { f.db.call = call; }
  }
});

test('an uncertain final descriptor close prevents PAUSED but returns the runtime budget', { timeout: 10_000 }, async t => {
  const f = await fixture(t, Buffer.alloc(10_000, 0x64)), value = runtime(f), part = f.content.subarray(0, 123);
  const file = (value.writer as unknown as { file: FileHandle }).file, close = file.close.bind(file); let closes = 0;
  file.close = async () => { closes++; await close(); throw Object.assign(new Error('Uncertain close'), { code: 'EIO' }); };
  await f.coordinator.event(f.peer, frame(MessageType.DATA, { leaseEpoch: f.epoch }, f.task.transferId, part));
  await f.coordinator.request(f.peer, frame(MessageType.PAUSE, { phase: 'request', leaseEpoch: f.epoch }, f.task.transferId));
  const response = validateResumeResponse(f.responses.pop()!, 'server'); assert.equal(response.type, MessageType.ERROR);
  if (response.type === MessageType.ERROR) assert.equal(response.metadata.code, 'STORAGE_CLOSE_UNCERTAIN');
  assert.equal(closes, 1); await assert.rejects(file.stat(), { code: 'EBADF' });
  const task = await f.readTask(); assert.equal(task.state, 'PAUSING'); assert.equal(task.durableOffset, String(part.length));
  assert.deepEqual(await readFile(join(f.dataDir, 'staging', `${task.transferId}.part`)), part);
  assert.equal(f.coordinator.stats().activeTasks, 0); assert.equal(f.coordinator.stats().reservedBytes, 0);
  assert.deepEqual(f.logs, [['TRANSFER_PAUSE_FAILED', 'STORAGE_CLOSE_UNCERTAIN'], ['TRANSFER_CLEANUP_FAILED', 'STORAGE_CLOSE_UNCERTAIN']]);
});

test('cancellation wins over a committed checkpoint whose callback returns during pause', { timeout: 10_000 }, async t => {
  const f = await fixture(t, Buffer.alloc(10_000, 0x65)), part = f.content.subarray(0, 456), committed = gate(), proceed = gate();
  const call = f.db.call.bind(f.db);
  await f.coordinator.event(f.peer, frame(MessageType.DATA, { leaseEpoch: f.epoch }, f.task.transferId, part));
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    const result = await call(command, input);
    if (command === 'tasks.checkpoint') { committed.resolve(); await proceed.promise; }
    return result;
  };
  const pausing = f.coordinator.request(f.peer, frame(MessageType.PAUSE, { phase: 'request', leaseEpoch: f.epoch }, f.task.transferId));
  try {
    await committed.promise; assert.equal((await f.readTask()).durableOffset, String(part.length));
    await f.coordinator.request(f.peer, frame(MessageType.CANCEL, { leaseEpoch: f.epoch }, f.task.transferId));
    assert.equal((await f.readTask()).state, 'CANCELLED'); proceed.resolve(); await pausing;
    const response = validateResumeResponse(f.responses.find(value => value.header.type === MessageType.PAUSE)!, 'server');
    assert.equal(response.type, MessageType.PAUSE);
    if (response.type === MessageType.PAUSE) assert.equal(response.metadata.task.state, 'CANCELLED');
    assert.equal((await f.readTask()).state, 'CANCELLED');
    await assert.rejects(readFile(join(f.dataDir, 'staging', `${f.task.transferId}.part`)), { code: 'ENOENT' });
    assert.equal(f.coordinator.stats().activeTasks, 0); assert.equal(f.coordinator.stats().reservedBytes, 0);
    assert.equal((await f.db.call('tasks.usage', { userId: f.user.userId })).reservedBytes, '0');
  } finally { proceed.resolve(); await pausing; f.db.call = call; }
});

test('FINISH already in publication excludes pause without interrupting completion', { timeout: 10_000 }, async t => {
  const f = await fixture(t), value = runtime(f), entered = gate(), proceed = gate(), call = f.db.call.bind(f.db);
  await f.coordinator.event(f.peer, frame(MessageType.DATA, { leaseEpoch: f.epoch }, f.task.transferId, f.content));
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    if (command === 'tasks.committing') { entered.resolve(); await proceed.promise; }
    return call(command, input);
  };
  try {
    await f.coordinator.request(f.peer, frame(MessageType.FINISH, { leaseEpoch: f.epoch, size: f.task.size, sha256: f.task.sha256 }, f.task.transferId));
    await entered.promise; assert.equal((await f.readTask()).state, 'VERIFYING');
    await f.coordinator.request(f.peer, frame(MessageType.PAUSE, { phase: 'request', leaseEpoch: f.epoch }, f.task.transferId));
    const response = validateResumeResponse(f.responses.pop()!, 'server'); assert.equal(response.type, MessageType.ERROR);
    if (response.type === MessageType.ERROR) assert.equal(response.metadata.code, 'BAD_STATE');
    proceed.resolve(); await value.publishing; assert.equal((await f.readTask()).state, 'COMPLETED'); assert.deepEqual(f.logs, []);
  } finally { proceed.resolve(); await value.publishing; f.db.call = call; }
});

test('an already accepted DATA checkpoint failure belongs to the pending pause owner', { timeout: 10_000 }, async t => {
  const f = await fixture(t), entered = gate(), proceed = gate(), call = f.db.call.bind(f.db);
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    if (command === 'tasks.checkpoint') { entered.resolve(); await proceed.promise; throw new DatabaseError('DB_QUEUE_FULL'); }
    return call(command, input);
  };
  const data = f.coordinator.event(f.peer, frame(MessageType.DATA, { leaseEpoch: f.epoch }, f.task.transferId, f.content));
  let pausing: Promise<void> | null = null;
  try {
    await entered.promise;
    pausing = f.coordinator.request(f.peer, frame(MessageType.PAUSE, { phase: 'request', leaseEpoch: f.epoch }, f.task.transferId));
    proceed.resolve(); await Promise.all([data, pausing]);
    assert.equal((await f.readTask()).state, 'PAUSING', 'The pause owner must preserve uncertain progress for recovery');
    const response = validateResumeResponse(f.responses.pop()!, 'server'); assert.equal(response.type, MessageType.ERROR);
    if (response.type === MessageType.ERROR) assert.equal(response.metadata.code, 'DB_QUEUE_FULL');
    assert.deepEqual(await readFile(join(f.dataDir, 'staging', `${f.task.transferId}.part`)), f.content);
    assert.equal(f.coordinator.stats().activeTasks, 0); assert.equal(f.coordinator.stats().reservedBytes, 0);
    assert.deepEqual(f.logs, [['TRANSFER_PAUSE_FAILED', 'DB_QUEUE_FULL']]);
  } finally { proceed.resolve(); await Promise.all([data, pausing]); f.db.call = call; }
});

test('maintenance keeps active leases alive across transient database queue failures', { timeout: 10_000 }, async t => {
  const f = await fixture(t), call = f.db.call.bind(f.db), view = f.coordinator as unknown as { check(): Promise<void> };
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    if (command === 'tasks.get') throw new DatabaseError('DB_QUEUE_FULL'); return call(command, input);
  };
  try {
    await view.check();
    assert.equal(f.coordinator.stats().uploads, 1); assert.equal(f.coordinator.stats().activeTasks, 1);
    assert.deepEqual(f.logs, [['TRANSFER_CHECK_FAILED', 'DB_QUEUE_FULL']]);
  } finally { f.db.call = call; }
});

test('P1 transport loss drains accepted upload bytes with captured actor and preserves reservation', { timeout: 10_000 }, async t => {
  const f = await fixture(t, Buffer.alloc(10000, 0x67)), part = f.content.subarray(0, 731);
  await f.coordinator.event(f.peer, frame(MessageType.DATA, { leaseEpoch: f.epoch }, f.task.transferId, part));
  f.peer.principal = () => null; f.controller.abort(Object.assign(new Error('closed'), { code: 'SOCKET_CLOSED' }));
  await f.coordinator.close();
  const task = await f.readTask(); assert.equal(task.state, 'INTERRUPTED'); assert.equal(task.durableOffset, '731');
  assert.equal(task.durablePrefixSha256, digest(part)); assert.equal(task.direction === 'upload' && task.reservation, 'HELD');
  assert.deepEqual(await readFile(join(f.dataDir, 'staging', `${task.transferId}.part`)), part);
  assert.equal(f.coordinator.stats().activeTasks, 0); assert.deepEqual(f.logs, []);
});

test('P1 security rejection remains terminal while controlled shutdown retains progress', { timeout: 10_000 }, async t => {
  for (const code of ['AUTH_REQUIRED', 'SERVER_SHUTDOWN', 'HEARTBEAT_TIMEOUT']) {
    const f = await fixture(t); f.controller.abort(Object.assign(new Error(code), { code })); await f.coordinator.close();
    assert.equal((await f.readTask()).state, code === 'AUTH_REQUIRED' ? 'FAILED' : 'INTERRUPTED');
    assert.equal(f.coordinator.stats().activeTasks, 0);
  }
});


test('running expiry cleans a detached paused upload and retries a failed cleanup on a later sweep', { timeout: 10_000 }, async t => {
  const f = await fixture(t), view = f.coordinator as unknown as { files: { removeStaging(id: string): Promise<void> } };
  await f.coordinator.request(f.peer, frame(MessageType.PAUSE, { phase: 'request', leaseEpoch: f.epoch }, f.task.transferId));
  const raw = new Database(join(f.dataDir, 'metadata', 'db.sqlite'));
  try { raw.prepare('UPDATE transfers SET expires_at_ms=created_at_ms WHERE id=?').run(f.task.transferId); } finally { raw.close(); }
  const remove = view.files.removeStaging.bind(view.files); let failed = false;
  view.files.removeStaging = async id => { if (!failed) { failed = true; throw new StorageError('STORAGE_IO'); } await remove(id); };
  assert.equal((await f.coordinator.collectGarbage()).cleanupFailures, 1); assert.equal((await f.readTask()).state, 'EXPIRED');
  assert.equal((await f.db.call('tasks.recovery', { limit: 20 })).tasks.some(value => value.task.transferId === f.task.transferId && value.cleanupPending), true);
  await f.coordinator.collectGarbage(); await assert.rejects(readFile(join(f.dataDir, 'staging', `${f.task.transferId}.part`)), { code: 'ENOENT' });
  assert.equal((await f.db.call('tasks.usage', { userId: f.user.userId })).reservedBytes, '0');
});


test('P1 disconnect before upload staging preparation preserves epoch zero and frees its admission', { timeout: 10_000 }, async t => {
  const f = await fixture(t, Buffer.from('preparing'), true, true, (db, peer, controller) => {
    const call = db.call.bind(db);
    db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
      const result = await call(command, input);
      if (command === 'tasks.beginUpload') { peer.principal = () => null; controller.abort(Object.assign(new Error('ended'), { code: 'PEER_ENDED' })); }
      return result;
    };
  });
  await f.coordinator.close(); assert.equal((await f.readTask()).state, 'INTERRUPTED'); assert.equal(f.task.leaseEpoch, '0');
  assert.equal(f.task.direction === 'upload' && f.task.reservation, 'HELD'); assert.equal(f.coordinator.stats().activeTasks, 0);
});

test('expiry persists its tombstone but does not unlink an upload whose preparation still owns its descriptor', { timeout: 10_000 }, async t => {
  const f = await fixture(t), entered = gate(), release = gate();
  const view = f.coordinator as unknown as { files: { createStaging(id: string): Promise<FileHandle> } };
  const create = view.files.createStaging.bind(view.files); let preparingId = '';
  view.files.createStaging = async id => { const file = await create(id); preparingId = id; entered.resolve(); await release.promise; return file; };
  const begin = f.coordinator.request(f.peer, frame(MessageType.UPLOAD_BEGIN, { clientOperationId: randomUUID(), dirId: f.directory.dirId,
    name: 'preparing.bin', size: '10', sha256: digest(Buffer.alloc(10)) }));
  try {
    await entered.promise;
    const raw = new Database(join(f.dataDir, 'metadata', 'db.sqlite'));
    try { raw.prepare('UPDATE transfers SET expires_at_ms=created_at_ms WHERE id=?').run(preparingId); } finally { raw.close(); }
    assert.equal((await f.coordinator.collectGarbage()).deferredTasks, 1);
    const task = await f.db.call('tasks.get', { userId: f.user.userId, expectedAuthVersion: 1, transferId: preparingId });
    assert.equal(task.state, 'EXPIRED');
    assert.deepEqual(await readFile(join(f.dataDir, 'staging', `${preparingId}.part`)), Buffer.alloc(0));
    release.resolve(); await begin;
    await assert.rejects(readFile(join(f.dataDir, 'staging', `${preparingId}.part`)), { code: 'ENOENT' });
  } finally { release.resolve(); await begin; view.files.createStaging = create; }
});
