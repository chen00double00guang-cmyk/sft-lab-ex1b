import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, open, readFile, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { after, before, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { DownloadCoordinator } from '../apps/server/src/transfers/downloads.js';
import { bytes, type TransferPeer } from '../apps/server/src/transfers/common.js';
import type { DbCommand, DbCommands, TaskActor } from '../apps/server/src/db/types.js';
import { CreditLedger } from '../packages/domain/src/credits.js';
import { ServerFiles } from '../packages/storage/src/server-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { FrameFlag, MessageType, EMPTY_SHA256, createSuccessMetadata, encodeStrictJson, validateG2Response,
  type Frame, type JsonObject, type ReceiptProof, type TaskSnapshot } from '../packages/protocol/src/index.js';
import type { WireConnection } from '../packages/transport/src/connection.js';

const hash = (value: Uint8Array): string => createHash('sha256').update(value).digest('hex');
let root: string, dbWorker: URL, hashWorker: URL;
let sequence = 0;
const cleanups: Array<() => Promise<void>> = [];
before(async () => {
  await mkdir('.runtime', { recursive: true, mode: 0o700 }); root = await mkdtemp(resolve('.runtime/download-tests-'));
  const db = join(root, 'db-worker.mjs'), worker = join(root, 'hash-worker.mjs');
  await Promise.all([
    build({ entryPoints: ['apps/server/src/db/worker.ts'], outfile: db, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' }),
    build({ entryPoints: ['packages/storage/src/hash-worker.ts'], outfile: worker, bundle: true, platform: 'node', format: 'esm', target: 'node24' }),
  ]); dbWorker = pathToFileURL(db); hashWorker = pathToFileURL(worker);
});
after(async () => { for (const close of cleanups) await close(); await rm(root, { recursive: true, force: true }); });
function frame(type: MessageType, metadata: JsonObject, id?: string, offset = 0, flags: FrameFlag = FrameFlag.EVENT, requestId = 0n, payload = Buffer.alloc(0)): Frame {
  return { header: { type, flags, requestId, transferId: id ? bytes(id) : new Uint8Array(16), offset: BigInt(offset),
    metadataLength: encodeStrictJson(metadata).length, payloadLength: payload.length }, metadata, payload };
}
async function waitFor(predicate: () => boolean | Promise<boolean>): Promise<void> {
  for (let attempt = 0; attempt < 400; attempt++) { if (await predicate()) return; await new Promise(resolve => setTimeout(resolve, 5)); }
  assert.fail('Expected download condition within two seconds');
}
function gate() { let resolve!: () => void; const promise = new Promise<void>(done => { resolve = done; }); return { promise, resolve }; }
async function fixture(content = randomBytes(180_001)) {
  const dir = join(root, `case-${++sequence}`), files = await ServerFiles.open(dir);
  const db = new DatabaseClient(join(dir, 'metadata', 'db.sqlite'), { workerUrl: dbWorker });
  const hashes = new HashPool({ workerUrl: hashWorker });
  const user = await db.call('users.create', { username: 'alice', credential: { algorithm: 'scrypt-v1', salt: randomBytes(16), hash: randomBytes(32) } });
  const directory = await db.call('directories.create', { parentId: null, name: 'files' });
  const actor: TaskActor = { userId: user.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: directory.dirId,
    actions: ['READ', 'WRITE', 'LIST'], effect: 'ALLOW', inherit: true }] });
  const created = await db.call('tasks.beginUpload', { ...actor, clientOperationId: randomUUID(), dirId: directory.dirId,
    name: 'source.bin', size: String(content.length), sha256: hash(content) });
  const staging = await files.createStaging(created.task.transferId); await staging.writeFile(content); await staging.sync(); await staging.close();
  const ready = await db.call('tasks.ready', { ...actor, transferId: created.task.transferId });
  const uploadActor = { ...actor, transferId: created.task.transferId, leaseEpoch: ready.lease.leaseEpoch };
  await db.call('tasks.start', uploadActor); await db.call('tasks.checkpoint', { ...uploadActor, durableOffset: String(content.length), durablePrefixSha256: hash(content) });
  await db.call('tasks.verifying', uploadActor);
  const evidence = { verifiedSize: String(content.length), verifiedSha256: hash(content) };
  const commit = await db.call('tasks.committing', { ...uploadActor, ...evidence });
  await files.publish(created.task.transferId, commit.intent.objectId);
  const uploaded = await db.call('tasks.commitUpload', { ...uploadActor, ...evidence, objectId: commit.intent.objectId });
  assert(uploaded.file); await files.removeStaging(created.task.transferId); await db.call('tasks.cleanupComplete', { transferId: created.task.transferId });
  const credit = new CreditLedger(), controller = new AbortController();
  const responses: Frame[] = [], events: Frame[] = [], finishes: Frame[] = [], logs: Array<[string, string]> = [];
  let dataGate: ReturnType<typeof gate> | null = null;
  let responseGate: ReturnType<typeof gate> | null = null;
  let finishHandler: ((request: Frame) => Promise<Frame>) | null = null;
  let afterData: ((data: Frame) => Promise<void>) | null = null;
  const wire = {
    signal: controller.signal,
    respond: async (request: Frame, metadata: JsonObject, options?: { type?: MessageType; transferId?: Uint8Array }) => {
      responses.push({ ...frame(options?.type ?? request.header.type, metadata, undefined, 0, FrameFlag.RESPONSE, request.header.requestId),
        header: { ...request.header, flags: FrameFlag.RESPONSE, metadataLength: encodeStrictJson(metadata).length, transferId: options?.transferId ?? request.header.transferId } });
      if (responseGate) await responseGate.promise;
    },
    event: async (type: MessageType, metadata: JsonObject, options: { transferId?: Uint8Array; offset?: bigint; payload?: Uint8Array } = {}) => {
      const raw = frame(type, metadata, undefined, Number(options.offset ?? 0n), FrameFlag.EVENT, 0n, Buffer.from(options.payload ?? []));
      const sent = { ...raw, header: { ...raw.header, transferId: options.transferId ?? raw.header.transferId } };
      events.push(sent);
      if (type === MessageType.DATA) { if (dataGate) await dataGate.promise; if (afterData) await afterData(sent); }
    },
    request: async (type: MessageType, metadata: JsonObject, options: { transferId?: Uint8Array } = {}) => {
      const raw = frame(type, metadata, undefined, 0, FrameFlag.REQUEST, 2n);
      const request = { ...raw, header: { ...raw.header, transferId: options.transferId ?? raw.header.transferId } };
      finishes.push(request);
      if (finishHandler) return finishHandler(request);
      return { ...frame(type, { ...createSuccessMetadata(), leaseEpoch: metadata.leaseEpoch!, state: 'VERIFYING' }, undefined, 0, FrameFlag.RESPONSE, 2n),
        header: { ...request.header, flags: FrameFlag.RESPONSE, metadataLength: 200 } };
    },
    close: () => controller.abort(),
  } as unknown as WireConnection;
  const peer: TransferPeer = { connectionId: actor.connectionId, wire, principal: () => ({ userId: user.userId, username: user.username,
    authVersion: 1, aclVersion: 2, authMethod: 'password' }) };
  const coordinator = new DownloadCoordinator({ database: db, files, hashes, credit, log: (event, code) => logs.push([event, code]) });
  cleanups.push(async () => { dataGate?.resolve(); responseGate?.resolve(); controller.abort(); await coordinator.close(); await hashes.close(); await db.close(); });
  const metadata = { clientOperationId: randomUUID(), fileId: uploaded.file.fileId };
  const request = frame(MessageType.DOWNLOAD_BEGIN, metadata, undefined, 0, FrameFlag.REQUEST, 1n);
  const read = (transferId: string) => db.call('tasks.get', { userId: actor.userId, expectedAuthVersion: 1, transferId });
  async function begin() {
    await coordinator.begin(peer, request, metadata);
    const begun = validateG2Response(responses[0]!, 'server'); assert.equal(begun.type, MessageType.DOWNLOAD_BEGIN);
    if (begun.type !== MessageType.DOWNLOAD_BEGIN) throw new Error('Invalid fixture begin');
    await waitFor(async () => (await read(begun.metadata.task.transferId)).state !== 'PREPARING');
    await waitFor(() => events.some(event => event.header.type === MessageType.TASK_EVENT));
    await coordinator.begin(peer, request, metadata);
    const replay = validateG2Response(responses.at(-1)!, 'server');
    if (replay.type !== MessageType.DOWNLOAD_BEGIN) throw new Error('Invalid fixture replay');
    return { initial: begun.metadata, task: replay.metadata.task, lease: replay.metadata.lease };
  }
  const data = () => events.filter(event => event.header.type === MessageType.DATA);
  const window = (task: TaskSnapshot, limit: number) => coordinator.event(peer, frame(MessageType.WINDOW, { leaseEpoch: task.leaseEpoch, sendLimit: String(limit) }, task.transferId));
  const checkpoint = (task: TaskSnapshot, offset: number, digest = hash(content.subarray(0, offset))) => coordinator.event(peer,
    frame(MessageType.CHECKPOINT, { leaseEpoch: task.leaseEpoch, durablePrefixSha256: digest }, task.transferId, offset));
  const proof: ReceiptProof = { receiptId: randomUUID(), objectId: uploaded.file.objectId, version: uploaded.file.version,
    size: uploaded.file.size, sha256: uploaded.file.sha256 };
  const receipt = (task: TaskSnapshot, chosen = proof, chosenPeer = peer) => coordinator.receipt(chosenPeer,
    frame(MessageType.RECEIPT, chosen, task.transferId, 0, FrameFlag.REQUEST, 3n), chosen);
  return { coordinator, db, files, hashes, actor, credit, controller, peer, responses, events, finishes, metadata, request, content, proof,
    logs, begin, read, data, window, checkpoint, receipt, dir,
    setDataGate: (value: ReturnType<typeof gate> | null) => { dataGate = value; },
    setResponseGate: (value: ReturnType<typeof gate> | null) => { responseGate = value; },
    setFinish: (value: typeof finishHandler) => { finishHandler = value; },
    setAfterData: (value: typeof afterData) => { afterData = value; } };
}

async function damageObject(f: Awaited<ReturnType<typeof fixture>>): Promise<void> {
  const path = join(f.dir, 'objects', f.proof.objectId.slice(0, 2), f.proof.objectId);
  const original = await readFile(path); assert.deepEqual(original, f.content); assert(original.length > 0);
  const changed = Buffer.from(original);
  // A fixed replacement byte can equal the random original and inject no fault.
  changed[0] = changed[0]! ^ 0xff;
  const file = await open(path, 'r+');
  try { assert.equal((await file.write(changed, 0, 1, 0)).bytesWritten, 1); await file.sync(); }
  finally { await file.close(); }
  const actual = await readFile(path);
  assert.deepEqual(actual, changed); assert.notEqual(hash(actual), f.proof.sha256);
}

test('download prepares independently, requires replay lease/window, emits fixed chunks and completes only with matching receipt', async () => {
  const f = await fixture(); const { initial, task, lease } = await f.begin();
  assert.equal(initial.task.state, 'PREPARING'); assert.equal(initial.lease, null); assert(lease); assert.equal(task.state, 'TRANSFERRING');
  assert.equal(f.data().length, 0); await f.window(task, f.content.length); await waitFor(() => f.finishes.length === 1);
  assert.deepEqual(f.data().map(data => data.payload.length), [65536, 65536, 48929]);
  assert.deepEqual(Buffer.concat(f.data().map(data => data.payload)), f.content);
  assert.equal((await f.read(task.transferId)).state, 'AWAITING_RECEIPT'); assert.equal(f.credit.stats().reservedBytes, f.content.length);
  await assert.rejects(f.receipt(task, { ...f.proof, sha256: 'a'.repeat(64) }), { code: 'RECEIPT_MISMATCH' });
  await f.checkpoint(task, f.content.length); assert.equal(f.credit.stats().reservedBytes, 0); assert.equal(f.credit.stats().activeTasks, 0); await f.receipt(task);
  const completed = await f.read(task.transferId); assert.equal(completed.state, 'COMPLETED'); assert.equal(completed.durableOffset, String(f.content.length));
  await f.receipt(task); assert.equal((await f.read(task.transferId)).taskRevision, completed.taskRevision);
  await waitFor(() => f.coordinator.stats().downloads === 0); assert.equal(f.credit.stats().activeTasks, 0); assert.deepEqual(f.logs, []);
});

test('checkpoint validation is synchronous while credit remains held until SQLite persistence', async () => {
  const f = await fixture(randomBytes(1_310_720)); const { task } = await f.begin();
  const held = gate(); let entered = false; const original = f.db.call.bind(f.db);
  f.db.call = async <K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> => {
    if (command === 'tasks.checkpoint') { entered = true; await held.promise; }
    return original(command, input);
  };
  try {
    await f.window(task, 1_048_576); await waitFor(() => f.data().length === 16);
    assert.equal(f.credit.stats().reservedBytes, 1_048_576);
    const pending = f.checkpoint(task, 262_144); await f.window(task, 1_310_720);
    await waitFor(() => entered); assert.equal(f.data().length, 16); assert.equal(f.credit.stats().reservedBytes, 1_048_576);
    held.resolve(); await pending; await waitFor(() => f.finishes.length === 1);
    assert.equal(f.data().length, 20); assert.deepEqual(Buffer.concat(f.data().map(data => data.payload)), f.content);
    await f.checkpoint(task, f.content.length); await f.receipt(task); assert.equal((await f.read(task.transferId)).state, 'COMPLETED');
  } finally { held.resolve(); f.db.call = original; }
});

test('invalid windows, unknown offsets, wrong prefix hashes and foreign leases are rejected without advancing progress', async () => {
  const f = await fixture(randomBytes(200_000)); const { task } = await f.begin();
  assert.throws(() => f.window(task, 200_001), { code: 'BAD_FRAME' });
  assert.throws(() => f.checkpoint(task, 65536), { code: 'BAD_FRAME' });
  await f.window(task, 65536); await waitFor(() => f.data().length === 1);
  assert.throws(() => f.window(task, 10), { code: 'BAD_FRAME' });
  assert.throws(() => f.checkpoint(task, 1), { code: 'BAD_FRAME' });
  assert.throws(() => f.checkpoint(task, 65536, 'a'.repeat(64)), { code: 'BAD_FRAME' });
  assert.throws(() => f.coordinator.event({ ...f.peer, connectionId: randomUUID() }, frame(MessageType.WINDOW,
    { leaseEpoch: task.leaseEpoch, sendLimit: '65536' }, task.transferId)), { code: 'BAD_FRAME' });
  assert.equal((await f.read(task.transferId)).durableOffset, '0'); await f.checkpoint(task, 65536);
  assert.equal((await f.read(task.transferId)).durableOffset, '65536');
});

test('a partial window waits for a whole fixed chunk without spinning or reading past credit', async () => {
  const f = await fixture(randomBytes(100_000)); const { task } = await f.begin();
  await f.window(task, 1); await new Promise(resolve => setTimeout(resolve, 20)); assert.equal(f.data().length, 0);
  assert.equal(f.credit.stats().reservedBytes, 0); await f.window(task, 100_000); await waitFor(() => f.finishes.length === 1);
});

test('FINISH cannot overtake a borrowed DATA write and checkpoint cannot release its credit prematurely', async () => {
  const f = await fixture(randomBytes(20)); const { task } = await f.begin(); const held = gate(); f.setDataGate(held);
  try {
    await f.window(task, 20); await waitFor(() => f.data().length === 1);
    const pending = f.checkpoint(task, 20); await new Promise(resolve => setTimeout(resolve, 10));
    assert.equal(f.finishes.length, 0); assert.equal(f.credit.stats().reservedBytes, 20); assert.equal((await f.read(task.transferId)).durableOffset, '0');
    held.resolve(); await pending; await waitFor(() => f.finishes.length === 1);
    assert.equal(f.credit.stats().reservedBytes, 0);
  } finally { held.resolve(); }
});

test('empty object waits for WINDOW zero, emits no DATA and completes via receipt', async () => {
  const f = await fixture(Buffer.alloc(0)); const { task } = await f.begin();
  assert.equal(task.sha256, EMPTY_SHA256); assert.equal(f.finishes.length, 0); await f.window(task, 0);
  await waitFor(() => f.finishes.length === 1); assert.equal(f.data().length, 0); await f.checkpoint(task, 0); await f.receipt(task);
  assert.equal((await f.read(task.transferId)).state, 'COMPLETED');
});

test('disconnect during transmission fails P0 and returns all shared credit', async () => {
  const f = await fixture(randomBytes(200_000)); const { task } = await f.begin();
  await f.window(task, 65536); await waitFor(() => f.data().length === 1); f.controller.abort();
  await waitFor(async () => (await f.read(task.transferId)).state === 'FAILED');
  await waitFor(() => f.credit.stats().activeTasks === 0); assert.equal(f.credit.stats().reservedBytes, 0); assert.equal(f.finishes.length, 0);
});

test('AWAITING_RECEIPT survives disconnect and accepts idempotent proof from a new connection', async () => {
  const f = await fixture(); const { task } = await f.begin(); await f.window(task, f.content.length); await waitFor(() => f.finishes.length === 1);
  f.controller.abort(); await waitFor(() => f.coordinator.stats().downloads === 0);
  assert.equal((await f.read(task.transferId)).state, 'AWAITING_RECEIPT');
  const nextController = new AbortController(); const peer = { ...f.peer, connectionId: randomUUID(), wire: { ...f.peer.wire, signal: nextController.signal } as WireConnection };
  await f.receipt(task, f.proof, peer); assert.equal((await f.read(task.transferId)).state, 'COMPLETED');
});

test('cancel wins over later receipt and drains an in-flight DATA before releasing credit', async () => {
  const f = await fixture(randomBytes(20)); const { task } = await f.begin(); const held = gate(); f.setDataGate(held);
  try {
    await f.window(task, 20); await waitFor(() => f.data().length === 1);
    const cancelled = await f.db.call('tasks.cancel', { ...f.actor, transferId: task.transferId, leaseEpoch: task.leaseEpoch });
    await f.coordinator.cancel(f.peer, cancelled); assert.equal(f.credit.stats().reservedBytes, 20);
    held.resolve(); await waitFor(() => f.credit.stats().activeTasks === 0);
    await assert.rejects(f.receipt(task), { code: 'BAD_STATE' }); assert.equal((await f.read(task.transferId)).state, 'CANCELLED'); assert.equal(f.finishes.length, 0);
  } finally { held.resolve(); }
});

test('preflight rejects damaged objects before granting a lease', async () => {
  // 0x58 reproduces the old fault injector's collision with its fixed "X" byte.
  const f = await fixture(Buffer.alloc(180_001, 0x58)); await damageObject(f);
  const { initial, task, lease } = await f.begin(); assert.equal(initial.task.state, 'PREPARING');
  assert.equal(task.state, 'FAILED'); assert.equal(task.error?.code, 'HASH_MISMATCH'); assert.equal(lease, null); assert.equal(f.data().length, 0);
  await waitFor(() => f.credit.stats().activeTasks === 0);
});

test('file mutation after preflight is rejected before FINISH despite matching length', async () => {
  const f = await fixture(randomBytes(20)); const { task } = await f.begin();
  await damageObject(f); await f.window(task, 20);
  await waitFor(async () => (await f.read(task.transferId)).state === 'FAILED'); assert.equal(f.finishes.length, 0);
});

test('revoked READ access stops before the next chunk and cannot be revived by a receipt', async () => {
  const f = await fixture(randomBytes(200_000)); const { task } = await f.begin();
  f.setAfterData(async () => { await f.db.call('acl.replace', { userId: f.actor.userId, rules: [] }); });
  await f.window(task, 200_000); await waitFor(async () => (await f.read(task.transferId)).state === 'FAILED');
  await waitFor(() => f.credit.stats().activeTasks === 0); assert.equal(f.data().length, 1); assert.equal(f.finishes.length, 0);
  await assert.rejects(f.receipt(task), { code: 'BAD_STATE' });
});

test('LOCAL_COMMITTED finish proof follows the same receipt transaction and cleanup', async () => {
  const f = await fixture(randomBytes(20)); const { task } = await f.begin();
  f.setFinish(async request => ({ ...frame(MessageType.FINISH, { ...createSuccessMetadata(), leaseEpoch: task.leaseEpoch,
    state: 'LOCAL_COMMITTED', receipt: f.proof }, task.transferId, 0, FrameFlag.RESPONSE, request.header.requestId) }));
  await f.window(task, 20); await waitFor(async () => (await f.read(task.transferId)).state === 'COMPLETED');
  await waitFor(() => f.coordinator.stats().downloads === 0); assert.equal(f.credit.stats().activeTasks, 0);
});

test('WINDOW received before the BEGIN response callback is accepted while DATA waits for the response write', async () => {
  const f = await fixture(randomBytes(20));
  await f.coordinator.begin(f.peer, f.request, f.metadata);
  const initial = validateG2Response(f.responses[0]!, 'server');
  if (initial.type !== MessageType.DOWNLOAD_BEGIN) throw new Error('Invalid fixture begin');
  await waitFor(async () => (await f.read(initial.metadata.task.transferId)).state === 'TRANSFERRING');
  const task = await f.read(initial.metadata.task.transferId), held = gate(); f.setResponseGate(held);
  try {
    const replay = f.coordinator.begin(f.peer, f.request, f.metadata); await waitFor(() => f.responses.length === 2);
    await f.window(task, 20); await new Promise(resolve => setTimeout(resolve, 10));
    assert.equal(f.data().length, 0); assert.equal(f.credit.stats().reservedBytes, 0);
    held.resolve(); await replay; await waitFor(() => f.finishes.length === 1); assert.equal(f.data().length, 1);
  } finally { held.resolve(); }
});

test('shared admission failure before BEGIN response is propagated without an unknown-task event', async () => {
  const f = await fixture();
  for (let index = 0; index < 4; index++) f.credit.admit(randomUUID(), f.actor.connectionId, f.actor.userId);
  await assert.rejects(f.coordinator.begin(f.peer, f.request, f.metadata), { code: 'TASK_LIMIT' });
  await waitFor(() => f.coordinator.stats().downloads === 0);
  assert.equal(f.responses.length, 0); assert.equal(f.events.length, 0); assert.equal(f.hashes.stats().pending, 0);
  const page = await f.db.call('tasks.list', { userId: f.actor.userId, expectedAuthVersion: 1 });
  const task = page.tasks.find(item => item.clientOperationId === f.metadata.clientOperationId);
  assert.equal(task?.state, 'FAILED'); assert.equal(task?.error?.code, 'TASK_LIMIT'); assert.equal(f.credit.stats().activeTasks, 4);
});

test('retired download checkpoints and windows remain monotonic and hash-bound', async () => {
  const f = await fixture(randomBytes(200_000)); const { task } = await f.begin();
  await f.window(task, 131072); await waitFor(() => f.data().length === 2);
  const cancelled = await f.db.call('tasks.cancel', { ...f.actor, transferId: task.transferId, leaseEpoch: task.leaseEpoch });
  await f.coordinator.cancel(f.peer, cancelled); await waitFor(() => f.coordinator.stats().downloads === 0);
  await f.checkpoint(task, 65536); await f.checkpoint(task, 131072);
  assert.throws(() => f.checkpoint(task, 65536), { code: 'BAD_FRAME' });
  assert.throws(() => f.checkpoint(task, 131072, 'a'.repeat(64)), { code: 'BAD_FRAME' });
  await f.window(task, 200000); assert.throws(() => f.window(task, 180000), { code: 'BAD_FRAME' });
  assert.equal((await f.read(task.transferId)).state, 'CANCELLED'); assert.equal(f.credit.stats().reservedBytes, 0);
});

test('a send descriptor close error cannot strand download admission or cleanup ownership', async () => {
  const f = await fixture(randomBytes(20)), original = f.files.openObject.bind(f.files); let opened = 0;
  f.files.openObject = async objectId => {
    const file = await original(objectId); opened++;
    if (opened === 2) {
      const close = file.close.bind(file);
      file.close = async () => { await close(); throw Object.assign(new Error('Injected close failure'), { code: 'EIO' }); };
    }
    return file;
  };
  const { task } = await f.begin(); await f.window(task, 20);
  await waitFor(async () => (await f.read(task.transferId)).state === 'FAILED');
  await waitFor(() => f.coordinator.stats().downloads === 0);
  assert.equal(f.credit.stats().activeTasks, 0); assert.equal(f.credit.stats().reservedBytes, 0); assert.equal(f.finishes.length, 0);
  assert(f.logs.some(([event, code]) => event === 'DOWNLOAD_CLEANUP_FAILED' && code === 'STORAGE_CLOSE_UNCERTAIN'));
  assert.throws(() => f.files.assertCloseSafe(), { code: 'STORAGE_CLOSE_UNCERTAIN' });
});

test('receipt arriving before the FINISH response resolves does not deadlock and releases ownership after both settle', async () => {
  const f = await fixture(randomBytes(20)); const { task } = await f.begin(); const finish = gate();
  f.setFinish(async request => {
    await finish.promise;
    return frame(MessageType.FINISH, { ...createSuccessMetadata(), leaseEpoch: task.leaseEpoch, state: 'VERIFYING' },
      task.transferId, 0, FrameFlag.RESPONSE, request.header.requestId);
  });
  try {
    await f.window(task, 20); await waitFor(() => f.finishes.length === 1);
    await f.checkpoint(task, 20); await f.receipt(task);
    assert.equal((await f.read(task.transferId)).state, 'COMPLETED'); assert.equal(f.credit.stats().activeTasks, 0);
    finish.resolve(); await waitFor(() => f.coordinator.stats().downloads === 0 && f.coordinator.stats().pending === 0);
    assert.deepEqual(f.logs, []);
  } finally { finish.resolve(); }
});
