import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import fs, { type FileHandle } from 'node:fs/promises';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { LocalDownload, type DownloadBinding, type DownloadResumeContext, type LocalFileHasher } from '../packages/storage/src/client-files.js';
import { hashFile } from '../packages/storage/src/server-files.js';

const day = 24 * 60 * 60 * 1000;
const digest = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
const empty = digest(Buffer.alloc(0));
const newFields = ['leaseEpoch', 'createdAtMs', 'lastProgressAtMs', 'resetIntent'] as const;
type RecordData = Record<string, unknown>;
type Internals = { part: FileHandle; workspace: { file: FileHandle }; parent: { file: FileHandle } };
const internals = (local: LocalDownload): Internals => local as unknown as Internals;

async function fixture(t: TestContext) {
  await fs.mkdir('.runtime', { recursive: true, mode: 0o700 });
  const parent = await fs.mkdtemp(join(process.cwd(), '.runtime/manifest-v2-'));
  const resources: { close(): Promise<void> }[] = [];
  const keep = <T extends { close(): Promise<void> }>(resource: T): T => { resources.push(resource); return resource; };
  t.after(async () => {
    for (const resource of resources.reverse()) await resource.close();
    await fs.rm(parent, { recursive: true, force: true });
  });
  const parentStat = await fs.lstat(parent, { bigint: true });
  function options(bytes: Buffer) {
    const binding: DownloadBinding = { profileId: randomUUID(), serverIdentity: 'a'.repeat(64), userId: randomUUID(),
      transferId: randomUUID(), clientOperationId: randomUUID(), objectId: randomUUID(), version: '1', size: bytes.length, sha256: digest(bytes) };
    const selection = { destinationPath: join(parent, randomUUID()), parentIdentity: { dev: String(parentStat.dev), ino: String(parentStat.ino) } };
    const workspace = join(parent, `.sft-${binding.transferId}`), statePath = join(workspace, 'state.json');
    return { selection, binding, workspace, statePath, partPath: join(workspace, 'content.part') };
  }
  async function create(bytes: Buffer, resumeContext?: DownloadResumeContext, clock?: () => number) {
    const entry = options(bytes);
    const local = keep(await LocalDownload.create({ ...entry.selection, binding: entry.binding, ...(resumeContext ? { resumeContext } : {}), ...(clock ? { clock } : {}) }));
    return { ...entry, local };
  }
  async function saved(bytes: Buffer, resumeContext?: DownloadResumeContext) {
    const entry = await create(bytes, resumeContext);
    if (bytes.length) await entry.local.write(0, bytes);
    const receipt = await entry.local.publish(); await entry.local.close();
    return { ...entry, receipt };
  }
  return { parent, keep, options, create, saved };
}
const read = async (path: string): Promise<RecordData> => JSON.parse(await fs.readFile(path, 'utf8')) as RecordData;
const write = (path: string, record: RecordData): Promise<void> => fs.writeFile(path, JSON.stringify(record));
function legacy(record: RecordData): RecordData {
  const v1 = { ...record, schemaVersion: 1 };
  for (const field of newFields) delete (v1 as RecordData)[field];
  return v1;
}

test('new manifests write v2 with fixed binding and explicit unknown P0 context', async t => {
  const f = await fixture(t), bytes = Buffer.from('fixed binding'), entry = await f.create(bytes);
  const manifest = await read(entry.statePath);
  assert.equal(manifest.schemaVersion, 2); assert.deepEqual(manifest.binding, entry.binding);
  assert.equal(Object.keys(manifest.binding as object).length, 9);
  for (const field of newFields) assert.equal(manifest[field], null);
  assert.equal(manifest.durableOffset, 0); assert.equal(manifest.durablePrefixSha256, empty);
  assert.equal((await fs.lstat(entry.statePath)).mode & 0o7777, 0o600);
  await entry.local.write(0, bytes); await entry.local.checkpoint();
  const checkpoint = await read(entry.statePath);
  assert.equal(checkpoint.schemaVersion, 2); assert.deepEqual(checkpoint.binding, entry.binding);
  for (const field of newFields) assert.equal(checkpoint[field], null);
});

test('initial resume context uses server creation, only real checkpoint progress extends expiry and saved receipts survive expiry', async t => {
  const f = await fixture(t), bytes = Buffer.from('bounded lifetime');
  let now = Date.now();
  const context = { leaseEpoch: '18446744073709551615', createdAtMs: now, expiresAtMs: now + day };
  const entry = await f.create(bytes, context, () => now);
  assert.equal(entry.local.snapshot().createdAtMs, context.createdAtMs);
  assert.equal(entry.local.snapshot().lastProgressAtMs, context.createdAtMs);
  assert.equal(entry.local.snapshot().leaseEpoch, context.leaseEpoch);
  now += 1000; await entry.local.checkpoint(); assert.equal(entry.local.snapshot().expiresAtMs, context.expiresAtMs);
  await entry.local.write(0, bytes); await entry.local.checkpoint(); const progressAt = now;
  now += 1000; const receipt = await entry.local.publish();
  const record = await read(entry.statePath);
  assert.equal(record.createdAtMs, context.createdAtMs); assert.equal(record.lastProgressAtMs, progressAt);
  assert.equal(record.expiresAtMs, progressAt + day); assert.equal(record.resetIntent, null);
  await entry.local.close();
  await write(entry.statePath, { ...record, createdAtMs: 1000, lastProgressAtMs: 2000, expiresAtMs: 2000 + day });
  const reopened = f.keep(await LocalDownload.reopenCommitted(entry.selection, entry.binding));
  assert.deepEqual(reopened.snapshot().receipt, receipt); // Expired reception does not erase a saved file or its receipt.
  await reopened.markReceiptAcknowledged(receipt.receiptId);
  assert.equal((await read(entry.statePath)).expiresAtMs, 2000 + day);
});

test('create and receipt recovery capture caller-owned context and hash configuration before asynchronous work', async t => {
  const f = await fixture(t), bytes = Buffer.from('immutable initialization inputs'), entry = f.options(bytes);
  const now = Date.now(), resumeContext = { leaseEpoch: '2', createdAtMs: now, expiresAtMs: now + day }, expectedContext = { ...resumeContext };
  let hashCalls = 0;
  const originalHasher: LocalFileHasher = async file => {
    hashCalls++;
    try { return await hashFile(file); } finally { await file.close(); }
  };
  const replacedHasher: LocalFileHasher = async file => { await file.close(); throw new Error('caller replaced hash configuration'); };
  const options = { ...entry.selection, binding: entry.binding, resumeContext, hash: originalHasher };
  const pending = LocalDownload.create(options);
  resumeContext.leaseEpoch = '0'; resumeContext.createdAtMs = -1; resumeContext.expiresAtMs = 0; options.hash = replacedHasher;
  const local = f.keep(await pending), record = await read(entry.statePath);
  assert.equal(record.leaseEpoch, expectedContext.leaseEpoch); assert.equal(record.createdAtMs, expectedContext.createdAtMs);
  assert.equal(record.lastProgressAtMs, expectedContext.createdAtMs); assert.equal(record.expiresAtMs, expectedContext.expiresAtMs);
  await local.write(0, bytes); const receipt = await local.publish(); await local.close();
  const recoveryOptions = { hash: originalHasher }, recovery = LocalDownload.reopenCommitted(entry.selection, entry.binding, recoveryOptions);
  recoveryOptions.hash = replacedHasher;
  const reopened = f.keep(await recovery);
  assert.equal(hashCalls, 2); assert.deepEqual(reopened.snapshot().receipt, receipt);
  assert.equal(reopened.snapshot().leaseEpoch, expectedContext.leaseEpoch);
  assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
});

test('create rejects incomplete, noncanonical or excessive initial resume context before making files', async t => {
  const f = await fixture(t), bytes = Buffer.from('initial lifetime'), entry = f.options(bytes);
  const valid = { leaseEpoch: '1', createdAtMs: 1000, expiresAtMs: 1000 + day };
  const invalid: unknown[] = [null, {}, [], { ...valid, extra: true }, { ...valid, leaseEpoch: null },
    ...['0', '-1', '01', '1.0', '18446744073709551616', 1].map(leaseEpoch => ({ ...valid, leaseEpoch })),
    ...[-1, 1.5, Infinity, Number.MAX_SAFE_INTEGER + 1, null].map(createdAtMs => ({ ...valid, createdAtMs })),
    ...[0, 999, 1000, 1000 + day + 1, Number.MAX_SAFE_INTEGER + 1, null].map(expiresAtMs => ({ ...valid, expiresAtMs })),
  ];
  for (const resumeContext of invalid) {
    await assert.rejects(LocalDownload.create({ ...entry.selection, binding: entry.binding,
      resumeContext: resumeContext as DownloadResumeContext }), { code: 'LOCAL_BAD_INPUT' });
  }
  await assert.rejects(LocalDownload.create({ ...entry.selection, binding: entry.binding, resumeContext: valid, expiresAtMs: valid.expiresAtMs + 1 }),
    { code: 'LOCAL_BAD_INPUT' });
  await assert.rejects(LocalDownload.create({ ...entry.selection, binding: entry.binding, hash: 1 as unknown as LocalFileHasher }),
    { code: 'LOCAL_BAD_INPUT' });
  await assert.rejects(LocalDownload.reopenCommitted(entry.selection, entry.binding, { hash: 1 as unknown as LocalFileHasher }),
    { code: 'LOCAL_BAD_INPUT' });
  const zero = f.options(Buffer.alloc(0));
  await assert.rejects(LocalDownload.create({ ...zero.selection, binding: { ...zero.binding, sha256: 'a'.repeat(64) } }), { code: 'LOCAL_BAD_INPUT' });
  assert.deepEqual(await fs.readdir(f.parent), []);
});

test('v1 published and committing receipts migrate to v2 without changing identity or acknowledgement', async t => {
  const f = await fixture(t), bytes = Buffer.from('legacy saved bytes');
  for (const [state, acknowledged] of [['COMMITTING', false], ['LOCAL_COMMITTED', false], ['LOCAL_COMMITTED', true]] as const) {
    const entry = await f.saved(bytes);
    await write(entry.statePath, { ...legacy(await read(entry.statePath)), state, receiptAcknowledged: acknowledged, expiresAtMs: 1 });
    const before = await fs.lstat(entry.selection.destinationPath, { bigint: true });
    const recovered = f.keep(await LocalDownload.reopenCommitted(entry.selection, entry.binding));
    assert.deepEqual(recovered.snapshot().receipt, entry.receipt); assert.equal(recovered.snapshot().receiptAcknowledged, acknowledged);
    const record = await read(entry.statePath);
    assert.equal(record.schemaVersion, 2); assert.equal(record.expiresAtMs, 1); assert.deepEqual(record.binding, entry.binding);
    for (const field of newFields) assert.equal(record[field], null);
    assert.equal((await fs.lstat(entry.selection.destinationPath, { bigint: true })).ino, before.ino);
    assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
    await recovered.markReceiptAcknowledged(entry.receipt.receiptId); await recovered.close();
    await LocalDownload.cleanupTerminal(entry.selection, entry.binding);
    assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
  }
});

test('legacy unfinished state is never silently resumed and terminal cleanup still accepts a v1 tombstone', async t => {
  const f = await fixture(t), bytes = Buffer.from('legacy partial'), entry = await f.create(bytes);
  await entry.local.write(0, bytes.subarray(0, 4)); await entry.local.checkpoint(); await entry.local.close();
  const v1 = legacy(await read(entry.statePath)); await write(entry.statePath, v1);
  await assert.rejects(LocalDownload.reopenCommitted(entry.selection, entry.binding), { code: 'LOCAL_RECOVERY_REQUIRED' });
  assert.deepEqual(await read(entry.statePath), v1); assert.deepEqual(await fs.readFile(entry.partPath), bytes.subarray(0, 4));
  await write(entry.statePath, { ...v1, state: 'CANCELLED' });
  await LocalDownload.cleanupTerminal(entry.selection, entry.binding); await assert.rejects(fs.stat(entry.workspace), { code: 'ENOENT' });
});

test('v2 parsing rejects absent or unknown fields, forged bindings and impossible offsets without altering the final file', async t => {
  const f = await fixture(t), bytes = Buffer.from('strict manifest'), entry = await f.saved(bytes), original = await read(entry.statePath);
  for (const key of Object.keys(original)) {
    const missing = { ...original }; delete missing[key]; await write(entry.statePath, missing);
    await assert.rejects(LocalDownload.reopenCommitted(entry.selection, entry.binding), { code: 'LOCAL_UNSAFE' });
  }
  for (const change of [
    { extra: true }, { schemaVersion: 3 }, { schemaVersion: 1 }, { state: 'READY' },
    { receivedBytes: -1 }, { receivedBytes: bytes.length + 1 }, { receivedBytes: '1' },
    { durableOffset: bytes.length + 1 }, { durableOffset: 0, durablePrefixSha256: 'a'.repeat(64) },
    { durablePrefixSha256: 'A'.repeat(64) }, { receiptId: null }, { receiptAcknowledged: 1 },
    { parentIdentity: { ...(original.parentIdentity as object), extra: true } },
  ]) {
    await write(entry.statePath, { ...original, ...change });
    await assert.rejects(LocalDownload.reopenCommitted(entry.selection, entry.binding), { code: 'LOCAL_UNSAFE' });
  }
  await write(entry.statePath, { ...original, binding: { ...entry.binding, userId: randomUUID() } });
  await assert.rejects(LocalDownload.reopenCommitted(entry.selection, entry.binding), { code: 'LOCAL_CHANGED' });
  for (const content of [' '.repeat(16 * 1024 + 1), JSON.stringify(original).replace('"schemaVersion":2', '"schemaVersion":2,"schemaVersion":2'),
    JSON.stringify({ ...original, resetIntent: { deep: { too: { far: 1 } } } })]) {
    await fs.writeFile(entry.statePath, content);
    await assert.rejects(LocalDownload.reopenCommitted(entry.selection, entry.binding), { code: 'LOCAL_UNSAFE' });
  }
  assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
});

test('v2 lifetime context is either fully unknown or valid, and the absolute seven-day cap is enforced', async t => {
  const f = await fixture(t), bytes = Buffer.from('lifetime proof'), entry = await f.saved(bytes), original = await read(entry.statePath);
  const known = { ...original, leaseEpoch: '2', createdAtMs: 1000, lastProgressAtMs: 1000 + 6 * day, expiresAtMs: 1000 + 7 * day };
  for (const change of [
    { leaseEpoch: null }, { createdAtMs: null }, { lastProgressAtMs: null }, { leaseEpoch: '0' }, { leaseEpoch: '01' },
    { leaseEpoch: '18446744073709551616' }, { createdAtMs: -1 }, { lastProgressAtMs: 999 },
    { expiresAtMs: known.lastProgressAtMs }, { expiresAtMs: known.expiresAtMs + 1 },
    { lastProgressAtMs: 1000 }, { createdAtMs: 1.5 }, { expiresAtMs: Number.MAX_SAFE_INTEGER + 1 },
  ]) {
    await write(entry.statePath, { ...known, ...change });
    await assert.rejects(LocalDownload.reopenCommitted(entry.selection, entry.binding), { code: 'LOCAL_UNSAFE' });
  }
  await write(entry.statePath, known);
  const reopened = f.keep(await LocalDownload.reopenCommitted(entry.selection, entry.binding));
  assert.equal(reopened.snapshot().expiresAtMs, known.expiresAtMs); assert.deepEqual(reopened.snapshot().receipt, entry.receipt);
});

test('RESETTING schemas require a coherent durable intent and tolerate skipped epochs without executing a reset', async t => {
  const f = await fixture(t), bytes = Buffer.from('old checkpoint and tail'), now = Date.now(), context = { leaseEpoch: '2', createdAtMs: now, expiresAtMs: now + day };
  const entry = await f.create(bytes, context); await entry.local.write(0, bytes); await entry.local.checkpoint(); await entry.local.close();
  const original = await read(entry.statePath);
  const intent = { resumeOperationId: randomUUID(), oldLeaseEpoch: '2', newLeaseEpoch: '5', oldDurableOffset: bytes.length,
    oldDurablePrefixSha256: digest(bytes), targetOffset: 5, targetPrefixSha256: digest(bytes.subarray(0, 5)) };
  const valid = { ...original, state: 'RESETTING', resetIntent: intent };
  const validatePending = async (record: RecordData) => {
    await write(entry.statePath, record);
    await assert.rejects(LocalDownload.reopenCommitted(entry.selection, entry.binding), { code: 'LOCAL_RECOVERY_REQUIRED' });
    assert.deepEqual(await read(entry.statePath), record); assert.deepEqual(await fs.readFile(entry.partPath), bytes);
  };
  await validatePending(valid);
  await validatePending({ ...valid, resetIntent: { ...intent, targetOffset: 0, targetPrefixSha256: empty } });
  await validatePending({ ...valid, resetIntent: { ...intent, targetOffset: bytes.length, targetPrefixSha256: digest(bytes) } });
  await validatePending({ ...original, state: 'SUSPENDED' });
  for (const change of [
    { resetIntent: null }, { leaseEpoch: null, createdAtMs: null, lastProgressAtMs: null },
    { receiptId: randomUUID() }, { receiptAcknowledged: true }, { state: 'RECEIVING' },
  ]) {
    await write(entry.statePath, { ...valid, ...change });
    await assert.rejects(LocalDownload.reopenCommitted(entry.selection, entry.binding), { code: 'LOCAL_UNSAFE' });
  }
  for (const change of [
    { extra: true }, { resumeOperationId: '00000000-0000-0000-0000-000000000000' }, { oldLeaseEpoch: '1' },
    { newLeaseEpoch: '2' }, { newLeaseEpoch: '1' }, { newLeaseEpoch: '18446744073709551616' },
    { oldDurableOffset: bytes.length - 1 }, { oldDurablePrefixSha256: 'a'.repeat(64) }, { targetOffset: bytes.length + 1 },
    { targetOffset: -1 }, { targetOffset: 1.5 }, { targetOffset: 0 },
    { targetOffset: bytes.length }, { targetPrefixSha256: 'A'.repeat(64) },
  ]) {
    await write(entry.statePath, { ...valid, resetIntent: { ...intent, ...change } });
    await assert.rejects(LocalDownload.reopenCommitted(entry.selection, entry.binding), { code: 'LOCAL_UNSAFE' });
  }
  for (const field of Object.keys(intent)) {
    const missing: RecordData = { ...intent }; delete missing[field]; await write(entry.statePath, { ...valid, resetIntent: missing });
    await assert.rejects(LocalDownload.reopenCommitted(entry.selection, entry.binding), { code: 'LOCAL_UNSAFE' });
  }
});

test('rename followed by sync failure fences every already queued mutation and permits close', async t => {
  const f = await fixture(t), bytes = Buffer.from('prefix plus tail'), entry = await f.create(bytes);
  await entry.local.write(0, bytes.subarray(0, 6));
  const directory = internals(entry.local).workspace.file;
  let entered!: () => void, release!: () => void;
  const ready = new Promise<void>(resolve => { entered = resolve; }), gate = new Promise<void>(resolve => { release = resolve; });
  t.mock.method(directory, 'sync', async () => { entered(); await gate; throw new Error('injected uncertain directory sync'); });
  const first = entry.local.checkpoint(); const firstCheck = assert.rejects(first, { code: 'LOCAL_IO' }); await ready;
  const queued = [entry.local.write(6, bytes.subarray(6)), entry.local.checkpoint(), entry.local.publish(),
    entry.local.markReceiptAcknowledged(randomUUID()), entry.local.cancel()];
  const checks = queued.map(pending => assert.rejects(pending, { code: 'LOCAL_RECOVERY_REQUIRED' }));
  release(); await firstCheck; await Promise.all(checks);
  const persisted = await read(entry.statePath);
  assert.equal(persisted.state, 'RECEIVING'); assert.equal(persisted.durableOffset, 6);
  assert.equal(entry.local.snapshot().durableOffset, 0); assert.deepEqual(await fs.readFile(entry.partPath), bytes.subarray(0, 6));
  for (const action of [() => entry.local.write(6, bytes.subarray(6)), () => entry.local.checkpoint(), () => entry.local.publish(),
    () => entry.local.cancel(), () => entry.local.markReceiptAcknowledged(randomUUID())]) {
    await assert.rejects(action(), { code: 'LOCAL_RECOVERY_REQUIRED' });
  }
  assert.deepEqual(await read(entry.statePath), persisted); await entry.local.close();
  assert.equal(internals(entry.local).part.fd, -1); assert.equal(directory.fd, -1);
});

test('temporary sync failure before rename leaves the old manifest and permits a later checkpoint', async t => {
  const f = await fixture(t), bytes = Buffer.from('safe retry before rename'), entry = await f.create(bytes);
  await entry.local.write(0, bytes); const before = await read(entry.statePath), open = fs.open;
  const mocked = t.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
    const file = await Reflect.apply(open, fs, args);
    if (String(args[0]).includes('/.state-')) t.mock.method(file, 'sync', async () => { throw new Error('temporary sync'); });
    return file;
  });
  await assert.rejects(entry.local.checkpoint(), { code: 'LOCAL_IO' }); assert.deepEqual(await read(entry.statePath), before);
  mocked.mock.restore();
  assert.equal((await entry.local.checkpoint()).durableOffset, bytes.length); assert.equal((await entry.local.publish()).sha256, digest(bytes));
});

test('v1 and v2 cancellation can retain an unexposed receipt ID after a pre-rename publication intent failure', async t => {
  const f = await fixture(t), bytes = Buffer.from('unpublished receipt allocation');
  for (const version of [1, 2]) {
    const entry = await f.create(bytes); await entry.local.write(0, bytes);
    const open = fs.open;
    const mocked = t.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
      const file = await Reflect.apply(open, fs, args);
      if (String(args[0]).startsWith(`${entry.workspace}/.state-`)) t.mock.method(file, 'sync', async () => { throw new Error('intent not renamed'); });
      return file;
    });
    await assert.rejects(entry.local.publish(), { code: 'LOCAL_IO' }); mocked.mock.restore();
    assert.equal((await read(entry.statePath)).receiptId, null);
    const cancelled = await entry.local.cancel(); assert.equal(cancelled.receipt, null); await entry.local.close();
    const record = await read(entry.statePath);
    assert.equal(record.state, 'CANCELLED'); assert.equal(typeof record.receiptId, 'string'); assert.equal(record.durableOffset, 0);
    if (version === 1) await write(entry.statePath, legacy(record));
    await LocalDownload.cleanupTerminal(entry.selection, entry.binding);
    await assert.rejects(fs.stat(entry.workspace), { code: 'ENOENT' });
    await assert.rejects(fs.stat(entry.selection.destinationPath), { code: 'ENOENT' });
  }
});

test('post-rename stat and close failures also establish the durable-state barrier', async t => {
  const f = await fixture(t), bytes = Buffer.from('post-rename failures');
  for (const phase of ['stat', 'close'] as const) {
    const entry = await f.create(bytes); await entry.local.write(0, bytes);
    const open = fs.open, rename = fs.rename; let renamed = false, injected = false;
    const opened = t.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
      const file = await Reflect.apply(open, fs, args);
      if (String(args[0]).startsWith(`${entry.workspace}/.state-`)) {
        if (phase === 'stat') {
          const stat = file.stat;
          t.mock.method(file, 'stat', async (...arguments_: unknown[]) => {
            if (renamed && !injected) { injected = true; throw new Error('post-rename stat'); }
            return Reflect.apply(stat, file, arguments_);
          });
        } else {
          const close = file.close.bind(file);
          t.mock.method(file, 'close', async () => { await close(); if (renamed && !injected) { injected = true; throw new Error('post-rename close'); } });
        }
      }
      return file;
    });
    const renamedMock = t.mock.method(fs, 'rename', async (...args: Parameters<typeof fs.rename>) => {
      await Reflect.apply(rename, fs, args); if (String(args[1]) === entry.statePath) renamed = true;
    });
    await assert.rejects(entry.local.checkpoint(), { code: 'LOCAL_IO' }); assert(injected);
    await assert.rejects(entry.local.cancel(), { code: 'LOCAL_RECOVERY_REQUIRED' });
    await assert.rejects(entry.local.publish(), { code: 'LOCAL_RECOVERY_REQUIRED' });
    assert.equal((await read(entry.statePath)).durableOffset, bytes.length); assert.equal(entry.local.snapshot().durableOffset, 0);
    opened.mock.restore(); renamedMock.mock.restore(); await entry.local.close();
  }
});

test('failed acknowledgement sync cannot be retried from stale memory and reopens the same saved receipt', async t => {
  const f = await fixture(t), bytes = Buffer.from('receipt acknowledgement'), entry = await f.saved(bytes);
  const local = f.keep(await LocalDownload.reopenCommitted(entry.selection, entry.binding)), directory = internals(local).workspace.file;
  t.mock.method(directory, 'sync', async () => { throw new Error('ack sync failed'); });
  await assert.rejects(local.markReceiptAcknowledged(entry.receipt.receiptId), { code: 'LOCAL_IO' });
  assert.equal(local.snapshot().receiptAcknowledged, false); assert.equal((await read(entry.statePath)).receiptAcknowledged, true);
  for (const action of [() => local.markReceiptAcknowledged(entry.receipt.receiptId), () => local.cancel(), () => local.publish()]) {
    await assert.rejects(action(), { code: 'LOCAL_RECOVERY_REQUIRED' });
  }
  await local.close();
  const recovered = f.keep(await LocalDownload.reopenCommitted(entry.selection, entry.binding));
  assert.equal(recovered.snapshot().receiptAcknowledged, true); assert.deepEqual(recovered.snapshot().receipt, entry.receipt);
  assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
});

test('initial manifest link followed by a stat failure closes all owned handles and leaves inspectable v2 evidence', async t => {
  const f = await fixture(t), bytes = Buffer.from('initial link failure'), entry = f.options(bytes);
  const open = fs.open, link = fs.link, opened: FileHandle[] = []; let linked = false, failed = false;
  const openMock = t.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
    const file = await Reflect.apply(open, fs, args); opened.push(file);
    if (String(args[0]).startsWith(`${entry.workspace}/.state-`)) {
      const stat = file.stat;
      t.mock.method(file, 'stat', async (...arguments_: unknown[]) => {
        if (linked && !failed) { failed = true; throw new Error('initial manifest linked, stat failed'); }
        return Reflect.apply(stat, file, arguments_);
      });
    }
    return file;
  });
  const linkMock = t.mock.method(fs, 'link', async (...args: Parameters<typeof fs.link>) => {
    await Reflect.apply(link, fs, args); if (String(args[1]) === entry.statePath) linked = true;
  });
  await assert.rejects(LocalDownload.create({ ...entry.selection, binding: entry.binding }), { code: 'LOCAL_IO' });
  openMock.mock.restore(); linkMock.mock.restore();
  assert(failed); assert(opened.length >= 4); assert(opened.every(file => file.fd === -1));
  const record = await read(entry.statePath);
  assert.equal(record.schemaVersion, 2); assert.equal(record.state, 'RECEIVING'); assert.equal(record.durableOffset, 0);
  assert.equal((await fs.lstat(entry.statePath)).nlink, 1); assert.equal((await fs.lstat(entry.partPath)).size, 0);
  await assert.rejects(fs.stat(entry.selection.destinationPath), { code: 'ENOENT' });
});

test('a queued cancel cannot overwrite a final manifest whose rename succeeded but directory sync failed', async t => {
  const f = await fixture(t), bytes = Buffer.from('saved before final manifest sync'), entry = await f.create(bytes);
  await entry.local.write(0, bytes);
  const directory = internals(entry.local).workspace.file, sync = directory.sync.bind(directory); let count = 0;
  t.mock.method(directory, 'sync', async () => {
    if (++count === 2) throw new Error('LOCAL_COMMITTED renamed, final directory sync failed');
    await sync();
  });
  const publication = entry.local.publish(), cancellation = entry.local.cancel();
  await Promise.all([assert.rejects(publication, { code: 'LOCAL_IO' }), assert.rejects(cancellation, { code: 'LOCAL_RECOVERY_REQUIRED' })]);
  const record = await read(entry.statePath);
  assert.equal(record.state, 'LOCAL_COMMITTED'); assert.equal(entry.local.snapshot().state, 'COMMITTING');
  assert.equal(typeof record.receiptId, 'string'); assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
  await entry.local.close();
  const recovered = f.keep(await LocalDownload.reopenCommitted(entry.selection, entry.binding));
  assert.equal(recovered.snapshot().receipt!.receiptId, record.receiptId);
  assert.equal(recovered.snapshot().state, 'LOCAL_COMMITTED');
});
