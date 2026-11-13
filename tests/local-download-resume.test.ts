import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import fs, { type FileHandle } from 'node:fs/promises';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { LocalDownload, SourceFile, type DownloadBinding, type DownloadLeaseReset, type LocalFileHasher } from '../packages/storage/src/client-files.js';
import { hashFile } from '../packages/storage/src/server-files.js';

const day = 86_400_000, digest = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
const empty = digest(Buffer.alloc(0));
type RecordData = Record<string, unknown>;
type Internals = { part: FileHandle; workspace: { file: FileHandle }; parent: { file: FileHandle } };
const internals = (local: LocalDownload): Internals => local as unknown as Internals;
const read = async (path: string): Promise<RecordData> => JSON.parse(await fs.readFile(path, 'utf8')) as RecordData;
const write = (path: string, record: RecordData): Promise<void> => fs.writeFile(path, JSON.stringify(record));

async function fixture(t: TestContext) {
  await fs.mkdir('.runtime', { recursive: true, mode: 0o700 });
  const parent = await fs.mkdtemp(join(process.cwd(), '.runtime/download-resume-'));
  const resources: { close(): Promise<void> }[] = [];
  const releases: (() => void)[] = [];
  const keep = <T extends { close(): Promise<void> }>(resource: T): T => { resources.push(resource); return resource; };
  t.after(async () => {
    for (const release of releases) release();
    for (const resource of resources.reverse()) await resource.close().catch(() => undefined);
    await fs.rm(parent, { recursive: true, force: true });
  });
  const stat = await fs.lstat(parent, { bigint: true });
  const parentIdentity = { dev: String(stat.dev), ino: String(stat.ino) };
  const clock = { now: Date.now() }; const now = () => clock.now;
  function options(bytes: Buffer) {
    const binding: DownloadBinding = { profileId: randomUUID(), serverIdentity: 'a'.repeat(64), userId: randomUUID(),
      transferId: randomUUID(), clientOperationId: randomUUID(), objectId: randomUUID(), version: '1', size: bytes.length, sha256: digest(bytes) };
    const selection = { destinationPath: join(parent, randomUUID()), parentIdentity };
    const workspace = join(parent, `.sft-${binding.transferId}`);
    return { selection, binding, workspace, statePath: join(workspace, 'state.json'), partPath: join(workspace, 'content.part') };
  }
  async function create(bytes: Buffer) {
    const entry = options(bytes), context = { leaseEpoch: '1', createdAtMs: clock.now, expiresAtMs: clock.now + day };
    const local = keep(await LocalDownload.create({ ...entry.selection, binding: entry.binding, resumeContext: context, clock: now }));
    return { ...entry, local, context };
  }
  return { parent, parentIdentity, keep, options, create, clock, now, releases };
}
async function append(local: LocalDownload, bytes: Buffer, offset = 0): Promise<void> {
  for (let position = offset; position < bytes.length; position += 65_536) await local.write(position, bytes.subarray(position, position + 65_536));
}
function lease(local: LocalDownload, targetOffset: number, targetPrefixSha256: string): DownloadLeaseReset {
  const snapshot = local.snapshot();
  return { resumeOperationId: randomUUID(), oldLeaseEpoch: snapshot.leaseEpoch!, newLeaseEpoch: String(BigInt(snapshot.leaseEpoch!) + 1n),
    targetOffset, targetPrefixSha256, createdAtMs: snapshot.createdAtMs!, expiresAtMs: snapshot.expiresAtMs };
}

test('complete recovered evidence can publish with DATA admission kept closed, while incomplete evidence is refused', async t => {
  const f = await fixture(t);
  for (const bytes of [Buffer.alloc(0), Buffer.alloc(65539, 0x48)]) {
    const entry = await f.create(bytes);
    await append(entry.local, bytes); await entry.local.suspend();
    const recovered = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding));
    await assert.rejects(recovered.publish(), { code: 'LOCAL_RECOVERY_REQUIRED' });
    const publishing = recovered.publishRecovered(); assert.equal(recovered.publishRecovered(), publishing);
    await assert.rejects(recovered.write(bytes.length, Buffer.from('x')), { code: 'LOCAL_RECOVERY_REQUIRED' });
    const proof = await publishing; assert.equal(proof.sha256, digest(bytes));
    assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
    assert.equal(recovered.snapshot().state, 'LOCAL_COMMITTED');
  }
  const entry = await f.create(Buffer.from('incomplete')); await entry.local.write(0, Buffer.from('in')); await entry.local.suspend();
  const recovered = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding));
  await assert.rejects(recovered.publishRecovered(), { code: 'LOCAL_RECOVERY_REQUIRED' });
  await assert.rejects(fs.access(entry.selection.destinationPath));
});

test('suspend fences new admission immediately, drains copied FIFO DATA and persists its checkpoint before closing', { timeout: 10_000 }, async t => {
  const f = await fixture(t), bytes = Buffer.from('first and second'), entry = await f.create(bytes), part = internals(entry.local).part;
  const original = part.write.bind(part); let entered!: () => void, release!: () => void;
  const ready = new Promise<void>(resolve => { entered = resolve; }), gate = new Promise<void>(resolve => { release = resolve; });
  f.releases.push(release);
  let first = true;
  t.mock.method(part, 'write', async (...args: unknown[]) => { if (first) { first = false; entered(); await gate; } return Reflect.apply(original, part, args); });
  const copied = Buffer.from(bytes.subarray(0, 5)), before = entry.local.write(0, copied); await ready;
  const second = entry.local.write(5, bytes.subarray(5)); copied.fill(0);
  f.clock.now += 1000;
  const suspension = entry.local.suspend();
  assert.equal(entry.local.suspend(), suspension);
  for (const action of [() => entry.local.write(0, bytes), () => entry.local.checkpoint(), () => entry.local.publish(), () => entry.local.cancel()]) {
    await assert.rejects(action(), { code: 'LOCAL_CLOSED' });
  }
  release(); await Promise.all([before, second]); const saved = await suspension;
  assert.equal(saved.state, 'SUSPENDED'); assert.equal(saved.durableOffset, bytes.length); assert.equal(saved.durablePrefixSha256, digest(bytes));
  assert.equal(saved.lastProgressAtMs, f.clock.now); assert.equal(saved.expiresAtMs, f.clock.now + day);
  assert.equal((await read(entry.statePath)).state, 'SUSPENDED'); assert.deepEqual(await fs.readFile(entry.partPath), bytes);
  assert.equal(part.fd, -1); assert.equal(internals(entry.local).workspace.file.fd, -1); await entry.local.close();
});

test('empty checkpoints and suspension do not extend lifetime; real progress uses the clock without regressing server creation', async t => {
  const f = await fixture(t), bytes = Buffer.from('clock'), entry = await f.create(bytes);
  f.clock.now += 1000;
  await entry.local.checkpoint(); assert.equal(entry.local.snapshot().expiresAtMs, entry.context.expiresAtMs);
  assert.equal(entry.local.snapshot().lastProgressAtMs, entry.context.createdAtMs);
  f.clock.now = entry.context.createdAtMs - 1000;
  await append(entry.local, bytes); await entry.local.checkpoint();
  assert.equal(entry.local.snapshot().lastProgressAtMs, entry.context.createdAtMs);
  assert.equal(entry.local.snapshot().expiresAtMs, entry.context.expiresAtMs);
  f.clock.now = entry.context.createdAtMs + 2000;
  const saved = await entry.local.suspend();
  assert.equal(saved.lastProgressAtMs, entry.context.createdAtMs); assert.equal(saved.expiresAtMs, entry.context.expiresAtMs);
});

test('expired writes/checkpoints cannot revive a task and suspend closes without upgrading the tail', async t => {
  const f = await fixture(t), bytes = Buffer.from('expired tail'), entry = await f.create(bytes);
  await append(entry.local, bytes); const before = await read(entry.statePath);
  f.clock.now = entry.context.expiresAtMs;
  await assert.rejects(entry.local.checkpoint(), { code: 'LOCAL_EXPIRED' });
  await assert.rejects(entry.local.publish(), { code: 'LOCAL_EXPIRED' });
  f.clock.now -= 1;
  await assert.rejects(entry.local.checkpoint(), { code: 'LOCAL_EXPIRED' });
  await assert.rejects(entry.local.suspend(), { code: 'LOCAL_EXPIRED' });
  assert.deepEqual(await read(entry.statePath), before); assert.equal(internals(entry.local).part.fd, -1);
  assert.deepEqual(await fs.readFile(entry.partPath), bytes);
  const second = await f.create(bytes); f.clock.now = second.context.expiresAtMs;
  await assert.rejects(second.local.write(0, bytes), { code: 'LOCAL_EXPIRED' });
  assert.equal((await fs.stat(second.partPath)).size, 0); await second.local.close();
});

test('suspend respects a previously admitted publication and never rewrites a completed receipt as SUSPENDED', async t => {
  const f = await fixture(t), bytes = Buffer.from('publication wins'), entry = await f.create(bytes);
  await append(entry.local, bytes);
  const publication = entry.local.publish(), suspension = entry.local.suspend(), closing = entry.local.close();
  const receipt = await publication, state = await suspension; await closing;
  assert.equal(state.state, 'LOCAL_COMMITTED'); assert.deepEqual(state.receipt, receipt);
  assert.equal((await read(entry.statePath)).state, 'LOCAL_COMMITTED'); assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
  const reopened = f.keep(await LocalDownload.reopenCommitted(entry.selection, entry.binding)); assert.deepEqual(reopened.snapshot().receipt, receipt);
});

test('publication captures its queued hasher and source prefix rebuild captures all caller-owned options', async t => {
  const f = await fixture(t), bytes = Buffer.from('captured options'), entry = await f.create(bytes); await append(entry.local, bytes);
  let calls = 0;
  const hasher: LocalFileHasher = async file => { calls++; try { return await hashFile(file); } finally { await file.close(); } };
  const options = { hash: hasher }, publication = entry.local.publish(options);
  options.hash = async file => { await file.close(); throw new Error('mutated hasher'); };
  await publication; assert.equal(calls, 1); await entry.local.close();
  const stat = await fs.lstat(entry.selection.destinationPath, { bigint: true });
  const source = f.keep(await SourceFile.open(entry.selection.destinationPath, { dev: String(stat.dev), ino: String(stat.ino) }));
  const prefixOptions = { offset: 3, expectedSha256: digest(bytes.subarray(0, 3)), signal: new AbortController().signal };
  const prefix = source.rebuildPrefix(prefixOptions), abort = new AbortController(); abort.abort();
  prefixOptions.offset = bytes.length; prefixOptions.expectedSha256 = digest(bytes); prefixOptions.signal = abort.signal;
  const rebuilt = await prefix; assert.equal(rebuilt.sha256, digest(bytes.subarray(0, 3)));
  rebuilt.hash.update(bytes.subarray(3)); assert.equal(rebuilt.hash.digest('hex'), digest(bytes));
});

test('recovery stays gated and verified new leases reset at zero, non-block boundaries and EOF before exact continuation', async t => {
  const f = await fixture(t), bytes = Buffer.alloc(196_619); for (let i = 0; i < bytes.length; i++) bytes[i] = i % 251;
  for (const target of [0, 65_539, bytes.length]) {
    const entry = await f.create(bytes); await append(entry.local, bytes); await entry.local.suspend();
    const original = await read(entry.statePath), before = await fs.lstat(entry.partPath, { bigint: true });
    const recovered = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }));
    await assert.rejects(recovered.write(0, bytes.subarray(0, 1)), { code: 'LOCAL_RECOVERY_REQUIRED' });
    await assert.rejects(recovered.checkpoint(), { code: 'LOCAL_RECOVERY_REQUIRED' });
    await assert.rejects(recovered.publish(), { code: 'LOCAL_RECOVERY_REQUIRED' });
    assert.deepEqual(await read(entry.statePath), original);
    f.clock.now += 1000;
    const context = { ...lease(recovered, target, digest(bytes.subarray(0, target))), newLeaseEpoch: '9', expiresAtMs: Number(original.expiresAtMs) + 1000 };
    const reset = recovered.resetForLease(context); context.targetOffset = bytes.length + 1; context.newLeaseEpoch = '0';
    const state = await reset;
    assert.equal(state.state, 'RECEIVING'); assert.equal(state.receivedBytes, target); assert.equal(state.durableOffset, target);
    assert.equal(state.leaseEpoch, '9'); assert.equal(state.resetIntent, null); assert.equal(state.expiresAtMs, original.expiresAtMs);
    assert.equal(state.lastProgressAtMs, original.lastProgressAtMs); assert.equal((await fs.lstat(entry.partPath, { bigint: true })).ino, before.ino);
    assert.deepEqual(await fs.readFile(entry.partPath), bytes.subarray(0, target));
    await append(recovered, bytes, target); await recovered.checkpoint();
    const receipt = await recovered.publish(); assert.equal(receipt.sha256, digest(bytes)); await recovered.close();
    assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
  }
});

test('a receiving crash tail is preserved on read-only recovery and discarded only after its reset intent is durable', async t => {
  const f = await fixture(t), bytes = Buffer.from('durable and unconfirmed'), entry = await f.create(bytes);
  await entry.local.write(0, bytes.subarray(0, 7)); await entry.local.checkpoint();
  await entry.local.write(7, bytes.subarray(7)); await entry.local.close();
  const before = await read(entry.statePath), recovered = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }));
  assert.equal(recovered.snapshot().receivedBytes, 7); assert.equal(recovered.snapshot().durableOffset, 7);
  assert.deepEqual(await read(entry.statePath), before); assert.deepEqual(await fs.readFile(entry.partPath), bytes);
  await recovered.resetForLease(lease(recovered, 5, digest(bytes.subarray(0, 5))));
  assert.equal((await fs.stat(entry.partPath)).size, 5); await append(recovered, bytes, 5);
  assert.equal((await recovered.publish()).sha256, digest(bytes));
});

test('known RESETTING replays its target after an already-truncated crash and never opens DATA admission', async t => {
  const f = await fixture(t), bytes = Buffer.from('target then old checkpoint'), entry = await f.create(bytes);
  await append(entry.local, bytes); await entry.local.suspend(); const original = await read(entry.statePath), target = 6;
  await write(entry.statePath, { ...original, state: 'RESETTING', resetIntent: { resumeOperationId: randomUUID(), oldLeaseEpoch: '1', newLeaseEpoch: '9',
    oldDurableOffset: bytes.length, oldDurablePrefixSha256: digest(bytes), targetOffset: target, targetPrefixSha256: digest(bytes.subarray(0, target)) } });
  await fs.truncate(entry.partPath, target); f.clock.now += 1000;
  const replayed = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }));
  assert.equal(replayed.snapshot().state, 'SUSPENDED'); assert.equal(replayed.snapshot().leaseEpoch, '9');
  assert.equal(replayed.snapshot().durableOffset, target); assert.equal(replayed.snapshot().expiresAtMs, original.expiresAtMs);
  await assert.rejects(replayed.write(target, bytes.subarray(target)), { code: 'LOCAL_RECOVERY_REQUIRED' });
  await replayed.close();
  const second = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }));
  await assert.rejects(second.resetForLease({ ...lease(second, target, digest(bytes.subarray(0, target))), newLeaseEpoch: '9' }), { code: 'LOCAL_BAD_INPUT' });
  await second.resetForLease(lease(second, target, digest(bytes.subarray(0, target))));
  await append(second, bytes, target); assert.equal((await second.publish()).sha256, digest(bytes));
});

test('the original durable prefix must be complete and correct even when the requested target is smaller', async t => {
  const f = await fixture(t), bytes = Buffer.from('small target and durable bytes');
  for (const corrupt of ['short', 'prefix', 'tail'] as const) {
    const entry = await f.create(bytes); await append(entry.local, bytes); await entry.local.suspend();
    if (corrupt === 'short') await fs.truncate(entry.partPath, 5);
    else { const copy = Buffer.from(bytes), index = corrupt === 'prefix' ? 0 : bytes.length - 1; copy[index] = copy[index]! ^ 255; await fs.writeFile(entry.partPath, copy); }
    const before = await fs.readFile(entry.partPath), manifest = await read(entry.statePath);
    await assert.rejects(LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }),
      { code: corrupt === 'short' ? 'LOCAL_SIZE_MISMATCH' : 'LOCAL_HASH_MISMATCH' });
    assert.deepEqual(await fs.readFile(entry.partPath), before); assert.deepEqual(await read(entry.statePath), manifest);
  }
  const entry = await f.create(bytes); await append(entry.local, bytes); await entry.local.suspend();
  const recovered = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }));
  const copy = Buffer.from(bytes); copy[bytes.length - 1] = copy[bytes.length - 1]! ^ 255; await fs.writeFile(entry.partPath, copy);
  await assert.rejects(recovered.resetForLease(lease(recovered, 3, digest(bytes.subarray(0, 3)))), { code: 'LOCAL_HASH_MISMATCH' });
  assert.equal((await fs.stat(entry.partPath)).size, bytes.length);
  await assert.rejects(recovered.cancel(), { code: 'LOCAL_RECOVERY_REQUIRED' });
});

test('one process admits exactly one live owner per task and invalid reset calls do not poison an ordinary writer', async t => {
  const f = await fixture(t), bytes = Buffer.from('single owner'), entry = await f.create(bytes);
  const context = lease(entry.local, 0, empty);
  await assert.rejects(entry.local.resetForLease(context), { code: 'LOCAL_RECOVERY_REQUIRED' });
  for (const action of [() => LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }),
    () => LocalDownload.reopenCommitted(entry.selection, entry.binding), () => LocalDownload.cleanupTerminal(entry.selection, entry.binding),
    () => LocalDownload.create({ ...entry.selection, binding: entry.binding, resumeContext: entry.context, clock: f.now })]) {
    await assert.rejects(action(), { code: 'LOCAL_BUSY' });
  }
  await append(entry.local, bytes); await entry.local.suspend();
  const pending = LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now });
  await assert.rejects(LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }), { code: 'LOCAL_BUSY' });
  const recovered = f.keep(await pending); await recovered.close();
  const next = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now })); assert.equal(next.snapshot().durableOffset, bytes.length);
});

test('suspend rejects unpersisted publication or cancellation state and closes without inventing a durable terminal result', async t => {
  const f = await fixture(t), bytes = Buffer.from('not yet durable');
  for (const operation of ['publish', 'cancel'] as const) {
    const entry = await f.create(bytes); await append(entry.local, bytes); const original = await read(entry.statePath), open = fs.open;
    const mocked = t.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
      const file = await Reflect.apply(open, fs, args);
      if (String(args[0]).startsWith(`${entry.workspace}/.state-`)) t.mock.method(file, 'sync', async () => { throw new Error('before rename'); });
      return file;
    });
    await assert.rejects(entry.local[operation](), { code: 'LOCAL_IO' }); mocked.mock.restore();
    await assert.rejects(entry.local.suspend(), { code: 'LOCAL_RECOVERY_REQUIRED' });
    assert.deepEqual(await read(entry.statePath), original); assert.equal(internals(entry.local).part.fd, -1);
    const recovered = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }));
    assert.equal(recovered.snapshot().state, 'RECEIVING'); assert.equal(recovered.snapshot().durableOffset, 0); await recovered.close();
  }
});

test('unknown legacy/P0 context and publication states cannot be reopened for DATA or truncated', async t => {
  const f = await fixture(t), bytes = Buffer.from('never infer context');
  for (const version of [1, 2]) {
    const entry = f.options(bytes), local = f.keep(await LocalDownload.create({ ...entry.selection, binding: entry.binding, clock: f.now }));
    await append(local, bytes); await local.checkpoint(); await local.close();
    const record = await read(entry.statePath); record.schemaVersion = version;
    if (version === 1) for (const key of ['leaseEpoch', 'createdAtMs', 'lastProgressAtMs', 'resetIntent']) delete record[key];
    await write(entry.statePath, record);
    await assert.rejects(LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }), { code: 'LOCAL_RECOVERY_REQUIRED' });
    assert.deepEqual(await read(entry.statePath), record); assert.deepEqual(await fs.readFile(entry.partPath), bytes);
  }
  const entry = await f.create(bytes); await append(entry.local, bytes); const receipt = await entry.local.publish(); await entry.local.close();
  const record = await read(entry.statePath);
  for (const state of ['LOCAL_COMMITTED', 'COMMITTING']) {
    await write(entry.statePath, { ...record, state });
    await assert.rejects(LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }), { code: 'LOCAL_RECOVERY_REQUIRED' });
    assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes); assert.equal((await read(entry.statePath)).receiptId, receipt.receiptId);
  }
});

test('recovery rejects mismatched binding, unsafe links, changed directories and existing target without mutation', async t => {
  const f = await fixture(t), bytes = Buffer.from('trusted capability');
  for (const scenario of ['binding', 'symlink', 'hardlink', 'directory', 'target'] as const) {
    const entry = await f.create(bytes); await append(entry.local, bytes); await entry.local.suspend();
    const record = await read(entry.statePath), side = join(f.parent, randomUUID()); let binding = entry.binding;
    if (scenario === 'binding') binding = { ...binding, serverIdentity: 'b'.repeat(64) };
    if (scenario === 'symlink') { await fs.rename(entry.partPath, side); await fs.symlink(side, entry.partPath); }
    if (scenario === 'hardlink') await fs.link(entry.partPath, side);
    if (scenario === 'directory') await fs.chmod(entry.workspace, 0o755);
    if (scenario === 'target') await fs.writeFile(entry.selection.destinationPath, 'other target');
    await assert.rejects(LocalDownload.openRecovery(entry.selection, binding, { clock: f.now }),
      { code: scenario === 'binding' ? 'LOCAL_CHANGED' : scenario === 'target' ? 'LOCAL_CONFLICT' : 'LOCAL_UNSAFE' });
    assert.deepEqual(await read(entry.statePath), record); assert.deepEqual(await fs.readFile(entry.partPath), bytes);
    if (scenario === 'target') assert.equal(await fs.readFile(entry.selection.destinationPath, 'utf8'), 'other target');
  }
});

test('lease inputs reject stale epochs, invalid targets/time and pre-abort without consuming the valid reset opportunity', async t => {
  const f = await fixture(t), bytes = Buffer.from('validate before intent'), entry = await f.create(bytes);
  await append(entry.local, bytes); await entry.local.suspend(); const original = await read(entry.statePath);
  const recovered = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now })), valid = lease(recovered, 3, digest(bytes.subarray(0, 3)));
  for (const change of [{ oldLeaseEpoch: '2' }, { newLeaseEpoch: '1' }, { newLeaseEpoch: '0' }, { newLeaseEpoch: '18446744073709551616' },
    { resumeOperationId: 'invalid' }, { targetOffset: -1 }, { targetOffset: bytes.length + 1 }, { targetOffset: 0 },
    { targetPrefixSha256: 'A'.repeat(64) }, { createdAtMs: valid.createdAtMs - 1 }, { expiresAtMs: valid.createdAtMs + 7 * day + 1 },
    { expiresAtMs: valid.createdAtMs }, { extra: true }]) {
    await assert.rejects(recovered.resetForLease({ ...valid, ...change }), { code: 'LOCAL_BAD_INPUT' });
  }
  const abort = new AbortController(); abort.abort();
  await assert.rejects(recovered.resetForLease(valid, { signal: abort.signal }), { code: 'LOCAL_ABORTED' });
  assert.deepEqual(await read(entry.statePath), original);
  await recovered.resetForLease(valid); assert.equal(recovered.snapshot().leaseEpoch, '2');
  await assert.rejects(recovered.resetForLease({ ...valid, oldLeaseEpoch: '2', newLeaseEpoch: '3' }), { code: 'LOCAL_RECOVERY_REQUIRED' });
  await append(recovered, bytes, 3); assert.equal((await recovered.publish()).sha256, digest(bytes));
});

test('real checkpoint progress caps retention at seven days and expiry cannot be refreshed by reset or a long scan', async t => {
  const f = await fixture(t), bytes = Buffer.from('bounded retention'), entry = await f.create(bytes);
  await entry.local.write(0, bytes.subarray(0, 3)); await entry.local.suspend();
  const original = await read(entry.statePath), created = Number(original.createdAtMs);
  await write(entry.statePath, { ...original, lastProgressAtMs: created + 6 * day - 1000, expiresAtMs: created + 7 * day - 1000 });
  f.clock.now = created + 6 * day;
  const local = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }));
  await local.resetForLease(lease(local, 3, digest(bytes.subarray(0, 3))));
  assert.equal(local.snapshot().expiresAtMs, created + 7 * day - 1000);
  await append(local, bytes, 3); await local.checkpoint(); assert.equal(local.snapshot().expiresAtMs, created + 7 * day);
  await local.suspend();
  f.clock.now = created + 7 * day;
  await assert.rejects(LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }), { code: 'LOCAL_EXPIRED' });
  f.clock.now = created + 7 * day - 1;
  const reopened = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }));
  const file = internals(reopened).part, originalRead = file.read.bind(file);
  t.mock.method(file, 'read', async (...args: unknown[]) => { const result = await Reflect.apply(originalRead, file, args); f.clock.now += 1; return result; });
  await assert.rejects(reopened.resetForLease(lease(reopened, 0, empty)), { code: 'LOCAL_EXPIRED' });
  await assert.rejects(reopened.write(0, bytes), { code: 'LOCAL_RECOVERY_REQUIRED' });
  assert.equal((await fs.stat(entry.partPath)).size, bytes.length);
});

test('invalid clocks and already-expired creation are rejected before creating files', async t => {
  const f = await fixture(t), entry = f.options(Buffer.from('time'));
  for (const value of [-1, 0.5, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1]) {
    await assert.rejects(LocalDownload.create({ ...entry.selection, binding: entry.binding, clock: () => value }), { code: 'LOCAL_BAD_INPUT' });
  }
  await assert.rejects(LocalDownload.create({ ...entry.selection, binding: entry.binding, expiresAtMs: f.clock.now, clock: f.now }), { code: 'LOCAL_EXPIRED' });
  assert.deepEqual(await fs.readdir(f.parent), []);
});

test('rejected DATA beyond the bounded queue allocates no payload copies', async t => {
  const f = await fixture(t), bytes = Buffer.alloc(17 * 65_536), entry = await f.create(bytes), payload = bytes.subarray(0, 65_536);
  const originalFrom = Buffer.from; let copies = 0;
  const mocked = t.mock.method(Buffer, 'from', (...args: unknown[]) => {
    if (args[0] === payload) copies++;
    return Reflect.apply(originalFrom, Buffer, args);
  });
  const admitted: Promise<number>[] = [];
  for (let i = 0; i < 16; i++) admitted.push(entry.local.write(i * 65_536, payload));
  const rejected = Array.from({ length: 100 }, () => assert.rejects(entry.local.write(16 * 65_536, payload), { code: 'LOCAL_BUSY' }));
  assert.equal(copies, 16); mocked.mock.restore(); await Promise.all([...admitted, ...rejected]);
});

test('reset failures at each durable boundary fence the instance and replay only the surviving disk facts', async t => {
  const f = await fixture(t), bytes = Buffer.from('reset prefix plus remainder'), target = 5;
  for (const phase of ['intent-temp-sync', 'intent-rename', 'intent-dir-sync', 'truncate', 'part-sync', 'state-rename', 'state-dir-sync'] as const) {
    const entry = await f.create(bytes); await append(entry.local, bytes); await entry.local.suspend();
    const recovered = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }));
    const context = { ...lease(recovered, target, digest(bytes.subarray(0, target))), newLeaseEpoch: '9' };
    const open = fs.open, rename = fs.rename, part = internals(recovered).part, directory = internals(recovered).workspace.file;
    const restores: { mock: { restore(): void } }[] = []; let failed = false;
    const failOnce = () => { if (!failed) { failed = true; throw new Error(phase); } };
    if (phase === 'intent-temp-sync') restores.push(t.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
      const file = await Reflect.apply(open, fs, args);
      if (String(args[0]).startsWith(`${entry.workspace}/.state-`)) t.mock.method(file, 'sync', async () => { failOnce(); });
      return file;
    }));
    if (phase === 'intent-rename' || phase === 'state-rename') restores.push(t.mock.method(fs, 'rename', async (...args: Parameters<typeof fs.rename>) => {
      await Reflect.apply(rename, fs, args);
      if (String(args[1]) === entry.statePath) {
        const state = await read(entry.statePath);
        if ((phase === 'intent-rename' && state.state === 'RESETTING') || (phase === 'state-rename' && state.leaseEpoch === '9')) failOnce();
      }
    }));
    if (phase === 'intent-dir-sync' || phase === 'state-dir-sync') {
      const sync = directory.sync.bind(directory);
      restores.push(t.mock.method(directory, 'sync', async () => {
        await sync(); const state = await read(entry.statePath);
        if ((phase === 'intent-dir-sync' && state.state === 'RESETTING') || (phase === 'state-dir-sync' && state.leaseEpoch === '9')) failOnce();
      }));
    }
    if (phase === 'truncate') {
      const truncate = part.truncate.bind(part);
      restores.push(t.mock.method(part, 'truncate', async (length: number) => { await truncate(length); failOnce(); }));
    }
    if (phase === 'part-sync') {
      const sync = part.sync.bind(part); restores.push(t.mock.method(part, 'sync', async () => { await sync(); failOnce(); }));
    }
    await assert.rejects(recovered.resetForLease(context), { code: 'LOCAL_IO' }); assert(failed);
    for (const action of [() => recovered.write(target, bytes.subarray(target)), () => recovered.checkpoint(), () => recovered.publish(),
      () => recovered.cancel(), () => recovered.resetForLease(context)]) await assert.rejects(action(), { code: 'LOCAL_RECOVERY_REQUIRED' });
    for (const restore of restores) restore.mock.restore(); await recovered.close();
    const state = await read(entry.statePath);
    if (phase === 'intent-temp-sync') { assert.equal(state.leaseEpoch, '1'); assert.equal((await fs.stat(entry.partPath)).size, bytes.length); }
    else assert(['RESETTING', 'RECEIVING'].includes(String(state.state)));
    const replayed = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }));
    if (phase !== 'intent-temp-sync') {
      assert.equal(replayed.snapshot().leaseEpoch, '9'); assert.equal(replayed.snapshot().durableOffset, target);
      await assert.rejects(replayed.resetForLease({ ...lease(replayed, target, digest(bytes.subarray(0, target))), newLeaseEpoch: '9' }), { code: 'LOCAL_BAD_INPUT' });
    }
    const next = { ...lease(replayed, target, digest(bytes.subarray(0, target))), newLeaseEpoch: '10' };
    await replayed.resetForLease(next); await append(replayed, bytes, target); assert.equal((await replayed.publish()).sha256, digest(bytes));
    await replayed.close();
  }
});

test('close, cancel and suspend admitted while reset persists cannot be undone by its final gate opening', { timeout: 15_000 }, async t => {
  const f = await fixture(t), bytes = Buffer.from('concurrent reset fence'), target = 4;
  for (const action of ['close', 'cancel', 'suspend'] as const) {
    const entry = await f.create(bytes); await append(entry.local, bytes); await entry.local.suspend();
    const recovered = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }));
    const directory = internals(recovered).workspace.file, sync = directory.sync.bind(directory); let entered!: () => void, release!: () => void;
    const ready = new Promise<void>(resolve => { entered = resolve; }), gate = new Promise<void>(resolve => { release = resolve; });
    f.releases.push(release);
    const mocked = t.mock.method(directory, 'sync', async () => {
      await sync(); if ((await read(entry.statePath)).leaseEpoch === '2') { entered(); await gate; }
    });
    const pending = recovered.resetForLease(lease(recovered, target, digest(bytes.subarray(0, target))));
    const resetCheck = assert.rejects(pending, { code: action === 'cancel' ? 'LOCAL_CANCELLED' : 'LOCAL_CLOSED' }); await ready;
    const barrier = recovered[action]();
    const barrierCheck = action === 'close' ? barrier : assert.rejects(barrier, { code: 'LOCAL_RECOVERY_REQUIRED' });
    release(); await Promise.all([resetCheck, barrierCheck]); mocked.mock.restore();
    await assert.rejects(recovered.write(target, bytes.subarray(target)), { code: 'LOCAL_RECOVERY_REQUIRED' }); await recovered.close();
    const next = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }));
    assert.equal(next.snapshot().leaseEpoch, '2'); assert.equal(next.snapshot().durableOffset, target); await next.close();
  }
});

test('uncertain long-lived handle close quarantines ownership until process exit', async t => {
  const f = await fixture(t), bytes = Buffer.from('quarantine owner'), entry = await f.create(bytes);
  await append(entry.local, bytes); const part = internals(entry.local).part, close = part.close.bind(part);
  t.mock.method(part, 'close', async () => { await close(); throw new Error('uncertain close even after native close'); });
  await assert.rejects(entry.local.suspend(), { code: 'LOCAL_IO' });
  assert.equal((await read(entry.statePath)).state, 'SUSPENDED');
  await assert.rejects(entry.local.close(), { code: 'LOCAL_IO' });
  for (const action of [() => LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }),
    () => LocalDownload.reopenCommitted(entry.selection, entry.binding), () => LocalDownload.cleanupTerminal(entry.selection, entry.binding),
    () => LocalDownload.create({ ...entry.selection, binding: entry.binding, resumeContext: entry.context, clock: f.now })]) {
    await assert.rejects(action(), { code: 'LOCAL_RECOVERY_REQUIRED' });
  }
  assert.equal(part.fd, -1); assert.equal(internals(entry.local).workspace.file.fd, -1); assert.equal(internals(entry.local).parent.file.fd, -1);
});

test('empty files resume with zero prefix state and publish the independently verified empty digest', async t => {
  const f = await fixture(t), bytes = Buffer.alloc(0), entry = await f.create(bytes);
  await entry.local.suspend();
  const recovered = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }));
  await recovered.resetForLease(lease(recovered, 0, empty)); const receipt = await recovered.publish();
  assert.equal(receipt.sha256, empty); assert.equal(receipt.size, '0'); assert.equal((await fs.stat(entry.selection.destinationPath)).size, 0);
});

test('cancel before suspend returns the durable cancellation and close before suspend never reports a saved pause', async t => {
  const f = await fixture(t), bytes = Buffer.from('lifecycle ordering'), entry = await f.create(bytes);
  const cancellation = entry.local.cancel(), suspension = entry.local.suspend();
  assert.equal((await cancellation).state, 'CANCELLED'); assert.equal((await suspension).state, 'CANCELLED');
  assert.equal((await read(entry.statePath)).state, 'CANCELLED'); await assert.rejects(fs.stat(entry.partPath), { code: 'ENOENT' });
  const other = await f.create(bytes); const closing = other.local.close();
  await assert.rejects(other.local.suspend(), { code: 'LOCAL_CLOSED' }); await closing;
  assert.equal((await read(other.statePath)).state, 'RECEIVING');
});

test('a directory handle that fails to close during recovery initialization quarantines its task ownership', async t => {
  const f = await fixture(t), bytes = Buffer.from('opening directory failure'), entry = await f.create(bytes); await entry.local.suspend();
  const open = fs.open; let failed = false;
  const mocked = t.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
    const file = await Reflect.apply(open, fs, args);
    if (String(args[0]) === entry.workspace && !failed) {
      failed = true; const close = file.close.bind(file);
      t.mock.method(file, 'stat', async () => { throw new Error('directory validation failed'); });
      t.mock.method(file, 'close', async () => { await close(); throw new Error('directory close uncertain'); });
    }
    return file;
  });
  await assert.rejects(LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }), { code: 'LOCAL_IO' }); mocked.mock.restore();
  assert(failed);
  await assert.rejects(LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }), { code: 'LOCAL_RECOVERY_REQUIRED' });
});

test('safe-integer time boundaries never produce an unparseable lifetime after real progress', async t => {
  const f = await fixture(t), bytes = Buffer.from('safe time'), entry = f.options(bytes);
  f.clock.now = Number.MAX_SAFE_INTEGER - 1000;
  const context = { leaseEpoch: '1', createdAtMs: f.clock.now - 1000, expiresAtMs: Number.MAX_SAFE_INTEGER };
  const local = f.keep(await LocalDownload.create({ ...entry.selection, binding: entry.binding, resumeContext: context, clock: f.now }));
  await append(local, bytes); await local.checkpoint();
  assert.equal(local.snapshot().expiresAtMs, Number.MAX_SAFE_INTEGER); assert(Number.isSafeInteger(local.snapshot().expiresAtMs));
  await local.suspend();
  const recovered = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }));
  assert.equal(recovered.snapshot().expiresAtMs, Number.MAX_SAFE_INTEGER);
});

test('checkpoint persistence crossing a deadline uses only its durable progress lifetime and never revives an expired no-op', async t => {
  const f = await fixture(t), bytes = Buffer.from('progress timing');
  for (const phase of ['empty-checkpoint', 'empty-suspend', 'progress-old-expiry', 'progress-new-expiry'] as const) {
    const entry = await f.create(bytes), initialExpiry = entry.context.expiresAtMs;
    if (phase.startsWith('progress')) await append(entry.local, bytes);
    f.clock.now = initialExpiry - 100;
    const nextExpiry = f.clock.now + day, directory = internals(entry.local).workspace.file, sync = directory.sync.bind(directory);
    const mocked = t.mock.method(directory, 'sync', async () => { await sync(); f.clock.now = phase === 'progress-new-expiry' ? nextExpiry : initialExpiry; });
    const operation = phase === 'empty-suspend' ? entry.local.suspend() : entry.local.checkpoint();
    if (phase === 'progress-old-expiry') {
      const state = await operation; assert.equal(state.expiresAtMs, nextExpiry); assert.equal(state.durableOffset, bytes.length);
    } else {
      await assert.rejects(operation, { code: 'LOCAL_EXPIRED' });
      await assert.rejects(entry.local.write(0, bytes), { code: 'LOCAL_RECOVERY_REQUIRED' });
    }
    mocked.mock.restore(); await entry.local.close();
    const record = await read(entry.statePath);
    assert.equal(record.expiresAtMs, phase.startsWith('progress') ? nextExpiry : initialExpiry);
    if (phase === 'progress-old-expiry') {
      const recovered = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }));
      assert.equal(recovered.snapshot().durableOffset, bytes.length); await recovered.close();
    } else await assert.rejects(LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }), { code: 'LOCAL_EXPIRED' });
  }
});

test('abort after truncate or final state sync fences DATA and requires replay plus a strictly newer lease', async t => {
  const f = await fixture(t), bytes = Buffer.from('abort reset safely'), target = 5;
  for (const phase of ['truncate', 'state-sync'] as const) {
    const entry = await f.create(bytes); await append(entry.local, bytes); await entry.local.suspend();
    const recovered = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }));
    const controller = new AbortController();
    let mocked: { mock: { restore(): void } };
    if (phase === 'truncate') {
      const file = internals(recovered).part, truncate = file.truncate.bind(file);
      mocked = t.mock.method(file, 'truncate', async (size: number) => { await truncate(size); controller.abort(); });
    } else {
      const directory = internals(recovered).workspace.file, sync = directory.sync.bind(directory);
      mocked = t.mock.method(directory, 'sync', async () => { await sync(); if ((await read(entry.statePath)).leaseEpoch === '2') controller.abort(); });
    }
    await assert.rejects(recovered.resetForLease(lease(recovered, target, digest(bytes.subarray(0, target))), { signal: controller.signal }), { code: 'LOCAL_ABORTED' });
    await assert.rejects(recovered.write(target, bytes.subarray(target)), { code: 'LOCAL_RECOVERY_REQUIRED' });
    assert.equal((await fs.stat(entry.partPath)).size, target); mocked.mock.restore(); await recovered.close();
    const replayed = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }));
    assert.equal(replayed.snapshot().leaseEpoch, '2'); assert.equal(replayed.snapshot().durableOffset, target);
    await assert.rejects(replayed.resetForLease({ ...lease(replayed, target, digest(bytes.subarray(0, target))), newLeaseEpoch: '2' }), { code: 'LOCAL_BAD_INPUT' });
    await replayed.resetForLease(lease(replayed, target, digest(bytes.subarray(0, target))));
    await append(replayed, bytes, target); assert.equal((await replayed.publish()).sha256, digest(bytes));
  }
});

test('an incorrect smaller target prefix is rejected before intent/truncate and cannot enable DATA', async t => {
  const f = await fixture(t), bytes = Buffer.from('correct original prefix'), entry = await f.create(bytes);
  await append(entry.local, bytes); await entry.local.suspend();
  const original = await read(entry.statePath), recovered = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }));
  await assert.rejects(recovered.resetForLease(lease(recovered, 3, 'a'.repeat(64))), { code: 'LOCAL_HASH_MISMATCH' });
  assert.deepEqual(await read(entry.statePath), original); assert.deepEqual(await fs.readFile(entry.partPath), bytes);
  await assert.rejects(recovered.publish(), { code: 'LOCAL_RECOVERY_REQUIRED' });
});

test('temporary state close failure fences even a pre-rename checkpoint failure without quarantining closed task handles', async t => {
  const f = await fixture(t), bytes = Buffer.from('temporary close failure'), entry = await f.create(bytes);
  await append(entry.local, bytes); const before = await read(entry.statePath), open = fs.open;
  let closeTemporary: (() => Promise<void>) | undefined;
  const mocked = t.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
    const file = await Reflect.apply(open, fs, args);
    if (String(args[0]).startsWith(`${entry.workspace}/.state-`)) {
      closeTemporary = file.close.bind(file);
      t.mock.method(file, 'sync', async () => { throw new Error('sync before rename'); });
      t.mock.method(file, 'close', async () => { throw new Error('temporary descriptor uncertain'); });
    }
    return file;
  });
  try {
    await assert.rejects(entry.local.checkpoint(), { code: 'LOCAL_IO' });
    await assert.rejects(entry.local.write(0, bytes), { code: 'LOCAL_RECOVERY_REQUIRED' });
    await assert.rejects(entry.local.cancel(), { code: 'LOCAL_RECOVERY_REQUIRED' });
    assert.deepEqual(await read(entry.statePath), before);
  } finally { mocked.mock.restore(); await closeTemporary?.(); }
  await entry.local.close();
  const recovered = f.keep(await LocalDownload.openRecovery(entry.selection, entry.binding, { clock: f.now }));
  assert.equal(recovered.snapshot().durableOffset, 0);
});
