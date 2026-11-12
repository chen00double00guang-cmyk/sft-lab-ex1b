import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import fs, { type FileHandle } from 'node:fs/promises';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { LocalDownload, type DownloadBinding, type LocalFileHasher } from '../packages/storage/src/client-files.js';
import { hashFile } from '../packages/storage/src/server-files.js';

const day = 86_400_000, digest = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
type RecordData = Record<string, unknown>;
type Internals = { part: FileHandle; workspace: { file: FileHandle }; parent: { file: FileHandle } };
const internals = (local: LocalDownload): Internals => local as unknown as Internals;
const read = async (path: string): Promise<RecordData> => JSON.parse(await fs.readFile(path, 'utf8')) as RecordData;
const write = (path: string, record: RecordData): Promise<void> => fs.writeFile(path, JSON.stringify(record));
const ioError = (): NodeJS.ErrnoException => Object.assign(new Error('injected I/O failure'), { code: 'EIO' });

async function fixture(t: TestContext) {
  await fs.mkdir('.runtime', { recursive: true, mode: 0o700 });
  const parent = await fs.mkdtemp(join(process.cwd(), '.runtime/download-publication-'));
  const resources: LocalDownload[] = [], releases: (() => void)[] = [];
  const keep = (local: LocalDownload): LocalDownload => { resources.push(local); return local; };
  t.after(async () => {
    for (const release of releases) release();
    for (const local of resources.reverse()) await local.close().catch(() => undefined);
    await fs.rm(parent, { recursive: true, force: true });
  });
  const stat = await fs.lstat(parent, { bigint: true }), parentIdentity = { dev: String(stat.dev), ino: String(stat.ino) };
  async function intent(bytes: Buffer, linked = false) {
    const binding: DownloadBinding = { profileId: randomUUID(), serverIdentity: 'a'.repeat(64), userId: randomUUID(),
      transferId: randomUUID(), clientOperationId: randomUUID(), objectId: randomUUID(), version: '1', size: bytes.length, sha256: digest(bytes) };
    const selection = { destinationPath: join(parent, randomUUID()), parentIdentity: { ...parentIdentity } };
    const workspace = join(parent, `.sft-${binding.transferId}`), statePath = join(workspace, 'state.json'), partPath = join(workspace, 'content.part');
    const now = Date.now(), context = { leaseEpoch: '4', createdAtMs: now, expiresAtMs: now + day };
    const local = keep(await LocalDownload.create({ ...selection, binding, resumeContext: context }));
    for (let offset = 0; offset < bytes.length; offset += 65_536) await local.write(offset, bytes.subarray(offset, offset + 65_536));
    const original = fs.link.bind(fs);
    const stop = linked
      ? t.mock.method(internals(local).parent.file, 'sync', async () => { throw ioError(); })
      : t.mock.method(fs, 'link', async (...args: Parameters<typeof fs.link>) => {
        if (args[1] === selection.destinationPath) throw ioError();
        return original(...args);
      });
    try { await assert.rejects(local.publish(), { code: 'LOCAL_IO' }); }
    finally { stop.mock.restore(); await local.close(); }
    const record = await read(statePath); assert.equal(record.state, 'COMMITTING');
    return { binding, selection, workspace, statePath, partPath, record };
  }
  return { parent, keep, releases, intent };
}

test('publication recovery opens without disk mutation and explicitly publishes empty and non-block-aligned content with the original receipt', async t => {
  const f = await fixture(t);
  for (const bytes of [Buffer.alloc(0), Buffer.alloc(131_079, 0x5b)]) {
    const entry = await f.intent(bytes), manifest = await fs.readFile(entry.statePath), before = await fs.lstat(entry.partPath, { bigint: true });
    let hashes = 0;
    const hash: LocalFileHasher = async file => { hashes++; try { return await hashFile(file); } finally { await file.close(); } };
    await assert.rejects(LocalDownload.reopenCommitted(entry.selection, entry.binding), { code: 'LOCAL_RECOVERY_REQUIRED' });
    const local = f.keep(await LocalDownload.openPublication(entry.selection, entry.binding, { hash }));
    assert.equal(hashes, 0); assert.deepEqual(await fs.readFile(entry.statePath), manifest);
    assert.equal((await fs.lstat(entry.partPath, { bigint: true })).mtimeNs, before.mtimeNs);
    await assert.rejects(fs.lstat(entry.selection.destinationPath), { code: 'ENOENT' });
    for (const action of [() => local.write(0, Buffer.from('x')), () => local.checkpoint(), () => local.publish(),
      () => local.resetForLease({ resumeOperationId: randomUUID(), oldLeaseEpoch: '4', newLeaseEpoch: '5',
        targetOffset: 0, targetPrefixSha256: digest(Buffer.alloc(0)), createdAtMs: Number(entry.record.createdAtMs), expiresAtMs: Number(entry.record.expiresAtMs) })]) {
      await assert.rejects(action(), { code: 'LOCAL_RECOVERY_REQUIRED' });
    }
    const pending = local.resumePublication(); assert.equal(local.resumePublication(), pending);
    const receipt = await pending; assert.equal(local.resumePublication(), pending);
    assert.equal(receipt.receiptId, entry.record.receiptId); assert.equal(hashes, 1);
    assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
    assert.equal((await fs.lstat(entry.selection.destinationPath, { bigint: true })).ino, before.ino);
    assert.deepEqual(await read(entry.statePath), { ...entry.record, state: 'LOCAL_COMMITTED' });
    assert.equal(local.snapshot().expiresAtMs, entry.record.expiresAtMs);
    await assert.rejects(local.publish(), { code: 'LOCAL_RECOVERY_REQUIRED' });
    await local.close();
    const reopened = f.keep(await LocalDownload.reopenCommitted(entry.selection, entry.binding));
    assert.deepEqual(reopened.snapshot().receipt, receipt);
  }
});

test('existing same-inode publication is verified and completed without relinking or changing its receipt and content identity', async t => {
  const f = await fixture(t), bytes = Buffer.from('already linked original result'), entry = await f.intent(bytes, true);
  const manifest = await fs.readFile(entry.statePath), before = await fs.lstat(entry.selection.destinationPath, { bigint: true });
  const local = f.keep(await LocalDownload.openPublication(entry.selection, entry.binding));
  assert.deepEqual(await fs.readFile(entry.statePath), manifest);
  const links = t.mock.method(fs, 'link', async () => { throw new Error('existing final must not be relinked'); });
  const receipt = await local.resumePublication(); links.mock.restore();
  const after = await fs.lstat(entry.selection.destinationPath, { bigint: true });
  assert.equal(receipt.receiptId, entry.record.receiptId); assert.equal(after.ino, before.ino);
  assert.equal(after.mtimeNs, before.mtimeNs); assert.equal(after.ctimeNs, before.ctimeNs); assert.equal(after.nlink, 2n);
  assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
  assert.deepEqual(await read(entry.statePath), { ...entry.record, state: 'LOCAL_COMMITTED' });
});

test('expired v1 and v2 intents preserve original deadlines and migrate unknown legacy context only after explicit success', async t => {
  const f = await fixture(t), bytes = Buffer.from('old durable publication intent');
  for (const version of [1, 2]) {
    const entry = await f.intent(bytes), record: RecordData = { ...entry.record, schemaVersion: version, expiresAtMs: 1001 };
    if (version === 1) {
      for (const key of ['leaseEpoch', 'createdAtMs', 'lastProgressAtMs', 'resetIntent']) delete record[key];
    } else Object.assign(record, { createdAtMs: 1000, lastProgressAtMs: 1000 });
    await write(entry.statePath, record); const stored = await fs.readFile(entry.statePath);
    const local = f.keep(await LocalDownload.openPublication(entry.selection, entry.binding));
    assert.deepEqual(await fs.readFile(entry.statePath), stored); assert.equal(local.snapshot().expiresAtMs, 1001);
    assert.equal(local.snapshot().leaseEpoch, version === 1 ? null : '4');
    const receipt = await local.resumePublication(), migrated = await read(entry.statePath);
    assert.equal(receipt.receiptId, record.receiptId); assert.equal(migrated.schemaVersion, 2);
    assert.equal(migrated.expiresAtMs, 1001); assert.equal(migrated.receiptAcknowledged, false);
    assert.equal(migrated.leaseEpoch, version === 1 ? null : '4');
    assert.equal(migrated.createdAtMs, version === 1 ? null : 1000);
    assert.equal(migrated.lastProgressAtMs, version === 1 ? null : 1000); assert.equal(migrated.resetIntent, null);
    assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
  }
});

test('publication opening captures selection, binding and hasher before awaiting and owns only a read-only hash handle', async t => {
  const f = await fixture(t), bytes = Buffer.from('capture trusted capabilities'), entry = await f.intent(bytes);
  const selection = { ...entry.selection, parentIdentity: { ...entry.selection.parentIdentity } }, binding = { ...entry.binding };
  let hashes = 0, owned: FileHandle | undefined;
  const options = { hash: (async file => {
    hashes++; owned = file;
    try {
      await assert.rejects(file.write(Buffer.from('!'), 0, 1, 0), { code: 'EBADF' });
      return await hashFile(file);
    } finally { await file.close(); }
  }) as LocalFileHasher };
  const opening = LocalDownload.openPublication(selection, binding, options);
  selection.destinationPath = join(f.parent, 'wrong-target'); selection.parentIdentity.ino = '0'; binding.sha256 = 'b'.repeat(64);
  options.hash = async file => { await file.close(); throw new Error('mutated callback'); };
  const local = f.keep(await opening); assert.equal(hashes, 0);
  await assert.rejects(LocalDownload.openPublication(entry.selection, entry.binding), { code: 'LOCAL_BUSY' });
  const receipt = await local.resumePublication(); assert.equal(hashes, 1); assert.equal(owned!.fd, -1);
  assert.equal(receipt.sha256, entry.binding.sha256); assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
  await assert.rejects(fs.stat(selection.destinationPath), { code: 'ENOENT' }); await local.close();
  await assert.rejects(LocalDownload.openPublication(entry.selection, entry.binding), { code: 'LOCAL_RECOVERY_REQUIRED' });
  const reopened = f.keep(await LocalDownload.reopenCommitted(entry.selection, entry.binding)); assert.deepEqual(reopened.snapshot().receipt, receipt);
});

test('only coherent COMMITTING records enter publication recovery and rejected opening leaves bytes intact and releases ownership', async t => {
  const f = await fixture(t), bytes = Buffer.from('strict publication states'), entry = await f.intent(bytes);
  for (const state of ['RECEIVING', 'SUSPENDED', 'CANCELLED', 'LOCAL_COMMITTED']) {
    const record = { ...entry.record, state, receiptId: state === 'LOCAL_COMMITTED' ? entry.record.receiptId : null };
    await write(entry.statePath, record);
    await assert.rejects(LocalDownload.openPublication(entry.selection, entry.binding), { code: 'LOCAL_RECOVERY_REQUIRED' });
    assert.deepEqual(await read(entry.statePath), record); assert.deepEqual(await fs.readFile(entry.partPath), bytes);
  }
  for (const change of [{ receiptId: null }, { durableOffset: 0, durablePrefixSha256: digest(Buffer.alloc(0)) },
    { receivedBytes: bytes.length - 1 }, { receiptAcknowledged: true }, { extra: true }]) {
    await write(entry.statePath, { ...entry.record, ...change });
    await assert.rejects(LocalDownload.openPublication(entry.selection, entry.binding), { code: 'LOCAL_UNSAFE' });
  }
  await write(entry.statePath, entry.record);
  await assert.rejects(LocalDownload.openPublication(entry.selection, { ...entry.binding, userId: randomUUID() }), { code: 'LOCAL_CHANGED' });
  const local = f.keep(await LocalDownload.openPublication(entry.selection, entry.binding)); await local.resumePublication();
});

test('unrelated targets, symlink targets and extra part links are rejected without altering either object', async t => {
  const f = await fixture(t), bytes = Buffer.from('preserve both objects');
  for (const kind of ['target', 'symlink', 'extra-link', 'third-link'] as const) {
    const entry = await f.intent(bytes, kind === 'third-link'), side = join(f.parent, randomUUID());
    if (kind === 'target') await fs.writeFile(entry.selection.destinationPath, 'existing unrelated file');
    if (kind === 'symlink') { await fs.writeFile(side, 'symlink target'); await fs.symlink(side, entry.selection.destinationPath); }
    if (kind === 'extra-link' || kind === 'third-link') await fs.link(entry.partPath, side);
    await assert.rejects(LocalDownload.openPublication(entry.selection, entry.binding),
      { code: kind === 'target' || kind === 'symlink' ? 'LOCAL_CONFLICT' : 'LOCAL_UNSAFE' });
    assert.deepEqual(await read(entry.statePath), entry.record); assert.deepEqual(await fs.readFile(entry.partPath), bytes);
    if (kind === 'target') assert.equal(await fs.readFile(entry.selection.destinationPath, 'utf8'), 'existing unrelated file');
    if (kind === 'symlink') { assert.equal(await fs.readlink(entry.selection.destinationPath), side); assert.equal(await fs.readFile(side, 'utf8'), 'symlink target'); }
    if (kind === 'extra-link' || kind === 'third-link') assert.deepEqual(await fs.readFile(side), bytes);
  }
});

test('post-open target conflicts and replaced part identities fault the instance while preserving the durable intent', async t => {
  const f = await fixture(t), bytes = Buffer.from('identities checked again');
  for (const kind of ['target', 'part'] as const) {
    const entry = await f.intent(bytes), local = f.keep(await LocalDownload.openPublication(entry.selection, entry.binding));
    if (kind === 'target') await fs.writeFile(entry.selection.destinationPath, 'late unrelated file');
    else { await fs.rename(entry.partPath, join(f.parent, randomUUID())); await fs.writeFile(entry.partPath, bytes, { mode: 0o600 }); }
    await assert.rejects(local.resumePublication(), { code: kind === 'target' ? 'LOCAL_CONFLICT' : 'LOCAL_CHANGED' });
    assert.equal(local.snapshot().receipt, null); await assert.rejects(local.cancel(), { code: 'LOCAL_RECOVERY_REQUIRED' });
    assert.deepEqual(await read(entry.statePath), entry.record); assert.deepEqual(await fs.readFile(entry.partPath), bytes);
    if (kind === 'target') assert.equal(await fs.readFile(entry.selection.destinationPath, 'utf8'), 'late unrelated file');
    else await assert.rejects(fs.lstat(entry.selection.destinationPath), { code: 'ENOENT' });
  }
});

test('size, digest and mutation during hashing cannot produce a publication receipt or final link', async t => {
  const f = await fixture(t), bytes = Buffer.from('verify complete publication bytes');
  for (const kind of ['size', 'digest', 'during-hash'] as const) {
    const entry = await f.intent(bytes);
    if (kind === 'size') {
      await fs.truncate(entry.partPath, bytes.length - 1);
      await assert.rejects(LocalDownload.openPublication(entry.selection, entry.binding), { code: 'LOCAL_SIZE_MISMATCH' });
    } else {
      if (kind === 'digest') await fs.writeFile(entry.partPath, Buffer.alloc(bytes.length, 0x7a));
      const hash: LocalFileHasher = async file => {
        try { const result = await hashFile(file); await fs.writeFile(entry.partPath, Buffer.alloc(bytes.length, 0x78)); return result; }
        finally { await file.close(); }
      };
      const local = f.keep(await LocalDownload.openPublication(entry.selection, entry.binding, kind === 'during-hash' ? { hash } : {}));
      await assert.rejects(local.resumePublication(), { code: kind === 'digest' ? 'LOCAL_HASH_MISMATCH' : 'LOCAL_CHANGED' });
      assert.equal(local.snapshot().receipt, null);
      await assert.rejects(local.resumePublication(), { code: 'LOCAL_RECOVERY_REQUIRED' });
      await assert.rejects(local.cancel(), { code: 'LOCAL_RECOVERY_REQUIRED' });
    }
    await assert.rejects(fs.lstat(entry.selection.destinationPath), { code: 'ENOENT' }); assert.deepEqual(await read(entry.statePath), entry.record);
  }
});

test('FIFO preserves publication admitted before cancel, close or suspend and reuses one in-flight hash operation', { timeout: 10_000 }, async t => {
  const f = await fixture(t), bytes = Buffer.from('admitted publication wins');
  for (const action of ['cancel', 'close', 'suspend'] as const) {
    const entry = await f.intent(bytes); let entered!: () => void, release!: () => void, hashes = 0;
    const ready = new Promise<void>(resolve => { entered = resolve; }), gate = new Promise<void>(resolve => { release = resolve; });
    f.releases.push(release);
    const hash: LocalFileHasher = async file => {
      hashes++; entered();
      try { await gate; return await hashFile(file); }
      finally { await file.close(); }
    };
    const local = f.keep(await LocalDownload.openPublication(entry.selection, entry.binding, { hash }));
    const publication = local.resumePublication(); await ready;
    for (let retry = 0; retry < 100; retry++) assert.equal(local.resumePublication(), publication);
    const after = local[action](); release(); const receipt = await publication, result = await after;
    assert.equal(hashes, 1); assert.equal(receipt.receiptId, entry.record.receiptId);
    if (result) { assert.equal(result.state, 'LOCAL_COMMITTED'); assert.deepEqual(result.receipt, receipt); }
    assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
    assert.equal((await read(entry.statePath)).state, 'LOCAL_COMMITTED');
    if (action !== 'cancel') {
      assert.equal(internals(local).part.fd, -1); assert.equal(internals(local).parent.file.fd, -1); assert.equal(internals(local).workspace.file.fd, -1);
    }
  }
});

test('cancel admitted first blocks new publication, removes only an unpublished part and preserves an existing final', async t => {
  const f = await fixture(t), bytes = Buffer.from('cancellation cannot remove user data');
  for (const linked of [false, true]) {
    const entry = await f.intent(bytes, linked), local = f.keep(await LocalDownload.openPublication(entry.selection, entry.binding));
    const cancellation = local.cancel(); await assert.rejects(local.resumePublication(), { code: 'LOCAL_CANCELLED' });
    const result = await cancellation;
    if (linked) {
      assert.equal(result.state, 'LOCAL_COMMITTED'); assert.equal(result.receipt!.receiptId, entry.record.receiptId);
      assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
      assert.equal((await local.resumePublication()).receiptId, entry.record.receiptId);
    } else {
      assert.equal(result.state, 'CANCELLED'); assert.equal(result.receipt, null);
      await assert.rejects(fs.lstat(entry.partPath), { code: 'ENOENT' });
      await assert.rejects(fs.lstat(entry.selection.destinationPath), { code: 'ENOENT' });
      assert.equal((await read(entry.statePath)).state, 'CANCELLED');
    }
  }
});

test('every publication I/O failure fences queued mutations and close/reopen recovers only surviving disk facts', { timeout: 15_000 }, async t => {
  const f = await fixture(t), bytes = Buffer.from('durable original receipt through every boundary');
  for (const phase of ['part-sync', 'link-before', 'link-after', 'parent-sync', 'temp-sync', 'rename-before', 'rename-after', 'directory-sync', 'temp-close'] as const) {
    const entry = await f.intent(bytes), local = f.keep(await LocalDownload.openPublication(entry.selection, entry.binding));
    const handles = internals(local), restores: { mock: { restore(): void } }[] = []; let failed = false;
    const failOnce = () => { if (!failed) { failed = true; throw ioError(); } };
    if (phase === 'part-sync' || phase === 'parent-sync' || phase === 'directory-sync') {
      const handle = phase === 'part-sync' ? handles.part : phase === 'parent-sync' ? handles.parent.file : handles.workspace.file;
      const original = handle.sync.bind(handle);
      restores.push(t.mock.method(handle, 'sync', async () => { await original(); failOnce(); }));
    }
    if (phase === 'link-before' || phase === 'link-after') {
      const original = fs.link.bind(fs);
      restores.push(t.mock.method(fs, 'link', async (...args: Parameters<typeof fs.link>) => {
        if (args[1] === entry.selection.destinationPath && phase === 'link-before') failOnce();
        await original(...args);
        if (args[1] === entry.selection.destinationPath && phase === 'link-after') failOnce();
      }));
    }
    if (phase === 'rename-before' || phase === 'rename-after') {
      const original = fs.rename.bind(fs);
      restores.push(t.mock.method(fs, 'rename', async (...args: Parameters<typeof fs.rename>) => {
        if (args[1] === entry.statePath && phase === 'rename-before') failOnce();
        await original(...args);
        if (args[1] === entry.statePath && phase === 'rename-after') failOnce();
      }));
    }
    if (phase === 'temp-sync' || phase === 'temp-close') {
      const original = fs.open.bind(fs);
      restores.push(t.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
        const file = await original(...args);
        if (String(args[0]).startsWith(`${entry.workspace}/.state-`)) {
          const operation = phase === 'temp-sync' ? 'sync' : 'close', call = file[operation].bind(file);
          restores.push(t.mock.method(file, operation, async () => { await call(); failOnce(); }));
        }
        return file;
      }));
    }
    const publication = local.resumePublication(), cancellation = local.cancel();
    const acknowledgement = local.markReceiptAcknowledged(String(entry.record.receiptId));
    await Promise.all([assert.rejects(publication, { code: 'LOCAL_IO' }),
      assert.rejects(cancellation, { code: 'LOCAL_RECOVERY_REQUIRED' }), assert.rejects(acknowledgement, { code: 'LOCAL_RECOVERY_REQUIRED' })]);
    assert(failed, phase); assert.equal(local.snapshot().receipt, null);
    for (const action of [() => local.resumePublication(), () => local.cancel(), () => local.checkpoint(),
      () => local.publish(), () => local.write(0, bytes)]) await assert.rejects(action(), { code: 'LOCAL_RECOVERY_REQUIRED' });
    for (const restore of restores.reverse()) restore.mock.restore();
    await assert.rejects(LocalDownload.openPublication(entry.selection, entry.binding), { code: 'LOCAL_BUSY' });
    await local.close();
    const record = await read(entry.statePath);
    assert.equal(record.receiptId, entry.record.receiptId); assert.equal(record.expiresAtMs, entry.record.expiresAtMs);
    assert.equal(record.state, ['rename-after', 'directory-sync', 'temp-close'].includes(phase) ? 'LOCAL_COMMITTED' : 'COMMITTING');
    if (phase === 'part-sync' || phase === 'link-before') await assert.rejects(fs.lstat(entry.selection.destinationPath), { code: 'ENOENT' });
    else assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
    const next = f.keep(record.state === 'COMMITTING'
      ? await LocalDownload.openPublication(entry.selection, entry.binding)
      : await LocalDownload.reopenCommitted(entry.selection, entry.binding));
    const receipt = record.state === 'COMMITTING' ? await next.resumePublication() : next.snapshot().receipt!;
    assert.equal(receipt.receiptId, entry.record.receiptId); assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
    await next.close();
  }
});

test('same-inode EEXIST completes the original transaction while an unrelated EEXIST remains a preserved conflict', async t => {
  const f = await fixture(t), bytes = Buffer.from('exclusive destination link');
  for (const same of [true, false]) {
    const entry = await f.intent(bytes), local = f.keep(await LocalDownload.openPublication(entry.selection, entry.binding)), original = fs.link.bind(fs);
    const race = t.mock.method(fs, 'link', async (...args: Parameters<typeof fs.link>) => {
      if (args[1] !== entry.selection.destinationPath) return original(...args);
      if (same) await original(...args); else await fs.writeFile(entry.selection.destinationPath, 'won by another file');
      throw Object.assign(new Error('destination appeared'), { code: 'EEXIST' });
    });
    if (same) {
      assert.equal((await local.resumePublication()).receiptId, entry.record.receiptId);
      assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
    } else {
      await assert.rejects(local.resumePublication(), { code: 'LOCAL_CONFLICT' });
      await assert.rejects(local.cancel(), { code: 'LOCAL_RECOVERY_REQUIRED' });
      assert.equal(await fs.readFile(entry.selection.destinationPath, 'utf8'), 'won by another file');
      assert.deepEqual(await fs.readFile(entry.partPath), bytes); assert.deepEqual(await read(entry.statePath), entry.record);
    }
    race.mock.restore();
  }
});

test('existing-final recovery synchronizes the verified part and fences an uncertain sync without deleting the final', async t => {
  const f = await fixture(t), bytes = Buffer.from('existing published result'), entry = await f.intent(bytes, true);
  const local = f.keep(await LocalDownload.openPublication(entry.selection, entry.binding)), part = internals(local).part, sync = part.sync.bind(part);
  const failure = t.mock.method(part, 'sync', async () => { await sync(); throw ioError(); });
  await assert.rejects(local.resumePublication(), { code: 'LOCAL_IO' });
  await assert.rejects(local.cancel(), { code: 'LOCAL_RECOVERY_REQUIRED' });
  assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes); assert.deepEqual(await read(entry.statePath), entry.record);
  failure.mock.restore(); await local.close();
  const next = f.keep(await LocalDownload.openPublication(entry.selection, entry.binding));
  assert.equal((await next.resumePublication()).receiptId, entry.record.receiptId);
});

test('uncertain publication-owner close remains quarantined and cannot be bypassed by opening another mode', async t => {
  const f = await fixture(t), bytes = Buffer.from('one owner through uncertain close'), entry = await f.intent(bytes);
  const local = f.keep(await LocalDownload.openPublication(entry.selection, entry.binding)), part = internals(local).part, close = part.close.bind(part);
  t.mock.method(part, 'close', async () => { await close(); throw ioError(); });
  await assert.rejects(local.close(), { code: 'LOCAL_IO' });
  for (const open of [LocalDownload.openPublication, LocalDownload.openRecovery, LocalDownload.reopenCommitted]) {
    await assert.rejects(open(entry.selection, entry.binding), { code: 'LOCAL_RECOVERY_REQUIRED' });
  }
  assert.equal(part.fd, -1); assert.equal(internals(local).workspace.file.fd, -1); assert.equal(internals(local).parent.file.fd, -1);
  assert.deepEqual(await read(entry.statePath), entry.record);
});

test('a full FIFO rejects publication without caching an unadmitted operation and permits retry after draining', async t => {
  const f = await fixture(t), bytes = Buffer.from('queue budget can recover'), entry = await f.intent(bytes);
  const local = f.keep(await LocalDownload.openPublication(entry.selection, entry.binding));
  const queued = Array.from({ length: 16 }, () => local.markReceiptAcknowledged(String(entry.record.receiptId)));
  const drained = Promise.allSettled(queued);
  await assert.rejects(local.resumePublication(), { code: 'LOCAL_BUSY' });
  for (const result of await drained) {
    assert.equal(result.status, 'rejected');
    if (result.status === 'rejected') assert.equal((result.reason as { code: string }).code, 'LOCAL_BAD_INPUT');
  }
  assert.deepEqual(await read(entry.statePath), entry.record);
  assert.equal((await local.resumePublication()).receiptId, entry.record.receiptId);
  assert.deepEqual(await fs.readFile(entry.selection.destinationPath), bytes);
});

test('cached successful publication receipts are immutable across retries and remain the original durable proof', async t => {
  const f = await fixture(t), bytes = Buffer.from('stable returned receipt'), entry = await f.intent(bytes);
  const local = f.keep(await LocalDownload.openPublication(entry.selection, entry.binding)), pending = local.resumePublication();
  const receipt = await pending, original = { ...receipt };
  assert(Object.isFrozen(receipt)); assert.equal(Reflect.set(receipt, 'receiptId', randomUUID()), false);
  assert.equal(Reflect.set(receipt, 'sha256', 'b'.repeat(64)), false);
  assert.equal(local.resumePublication(), pending); assert.deepEqual(await local.resumePublication(), original);
  await local.close(); assert.deepEqual(await local.resumePublication(), original);
  assert.equal((await read(entry.statePath)).receiptId, original.receiptId);
});
