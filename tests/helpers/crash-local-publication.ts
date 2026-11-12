/** Test-only storage process held after real I/O until its parent sends SIGKILL. */
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { LocalDownload, type DownloadBinding, type DownloadSelection } from '../../packages/storage/src/client-files.js';

interface Configuration {
  selection: DownloadSelection; binding: DownloadBinding; sourcePath: string;
  createdAtMs: number; expiresAtMs: number; leaseEpoch: string;
}
const mode = process.argv[3], point = process.argv[4] ?? 'none';
const points = ['none', 'intent-synced', 'before-link', 'after-link', 'parent-synced', 'committed-renamed', 'committed-synced'];
if (!process.send || !['seed', 'recover'].includes(mode ?? '') || !points.includes(point)) throw new Error('Explicit test IPC mode and boundary required');
const config = JSON.parse(await fs.readFile(process.argv[2]!, 'utf8')) as Configuration;
const parent = dirname(config.selection.destinationPath), workspace = join(parent, `.sft-${config.binding.transferId}`);
const statePath = join(workspace, 'state.json'), partPath = join(workspace, 'content.part');
const source = await fs.readFile(config.sourcePath);
let armed = false, held = false, pending: 'intent' | 'committed' | undefined;
const operations = { links: 0, renames: 0, partSyncs: 0, parentSyncs: 0, workspaceSyncs: 0, truncates: 0 };
const send = (message: unknown): Promise<void> => new Promise((resolve, reject) => {
  process.send!(message, error => { if (error) reject(error); else resolve(); });
});
// Keep a storage-only process alive while the awaited boundary is held.
process.on('message', () => undefined);
async function boundary(name: string): Promise<void> {
  if (!armed || point !== name || held) return;
  held = true; await send({ kind: 'boundary', boundary: name, pid: process.pid });
  await new Promise<void>(() => undefined);
}
const originalOpen = fs.open, originalRename = fs.rename, originalLink = fs.link, readFile = fs.readFile;
fs.open = async (...args: Parameters<typeof fs.open>) => {
  const file = await originalOpen(...args), filename = String(args[0]);
  if ([parent, workspace, partPath].includes(filename)) {
    const sync = file.sync.bind(file);
    file.sync = async () => {
      await sync();
      if (filename === partPath) operations.partSyncs++;
      else if (filename === parent) { operations.parentSyncs++; await boundary('parent-synced'); }
      else {
        operations.workspaceSyncs++;
        if (pending) { const stage = pending; pending = undefined; await boundary(`${stage}-synced`); }
      }
    };
  }
  if (filename === partPath) {
    const truncate = file.truncate.bind(file);
    file.truncate = async length => { await truncate(length); operations.truncates++; };
  }
  return file;
};
fs.rename = async (from, to) => {
  let stage: typeof pending;
  if (String(to) === statePath && String(from).startsWith(`${workspace}/.state-`)) {
    const next = JSON.parse(await readFile(String(from), 'utf8')) as { state: string };
    if (next.state === 'COMMITTING') stage = 'intent';
    else if (next.state === 'LOCAL_COMMITTED') stage = 'committed';
  }
  await originalRename(from, to);
  if (String(to) === statePath) operations.renames++;
  if (stage) { pending = stage; await boundary(`${stage}-renamed`); }
};
fs.link = async (from, to) => {
  const target = String(from) === partPath && String(to) === config.selection.destinationPath;
  if (target) await boundary('before-link');
  await originalLink(from, to);
  if (target) { operations.links++; await boundary('after-link'); }
};

async function disk() {
  const part = await fs.lstat(partPath, { bigint: true });
  const final = await fs.lstat(config.selection.destinationPath, { bigint: true }).catch((error: unknown) => {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null; throw error;
  });
  return { manifest: await readFile(statePath, 'utf8'), part: { dev: String(part.dev), ino: String(part.ino),
    size: String(part.size), mtime: String(part.mtimeNs), nlink: String(part.nlink) },
  final: final ? { dev: String(final.dev), ino: String(final.ino), size: String(final.size), mtime: String(final.mtimeNs), nlink: String(final.nlink) } : null };
}
async function gate(local: LocalDownload, publication: boolean): Promise<void> {
  const before = await disk(), counts = { ...operations };
  await assert.rejects(local.write(0, Buffer.from([0xff])), { code: 'LOCAL_RECOVERY_REQUIRED' });
  await assert.rejects(local.checkpoint(), { code: 'LOCAL_RECOVERY_REQUIRED' });
  await assert.rejects(local.resetForLease({ resumeOperationId: randomUUID(), oldLeaseEpoch: config.leaseEpoch,
    newLeaseEpoch: (BigInt(config.leaseEpoch) + 1n).toString(), targetOffset: config.binding.size,
    targetPrefixSha256: config.binding.sha256, createdAtMs: config.createdAtMs, expiresAtMs: config.expiresAtMs }),
  { code: 'LOCAL_RECOVERY_REQUIRED' });
  if (publication) await assert.rejects(local.publish(), { code: 'LOCAL_RECOVERY_REQUIRED' });
  assert.deepEqual(await disk(), before); assert.deepEqual(operations, counts);
}

let local: LocalDownload | undefined;
try {
  if (mode === 'seed') {
    local = await LocalDownload.create({ ...config.selection, binding: config.binding, clock: () => config.createdAtMs + 1000,
      resumeContext: { leaseEpoch: config.leaseEpoch, createdAtMs: config.createdAtMs, expiresAtMs: config.expiresAtMs } });
    for (let offset = 0; offset < source.length; offset += 65536) await local.write(offset, source.subarray(offset, offset + 65536));
    await local.checkpoint(); armed = true; await local.publish();
  } else {
    const before = await disk(), record = JSON.parse(before.manifest) as { state: string; receiptId: string };
    const publication = record.state === 'COMMITTING';
    assert(publication || record.state === 'LOCAL_COMMITTED');
    if (publication) {
      if (!before.final) {
        await assert.rejects(LocalDownload.reopenCommitted(config.selection, config.binding), { code: 'LOCAL_RECOVERY_REQUIRED' });
        assert.deepEqual(await disk(), before);
      }
      const counts = { ...operations };
      local = await LocalDownload.openPublication(config.selection, config.binding);
      assert.deepEqual(await disk(), before); assert.deepEqual(operations, counts);
      await gate(local, true); armed = true;
      const first = local.resumePublication(), duplicate = local.resumePublication();
      assert.equal(first, duplicate); const receipt = await first;
      assert.equal(receipt.receiptId, record.receiptId);
      assert.deepEqual(await local.resumePublication(), receipt);
    } else {
      armed = true; local = await LocalDownload.reopenCommitted(config.selection, config.binding);
    }
    await gate(local, false);
  }
  const snapshot = local.snapshot(); assert.equal(snapshot.state, 'LOCAL_COMMITTED'); assert(snapshot.receipt);
  assert.equal(operations.truncates, 0);
  await local.close(); local = undefined;
  await send({ kind: 'result', ok: true, pid: process.pid, snapshot, operations });
} catch (error) {
  await local?.close().catch(() => undefined);
  await send({ kind: 'result', ok: false, pid: process.pid, error: error instanceof Error ? error.message : 'Test child failed' });
  process.exitCode = 1;
} finally { process.disconnect(); }
