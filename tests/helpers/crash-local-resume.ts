/** Test-only storage process. Real persistence boundaries wait for an external SIGKILL. */
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { LocalDownload, type DownloadBinding, type DownloadSelection, type LocalDownloadSnapshot } from '../../packages/storage/src/client-files.js';

interface Configuration {
  selection: DownloadSelection; binding: DownloadBinding; sourcePath: string;
  createdAtMs: number; expiresAtMs: number; oldOffset: number; tailBytes: number; targetOffset: number;
  oldEpoch: string; newEpoch: string; resumeOperationId: string;
}
type Mode = 'seed' | 'suspend' | 'reset' | 'reopen' | 'same-lease' | 'finish' | 'failed-reset';
type Stage = 'intent' | 'reset' | 'suspend';
const modes: readonly string[] = ['seed', 'suspend', 'reset', 'reopen', 'same-lease', 'finish', 'failed-reset'];
const points: readonly string[] = ['none', 'suspend-data-synced', 'suspend-renamed', 'suspend-synced',
  'intent-before-rename', 'intent-renamed', 'intent-synced', 'part-truncated', 'part-synced', 'reset-renamed', 'reset-synced'];
const mode = process.argv[3] as Mode, point = process.argv[4] ?? 'none';
if (!process.send || !modes.includes(mode) || !points.includes(point)) throw new Error('Explicit test IPC mode and boundary required');
const config = JSON.parse(await fs.readFile(process.argv[2]!, 'utf8')) as Configuration;
const workspace = join(dirname(config.selection.destinationPath), `.sft-${config.binding.transferId}`);
const statePath = join(workspace, 'state.json'), partPath = join(workspace, 'content.part');
const source = await fs.readFile(config.sourcePath);
const digest = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
const clockOffset = Number(process.argv[5] ?? '1000');
assert(Number.isSafeInteger(clockOffset) && clockOffset >= 0 && clockOffset <= 3600000);
const clock = () => config.createdAtMs + clockOffset;
let armed = false, held = false, truncated = false, pending: Stage | undefined, injected = false;
const send = (message: unknown): Promise<void> => new Promise((resolve, reject) => {
  process.send!(message, error => { if (error) reject(error); else resolve(); });
});
// The IPC listener keeps a storage-only child alive while held at an awaited boundary.
process.on('message', () => undefined);
async function boundary(name: string): Promise<void> {
  if (!armed) return;
  if (mode === 'failed-reset' && name === 'reset-synced' && !injected) {
    injected = true; throw new Error('Test failure after durable new epoch');
  }
  if (point !== name || held) return;
  held = true;
  await send({ kind: 'boundary', boundary: name, pid: process.pid });
  await new Promise<void>(() => undefined);
}

// Instrument only handles belonging to this test task. Hooks run after real I/O,
// except the explicit pre-rename point, whose temporary file is already synced.
const originalOpen = fs.open, originalRename = fs.rename, readFile = fs.readFile;
fs.open = async (...args: Parameters<typeof fs.open>) => {
  const file = await originalOpen(...args), filename = String(args[0]);
  if (filename === workspace || filename === partPath) {
    const sync = file.sync.bind(file);
    file.sync = async () => {
      await sync();
      if (!armed) return;
      if (filename === partPath) {
        if (truncated) await boundary('part-synced');
        else if (mode === 'suspend') await boundary('suspend-data-synced');
      } else if (pending) {
        const stage = pending; pending = undefined;
        await boundary(`${stage}-synced`);
      }
    };
  }
  if (filename === partPath) {
    const truncate = file.truncate.bind(file);
    file.truncate = async length => {
      await truncate(length);
      if (armed) { truncated = true; await boundary('part-truncated'); }
    };
  }
  return file;
};
fs.rename = async (from, to) => {
  let stage: Stage | undefined;
  if (armed && String(to) === statePath && String(from).startsWith(`${workspace}/.state-`)) {
    const next = JSON.parse(await readFile(String(from), 'utf8')) as LocalDownloadSnapshot;
    if (next.state === 'RESETTING') stage = 'intent';
    else if (mode === 'suspend' && next.state === 'SUSPENDED') stage = 'suspend';
    else if (next.leaseEpoch === config.newEpoch && next.resetIntent === null) stage = 'reset';
    if (stage === 'intent') await boundary('intent-before-rename');
  }
  await originalRename(from, to);
  if (stage) { pending = stage; await boundary(`${stage}-renamed`); }
};

function context(oldLeaseEpoch: string, newLeaseEpoch: string, targetOffset = config.targetOffset, resumeOperationId = config.resumeOperationId) {
  return { resumeOperationId, oldLeaseEpoch, newLeaseEpoch, targetOffset,
    targetPrefixSha256: digest(source.subarray(0, targetOffset)), createdAtMs: config.createdAtMs, expiresAtMs: config.expiresAtMs };
}
async function feed(local: LocalDownload, start: number, end: number): Promise<void> {
  for (let offset = start; offset < end; offset += 64 * 1024) {
    await local.write(offset, source.subarray(offset, Math.min(end, offset + 64 * 1024)));
  }
}
async function rejected(action: Promise<unknown>): Promise<string> {
  try { await action; assert.fail('Recovery unexpectedly admitted a mutation'); }
  catch (error) {
    if (error instanceof assert.AssertionError) throw error;
    const code = (error as { code?: unknown })?.code;
    assert.equal(typeof code, 'string'); return code as string;
  }
}
async function gate(local: LocalDownload): Promise<{ write: string; publish: string; unchanged: boolean }> {
  const before = await readFile(statePath, 'utf8'), snapshot = local.snapshot();
  assert(snapshot.receivedBytes < source.length);
  const write = await rejected(local.write(snapshot.receivedBytes, source.subarray(snapshot.receivedBytes, snapshot.receivedBytes + 1)));
  const publish = await rejected(local.publish());
  assert.equal(write, 'LOCAL_RECOVERY_REQUIRED'); assert.equal(publish, 'LOCAL_RECOVERY_REQUIRED');
  return { write, publish, unchanged: await readFile(statePath, 'utf8') === before };
}

let local: LocalDownload | undefined;
try {
  let result: Record<string, unknown>;
  if (mode === 'seed' || mode === 'suspend') {
    local = await LocalDownload.create({ ...config.selection, binding: config.binding, clock,
      resumeContext: { leaseEpoch: config.oldEpoch, createdAtMs: config.createdAtMs, expiresAtMs: config.expiresAtMs } });
    await feed(local, 0, config.oldOffset); await local.checkpoint();
    await feed(local, config.oldOffset, config.oldOffset + config.tailBytes);
    if (mode === 'suspend') { armed = true; await local.suspend(); }
    result = { snapshot: local.snapshot() };
  } else {
    armed = mode === 'reopen';
    local = await LocalDownload.openRecovery(config.selection, config.binding, { clock });
    if (mode === 'reopen') result = { snapshot: local.snapshot(), gate: await gate(local) };
    else if (mode === 'same-lease') {
      const epoch = local.snapshot().leaseEpoch; assert.equal(epoch, config.newEpoch); assert(epoch);
      const error = await rejected(local.resetForLease(context(epoch, epoch, config.targetOffset, randomUUID())));
      result = { snapshot: local.snapshot(), error, gate: await gate(local) };
    } else if (mode === 'finish') {
      const snapshot = local.snapshot(); assert(snapshot.leaseEpoch);
      const newEpoch = (BigInt(snapshot.leaseEpoch) + 1n > BigInt(config.newEpoch)
        ? BigInt(snapshot.leaseEpoch) + 1n : BigInt(config.newEpoch) + 1n).toString();
      await local.resetForLease(context(snapshot.leaseEpoch, newEpoch, Math.min(config.targetOffset, snapshot.durableOffset), randomUUID()));
      const ready = local.snapshot(); assert.equal(ready.leaseEpoch, newEpoch); assert.equal(ready.state, 'RECEIVING');
      await feed(local, ready.receivedBytes, source.length); await local.checkpoint();
      const receipt = await local.publish(); result = { snapshot: local.snapshot(), receipt };
    } else {
      armed = true;
      if (mode === 'reset') {
        await local.resetForLease(context(config.oldEpoch, config.newEpoch));
        result = { snapshot: local.snapshot() };
      } else {
        const error = await rejected(local.resetForLease(context(config.oldEpoch, config.newEpoch)));
        assert(injected); assert.equal(error, 'LOCAL_IO');
        result = { snapshot: local.snapshot(), error, gate: await gate(local) };
      }
    }
  }
  await local.close(); local = undefined;
  await send({ kind: 'result', ok: true, pid: process.pid, ...result });
} catch (error) {
  await local?.close().catch(() => undefined);
  await send({ kind: 'result', ok: false, pid: process.pid, error: error instanceof Error ? error.message : 'Test child failed' });
  process.exitCode = 1;
} finally { process.disconnect(); }
