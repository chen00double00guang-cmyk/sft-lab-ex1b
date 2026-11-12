import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import { join } from 'node:path';
import { after, before, test, type TestContext } from 'node:test';
import { build } from 'esbuild';
import type { DownloadBinding, DownloadSelection, LocalDownloadSnapshot } from '../packages/storage/src/client-files.js';

const size = 131099, digest = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
let suite: string, executable: string;
before(async () => {
  suite = await fs.mkdtemp(join(await fs.realpath(os.tmpdir()), 'sft-local-publication-crash-'));
  executable = join(suite, 'crash-local-publication.mjs');
  await build({ entryPoints: ['tests/helpers/crash-local-publication.ts'], outfile: executable,
    bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
});
after(async () => { if (suite) await fs.rm(suite, { recursive: true, force: true }); });
interface Boundary { kind: 'boundary'; boundary: string; pid: number }
interface Result {
  kind: 'result'; ok: boolean; pid: number; error?: string; snapshot?: LocalDownloadSnapshot;
  operations?: { links: number; renames: number; partSyncs: number; parentSyncs: number; workspaceSyncs: number; truncates: number };
}
type Message = Boundary | Result;
interface Manifest extends Omit<LocalDownloadSnapshot, 'receipt'> {
  schemaVersion: number; receiptId: string; binding: DownloadBinding;
}
function start(config: string, mode: string, point: string, deadline: number) {
  const child = spawn(process.execPath, [executable, config, mode, point], { stdio: ['ignore', 'pipe', 'pipe', 'ipc'] });
  let output = '', outputBytes = 0, ended = false, failure: Error | undefined;
  const messages: Message[] = [], waiters = new Set<() => void>();
  const wake = () => { for (const waiter of [...waiters]) waiter(); };
  const stop = (error: Error) => { failure ??= error; child.kill('SIGKILL'); wake(); };
  for (const stream of [child.stdout!, child.stderr!]) stream.on('data', (data: Buffer) => {
    outputBytes += data.length;
    if (outputBytes > 64 * 1024) { stop(new Error('Child exceeded diagnostic budget')); return; }
    output += data.toString('utf8');
  });
  child.on('message', message => {
    if (messages.length >= 4 || !message || typeof message !== 'object' || !('kind' in message)
      || !['boundary', 'result'].includes(String(message.kind))) { stop(new Error('Invalid or excessive child IPC')); return; }
    messages.push(message as Message); wake();
  });
  const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>(resolve => {
    child.once('error', error => { failure = error; ended = true; wake(); resolve({ code: -1, signal: null }); });
    child.once('exit', (code, signal) => { ended = true; wake(); resolve({ code, signal }); });
  });
  async function message<K extends Message['kind']>(kind: K): Promise<Extract<Message, { kind: K }>> {
    return new Promise((resolve, reject) => {
      const inspect = () => {
        const value = messages.find(item => item.kind === kind);
        if (failure) finish(failure);
        else if (value) { cleanup(); resolve(value as Extract<Message, { kind: K }>); }
        else if (ended) finish(new Error(`Child exited before ${kind}; output=${output}; messages=${JSON.stringify(messages)}`));
      };
      const cleanup = () => { clearTimeout(timer); waiters.delete(inspect); };
      const finish = (error: Error) => { cleanup(); reject(error); };
      const timer = setTimeout(() => {
        const error = new Error(`Child did not reach ${kind}; output=${output}; messages=${JSON.stringify(messages)}`);
        stop(error); finish(error);
      }, Math.max(1, Math.min(12000, deadline - performance.now())));
      waiters.add(inspect); inspect();
    });
  }
  async function exit(cleanup = false): Promise<{ code: number | null; signal: NodeJS.Signals | null }> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([exited, new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error(`Child exit exceeded deadline; output=${output}`)); },
          cleanup ? 5000 : Math.max(1, Math.min(5000, deadline - performance.now())));
      })]);
    } finally { clearTimeout(timer); }
  }
  return { child, message, exit, output: () => output };
}

async function setup(t: TestContext) {
  const deadline = performance.now() + 24000;
  const directory = await fs.mkdtemp(join(suite, 'case-')), parent = join(directory, 'saved');
  await fs.mkdir(parent, { mode: 0o700 });
  const content = Buffer.alloc(size); for (let i = 0; i < content.length; i++) content[i] = (i * 31 + Math.floor(i / 257)) & 0xff;
  const sourcePath = join(directory, 'source.bin'); await fs.writeFile(sourcePath, content, { mode: 0o600 });
  const stat = await fs.lstat(parent, { bigint: true }), createdAtMs = Date.now() - 5000;
  const selection: DownloadSelection = { destinationPath: join(parent, '已恢复发布.bin'), parentIdentity: { dev: String(stat.dev), ino: String(stat.ino) } };
  const binding: DownloadBinding = { profileId: randomUUID(), serverIdentity: 'b'.repeat(64), userId: randomUUID(),
    transferId: randomUUID(), clientOperationId: randomUUID(), objectId: randomUUID(), version: '7', size, sha256: digest(content) };
  const config = { selection, binding, sourcePath, createdAtMs, expiresAtMs: createdAtMs + 86400000, leaseEpoch: '9' };
  const configPath = join(directory, 'test-config.json'); await fs.writeFile(configPath, JSON.stringify(config), { mode: 0o600 });
  const workspace = join(parent, `.sft-${binding.transferId}`), statePath = join(workspace, 'state.json'), partPath = join(workspace, 'content.part');
  const children: ReturnType<typeof start>[] = [];
  t.after(async () => {
    for (const process of children) {
      if (process.child.exitCode === null && process.child.signalCode === null) process.child.kill('SIGKILL');
      await process.exit(true);
    }
    await fs.rm(directory, { recursive: true, force: true });
  });
  function child(mode: string, point = 'none') {
    const process = start(configPath, mode, point, deadline); children.push(process); return process;
  }
  async function recover(): Promise<Result> {
    const process = child('recover'), result = await process.message('result');
    assert.equal(result.pid, process.child.pid); assert.equal(result.ok, true, `${result.error ?? ''}; ${process.output()}`);
    assert.deepEqual(await process.exit(), { code: 0, signal: null }); return result;
  }
  async function kill(mode: string, point: string) {
    const process = child(mode, point), boundary = await process.message('boundary');
    assert.equal(boundary.boundary, point); assert.equal(boundary.pid, process.child.pid);
    assert(process.child.kill('SIGKILL')); assert.deepEqual(await process.exit(), { code: null, signal: 'SIGKILL' });
  }
  async function disk() {
    const text = await fs.readFile(statePath, 'utf8'), record = JSON.parse(text) as Manifest;
    const part = await fs.lstat(partPath, { bigint: true }), bytes = await fs.readFile(partPath);
    assert.equal(part.size, BigInt(size)); assert.equal(part.mode & 0o777n, 0o600n); assert.deepEqual(bytes, content);
    assert.equal(digest(bytes), record.durablePrefixSha256); assert.equal(record.durableOffset, size); assert.equal(record.receivedBytes, size);
    assert.equal(record.receiptAcknowledged, false); assert.deepEqual(record.binding, binding); assert(record.receiptId);
    const final = await fs.lstat(selection.destinationPath, { bigint: true }).catch((error: unknown) => {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null; throw error;
    });
    if (final) {
      assert.equal(final.ino, part.ino); assert.equal(final.dev, part.dev); assert.equal(final.size, BigInt(size));
      assert.equal(final.nlink, 2n); assert.equal(final.mtimeNs, part.mtimeNs);
      const saved = await fs.readFile(selection.destinationPath); assert.deepEqual(saved, content); assert.equal(digest(saved), binding.sha256);
    } else assert.equal(part.nlink, 1n);
    return { text, record, part, final };
  }
  async function twice() {
    const original = await disk(), first = await recover(); assert(first.snapshot); assert(first.operations);
    assert.equal(first.snapshot.state, 'LOCAL_COMMITTED'); assert.equal(first.snapshot.receipt?.receiptId, original.record.receiptId);
    assert.equal(first.snapshot.receipt?.size, String(size)); assert.equal(first.snapshot.receipt?.sha256, binding.sha256);
    for (const key of ['leaseEpoch', 'createdAtMs', 'lastProgressAtMs', 'resetIntent'] as const) {
      assert.deepEqual(first.snapshot[key], original.record[key] ?? null);
    }
    assert.equal(first.snapshot.expiresAtMs, original.record.expiresAtMs); assert.equal(first.snapshot.receiptAcknowledged, false);
    assert.equal(first.operations.links, original.final ? 0 : 1); assert.equal(first.operations.truncates, 0);
    if (original.record.state === 'COMMITTING') {
      assert(first.operations.partSyncs >= 1); assert(first.operations.parentSyncs >= 1); assert(first.operations.workspaceSyncs >= 1);
    }
    const before = await disk(); assert(before.final); assert.equal(before.record.schemaVersion, 2);
    assert.equal(before.part.ino, original.part.ino); assert.equal(before.part.dev, original.part.dev); assert.equal(before.part.mtimeNs, original.part.mtimeNs);
    const second = await recover(); assert.notEqual(second.pid, first.pid); assert.deepEqual(second.snapshot, first.snapshot);
    assert.equal(second.operations?.links, 0); assert.equal(second.operations?.truncates, 0);
    const after = await disk(); assert(after.final);
    assert.equal(after.text, before.text); assert.equal(after.part.ino, before.part.ino); assert.equal(after.final.mtimeNs, before.final.mtimeNs);
  }
  return { config, statePath, workspace, disk, kill, twice };
}

test('durable COMMITTING survives SIGKILL and publishes the original receipt across two independent recoveries', { timeout: 30000 }, async t => {
  const f = await setup(t); await f.kill('seed', 'intent-synced');
  const before = await f.disk(); assert.equal(before.record.state, 'COMMITTING'); assert.equal(before.final, null);
  await f.twice();
});

for (const point of ['before-link', 'after-link', 'parent-synced', 'committed-renamed', 'committed-synced']) {
  test(`publication recovery survives another SIGKILL at ${point} without a new receipt or file`, { timeout: 30000 }, async t => {
    const f = await setup(t); await f.kill('seed', 'intent-synced'); const intent = await f.disk();
    await f.kill('recover', point); const interrupted = await f.disk();
    assert.equal(interrupted.record.state, point.startsWith('committed-') ? 'LOCAL_COMMITTED' : 'COMMITTING');
    assert.equal(interrupted.final === null, point === 'before-link');
    assert.equal(interrupted.part.ino, intent.part.ino); assert.equal(interrupted.part.dev, intent.part.dev);
    assert.equal(interrupted.part.mtimeNs, intent.part.mtimeNs);
    for (const key of ['receiptId', 'receiptAcknowledged', 'binding', 'leaseEpoch', 'createdAtMs', 'lastProgressAtMs', 'expiresAtMs', 'resetIntent'] as const) {
      assert.deepEqual(interrupted.record[key], intent.record[key]);
    }
    await f.twice();
  });
}

test('a legacy unlinked COMMITTING intent survives SIGKILL and migrates only on explicit publication', { timeout: 30000 }, async t => {
  const f = await setup(t); await f.kill('seed', 'intent-synced'); const intent = await f.disk();
  // Model a genuine v1 record without inventing the unavailable lease/time
  // fields. The independent recovery child proves its open leaves these bytes intact.
  const legacy = JSON.parse(intent.text) as Record<string, unknown>;
  legacy.schemaVersion = 1;
  for (const key of ['leaseEpoch', 'createdAtMs', 'lastProgressAtMs', 'resetIntent']) delete legacy[key];
  const temporary = join(f.workspace, `.legacy-${randomUUID()}`), file = await fs.open(temporary, 'wx', 0o600);
  try { await file.writeFile(JSON.stringify(legacy)); await file.sync(); } finally { await file.close(); }
  await fs.rename(temporary, f.statePath);
  const directory = await fs.open(f.workspace, 'r'); try { await directory.sync(); } finally { await directory.close(); }
  // A second actual crash occurs before the migration or exclusive link, and
  // the original v1 intent must still be present for the first full recovery.
  await f.kill('recover', 'before-link'); const interrupted = await f.disk();
  assert.equal(interrupted.record.schemaVersion, 1); assert.equal(interrupted.record.receiptId, intent.record.receiptId);
  assert.equal(interrupted.record.expiresAtMs, intent.record.expiresAtMs); assert.equal(interrupted.final, null);
  await f.twice(); const final = await f.disk();
  assert.equal(final.record.schemaVersion, 2); assert.equal(final.record.leaseEpoch, null); assert.equal(final.record.createdAtMs, null);
  assert.equal(final.record.lastProgressAtMs, null); assert.equal(final.record.receiptId, intent.record.receiptId);
});
