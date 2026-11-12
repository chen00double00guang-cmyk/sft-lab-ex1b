import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import { join } from 'node:path';
import { after, before, test, type TestContext } from 'node:test';
import { build } from 'esbuild';
import type { DownloadBinding, DownloadSelection, LocalDownloadSnapshot } from '../packages/storage/src/client-files.js';

const oldOffset = 131079, tailBytes = 4096, targetOffset = 65539, size = 196719;
const digest = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
let suite: string, executable: string;
before(async () => {
  suite = await fs.mkdtemp(join(await fs.realpath(os.tmpdir()), 'sft-local-resume-crash-'));
  executable = join(suite, 'crash-local-resume.mjs');
  await build({ entryPoints: ['tests/helpers/crash-local-resume.ts'], outfile: executable,
    bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
});
after(async () => { if (suite) await fs.rm(suite, { recursive: true, force: true }); });

interface Boundary { kind: 'boundary'; boundary: string; pid: number }
interface Result {
  kind: 'result'; ok: boolean; pid: number; error?: string; snapshot?: LocalDownloadSnapshot;
  gate?: { write: string; publish: string; unchanged: boolean };
  receipt?: { receiptId: string; size: string; sha256: string };
}
type Message = Boundary | Result;
interface Configuration {
  selection: DownloadSelection; binding: DownloadBinding; sourcePath: string; createdAtMs: number; expiresAtMs: number;
  oldOffset: number; tailBytes: number; targetOffset: number; oldEpoch: string; newEpoch: string; resumeOperationId: string;
}
function start(config: string, mode: string, point: string, deadline: number, clockOffset: number) {
  const child = spawn(process.execPath, [executable, config, mode, point, String(clockOffset)], { stdio: ['ignore', 'pipe', 'pipe', 'ipc'] });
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
  // Keep the existing 30-second case cap, reserving five seconds for observed
  // process exit even if a failed body has exhausted its own deadline.
  const deadline = performance.now() + 24000;
  const directory = await fs.mkdtemp(join(suite, 'case-')), parent = join(directory, 'saved');
  await fs.mkdir(parent, { mode: 0o700 });
  const content = Buffer.alloc(size); for (let i = 0; i < content.length; i++) content[i] = (i * 31 + Math.floor(i / 257)) & 0xff;
  const sourcePath = join(directory, 'source.bin'); await fs.writeFile(sourcePath, content, { mode: 0o600 });
  const stat = await fs.lstat(parent, { bigint: true }), createdAtMs = Date.now();
  const selection: DownloadSelection = { destinationPath: join(parent, '已恢复文件.bin'), parentIdentity: { dev: String(stat.dev), ino: String(stat.ino) } };
  const binding: DownloadBinding = { profileId: randomUUID(), serverIdentity: 'a'.repeat(64), userId: randomUUID(),
    transferId: randomUUID(), clientOperationId: randomUUID(), objectId: randomUUID(), version: '1', size, sha256: digest(content) };
  const config: Configuration = { selection, binding, sourcePath, createdAtMs, expiresAtMs: createdAtMs + 86400000,
    oldOffset, tailBytes, targetOffset, oldEpoch: '7', newEpoch: '9', resumeOperationId: randomUUID() };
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
  function child(mode: string, point = 'none', clockOffset = 1000) {
    const process = start(configPath, mode, point, deadline, clockOffset); children.push(process); return process;
  }
  async function run(mode: string, clockOffset = 1000): Promise<Result> {
    const process = child(mode, 'none', clockOffset), result = await process.message('result');
    assert.equal(result.pid, process.child.pid); assert.equal(result.ok, true, `${result.error ?? ''}; ${process.output()}`);
    assert.deepEqual(await process.exit(), { code: 0, signal: null }); return result;
  }
  async function kill(mode: string, point: string) {
    const process = child(mode, point), boundary = await process.message('boundary');
    assert.equal(boundary.boundary, point); assert.equal(boundary.pid, process.child.pid);
    assert(process.child.kill('SIGKILL')); assert.deepEqual(await process.exit(), { code: null, signal: 'SIGKILL' });
  }
  async function disk() {
    const text = await fs.readFile(statePath, 'utf8'), record = JSON.parse(text) as LocalDownloadSnapshot;
    const part = await fs.lstat(partPath, { bigint: true });
    assert.equal(part.nlink, 1n); assert.equal(part.mode & 0o777n, 0o600n);
    assert.equal(record.createdAtMs, config.createdAtMs); assert(record.expiresAtMs <= config.expiresAtMs + 1000);
    const bytes = await fs.readFile(partPath);
    assert.equal(digest(bytes.subarray(0, record.durableOffset)), record.durablePrefixSha256);
    return { text, record, length: Number(part.size), inode: part.ino, bytes };
  }
  async function twice(expected: { epoch: string; durable: number; length: number; state?: string }) {
    // Only inspect time fields before replay: RESETTING may already have a
    // truncated part, so its old durable prefix is deliberately not checked.
    const original = JSON.parse(await fs.readFile(statePath, 'utf8')) as LocalDownloadSnapshot;
    const first = await run('reopen', 2000); assert(first.snapshot); assert(first.gate?.unchanged);
    assert.equal(first.snapshot.leaseEpoch, expected.epoch); assert.equal(first.snapshot.durableOffset, expected.durable);
    assert.equal(first.snapshot.createdAtMs, original.createdAtMs); assert.equal(first.snapshot.lastProgressAtMs, original.lastProgressAtMs);
    assert.equal(first.snapshot.expiresAtMs, original.expiresAtMs); assert.equal(first.snapshot.resetIntent, null);
    assert.equal(first.snapshot.durablePrefixSha256, digest(content.subarray(0, expected.durable)));
    if (expected.epoch === config.newEpoch) assert.equal(first.snapshot.receivedBytes, expected.durable);
    if (expected.state) assert.equal(first.snapshot.state, expected.state);
    const before = await disk(); assert.equal(before.length, expected.length);
    for (const key of ['state', 'durableOffset', 'durablePrefixSha256', 'leaseEpoch', 'createdAtMs', 'lastProgressAtMs', 'expiresAtMs', 'resetIntent'] as const) {
      assert.deepEqual(first.snapshot[key], before.record[key]);
    }
    const second = await run('reopen', 3000); assert.deepEqual(second.snapshot, first.snapshot); assert(second.gate?.unchanged);
    const after = await disk(); assert.equal(after.text, before.text); assert.equal(after.inode, before.inode); assert.deepEqual(after.bytes, before.bytes);
    return first.snapshot;
  }
  async function finish() {
    const before = await disk(), result = await run('finish', 4000); assert(result.snapshot); assert(result.receipt);
    assert.equal(result.snapshot.state, 'LOCAL_COMMITTED'); assert(BigInt(result.snapshot.leaseEpoch!) > BigInt(config.newEpoch));
    const bytes = await fs.readFile(selection.destinationPath), final = await fs.lstat(selection.destinationPath, { bigint: true });
    assert.equal(bytes.length, content.length); assert.equal(digest(bytes), digest(content)); assert.deepEqual(bytes, content);
    assert.equal(result.receipt.sha256, digest(bytes)); assert.equal(result.receipt.size, String(size));
    assert.equal(final.ino, before.inode); assert.equal(final.nlink, 2n);
  }
  return { config, directory, workspace, statePath, partPath, content, run, kill, disk, twice, finish };
}

for (const point of ['suspend-data-synced', 'suspend-renamed', 'suspend-synced']) {
  test(`local SIGKILL at ${point} preserves only a proven pause checkpoint and keeps recovery closed`, { timeout: 30000 }, async t => {
    const f = await setup(t); await f.kill('suspend', point);
    const durable = point === 'suspend-data-synced' ? oldOffset : oldOffset + tailBytes;
    await f.twice({ epoch: f.config.oldEpoch, durable, length: oldOffset + tailBytes,
      ...(point === 'suspend-data-synced' ? {} : { state: 'SUSPENDED' }) });
    await f.finish();
  });
}

for (const point of ['intent-before-rename', 'intent-renamed', 'intent-synced', 'part-truncated', 'part-synced', 'reset-renamed', 'reset-synced']) {
  test(`local SIGKILL at ${point} reopens twice without guessing a lease or mixing reset checkpoints`, { timeout: 30000 }, async t => {
    const f = await setup(t); await f.run('seed'); await f.kill('reset', point);
    if (point === 'intent-before-rename') {
      const temporary = (await fs.readdir(f.workspace)).filter(name => name.startsWith('.state-'));
      assert.equal(temporary.length, 1);
      await f.twice({ epoch: f.config.oldEpoch, durable: oldOffset, length: oldOffset + tailBytes });
      assert.deepEqual((await fs.readdir(f.workspace)).filter(name => name.startsWith('.state-')), temporary);
    } else {
      await f.twice({ epoch: f.config.newEpoch, durable: targetOffset, length: targetOffset,
        ...(['reset-renamed', 'reset-synced'].includes(point) ? {} : { state: 'SUSPENDED' }) });
      const rejected = await f.run('same-lease'); assert(rejected.error); assert(rejected.gate?.unchanged);
      assert.equal((await f.disk()).record.leaseEpoch, f.config.newEpoch);
    }
    await f.finish();
  });
}

for (const point of ['part-truncated', 'reset-renamed']) {
  test(`a second SIGKILL during reset replay at ${point} converges in two more independent processes`, { timeout: 30000 }, async t => {
    const f = await setup(t); await f.run('seed'); await f.kill('reset', 'intent-synced');
    await f.kill('reopen', point);
    await f.twice({ epoch: f.config.newEpoch, durable: targetOffset, length: targetOffset, state: 'SUSPENDED' });
    await f.finish();
  });
}

test('a durable new epoch followed by a failed reset return requires closing and a strictly newer lease', { timeout: 30000 }, async t => {
  const f = await setup(t); await f.run('seed');
  const failure = await f.run('failed-reset'); assert.equal(failure.error, 'LOCAL_IO'); assert(failure.gate?.unchanged);
  assert.equal((await f.disk()).record.leaseEpoch, f.config.newEpoch);
  await f.twice({ epoch: f.config.newEpoch, durable: targetOffset, length: targetOffset });
  const rejected = await f.run('same-lease'); assert(rejected.error); assert(rejected.gate?.unchanged);
  await f.finish();
});
