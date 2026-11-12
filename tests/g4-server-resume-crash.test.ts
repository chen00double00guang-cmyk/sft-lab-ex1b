import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { after, before, test, type TestContext } from 'node:test';
import Database from 'better-sqlite3';
import { build } from 'esbuild';
import type { TaskActor, TaskRecoveryRecord, TaskResetCommitResult, TaskResetIntent, TaskUsage } from '../apps/server/src/db/types.js';
import type { TaskSnapshot } from '../packages/protocol/src/transfer-messages.js';
import { createTlsFixture, type TlsFixture } from './helpers/tls-fixture.js';

let tls: TlsFixture, executable: string;
const digest = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
before(async () => {
  tls = await createTlsFixture(); executable = join(tls.directory, 'crash-server-resume.mjs');
  await build({ entryPoints: { 'crash-server-resume': 'tests/helpers/crash-server-resume.ts', database: 'apps/server/src/db/worker.ts',
    hash: 'packages/storage/src/hash-worker.ts' }, outdir: tls.directory, outExtension: { '.js': '.mjs' },
    bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
});
after(async () => { await tls?.cleanup(); });
interface Seed { actor: TaskActor; task: TaskSnapshot; intent: TaskResetIntent; path: string; usage: TaskUsage;
  identity: { dev: string; ino: string; size: string; mtimeNs: string; ctimeNs: string; nlink: string } }
interface Boundary { kind: 'boundary'; boundary: string; pid: number; ready: boolean; stats: unknown }
interface Result { kind: 'result'; ok: boolean; pid: number; error?: string; task?: TaskSnapshot; record?: TaskRecoveryRecord; usage?: TaskUsage; stats?: unknown; port?: number; resetCommits?: number; readonlyObjectOpens?: number }
type Message = Boundary | Result;
function start(config: string, mode: string, point: string, deadline: number) {
  const child = spawn(process.execPath, [executable, config, mode, point], { stdio: ['ignore', 'pipe', 'pipe', 'ipc'] });
  let output = '', outputBytes = 0, ended = false, failure: Error | undefined;
  const messages: Message[] = [], waiters = new Set<() => void>();
  const wake = () => { for (const waiter of [...waiters]) waiter(); };
  const stop = (error: Error) => { failure ??= error; child.kill('SIGKILL'); wake(); };
  for (const stream of [child.stdout!, child.stderr!]) stream.on('data', (bytes: Buffer) => {
    outputBytes += bytes.length;
    if (outputBytes > 64 * 1024) { stop(new Error('Child exceeded diagnostic budget')); return; }
    output += bytes.toString('utf8');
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
  function message<K extends Message['kind']>(kind: K): Promise<Extract<Message, { kind: K }>> {
    return new Promise((resolve, reject) => {
      const cleanup = () => { clearTimeout(timer); waiters.delete(inspect); };
      const finish = (error: Error) => { cleanup(); reject(error); };
      const inspect = () => {
        const result = messages.find(item => item.kind === kind);
        if (failure) finish(failure);
        else if (result) { cleanup(); resolve(result as Extract<Message, { kind: K }>); }
        else if (ended) finish(new Error(`Child exited before ${kind}; output=${output}; messages=${JSON.stringify(messages)}`));
      };
      const timer = setTimeout(() => {
        const error = new Error(`Child did not reach ${kind}; output=${output}; messages=${JSON.stringify(messages)}`);
        stop(error); finish(error);
      }, Math.max(1, Math.min(12000, deadline - performance.now())));
      waiters.add(inspect); inspect();
    });
  }
  async function exit(cleanup = false) {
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

async function setup(t: TestContext, direction: 'upload' | 'download') {
  const deadline = performance.now() + 24000, directory = await fs.mkdtemp(join(tls.directory, 'resume-crash-'));
  const dataDir = join(directory, 'data'), seedPath = join(directory, 'seed.json'), sourcePath = join(directory, 'source.bin');
  const content = Buffer.alloc(196719); for (let i = 0; i < content.length; i++) content[i] = (i * 31 + Math.floor(i / 257)) & 0xff;
  await fs.writeFile(sourcePath, content, { mode: 0o600 });
  const configPath = join(directory, 'config.json');
  await fs.writeFile(configPath, JSON.stringify({ dataDir, seedPath, sourcePath, direction, certPath: join(tls.directory, 'server.pem'), keyPath: join(tls.directory, 'server.key'),
    databaseWorker: join(tls.directory, 'database.mjs'), hashWorker: join(tls.directory, 'hash.mjs') }), { mode: 0o600 });
  const children: ReturnType<typeof start>[] = [];
  t.after(async () => {
    for (const process of children) {
      if (process.child.exitCode === null && process.child.signalCode === null) process.child.kill('SIGKILL');
      await process.exit(true);
    }
    await fs.rm(directory, { recursive: true, force: true });
  });
  function child(mode: string, point = 'none') { const process = start(configPath, mode, point, deadline); children.push(process); return process; }
  async function kill(mode: string, point: string) {
    const process = child(mode, point), boundary = await process.message('boundary');
    assert.equal(boundary.boundary, point); assert.equal(boundary.pid, process.child.pid);
    assert.equal(boundary.ready, false); assert.equal(boundary.stats, null);
    assert(process.child.kill('SIGKILL')); assert.deepEqual(await process.exit(), { code: null, signal: 'SIGKILL' });
    const original = await seed(), db = new Database(join(dataDir, 'metadata/metadata.db'), { readonly: true });
    try {
      const row = db.prepare('SELECT state,lease_epoch,durable_offset,connection_id FROM transfers WHERE id=?').get(original.task.transferId) as {
        state: string; lease_epoch: number; durable_offset: number; connection_id: string | null };
      const committed = point === 'after-reset-commit';
      assert.equal(row.state, committed ? 'INTERRUPTED' : 'PREPARING');
      assert.equal(row.lease_epoch, Number(committed ? original.intent.newLeaseEpoch : original.intent.oldLeaseEpoch));
      assert.equal(row.durable_offset, Number(committed ? original.intent.targetOffset : original.intent.oldDurableOffset));
      assert.equal(row.connection_id, committed ? null : original.intent.connectionId);
      assert.equal((db.prepare('SELECT count(*) AS n FROM transfer_reset_intents WHERE transfer_id=?').get(original.task.transferId) as { n: number }).n, committed ? 0 : 1);
      const operation = db.prepare('SELECT result_json FROM transfer_resume_operations WHERE transfer_id=?').get(original.task.transferId) as { result_json: string | null };
      if (committed) assert.equal((JSON.parse(operation.result_json!) as TaskResetCommitResult).lease, null);
      else assert.equal(operation.result_json, null);
    } finally { db.close(); }
    const bytes = await fs.readFile(original.path);
    const length = direction === 'download' ? content.length : point === 'intent-persisted' ? 65539 + 4096 : 65539;
    assert.equal(bytes.length, length); assert.deepEqual(bytes, content.subarray(0, length));
  }
  async function run(mode: string) {
    const process = child(mode), result = await process.message('result');
    assert.equal(result.pid, process.child.pid); assert.equal(result.ok, true, `${result.error ?? ''}; ${process.output()}`);
    assert.deepEqual(await process.exit(), { code: 0, signal: null }); return result;
  }
  const seed = async (): Promise<Seed> => JSON.parse(await fs.readFile(seedPath, 'utf8')) as Seed;
  async function twice() {
    const original = await seed(), before = await fs.lstat(original.path, { bigint: true });
    const first = await run('recover'); assert(first.task); assert(first.record); assert(first.port! > 0);
    assert.equal(first.task.state, 'INTERRUPTED'); assert.equal(first.record.connectionId, null); assert.equal(first.record.resetIntent, null);
    assert.equal(first.task.leaseEpoch, original.intent.newLeaseEpoch); assert.equal(first.task.durableOffset, original.intent.targetOffset);
    assert.equal(first.task.durablePrefixSha256, original.intent.targetPrefixSha256);
    for (const key of ['transferId', 'clientOperationId', 'direction', 'name', 'size', 'sha256', 'createdAtMs', 'expiresAtMs'] as const) assert.equal(first.task[key], original.task[key]);
    assert.equal(first.task.error, null); assert.equal(first.record.cleanupPending, false); assert.deepEqual(first.usage, original.usage);
    assert.deepEqual(first.stats, { activeTasks: 0, reservedBytes: 0, connections: 0, users: 0, uploads: 0, downloads: 0, pending: 0 });
    if (first.task.direction === 'upload') assert.equal(first.task.reservation, 'HELD');
    else { assert.deepEqual(first.task.file, original.task.file); assert(first.readonlyObjectOpens! > 0); }
    const saved = await fs.readFile(original.path), after = await fs.lstat(original.path, { bigint: true });
    assert.equal(saved.length, direction === 'upload' ? Number(original.intent.targetOffset) : content.length); assert.deepEqual(saved, content.subarray(0, saved.length));
    assert.equal(digest(saved.subarray(0, Number(original.intent.targetOffset))), first.task.durablePrefixSha256);
    assert.equal(after.ino, before.ino); assert.equal(after.dev, before.dev); assert.equal(after.nlink, 1n);
    assert.equal(String(after.ino), original.identity.ino); assert.equal(String(after.dev), original.identity.dev);
    if (direction === 'download') {
      assert.equal(digest(saved), first.task.sha256); assert.equal(String(after.mtimeNs), original.identity.mtimeNs);
      assert.equal(String(after.ctimeNs), original.identity.ctimeNs); assert.equal(String(after.size), original.identity.size);
    }
    const db = new Database(join(dataDir, 'metadata/metadata.db'), { readonly: true });
    let stored: unknown;
    try {
      const operations = db.prepare('SELECT result_json FROM transfer_resume_operations WHERE transfer_id=?').all(original.task.transferId) as { result_json: string }[];
      assert.equal(operations.length, 1); const result = JSON.parse(operations[0]!.result_json) as TaskResetCommitResult;
      assert.equal(result.lease, null); assert.deepEqual(result.task, first.task);
      assert.equal((db.prepare("SELECT count(*) AS count FROM audit_events WHERE event='TASK_RESET_COMMITTED'").get() as { count: number }).count, 1);
      assert.equal((db.prepare('SELECT count(*) AS n FROM name_reservations WHERE transfer_id=?').get(original.task.transferId) as { n: number }).n, direction === 'upload' ? 1 : 0);
      stored = db.prepare('SELECT * FROM transfers WHERE id=?').get(original.task.transferId);
    } finally { db.close(); }
    const second = await run('recover'); assert.notEqual(second.pid, first.pid);
    assert.deepEqual(second.task, first.task); assert.deepEqual(second.record, first.record); assert.deepEqual(second.usage, first.usage); assert.deepEqual(second.stats, first.stats);
    assert.equal(second.resetCommits, 0);
    if (direction === 'download') assert(second.readonlyObjectOpens! > 0);
    assert.deepEqual(await fs.readFile(original.path), saved);
    const stable = await fs.lstat(original.path, { bigint: true }); assert.equal(stable.ino, after.ino); assert.equal(stable.mtimeNs, after.mtimeNs);
    const check = new Database(join(dataDir, 'metadata/metadata.db'), { readonly: true });
    try { assert.deepEqual(check.prepare('SELECT * FROM transfers WHERE id=?').get(original.task.transferId), stored); }
    finally { check.close(); }
  }
  return { kill, run, twice, seed };
}

for (const direction of ['upload', 'download'] as const) {
  const points = direction === 'upload' ? ['intent-persisted', 'part-truncated', 'part-synced', 'before-reset-commit', 'after-reset-commit']
    : ['before-reset-commit', 'after-reset-commit'];
  for (const point of points) test(`server ${direction} SIGKILL at ${point} converges in two independent startup recoveries without a network lease`, { timeout: 30000 }, async t => {
    const f = await setup(t, direction);
    if (point === 'intent-persisted') await f.kill('seed', point);
    else { await f.run('seed'); await f.kill('recover', point); }
    await f.twice();
  });
}
