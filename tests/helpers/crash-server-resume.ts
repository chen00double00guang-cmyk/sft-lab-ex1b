/** Test-only process: real startup recovery held at persistence boundaries for an external SIGKILL. */
import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { DatabaseClient } from '../../apps/server/src/db/client.js';
import type { DbCommand, DbCommands, TaskActor, TaskLeaseActor, TaskResetIntent, TaskUsage } from '../../apps/server/src/db/types.js';
import { SftServer } from '../../apps/server/src/server.js';
import type { TaskSnapshot } from '../../packages/protocol/src/transfer-messages.js';
import { ServerFiles, writeAll } from '../../packages/storage/src/server-files.js';

interface Configuration { dataDir: string; sourcePath: string; seedPath: string; certPath: string; keyPath: string; databaseWorker: string; hashWorker: string; direction: 'upload' | 'download' }
interface Seed { actor: TaskActor; task: TaskSnapshot; intent: TaskResetIntent; path: string; usage: TaskUsage;
  identity: { dev: string; ino: string; size: string; mtimeNs: string; ctimeNs: string; nlink: string } }
const mode = process.argv[3], point = process.argv[4] ?? 'none';
if (!process.send || !['seed', 'recover'].includes(mode!) || !['none', 'intent-persisted', 'part-truncated', 'part-synced', 'before-reset-commit', 'after-reset-commit'].includes(point)) throw new Error('Explicit IPC test mode and boundary required');
const config = JSON.parse(await fs.readFile(process.argv[2]!, 'utf8')) as Configuration;
const send = (message: unknown): Promise<void> => new Promise((resolve, reject) => {
  process.send!(message, error => { if (error) reject(error); else resolve(); });
});
process.on('message', () => undefined);
async function boundary(name: string): Promise<void> {
  if (name !== point) return;
  await send({ kind: 'boundary', boundary: name, pid: process.pid, ready: server?.stats().ready ?? false, stats: server?.stats().transfers ?? null });
  await new Promise<void>(() => undefined);
}
const digest = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
const database = new DatabaseClient(join(config.dataDir, 'metadata/metadata.db'), { workerUrl: pathToFileURL(config.databaseWorker) });
let server: SftServer | undefined;
try {
  let result: Record<string, unknown>;
  if (mode === 'seed') {
    const content = await fs.readFile(config.sourcePath), target = 65539, tail = 4096;
    const user = await database.call('users.create', { username: 'crash-resume-owner',
      credential: { algorithm: 'scrypt-v1', salt: randomBytes(16), hash: randomBytes(32) } });
    const root = await database.call('directories.create', { parentId: null, name: '进程恢复验证' });
    await database.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: root.dirId,
      actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
    const actor: TaskActor = { userId: user.userId, expectedAuthVersion: user.authVersion, connectionId: randomUUID() };
    const files = await ServerFiles.open(config.dataDir);
    const complete = config.direction === 'download';
    const upload = await database.call('tasks.beginUpload', { ...actor, clientOperationId: randomUUID(), dirId: root.dirId,
      name: '保留原断点.bin', size: String(content.length), sha256: digest(content), resumable: !complete });
    const uploadId = upload.task.transferId, file = await files.createStaging(uploadId);
    try { await writeAll(file, complete ? content : content.subarray(0, target + tail), 0); await file.sync(); }
    finally { await file.close(); }
    let transferId = uploadId, path = join(config.dataDir, 'staging', `${uploadId}.part`);
    if (complete) {
      const ready = await database.call('tasks.ready', { ...actor, transferId: uploadId });
      const sourceLease: TaskLeaseActor = { ...actor, transferId: uploadId, leaseEpoch: ready.lease.leaseEpoch };
      await database.call('tasks.start', sourceLease);
      await database.call('tasks.checkpoint', { ...sourceLease, durableOffset: String(content.length), durablePrefixSha256: digest(content) });
      await database.call('tasks.verifying', sourceLease);
      const evidence = { verifiedSize: String(content.length), verifiedSha256: digest(content) };
      const intent = await database.call('tasks.committing', { ...sourceLease, ...evidence });
      await files.publish(uploadId, intent.intent.objectId);
      const published = await database.call('tasks.commitUpload', { ...sourceLease, ...evidence, objectId: intent.intent.objectId });
      assert(published.direction === 'upload' && published.file);
      await files.removeStaging(uploadId); await database.call('tasks.cleanupComplete', { transferId: uploadId });
      path = join(config.dataDir, 'objects', published.file.objectId.slice(0, 2), published.file.objectId);
      transferId = (await database.call('tasks.beginDownload', { ...actor, clientOperationId: randomUUID(), fileId: published.file.fileId, resumable: true })).task.transferId;
    }
    const ready = await database.call('tasks.ready', { ...actor, transferId });
    const lease: TaskLeaseActor = { ...actor, transferId, leaseEpoch: ready.lease.leaseEpoch };
    await database.call('tasks.start', lease);
    const offset = complete ? 131079 : target;
    await database.call('tasks.checkpoint', { ...lease, durableOffset: String(offset), durablePrefixSha256: digest(content.subarray(0, offset)) });
    const task = await database.call('tasks.suspend', { ...lease, state: 'INTERRUPTED' }), connectionId = randomUUID();
    const common = { resumeOperationId: randomUUID(), expectedLeaseEpoch: task.leaseEpoch,
      clientOperationId: task.clientOperationId, size: task.size, sha256: task.sha256 };
    const prepared = await database.call('tasks.resumePrepare', { ...actor, transferId, connectionId,
      request: task.direction === 'upload' ? { ...common, direction: 'upload' } : { ...common, direction: 'download',
        objectId: task.file.objectId, version: task.file.version, durableOffset: String(target), durablePrefixSha256: digest(content.subarray(0, target)) },
      targetOffset: String(target), targetPrefixSha256: digest(content.subarray(0, target)), verifiedSize: task.size, verifiedSha256: task.sha256 });
    assert(prepared.intent);
    const stat = await fs.lstat(path, { bigint: true });
    const seed: Seed = { actor, task: prepared.task, intent: prepared.intent, path,
      usage: await database.call('tasks.usage', { userId: actor.userId }), identity: { dev: String(stat.dev), ino: String(stat.ino), size: String(stat.size),
        mtimeNs: String(stat.mtimeNs), ctimeNs: String(stat.ctimeNs), nlink: String(stat.nlink) } };
    await fs.writeFile(config.seedPath, JSON.stringify(seed), { mode: 0o600 });
    await boundary('intent-persisted'); result = { task: prepared.task };
  } else {
    const seed = JSON.parse(await fs.readFile(config.seedPath, 'utf8')) as Seed;
    const call = database.call.bind(database); let resetCommits = 0, readonlyObjectOpens = 0, truncated = false;
    database.call = async function<K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> {
      assert(!['tasks.beginUpload', 'tasks.beginDownload', 'tasks.ready', 'tasks.start'].includes(command), 'Startup must not install a network transfer');
      const relevant = command === 'tasks.resetCommit' && (input as { transferId?: string }).transferId === seed.task.transferId;
      if (relevant) await boundary('before-reset-commit');
      const value = await call(command, input);
      if (relevant) { resetCommits++; await boundary('after-reset-commit'); }
      return value;
    };
    const open = fs.open;
    fs.open = async (...args: Parameters<typeof fs.open>) => {
      if (String(args[0]) === seed.path && seed.task.direction === 'download') {
        assert.equal(typeof args[1], 'number'); assert.equal((Number(args[1]) & (constants.O_WRONLY | constants.O_RDWR)), 0);
        readonlyObjectOpens++;
      }
      const owned = await open(...args);
      if (String(args[0]) === seed.path) {
        const truncate = owned.truncate.bind(owned), sync = owned.sync.bind(owned);
        owned.truncate = async length => {
          assert.equal(seed.task.direction, 'upload', 'Fixed download object cannot be truncated');
          await truncate(length); truncated = true; await boundary('part-truncated');
        };
        owned.sync = async () => { await sync(); if (truncated) await boundary('part-synced'); };
      }
      return owned;
    };
    const identity = { cert: await fs.readFile(config.certPath), key: await fs.readFile(config.keyPath) };
    server = new SftServer({ database, dataDir: config.dataDir, identity, hashWorkerUrl: pathToFileURL(config.hashWorker), port: 0 });
    const address = await server.start(); assert(address.port > 0); assert.equal(server.stats().ready, true);
    const task = await database.call('tasks.get', { userId: seed.actor.userId, expectedAuthVersion: seed.actor.expectedAuthVersion, transferId: seed.task.transferId });
    const record = (await database.call('tasks.recovery', { limit: 20 })).tasks.find(item => item.task.transferId === task.transferId);
    result = { task, record, usage: await database.call('tasks.usage', { userId: seed.actor.userId }), stats: server.stats().transfers,
      port: address.port, resetCommits, readonlyObjectOpens };
    await server.stop(); server = undefined; identity.key.fill(0);
  }
  await database.close(); await send({ kind: 'result', ok: true, pid: process.pid, ...result });
} catch (error) {
  await server?.stop().catch(() => undefined); await database.close().catch(() => undefined);
  await send({ kind: 'result', ok: false, pid: process.pid, error: error instanceof Error ? error.message : 'Test child failed' });
  process.exitCode = 1;
} finally { process.disconnect(); }
