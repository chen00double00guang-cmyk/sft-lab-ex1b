import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import Sqlite from 'better-sqlite3';
import { adminSocketPath } from '../apps/server/src/admin/location.js';
import { MessageType, validateG2Response, type JsonObject } from '../packages/protocol/src/index.js';
import { createBandwidthFixture } from '../tests/helpers/bandwidth-fixture.js';

const f = await createBandwidthFixture({ bytes: 1048699, rates: [65536], retain: true }); await f.stopLocalService();
const configPath = join(f.directory, 'acl-server.json'), socketPath = await adminSocketPath(f.serverConfig);
await fs.writeFile(configPath, JSON.stringify(f.serverConfig), { mode: 0o600 });
async function until(probe: () => boolean | Promise<boolean>, limit = 15000) {
  const end = performance.now() + limit; while (!await probe()) { assert(performance.now() < end, 'production ACL deadline exceeded'); await delay(10); }
}
interface Service { child: ReturnType<typeof spawn>; ready(maintenance?: boolean): Promise<void>; stop(): Promise<void> }
const processes: Service[] = [];
function launch(label: string): Service {
  const child = spawn(process.execPath, ['dist/server/main.js', '--config', configPath], { stdio: ['ignore', 'pipe', 'pipe'] });
  let logs = '', exited = false;
  for (const stream of [child.stdout!, child.stderr!]) stream.on('data', bytes => { logs = (logs + bytes).slice(-1024 * 1024); });
  const done = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolveExit, reject) => {
    child.once('error', reject); child.once('exit', (code, signal) => { exited = true; resolveExit({ code, signal }); });
  });
  const service = { child, ready: async (maintenance = false) => {
    await until(() => exited || logs.includes(maintenance ? 'SERVER_MAINTENANCE' : 'SERVER_LISTENING'));
    assert(!exited); assert(logs.includes('ADMIN_READY'));
    if (maintenance) { assert(!logs.includes('SERVER_READY')); assert(!logs.includes('SERVER_LISTENING')); }
  }, stop: async () => {
    if (!exited) child.kill('SIGTERM'); await until(() => exited, 23000).catch(() => { child.kill('SIGKILL'); });
    const status = await done; await fs.writeFile(join(f.directory, `${label}.log`), logs, { mode: 0o600 });
    assert.deepEqual(status, { code: 0, signal: null });
  } };
  processes.push(service); return service;
}
let cliRuns = 0;
async function cli(command: string, input?: JsonObject, expected = 0): Promise<JsonObject> {
  const path = join(f.directory, `acl-input-${randomUUID()}.json`), args = ['dist/tools/admin.js', '--config', configPath, command];
  if (input) { await fs.writeFile(path, JSON.stringify(input), { mode: 0o600 }); args.push('--input-file', path); }
  try {
    return await new Promise<JsonObject>((resolveResult, reject) => {
      const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] }); let output = '', errors = '';
      child.stdout!.on('data', bytes => { output += bytes; }); child.stderr!.on('data', bytes => { errors += bytes; }); child.once('error', reject);
      child.once('exit', code => { try { assert.equal(code, expected); cliRuns++; resolveResult(JSON.parse(code === 0 ? output : errors)); } catch (error) { reject(error); } });
    });
  } finally { if (input) await fs.unlink(path); }
}
const userId = f.users[0]!.userId, startedAt = new Date().toISOString();
function stored(ids: string[]) {
  const sqlite = new Sqlite(join(f.dataDir, 'metadata/metadata.db'), { readonly: true });
  try { return (sqlite.prepare('SELECT id,state,durable_offset AS durableOffset FROM transfers ORDER BY id').all() as
    { id: string; state: string; durableOffset: number }[]).filter(row => ids.includes(row.id)); }
  finally { sqlite.close(); }
}
try {
  const normal = launch('acl-normal'); await normal.ready();
  const directory = (await cli('directories.create', { parentId: null, name: '正式ACL目录' })).directory as { dirId: string };
  const allow = (id: string) => ({ userId, resourceKind: 'directory', resourceId: id, actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true });
  const current = (await cli('users.get', { userId })).user as { aclVersion: number };
  const rules = [allow(f.root.dirId), allow(directory.dirId)]; await cli('acl.replace', { userId, rules, expectedAclVersion: current.aclVersion });
  const client = await f.connect(), uploads = [await f.upload(client), await f.upload(client)], downloads = [f.download(client), f.download(client)];
  const handles = [...uploads, ...downloads.map(value => value.handle)]; for (const handle of handles) void handle.done.catch(() => {});
  await until(() => handles.every(handle => handle.snapshot().durableOffset > 0));
  const allIds = handles.map(handle => handle.snapshot().transferId!); await until(() => stored(allIds).length === 4 && stored(allIds).every(row => row.durableOffset > 0));
  const deny = { userId, resourceKind: 'file', resourceId: f.seed.file!.fileId, actions: ['READ'], effect: 'DENY', inherit: false };
  await cli('acl.replace', { userId, rules: [...rules, deny] });
  await Promise.allSettled(downloads.map(value => value.handle.done)); const ids = downloads.map(value => value.handle.snapshot().transferId!);
  const affected = stored(ids); assert.equal(affected.length, 2); assert(affected.every(row => row.state === 'FAILED' && row.durableOffset > 0));
  const before = downloads.map(value => value.handle.snapshot().receivedBytes); await delay(100);
  assert.deepEqual(downloads.map(value => value.handle.snapshot().receivedBytes), before);
  assert.equal(client.session.snapshot().state, 'authenticated'); assert(uploads.every(handle => handle.snapshot().phase === 'TRANSFERRING'));
  assert((await client.session.listDirectory({ dirId: directory.dirId })).actions.includes('WRITE'));
  for (const handle of uploads) await handle.cancel();
  assert.equal((await cli('security.status')).sequence, 4); assert.equal((await cli('health')).healthy, true);
  client.session.disconnect(); await normal.stop();
  const restart = launch('acl-restart'); await restart.ready(); assert.equal((await cli('security.status')).sequence, 4);
  const again = await f.connect(), channel = again.session.acquireTransferChannel();
  const denied = validateG2Response(await channel.request(MessageType.DOWNLOAD_BEGIN, { clientOperationId: randomUUID(), fileId: f.seed.file!.fileId }), 'server');
  assert.equal(denied.type, MessageType.ERROR); if (denied.type === MessageType.ERROR) assert.equal(denied.metadata.code, 'RESOURCE_NOT_FOUND');
  const sqlite = new Sqlite(join(f.dataDir, 'metadata/metadata.db'));
  try {
    sqlite.exec("CREATE TRIGGER production_acl_audit_failure BEFORE INSERT ON audit_events WHEN NEW.event='ACL_REPLACED' BEGIN SELECT RAISE(ABORT,'controlled ACL audit failure'); END;");
    assert.equal((await cli('acl.replace', { userId, rules: [] }, 1)).code, 'ADMIN_MAINTENANCE_REQUIRED');
    assert.equal((sqlite.prepare('SELECT COUNT(*) AS n FROM acl_rules WHERE user_id=?').get(userId) as { n: number }).n, 3);
  } finally { sqlite.close(); }
  assert.equal((await cli('health')).phase, 'MAINTENANCE'); await restart.stop();
  const latched = launch('acl-latched'); await latched.ready(true);
  const pending = await cli('security.status'); assert.equal(pending.sequence, 5); assert.equal(pending.pendingIntents, 1);
  assert.equal((await cli('health')).phase, 'MAINTENANCE'); assert.equal((await cli('acl.replace', { userId, rules }, 1)).code, 'ADMIN_MAINTENANCE_REQUIRED');
  await assert.rejects(f.connect()); await latched.stop();
  for (const value of processes) assert.throws(() => process.kill(value.child.pid!, 0), { code: 'ESRCH' });
  await assert.rejects(fs.lstat(socketPath), { code: 'ENOENT' });
  const evidence = { schemaVersion: 1, stage: 'g5b3c-production', status: 'passed', startedAt, finishedAt: new Date().toISOString(),
    observed: { cliRuns, builtServerRuns: 3, newlyCreatedDirectoryInPolicy: true, realTlsTasks: 4, affectedDownloads: 2, sameUserUploadsPreserved: 2,
      affectedDurableOffsets: affected.map(row => String(row.durableOffset)), dataAfterSuccess: 0, originalSessionPreserved: true,
      completeReceiptSequence: 4, restartEnforcesFileDeny: true, auditFailureRollback: true, durableUnfinishedIntent: 1,
      restartKeepsMaintenance: true, publicListenerNotOpened: true, readHealthAvailable: true, allProcessExitsConfirmed: true, socketRemoved: true },
    scope: 'Actual built ACL CLI/service, four live TLS tasks, same-user isolation, persistent policy and failed-audit restart latch. Retirement, budgets, backup/restore and long runtime remain separate.' };
  await fs.writeFile('.runtime/g5b3c-production-evidence.json', JSON.stringify(evidence, null, 2) + '\n', { mode: 0o600 });
  process.stdout.write(`G5B3C_PRODUCTION_EVIDENCE ${JSON.stringify(evidence)}\n`);
} finally { for (const value of processes) await value.stop(); await f.close(); }
