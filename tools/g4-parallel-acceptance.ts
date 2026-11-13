/** Interactive E02 fixture. Native UI starts every accepted task. Controlled
 * outgoing delays keep tasks observable; they are not E04 rate enforcement. */
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { createReadStream } from 'node:fs';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import electron from 'electron';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { SftServer } from '../apps/server/src/server.js';
import { TransferCoordinator } from '../apps/server/src/transfers/coordinator.js';
import { SessionClient } from '../packages/client/src/session.js';
import { TransferClient } from '../packages/client/src/transfers.js';
import { MessageType, type TaskSnapshot } from '../packages/protocol/src/index.js';
import { createClientTrust, PasswordService } from '../packages/security/src/index.js';
import { SourceFile } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { WireConnection } from '../packages/transport/src/connection.js';
import { createTlsFixture } from '../tests/helpers/tls-fixture.js';

const root = resolve(import.meta.dirname, '..'), tls = await createTlsFixture();
const directory = await fs.mkdtemp(join(root, '.runtime/e02-gui-')), dataDir = join(directory, 'data');
const alias = `/tmp/sft-e02-${directory.slice(-6)}`; await fs.symlink(directory, alias);
const db = new DatabaseClient(join(dataDir, 'metadata/metadata.db'), { workerUrl: pathToFileURL(join(root, 'dist/server/database-worker.js')),
  resources: { maxPayloadBytes: 32771 } });
const passwords = new PasswordService(), password = `Parallel-GUI-${randomUUID()}`;
const user = await db.call('users.create', { username: 'gui-parallel', credential: await passwords.hash(Buffer.from(password)) }); passwords.close();
const target = await db.call('directories.create', { parentId: null, name: '双向并行验收' });
await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: target.dirId,
  actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
async function digest(path: string): Promise<string> {
  const hash = createHash('sha256'); for await (const chunk of createReadStream(path)) hash.update(chunk); return hash.digest('hex');
}
async function content(name: string, size: number, byte: number) {
  const path = join(directory, name), file = await fs.open(path, 'wx', 0o600), chunk = Buffer.alloc(1024 ** 2, byte);
  try { for (let at = 0; at < size; at += chunk.length) await file.write(chunk, 0, Math.min(chunk.length, size - at), at); await file.sync(); }
  finally { await file.close(); chunk.fill(0); }
  const stat = await fs.stat(path, { bigint: true });
  return { name, path, size, sha256: await digest(path), identity: { dev: String(stat.dev), ino: String(stat.ino) } };
}
const sources = [await content('E02-U1.bin', 128 * 1024 ** 2 + 101, 0x51), await content('E02-U2.bin', 96 * 1024 ** 2 + 103, 0x52)];
const seeds = [await content('E02-D1.bin', 32 * 1024 ** 2 + 107, 0x53), await content('E02-D2.bin', 40 * 1024 ** 2 + 109, 0x54)];
const server = new SftServer({ identity: tls, database: db, dataDir, port: 0, enableResume: true,
  hashWorkerUrl: pathToFileURL(join(root, 'dist/server/hash-worker.js')) });
const address = await server.start(), seeder = new SessionClient(undefined, { enableResume: true });
const hashes = new HashPool({ workerUrl: pathToFileURL(join(root, 'dist/desktop/hash-worker.js')) });
await seeder.connect({ ...address, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) });
await seeder.loginPassword('gui-parallel', password);
const seedEngine = new TransferClient(seeder);
for (const source of seeds) await seedEngine.upload(await SourceFile.open(source.path, source.identity), target.dirId, source.name, { hashPool: hashes }).done;
await seedEngine.close(); await seeder.logout(); seeder.disconnect(); await hashes.close();

const observed = new Map<string, { transferId: string; direction: 'upload' | 'download'; bytes: number; frames: number; firstAt: string; lastAt: string }>();
const responses: { type: number; connectionId: string; task: TaskSnapshot }[] = [];
const marks: { name: string; at: string; tasks: TaskSnapshot[]; data: ReturnType<typeof traffic> }[] = [];
const owners = new WeakMap<WireConnection, string>();
const incoming = TransferCoordinator.prototype.event, request = TransferCoordinator.prototype.request,
  event = WireConnection.prototype.event, respond = WireConnection.prototype.respond;
let slow = true;
const uuid = (id: Uint8Array) => { const h = Buffer.from(id).toString('hex'); return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`; };
function count(direction: 'upload' | 'download', id: Uint8Array, bytes: number): void {
  const transferId = uuid(id), at = new Date().toISOString();
  const row = observed.get(transferId) ?? { transferId, direction, bytes: 0, frames: 0, firstAt: at, lastAt: at };
  row.bytes += bytes; row.frames++; row.lastAt = at; observed.set(transferId, row);
}
function traffic() { return structuredClone([...observed.values()]); }
TransferCoordinator.prototype.request = function(peer, frame) { owners.set(peer.wire, peer.connectionId); return request.call(this, peer, frame); };
TransferCoordinator.prototype.event = function(peer, frame) {
  if (frame.header.type === MessageType.DATA) count('upload', frame.header.transferId, frame.payload.byteLength);
  return incoming.call(this, peer, frame);
};
WireConnection.prototype.event = async function(type, metadata, options = {}) {
  if (slow && owners.has(this) && type === MessageType.CHECKPOINT) await delay(1000);
  if (slow && owners.has(this) && type === MessageType.DATA) await delay(100);
  await event.call(this, type, metadata, options);
  if (owners.has(this) && type === MessageType.DATA) count('download', options.transferId!, options.payload!.byteLength);
};
WireConnection.prototype.respond = async function(frame, metadata, options) {
  await respond.call(this, frame, metadata, options);
  if (owners.has(this) && metadata.task) {
    assert(responses.length < 4096); responses.push({ type: options?.type ?? frame.header.type,
      connectionId: owners.get(this)!, task: structuredClone(metadata.task) as unknown as TaskSnapshot });
  }
};
await fs.mkdir(join(directory, 'downloads'), { mode: 0o700 });
await fs.writeFile(join(directory, 'ca.pem'), tls.ca, { mode: 0o600 }); await fs.writeFile(join(directory, 'crl.pem'), tls.validCrl, { mode: 0o600 });
const profileId = randomUUID(), profilePath = join(directory, 'client.json');
await fs.writeFile(profilePath, JSON.stringify({ schemaVersion: 1, id: profileId, displayName: '同用户双向并行验收', host: address.host,
  port: address.port, servername: 'localhost', caFile: './ca.pem', crlFile: './crl.pem' }), { mode: 0o600 });
await fs.writeFile(join(directory, 'credentials.json'), JSON.stringify({ username: 'gui-parallel', password }), { mode: 0o600 });
const applications: { pid: number; exitCode: number | null; signal: string | null; exited: boolean }[] = [];
let child: ChildProcess | null = spawn(electron as unknown as string, [join(root, 'dist/desktop/main.js'), `--user-data-dir=${join(directory, 'desktop')}`], {
  cwd: root, env: { ...process.env }, stdio: ['ignore', 'pipe', 'pipe'] });
const application = { pid: child.pid!, exitCode: null as number | null, signal: null as string | null, exited: false }; applications.push(application);
for (const output of [child.stdout!, child.stderr!]) output.on('data', () => {});
child.once('exit', (code, signal) => { application.exitCode = code; application.signal = signal; application.exited = true; child = null;
  process.stdout.write(`DESKTOP_EXIT ${JSON.stringify(application)}\n`); });
const guiTask = (task: TaskSnapshot) => task.direction === 'upload' ? /^E02-U[12]\.bin$/.test(task.name) : /^E02-D[12]\.bin$/.test(task.name);
async function tasks() { return (await db.call('tasks.list', { userId: user.userId, expectedAuthVersion: 1, limit: 20 })).tasks.filter(guiTask); }
async function report(name: string) {
  const rows = await tasks(), mark = { name, at: new Date().toISOString(), tasks: rows, data: traffic() };
  if (name === 'four-active') {
    assert.equal(rows.length, 4); assert.equal(rows.filter(row => row.direction === 'upload').length, 2);
    assert(rows.every(row => row.state === 'TRANSFERRING' && BigInt(row.durableOffset) > 0n && BigInt(row.durableOffset) < BigInt(row.size)));
    assert.equal(new Set(rows.map(row => responses.find(value => value.task.transferId === row.transferId)?.connectionId)).size, 1);
  }
  marks.push(mark); await fs.writeFile(join(directory, 'progress.json'), JSON.stringify({ applications, marks, traffic: traffic(), responses }, null, 2), { mode: 0o600 });
  process.stdout.write(`GUI_MARK ${JSON.stringify(mark)}\n`);
}
async function finish() {
  const rows = await tasks(), simultaneous = marks.find(mark => mark.name === 'four-active'), afterCancel = marks.find(mark => mark.name === 'cancelled-one');
  assert(simultaneous && afterCancel); assert.equal(rows.length, 4);
  const cancelled = rows.filter(row => row.state === 'CANCELLED'); assert.equal(cancelled.length, 1);
  const victim = cancelled[0]!; assert.equal(afterCancel.tasks.find(row => row.transferId === victim.transferId)?.state, 'CANCELLED');
  assert(afterCancel.tasks.filter(row => row.transferId !== victim.transferId).every(row => row.state === 'TRANSFERRING'));
  const completed = [];
  for (const task of rows.filter(row => row.transferId !== victim.transferId)) {
    assert.equal(task.state, 'COMPLETED');
    const expected = [...sources, ...seeds].find(source => source.name === task.name)!;
    const path = task.direction === 'upload' && task.file ? join(dataDir, 'objects', task.file.objectId.slice(0, 2), task.file.objectId)
      : join(directory, 'downloads', task.name.replace('.bin', '-result.bin'));
    const independentSha256 = await digest(path); assert.equal(independentSha256, expected.sha256);
    const data = observed.get(task.transferId)!; assert.equal(data.bytes, expected.size);
    assert(data.bytes > afterCancel.data.find(value => value.transferId === task.transferId)!.bytes);
    completed.push({ transferId: task.transferId, direction: task.direction, name: task.name, state: task.state,
      totalBytes: expected.size, dataBytes: data.bytes, independentSha256 });
  }
  const result = { schemaVersion: 1, stage: 'e02-gui', status: 'passed', recordedAt: new Date().toISOString(),
    scope: 'Real native Electron dialogs and task controls; one authenticated user and TLS connection. Controlled CHECKPOINT 1000 ms / DATA 100 ms delay until fast command; not rate enforcement.',
    userId: user.userId, profileId, applications, marks, responses, traffic: traffic(), cancelled: { transferId: victim.transferId, direction: victim.direction,
      state: victim.state, durableOffset: victim.durableOffset }, completed };
  await fs.writeFile(join(directory, 'evidence.json'), JSON.stringify(result, null, 2), { mode: 0o600 });
  process.stdout.write(`GUI_ACCEPTANCE ${JSON.stringify({ status: 'passed', path: join(directory, 'evidence.json'), cancelled: result.cancelled, completed })}\n`);
}
process.stdout.write(`GUI_READY ${JSON.stringify({ directory, alias, profilePath, sources: sources.map(({ path, size }) => ({ path, size })),
  destinations: seeds.map(source => join(directory, 'downloads', source.name.replace('.bin', '-result.bin'))), credentialsPath: join(directory, 'credentials.json'), desktopPid: child.pid })}\n`);
const lines = createInterface({ input: process.stdin });
try {
  for await (const line of lines) {
    const command = line.trim();
    try {
      if (command === 'stop') break;
      else if (command === 'fast') { slow = false; process.stdout.write('GUI_FAST\n'); }
      else if (command === 'finish') await finish();
      else if (/^mark [a-z0-9-]{1,50}$/.test(command)) await report(command.slice(5));
      else process.stdout.write('GUI_COMMAND_REJECTED\n');
    } catch (error) { process.stdout.write(`GUI_COMMAND_FAILED ${JSON.stringify({ code: (error as { code?: string }).code ?? (error as Error).message })}\n`); }
  }
} finally {
  slow = false; lines.close(); const owned = child as ChildProcess | null;
  if (owned) { owned.kill('SIGTERM'); await Promise.race([new Promise(resolve => owned.once('exit', resolve)), delay(11000)]);
    if ((child as ChildProcess | null)?.pid === owned.pid) { owned.kill('SIGKILL'); await new Promise(resolve => owned.once('exit', resolve)); } }
  await server.stop(); await db.close(); await tls.cleanup();
  TransferCoordinator.prototype.request = request; TransferCoordinator.prototype.event = incoming;
  WireConnection.prototype.event = event; WireConnection.prototype.respond = respond;
}
