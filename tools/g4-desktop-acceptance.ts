/** Interactive acceptance fixture: real Electron UI, private test identity and real TLS.
 * Server upload CHECKPOINT replies are delayed by 300 ms; download DATA by 100 ms.
 * Upload DATA admission remains synchronous, preserving DATA/FINISH/PAUSE order.
 * This is a controlled network fixture, not an E04 bandwidth measurement.
 */
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import electron from 'electron';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { SftServer } from '../apps/server/src/server.js';
import { TransferCoordinator } from '../apps/server/src/transfers/coordinator.js';
import { MessageType, type TaskSnapshot } from '../packages/protocol/src/index.js';
import { PasswordService } from '../packages/security/src/index.js';
import { WireConnection } from '../packages/transport/src/connection.js';
import { createTlsFixture } from '../tests/helpers/tls-fixture.js';

const root = resolve(import.meta.dirname, '..'), tls = await createTlsFixture();
const directory = await fs.mkdtemp(join(root, '.runtime/e01d4-gui-'));
const dataDir = join(directory, 'data'), userData = join(directory, 'desktop');
const db = new DatabaseClient(join(dataDir, 'metadata/metadata.db'), { workerUrl: pathToFileURL(join(root, 'dist/server/database-worker.js')),
  resources: { maxPayloadBytes: 32771 } });
const passwords = new PasswordService(), password = `Gui-acceptance-${randomUUID()}`;
const user = await db.call('users.create', { username: 'gui-resume', credential: await passwords.hash(Buffer.from(password)) }); passwords.close();
const target = await db.call('directories.create', { parentId: null, name: '续传图形验收' });
await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: target.dirId,
  actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
const observed: { direction: 'upload' | 'download'; transferId: string; epoch: string; bytes: number; firstOffset: number; frames: number }[] = [];
const responses: { type: number; task: TaskSnapshot; connectionId: string | null; startOffset: string | null }[] = [];
const marks: { name: string; at: string; tasks: TaskSnapshot[]; data: typeof observed }[] = [];
const owners = new WeakMap<WireConnection, string>();
const peerWires = new Set<WireConnection>();
const event = WireConnection.prototype.event, respond = WireConnection.prototype.respond, incoming = TransferCoordinator.prototype.event,
  request = TransferCoordinator.prototype.request;
function count(direction: 'upload' | 'download', id: Uint8Array, epoch: string, offset: number, bytes: number): void {
  const hex = Buffer.from(id).toString('hex'), transferId = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  let row = observed.find(row => row.direction === direction && row.transferId === transferId && row.epoch === epoch);
  if (!row) { assert(observed.length < 100); row = { direction, transferId, epoch, bytes: 0, firstOffset: offset, frames: 0 }; observed.push(row); }
  row.bytes += bytes; row.frames++;
}
TransferCoordinator.prototype.request = function(peer, frame) {
  owners.set(peer.wire, peer.connectionId);
  if (!peerWires.has(peer.wire)) { peerWires.add(peer.wire); peer.wire.signal.addEventListener('abort', () => peerWires.delete(peer.wire), { once: true }); }
  return request.call(this, peer, frame);
};
TransferCoordinator.prototype.event = function(peer, frame) {
  if (frame.header.type === MessageType.DATA) {
    count('upload', frame.header.transferId, String(frame.metadata.leaseEpoch), Number(frame.header.offset), frame.payload.byteLength);
  }
  return incoming.call(this, peer, frame);
};
WireConnection.prototype.event = async function(type, metadata, options = {}) {
  if (type === MessageType.DATA) await delay(100);
  if (type === MessageType.CHECKPOINT) await delay(300);
  await event.call(this, type, metadata, options);
  if (type === MessageType.DATA) count('download', options.transferId!, String(metadata.leaseEpoch), Number(options.offset ?? 0), options.payload!.byteLength);
};
WireConnection.prototype.respond = async function(frame, metadata, options) {
  await respond.call(this, frame, metadata, options);
  const type = options?.type ?? frame.header.type;
  if (metadata.task && [MessageType.RESUME, MessageType.PAUSE, MessageType.UPLOAD_BEGIN, MessageType.DOWNLOAD_BEGIN, MessageType.CANCEL].some(value => value === type)) {
    assert(responses.length < 4096);
    const lease = metadata.lease as { connectionId?: string; startOffset?: string } | null;
    responses.push({ type, task: structuredClone(metadata.task) as unknown as TaskSnapshot,
      connectionId: lease?.connectionId ?? owners.get(this) ?? null, startOffset: lease?.startOffset ?? null });
  }
};
const server = new SftServer({ identity: tls, database: db, dataDir, port: 0, enableResume: true,
  hashWorkerUrl: pathToFileURL(join(root, 'dist/server/hash-worker.js')) });
const address = await server.start();
await fs.mkdir(join(directory, 'downloads'), { mode: 0o700 });
await fs.writeFile(join(directory, 'ca.pem'), tls.ca, { mode: 0o600 });
await fs.writeFile(join(directory, 'crl.pem'), tls.validCrl, { mode: 0o600 });
const profileId = randomUUID(), profilePath = join(directory, 'client.json');
await fs.writeFile(profilePath, JSON.stringify({ schemaVersion: 1, id: profileId, displayName: '续传受控验收', host: address.host,
  port: address.port, servername: 'localhost', caFile: './ca.pem', crlFile: './crl.pem' }), { mode: 0o600 });
await fs.writeFile(join(directory, 'credentials.json'), JSON.stringify({ username: 'gui-resume', password }), { mode: 0o600 });
const content = Buffer.alloc(32 * 1024 ** 2 + 123, 0x63), sourcePath = join(directory, '续传 源文件.bin'), changedPath = join(directory, '已变化的源文件.bin');
await fs.writeFile(sourcePath, content, { mode: 0o600 });
const expectedSha256 = createHash('sha256').update(content).digest('hex'); content[content.length - 1] = 0x64;
await fs.writeFile(changedPath, content, { mode: 0o600 }); content.fill(0);
let child: ChildProcess | null = null;
const applications: { pid: number; exitCode: number | null; signal: string | null; exited: boolean }[] = [];
function launch(): void {
  if (child) throw new Error('DESKTOP_STILL_RUNNING');
  const launched = spawn(electron as unknown as string, [join(root, 'dist/desktop/main.js'), `--user-data-dir=${userData}`], {
    cwd: root, env: { ...process.env }, stdio: ['ignore', 'pipe', 'pipe'] });
  child = launched; const record = { pid: launched.pid!, exitCode: null as number | null, signal: null as string | null, exited: false }; applications.push(record);
  for (const output of [launched.stdout!, launched.stderr!]) output.on('data', () => { /* No credentials or unbounded application logs. */ });
  launched.once('exit', (code, signal) => { record.exitCode = code; record.signal = signal; record.exited = true;
    if (child === launched) child = null; process.stdout.write(`DESKTOP_EXIT ${JSON.stringify(record)}\n`); });
}
async function tasks(): Promise<TaskSnapshot[]> { return (await db.call('tasks.list', { userId: user.userId, expectedAuthVersion: 1, limit: 20 })).tasks; }
async function report(name: string): Promise<void> {
  const rows = await tasks(); marks.push({ name, at: new Date().toISOString(), tasks: rows, data: structuredClone(observed) });
  process.stdout.write(`GUI_MARK ${JSON.stringify(marks.at(-1))}\n`);
  await fs.writeFile(join(directory, 'progress.json'), JSON.stringify({ status: 'in-progress', applications, marks, data: observed, responses }, null, 2), { mode: 0o600 });
}
async function finish(): Promise<void> {
  const rows = await tasks(), evidence = [];
  for (const direction of ['upload', 'download'] as const) {
    const task = rows.find(row => row.direction === direction && row.state === 'COMPLETED'); assert(task, `${direction} missing`);
    const epochs = responses.filter(row => row.type === MessageType.RESUME && row.task.transferId === task.transferId && row.startOffset !== null);
    assert(epochs.length > 0); const unique = [...new Map(epochs.map(row => [row.task.leaseEpoch, row])).values()];
    for (const resumed of unique) {
      const data: (typeof observed)[number] | undefined = observed.find(row => row.transferId === task.transferId && row.epoch === resumed.task.leaseEpoch);
      assert(data); assert.equal(data.firstOffset, Number(resumed.startOffset));
      // An interrupted epoch may be partial; the final completed epoch must contain exactly the remaining DATA.
      if (resumed.task.leaseEpoch === task.leaseEpoch) assert.equal(data.bytes, Number(task.size) - Number(resumed.startOffset));
    }
    const last = unique.at(-1)!; assert(Number(last.startOffset) > 0);
    const path = direction === 'upload' && task.direction === 'upload' && task.file
      ? join(dataDir, 'objects', task.file.objectId.slice(0, 2), task.file.objectId) : join(directory, 'downloads', '恢复结果.bin');
    const independentSha256 = createHash('sha256').update(await fs.readFile(path)).digest('hex'); assert.equal(independentSha256, expectedSha256);
    evidence.push({ direction, transferId: task.transferId, finalEpoch: task.leaseEpoch, totalBytes: Number(task.size),
      finalStartOffset: Number(last.startOffset), finalEpochDataBytes: observed.find(row => row.transferId === task.transferId && row.epoch === task.leaseEpoch)!.bytes,
      independentSha256, resumes: unique.map(row => ({ connectionId: row.connectionId, epoch: row.task.leaseEpoch, startOffset: row.startOffset })), state: task.state });
  }
  const result = { schemaVersion: 1, scope: 'Interactive real Electron GUI with native file dialogs and real TLS; controlled upload CHECKPOINT 300 ms / download DATA 100 ms delay, not a bandwidth acceptance.',
    recordedAt: new Date().toISOString(), directory, expectedSha256, applications, marks, data: observed, responses, evidence, status: 'passed' };
  await fs.writeFile(join(directory, 'evidence.json'), JSON.stringify(result, null, 2), { mode: 0o600 });
  process.stdout.write(`GUI_ACCEPTANCE ${JSON.stringify({ status: 'passed', path: join(directory, 'evidence.json'), evidence })}\n`);
}
launch();
process.stdout.write(`GUI_READY ${JSON.stringify({ directory, profilePath, sourcePath, changedPath, destinationPath: join(directory, 'downloads', '恢复结果.bin'),
  credentialsPath: join(directory, 'credentials.json'), desktopPid: child!.pid, userId: user.userId, dirId: target.dirId, expectedSha256 })}\n`);
const lines = createInterface({ input: process.stdin });
try {
  for await (const line of lines) {
    const command = line.trim();
    try {
      if (command === 'launch') launch();
      else if (command === 'finish') await finish();
      else if (command === 'stop') break;
      else if (/^mark [a-z0-9-]{1,50}$/.test(command)) await report(command.slice(5));
      else if (command === 'disconnect') { for (const wire of peerWires) wire.close('CONNECTION_CLOSED'); }
      else process.stdout.write('GUI_COMMAND_REJECTED\n');
    } catch (error) { process.stdout.write(`GUI_COMMAND_FAILED ${JSON.stringify({ code: (error as { code?: string }).code ?? (error as Error).message })}\n`); }
  }
} finally {
  lines.close();
  const owned = child as ChildProcess | null;
  if (owned) {
    owned.kill('SIGTERM');
    await Promise.race([new Promise(resolve => owned.once('exit', resolve)), delay(11000)]);
    if ((child as ChildProcess | null)?.pid === owned.pid) { owned.kill('SIGKILL'); await new Promise(resolve => owned.once('exit', resolve)); }
  }
  await server.stop(); await db.close(); await tls.cleanup();
  WireConnection.prototype.event = event; WireConnection.prototype.respond = respond;
  TransferCoordinator.prototype.event = incoming; TransferCoordinator.prototype.request = request;
}
