/** Interactive E03 fixture. All key/file grants and business actions use the
 * native UI. Its synthetic passphrase arrives on stdin and is never saved. */
import assert from 'node:assert/strict';
import { execFile, spawn, type ChildProcess } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import electron from 'electron';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { SftServer } from '../apps/server/src/server.js';
import { TransferCoordinator } from '../apps/server/src/transfers/coordinator.js';
import { MessageType, type TaskSnapshot } from '../packages/protocol/src/index.js';
import { createDummyCredential } from '../packages/security/src/password.js';
import { WireConnection } from '../packages/transport/src/connection.js';
import { encryptedKeyFixture } from '../tests/helpers/encrypted-key-fixture.js';
import { createTlsFixture } from '../tests/helpers/tls-fixture.js';

const root = resolve(import.meta.dirname, '..'), lines = createInterface({ input: process.stdin });
process.stdout.write('GUI_PASSPHRASE_REQUIRED\n');
const first = await lines[Symbol.asyncIterator]().next(); assert(!first.done && first.value.length > 0 && first.value.length <= 1024);
const secret = new TextEncoder().encode(first.value); first.value = ''; assert(secret.byteLength <= 1024);
const tls = await createTlsFixture(), directory = await fs.mkdtemp(join(root, '.runtime/e03-gui-')), dataDir = join(directory, 'data');
const alias = `/tmp/sft-e03-${directory.slice(-6)}`; await fs.symlink(directory, alias);
const db = new DatabaseClient(join(dataDir, 'metadata/metadata.db'), { workerUrl: pathToFileURL(join(root, 'dist/server/database-worker.js')) });
const encrypted = await encryptedKeyFixture(secret), other = await encryptedKeyFixture(secret); secret.fill(0);
const user = await db.call('users.create', { username: 'gui-key', credential: createDummyCredential() });
const key = await db.call('keys.register', { userId: user.userId, publicKey: encrypted.publicKey.export({ type: 'spki', format: 'pem' }).toString() });
const target = await db.call('directories.create', { parentId: null, name: '公钥业务验收' });
await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: target.dirId,
  actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
const keyPath = join(directory, 'valid-key.pem'), wrongPath = join(directory, 'wrong-key.pem'), unsafePath = join(directory, 'unsafe-key.pem');
await fs.writeFile(keyPath, encrypted.pem, { mode: 0o600 }); await fs.writeFile(wrongPath, other.pem, { mode: 0o600 });
await fs.writeFile(unsafePath, encrypted.pem, { mode: 0o644 }); await fs.chmod(unsafePath, 0o644);
const receiptPath = join(directory, 'receipt.json');
await fs.writeFile(receiptPath, JSON.stringify({ schemaVersion: 1, algorithm: 'ed25519', username: 'gui-key', userId: user.userId,
  keyId: key.keyId, fingerprint: key.fingerprint }), { mode: 0o600 });
const content = Buffer.alloc(2097275, 0x71), expectedSha256 = createHash('sha256').update(content).digest('hex');
const sourcePath = join(directory, 'E03-upload.bin'), destinationPath = join(directory, 'E03-download.bin');
await fs.writeFile(sourcePath, content, { mode: 0o600 }); content.fill(0);
const server = new SftServer({ identity: tls, database: db, dataDir, port: 0, enableResume: true, enableKeyAuth: true,
  hashWorkerUrl: pathToFileURL(join(root, 'dist/server/hash-worker.js')), log: () => undefined });
const address = await server.start(), profileId = randomUUID(), profilePath = join(directory, 'client.json'), userData = join(directory, 'desktop');
await fs.writeFile(profilePath, JSON.stringify({ schemaVersion: 1, id: profileId, displayName: '原生公钥业务验收', host: address.host,
  port: address.port, servername: 'localhost', caFile: join(tls.directory, 'ca.pem'), crlFile: join(tls.directory, 'valid-crl.pem') }), { mode: 0o600 });
const owners = new WeakMap<WireConnection, string>(), connectionIds = new Set<string>();
const auth: { type: number; at: string; connectionId: string; code: string | null; method: string | null; keyId: string | null }[] = [];
const traffic = new Map<string, { transferId: string; direction: 'upload' | 'download'; bytes: number }>();
const admissions: { transferId: string; connectionId: string; authMethod: string; keyId: string | null }[] = [];
const uuid = (bytes: Uint8Array) => { const value = Buffer.from(bytes).toString('hex'); return `${value.slice(0, 8)}-${value.slice(8, 12)}-${value.slice(12, 16)}-${value.slice(16, 20)}-${value.slice(20)}`; };
function count(direction: 'upload' | 'download', id: Uint8Array, bytes: number): void {
  const transferId = uuid(id), row = traffic.get(transferId) ?? { transferId, direction, bytes: 0 }; row.bytes += bytes; traffic.set(transferId, row);
}
const respond = WireConnection.prototype.respond, event = WireConnection.prototype.event, incoming = TransferCoordinator.prototype.event;
WireConnection.prototype.respond = async function(frame, metadata, options) {
  if (frame.header.type === MessageType.HELLO && typeof metadata.connectionId === 'string') { owners.set(this, metadata.connectionId); connectionIds.add(metadata.connectionId); }
  await respond.call(this, frame, metadata, options);
  const connectionId = owners.get(this); if (!connectionId) return;
  if ([MessageType.AUTH_KEY_BEGIN, MessageType.AUTH_KEY_PROOF, MessageType.AUTH_PASSWORD, MessageType.LOGOUT].some(type => type === frame.header.type)) {
    assert(auth.length < 128); const session = metadata.session as { authMethod?: string; keyId?: string } | undefined;
    auth.push({ type: frame.header.type, at: new Date().toISOString(), connectionId, code: typeof metadata.code === 'string' ? metadata.code : null,
      method: session?.authMethod ?? null, keyId: session?.keyId ?? null });
  }
  if ([MessageType.UPLOAD_BEGIN, MessageType.DOWNLOAD_BEGIN].some(type => type === frame.header.type) && metadata.task) {
    const principal = server.auth.principal(connectionId), task = metadata.task as unknown as TaskSnapshot; assert(principal);
    admissions.push({ transferId: task.transferId, connectionId, authMethod: principal.authMethod, keyId: principal.authMethod === 'ed25519' ? principal.keyId : null });
  }
};
WireConnection.prototype.event = async function(type, metadata, options = {}) {
  await event.call(this, type, metadata, options);
  if (owners.has(this) && type === MessageType.DATA) count('download', options.transferId!, options.payload!.byteLength);
};
TransferCoordinator.prototype.event = function(peer, frame) {
  if (frame.header.type === MessageType.DATA) count('upload', frame.header.transferId, frame.payload.byteLength);
  return incoming.call(this, peer, frame);
};
let child: ChildProcess | null = spawn(electron as unknown as string, [join(root, 'dist/desktop/main.js'), `--user-data-dir=${userData}`],
  { cwd: root, stdio: ['ignore', 'pipe', 'pipe'] });
const application = { pid: child.pid!, exitCode: null as number | null, signal: null as string | null, exited: false };
for (const output of [child.stdout!, child.stderr!]) output.resume();
child.once('exit', (code, signal) => { application.exitCode = code; application.signal = signal; application.exited = true; child = null;
  process.stdout.write(`DESKTOP_EXIT ${JSON.stringify(application)}\n`); });
const marks: { name: string; at: string; authCount: number; authenticated: number; principals: { connectionId: string; method: string; keyId: string | null }[]; tasks: TaskSnapshot[]; dataBytes: number }[] = [];
const crashes: { oldPid: number; newPid: number; signal: 'SIGKILL'; oldExitConfirmed: boolean; authenticatedBefore: number; authenticatedAfter: number }[] = [];
let revoked = false;
async function tasks() { return (await db.call('tasks.list', { userId: user.userId, expectedAuthVersion: 1, limit: 20 })).tasks; }
async function report(name: string): Promise<void> {
  const principals = [...connectionIds].flatMap(connectionId => { const principal = server.auth.principal(connectionId);
    return principal ? [{ connectionId, method: principal.authMethod, keyId: principal.authMethod === 'ed25519' ? principal.keyId : null }] : []; });
  const mark = { name, at: new Date().toISOString(), authCount: auth.length, authenticated: server.auth.stats().authenticated,
    principals, tasks: await tasks(), dataBytes: [...traffic.values()].reduce((sum, value) => sum + value.bytes, 0) };
  if (['unsafe-key', 'wrong-passphrase', 'wrong-fingerprint'].includes(name)) { assert.equal(mark.authenticated, 0); assert.equal(mark.authCount, 0); assert.equal(mark.dataBytes, 0); }
  if (['authenticated', 'reloaded', 'after-crash-login'].includes(name)) { assert.equal(principals.length, 1); assert.equal(principals[0]?.method, 'ed25519'); assert.equal(principals[0]?.keyId, key.keyId); }
  if (['logged-out', 'after-agent-crash', 'revoked-login', 'final-exited'].includes(name)) assert.equal(mark.authenticated, 0);
  marks.push(mark); await fs.writeFile(join(directory, 'progress.json'), JSON.stringify({ application, marks, auth, traffic: [...traffic.values()], crashes }, null, 2), { mode: 0o600 });
  process.stdout.write(`GUI_MARK ${JSON.stringify(mark)}\n`);
}
async function agentPid(): Promise<number> {
  const { stdout } = await promisify(execFile)('/bin/ps', ['-axo', 'pid=,ppid=,command=']);
  const rows = stdout.split('\n').map(row => /^\s*(\d+)\s+(\d+)\s+(.+)$/.exec(row)).filter(row => row && Number(row[2]) === application.pid
    && row[3]!.includes('--utility-sub-type=node.mojom.NodeService') && row[3]!.includes(`--user-data-dir=${userData} `));
  assert.equal(rows.length, 1); return Number(rows[0]![1]);
}
async function crashAgent(): Promise<void> {
  const authenticatedBefore = server.auth.stats().authenticated; assert.equal(authenticatedBefore, 1);
  const oldPid = await agentPid(); process.kill(oldPid, 'SIGKILL'); let newPid = oldPid;
  const deadline = performance.now() + 15000;
  while (newPid === oldPid && performance.now() < deadline) { await delay(200); try { newPid = await agentPid(); } catch { /* Main is between generations. */ } }
  assert.notEqual(newPid, oldPid); assert.throws(() => process.kill(oldPid, 0), { code: 'ESRCH' }); assert.equal(server.auth.stats().authenticated, 0);
  crashes.push({ oldPid, newPid, signal: 'SIGKILL', oldExitConfirmed: true, authenticatedBefore, authenticatedAfter: 0 }); await report('after-agent-crash');
}
async function finish(): Promise<void> {
  assert(application.exited && application.exitCode === 0 && application.signal === null); assert.equal(revoked, true); assert.equal(crashes.length, 1);
  const rows = await tasks(), transfers = [];
  for (const direction of ['upload', 'download'] as const) {
    const task = rows.find(row => row.direction === direction); assert(task); assert.equal(task.state, 'COMPLETED');
    const path = direction === 'upload' && task.file ? join(dataDir, 'objects', task.file.objectId.slice(0, 2), task.file.objectId) : destinationPath;
    const independentSha256 = createHash('sha256').update(await fs.readFile(path)).digest('hex'); assert.equal(independentSha256, expectedSha256);
    assert.equal(traffic.get(task.transferId)?.bytes, 2097275); const admission = admissions.find(value => value.transferId === task.transferId); assert(admission);
    assert.equal(admission.authMethod, 'ed25519'); assert.equal(admission.keyId, key.keyId);
    transfers.push({ transferId: task.transferId, direction, state: task.state, dataBytes: traffic.get(task.transferId)!.bytes, independentSha256, admission });
  }
  assert.equal(auth.filter(value => value.type === MessageType.AUTH_PASSWORD).length, 0);
  const result = { schemaVersion: 1, stage: 'e03-gui', status: 'passed', recordedAt: new Date().toISOString(),
    scope: 'Real Electron native dialogs and renderer controls with default key capability, real TLS/Worker/SQLite/disk/process evidence. No native passphrase is saved. No video claimed.',
    userId: user.userId, keyId: key.keyId, fingerprint: key.fingerprint, profileId, application, marks, crashes, auth, transfers, revoked };
  await fs.writeFile(join(directory, 'evidence.json'), JSON.stringify(result, null, 2), { mode: 0o600 });
  process.stdout.write(`GUI_ACCEPTANCE ${JSON.stringify({ status: 'passed', directory, transfers })}\n`);
}
process.stdout.write(`GUI_READY ${JSON.stringify({ directory, alias, profilePath, receiptPath, keyPath, wrongPath, unsafePath, sourcePath, destinationPath, desktopPid: application.pid })}\n`);
try {
  for await (const line of lines) {
    const command = line.trim();
    try {
      if (command === 'stop') break;
      else if (command === 'agent-kill') await crashAgent();
      else if (command === 'revoke') { await server.auth.revokeKey(user.userId, key.keyId); revoked = true; await report('revoked'); }
      else if (command === 'finish') await finish();
      else if (/^mark [a-z0-9-]{1,50}$/.test(command)) await report(command.slice(5));
      else process.stdout.write('GUI_COMMAND_REJECTED\n');
    } catch (error) { process.stdout.write(`GUI_COMMAND_FAILED ${JSON.stringify({ code: (error as { code?: string }).code ?? 'ASSERTION_FAILED' })}\n`); }
  }
} finally {
  secret.fill(0); lines.close(); const owned = child as ChildProcess | null;
  if (owned) { owned.kill('SIGTERM'); await Promise.race([new Promise(done => owned.once('exit', done)), delay(11000)]);
    if ((child as ChildProcess | null)?.pid === owned.pid) { owned.kill('SIGKILL'); await new Promise(done => owned.once('exit', done)); } }
  await server.stop(); await db.close(); await tls.cleanup();
  WireConnection.prototype.respond = respond; WireConnection.prototype.event = event; TransferCoordinator.prototype.event = incoming;
}
