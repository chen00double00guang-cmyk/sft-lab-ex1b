import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import net from 'node:net';
import { join, resolve } from 'node:path';
import { test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { build } from 'esbuild';
import { AdminSocket } from '../apps/server/src/admin/socket.js';
import { callAdmin } from '../apps/server/src/admin/client.js';
import { ADMIN_MAX_BYTES, AdminError, AdminFrameReader, adminRequest, encodeAdminMessage, parseAdminRequest, parseAdminResponse } from '../apps/server/src/admin/protocol.js';

const execute = promisify(execFile);
async function directory() { return fs.mkdtemp(join(await fs.realpath('/tmp'), 'sft-admin-test-')); }
async function until(probe: () => boolean): Promise<void> { const deadline = performance.now() + 3000; while (!probe()) { assert(performance.now() < deadline); await delay(5); } }
async function fixture(t: TestContext, handler: ConstructorParameters<typeof AdminSocket>[0] = async () => ({ healthy: true }), timeoutMs = 5000) {
  const root = await directory(), path = join(root, 'admin.sock'), server = new AdminSocket(handler, { timeoutMs });
  t.after(async () => { await server.close(); await fs.rm(root, { recursive: true, force: true }); });
  await server.start(path); return { root, path, server };
}
async function raw(path: string, bytes: Uint8Array): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(path), parts: Buffer[] = [], timer = setTimeout(() => { socket.destroy(); reject(new Error('RAW_DEADLINE')); }, 3000);
    socket.on('connect', () => socket.write(bytes)); socket.on('data', bytes => parts.push(Buffer.from(bytes)));
    socket.on('error', () => {}); socket.on('close', () => { clearTimeout(timer); resolve(Buffer.concat(parts)); });
  });
}
test('admin frames survive bytewise fragmentation and enforce length before allocating', () => {
  const request = adminRequest('health'), packet = encodeAdminMessage(request), reader = new AdminFrameReader(); let result: Buffer | null = null;
  for (const byte of packet) result = reader.push(Buffer.from([byte]));
  assert(result); assert.equal(Object.getPrototypeOf(parseAdminRequest(result).input), null);
  assert.deepEqual(structuredClone(parseAdminRequest(result)), request); reader.dispose(); assert(result.every(byte => byte === 0));
  for (const length of [0, 1, ADMIN_MAX_BYTES + 1, 0xffffffff]) {
    const header = Buffer.alloc(4); header.writeUInt32BE(length); assert.throws(() => new AdminFrameReader().push(header), { code: 'ADMIN_MESSAGE_LIMIT' });
  }
  assert.throws(() => new AdminFrameReader().push(Buffer.concat([packet, packet])), { code: 'ADMIN_BAD_MESSAGE' });
});
test('admin protocol rejects duplicate keys, wrong bindings, unknown fields and malformed UTF-8', () => {
  const request = adminRequest('health'), encoded = JSON.stringify(request);
  for (const value of [encoded.replace('"version":1', '"version":1,"version":1'), JSON.stringify({ ...request, requestId: 'other' }),
    JSON.stringify({ ...request, version: 2 }), JSON.stringify({ ...request, command: '../health' }), JSON.stringify({ ...request, input: [] }),
    JSON.stringify({ ...request, extra: true }), '\ufeff' + encoded]) assert.throws(() => parseAdminRequest(Buffer.from(value)), { code: 'ADMIN_BAD_MESSAGE' });
  assert.throws(() => parseAdminRequest(Buffer.from([0xff, 0xfe])), { code: 'ADMIN_BAD_MESSAGE' });
  const response = { version: 1, requestId: randomUUID(), ok: true, result: {} };
  assert.throws(() => parseAdminResponse(Buffer.from(JSON.stringify(response)), request.requestId), { code: 'ADMIN_BAD_MESSAGE' });
});
test('private local socket handles a request then removes its socket on close', async t => {
  const f = await fixture(t); assert.equal((await fs.lstat(f.path)).mode & 0o777, 0o600);
  assert.deepEqual({ ...await callAdmin(f.path, 'health') }, { healthy: true }); await until(() => f.server.stats().connections === 0);
  await f.server.close(); assert.equal(f.server.stats().ready, false); await assert.rejects(fs.lstat(f.path), { code: 'ENOENT' });
});
test('unsafe parents, symlink paths and regular-file collisions are preserved and refused', async t => {
  const root = await directory(), path = join(root, 'admin.sock'); t.after(() => fs.rm(root, { recursive: true, force: true }));
  await fs.chmod(root, 0o755); await assert.rejects(new AdminSocket(async () => ({})).start(path), { code: 'ADMIN_SOCKET_UNSAFE' }); await fs.chmod(root, 0o700);
  await fs.writeFile(path, 'preserve', { mode: 0o600 }); await assert.rejects(new AdminSocket(async () => ({})).start(path), { code: 'ADMIN_SOCKET_UNSAFE' });
  assert.equal(await fs.readFile(path, 'utf8'), 'preserve'); await fs.unlink(path);
  await fs.symlink('target', path); await assert.rejects(new AdminSocket(async () => ({})).start(path), { code: 'ADMIN_SOCKET_UNSAFE' });
  assert.equal(await fs.readlink(path), 'target');
});
test('a second listener cannot remove or replace an active operator socket', async t => {
  const f = await fixture(t), second = new AdminSocket(async () => ({})); t.after(() => second.close());
  await assert.rejects(second.start(f.path), { code: 'ADMIN_SOCKET_IN_USE' }); assert.deepEqual({ ...await callAdmin(f.path, 'health') }, { healthy: true });
});
test('a SIGKILL socket is reclaimed only after refusal and ownership checks', { timeout: 10000 }, async t => {
  const root = await directory(), path = join(root, 'admin.sock'); t.after(() => fs.rm(root, { recursive: true, force: true }));
  const child = spawn(process.execPath, ['--input-type=module', '-e', 'import net from "node:net"; import fs from "node:fs"; const server=net.createServer(); server.listen(process.argv[1],()=>{fs.chmodSync(process.argv[1],0o600);process.stdout.write("READY");});', path], { stdio: ['ignore', 'pipe', 'ignore'] });
  let ready = false; child.stdout.on('data', () => { ready = true; }); const done = new Promise<void>(resolve => child.once('exit', () => resolve()));
  t.after(async () => { child.kill('SIGKILL'); await done; }); await until(() => ready); child.kill('SIGKILL'); await done;
  assert((await fs.lstat(path)).isSocket()); const server = new AdminSocket(async () => ({ reclaimed: true })); t.after(() => server.close());
  await server.start(path); assert.deepEqual({ ...await callAdmin(path, 'health') }, { reclaimed: true });
});
test('malformed, oversized and truncated messages cannot reach the dispatcher', async t => {
  let calls = 0; const f = await fixture(t, async () => { calls++; return {}; }, 120);
  const length = Buffer.alloc(4); length.writeUInt32BE(0xffffffff); assert.equal((await raw(f.path, length)).length, 0);
  const packet = encodeAdminMessage(adminRequest('health'));
  assert.equal((await raw(f.path, packet.subarray(0, packet.length - 1))).length, 0);
  const bad = Buffer.from('not json'), frame = Buffer.alloc(4 + bad.length); frame.writeUInt32BE(bad.length); frame.set(bad, 4);
  assert.equal((await raw(f.path, frame)).length, 0); assert.equal(calls, 0); assert.deepEqual({ ...await callAdmin(f.path, 'health') }, {});
});
test('16 idle connections are bounded and excess admission is immediately closed', async t => {
  const f = await fixture(t), sockets: net.Socket[] = [];
  t.after(() => { for (const socket of sockets) socket.destroy(); });
  for (let i = 0; i < 16; i++) { const socket = net.createConnection(f.path); socket.on('error', () => {}); sockets.push(socket); await new Promise<void>(resolve => socket.once('connect', resolve)); }
  await until(() => f.server.stats().connections === 16); assert.equal((await raw(f.path, Buffer.from([0]))).length, 0);
  assert.equal(f.server.stats().connections, 16); sockets.forEach(socket => socket.destroy()); await until(() => f.server.stats().connections === 0);
  assert.deepEqual({ ...await callAdmin(f.path, 'health') }, { healthy: true });
});
test('timed-out work retains its slot until completion, and shutdown aborts dispatch signals', async t => {
  let entered = false, signal: AbortSignal | undefined, release!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  t.after(release);
  const f = await fixture(t, async (_request, current) => { entered = true; signal = current; await gate; return {}; }, 100);
  const request = callAdmin(f.path, 'health'); void request.catch(() => {}); await until(() => entered);
  await assert.rejects(request); assert.equal(signal?.aborted, true); assert.equal(f.server.stats().executing, 1); assert.equal(f.server.stats().connections, 1);
  const closing = f.server.close(); assert.equal(f.server.stats().ready, false); release(); await closing;
});
test('errors return bounded codes and oversized results fail without exposing messages', async t => {
  const f = await fixture(t, async request => {
    if (request.command === 'known') throw new AdminError('OPERATION_REFUSED');
    if (request.command === 'large') return { value: 'x'.repeat(ADMIN_MAX_BYTES) }; throw new Error('private diagnostic secret');
  });
  await assert.rejects(callAdmin(f.path, 'known'), { code: 'OPERATION_REFUSED' });
  await assert.rejects(callAdmin(f.path, 'large'), { code: 'ADMIN_RESULT_LIMIT' });
  await assert.rejects(callAdmin(f.path, 'unknown'), error => error instanceof AdminError && error.message === 'ADMIN_OPERATION_FAILED');
});
test('client refuses a socket whose permission boundary has changed', async t => {
  const f = await fixture(t); await fs.chmod(f.path, 0o666); await assert.rejects(callAdmin(f.path, 'health'), { code: 'ADMIN_SOCKET_UNSAFE' });
  await fs.chmod(f.path, 0o600); await fs.chmod(f.root, 0o755); await assert.rejects(callAdmin(f.path, 'health'), { code: 'ADMIN_SOCKET_UNSAFE' }); await fs.chmod(f.root, 0o700);
});
test('stop during start cannot leave a listener behind', async t => {
  const root = await directory(), path = join(root, 'admin.sock'), server = new AdminSocket(async () => ({}));
  t.after(async () => { await server.close(); await fs.rm(root, { recursive: true, force: true }); });
  const start = server.start(path), stopped = server.close(); await assert.rejects(start, { code: 'ADMIN_LIFECYCLE' }); await stopped;
  assert.equal(server.stats().ready, false); await assert.rejects(fs.lstat(path), { code: 'ENOENT' });
});
test('actual CLI reads private JSON input and prints only the public result', async t => {
  const f = await fixture(t, async request => { assert.equal(request.input.password, 'synthetic-private-input'); return { accepted: true }; });
  const entry = join(f.root, 'admin.mjs'), input = join(f.root, 'input.json');
  await build({ entryPoints: ['tools/admin.ts'], outfile: entry, bundle: true, platform: 'node', format: 'esm', target: 'node24', logLevel: 'silent' });
  await fs.writeFile(input, JSON.stringify({ password: 'synthetic-private-input' }), { mode: 0o600 });
  const args = [entry, '--socket', f.path, 'test', '--input-file', input], result = await execute(process.execPath, args, { cwd: resolve('.'), timeout: 5000 });
  assert.deepEqual(JSON.parse(result.stdout), { accepted: true }); assert.equal(result.stderr, ''); assert(!args.includes('synthetic-private-input'));
  await fs.chmod(input, 0o644); await assert.rejects(execute(process.execPath, args), error => !JSON.stringify(error).includes('synthetic-private-input'));
});
