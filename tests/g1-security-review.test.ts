import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { connect, type Socket } from 'node:net';
import { join } from 'node:path';
import { after, before, test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { SftServer } from '../apps/server/src/server.js';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { connectVerifiedTls, createClientTrust } from '../packages/security/src/index.js';
import { createTlsFixture, type TlsFixture } from './helpers/tls-fixture.js';

let identity: TlsFixture;
let workerUrl: URL;
before(async () => {
  identity = await createTlsFixture();
  const filename = join(identity.directory, 'review-worker.mjs');
  await build({ entryPoints: ['apps/server/src/db/worker.ts'], outfile: filename,
    bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  workerUrl = pathToFileURL(filename);
});
after(async () => { await identity?.cleanup(); });

async function setup(context: TestContext) {
  const database = new DatabaseClient(join(identity.directory, randomUUID(), 'metadata.db'), { workerUrl });
  const server = new SftServer({ database, identity, port: 0 });
  const sockets: Socket[] = [];
  context.after(async () => {
    for (const socket of sockets) socket.destroy();
    await server.stop();
    await database.close();
  });
  try {
    const address = await server.start();
    return { server, address, sockets };
  } catch (error) {
    if (['EPERM', 'EACCES'].includes((error as NodeJS.ErrnoException).code ?? '')) {
      context.skip('Loopback listen not permitted; security integration NOT executed');
      return null;
    }
    throw error;
  }
}

async function until(predicate: () => boolean, timeoutMs = 2_000): Promise<void> {
  const deadline = performance.now() + timeoutMs;
  while (!predicate() && performance.now() < deadline) await delay(10);
  assert(predicate(), 'Expected connection cleanup was not reached');
}

async function rawConnection(address: { host: string; port: number }, sockets: Socket[]): Promise<Socket> {
  const socket = connect(address);
  sockets.push(socket);
  socket.on('error', () => {});
  socket.resume();
  await new Promise<void>((resolve, reject) => {
    socket.once('connect', () => { socket.off('error', reject); resolve(); });
    socket.once('error', reject);
  });
  return socket;
}

test('unfinished TLS handshakes release admission within an absolute deadline, including trickled bytes', { timeout: 16_000 }, async context => {
  const fixture = await setup(context); if (!fixture) return;
  const silent = await rawConnection(fixture.address, fixture.sockets);
  const trickling = await rawConnection(fixture.address, fixture.sockets);
  // A valid TLS record header followed by an incomplete body keeps the native
  // socket idle timeout active without completing the TLS handshake.
  trickling.write(Buffer.from([0x16, 0x03, 0x03, 0x40, 0x00]));
  const interval = setInterval(() => {
    if (!trickling.destroyed) trickling.write(Buffer.from([0]));
  }, 1_000);
  context.after(() => clearInterval(interval));
  await until(() => fixture.server.stats().admission.connected === 2);
  await delay(10_300);
  await until(() => fixture.server.stats().admission.connected === 0);
  assert.equal(fixture.server.stats().authentication.connections, 0);
  assert.equal(fixture.server.stats().peers.length, 0);
  await until(() => silent.destroyed && trickling.destroyed);
});

test('verified TLS without HELLO or login releases all authentication and admission resources', { timeout: 36_000 }, async context => {
  const fixture = await setup(context); if (!fixture) return;
  const socket = await connectVerifiedTls({ ...fixture.address, servername: 'localhost',
    trust: createClientTrust({ ca: identity.ca, crl: identity.validCrl }) });
  fixture.sockets.push(socket);
  socket.on('error', () => {});
  socket.resume();
  await until(() => fixture.server.stats().authentication.connections === 1);
  assert.equal(fixture.server.stats().peers[0]?.hello, false);
  await delay(30_300);
  await until(() => fixture.server.stats().admission.connected === 0);
  assert.equal(fixture.server.stats().authentication.connections, 0);
  assert.equal(fixture.server.stats().peers.length, 0);
  await until(() => socket.destroyed);
});
