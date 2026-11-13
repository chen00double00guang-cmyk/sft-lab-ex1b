import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { chmod, mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { after, before, test } from 'node:test';
import { loadClientProfile, loadServerConfig } from '../packages/config/src/config.js';

let directory: string;
const server = { schemaVersion: 1, host: '127.0.0.1', port: 7443,
  dataDir: '../data', certFile: '../secrets/server.pem', keyFile: '../secrets/server.key' };
const client = { schemaVersion: 1, id: randomUUID(), displayName: '本机实验', host: 'localhost', port: 7443,
  servername: 'localhost', caFile: '../trust/ca.pem', crlFile: '../trust/crl.pem' };

before(async () => {
  await mkdir('.runtime', { recursive: true, mode: 0o700 });
  directory = await mkdtemp(resolve('.runtime/config-test-'));
});
after(async () => { await rm(directory, { recursive: true, force: true }); });

async function config(contents: string | Buffer): Promise<string> {
  const filename = join(directory, `${randomUUID()}.json`);
  await writeFile(filename, contents, { flag: 'wx', mode: 0o600 });
  return filename;
}

test('server and client paths resolve against configuration directory, independently of cwd', async () => {
  const serverFile = await config(JSON.stringify({ ...server, dataDir: '../data/sub/..', host: '::1' }));
  const loadedServer = await loadServerConfig(serverFile);
  assert.equal(loadedServer.dataDir, resolve(directory, '../data'));
  assert.equal(loadedServer.keyFile, resolve(directory, '../secrets/server.key'));
  assert.equal(loadedServer.host, '::1');
  assert(Object.isFrozen(loadedServer));
  const clientFile = await config(JSON.stringify({ ...client, id: client.id.toUpperCase(), displayName: '🔒'.repeat(64) }));
  const profile = await loadClientProfile(clientFile);
  assert.equal(profile.caFile, resolve(directory, '../trust/ca.pem'));
  assert.equal(profile.crlFile, resolve(directory, '../trust/crl.pem'));
  assert.equal(profile.id, client.id);
  assert.equal([...profile.displayName].length, 64);
  assert(Object.isFrozen(profile));
});
test('independent security state is an explicit normalized configuration path with no control characters', async () => {
  const configFile = await config(JSON.stringify({ ...server, securityStateDir: '../security' }));
  assert.equal((await loadServerConfig(configFile)).securityStateDir, resolve(directory, '../security'));
  for (const value of ['', 2, '\u0000security']) await assert.rejects(loadServerConfig(await config(JSON.stringify({ ...server, securityStateDir: value }))), { code: 'CONFIG_INVALID' });
});

test('configuration accepts exactly 16 KiB but rejects larger files before parsing', async () => {
  const encoded = JSON.stringify(server);
  const boundary = await config(encoded + ' '.repeat(16 * 1024 - Buffer.byteLength(encoded)));
  assert.equal((await loadServerConfig(boundary)).port, 7443);
  await assert.rejects(loadServerConfig(await config(Buffer.alloc(16 * 1024 + 1, 32))), { code: 'CONFIG_TOO_LARGE' });
});

test('duplicate and escaped duplicate keys, malformed UTF-8, BOM, nesting and trailing input are rejected', async () => {
  for (const contents of [
    JSON.stringify(server).replace('"port":7443', '"port":7443,"port":7444'),
    JSON.stringify(server).replace('"port":7443', String.raw`"port":7443,"\u0070ort":7444`),
    Buffer.from([0xff, 0xfe]), '\ufeff' + JSON.stringify(server),
    JSON.stringify({ ...server, port: { value: 7443 } }), JSON.stringify(server) + '{}', '', 'null', '[]',
  ]) {
    await assert.rejects(loadServerConfig(await config(contents)), { code: 'CONFIG_INVALID' });
  }
});

test('server schema rejects unknown fields, non-loopback hosts, invalid ports, versions and paths', async () => {
  for (const patch of [
    { extra: true }, { host: '0.0.0.0' }, { host: 'localhost' }, { host: '192.168.1.1' },
    { port: 0 }, { port: 65536 }, { port: 1.5 }, { port: '7443' },
    { schemaVersion: 2 }, { schemaVersion: '1' }, { dataDir: '' }, { keyFile: '\u0000secret' },
  ]) await assert.rejects(loadServerConfig(await config(JSON.stringify({ ...server, ...patch }))), { code: 'CONFIG_INVALID' });
  const { certFile: _unused, ...missing } = server;
  await assert.rejects(loadServerConfig(await config(JSON.stringify(missing))), { code: 'CONFIG_INVALID' });
});
test('maintenance socket paths stay bounded and container configuration cannot relocate the private endpoint', async () => {
  const path = '/private/tmp/sft-config-test/admin.sock';
  assert.equal((await loadServerConfig(await config(JSON.stringify({ ...server, adminSocketFile: path })))).adminSocketFile, path);
  await assert.rejects(loadServerConfig(await config(JSON.stringify({ ...server, adminSocketFile: '/tmp/' + 'x'.repeat(100) }))), { code: 'CONFIG_INVALID' });
  await assert.rejects(loadServerConfig(await config(JSON.stringify({ ...server, host: '0.0.0.0', listenScope: 'container', adminSocketFile: path }))), { code: 'CONFIG_INVALID' });
  assert.equal((await loadServerConfig(await config(JSON.stringify({ ...server, host: '0.0.0.0', listenScope: 'container', adminSocketFile: '/run/app/admin.sock' })))).adminSocketFile, '/run/app/admin.sock');
});

test('client schema requires a UUID, bounded display name, loopback endpoint, CRL and localhost servername', async () => {
  for (const patch of [
    { extra: true }, { id: 'not-uuid' }, { displayName: '' }, { displayName: ' '.repeat(4) },
    { displayName: 'x'.repeat(65) }, { displayName: 'line\nbreak' }, { host: 'remote.invalid' },
    { servername: '127.0.0.1' }, { servername: '' }, { crlFile: '' }, { caFile: 1 }, { port: -1 },
  ]) await assert.rejects(loadClientProfile(await config(JSON.stringify({ ...client, ...patch }))), { code: 'CONFIG_INVALID' });
  const { crlFile: _unused, ...missing } = client;
  await assert.rejects(loadClientProfile(await config(JSON.stringify(missing))), { code: 'CONFIG_INVALID' });
  for (const host of ['127.0.0.1', '::1', 'localhost']) {
    assert.equal((await loadClientProfile(await config(JSON.stringify({ ...client, host })))).host, host);
  }
});

test('configuration loaders refuse symlinks, directories and writable-by-others files', async () => {
  const original = await config(JSON.stringify(server));
  const link = join(directory, 'linked.json');
  await symlink(original, link);
  await assert.rejects(loadServerConfig(link), { code: 'CONFIG_UNREADABLE' });
  await assert.rejects(loadServerConfig(directory), { code: 'CONFIG_FILE_UNSAFE' });
  await chmod(original, 0o666);
  await assert.rejects(loadServerConfig(original), { code: 'CONFIG_FILE_UNSAFE' });
  await chmod(original, 0o600);
  assert.equal((await loadServerConfig(original)).port, 7443);
});
