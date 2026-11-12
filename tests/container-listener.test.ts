import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { loadServerConfig, validateServerListener } from '../packages/config/src/config.js';
import { SftServer, type ServerOptions } from '../apps/server/src/server.js';

test('container wildcard listener requires an explicit matching scope; legacy loopback stays unchanged', async () => {
  await mkdir('.runtime', { recursive: true, mode: 0o700 });
  const directory = await mkdtemp(resolve('.runtime/container-config-test-'));
  const file = join(directory, 'server.json');
  const config = { schemaVersion: 1, host: '0.0.0.0', listenScope: 'container', port: 7443,
    dataDir: '/data', certFile: '/run/secrets/sft/server.pem', keyFile: '/run/secrets/sft/server.key' };
  try {
    await writeFile(file, JSON.stringify(config), { mode: 0o600 });
    const loaded = await loadServerConfig(file); assert.equal(loaded.host, '0.0.0.0'); assert.equal(loaded.listenScope, 'container');
    for (const patch of [{ listenScope: undefined }, { listenScope: 'host' }, { listenScope: true },
      { listenScope: null }, { host: '::' }, { host: '127.0.0.1' }, { host: '192.168.1.1' }, { extra: true }]) {
      await writeFile(file, JSON.stringify({ ...config, ...patch }));
      await assert.rejects(loadServerConfig(file), { code: 'CONFIG_INVALID' });
    }
    for (const host of ['127.0.0.1', '::1']) {
      await writeFile(file, JSON.stringify({ ...config, host, listenScope: undefined }));
      const loopback = await loadServerConfig(file); assert.equal(loopback.host, host); assert.equal(Object.hasOwn(loopback, 'listenScope'), false);
    }
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('direct SftServer construction cannot bypass listener restrictions', () => {
  assert.doesNotThrow(() => validateServerListener('0.0.0.0', 'container'));
  for (const options of [{ host: '0.0.0.0' }, { host: '0.0.0.0', listenScope: 'host' },
    { host: '::', listenScope: 'container' }, { host: '192.168.1.1', listenScope: 'container' },
    { host: '127.0.0.1', listenScope: 'container' }, { listenScope: 'container' }]) {
    assert.throws(() => new SftServer(options as unknown as ServerOptions), { code: 'CONFIG_INVALID' });
  }
});
