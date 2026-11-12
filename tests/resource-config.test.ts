import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { DEFAULT_RESOURCES, resolveResources } from '../packages/domain/src/resources.js';
import { loadServerConfig } from '../packages/config/src/config.js';

test('operator budgets are immutable, independent tightenings of reviewed ceilings', () => {
  assert.deepEqual(resolveResources(), DEFAULT_RESOURCES);
  const requested = { maxConnections: 3, maxPayloadBytes: 4096, dataBudgetBytes: 1000 };
  const limits = resolveResources(requested);
  requested.maxConnections = 64;
  assert.equal(limits.maxConnections, 3); assert.equal(limits.maxPayloadBytes, 4096);
  assert.equal(limits.dataBudgetBytes, 1000); assert.equal(limits.maxUserActiveTasks, 4);
  assert(Object.isFrozen(limits));
});

test('budget validation rejects unknown fields, coercion and expansions before opening resources', () => {
  for (const input of [null, [], 'limits', new Date(), { maxConnections: '4' }, { maxConnections: 0 },
    { maxConnections: -1 }, { maxConnections: 65 }, { maxConnections: 1.5 }, { maxConnections: NaN },
    { maxConnections: Infinity }, { maxConnections: undefined }, { maxPayloadBytes: 4095 },
    { maxInboundMetadataBytes: 8191 }, { diskReserveBytes: 0 }, { dataBudgetBytes: 2 ** 40 },
    { misspelledLimit: 1 }, JSON.parse('{"__proto__":{"maxConnections":1}}')]) {
    assert.throws(() => resolveResources(input), { message: 'RESOURCE_CONFIG_INVALID' });
  }
});

test('server config accepts a bounded resources section and preserves legacy shape when omitted', async t => {
  await fs.mkdir('.runtime', { recursive: true, mode: 0o700 });
  const directory = await fs.mkdtemp('.runtime/budgets-');
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const filename = join(directory, 'server.json');
  const base = { schemaVersion: 1, host: '127.0.0.1', port: 7443, dataDir: './data', certFile: './server.pem', keyFile: './server.key' };
  async function write(value: unknown) { await fs.writeFile(filename, JSON.stringify(value), { mode: 0o600 }); }
  await write(base); assert.equal(Object.hasOwn(await loadServerConfig(filename), 'resources'), false);
  await write({ ...base, resources: { maxConnections: 8, maxPayloadBytes: 8192, flowEventRate: 32, flowEventBurst: 64 } });
  const config = await loadServerConfig(filename);
  assert.equal(config.resources?.maxConnections, 8); assert.equal(config.resources?.maxPayloadBytes, 8192);
  assert.equal(config.resources?.controlRequestRate, 20); assert(Object.isFrozen(config.resources));
  await write({ ...base, resources: DEFAULT_RESOURCES });
  assert.deepEqual((await loadServerConfig(filename)).resources, DEFAULT_RESOURCES);
  for (const resources of [null, [], { maxConnections: 65 }, { connectionRate: 0 }, { maxPayloadByte: 1000 }, { maxPayloadBytes: {} }]) {
    await write({ ...base, resources }); await assert.rejects(loadServerConfig(filename), { code: 'CONFIG_INVALID' });
  }
});
