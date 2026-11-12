import { parentPort, workerData } from 'node:worker_threads';
import { MetadataStore, safeDatabaseCode } from './store.js';
import type { DbRequest, DbResponse } from './types.js';
import { resolveResources } from '../../../../packages/domain/src/resources.js';

const port = parentPort;
if (!port) throw new Error('Database Worker needs a parent');
const data: unknown = workerData;
if (!data || typeof data !== 'object' || !('path' in data) || typeof data.path !== 'string') throw new Error('Invalid database configuration');
let store: MetadataStore;
try {
  // Structured cloning is not validation: reject invalid budgets before opening storage.
  const resources = resolveResources('resources' in data ? data.resources : undefined);
  store = await MetadataStore.open(data.path, resources);
  port.postMessage({ ready: true });
  port.on('message', (value: unknown) => {
    if (!value || typeof value !== 'object' || !('id' in value) || typeof value.id !== 'number' || !Number.isSafeInteger(value.id) || value.id < 1 || !('command' in value) || !('input' in value) || Object.keys(value).length !== 3) {
      port.postMessage({ fatal: 'DB_BAD_REQUEST' });
      store.close();
      port.close();
      return;
    }
    const request = value as DbRequest;
    let response: DbResponse;
    try { response = { id: request.id, ok: true, result: store.execute(request) }; }
    catch (error) { response = { id: request.id, ok: false, code: safeDatabaseCode(error) }; }
    port.postMessage(response);
    if (request.command === 'close') port.close();
  });
} catch (error) {
  port.postMessage({ fatal: safeDatabaseCode(error) });
  port.close();
}
