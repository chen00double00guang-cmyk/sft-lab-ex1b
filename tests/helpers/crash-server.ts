/** Test-only process: hold one real persistence boundary until the parent sends SIGKILL. */
import { join } from 'node:path';
import { DatabaseClient } from '../../apps/server/src/db/client.js';
import type { DbCommand, DbCommands } from '../../apps/server/src/db/types.js';
import { SftServer } from '../../apps/server/src/server.js';
import { loadServerConfig } from '../../packages/config/src/config.js';
import { loadServerIdentity } from '../../packages/security/src/index.js';
import { ServerFiles } from '../../packages/storage/src/server-files.js';

const config = await loadServerConfig(process.argv[2]!);
const point = process.argv[3];
if (!process.send || !['none', 'checkpoint', 'before-intent', 'after-intent', 'after-object', 'after-metadata', 'after-cleanup'].includes(point!)) {
  throw new Error('Test harness requires IPC and an explicit boundary');
}
let reached = false;
async function hold(boundary: string, transferId: string): Promise<void> {
  if (point !== boundary || reached) return;
  reached = true;
  process.send!({ kind: 'boundary', boundary, transferId, pid: process.pid });
  await new Promise<void>(() => {});
}

const database = new DatabaseClient(join(config.dataDir, 'metadata/metadata.db'));
const call = database.call.bind(database);
database.call = async function<K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input']): Promise<DbCommands[K]['output']> {
  const transferId = input && typeof input === 'object' && 'transferId' in input ? String(input.transferId) : '';
  if (command === 'tasks.committing') await hold('before-intent', transferId);
  const result = await call(command, input);
  if (command === 'tasks.checkpoint') await hold('checkpoint', transferId);
  if (command === 'tasks.committing') await hold('after-intent', transferId);
  if (command === 'tasks.commitUpload') await hold('after-metadata', transferId);
  return result;
};
const publish = ServerFiles.prototype.publish;
ServerFiles.prototype.publish = async function(...args: Parameters<ServerFiles['publish']>) {
  const result = await publish.apply(this, args);
  await hold('after-object', args[0]);
  return result;
};
const removeStaging = ServerFiles.prototype.removeStaging;
ServerFiles.prototype.removeStaging = async function(transferId: string) {
  const result = await removeStaging.call(this, transferId);
  await hold('after-cleanup', transferId);
  return result;
};
const identity = await loadServerIdentity(config);
const server = new SftServer({ ...config, port: 0, identity, database });
const address = await server.start();
process.send({ kind: 'ready', ...address, pid: process.pid });
let stopping = false;
process.on('SIGTERM', () => {
  if (stopping) return;
  stopping = true;
  void (async () => {
    await server.stop(); await database.close(); identity.key.fill(0);
    process.disconnect();
  })().catch(() => { process.exitCode = 1; process.disconnect(); });
});
