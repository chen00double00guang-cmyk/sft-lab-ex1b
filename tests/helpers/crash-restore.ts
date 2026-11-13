import fs from 'node:fs/promises';
import { PrivateTree } from '../../apps/server/src/backup/files.js';
import { executeRestore } from '../../apps/server/src/backup/restore.js';
import type { RestoreRequest } from '../../apps/server/src/backup/types.js';

const request = JSON.parse(await fs.readFile(process.argv[2]!, 'utf8')) as RestoreRequest, copy = PrivateTree.prototype.copy;
PrivateTree.prototype.copy = function(...args) {
  const result = copy.apply(this, args);
  if (args[0] === 'data/metadata/metadata.db') { process.stdout.write('RESTORE_PAYLOAD_AFTER_DURABLE_HOLD\n'); process.kill(process.pid, 'SIGKILL'); }
  return result;
};
await executeRestore(request);
