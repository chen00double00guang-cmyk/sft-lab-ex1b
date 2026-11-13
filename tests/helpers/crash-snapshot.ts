import fs from 'node:fs/promises';
import { PrivateTree } from '../../apps/server/src/backup/files.js';
import { executeBackup } from '../../apps/server/src/backup/snapshot.js';
import type { SnapshotRequest } from '../../apps/server/src/backup/types.js';

const request = JSON.parse(await fs.readFile(process.argv[2]!, 'utf8')) as SnapshotRequest;
const write = PrivateTree.prototype.write;
PrivateTree.prototype.write = function(path, bytes) {
  if (path === 'COMPLETE.json') { process.stdout.write('SNAPSHOT_BEFORE_COMPLETE\n'); process.kill(process.pid, 'SIGKILL'); }
  return write.call(this, path, bytes);
};
await executeBackup(request);
