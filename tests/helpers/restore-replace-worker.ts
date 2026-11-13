import { copyFileSync, renameSync, chmodSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { PrivateTree } from '../../apps/server/src/backup/files.js';
const copy = PrivateTree.prototype.copy;
let replaced = false;
PrivateTree.prototype.copy = function(...args) {
  if (!replaced && args[0].startsWith('data/objects/')) {
    replaced = true; const path = join(this.path, args[0]), alias = join(dirname(dirname(this.path)), 'replaced-source-object');
    renameSync(path, alias); copyFileSync(alias, path); chmodSync(path, 0o600);
  }
  return copy.apply(this, args);
};
await import('../../apps/server/src/backup/worker.js');
