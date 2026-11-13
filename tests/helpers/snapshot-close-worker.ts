import { PrivateTree } from '../../apps/server/src/backup/files.js';
import { BackupError } from '../../apps/server/src/backup/types.js';
import { workerData } from 'node:worker_threads';
const target = new URL(import.meta.url).searchParams.get('target');
const closed = PrivateTree.prototype.close, reported = new WeakSet<PrivateTree>();
PrivateTree.prototype.close = function() {
  closed.call(this);
  if ((target === 'source' ? this.path === (workerData as { dataDir: string }).dataDir : this.path.includes('/.partial-'))
    && !reported.has(this)) { reported.add(this); throw new BackupError('BACKUP_CLOSE_UNCERTAIN'); }
};
await import('../../apps/server/src/backup/worker.js');
