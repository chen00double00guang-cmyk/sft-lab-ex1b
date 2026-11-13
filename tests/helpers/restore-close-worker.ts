import { workerData } from 'node:worker_threads';
import { PrivateTree } from '../../apps/server/src/backup/files.js';
import { BackupError, type RestoreRequest } from '../../apps/server/src/backup/types.js';
import { SecurityReceipts } from '../../apps/server/src/admin/receipts.js';
import { join } from 'node:path';
const request = workerData as RestoreRequest, close = PrivateTree.prototype.close, reported = new WeakSet<PrivateTree>();
const target = new URL(import.meta.url).searchParams.get('target') ?? 'target';
PrivateTree.prototype.close = function() {
  close.call(this);
  if (this.path === (target === 'source' ? join(request.root, request.snapshotId) : target === 'target' ? request.config.dataDir : '')
    && !reported.has(this)) { reported.add(this); throw new BackupError('BACKUP_CLOSE_UNCERTAIN'); }
};
const ledgerClose = SecurityReceipts.prototype.close;
SecurityReceipts.prototype.close = async function() { await ledgerClose.call(this); if (target === 'ledger') throw new BackupError('BACKUP_CLOSE_UNCERTAIN'); };
await import('../../apps/server/src/backup/worker.js');
