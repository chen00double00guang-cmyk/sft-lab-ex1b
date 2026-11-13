import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { workerData } from 'node:worker_threads';
import { PrivateTree } from '../../apps/server/src/backup/files.js';
import { SecurityReceipts } from '../../apps/server/src/admin/receipts.js';
import { BackupError, type RestoreCheckRequest } from '../../apps/server/src/backup/types.js';
const request = workerData as RestoreCheckRequest, target = new URL(import.meta.url).searchParams.get('target') ?? 'target';
const close = PrivateTree.prototype.close, seen = new WeakSet<PrivateTree>();
PrivateTree.prototype.close = function() {
  close.call(this);
  if (target === 'target' && this.path === request.config.dataDir && existsSync(join(this.path, 'restore-activating.json')) && !seen.has(this)) {
    seen.add(this); throw new BackupError('BACKUP_CLOSE_UNCERTAIN');
  }
};
const ledgerClose = SecurityReceipts.prototype.close;
SecurityReceipts.prototype.close = async function() { await ledgerClose.call(this);
  if (target === 'ledger' && existsSync(join(request.config.dataDir, 'restore-activating.json'))) throw new BackupError('BACKUP_CLOSE_UNCERTAIN'); };
await import('../../apps/server/src/backup/worker.js');
