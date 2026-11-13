import { parentPort, workerData } from 'node:worker_threads';
import { executeBackup } from './snapshot.js';
import { executeRestore } from './restore.js';
import { checkRestored } from './check.js';
import { BackupError, type BackupRequest } from './types.js';

const port = parentPort;
if (!port) throw new Error('Backup Worker requires a parent');
try { const request = workerData as BackupRequest;
  port.postMessage({ ok: true, result: await (request.command === 'restore' ? executeRestore(request)
    : request.command === 'restore.check' || request.command === 'restore.activate' ? checkRestored(request) : executeBackup(request)) }); }
catch (error) {
  const native = (error as NodeJS.ErrnoException | null)?.code;
  const code = error instanceof BackupError ? error.code : typeof native === 'string' && /^(?:RECEIPT|AUDIT|RESTORE)_[A-Z0-9_]{1,48}$/.test(native) ? native : native === 'ENOSPC' || native === 'EDQUOT' ? 'BACKUP_DISK_FULL'
    : ['EACCES', 'EPERM', 'ELOOP', 'ENOTDIR'].includes(String(native)) ? 'BACKUP_UNSAFE_PATH' : 'BACKUP_FAILED';
  port.postMessage({ ok: false, code });
} finally { port.close(); }
