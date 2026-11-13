import { parentPort, workerData } from 'node:worker_threads';
import { executeBackup } from './snapshot.js';
import { BackupError, type BackupRequest } from './types.js';

const port = parentPort;
if (!port) throw new Error('Backup Worker requires a parent');
try { port.postMessage({ ok: true, result: await executeBackup(workerData as BackupRequest) }); }
catch (error) {
  const native = (error as NodeJS.ErrnoException | null)?.code;
  const code = error instanceof BackupError ? error.code : native === 'ENOSPC' || native === 'EDQUOT' ? 'BACKUP_DISK_FULL'
    : ['EACCES', 'EPERM', 'ELOOP', 'ENOTDIR'].includes(String(native)) ? 'BACKUP_UNSAFE_PATH' : 'BACKUP_FAILED';
  port.postMessage({ ok: false, code });
} finally { port.close(); }
