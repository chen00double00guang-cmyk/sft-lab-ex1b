import Database from 'better-sqlite3';
import { closeSync, constants, fsyncSync, lstatSync, openSync, type Stats } from 'node:fs';

export const MUTEX_FILE = 'owner.mutex';
export class FileMutexError extends Error {
  constructor(readonly code: 'MUTEX_IN_USE' | 'MUTEX_UNSAFE' | 'MUTEX_CLOSE_UNCERTAIN') { super(code); }
}
function safe(info: Stats): void {
  if (!info.isFile() || info.isSymbolicLink() || info.nlink !== 1 || info.uid !== process.getuid?.()
    || (info.mode & 0o7777) !== 0o600 || info.size !== 0) throw new FileMutexError('MUTEX_UNSAFE');
}

/** SQLite's kernel file locks cover processes, threads and PID namespaces.
 * This empty file is permanent: unlinking it could create two lock inodes.
 * No SQL data or journal is written; process death releases the exclusive lease.
 */
export class PrivateFileMutex {
  private closed = false;
  private constructor(private readonly path: string, private readonly identity: Stats,
    private readonly db: Database.Database) {}

  static acquire(path: string): PrivateFileMutex {
    try {
      const fd = openSync(path, constants.O_CREAT | constants.O_EXCL | constants.O_RDWR | constants.O_NOFOLLOW, 0o600);
      try { fsyncSync(fd); } finally { closeSync(fd); }
    }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    }
    let db: Database.Database | undefined;
    try {
      // Never open/close an independent descriptor for an existing mutex:
      // POSIX close could release another SQLite lease in this same process.
      const info = lstatSync(path); safe(info);
      db = new Database(path, { fileMustExist: true, timeout: 0 });
      if (db.pragma('journal_mode=MEMORY', { simple: true }) !== 'memory') throw new FileMutexError('MUTEX_UNSAFE');
      db.exec('BEGIN EXCLUSIVE');
      const after = lstatSync(path); safe(after);
      if (info.dev !== after.dev || info.ino !== after.ino) throw new FileMutexError('MUTEX_UNSAFE');
      return new PrivateFileMutex(path, info, db);
    } catch (error) {
      db?.close();
      if ((error as { code?: string }).code === 'SQLITE_BUSY') throw new FileMutexError('MUTEX_IN_USE');
      throw error;
    }
  }
  close(): void {
    if (this.closed) return; this.closed = true;
    let failure = false;
    try {
      const current = lstatSync(this.path); safe(current);
      if (current.dev !== this.identity.dev || current.ino !== this.identity.ino) failure = true;
    } catch { failure = true; }
    try { this.db.close(); } catch { failure = true; }
    if (failure) throw new FileMutexError('MUTEX_CLOSE_UNCERTAIN');
  }
}
