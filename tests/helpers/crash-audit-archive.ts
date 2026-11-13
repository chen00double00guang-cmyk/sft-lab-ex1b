import Database from 'better-sqlite3';
import { AuditArchive } from '../../apps/server/src/db/audit-archive.js';

const path = process.argv[2]!, boundary = process.argv[3]!;
const db = new Database(path); db.pragma('journal_mode=WAL'); db.pragma('synchronous=FULL');
try {
  const archive = new AuditArchive(db, path, { boundary: phase => {
    if (phase !== boundary) return;
    process.send?.({ phase, pid: process.pid });
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0);
  } });
  archive.archiveBatch(); archive.close(); db.close(); process.exit(2);
} catch { process.send?.({ failed: true }); process.exit(1); }
