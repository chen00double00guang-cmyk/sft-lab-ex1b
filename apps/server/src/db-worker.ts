import { parentPort, workerData } from 'node:worker_threads';
import Database from 'better-sqlite3';

const port = parentPort;
if (!port) throw new Error('Database worker requires a parent');
const input: unknown = workerData;
if (!input || typeof input !== 'object' || !('path' in input) || typeof input.path !== 'string') throw new Error('Invalid database path');
try {
  const db = new Database(input.path);
  db.pragma('foreign_keys = ON');
  db.pragma('journal_mode = WAL');
  db.pragma('synchronous = FULL');
  db.exec('CREATE TABLE IF NOT EXISTS platform_probe (id INTEGER PRIMARY KEY CHECK(id = 1), runs INTEGER NOT NULL)');
  const increment = db.transaction(() => {
    db.prepare('INSERT INTO platform_probe (id,runs) VALUES (1,1) ON CONFLICT(id) DO UPDATE SET runs=runs+1').run();
  });
  increment();
  const row = db.prepare('SELECT runs FROM platform_probe WHERE id=?').get(1) as { runs: number };
  const result = { runs: row.runs, sqliteVersion: db.prepare('SELECT sqlite_version() AS version').get(), journalMode: db.pragma('journal_mode', { simple: true }), synchronous: db.pragma('synchronous', { simple: true }), integrity: db.pragma('quick_check', { simple: true }) };
  db.close();
  port.postMessage({ ok: true, ...result });
} catch (error) {
  port.postMessage({ ok: false, error: error instanceof Error ? error.message : 'Database probe failed' });
}
