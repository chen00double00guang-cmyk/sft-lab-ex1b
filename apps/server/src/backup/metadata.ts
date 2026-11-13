import Sqlite from 'better-sqlite3';
import { join } from 'node:path';
import { identifier, integer } from '../db/validation.js';
import { BackupError, SNAPSHOT_MAX_FILES } from './types.js';
import { close, PrivateTree, privateFile, same } from './files.js';
import { fsyncSync, openSync, constants, fstatSync } from 'node:fs';

export interface ReferencedFile { path: string; bytes: number; sha256: string; prefix?: boolean }
export interface SnapshotRecipe { objects: ReferencedFile[]; uploads: ReferencedFile[] }
const digest = (input: unknown): string => {
  if (typeof input !== 'string' || !/^[a-f0-9]{64}$/.test(input)) throw new BackupError('BACKUP_METADATA_INVALID'); return input;
};
function count(db: Sqlite.Database, sql: string): number { return (db.prepare(sql).get() as { n: number }).n; }
function closeDatabase(db: Sqlite.Database): void { try { db.close(); } catch { throw new BackupError('BACKUP_CLOSE_UNCERTAIN'); } }

/** Inspect the immutable API-produced database, never a query supplied by a
 * maintenance client. Transitional owners must finish before the snapshot.
 */
export function recipe(db: Sqlite.Database): SnapshotRecipe {
  if (db.pragma('user_version', { simple: true }) !== 8 || db.pragma('quick_check', { simple: true }) !== 'ok'
    || (db.pragma('foreign_key_check') as unknown[]).length !== 0) throw new BackupError('BACKUP_METADATA_INVALID');
  if (count(db, "SELECT COUNT(*) AS n FROM transfers WHERE connection_id IS NOT NULL OR state IN ('PREPARING','READY','TRANSFERRING','VERIFYING','COMMITTING','PAUSING')")
    || count(db, 'SELECT COUNT(*) AS n FROM transfer_reset_intents')
    || count(db, 'SELECT COUNT(*) AS n FROM file_retirements WHERE completed_at_ms IS NULL')
    || count(db, "SELECT COUNT(*) AS n FROM transfers WHERE cleanup_pending=1 AND NOT(direction='upload' AND resume_enabled=1 AND state IN ('PAUSED','INTERRUPTED'))")
    || count(db, "SELECT COUNT(*) AS n FROM transfers WHERE state IN ('PAUSED','INTERRUPTED') AND resume_enabled<>1")) throw new BackupError('BACKUP_NOT_QUIESCENT');
  const files = db.prepare("SELECT object_id,size,sha256 FROM files WHERE status='AVAILABLE' ORDER BY object_id LIMIT ?").all(SNAPSHOT_MAX_FILES + 1) as { object_id: string; size: string; sha256: string }[];
  if (files.length > SNAPSHOT_MAX_FILES) throw new BackupError('BACKUP_LIMIT');
  const objects = files.map(row => {
    const id = identifier(row.object_id);
    if (!/^(0|[1-9][0-9]*)$/.test(row.size)) throw new BackupError('BACKUP_METADATA_INVALID');
    return { path: `objects/${id.slice(0, 2)}/${id}`, bytes: integer(Number(row.size), 0, 2 * 1024 ** 3), sha256: digest(row.sha256) };
  });
  const unfinished = db.prepare("SELECT id,durable_offset,durable_prefix_sha256 FROM transfers WHERE direction='upload' AND state IN ('PAUSED','INTERRUPTED') ORDER BY id LIMIT 201").all() as
    { id: string; durable_offset: number; durable_prefix_sha256: string }[];
  if (unfinished.length > 200) throw new BackupError('BACKUP_LIMIT');
  const uploads = unfinished.map(row => ({ path: `staging/${identifier(row.id)}.part`, bytes: integer(row.durable_offset, 0, 2 * 1024 ** 3), sha256: digest(row.durable_prefix_sha256), prefix: true }));
  return { objects, uploads };
}

/** Dedicated backup Worker. No metadata-store command or SQL proxy is added. */
export async function backupMetadata(source: PrivateTree, target: PrivateTree): Promise<SnapshotRecipe> {
  const sourceLeaf = 'metadata/metadata.db', destination = 'data/metadata/metadata.db';
  const sourceIdentity = source.identity(sourceLeaf); target.write(destination, Buffer.alloc(0)); const targetIdentity = target.identity(destination);
  const db = new Sqlite(join(source.path, sourceLeaf), { readonly: true, fileMustExist: true });
  try { db.pragma('busy_timeout=2000'); await db.backup(join(target.path, destination), { progress: () => 100 }); }
  finally { closeDatabase(db); }
  const current = source.identity(sourceLeaf);
  if (!same(sourceIdentity, current) || sourceIdentity.size !== current.size || sourceIdentity.mtimeMs !== current.mtimeMs
    || sourceIdentity.ctimeMs !== current.ctimeMs || !same(targetIdentity, target.identity(destination))) throw new BackupError('BACKUP_UNSAFE_PATH');
  const snapshot = new Sqlite(join(target.path, destination), { fileMustExist: true });
  let selected: SnapshotRecipe;
  try {
    snapshot.pragma('journal_mode=DELETE'); snapshot.pragma('synchronous=FULL');
    selected = recipe(snapshot);
  } finally { closeDatabase(snapshot); }
  const fd = openSync(join(target.path, destination), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try { const held = fstatSync(fd), named = target.identity(destination); privateFile(held);
    if (!same(held, named) || held.size !== named.size) throw new BackupError('BACKUP_UNSAFE_PATH'); fsyncSync(fd); }
  finally { close(fd); }
  target.sync('data/metadata'); return selected;
}
export function inspectMetadata(tree: PrivateTree): SnapshotRecipe {
  tree.identity('data/metadata/metadata.db'); const db = new Sqlite(join(tree.path, 'data/metadata/metadata.db'), { readonly: true, fileMustExist: true });
  try { if (db.pragma('journal_mode', { simple: true }) !== 'delete') throw new BackupError('BACKUP_METADATA_INVALID'); return recipe(db); }
  finally { closeDatabase(db); }
}
