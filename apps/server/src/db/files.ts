import type Database from 'better-sqlite3';
import { asFile } from './catalog.js';
import { InspectionCursor } from './inspection-cursor.js';
import { DatabaseError, type FileInspection, type FileInspectionPage } from './types.js';
import { identifier, integer, object } from './validation.js';

type FileRow = {
  id: string; dir_id: string; name: string; name_key: string; object_id: string; version: string; size: string;
  sha256: string; owner_id: string; committed_at_ms: number; status: FileInspection['status'];
  requested_at_ms: number | null; completed_at_ms: number | null;
  staging_transfer_id: string | null;
};
const select = `SELECT f.*,r.requested_at_ms,r.completed_at_ms,
  (SELECT t.id FROM transfers t WHERE t.direction='upload' AND t.file_id=f.id AND t.cleanup_pending=1 LIMIT 1) AS staging_transfer_id
  FROM files f LEFT JOIN file_retirements r ON r.file_id=f.id`;

function inspection(row: FileRow): FileInspection {
  try {
    identifier(row.owner_id);
    if (row.staging_transfer_id !== null) identifier(row.staging_transfer_id);
    if (!['AVAILABLE', 'UNAVAILABLE', 'RETIRED'].includes(row.status)) throw new Error();
    if (row.requested_at_ms !== null) {
      integer(row.requested_at_ms, row.committed_at_ms, Number.MAX_SAFE_INTEGER);
      if (row.completed_at_ms !== null) integer(row.completed_at_ms, row.requested_at_ms, Number.MAX_SAFE_INTEGER);
      if (row.status !== (row.completed_at_ms === null ? 'UNAVAILABLE' : 'RETIRED')) throw new Error();
    }
  } catch { throw new DatabaseError('DB_CORRUPT'); }
  return { file: asFile(row), ownerId: row.owner_id, status: row.status, stagingTransferId: row.staging_transfer_id,
    retirement: row.requested_at_ms === null ? null : { requestedAtMs: row.requested_at_ms, completedAtMs: row.completed_at_ms } };
}

/** Persistent deletion permission is distinct from a damaged/unavailable object. */
export class FileStore {
  private readonly cursors = new InspectionCursor();
  constructor(private readonly db: Database.Database,
    private readonly audit: (event: string, ownerId: string, fileId: string) => void,
    private readonly invalidateDownloads: (fileId: string) => number) {}

  private get(fileId: string): FileRow {
    const row = this.db.prepare(`${select} WHERE f.id=?`).get(fileId) as FileRow | undefined;
    if (!row) throw new DatabaseError('DB_NOT_FOUND');
    inspection(row); return row;
  }

  lookup(input: unknown): FileInspection {
    const data = object(input, ['fileId']); return inspection(this.get(identifier(data.fileId)));
  }

  retire(input: unknown): { file: FileInspection; invalidatedDownloads: number } {
    const data = object(input, ['fileId']), fileId = identifier(data.fileId);
    return this.db.transaction(() => {
      const row = this.get(fileId);
      if (row.status === 'RETIRED') return { file: inspection(row), invalidatedDownloads: 0 };
      if (row.requested_at_ms === null) {
        const now = Math.max(Date.now(), row.committed_at_ms);
        this.db.prepare('INSERT INTO file_retirements(file_id,requested_at_ms,completed_at_ms) VALUES(?,?,NULL)').run(fileId, now);
        this.db.prepare("UPDATE files SET status='UNAVAILABLE' WHERE id=?").run(fileId);
        const invalidatedDownloads = this.invalidateDownloads(fileId);
        this.audit('FILE_RETIREMENT_REQUESTED', row.owner_id, fileId);
        return { file: inspection(this.get(fileId)), invalidatedDownloads };
      }
      return { file: inspection(row), invalidatedDownloads: this.invalidateDownloads(fileId) };
    }).immediate();
  }

  complete(input: unknown): { file: FileInspection; releasedBytes: string } {
    const data = object(input, ['fileId', 'objectId', 'version', 'size', 'sha256']);
    const fileId = identifier(data.fileId), objectId = identifier(data.objectId);
    return this.db.transaction(() => {
      const row = this.get(fileId);
      if (row.object_id !== objectId || row.version !== data.version || row.size !== data.size || row.sha256 !== data.sha256) throw new DatabaseError('RETIREMENT_MISMATCH');
      if (row.requested_at_ms === null) throw new DatabaseError('RETIREMENT_NOT_REQUESTED');
      if (row.completed_at_ms !== null) return { file: inspection(row), releasedBytes: '0' };
      if (row.staging_transfer_id !== null) throw new DatabaseError('RETIREMENT_STAGING_PENDING');
      this.db.prepare('UPDATE file_retirements SET completed_at_ms=? WHERE file_id=?').run(Math.max(Date.now(), row.requested_at_ms), fileId);
      this.db.prepare("UPDATE files SET status='RETIRED' WHERE id=?").run(fileId);
      this.audit('FILE_RETIRED', row.owner_id, fileId);
      return { file: inspection(this.get(fileId)), releasedBytes: row.size };
    }).immediate();
  }

  inspect(input: unknown, debts = false, sweep = false): FileInspectionPage {
    const data = object(input, [], ['cursor', 'limit']), limit = integer(data.limit ?? (debts ? 100 : 10), 1, debts ? 100 : 10);
    const scope = sweep ? 'retirement-sweep' : debts ? 'retirement-debts' : 'files', position = this.cursors.decode(data.cursor, scope);
    return this.db.transaction(() => {
      const rows = this.db.prepare(debts
        ? `${select} WHERE r.completed_at_ms IS NULL AND r.file_id IS NOT NULL AND (r.requested_at_ms,r.file_id)>(?,?) ORDER BY r.requested_at_ms,r.file_id LIMIT ?`
        : `${select} WHERE (f.committed_at_ms,f.id)>(?,?) ORDER BY f.committed_at_ms,f.id LIMIT ?`)
        .all(position.time, position.id, limit + Number(!sweep)) as FileRow[];
      const files: FileInspection[] = []; let last: FileRow | undefined;
      for (const row of rows.slice(0, limit)) {
        const item = inspection(row);
        // Internal debt batches are bounded by 100; only public pages use the wire envelope.
        if (!debts && Buffer.byteLength(JSON.stringify({ files: [...files, item], nextCursor: 'A'.repeat(512) })) + 3072 > 16 * 1024) break;
        files.push(item); last = row;
      }
      if (!files.length && rows.length) throw new DatabaseError('METADATA_TOO_LARGE');
      return { files, nextCursor: last && (sweep ? files.length === limit : files.length < rows.length)
        ? this.cursors.encode(scope, { time: debts ? last.requested_at_ms! : last.committed_at_ms, id: last.id }) : null };
    })();
  }
}
