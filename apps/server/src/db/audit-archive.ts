import type Database from 'better-sqlite3';
import { createHash, randomUUID } from 'node:crypto';
import { closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readSync, readdirSync, realpathSync,
  renameSync, unlinkSync, writeSync, type Stats } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { parseStrictJson } from '../../../../packages/protocol/src/strict-json.js';
import { DatabaseError } from './types.js';
import { identifier, integer, object } from './validation.js';

export const AUDIT_MAX_BYTES = 128 * 1024 ** 2;
export const AUDIT_WARNING_BYTES = 64 * 1024 ** 2;
export const AUDIT_ORDINARY_STOP_BYTES = AUDIT_MAX_BYTES - 4 * 1024 ** 2;
export const AUDIT_RETENTION_MS = 7 * 86400000;
export const AUDIT_BATCH_ROWS = 1000;
export const AUDIT_ARCHIVE_BYTES = 1024 ** 2;
const maxFiles = 4096, maxArchivePrune = 8, lineLimit = 1024;
const namePattern = /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.(jsonl|pending|partial)$/;
const rowKeys = ['id', 'occurred_at', 'event', 'user_id', 'attempt_id', 'connection_id', 'code', 'key_id', 'file_id'] as const;
const columns = rowKeys.join(',');
const token = /^[A-Z][A-Z0-9_]{0,63}$/;
const same = (a: Stats, b: Stats) => a.dev === b.dev && a.ino === b.ino;
const unchanged = (a: Stats, b: Stats) => same(a, b) && a.size === b.size && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs;
const missing = (error: unknown) => (error as NodeJS.ErrnoException | null)?.code === 'ENOENT';
function unsafe(): never { throw new DatabaseError('AUDIT_STATE_UNSAFE'); }
const hash = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex');
interface AuditRow { id: number; occurred_at: number; event: string; user_id: string | null; attempt_id: string | null;
  connection_id: string | null; code: string; key_id: string | null; file_id: string | null }
interface Header { kind: 'header'; version: 1; archiveId: string; records: number; firstId: number; lastId: number;
  archivedAtMs: number; minOccurredAtMs: number; maxOccurredAtMs: number }
interface Archive { header: Header; rows: AuditRow[]; digest: string }
interface Saved { name: string; header: Header; digest: string; identity: Stats }
export interface AuditArchiveStatus { liveBytes: number; liveRows: number; archiveBytes: number; archiveFiles: number; totalBytes: number;
  warningBytes: number; stopOrdinaryBytes: number; hardLimitBytes: number; retentionMs: number; warning: boolean; ordinaryBlocked: boolean; overLimit: boolean }
/** Trusted seams stay inside tests/Worker setup, never service configuration. */
export interface AuditArchiveOptions { now?: () => number; boundary?: (name: 'published' | 'deleted') => void }

function row(input: unknown): AuditRow {
  const value = object(input, rowKeys);
  if (typeof value.event !== 'string' || !token.test(value.event) || typeof value.code !== 'string' || !token.test(value.code)) unsafe();
  const nullable = (inputId: unknown) => inputId === null ? null : identifier(inputId);
  return { id: integer(value.id, 1, Number.MAX_SAFE_INTEGER), occurred_at: integer(value.occurred_at, 0, Number.MAX_SAFE_INTEGER),
    event: value.event, user_id: nullable(value.user_id), attempt_id: nullable(value.attempt_id), connection_id: nullable(value.connection_id),
    code: value.code, key_id: nullable(value.key_id), file_id: nullable(value.file_id) };
}
function encode(archiveId: string, rows: AuditRow[], now: number): Buffer {
  const header: Header = { kind: 'header', version: 1, archiveId, records: rows.length, firstId: rows[0]!.id, lastId: rows.at(-1)!.id,
    archivedAtMs: now, minOccurredAtMs: Math.min(...rows.map(value => value.occurred_at)), maxOccurredAtMs: Math.max(...rows.map(value => value.occurred_at)) };
  const lines = [header, ...rows.map(value => ({ kind: 'event', ...value }))].map(value => `${JSON.stringify(value)}\n`);
  if (lines.some(line => Buffer.byteLength(line) > lineLimit)) unsafe();
  const body = Buffer.from(lines.join('')), content = Buffer.concat([body, Buffer.from(`${JSON.stringify({ kind: 'complete', sha256: hash(body) })}\n`)]);
  if (content.length > AUDIT_ARCHIVE_BYTES) unsafe(); return content;
}
function decode(bytes: Buffer, archiveId: string): Archive {
  try {
    if (!bytes.length || bytes.at(-1) !== 10 || bytes.length > AUDIT_ARCHIVE_BYTES) unsafe();
    const lines = bytes.toString('utf8').split('\n'); lines.pop();
    if (lines.length < 3 || lines.length > AUDIT_BATCH_ROWS + 2 || lines.some(line => Buffer.byteLength(line) > lineLimit)) unsafe();
    const parse = (line: string) => parseStrictJson(Buffer.from(line), { maxBytes: lineLimit, maxDepth: 3, maxNodes: 32 });
    const raw = object(parse(lines[0]!), ['kind', 'version', 'archiveId', 'records', 'firstId', 'lastId', 'archivedAtMs', 'minOccurredAtMs', 'maxOccurredAtMs']);
    if (raw.kind !== 'header' || raw.version !== 1 || identifier(raw.archiveId) !== archiveId) unsafe();
    const header: Header = { kind: 'header', version: 1, archiveId, records: integer(raw.records, 1, AUDIT_BATCH_ROWS),
      firstId: integer(raw.firstId, 1, Number.MAX_SAFE_INTEGER), lastId: integer(raw.lastId, 1, Number.MAX_SAFE_INTEGER),
      archivedAtMs: integer(raw.archivedAtMs, 0, Number.MAX_SAFE_INTEGER), minOccurredAtMs: integer(raw.minOccurredAtMs, 0, Number.MAX_SAFE_INTEGER),
      maxOccurredAtMs: integer(raw.maxOccurredAtMs, 0, Number.MAX_SAFE_INTEGER) };
    const rows = lines.slice(1, -1).map(line => { const value = object(parse(line), ['kind', ...rowKeys]);
      if (value.kind !== 'event') unsafe(); const { kind: _kind, ...fields } = value; return row(fields); });
    const footer = object(parse(lines.at(-1)!), ['kind', 'sha256']), body = Buffer.from(`${lines.slice(0, -1).join('\n')}\n`);
    if (footer.kind !== 'complete' || typeof footer.sha256 !== 'string' || footer.sha256 !== hash(body)
      || rows.length !== header.records || rows[0]!.id !== header.firstId || rows.at(-1)!.id !== header.lastId
      || rows.some((value, i) => i > 0 && value.id <= rows[i - 1]!.id)
      || Math.min(...rows.map(value => value.occurred_at)) !== header.minOccurredAtMs
      || Math.max(...rows.map(value => value.occurred_at)) !== header.maxOccurredAtMs) unsafe();
    // Reject replacement UTF-8, alternate/duplicate encodings and unknown fields.
    if (!encode(archiveId, rows, header.archivedAtMs).equals(bytes)) unsafe();
    return { header, rows, digest: footer.sha256 };
  } catch { return unsafe(); }
}
/** Pure verification for immutable backup material; does not open or reconcile
 * live audit storage and never deletes live rows.
 */
export function auditArchiveProof(bytes: Buffer, archiveId: string): { records: number; sha256: string } {
  const value = decode(bytes, identifier(archiveId)); return { records: value.rows.length, sha256: value.digest };
}
function privateFile(value: Stats): void {
  if (!value.isFile() || value.isSymbolicLink() || value.uid !== process.getuid?.() || value.nlink !== 1
    || (value.mode & 0o7777) !== 0o600 || value.size > AUDIT_ARCHIVE_BYTES) unsafe();
}

/** Synchronous filesystem/SQLite work belongs exclusively in a database Worker.
 * This foundation does not expose a CLI or grant ordinary write admissions.
 * A pending immutable export is durable BEFORE live rows can be deleted. Only
 * pending files reconcile live IDs; completed archives can outlive ID reuse.
 */
export class AuditArchive {
  private readonly parent: string;
  private readonly path: string;
  private readonly parentFd: number;
  private readonly parentIdentity: Stats;
  private directoryFd: number | null = null;
  private directoryIdentity: Stats | null = null;
  private readonly saved = new Map<string, Saved>();
  private failed = false;
  private closed = false;
  private closeUncertain = false;
  private readonly now: () => number;
  constructor(private readonly db: Database.Database, databasePath: string, private readonly options: AuditArchiveOptions = {}) {
    this.parent = dirname(databasePath); this.path = join(this.parent, 'audit-archives'); this.now = options.now ?? Date.now;
    if (!isAbsolute(databasePath) || resolve(databasePath) !== databasePath || realpathSync(this.parent) !== this.parent) unsafe();
    this.parentFd = openSync(this.parent, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY);
    this.parentIdentity = fstatSync(this.parentFd);
    try {
      this.parentSafe(); try { mkdirSync(this.path, { mode: 0o700 }); } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error; }
      this.directoryFd = openSync(this.path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY); this.directoryIdentity = fstatSync(this.directoryFd);
      this.safe(); fsyncSync(this.directoryFd); fsyncSync(this.parentFd); this.load();
    } catch (error) { this.close(); throw error instanceof DatabaseError ? error : new DatabaseError('AUDIT_IO'); }
  }
  private parentSafe(): void {
    if (this.closed || this.closeUncertain) unsafe(); const current = lstatSync(this.parent);
    if (!current.isDirectory() || current.isSymbolicLink() || current.uid !== process.getuid?.() || (current.mode & 0o7777) !== 0o700
      || !same(current, this.parentIdentity) || !same(fstatSync(this.parentFd), this.parentIdentity)) unsafe();
  }
  private safe(): void {
    this.parentSafe(); const current = lstatSync(this.path);
    if (!current.isDirectory() || current.isSymbolicLink() || current.uid !== process.getuid?.() || (current.mode & 0o7777) !== 0o700
      || !this.directoryIdentity || this.directoryFd === null || !same(current, this.directoryIdentity)
      || !same(fstatSync(this.directoryFd), this.directoryIdentity)) unsafe();
  }
  private closeFd(fd: number): void { try { closeSync(fd); } catch { this.closeUncertain = true; throw new DatabaseError('AUDIT_CLOSE_UNCERTAIN'); } }
  private guard<T>(action: () => T): T {
    if (this.failed || this.closed || this.closeUncertain) unsafe();
    try { this.safe(); return action(); }
    catch (error) {
      if (error instanceof DatabaseError && error.code === 'AUDIT_LIMIT') throw error;
      this.failed = true;
      throw error instanceof DatabaseError && error.code.startsWith('AUDIT_') ? error : new DatabaseError('AUDIT_IO');
    }
  }
  private named(name: string): Stats {
    if (!namePattern.test(name)) unsafe(); this.safe(); const info = lstatSync(join(this.path, name)); privateFile(info); return info;
  }
  private read(name: string): { archive: Archive; identity: Stats } {
    const before = this.named(name), fd = openSync(join(this.path, name), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    let bytes: Buffer;
    try {
      const held = fstatSync(fd); privateFile(held); if (!unchanged(before, held)) unsafe();
      bytes = Buffer.alloc(before.size + 1); let count = 0;
      while (count < bytes.length) { const size = readSync(fd, bytes, count, bytes.length - count, count); if (!size) break; count += size; }
      const after = fstatSync(fd); privateFile(after);
      if (count !== before.size || !unchanged(before, after) || !unchanged(after, this.named(name))) unsafe(); bytes = bytes.subarray(0, count);
    } finally { this.closeFd(fd); }
    return { archive: decode(bytes!, namePattern.exec(name)![1]!), identity: before };
  }
  private absent(name: string): void {
    this.safe(); try { lstatSync(join(this.path, name)); } catch (error) { if (missing(error)) return; throw error; } unsafe();
  }
  private finish(name: string, archive: Archive, identity: Stats, notify: boolean): void {
    if (this.db.inTransaction) unsafe();
    const final = `${archive.header.archiveId}.jsonl`; this.absent(final);
    if (!unchanged(identity, this.named(name))) unsafe();
    this.db.transaction(() => {
      const get = this.db.prepare(`SELECT ${columns} FROM audit_events WHERE id=?`); let found = 0;
      for (const expected of archive.rows) {
        const value = get.get(expected.id); if (value === undefined) continue;
        if (JSON.stringify(row(value)) !== JSON.stringify(expected)) unsafe(); found++;
      }
      if (found !== 0 && found !== archive.rows.length) unsafe();
      if (found) { const remove = this.db.prepare('DELETE FROM audit_events WHERE id=?');
        for (const expected of archive.rows) if (remove.run(expected.id).changes !== 1) unsafe(); }
    }).immediate();
    if (notify) this.options.boundary?.('deleted');
    if (!unchanged(identity, this.named(name))) unsafe(); this.absent(final);
    renameSync(join(this.path, name), join(this.path, final)); this.safe(); fsyncSync(this.directoryFd!);
    const verified = this.read(final); if (verified.archive.digest !== archive.digest || !same(identity, verified.identity)) unsafe();
    this.saved.set(final, { name: final, header: verified.archive.header, digest: verified.archive.digest, identity: verified.identity });
  }
  private load(): void {
    const names = readdirSync(this.path); if (names.length > maxFiles || names.some(name => !namePattern.test(name))) unsafe();
    if (new Set(names.map(name => namePattern.exec(name)![1])).size !== names.length) unsafe();
    for (const name of names.sort()) {
      if (name.endsWith('.partial')) {
        // No live deletion can precede publication as .pending. An interrupted
        // bounded partial can therefore be removed without losing live facts.
        this.named(name); unlinkSync(join(this.path, name)); this.safe(); fsyncSync(this.directoryFd!); continue;
      }
      const { archive, identity } = this.read(name);
      if (name.endsWith('.pending')) this.finish(name, archive, identity, false);
      else this.saved.set(name, { name, header: archive.header, digest: archive.digest, identity });
    }
  }
  private archiveBytes(): number {
    const names = readdirSync(this.path); if (names.length > maxFiles || names.length !== this.saved.size) unsafe(); let size = 0;
    for (const name of names) {
      const saved = this.saved.get(name); if (!saved || !unchanged(saved.identity, this.named(name))) unsafe(); size += saved.identity.size;
    }
    return size;
  }
  private liveBytes(): number {
    const result = this.db.prepare("SELECT COALESCE(SUM(pgsize),0) AS bytes FROM dbstat WHERE aggregate=TRUE AND name IN('audit_events','audit_events_time')").get() as { bytes: number };
    if (!Number.isSafeInteger(result.bytes) || result.bytes < 8192) unsafe(); return result.bytes;
  }
  bytes(): number { return this.guard(() => this.liveBytes() + this.archiveBytes()); }
  status(): AuditArchiveStatus { return this.guard(() => {
    const liveBytes = this.liveBytes(), archiveBytes = this.archiveBytes(), totalBytes = liveBytes + archiveBytes;
    const liveRows = (this.db.prepare('SELECT COUNT(*) AS count FROM audit_events').get() as { count: number }).count;
    return { liveBytes, liveRows, archiveBytes, archiveFiles: this.saved.size, totalBytes, warningBytes: AUDIT_WARNING_BYTES,
      stopOrdinaryBytes: AUDIT_ORDINARY_STOP_BYTES, hardLimitBytes: AUDIT_MAX_BYTES, retentionMs: AUDIT_RETENTION_MS,
      warning: totalBytes >= AUDIT_WARNING_BYTES, ordinaryBlocked: totalBytes >= AUDIT_ORDINARY_STOP_BYTES, overLimit: totalBytes >= AUDIT_MAX_BYTES };
  }); }
  archiveBatch(): { archiveId: string | null; rows: number; bytes: number } { return this.guard(() => {
    if (this.db.inTransaction) unsafe(); this.archiveBytes();
    const rows = this.db.prepare(`SELECT ${columns} FROM audit_events ORDER BY id LIMIT ?`).all(AUDIT_BATCH_ROWS).map(row);
    if (!rows.length) return { archiveId: null, rows: 0, bytes: 0 };
    const archiveId = randomUUID(), now = integer(this.now(), 0, Number.MAX_SAFE_INTEGER), bytes = encode(archiveId, rows, now);
    if (this.saved.size >= maxFiles || this.liveBytes() + this.archiveBytes() + bytes.length > AUDIT_MAX_BYTES) throw new DatabaseError('AUDIT_LIMIT');
    const partial = `${archiveId}.partial`, pending = `${archiveId}.pending`; this.absent(partial); this.absent(pending);
    const fd = openSync(join(this.path, partial), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    try {
      privateFile(fstatSync(fd)); let offset = 0;
      while (offset < bytes.length) { const count = writeSync(fd, bytes, offset, bytes.length - offset); if (count <= 0) throw new DatabaseError('AUDIT_IO'); offset += count; }
      fsyncSync(fd); if (!same(fstatSync(fd), this.named(partial))) unsafe();
    } finally { this.closeFd(fd); }
    this.safe(); renameSync(join(this.path, partial), join(this.path, pending)); this.safe(); fsyncSync(this.directoryFd!);
    const verified = this.read(pending); this.options.boundary?.('published'); this.finish(pending, verified.archive, verified.identity, true);
    return { archiveId, rows: rows.length, bytes: bytes.length };
  }); }
  prune(): { liveRows: number; archives: number; archiveBytes: number } { return this.guard(() => {
    if (this.db.inTransaction) unsafe(); this.archiveBytes(); const cutoff = integer(this.now(), 0, Number.MAX_SAFE_INTEGER) - AUDIT_RETENTION_MS;
    const liveRows = this.db.transaction(() => {
      const ids = this.db.prepare('SELECT id FROM audit_events WHERE occurred_at<=? ORDER BY occurred_at,id LIMIT ?').all(cutoff, AUDIT_BATCH_ROWS) as { id: number }[];
      const remove = this.db.prepare('DELETE FROM audit_events WHERE id=? AND occurred_at<=?');
      for (const { id } of ids) if (remove.run(id, cutoff).changes !== 1) unsafe(); return ids.length;
    }).immediate();
    let archives = 0, archiveBytes = 0;
    for (const saved of [...this.saved.values()].sort((a, b) => a.header.maxOccurredAtMs - b.header.maxOccurredAtMs)) {
      if (archives >= maxArchivePrune) break; if (saved.header.maxOccurredAtMs > cutoff) continue;
      const verified = this.read(saved.name); if (verified.archive.digest !== saved.digest || !unchanged(saved.identity, verified.identity)) unsafe();
      unlinkSync(join(this.path, saved.name)); this.safe(); fsyncSync(this.directoryFd!); this.saved.delete(saved.name);
      archives++; archiveBytes += saved.identity.size;
    }
    return { liveRows, archives, archiveBytes };
  }); }
  close(): void {
    if (this.closed) { if (this.closeUncertain) throw new DatabaseError('AUDIT_CLOSE_UNCERTAIN'); return; }
    this.closed = true;
    for (const fd of [this.directoryFd, this.parentFd]) if (fd !== null) { try { this.closeFd(fd); } catch { /* Attempt every held directory close. */ } }
    if (this.closeUncertain) throw new DatabaseError('AUDIT_CLOSE_UNCERTAIN');
  }
}
