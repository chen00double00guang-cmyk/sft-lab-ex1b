import type Database from 'better-sqlite3';
import { closeSync, constants, fstatSync, fsyncSync, lstatSync, openSync, readSync, unlinkSync, writeSync, type Stats } from 'node:fs';
import { dirname, join } from 'node:path';
import { AuditArchive, AUDIT_MAX_BYTES, AUDIT_ORDINARY_STOP_BYTES, AUDIT_WARNING_BYTES, type AuditArchiveStatus } from './audit-archive.js';
import { DatabaseError } from './types.js';

const markerBytes = Buffer.from('{"version":1,"reason":"AUDIT_BLOCKED"}\n');
const missing = (error: unknown) => (error as NodeJS.ErrnoException | null)?.code === 'ENOENT';
const same = (a: Stats, b: Stats) => a.dev === b.dev && a.ino === b.ino;
function unsafe(): never { throw new DatabaseError('AUDIT_STATE_UNSAFE'); }
export interface AuditStatus { blocked: boolean; faultCode: string | null; measurement: AuditArchiveStatus | null }
export interface AuditCollected { pruned: { liveRows: number; archives: number; archiveBytes: number };
  exported: { archiveId: string | null; rows: number; bytes: number }; status: AuditStatus; durationMs: number }

/** A known refused audit write. Enclosing business transactions have rolled back;
 * transport/COMMIT/rollback failures still retain their ordinary unknown codes.
 */
export function auditRefusal(error: unknown): error is DatabaseError & {
  readonly code: 'AUDIT_LIMIT' | 'AUDIT_RECOVERY_REQUIRED' | 'AUDIT_UNAVAILABLE' | 'AUDIT_WRITE_FAILED'
} {
  return error instanceof DatabaseError && ['AUDIT_LIMIT', 'AUDIT_RECOVERY_REQUIRED', 'AUDIT_UNAVAILABLE', 'AUDIT_WRITE_FAILED'].includes(error.code);
}

/** Database Worker only. The independent durable latch survives page reclamation,
 * normal checkpoints and restart. Only a verified explicit recovery can clear it.
 */
export class AuditBudget {
  private readonly parent: string;
  private readonly marker: string;
  private readonly directory: number;
  private readonly identity: Stats;
  private archive: AuditArchive | null = null;
  private blocked = false;
  private faultCode: string | null = null;
  private closed = false;
  private closeUncertain = false;
  constructor(private readonly db: Database.Database, private readonly path: string) {
    this.parent = dirname(path); this.marker = join(this.parent, 'audit-pressure.json');
    this.directory = openSync(this.parent, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY); this.identity = fstatSync(this.directory);
    try {
      this.safe(); this.blocked = this.readMarker(); if (this.blocked) this.faultCode = 'AUDIT_RECOVERY_REQUIRED';
      try { this.archive = new AuditArchive(db, path); } catch (error) { this.fail(error); }
      this.status();
    } catch (error) { this.close(); throw error; }
  }
  private safe(): void {
    if (this.closed || this.closeUncertain) unsafe(); const info = lstatSync(this.parent);
    if (!info.isDirectory() || info.isSymbolicLink() || info.uid !== process.getuid?.() || (info.mode & 0o7777) !== 0o700
      || !same(info, this.identity) || !same(fstatSync(this.directory), this.identity)) unsafe();
  }
  private file(info: Stats): void {
    if (!info.isFile() || info.isSymbolicLink() || info.uid !== process.getuid?.() || info.nlink !== 1
      || (info.mode & 0o7777) !== 0o600 || info.size !== markerBytes.length) unsafe();
  }
  private closeFd(fd: number): void { try { closeSync(fd); } catch { this.closeUncertain = true; throw new DatabaseError('AUDIT_CLOSE_UNCERTAIN'); } }
  private readMarker(): boolean {
    this.safe(); let fd: number;
    try { fd = openSync(this.marker, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
    catch (error) { if (missing(error)) return false; return unsafe(); }
    try {
      const before = fstatSync(fd); this.file(before); const bytes = Buffer.alloc(markerBytes.length + 1);
      const count = readSync(fd, bytes, 0, bytes.length, 0), named = lstatSync(this.marker), after = fstatSync(fd); this.file(named); this.file(after);
      if (count !== markerBytes.length || !bytes.subarray(0, count).equals(markerBytes) || !same(before, named) || !same(before, after)
        || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs) unsafe(); return true;
    } finally { this.closeFd(fd); }
  }
  private latch(): void {
    this.blocked = true; this.safe(); if (this.readMarker()) return;
    const fd = openSync(this.marker, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600);
    try {
      let offset = 0;
      while (offset < markerBytes.length) { const count = writeSync(fd, markerBytes, offset, markerBytes.length - offset); if (count <= 0) unsafe(); offset += count; }
      fsyncSync(fd); const held = fstatSync(fd), named = lstatSync(this.marker); this.file(held); this.file(named); if (!same(held, named)) unsafe();
    } finally { this.closeFd(fd); }
    this.safe(); fsyncSync(this.directory);
  }
  private fail(error: unknown): void {
    this.faultCode = error instanceof DatabaseError && error.code.startsWith('AUDIT_') ? error.code : 'AUDIT_UNAVAILABLE'; this.latch();
  }
  status(): AuditStatus {
    this.safe(); let measurement: AuditArchiveStatus | null = null;
    try {
      if (!this.archive) throw new DatabaseError('AUDIT_UNAVAILABLE'); measurement = this.archive.status();
      if (measurement.ordinaryBlocked) this.latch();
    } catch (error) { this.fail(error); }
    return { blocked: this.blocked, faultCode: this.faultCode, measurement };
  }
  admitOrdinary(): void {
    try {
      if (!this.archive) throw new DatabaseError('AUDIT_UNAVAILABLE');
      if (this.archive.bytes() >= AUDIT_ORDINARY_STOP_BYTES) this.latch();
    } catch (error) { this.fail(error); throw new DatabaseError('AUDIT_UNAVAILABLE'); }
    if (this.blocked) throw new DatabaseError(this.faultCode ? 'AUDIT_RECOVERY_REQUIRED' : 'AUDIT_LIMIT');
  }
  /** Includes autocommit callers; nested calls use SQLite savepoints. Only errors
   * thrown inside the transaction callback become known audit refusals.
   */
  record(insert: () => void): void {
    this.db.transaction(() => {
      try {
        if (!this.archive) throw new DatabaseError('AUDIT_UNAVAILABLE');
        if (this.archive.bytes() >= AUDIT_MAX_BYTES) { this.latch(); throw new DatabaseError('AUDIT_LIMIT'); }
        try { insert(); } catch { this.fail(new DatabaseError('AUDIT_WRITE_FAILED')); throw new DatabaseError('AUDIT_WRITE_FAILED'); }
        const bytes = this.archive.bytes();
        if (bytes > AUDIT_MAX_BYTES) { this.latch(); throw new DatabaseError('AUDIT_LIMIT'); }
        if (bytes >= AUDIT_ORDINARY_STOP_BYTES) this.latch();
      } catch (error) {
        if (auditRefusal(error)) throw error;
        this.fail(error); throw new DatabaseError('AUDIT_UNAVAILABLE');
      }
    }).immediate();
  }
  collect(): AuditCollected {
    const began = performance.now();
    try {
      if (!this.archive) throw new DatabaseError('AUDIT_UNAVAILABLE');
      const pruned = this.archive.prune(), measurement = this.archive.status();
      const exported = measurement.liveBytes >= AUDIT_WARNING_BYTES ? this.archive.archiveBatch() : { archiveId: null, rows: 0, bytes: 0 };
      const status = this.status(); if (!status.measurement) throw new DatabaseError('AUDIT_UNAVAILABLE');
      return { pruned, exported, status, durationMs: Math.round(performance.now() - began) };
    } catch (error) {
      if (error instanceof DatabaseError && error.code === 'AUDIT_LIMIT') { this.latch(); throw error; }
      this.fail(error); throw new DatabaseError('AUDIT_UNAVAILABLE');
    }
  }
  recover(record: () => void): AuditStatus {
    this.latch();
    try {
      this.archive?.close(); this.archive = null; this.archive = new AuditArchive(this.db, this.path);
      if (this.db.pragma('quick_check', { simple: true }) !== 'ok') throw new DatabaseError('DB_CORRUPT');
      if (this.archive.bytes() >= AUDIT_WARNING_BYTES) throw new DatabaseError('AUDIT_RECOVERY_BUSY');
      record();
      if (this.archive.bytes() >= AUDIT_WARNING_BYTES) throw new DatabaseError('AUDIT_RECOVERY_BUSY');
      this.safe(); if (!this.readMarker()) unsafe(); unlinkSync(this.marker); this.safe(); fsyncSync(this.directory);
      this.blocked = false; this.faultCode = null; return this.status();
    } catch (error) {
      if (error instanceof DatabaseError && error.code === 'AUDIT_RECOVERY_BUSY') throw error;
      this.fail(error); throw new DatabaseError('AUDIT_RECOVERY_REQUIRED');
    }
  }
  close(): void {
    if (this.closed) { if (this.closeUncertain) throw new DatabaseError('AUDIT_CLOSE_UNCERTAIN'); return; }
    this.closed = true;
    try { this.archive?.close(); } catch { this.closeUncertain = true; }
    try { this.closeFd(this.directory); } catch { /* Keep the first uncertain close monotonic. */ }
    if (this.closeUncertain) throw new DatabaseError('AUDIT_CLOSE_UNCERTAIN');
  }
}
