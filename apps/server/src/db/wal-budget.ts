import type Database from 'better-sqlite3';
import { closeSync, constants, fstatSync, fsyncSync, lstatSync, openSync, readSync, unlinkSync, writeSync, type Stats } from 'node:fs';
import { dirname, join } from 'node:path';
import { DatabaseError, type WalCheckpoint, type WalStatus } from './types.js';

export const WAL_WARNING_BYTES = 64 * 1024 ** 2;
export const WAL_STOP_BYTES = 256 * 1024 ** 2;
const markerBytes = Buffer.from('{"version":1,"reason":"WAL_LIMIT"}\n');
const missing = (error: unknown) => (error as NodeJS.ErrnoException | null)?.code === 'ENOENT';
const same = (left: Stats, right: Stats) => left.dev === right.dev && left.ino === right.ino;

/** Runs only in the database Worker. The small durable latch is independent of
 * WAL reset/shutdown, so a restart cannot silently reopen write admissions.
 */
export class WalBudget {
  private readonly parent: string;
  private readonly marker: string;
  private readonly directory: number;
  private readonly identity: Stats;
  private blocked = false;
  private closeUncertain = false;
  private closed = false;
  constructor(private readonly db: Database.Database, private readonly databasePath: string) {
    this.parent = dirname(databasePath); this.marker = join(this.parent, 'wal-pressure.json');
    this.directory = openSync(this.parent, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY);
    this.identity = fstatSync(this.directory);
    try { this.parentSafe(); this.blocked = this.readMarker(); this.status(); }
    catch (error) { this.close(); throw error; }
  }
  private parentSafe(): void {
    if (this.closed || this.closeUncertain) throw new DatabaseError('WAL_STATE_UNSAFE');
    const current = lstatSync(this.parent);
    if (!current.isDirectory() || current.isSymbolicLink() || current.uid !== process.getuid?.() || (current.mode & 0o7777) !== 0o700
      || !same(current, this.identity) || !same(fstatSync(this.directory), this.identity)) throw new DatabaseError('WAL_STATE_UNSAFE');
  }
  private privateFile(value: Stats): void {
    if (!value.isFile() || value.isSymbolicLink() || value.nlink !== 1 || value.uid !== process.getuid?.() || (value.mode & 0o7777) !== 0o600) throw new DatabaseError('WAL_STATE_UNSAFE');
  }
  private closeFile(fd: number): void {
    try { closeSync(fd); } catch { this.closeUncertain = true; throw new DatabaseError('WAL_STATE_UNSAFE'); }
  }
  private readMarker(): boolean {
    this.parentSafe(); let fd: number;
    try { fd = openSync(this.marker, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
    catch (error) { if (missing(error)) return false; throw new DatabaseError('WAL_STATE_UNSAFE'); }
    try {
      const before = fstatSync(fd); this.privateFile(before);
      if (before.size !== markerBytes.length) throw new DatabaseError('WAL_STATE_UNSAFE');
      const bytes = Buffer.alloc(markerBytes.length + 1), count = readSync(fd, bytes, 0, bytes.length, 0), after = fstatSync(fd);
      if (count !== markerBytes.length || !bytes.subarray(0, count).equals(markerBytes) || !same(before, after)
        || before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs) throw new DatabaseError('WAL_STATE_UNSAFE');
      this.privateFile(after); this.parentSafe(); if (!same(after, lstatSync(this.marker))) throw new DatabaseError('WAL_STATE_UNSAFE'); return true;
    } finally { this.closeFile(fd); }
  }
  private latch(): void {
    this.blocked = true; this.parentSafe();
    // A failed earlier creation may have left an incomplete marker. Validation
    // must refuse it; never replace an unverified file or somebody else's link.
    if (this.readMarker()) return;
    let fd: number;
    try { fd = openSync(this.marker, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600); }
    catch { throw new DatabaseError('WAL_STATE_UNSAFE'); }
    try {
      this.privateFile(fstatSync(fd)); let offset = 0;
      while (offset < markerBytes.length) { const count = writeSync(fd, markerBytes, offset, markerBytes.length - offset); if (count <= 0) throw new DatabaseError('WAL_STATE_UNSAFE'); offset += count; }
      fsyncSync(fd);
    } finally { this.closeFile(fd); }
    this.parentSafe(); fsyncSync(this.directory);
  }
  private walBytes(): number {
    this.parentSafe();
    try { const file = lstatSync(`${this.databasePath}-wal`); this.privateFile(file); return file.size; }
    catch (error) { if (missing(error)) return 0; throw new DatabaseError('WAL_STATE_UNSAFE'); }
  }
  status(): WalStatus {
    const bytes = this.walBytes(); if (bytes >= WAL_STOP_BYTES && !this.blocked) this.latch();
    return { bytes, warningBytes: WAL_WARNING_BYTES, stopNewWritesBytes: WAL_STOP_BYTES, warning: bytes >= WAL_WARNING_BYTES, blocked: this.blocked };
  }
  admitUpload(): void { if (this.status().blocked) throw new DatabaseError('WAL_LIMIT'); }
  private checkpoint(mode: 'PASSIVE' | 'TRUNCATE'): WalCheckpoint['checkpoint'] {
    const rows = this.db.pragma(`wal_checkpoint(${mode})`) as { busy: number; log: number; checkpointed: number }[];
    const value = rows[0];
    if (rows.length !== 1 || !value || ![value.busy, value.log, value.checkpointed].every(Number.isSafeInteger)
      || ![0, 1].includes(value.busy) || value.log < 0 || value.checkpointed < 0 || value.checkpointed > value.log) throw new DatabaseError('WAL_CHECKPOINT_FAILED');
    return { mode, busy: value.busy, logFrames: value.log, checkpointedFrames: value.checkpointed };
  }
  passive(): WalCheckpoint {
    const began = performance.now(); this.status(); const checkpoint = this.checkpoint('PASSIVE');
    return { ...this.status(), checkpoint, durationMs: Math.round(performance.now() - began) };
  }
  recover(record: () => void): WalCheckpoint {
    const began = performance.now(); this.status();
    // Explicit recovery must return promptly when a real reader pins the WAL.
    // PASSIVE already ignores the busy handler; TRUNCATE needs a zero timeout.
    this.db.pragma('busy_timeout=0'); let checkpoint: WalCheckpoint['checkpoint'];
    try { checkpoint = this.checkpoint('TRUNCATE'); } finally { this.db.pragma('busy_timeout=2000'); }
    if (checkpoint.busy !== 0 || checkpoint.logFrames !== checkpoint.checkpointedFrames || this.walBytes() >= WAL_WARNING_BYTES) throw new DatabaseError('WAL_RECOVERY_BUSY');
    if (this.db.pragma('quick_check', { simple: true }) !== 'ok') throw new DatabaseError('DB_CORRUPT');
    record();
    if (this.walBytes() >= WAL_WARNING_BYTES) throw new DatabaseError('WAL_RECOVERY_BUSY');
    this.parentSafe();
    if (this.readMarker()) { unlinkSync(this.marker); this.parentSafe(); fsyncSync(this.directory); }
    this.blocked = false;
    return { ...this.status(), checkpoint, durationMs: Math.round(performance.now() - began) };
  }
  close(): void { if (this.closed) return; this.closed = true; this.closeFile(this.directory); }
}
