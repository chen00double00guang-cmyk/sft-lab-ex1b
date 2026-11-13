import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readSync, readdirSync, realpathSync,
  unlinkSync, writeSync, type Stats } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { BackupError, SNAPSHOT_MAX_BYTES, type SnapshotEntry } from './types.js';

export const same = (a: Stats, b: Stats) => a.dev === b.dev && a.ino === b.ino;
const unchanged = (a: Stats, b: Stats) => same(a, b) && a.size === b.size && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs;
export const sha256 = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex');
export function close(fd: number): void { try { closeSync(fd); } catch { throw new BackupError('BACKUP_CLOSE_UNCERTAIN'); } }
export function unsafe(): never { throw new BackupError('BACKUP_UNSAFE_PATH'); }
export function privateFile(info: Stats, limit = SNAPSHOT_MAX_BYTES): void {
  if (!info.isFile() || info.isSymbolicLink() || info.uid !== process.getuid?.() || info.nlink !== 1
    || (info.mode & 0o7777) !== 0o600 || info.size < 0 || info.size > limit) unsafe();
}
function directory(info: Stats): void {
  if (!info.isDirectory() || info.isSymbolicLink() || info.uid !== process.getuid?.() || (info.mode & 0o7777) !== 0o700) unsafe();
}
function relative(path: string): void {
  if (!path || path.startsWith('/') || path.includes('\\') || path.split('/').some(part => !/^[a-zA-Z0-9.-]+$/.test(part) || part === '.' || part === '..')) unsafe();
}

/** Worker only. Each ancestor and held descriptor is checked again at every
 * leaf operation. This detects replacement; it is not a same-UID sandbox.
 */
export class PrivateTree {
  private readonly dirs = new Map<string, { fd: number; info: Stats }>();
  private closed = false;
  constructor(readonly path: string, create = false) {
    if (!isAbsolute(path) || resolve(path) !== path || realpathSync(dirname(path)) !== dirname(path)) unsafe();
    const parent = lstatSync(dirname(path)); if (!parent.isDirectory() || parent.isSymbolicLink() || (parent.mode & 0o022) !== 0) unsafe();
    if (create) mkdirSync(path, { mode: 0o700 });
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY);
    try { const info = fstatSync(fd); directory(info); this.dirs.set('', { fd, info }); this.check(); }
    catch (error) { close(fd); throw error; }
  }
  check(): void {
    if (this.closed) unsafe();
    for (const [name, held] of this.dirs) {
      const info = lstatSync(join(this.path, name)); directory(info);
      if (!same(held.info, info) || !same(held.info, fstatSync(held.fd))) unsafe();
    }
  }
  dir(path: string, create = false): void {
    if (!path) { this.check(); return; } relative(path);
    let name = '';
    for (const part of path.split('/')) {
      const parent = name; name = name ? `${name}/${part}` : part; this.check();
      if (this.dirs.has(name)) continue;
      if (create) { try { mkdirSync(join(this.path, name), { mode: 0o700 }); }
        catch (error) { if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error; } }
      const fd = openSync(join(this.path, name), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY);
      try {
        const info = fstatSync(fd); directory(info); if (info.dev !== this.dirs.get('')!.info.dev) unsafe();
        this.dirs.set(name, { fd, info }); this.check();
        if (create) { fsyncSync(fd); fsyncSync(this.dirs.get(parent)!.fd); }
      } catch (error) { this.dirs.delete(name); close(fd); throw error; }
    }
  }
  private parent(path: string, create = false): void { relative(path); this.dir(path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '', create); }
  identity(path: string): Stats { this.parent(path); this.check(); const info = lstatSync(join(this.path, path)); privateFile(info); return info; }
  open(path: string): { fd: number; info: Stats } {
    const info = this.identity(path), fd = openSync(join(this.path, path), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try { privateFile(fstatSync(fd)); if (!unchanged(info, fstatSync(fd))) unsafe(); return { fd, info }; }
    catch (error) { close(fd); throw error; }
  }
  confirm(path: string, fd: number, info: Stats): void {
    const held = fstatSync(fd); privateFile(held); if (!unchanged(info, held) || !unchanged(info, this.identity(path))) unsafe();
  }
  read(path: string, limit: number): Buffer {
    const { fd, info } = this.open(path);
    try {
      if (info.size > limit) throw new BackupError('BACKUP_LIMIT'); const bytes = Buffer.alloc(info.size + 1); let count = 0;
      while (count < bytes.length) { const n = readSync(fd, bytes, count, bytes.length - count, count); if (!n) break; count += n; }
      this.confirm(path, fd, info); if (count !== info.size) unsafe(); return bytes.subarray(0, count);
    } finally { close(fd); }
  }
  write(path: string, bytes: Buffer): void {
    this.parent(path, true); this.check(); const fd = openSync(join(this.path, path), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    try {
      let at = 0; while (at < bytes.length) { const n = writeSync(fd, bytes, at, bytes.length - at); if (n <= 0) throw new BackupError('BACKUP_IO'); at += n; }
      fsyncSync(fd); const held = fstatSync(fd); privateFile(held); if (!same(held, this.identity(path))) unsafe();
    } finally { close(fd); }
    this.sync(path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '');
  }
  digest(path: string): SnapshotEntry {
    const { fd, info } = this.open(path), hash = createHash('sha256'), bytes = Buffer.alloc(65536); let at = 0;
    try {
      while (at < info.size) { const n = readSync(fd, bytes, 0, Math.min(bytes.length, info.size - at), at); if (!n) unsafe(); hash.update(bytes.subarray(0, n)); at += n; }
      this.confirm(path, fd, info); return { path, bytes: at, sha256: hash.digest('hex') };
    } finally { close(fd); }
  }
  copy(path: string, target: PrivateTree, destination: string, expected?: { bytes: number; sha256: string; prefix?: boolean }): SnapshotEntry {
    const { fd, info } = this.open(path); let output: number | undefined, streamed!: string;
    try {
      const length = expected?.bytes ?? info.size;
      if (length > info.size || !expected?.prefix && length !== info.size) throw new BackupError('BACKUP_SIZE_MISMATCH');
      target.parent(destination, true); output = openSync(join(target.path, destination), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
      const bytes = Buffer.alloc(65536), hash = createHash('sha256'); let at = 0;
      while (at < length) {
        const n = readSync(fd, bytes, 0, Math.min(bytes.length, length - at), at); if (!n) throw new BackupError('BACKUP_SIZE_MISMATCH');
        hash.update(bytes.subarray(0, n)); let done = 0;
        while (done < n) { const wrote = writeSync(output, bytes, done, n - done, at + done); if (wrote <= 0) throw new BackupError('BACKUP_IO'); done += wrote; } at += n;
      }
      this.confirm(path, fd, info); fsyncSync(output);
      const identity = fstatSync(output); privateFile(identity); if (!same(identity, target.identity(destination)) || same(identity, info)) unsafe();
      streamed = hash.digest('hex'); if (expected && expected.sha256 !== streamed) throw new BackupError('BACKUP_HASH_MISMATCH');
    } finally { try { if (output !== undefined) close(output); } finally { close(fd); } }
    target.sync(destination.includes('/') ? destination.slice(0, destination.lastIndexOf('/')) : '');
    const copied = target.digest(destination);
    if (copied.bytes !== (expected?.bytes ?? info.size) || copied.sha256 !== streamed) throw new BackupError('BACKUP_HASH_MISMATCH'); return copied;
  }
  names(path = ''): string[] { this.dir(path); this.check(); return readdirSync(join(this.path, path)); }
  remove(path: string, expected?: Stats): void {
    const info = this.identity(path); if (expected && !unchanged(info, expected)) unsafe();
    unlinkSync(join(this.path, path)); this.sync(path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '');
  }
  sync(path = ''): void { this.dir(path); this.check(); fsyncSync(this.dirs.get(path)!.fd); }
  close(): void {
    if (this.closed) return; this.closed = true; let error: unknown;
    for (const value of [...this.dirs.values()].reverse()) { try { close(value.fd); } catch (caught) { error = caught; } } this.dirs.clear(); if (error) throw error;
  }
}
