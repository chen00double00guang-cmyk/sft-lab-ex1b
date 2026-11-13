import { createHash, type Hash } from 'node:crypto';
import { constants, type BigIntStats } from 'node:fs';
import fs, { type FileHandle } from 'node:fs/promises';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { LIMITS } from '../../domain/src/limits.js';

export type StorageErrorCode = 'STORAGE_BAD_INPUT' | 'STORAGE_UNSAFE_PATH' | 'STORAGE_CHANGED'
  | 'STORAGE_NOT_FOUND' | 'STORAGE_CONFLICT' | 'STORAGE_IO' | 'DISK_FULL'
  | 'STORAGE_ABORTED' | 'STORAGE_SHORT_WRITE' | 'STORAGE_SIZE_MISMATCH' | 'STORAGE_HASH_MISMATCH' | 'STORAGE_CLOSE_UNCERTAIN';

/** Public errors deliberately omit filesystem paths and native error messages. */
export class StorageError extends Error {
  constructor(readonly code: StorageErrorCode) { super(code); this.name = 'StorageError'; }
}

/** One monotonic bit, including failures whose runtime owner has been removed.
 * Only process restart can establish that an unconfirmed descriptor is gone.
 */
class HandleClosures {
  private uncertain = false;
  assertSafe(): void { if (this.uncertain) throw new StorageError('STORAGE_CLOSE_UNCERTAIN'); }
  async close(file: FileHandle | null | undefined): Promise<void> {
    try { await file?.close(); }
    catch { this.uncertain = true; throw new StorageError('STORAGE_CLOSE_UNCERTAIN'); }
  }
}

export interface FileIdentity {
  readonly dev: string;
  readonly ino: string;
  readonly size: number;
  readonly mtimeNs: string;
  readonly ctimeNs: string;
}
export interface StagingResetResult {
  /** Ownership passes to the caller only after successful reset and validation. */
  readonly file: FileHandle;
  /** Live SHA-256 state for [0, offset); never serialize this object. */
  readonly hash: Hash;
  readonly identity: FileIdentity;
  readonly offset: number;
  readonly sha256: string;
}

interface DirectoryIdentity { readonly dev: bigint; readonly ino: bigint }
interface Directory { readonly path: string; readonly handle: FileHandle; readonly identity: DirectoryIdentity }
const directoryNames = ['metadata', 'staging', 'objects', 'quarantine'] as const;
type DirectoryName = typeof directoryNames[number];
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const readFlags = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const directoryFlags = readFlags | constants.O_DIRECTORY;
const chunkBytes = 64 * 1024;
const currentUid = (): bigint => BigInt(process.geteuid!());

function translate(error: unknown): StorageError {
  if (error instanceof StorageError) return error;
  switch ((error as NodeJS.ErrnoException | null)?.code) {
    case 'ENOENT': return new StorageError('STORAGE_NOT_FOUND');
    case 'EEXIST': return new StorageError('STORAGE_CONFLICT');
    case 'ELOOP': case 'EMLINK': case 'ENOTDIR': case 'EISDIR': case 'EXDEV': case 'EACCES': case 'EPERM':
      return new StorageError('STORAGE_UNSAFE_PATH');
    case 'ENOSPC': case 'EDQUOT': return new StorageError('DISK_FULL');
    default: return new StorageError('STORAGE_IO');
  }
}

function uuid(value: string): string {
  if (typeof value !== 'string' || !uuidPattern.test(value) || value === '00000000-0000-0000-0000-000000000000') {
    throw new StorageError('STORAGE_BAD_INPUT');
  }
  return value;
}

function aborted(signal?: AbortSignal): void {
  if (signal?.aborted) throw new StorageError('STORAGE_ABORTED');
}

function sameInode(left: DirectoryIdentity, right: DirectoryIdentity): boolean {
  return left.dev === right.dev && left.ino === right.ino;
}

function privateFile(stat: BigIntStats, writable = false, cleanup = false): void {
  if (!stat.isFile() || stat.uid !== currentUid() || (stat.mode & 0o7777n) !== 0o600n
    || stat.nlink < 1n || (!cleanup && stat.nlink > 2n) || (writable && stat.nlink !== 1n)) {
    throw new StorageError('STORAGE_UNSAFE_PATH');
  }
  if (!cleanup && (stat.size < 0n || stat.size > BigInt(LIMITS.maxFileBytes))) throw new StorageError('STORAGE_SIZE_MISMATCH');
}

function unchangedFile(before: BigIntStats, after: BigIntStats, cleanup = false): void {
  privateFile(after, false, cleanup);
  if (!sameInode(before, after) || before.size !== after.size || before.mtimeNs !== after.mtimeNs
    || before.ctimeNs !== after.ctimeNs || before.mode !== after.mode || before.uid !== after.uid
    || before.nlink !== after.nlink) throw new StorageError('STORAGE_CHANGED');
}

function identity(stat: BigIntStats): FileIdentity {
  return Object.freeze({ dev: String(stat.dev), ino: String(stat.ino), size: Number(stat.size),
    mtimeNs: String(stat.mtimeNs), ctimeNs: String(stat.ctimeNs) });
}

async function openDirectory(path: string, closures: HandleClosures, expected?: DirectoryIdentity, device?: bigint): Promise<Directory> {
  const handle = await fs.open(path, directoryFlags);
  try {
    const stat = await handle.stat({ bigint: true });
    if (!stat.isDirectory() || stat.uid !== currentUid() || (stat.mode & 0o7777n) !== 0o700n
      || (device !== undefined && stat.dev !== device)) throw new StorageError('STORAGE_UNSAFE_PATH');
    if (expected && !sameInode(expected, stat)) throw new StorageError('STORAGE_CHANGED');
    const directory = { path, handle, identity: { dev: stat.dev, ino: stat.ino } };
    await checkDirectory(directory);
    return directory;
  } catch (error) { await closures.close(handle); throw error; }
}

async function checkDirectory(directory: Directory): Promise<void> {
  const stat = await fs.lstat(directory.path, { bigint: true });
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== currentUid()
    || (stat.mode & 0o7777n) !== 0o700n) throw new StorageError('STORAGE_UNSAFE_PATH');
  if (!sameInode(stat, directory.identity)) throw new StorageError('STORAGE_CHANGED');
}

async function ensureDirectory(path: string, parent: FileHandle, closures: HandleClosures, device?: bigint): Promise<Directory> {
  try { await fs.mkdir(path, { mode: 0o700 }); }
  catch (error) { if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error; }
  const directory = await openDirectory(path, closures, undefined, device);
  try {
    // Existing entries may be remnants of an earlier failed parent sync. A retry
    // must establish durability again before it can report initialization done.
    await directory.handle.sync(); await parent.sync();
    return directory;
  } catch (error) { await closures.close(directory.handle); throw error; }
}

async function checkFilePath(path: string, handle: FileHandle, device: bigint, writable = false, cleanup = false): Promise<BigIntStats> {
  const stat = await handle.stat({ bigint: true });
  privateFile(stat, writable, cleanup);
  const named = await fs.lstat(path, { bigint: true });
  if (!named.isFile() || named.isSymbolicLink() || stat.dev !== device || !sameInode(stat, named)) {
    throw new StorageError('STORAGE_CHANGED');
  }
  unchangedFile(stat, named, cleanup);
  return stat;
}

/**
 * Private, same-filesystem storage. Only canonical lowercase UUIDs name files.
 * The configured absolute root and its parent must already resolve without
 * symlinks; the parent must exist and must not be writable by other users.
 * No directory handles are retained between operations (there is no close API).
 *
 * The coordinator owns writer leases, hash concurrency and publish ordering.
 * Node's path APIs do not provide openat-style protection against a trusted
 * same-UID administrator concurrently renaming ancestors; identity checks detect
 * substitutions but are not a sandbox for hostile code running as this UID.
 * Failed mutations can leave durable files/links: recovery must inspect its
 * COMMITTING intent before deciding whether to retry or remove an orphan.
 */
export class ServerFiles {
  private readonly shards = new Map<string, DirectoryIdentity>();
  private constructor(private readonly root: string, private readonly rootIdentity: DirectoryIdentity,
    private readonly directories: ReadonlyMap<DirectoryName, DirectoryIdentity>, private readonly closures: HandleClosures) {}

  closeOwned(file: FileHandle | null | undefined): Promise<void> { return this.closures.close(file); }
  assertCloseSafe(): void { this.closures.assertSafe(); }

  static async open(root: string): Promise<ServerFiles> {
    const closures = new HandleClosures();
    try {
      if (typeof root !== 'string' || !isAbsolute(root) || root.includes('\0') || !process.geteuid) {
        throw new StorageError('STORAGE_BAD_INPUT');
      }
      const path = resolve(root), parentPath = dirname(path);
      if (path === parentPath || await fs.realpath(parentPath) !== parentPath) throw new StorageError('STORAGE_UNSAFE_PATH');
      const parent = await fs.open(parentPath, directoryFlags);
      try {
        const parentStat = await parent.stat({ bigint: true });
        if (!parentStat.isDirectory() || (parentStat.mode & 0o022n) !== 0n) throw new StorageError('STORAGE_UNSAFE_PATH');
        const directory = await ensureDirectory(path, parent, closures);
        try {
          const identities = new Map<DirectoryName, DirectoryIdentity>();
          for (const name of directoryNames) {
            await checkDirectory(directory);
            const child = await ensureDirectory(join(path, name), directory.handle, closures, directory.identity.dev);
            try { identities.set(name, child.identity); } finally { await closures.close(child.handle); }
          }
          await checkDirectory(directory);
          return new ServerFiles(path, directory.identity, identities, closures);
        } finally { await closures.close(directory.handle); }
      } finally { await closures.close(parent); }
    } catch (error) { throw translate(error); }
  }

  private async inDirectory<T>(name: DirectoryName, action: (directory: Directory, root: Directory) => Promise<T>): Promise<T> {
    const root = await openDirectory(this.root, this.closures, this.rootIdentity);
    try {
      const directory = await openDirectory(join(this.root, name), this.closures, this.directories.get(name), root.identity.dev);
      try {
        const result = await action(directory, root);
        await checkDirectory(directory); await checkDirectory(root);
        return result;
      } finally { await this.closeOwned(directory.handle); }
    } finally { await this.closeOwned(root.handle); }
  }

  private async inObjectDirectory<T>(id: string, create: boolean, action: (directory: Directory) => Promise<T>): Promise<T> {
    return this.inDirectory('objects', async parent => {
      const prefix = id.slice(0, 2), path = join(parent.path, prefix);
      const directory = create ? await ensureDirectory(path, parent.handle, this.closures, parent.identity.dev)
        : await openDirectory(path, this.closures, this.shards.get(prefix), parent.identity.dev);
      try {
        const prior = this.shards.get(prefix);
        if (prior && !sameInode(prior, directory.identity)) throw new StorageError('STORAGE_CHANGED');
        this.shards.set(prefix, directory.identity); // At most 256 hexadecimal prefixes.
        const result = await action(directory);
        await checkDirectory(directory);
        return result;
      } finally { await this.closeOwned(directory.handle); }
    });
  }

  async createStaging(transferId: string): Promise<FileHandle> {
    return this.staging(transferId, true, false);
  }

  async openStaging(transferId: string, options: { readOnly?: boolean } = {}): Promise<FileHandle> {
    return this.staging(transferId, false, options.readOnly === true);
  }

  /** Read-only absence evidence under the original root/staging capabilities.
   * A present entry is not permission to use it; openStaging still validates the file.
   */
  async stagingPresence(transferId: string): Promise<'absent' | 'present'> {
    try {
      uuid(transferId);
      return await this.inDirectory('staging', async directory => {
        try { await fs.lstat(join(directory.path, `${transferId}.part`)); return 'present' as const; }
        catch (error) {
          if ((error as NodeJS.ErrnoException)?.code !== 'ENOENT') throw error;
          // inDirectory rechecks both anchored ancestors before accepting this absence.
          return 'absent' as const;
        }
      });
    } catch (error) {
      const translated = translate(error);
      // Ancestor disappearance must never look like an absent staging leaf.
      if (translated.code === 'STORAGE_NOT_FOUND') throw new StorageError('STORAGE_CHANGED');
      throw translated;
    }
  }

  /** The object leaf may be absent only inside a verified existing shard.
   * Missing or replaced root/objects/shard directories are capability failures.
   */
  async objectPresence(objectId: string): Promise<'absent' | 'present'> {
    try {
      uuid(objectId);
      return await this.inObjectDirectory(objectId, false, async directory => {
        try { await fs.lstat(join(directory.path, objectId)); return 'present' as const; }
        catch (error) {
          if ((error as NodeJS.ErrnoException)?.code !== 'ENOENT') throw error;
          return 'absent' as const;
        }
      });
    } catch (error) {
      const translated = translate(error);
      if (translated.code === 'STORAGE_NOT_FOUND') throw new StorageError('STORAGE_CHANGED');
      throw translated;
    }
  }

  /** The coordinator must persist RESETTING and drain/close the previous writer first.
   * Verify before truncation, sync, then reconstruct and recheck the prefix. Failure
   * closes our descriptor but leaves the fragment for replay of the durable intent.
   * This neither commits DB state nor grants a lease; callers own the returned file.
   */
  async resetStaging(transferId: string, options: { offset: number; expectedPrefixSha256: string; expectedSize: number;
    signal?: AbortSignal }): Promise<StagingResetResult> {
    let file: FileHandle | undefined;
    try {
      uuid(transferId);
      if (!options) throw new StorageError('STORAGE_BAD_INPUT');
      // Validate and retain one input snapshot before the first asynchronous step.
      // Caller-owned options must never change the checked truncation target.
      const { offset, expectedPrefixSha256, expectedSize, signal } = options;
      if (!Number.isSafeInteger(offset) || offset < 0
        || !Number.isSafeInteger(expectedSize) || expectedSize < 0 || expectedSize > LIMITS.maxFileBytes
        || offset > expectedSize || typeof expectedPrefixSha256 !== 'string'
        || !/^[0-9a-f]{64}$/.test(expectedPrefixSha256)
        || (signal !== undefined && !(signal instanceof AbortSignal))) throw new StorageError('STORAGE_BAD_INPUT');
      aborted(signal); file = await this.openStaging(transferId);
      const owned = file;
      const result = await this.inDirectory('staging', async (directory, root) => {
        const path = join(directory.path, `${transferId}.part`);
        const before = await checkFilePath(path, owned, directory.identity.dev, true);
        if (before.size < BigInt(offset) || before.size > BigInt(expectedSize)) throw new StorageError('STORAGE_SIZE_MISMATCH');
        const scanOptions = { size: offset, ...(signal ? { signal } : {}) };
        const prefix = await hashFile(owned, scanOptions);
        if (prefix.sha256 !== expectedPrefixSha256) throw new StorageError('STORAGE_HASH_MISMATCH');
        await checkDirectory(root); await checkDirectory(directory);
        unchangedFile(before, await checkFilePath(path, owned, directory.identity.dev, true));
        aborted(signal);
        if (before.size !== BigInt(offset)) await owned.truncate(offset);
        aborted(signal); await owned.sync(); aborted(signal);
        await checkDirectory(root); await checkDirectory(directory);
        const truncated = await checkFilePath(path, owned, directory.identity.dev, true);
        if (!sameInode(before, truncated) || truncated.size !== BigInt(offset)) throw new StorageError('STORAGE_CHANGED');
        const rebuilt = await hashFileState(owned, scanOptions);
        if (rebuilt.sha256 !== expectedPrefixSha256) throw new StorageError('STORAGE_HASH_MISMATCH');
        unchangedFile(truncated, await checkFilePath(path, owned, directory.identity.dev, true));
        aborted(signal);
        return { file: owned, hash: rebuilt.hash, identity: rebuilt.identity, offset, sha256: rebuilt.sha256 };
      });
      aborted(signal);
      file = undefined; // The successfully verified file now belongs to the caller.
      return result;
    } catch (error) { await this.closeOwned(file); throw translate(error); }
  }

  private async staging(transferId: string, create: boolean, readOnly: boolean): Promise<FileHandle> {
    uuid(transferId);
    let file: FileHandle | undefined;
    try {
      await this.inDirectory('staging', async directory => {
        const path = join(directory.path, `${transferId}.part`);
        const flags = (readOnly ? constants.O_RDONLY : constants.O_RDWR) | constants.O_NOFOLLOW | constants.O_NONBLOCK
          | (create ? constants.O_CREAT | constants.O_EXCL : 0);
        file = await fs.open(path, flags, 0o600);
        await checkFilePath(path, file, directory.identity.dev, !readOnly);
        if (create) { await file.sync(); await directory.handle.sync(); }
      });
      return file!;
    } catch (error) { await this.closeOwned(file); throw translate(error); }
  }

  async openObject(objectId: string): Promise<FileHandle> {
    uuid(objectId);
    let file: FileHandle | undefined;
    try {
      await this.inObjectDirectory(objectId, false, async directory => {
        const path = join(directory.path, objectId);
        file = await fs.open(path, readFlags);
        await checkFilePath(path, file, directory.identity.dev);
      });
      return file!;
    } catch (error) { await this.closeOwned(file); throw translate(error); }
  }

  /** Reconstruct a live prefix hash on a fixed, read-only object. The caller
   * supplies the shared preparation budget and an independently checked identity.
   * No object bytes, timestamps or links are changed, including on failure.
   */
  async openObjectResumeState(objectId: string, options: { offset: number; expectedPrefixSha256: string;
    expectedSize: number; expectedIdentity: FileIdentity; signal?: AbortSignal }): Promise<StagingResetResult> {
    let file: FileHandle | undefined;
    try {
      uuid(objectId);
      const { offset, expectedPrefixSha256, expectedSize, signal } = options;
      const expectedIdentity = { ...options.expectedIdentity };
      if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(expectedSize) || expectedSize < offset
        || expectedSize > LIMITS.maxFileBytes || !/^[0-9a-f]{64}$/.test(expectedPrefixSha256)
        || (signal !== undefined && !(signal instanceof AbortSignal))) throw new StorageError('STORAGE_BAD_INPUT');
      aborted(signal); file = await this.openObject(objectId);
      const owned = file;
      const result = await this.inObjectDirectory(objectId, false, async directory => {
        const path = join(directory.path, objectId), before = await checkFilePath(path, owned, directory.identity.dev);
        const actual = identity(before);
        if (actual.size !== expectedSize) throw new StorageError('STORAGE_SIZE_MISMATCH');
        if (Object.keys(actual).some(key => actual[key as keyof FileIdentity] !== expectedIdentity[key as keyof FileIdentity])) {
          throw new StorageError('STORAGE_CHANGED');
        }
        const rebuilt = await hashFileState(owned, { size: offset, ...(signal ? { signal } : {}) });
        unchangedFile(before, await checkFilePath(path, owned, directory.identity.dev));
        if (rebuilt.sha256 !== expectedPrefixSha256) throw new StorageError('STORAGE_HASH_MISMATCH');
        aborted(signal);
        return { file: owned, hash: rebuilt.hash, identity: actual, offset, sha256: rebuilt.sha256 };
      });
      aborted(signal); file = undefined; return result;
    } catch (error) { await this.closeOwned(file); throw translate(error); }
  }

  /** Only physical publication: visibility, permissions and idempotency belong to the DB coordinator. */
  async publish(transferId: string, objectId: string): Promise<void> {
    uuid(transferId); uuid(objectId);
    try {
      await this.inDirectory('staging', async staging => {
        const source = join(staging.path, `${transferId}.part`);
        const file = await fs.open(source, readFlags);
        try {
          const before = await checkFilePath(source, file, staging.identity.dev, true);
          await file.sync();
          await this.inObjectDirectory(objectId, true, async objects => {
            unchangedFile(before, await checkFilePath(source, file, staging.identity.dev, true));
            const target = join(objects.path, objectId);
            await fs.link(source, target); // EEXIST is a conflict; never overwrite or infer idempotency.
            await objects.handle.sync();
            const after = await checkFilePath(target, file, objects.identity.dev);
            if (after.nlink !== 2n || before.size !== after.size || before.mtimeNs !== after.mtimeNs) {
              throw new StorageError('STORAGE_CHANGED');
            }
          });
        } finally { await this.closeOwned(file); }
      });
    } catch (error) { throw translate(error); }
  }

  async removeStaging(transferId: string): Promise<boolean> {
    uuid(transferId);
    try {
      return await this.inDirectory('staging', directory => this.removeFile(directory, `${transferId}.part`));
    } catch (error) { throw translate(error); }
  }

  async removeObject(objectId: string): Promise<boolean> {
    uuid(objectId);
    try {
      return await this.inObjectDirectory(objectId, false, directory => this.removeFile(directory, objectId));
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code === 'ENOENT') {
        // A missing shard has no leaf to remove; sync its existing parent as well.
        try { return await this.inDirectory('objects', async directory => { await directory.handle.sync(); return false; }); }
        catch (failure) { throw translate(failure); }
      }
      throw translate(error);
    }
  }

  /** Retirement alone may release space accounting. Require the last link and
   * retain close uncertainty even if unlink and the directory sync succeeded.
   * A missing leaf is retryable; a missing shard is a capability failure.
   */
  async removeRetiredObject(objectId: string): Promise<boolean> {
    uuid(objectId); this.assertCloseSafe();
    try {
      const removed = await this.inObjectDirectory(objectId, false, directory => this.removeFile(directory, objectId, true));
      this.assertCloseSafe(); return removed;
    } catch (error) { throw translate(error); }
  }

  /** The published upload may retain one known staging link. Verify that it is
   * the same inode, or the sole remaining link if the object is already absent.
   * The caller must first drain the upload owner, hashes and download readers.
   */
  async removeRetiredStaging(transferId: string, objectId: string): Promise<boolean> {
    uuid(transferId); uuid(objectId); this.assertCloseSafe();
    try {
      const removed = await this.inDirectory('staging', async directory => {
        const path = join(directory.path, `${transferId}.part`); let file: FileHandle;
        try { file = await fs.open(path, readFlags); }
        catch (error) {
          if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
          await directory.handle.sync(); return false;
        }
        try {
          const before = await checkFilePath(path, file, directory.identity.dev);
          const linked = await this.inObjectDirectory(objectId, false, async objects => {
            const target = join(objects.path, objectId); let object: FileHandle;
            try { object = await fs.open(target, readFlags); }
            catch (error) {
              if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
              await objects.handle.sync(); return false;
            }
            try {
              const other = await checkFilePath(target, object, objects.identity.dev);
              if (!sameInode(before, other) || before.nlink !== 2n) throw new StorageError('STORAGE_CHANGED');
              return true;
            } finally { await this.closeOwned(object); }
          });
          if (!linked && before.nlink !== 1n) throw new StorageError('STORAGE_UNSAFE_PATH');
          unchangedFile(before, await checkFilePath(path, file, directory.identity.dev)); this.assertCloseSafe();
          await fs.unlink(path); await directory.handle.sync(); return true;
        } finally { await this.closeOwned(file); }
      });
      this.assertCloseSafe(); return removed;
    } catch (error) { throw translate(error); }
  }

  private async removeFile(directory: Directory, name: string, lastLink = false): Promise<boolean> {
    const path = join(directory.path, name);
    let file: FileHandle;
    try { file = await fs.open(path, readFlags); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      await directory.handle.sync(); return false;
    }
    try {
      // An oversized file or extra hard links must not make recovery cleanup
      // impossible. Unlink only our checked name; never follow another link.
      const before = await checkFilePath(path, file, directory.identity.dev, false, !lastLink);
      if (lastLink && before.nlink !== 1n) throw new StorageError('STORAGE_UNSAFE_PATH');
      if (lastLink) this.assertCloseSafe();
      await fs.unlink(path);
      await directory.handle.sync();
      return true;
    } finally { await this.closeOwned(file); }
  }
}

/** Handles partial writes without accepting holes, zero progress or writes through a published hard link.
 * No sync is implied; the coordinator must await file.sync() before recording a durable checkpoint.
 * Caller must hold the single writer lease. An abort/error may leave a partial, unconfirmed tail.
 */
export async function writeAll(file: FileHandle, bytes: Uint8Array, offset: number,
  options: { signal?: AbortSignal } = {}): Promise<number> {
  try {
    if (!(bytes instanceof Uint8Array) || !Number.isSafeInteger(offset) || offset < 0
      || offset + bytes.byteLength > LIMITS.maxFileBytes) throw new StorageError('STORAGE_BAD_INPUT');
    aborted(options.signal);
    const before = await file.stat({ bigint: true });
    privateFile(before, true);
    if (offset > Number(before.size)) throw new StorageError('STORAGE_BAD_INPUT');
    let written = 0;
    while (written < bytes.byteLength) {
      aborted(options.signal);
      const length = Math.min(chunkBytes, bytes.byteLength - written);
      const result = await file.write(bytes, written, length, offset + written);
      if (!Number.isInteger(result.bytesWritten) || result.bytesWritten <= 0 || result.bytesWritten > length) {
        throw new StorageError('STORAGE_SHORT_WRITE');
      }
      written += result.bytesWritten;
    }
    aborted(options.signal);
    const after = await file.stat({ bigint: true });
    privateFile(after, true);
    if (!sameInode(before, after) || after.size !== BigInt(Math.max(Number(before.size), offset + written))) {
      throw new StorageError('STORAGE_CHANGED');
    }
    return written;
  } catch (error) { throw translate(error); }
}

/**
 * Hashes [0, size) with one 64 KiB buffer and explicit read offsets. Omitted size
 * means the full initial file; a supplied size is a PREFIX, not an expected full
 * length. Full verification must separately compare identity.size to its expected
 * size. fstat identity/size/timestamps are checked before and after the scan.
 * Caller owns the handle and concurrency budget; this function never closes it.
 */
export async function hashFile(file: FileHandle, options: { size?: number; signal?: AbortSignal } = {}): Promise<{
  size: number; sha256: string; identity: FileIdentity;
}> {
  const { size, sha256, identity } = await hashFileState(file, options);
  return { size, sha256, identity };
}

async function hashFileState(file: FileHandle, options: { size?: number; signal?: AbortSignal } = {}): Promise<{
  size: number; sha256: string; identity: FileIdentity; hash: Hash;
}> {
  let buffer: Buffer | undefined;
  try {
    aborted(options.signal);
    const before = await file.stat({ bigint: true });
    privateFile(before);
    const size = options.size ?? Number(before.size);
    if (!Number.isSafeInteger(size) || size < 0 || size > LIMITS.maxFileBytes) throw new StorageError('STORAGE_BAD_INPUT');
    if (BigInt(size) > before.size) throw new StorageError('STORAGE_SIZE_MISMATCH');
    const hash = createHash('sha256');
    buffer = Buffer.allocUnsafe(chunkBytes);
    let offset = 0;
    while (offset < size) {
      aborted(options.signal);
      const length = Math.min(chunkBytes, size - offset);
      const result = await file.read(buffer, 0, length, offset);
      if (!Number.isInteger(result.bytesRead) || result.bytesRead <= 0 || result.bytesRead > length) {
        throw new StorageError('STORAGE_CHANGED');
      }
      hash.update(buffer.subarray(0, result.bytesRead)); offset += result.bytesRead;
    }
    aborted(options.signal);
    unchangedFile(before, await file.stat({ bigint: true }));
    return { size, sha256: hash.copy().digest('hex'), identity: identity(before), hash };
  } catch (error) { throw translate(error); }
  finally { buffer?.fill(0); }
}
