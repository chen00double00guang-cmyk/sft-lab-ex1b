import { createHash, randomUUID, type Hash } from 'node:crypto';
import { constants, type BigIntStats } from 'node:fs';
import fs, { type FileHandle } from 'node:fs/promises';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { LIMITS } from '../../domain/src/limits.js';
import { parseStrictJson } from '../../protocol/src/strict-json.js';
import type { ReceiptProof } from '../../protocol/src/transfer-messages.js';
import type { FileIdentity } from './server-files.js';

export type LocalFileErrorCode = 'LOCAL_BAD_INPUT' | 'LOCAL_UNSAFE' | 'LOCAL_CHANGED' | 'LOCAL_NOT_FOUND'
  | 'LOCAL_CONFLICT' | 'LOCAL_IO' | 'LOCAL_CLOSED' | 'LOCAL_CANCELLED' | 'LOCAL_BUSY' | 'LOCAL_ABORTED'
  | 'LOCAL_HASH_MISMATCH' | 'LOCAL_SIZE_MISMATCH' | 'LOCAL_RECOVERY_REQUIRED' | 'LOCAL_EXPIRED' | 'DISK_FULL';
/** Public errors never include a selected local path or a native error message. */
export class LocalFileError extends Error {
  constructor(readonly code: LocalFileErrorCode) { super(code); this.name = 'LocalFileError'; }
}

export interface NativeFileIdentity { readonly dev: string; readonly ino: string }
export interface LocalHashResult { readonly size: number; readonly sha256: string; readonly identity: FileIdentity }
/** Live in-process state only: callers own this hash and may update/copy it, never persist it. */
export interface SourcePrefixState { readonly hash: Hash; readonly sha256: string; readonly identity: FileIdentity }
/** Receives a fresh read-only handle and assumes responsibility for closing it, including on rejection. */
export type LocalFileHasher = (ownedHandle: FileHandle, expectedIdentity: FileIdentity) => Promise<LocalHashResult>;
export interface DownloadBinding {
  readonly profileId: string;
  readonly serverIdentity: string;
  readonly userId: string;
  readonly transferId: string;
  readonly clientOperationId: string;
  readonly objectId: string;
  readonly version: string;
  readonly size: number;
  readonly sha256: string;
}
export interface DownloadSelection {
  readonly destinationPath: string;
  readonly parentIdentity: NativeFileIdentity;
}
export interface DownloadResumeContext {
  readonly leaseEpoch: string;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
}
export interface DownloadResetIntent {
  readonly resumeOperationId: string;
  readonly oldLeaseEpoch: string;
  readonly newLeaseEpoch: string;
  readonly oldDurableOffset: number;
  readonly oldDurablePrefixSha256: string;
  readonly targetOffset: number;
  readonly targetPrefixSha256: string;
}
export interface DownloadLeaseReset {
  readonly resumeOperationId: string;
  readonly oldLeaseEpoch: string;
  readonly newLeaseEpoch: string;
  readonly targetOffset: number;
  readonly targetPrefixSha256: string;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
}
export type LocalDownloadState = 'RECEIVING' | 'SUSPENDED' | 'RESETTING' | 'COMMITTING' | 'LOCAL_COMMITTED' | 'CANCELLED';
export interface LocalDownloadSnapshot {
  readonly state: LocalDownloadState;
  readonly receivedBytes: number;
  readonly durableOffset: number;
  readonly durablePrefixSha256: string;
  readonly receipt: ReceiptProof | null;
  readonly receiptAcknowledged: boolean;
  readonly expiresAtMs: number;
  readonly leaseEpoch: string | null;
  readonly createdAtMs: number | null;
  readonly lastProgressAtMs: number | null;
  readonly resetIntent: Readonly<DownloadResetIntent> | null;
}
interface Manifest {
  schemaVersion: 2;
  binding: DownloadBinding;
  destinationName: string;
  parentIdentity: NativeFileIdentity;
  partIdentity: NativeFileIdentity;
  state: LocalDownloadState;
  receivedBytes: number;
  durableOffset: number;
  durablePrefixSha256: string;
  receiptId: string | null;
  receiptAcknowledged: boolean;
  expiresAtMs: number;
  leaseEpoch: string | null;
  createdAtMs: number | null;
  lastProgressAtMs: number | null;
  resetIntent: DownloadResetIntent | null;
}
interface Directory { path: string; file: FileHandle; identity: NativeFileIdentity; private: boolean }
interface DownloadOwner { key: string; token: symbol; closeUncertain: boolean }
const downloadOwners = new Map<string, DownloadOwner>();
function claimDownload(parent: NativeFileIdentity, transferId: string): DownloadOwner {
  const key = `${parent.dev}:${parent.ino}:${transferId}`, current = downloadOwners.get(key);
  if (current) fail(current.closeUncertain ? 'LOCAL_RECOVERY_REQUIRED' : 'LOCAL_BUSY');
  const owner = { key, token: Symbol(), closeUncertain: false }; downloadOwners.set(key, owner); return owner;
}
function releaseDownload(owner: DownloadOwner): void {
  if (!owner.closeUncertain && downloadOwners.get(owner.key)?.token === owner.token) downloadOwners.delete(owner.key);
}
async function closeDownloadHandles(owner: DownloadOwner | undefined, handles: (FileHandle | undefined)[]): Promise<void> {
  const results = await Promise.allSettled(handles.map(handle => handle?.close()));
  const failed = results.find(result => result.status === 'rejected');
  if (failed?.status === 'rejected') { if (owner) owner.closeUncertain = true; throw failed.reason; }
  if (owner) releaseDownload(owner);
}
const chunkBytes = 64 * 1024;
const maxQueued = 16;
const manifestLimit = 16 * 1024;
const dayMs = 24 * 60 * 60 * 1000;
const emptyHash = createHash('sha256').digest('hex');
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const hashPattern = /^[0-9a-f]{64}$/;
const readFlags = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const writableFlags = constants.O_RDWR | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const newFlags = writableFlags | constants.O_CREAT | constants.O_EXCL;

function fail(code: LocalFileErrorCode): never { throw new LocalFileError(code); }
function translate(error: unknown): LocalFileError {
  if (error instanceof LocalFileError) return error;
  switch ((error as NodeJS.ErrnoException | null)?.code) {
    case 'ENOENT': return new LocalFileError('LOCAL_NOT_FOUND');
    case 'EEXIST': return new LocalFileError('LOCAL_CONFLICT');
    case 'ELOOP': case 'ENOTDIR': case 'EISDIR': case 'EXDEV': case 'EACCES': case 'EPERM':
      return new LocalFileError('LOCAL_UNSAFE');
    case 'ENOSPC': case 'EDQUOT': return new LocalFileError('DISK_FULL');
    default: return new LocalFileError('LOCAL_IO');
  }
}
function isUuid(value: unknown): value is string {
  return typeof value === 'string' && uuidPattern.test(value) && value !== '00000000-0000-0000-0000-000000000000';
}
function isIdentity(value: unknown): value is NativeFileIdentity {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const identity = value as NativeFileIdentity;
  return typeof identity.dev === 'string' && /^\d{1,30}$/.test(identity.dev)
    && typeof identity.ino === 'string' && /^\d{1,30}$/.test(identity.ino)
    && Object.keys(value).sort().join(',') === 'dev,ino';
}
function inode(stat: BigIntStats): NativeFileIdentity { return { dev: String(stat.dev), ino: String(stat.ino) }; }
function sameInode(a: NativeFileIdentity, b: NativeFileIdentity): boolean { return a.dev === b.dev && a.ino === b.ino; }
function identity(stat: BigIntStats): FileIdentity {
  return Object.freeze({ ...inode(stat), size: Number(stat.size), mtimeNs: String(stat.mtimeNs), ctimeNs: String(stat.ctimeNs) });
}
function sameIdentity(a: FileIdentity, b: FileIdentity): boolean {
  return sameInode(a, b) && a.size === b.size && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
}
function regular(stat: BigIntStats, privateFile = false): void {
  if (!stat.isFile() || stat.nlink < 1n) fail('LOCAL_UNSAFE');
  if (stat.size < 0n || stat.size > BigInt(LIMITS.maxFileBytes)) fail('LOCAL_SIZE_MISMATCH');
  if (privateFile && (stat.uid !== BigInt(process.geteuid!()) || (stat.mode & 0o7777n) !== 0o600n
    || stat.nlink > 2n)) fail('LOCAL_UNSAFE');
}
function unchanged(before: BigIntStats, after: BigIntStats): void {
  regular(after);
  if (!sameIdentity(identity(before), identity(after)) || before.mode !== after.mode
    || before.uid !== after.uid || before.nlink !== after.nlink) fail('LOCAL_CHANGED');
}
function aborted(signal?: AbortSignal): void { if (signal?.aborted) fail('LOCAL_ABORTED'); }
function safeSize(size: number): boolean { return Number.isSafeInteger(size) && size >= 0 && size <= LIMITS.maxFileBytes; }
function checkPath(path: string): string {
  if (typeof path !== 'string' || !isAbsolute(path) || path.includes('\0') || !process.geteuid) fail('LOCAL_BAD_INPUT');
  const canonical = resolve(path);
  if (canonical !== path || canonical === dirname(canonical)) fail('LOCAL_UNSAFE');
  return canonical;
}
function checkName(name: string): void {
  if (name.length === 0 || name === '.' || name === '..' || name.length > 255 || Buffer.byteLength(name) > 255
    || /[/\\\p{C}]/u.test(name)) fail('LOCAL_BAD_INPUT');
}
async function checkNamedFile(path: string, file: FileHandle, expected?: NativeFileIdentity,
  privateFile = false): Promise<BigIntStats> {
  const stat = await file.stat({ bigint: true }); regular(stat, privateFile);
  const named = await fs.lstat(path, { bigint: true }); regular(named, privateFile);
  if ((expected && !sameInode(expected, inode(stat))) || !sameInode(inode(stat), inode(named))) fail('LOCAL_CHANGED');
  unchanged(stat, named); return stat;
}
async function checkDirectory(directory: Directory): Promise<void> {
  const [opened, named] = await Promise.all([directory.file.stat({ bigint: true }), fs.lstat(directory.path, { bigint: true })]);
  for (const stat of [opened, named]) {
    if (!stat.isDirectory() || stat.isSymbolicLink()) fail('LOCAL_UNSAFE');
    if (directory.private && (stat.uid !== BigInt(process.geteuid!()) || (stat.mode & 0o7777n) !== 0o700n)) fail('LOCAL_UNSAFE');
    if (!sameInode(directory.identity, inode(stat))) fail('LOCAL_CHANGED');
  }
  if (await fs.realpath(directory.path) !== directory.path) fail('LOCAL_UNSAFE');
}
async function openDirectory(path: string, expected?: NativeFileIdentity, privateDirectory = false, owner?: DownloadOwner): Promise<Directory> {
  const file = await fs.open(path, readFlags | constants.O_DIRECTORY);
  try {
    const stat = await file.stat({ bigint: true });
    const directory = { path, file, identity: expected ?? inode(stat), private: privateDirectory };
    await checkDirectory(directory); return directory;
  } catch (error) {
    try { await file.close(); } catch (closeError) { if (owner) owner.closeUncertain = true; throw closeError; }
    throw error;
  }
}
async function scanState(file: FileHandle, options: { size?: number; signal?: AbortSignal } = {}): Promise<LocalHashResult & { hash: Hash }> {
  aborted(options.signal);
  const before = await file.stat({ bigint: true }); regular(before);
  const size = options.size ?? Number(before.size);
  if (!safeSize(size)) fail('LOCAL_BAD_INPUT');
  if (size > Number(before.size)) fail('LOCAL_SIZE_MISMATCH');
  const buffer = Buffer.allocUnsafe(chunkBytes), hash = createHash('sha256');
  try {
    let offset = 0;
    while (offset < size) {
      aborted(options.signal);
      const length = Math.min(chunkBytes, size - offset);
      const { bytesRead } = await file.read(buffer, 0, length, offset);
      if (!Number.isInteger(bytesRead) || bytesRead <= 0 || bytesRead > length) fail('LOCAL_CHANGED');
      hash.update(buffer.subarray(0, bytesRead)); offset += bytesRead;
    }
    aborted(options.signal); unchanged(before, await file.stat({ bigint: true }));
    return { size, sha256: hash.copy().digest('hex'), identity: identity(before), hash };
  } finally { buffer.fill(0); }
}
async function scan(file: FileHandle, options: { size?: number; signal?: AbortSignal } = {}): Promise<LocalHashResult> {
  const { size, sha256, identity } = await scanState(file, options);
  return { size, sha256, identity };
}
const defaultHasher: LocalFileHasher = async (file, expected) => {
  try {
    const result = await scan(file);
    if (!sameIdentity(result.identity, expected)) fail('LOCAL_CHANGED');
    return result;
  } finally { await file.close(); }
};

/** Trusted native selections only. Ordinary readable files (including mode 0644) are supported.
 * Paths are never supplied by renderer IPC. Callers bound hash concurrency with their Worker pool.
 */
export class SourceFile {
  private closed = false;
  private constructor(private readonly path: string, private readonly file: FileHandle, private readonly baseline: BigIntStats) {}
  get identity(): FileIdentity { return identity(this.baseline); }
  get size(): number { return Number(this.baseline.size); }

  static async open(path: string, expected: NativeFileIdentity): Promise<SourceFile> {
    let file: FileHandle | undefined;
    try {
      checkPath(path); if (!isIdentity(expected)) fail('LOCAL_BAD_INPUT');
      if (await fs.realpath(dirname(path)) !== dirname(path)) fail('LOCAL_UNSAFE');
      const before = await fs.lstat(path, { bigint: true }); regular(before);
      if (!sameInode(expected, inode(before))) fail('LOCAL_CHANGED');
      file = await fs.open(path, readFlags);
      const opened = await checkNamedFile(path, file, expected);
      unchanged(before, opened); return new SourceFile(path, file, opened);
    } catch (error) { await file?.close().catch(() => undefined); throw translate(error); }
  }

  async verifyUnchanged(): Promise<void> {
    try {
      if (this.closed) fail('LOCAL_CLOSED');
      if (await fs.realpath(dirname(this.path)) !== dirname(this.path)) fail('LOCAL_UNSAFE');
      unchanged(this.baseline, await checkNamedFile(this.path, this.file, inode(this.baseline)));
    } catch (error) { throw translate(error); }
  }

  /** Fresh descriptor for a Worker. Ownership transfers to the caller; the main source stays open. */
  async openReader(): Promise<FileHandle> {
    let file: FileHandle | undefined;
    try {
      await this.verifyUnchanged(); file = await fs.open(this.path, readFlags);
      unchanged(this.baseline, await checkNamedFile(this.path, file, inode(this.baseline)));
      return file;
    } catch (error) { await file?.close().catch(() => undefined); throw translate(error); }
  }

  /** Reads an exact bounded range; an EOF before the selected length is a source-change error. */
  async read(offset: number, length: number, options: { signal?: AbortSignal } = {}): Promise<Buffer> {
    let buffer: Buffer | undefined;
    try {
      if (!safeSize(offset) || !Number.isSafeInteger(length) || length < 0 || length > chunkBytes
        || offset + length > this.size) fail('LOCAL_BAD_INPUT');
      aborted(options.signal); await this.verifyUnchanged(); buffer = Buffer.allocUnsafe(length);
      let done = 0;
      while (done < length) {
        aborted(options.signal);
        const { bytesRead } = await this.file.read(buffer, done, length - done, offset + done);
        if (!Number.isInteger(bytesRead) || bytesRead <= 0 || bytesRead > length - done) fail('LOCAL_CHANGED');
        done += bytesRead;
      }
      aborted(options.signal); await this.verifyUnchanged(); return buffer;
    } catch (error) { buffer?.fill(0); throw translate(error); }
  }

  /** Omitted size hashes the whole file; size explicitly hashes a prefix. */
  async hash(options: { size?: number; signal?: AbortSignal } = {}): Promise<LocalHashResult> {
    try {
      await this.verifyUnchanged(); const result = await scan(this.file, options);
      await this.verifyUnchanged(); return result;
    } catch (error) { throw translate(error); }
  }

  /** Re-read a verified prefix to reconstruct SHA-256 continuation state.
   * The source stays owned by this instance. A full-source identity/hash check
   * remains the coordinator's responsibility before accepting a resumed lease.
   */
  async rebuildPrefix(options: { offset: number; expectedSha256: string; signal?: AbortSignal }): Promise<SourcePrefixState> {
    try {
      if (!options || !safeSize(options.offset) || options.offset > this.size
        || typeof options.expectedSha256 !== 'string' || !hashPattern.test(options.expectedSha256)
        || (options.signal !== undefined && !(options.signal instanceof AbortSignal))) fail('LOCAL_BAD_INPUT');
      const { offset, expectedSha256, signal } = options;
      aborted(signal); await this.verifyUnchanged();
      const result = await scanState(this.file, { size: offset, ...(signal ? { signal } : {}) });
      await this.verifyUnchanged(); aborted(signal);
      if (result.sha256 !== expectedSha256) fail('LOCAL_HASH_MISMATCH');
      return { hash: result.hash, sha256: result.sha256, identity: result.identity };
    } catch (error) { throw translate(error); }
  }
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    try { await this.file.close(); } catch (error) { throw translate(error); }
  }
}

function validateBinding(value: unknown): DownloadBinding {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail('LOCAL_BAD_INPUT');
  const data = value as DownloadBinding;
  if (Object.keys(data).sort().join(',') !== 'clientOperationId,objectId,profileId,serverIdentity,sha256,size,transferId,userId,version'
    || ![data.profileId, data.userId, data.transferId, data.clientOperationId, data.objectId].every(isUuid)
    || typeof data.serverIdentity !== 'string' || !hashPattern.test(data.serverIdentity)
    || typeof data.sha256 !== 'string' || !hashPattern.test(data.sha256) || !safeSize(data.size)
    || (data.size === 0 && data.sha256 !== emptyHash)
    || typeof data.version !== 'string' || !/^[1-9][0-9]{0,19}$/.test(data.version)
    || BigInt(data.version) > 0xffffffffffffffffn) fail('LOCAL_BAD_INPUT');
  return Object.freeze({ profileId: data.profileId, serverIdentity: data.serverIdentity, userId: data.userId,
    transferId: data.transferId, clientOperationId: data.clientOperationId, objectId: data.objectId,
    version: data.version, size: data.size, sha256: data.sha256 });
}
function proof(record: Manifest): ReceiptProof | null {
  return record.receiptId ? { receiptId: record.receiptId, objectId: record.binding.objectId,
    version: record.binding.version, size: String(record.binding.size), sha256: record.binding.sha256 } : null;
}
const manifestV1Keys = ['binding', 'destinationName', 'durableOffset', 'durablePrefixSha256', 'expiresAtMs', 'parentIdentity',
  'partIdentity', 'receiptAcknowledged', 'receiptId', 'receivedBytes', 'schemaVersion', 'state'];
const manifestV2Keys = [...manifestV1Keys, 'leaseEpoch', 'createdAtMs', 'lastProgressAtMs', 'resetIntent'];
function exactKeys(value: unknown, keys: readonly string[]): boolean {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).sort().join(',') === [...keys].sort().join(',');
}
function timestamp(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}
function cappedTimeAdd(value: number, duration: number): number { return value + Math.min(duration, Number.MAX_SAFE_INTEGER - value); }
function epoch(value: unknown): value is string {
  return typeof value === 'string' && /^[1-9][0-9]{0,19}$/.test(value) && BigInt(value) <= 0xffffffffffffffffn;
}
function validLifetime(createdAtMs: unknown, lastProgressAtMs: unknown, expiresAtMs: number): boolean {
  return timestamp(createdAtMs) && timestamp(lastProgressAtMs) && lastProgressAtMs >= createdAtMs
    && expiresAtMs > lastProgressAtMs && expiresAtMs - createdAtMs <= 7 * dayMs
    && expiresAtMs - lastProgressAtMs <= dayMs;
}
function validateResetIntent(record: Manifest): void {
  const intent = record.resetIntent;
  if (record.state !== 'RESETTING') { if (intent !== null) fail('LOCAL_UNSAFE'); return; }
  if (!exactKeys(intent, ['resumeOperationId', 'oldLeaseEpoch', 'newLeaseEpoch', 'oldDurableOffset',
    'oldDurablePrefixSha256', 'targetOffset', 'targetPrefixSha256']) || intent === null
    || record.leaseEpoch === null || !isUuid(intent.resumeOperationId) || !epoch(intent.oldLeaseEpoch) || !epoch(intent.newLeaseEpoch)
    || intent.oldLeaseEpoch !== record.leaseEpoch || BigInt(intent.newLeaseEpoch) <= BigInt(intent.oldLeaseEpoch)
    || !safeSize(intent.oldDurableOffset) || intent.oldDurableOffset !== record.durableOffset
    || intent.oldDurablePrefixSha256 !== record.durablePrefixSha256 || !safeSize(intent.targetOffset)
    || intent.targetOffset > intent.oldDurableOffset || typeof intent.targetPrefixSha256 !== 'string'
    || !hashPattern.test(intent.targetPrefixSha256) || (intent.targetOffset === 0 && intent.targetPrefixSha256 !== emptyHash)
    || (intent.targetOffset === intent.oldDurableOffset && intent.targetPrefixSha256 !== intent.oldDurablePrefixSha256)) fail('LOCAL_UNSAFE');
}
function parseManifest(bytes: Uint8Array, selection: DownloadSelection, expected: DownloadBinding): Manifest {
  try {
    const data = parseStrictJson(bytes, { maxBytes: manifestLimit, maxDepth: 4, maxNodes: 64 });
    const legacy = data.schemaVersion === 1;
    if ((!legacy && data.schemaVersion !== 2) || !exactKeys(data, legacy ? manifestV1Keys : manifestV2Keys)
      || data.destinationName !== basename(selection.destinationPath)
      || !isIdentity(data.parentIdentity) || !sameInode(data.parentIdentity, selection.parentIdentity)
      || !isIdentity(data.partIdentity) || typeof data.state !== 'string'
      || !(legacy ? ['RECEIVING', 'COMMITTING', 'LOCAL_COMMITTED', 'CANCELLED']
        : ['RECEIVING', 'SUSPENDED', 'RESETTING', 'COMMITTING', 'LOCAL_COMMITTED', 'CANCELLED']).includes(data.state)
      || typeof data.receivedBytes !== 'number' || !safeSize(data.receivedBytes)
      || typeof data.durableOffset !== 'number' || !safeSize(data.durableOffset)
      || data.durableOffset > data.receivedBytes || data.receivedBytes > expected.size
      || typeof data.durablePrefixSha256 !== 'string' || !hashPattern.test(data.durablePrefixSha256)
      || (data.durableOffset === 0 && data.durablePrefixSha256 !== emptyHash)
      || (data.receiptId !== null && !isUuid(data.receiptId)) || typeof data.receiptAcknowledged !== 'boolean'
      || typeof data.expiresAtMs !== 'number' || !Number.isSafeInteger(data.expiresAtMs) || data.expiresAtMs <= 0) fail('LOCAL_UNSAFE');
    const binding = validateBinding(data.binding);
    if (JSON.stringify(binding) !== JSON.stringify(expected)) fail('LOCAL_CHANGED');
    if ((data.state === 'COMMITTING' || data.state === 'LOCAL_COMMITTED')
      && (data.receiptId === null || data.receivedBytes !== expected.size || data.durableOffset !== expected.size
        || data.durablePrefixSha256 !== expected.sha256)) fail('LOCAL_UNSAFE');
    if (data.receiptAcknowledged && data.state !== 'LOCAL_COMMITTED') fail('LOCAL_UNSAFE');
    if (data.receiptId !== null && !['COMMITTING', 'LOCAL_COMMITTED', 'CANCELLED'].includes(data.state)) fail('LOCAL_UNSAFE');
    // A cancelled attempt may retain an allocated receipt ID even when its
    // COMMITTING intent failed before rename. It never exposes a receipt proof.
    const record = { ...data, schemaVersion: 2, binding, ...(legacy ? {
      leaseEpoch: null, createdAtMs: null, lastProgressAtMs: null, resetIntent: null,
    } : {}) } as unknown as Manifest;
    const unknownContext = record.leaseEpoch === null && record.createdAtMs === null && record.lastProgressAtMs === null;
    if (!unknownContext && (!epoch(record.leaseEpoch) || !validLifetime(record.createdAtMs, record.lastProgressAtMs, record.expiresAtMs))) fail('LOCAL_UNSAFE');
    if (unknownContext && ['SUSPENDED', 'RESETTING'].includes(record.state)) fail('LOCAL_UNSAFE');
    validateResetIntent(record);
    return record;
  } catch (error) {
    if (error instanceof LocalFileError) throw error;
    fail('LOCAL_UNSAFE');
  }
}

/**
 * Single download writer with a bounded FIFO. Each data buffer is copied at
 * admission. Sixteen admitted jobs
 * hold at most 1 MiB of DATA, with separate reserved cancel/close barriers.
 *
 * All files are inside a private, same-volume task directory. COMMITTING and a
 * stable receipt are durable before link publication. An existing destination
 * is never overwritten. Cancellation never unlinks the destination, even after
 * a post-link sync failure. Recovery opens with a closed DATA admission gate.
 * Indexing/expiry and eventual removal of committed task metadata belong to the
 * app-private task registry; until then the part is just a second hard link.
 */
export class LocalDownload {
  private tail: Promise<unknown> = Promise.resolve();
  private queued = 0;
  private closing = false;
  private closed = false;
  private cancellationRequested = false;
  private cancelPending: Promise<LocalDownloadSnapshot> | undefined;
  private closePending: Promise<void> | undefined;
  private handleClosePending: Promise<void> | undefined;
  private suspendPending: Promise<LocalDownloadSnapshot> | undefined;
  private acceptingData = true;
  private recoveryInstance = false;
  private publicationInstance = false;
  private publicationPending: Promise<ReceiptProof> | undefined;
  private resetRequested = false;
  private expired = false;
  private clock: () => number = Date.now;
  private faulted = false;
  private transitionUnpersisted = false;
  /** A visible mutation may not have become durable. Only close/reopen can resolve it. */
  private persistenceFaulted = false;
  private rolling: Hash = createHash('sha256');
  private observed: FileIdentity | undefined;
  private hasher: LocalFileHasher = defaultHasher;
  private manifestIdentity: NativeFileIdentity | undefined;
  private constructor(private readonly selection: DownloadSelection, private readonly parent: Directory,
    private readonly workspace: Directory, private readonly part: FileHandle, private record: Manifest,
    private readonly owner: DownloadOwner) {}

  /** After close(): remove only authenticated terminal workspace entries, never the destination.
   * A missing/empty workspace is an idempotent cleanup retry. Unknown entries and unfinished
   * manifests remain untouched so the trusted registry can retain a visible cleanup debt.
   */
  static async cleanupTerminal(selection: DownloadSelection, expected: DownloadBinding): Promise<void> {
    let parent: Directory | undefined, workspace: Directory | undefined;
    let owner: DownloadOwner | undefined;
    try {
      const destinationPath = checkPath(selection.destinationPath); checkName(basename(destinationPath));
      if (!isIdentity(selection.parentIdentity)) fail('LOCAL_BAD_INPUT');
      const binding = validateBinding(expected), trusted = { destinationPath, parentIdentity: { ...selection.parentIdentity } };
      owner = claimDownload(trusted.parentIdentity, binding.transferId);
      parent = await openDirectory(dirname(destinationPath), trusted.parentIdentity, false, owner);
      const workspacePath = join(parent.path, `.sft-${binding.transferId}`);
      try { workspace = await openDirectory(workspacePath, undefined, true, owner); }
      catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
        await parent.file.sync(); return;
      }
      if (workspace.identity.dev !== parent.identity.dev) fail('LOCAL_UNSAFE');
      const entries: string[] = [];
      for await (const entry of await fs.opendir(workspacePath)) {
        if (entries.length >= 2 || (entry.name !== 'state.json' && entry.name !== 'content.part')) fail('LOCAL_UNSAFE');
        entries.push(entry.name);
      }
      if (entries.length) {
        if (!entries.includes('state.json')) fail('LOCAL_RECOVERY_REQUIRED');
        const statePath = join(workspacePath, 'state.json'), stateFile = await fs.open(statePath, readFlags);
        try {
          const before = await checkNamedFile(statePath, stateFile, undefined, true);
          if (before.size > BigInt(manifestLimit) || before.nlink !== 1n) fail('LOCAL_UNSAFE');
          const bytes = Buffer.alloc(Number(before.size)); let offset = 0;
          while (offset < bytes.length) {
            const { bytesRead } = await stateFile.read(bytes, offset, bytes.length - offset, offset);
            if (bytesRead <= 0 || bytesRead > bytes.length - offset) fail('LOCAL_CHANGED'); offset += bytesRead;
          }
          unchanged(before, await checkNamedFile(statePath, stateFile, inode(before), true));
          const record = parseManifest(bytes, trusted, binding);
          if (record.state !== 'CANCELLED' && !(record.state === 'LOCAL_COMMITTED' && record.receiptAcknowledged)) fail('LOCAL_RECOVERY_REQUIRED');
          if (entries.includes('content.part')) {
            const partPath = join(workspacePath, 'content.part'), part = await fs.open(partPath, readFlags);
            try {
              const stat = await checkNamedFile(partPath, part, record.partIdentity, true);
              if (record.state === 'CANCELLED' && stat.nlink !== 1n) fail('LOCAL_UNSAFE');
              await checkDirectory(parent); await checkDirectory(workspace);
              await fs.unlink(partPath);
            } finally { await part.close(); }
            await workspace.file.sync();
          }
          await checkDirectory(parent); await checkDirectory(workspace);
          unchanged(before, await checkNamedFile(statePath, stateFile, inode(before), true));
          await fs.unlink(statePath); await workspace.file.sync();
        } finally { await stateFile.close(); }
      }
      await checkDirectory(parent); await checkDirectory(workspace);
      await fs.rmdir(workspacePath); await parent.file.sync();
    } catch (error) { throw translate(error); }
    finally {
      await closeDownloadHandles(owner, [workspace?.file, parent?.file]).catch((error: unknown) => Promise.reject(translate(error)));
    }
  }

  static async create(options: DownloadSelection & { binding: DownloadBinding; expiresAtMs?: number;
    resumeContext?: DownloadResumeContext; hash?: LocalFileHasher; clock?: () => number }): Promise<LocalDownload> {
    let parent: Directory | undefined, workspace: Directory | undefined, part: FileHandle | undefined;
    let owner: DownloadOwner | undefined;
    try {
      const destinationPath = checkPath(options.destinationPath); checkName(basename(destinationPath));
      if (!isIdentity(options.parentIdentity)) fail('LOCAL_BAD_INPUT');
      const binding = validateBinding(options.binding), suppliedContext = options.resumeContext, hasher = options.hash ?? defaultHasher;
      const clock = options.clock ?? Date.now;
      if (typeof clock !== 'function' || typeof hasher !== 'function' || (suppliedContext !== undefined && (!exactKeys(suppliedContext, ['leaseEpoch', 'createdAtMs', 'expiresAtMs'])
        || !epoch(suppliedContext.leaseEpoch) || !timestamp(suppliedContext.expiresAtMs)
        || !validLifetime(suppliedContext.createdAtMs, suppliedContext.createdAtMs, suppliedContext.expiresAtMs)
        || (options.expiresAtMs !== undefined && options.expiresAtMs !== suppliedContext.expiresAtMs)))) fail('LOCAL_BAD_INPUT');
      const context = suppliedContext === undefined ? undefined : Object.freeze({ ...suppliedContext });
      const now = clock(); if (!timestamp(now)) fail('LOCAL_BAD_INPUT');
      const expiresAtMs = context?.expiresAtMs ?? options.expiresAtMs ?? now + dayMs;
      if (!Number.isSafeInteger(expiresAtMs) || expiresAtMs <= 0) fail('LOCAL_BAD_INPUT');
      if (expiresAtMs <= now) fail('LOCAL_EXPIRED');
      const selection = { destinationPath, parentIdentity: Object.freeze({ ...options.parentIdentity }) };
      owner = claimDownload(selection.parentIdentity, binding.transferId);
      parent = await openDirectory(dirname(destinationPath), selection.parentIdentity, false, owner);
      const workspacePath = join(parent.path, `.sft-${binding.transferId}`);
      await fs.mkdir(workspacePath, { mode: 0o700 });
      workspace = await openDirectory(workspacePath, undefined, true, owner);
      if (workspace.identity.dev !== parent.identity.dev) fail('LOCAL_UNSAFE');
      await workspace.file.sync(); await parent.file.sync();
      part = await fs.open(join(workspacePath, 'content.part'), newFlags, 0o600);
      const stat = await checkNamedFile(join(workspacePath, 'content.part'), part, undefined, true);
      if (stat.nlink !== 1n || stat.size !== 0n || String(stat.dev) !== parent.identity.dev) fail('LOCAL_UNSAFE');
      await part.sync(); await workspace.file.sync();
      const record: Manifest = { schemaVersion: 2, binding, destinationName: basename(destinationPath),
        parentIdentity: selection.parentIdentity, partIdentity: inode(stat), state: 'RECEIVING', receivedBytes: 0,
        durableOffset: 0, durablePrefixSha256: emptyHash, receiptId: null, receiptAcknowledged: false, expiresAtMs,
        leaseEpoch: context?.leaseEpoch ?? null, createdAtMs: context?.createdAtMs ?? null,
        lastProgressAtMs: context?.createdAtMs ?? null, resetIntent: null };
      const result = new LocalDownload(selection, parent, workspace, part, record, owner);
      result.observed = identity(stat);
      result.hasher = hasher; result.clock = clock; result.ensureNotExpired();
      await result.persist(record); return result;
    } catch (error) {
      await closeDownloadHandles(owner, [parent?.file, workspace?.file, part]).catch(() => undefined);
      // A failed initialization leaves only its exclusive task directory. The
      // task registry may inspect/clean it; never reuse or recursively erase it.
      throw translate(error);
    }
  }

  /** Only receipt recovery for an already published file. No data resume/truncate/epoch reset. */
  static async reopenCommitted(selection: DownloadSelection, expected: DownloadBinding,
    options: { hash?: LocalFileHasher } = {}): Promise<LocalDownload> {
    return LocalDownload.openStoredPublication(selection, expected, options, false);
  }

  /** Inspect an existing publish intent without changing disk. The caller must verify current remote authorization before resuming. */
  static async openPublication(selection: DownloadSelection, expected: DownloadBinding,
    options: { hash?: LocalFileHasher } = {}): Promise<LocalDownload> {
    return LocalDownload.openStoredPublication(selection, expected, options, true);
  }

  private static async openStoredPublication(selection: DownloadSelection, expected: DownloadBinding,
    options: { hash?: LocalFileHasher }, publication: boolean): Promise<LocalDownload> {
    let parent: Directory | undefined, workspace: Directory | undefined, part: FileHandle | undefined;
    let owner: DownloadOwner | undefined;
    try {
      const destinationPath = checkPath(selection.destinationPath); checkName(basename(destinationPath));
      if (!isIdentity(selection.parentIdentity)) fail('LOCAL_BAD_INPUT');
      const binding = validateBinding(expected), hasher = options.hash ?? defaultHasher;
      if (typeof hasher !== 'function') fail('LOCAL_BAD_INPUT');
      const trusted = { destinationPath, parentIdentity: Object.freeze({ ...selection.parentIdentity }) };
      owner = claimDownload(trusted.parentIdentity, binding.transferId);
      parent = await openDirectory(dirname(destinationPath), trusted.parentIdentity, false, owner);
      workspace = await openDirectory(join(parent.path, `.sft-${binding.transferId}`), undefined, true, owner);
      if (workspace.identity.dev !== parent.identity.dev) fail('LOCAL_UNSAFE');
      const path = join(workspace.path, 'state.json'), stateFile = await fs.open(path, readFlags);
      let record: Manifest, stateIdentity: NativeFileIdentity;
      try {
        const before = await checkNamedFile(path, stateFile, undefined, true);
        if (before.size > BigInt(manifestLimit) || before.nlink !== 1n) fail('LOCAL_UNSAFE');
        const bytes = Buffer.alloc(Number(before.size)); let offset = 0;
        while (offset < bytes.length) {
          const { bytesRead } = await stateFile.read(bytes, offset, bytes.length - offset, offset);
          if (bytesRead <= 0 || bytesRead > bytes.length - offset) fail('LOCAL_CHANGED'); offset += bytesRead;
        }
        unchanged(before, await checkNamedFile(path, stateFile, inode(before), true));
        record = parseManifest(bytes, trusted, binding); stateIdentity = inode(before);
      } finally { await stateFile.close(); }
      if (record.state !== 'COMMITTING' && (publication || record.state !== 'LOCAL_COMMITTED')) fail('LOCAL_RECOVERY_REQUIRED');
      part = await fs.open(join(workspace.path, 'content.part'), readFlags);
      await checkNamedFile(join(workspace.path, 'content.part'), part, record.partIdentity, true);
      const result = new LocalDownload(trusted, parent, workspace, part, record, owner);
      result.manifestIdentity = stateIdentity;
      result.hasher = hasher;
      if (publication) {
        result.acceptingData = false; result.publicationInstance = true;
        await result.publicationTarget(); return result;
      }
      if (!await result.existingFinal()) fail('LOCAL_RECOVERY_REQUIRED');
      await result.finishExisting(result.hasher);
      return result;
    } catch (error) {
      await closeDownloadHandles(owner, [parent?.file, workspace?.file, part]).catch(() => undefined);
      throw translate(error);
    }
  }

  /** Reopen authenticated data evidence with admission closed; only a fresh verified lease may enable DATA. */
  static async openRecovery(selection: DownloadSelection, expected: DownloadBinding,
    options: { hash?: LocalFileHasher; clock?: () => number; signal?: AbortSignal } = {}): Promise<LocalDownload> {
    let parent: Directory | undefined, workspace: Directory | undefined, part: FileHandle | undefined;
    let owner: DownloadOwner | undefined;
    try {
      const destinationPath = checkPath(selection.destinationPath); checkName(basename(destinationPath));
      if (!isIdentity(selection.parentIdentity)) fail('LOCAL_BAD_INPUT');
      const binding = validateBinding(expected), hasher = options.hash ?? defaultHasher, clock = options.clock ?? Date.now, signal = options.signal;
      if (typeof hasher !== 'function' || typeof clock !== 'function' || (signal !== undefined && !(signal instanceof AbortSignal))) fail('LOCAL_BAD_INPUT');
      aborted(signal); if (!timestamp(clock())) fail('LOCAL_BAD_INPUT');
      const trusted = { destinationPath, parentIdentity: Object.freeze({ ...selection.parentIdentity }) };
      owner = claimDownload(trusted.parentIdentity, binding.transferId);
      parent = await openDirectory(dirname(destinationPath), trusted.parentIdentity, false, owner);
      workspace = await openDirectory(join(parent.path, `.sft-${binding.transferId}`), undefined, true, owner);
      if (workspace.identity.dev !== parent.identity.dev) fail('LOCAL_UNSAFE');
      const path = join(workspace.path, 'state.json'), stateFile = await fs.open(path, readFlags);
      let record: Manifest, stateIdentity: NativeFileIdentity;
      try {
        const before = await checkNamedFile(path, stateFile, undefined, true);
        if (before.size > BigInt(manifestLimit) || before.nlink !== 1n) fail('LOCAL_UNSAFE');
        const bytes = Buffer.alloc(Number(before.size)); let offset = 0;
        while (offset < bytes.length) {
          aborted(signal);
          const { bytesRead } = await stateFile.read(bytes, offset, bytes.length - offset, offset);
          if (bytesRead <= 0 || bytesRead > bytes.length - offset) fail('LOCAL_CHANGED'); offset += bytesRead;
        }
        unchanged(before, await checkNamedFile(path, stateFile, inode(before), true));
        record = parseManifest(bytes, trusted, binding); stateIdentity = inode(before);
      } finally { await stateFile.close(); }
      if (!['RECEIVING', 'SUSPENDED', 'RESETTING'].includes(record.state) || record.leaseEpoch === null) fail('LOCAL_RECOVERY_REQUIRED');
      part = await fs.open(join(workspace.path, 'content.part'), writableFlags);
      const result = new LocalDownload(trusted, parent, workspace, part, record, owner);
      result.manifestIdentity = stateIdentity; result.hasher = hasher; result.clock = clock;
      result.acceptingData = false; result.recoveryInstance = true;
      result.ensureNotExpired(); aborted(signal);
      if (record.state === 'RESETTING') await result.completeReset('SUSPENDED', signal);
      else await result.verifyPrefix(record.durableOffset, record.durablePrefixSha256, signal);
      result.ensureNotExpired(); aborted(signal);
      return result;
    } catch (error) {
      await closeDownloadHandles(owner, [parent?.file, workspace?.file, part]).catch(() => undefined);
      throw translate(error);
    }
  }

  resetForLease(context: DownloadLeaseReset, options: { signal?: AbortSignal } = {}): Promise<LocalDownloadSnapshot> {
    if (this.persistenceFaulted) return Promise.reject(new LocalFileError('LOCAL_RECOVERY_REQUIRED'));
    if (this.closing || this.closed) return Promise.reject(new LocalFileError('LOCAL_CLOSED'));
    if (!this.recoveryInstance || this.resetRequested || this.acceptingData || !['RECEIVING', 'SUSPENDED'].includes(this.record.state)) {
      return Promise.reject(new LocalFileError('LOCAL_RECOVERY_REQUIRED'));
    }
    let captured: DownloadLeaseReset, signal: AbortSignal | undefined;
    try {
      if (!exactKeys(context, ['resumeOperationId', 'oldLeaseEpoch', 'newLeaseEpoch', 'targetOffset', 'targetPrefixSha256', 'createdAtMs', 'expiresAtMs'])) fail('LOCAL_BAD_INPUT');
      captured = Object.freeze({ ...context }); signal = options.signal;
      if (!isUuid(captured.resumeOperationId) || !epoch(captured.oldLeaseEpoch) || !epoch(captured.newLeaseEpoch)
        || captured.oldLeaseEpoch !== this.record.leaseEpoch || BigInt(captured.newLeaseEpoch) <= BigInt(captured.oldLeaseEpoch)
        || !safeSize(captured.targetOffset) || captured.targetOffset > this.record.durableOffset
        || typeof captured.targetPrefixSha256 !== 'string' || !hashPattern.test(captured.targetPrefixSha256)
        || (captured.targetOffset === 0 && captured.targetPrefixSha256 !== emptyHash)
        || (captured.targetOffset === this.record.durableOffset && captured.targetPrefixSha256 !== this.record.durablePrefixSha256)
        || captured.createdAtMs !== this.record.createdAtMs || !timestamp(captured.expiresAtMs)
        || captured.expiresAtMs <= captured.createdAtMs || captured.expiresAtMs - captured.createdAtMs > 7 * dayMs
        || captured.expiresAtMs <= this.record.lastProgressAtMs! || (signal !== undefined && !(signal instanceof AbortSignal))) fail('LOCAL_BAD_INPUT');
      aborted(signal); if (captured.expiresAtMs <= this.ensureNotExpired()) fail('LOCAL_EXPIRED');
    } catch (error) { return Promise.reject(translate(error)); }
    this.resetRequested = true;
    return this.run(async () => {
      try {
        this.resetAdmissionAllowed();
        this.ensureNotExpired(); aborted(signal);
        // Always prove the complete original checkpoint before accepting a smaller remote point.
        await this.verifyPrefix(this.record.durableOffset, this.record.durablePrefixSha256, signal);
        await this.verifyPrefix(captured.targetOffset, captured.targetPrefixSha256, signal);
        const now = this.ensureNotExpired(); if (captured.expiresAtMs <= now) fail('LOCAL_EXPIRED'); aborted(signal);
        const intent: DownloadResetIntent = { resumeOperationId: captured.resumeOperationId,
          oldLeaseEpoch: captured.oldLeaseEpoch, newLeaseEpoch: captured.newLeaseEpoch,
          oldDurableOffset: this.record.durableOffset, oldDurablePrefixSha256: this.record.durablePrefixSha256,
          targetOffset: captured.targetOffset, targetPrefixSha256: captured.targetPrefixSha256 };
        await this.persist({ ...this.record, state: 'RESETTING', expiresAtMs: Math.min(this.record.expiresAtMs, captured.expiresAtMs), resetIntent: intent });
        await this.completeReset('RECEIVING', signal);
        this.ensureNotExpired(); aborted(signal); this.resetAdmissionAllowed();
        this.acceptingData = true; return this.snapshot();
      } catch (error) { this.persistenceFaulted = true; this.acceptingData = false; throw error; }
    });
  }

  private resetAdmissionAllowed(): void {
    if (this.closing || this.closed) fail('LOCAL_CLOSED');
    if (this.cancellationRequested) fail('LOCAL_CANCELLED');
  }

  private async verifyPrefix(offset: number, expectedSha256: string, signal?: AbortSignal): Promise<LocalHashResult & { hash: Hash }> {
    this.ensureNotExpired(); aborted(signal);
    const before = await this.checkedPart(true, false);
    await this.ensureDestinationAbsent();
    if (Number(before.size) < offset || Number(before.size) > this.record.binding.size) fail('LOCAL_SIZE_MISMATCH');
    const result = await scanState(this.part, { size: offset, ...(signal ? { signal } : {}) });
    unchanged(before, await this.checkedPart(true, false)); await this.ensureDestinationAbsent(); this.ensureNotExpired(); aborted(signal);
    if (result.sha256 !== expectedSha256) fail('LOCAL_HASH_MISMATCH');
    return result;
  }
  private async ensureDestinationAbsent(): Promise<void> {
    try { await fs.lstat(this.selection.destinationPath); }
    catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return; throw error; }
    fail('LOCAL_CONFLICT');
  }

  private async completeReset(state: 'RECEIVING' | 'SUSPENDED', signal?: AbortSignal): Promise<void> {
    const intent = this.record.resetIntent;
    if (this.record.state !== 'RESETTING' || intent === null) fail('LOCAL_RECOVERY_REQUIRED');
    // A persisted intent authorizes a shorter file: never compare against its old durable offset here.
    const verified = await this.verifyPrefix(intent.targetOffset, intent.targetPrefixSha256, signal);
    this.ensureNotExpired(); aborted(signal);
    const before = await this.checkedPart(true, false);
    if (!sameIdentity(verified.identity, identity(before))) fail('LOCAL_CHANGED');
    if (Number(before.size) < intent.targetOffset) fail('LOCAL_SIZE_MISMATCH');
    await this.ensureDestinationAbsent(); this.ensureNotExpired(); aborted(signal);
    await this.part.truncate(intent.targetOffset);
    this.ensureNotExpired(); aborted(signal);
    await this.part.sync();
    const rebuilt = await this.verifyPrefix(intent.targetOffset, intent.targetPrefixSha256, signal);
    const after = await this.checkedPart(true, false);
    if (Number(after.size) !== intent.targetOffset || !sameIdentity(rebuilt.identity, identity(after))) fail('LOCAL_CHANGED');
    this.ensureNotExpired(); aborted(signal);
    await this.persist({ ...this.record, state, leaseEpoch: intent.newLeaseEpoch, receivedBytes: intent.targetOffset,
      durableOffset: intent.targetOffset, durablePrefixSha256: intent.targetPrefixSha256, resetIntent: null });
    this.ensureNotExpired(); aborted(signal);
    this.rolling = rebuilt.hash; this.observed = identity(after);
  }

  snapshot(): LocalDownloadSnapshot {
    return Object.freeze({ state: this.record.state, receivedBytes: this.record.receivedBytes,
      durableOffset: this.record.durableOffset, durablePrefixSha256: this.record.durablePrefixSha256,
      receipt: this.record.state === 'LOCAL_COMMITTED' ? Object.freeze(proof(this.record)!) : null,
      receiptAcknowledged: this.record.receiptAcknowledged, expiresAtMs: this.record.expiresAtMs,
      leaseEpoch: this.record.leaseEpoch, createdAtMs: this.record.createdAtMs, lastProgressAtMs: this.record.lastProgressAtMs,
      resetIntent: this.record.resetIntent === null ? null : Object.freeze({ ...this.record.resetIntent }) });
  }
  private run<T>(action: () => Promise<T>, reserved = false, closeOnly = false): Promise<T> {
    if (this.closed || (this.closing && !reserved)) return Promise.reject(new LocalFileError('LOCAL_CLOSED'));
    if (this.persistenceFaulted && !closeOnly) return Promise.reject(new LocalFileError('LOCAL_RECOVERY_REQUIRED'));
    if (!reserved && this.queued >= maxQueued) return Promise.reject(new LocalFileError('LOCAL_BUSY'));
    if (!reserved) this.queued++;
    const result = this.tail.then(() => {
      // Already queued work must not overwrite a preceding uncertain rename/link.
      if (this.persistenceFaulted && !closeOnly) fail('LOCAL_RECOVERY_REQUIRED');
      return action();
    }).catch((error: unknown) => { throw translate(error); });
    this.tail = result.then(() => undefined, () => undefined);
    return result.finally(() => { if (!reserved) this.queued--; });
  }
  private async checkedPart(writable = false, compareReceived = true): Promise<BigIntStats> {
    await checkDirectory(this.parent); await checkDirectory(this.workspace);
    const stat = await checkNamedFile(join(this.workspace.path, 'content.part'), this.part, this.record.partIdentity, true);
    if (String(stat.dev) !== this.parent.identity.dev || (writable && stat.nlink !== 1n)) fail('LOCAL_UNSAFE');
    if (compareReceived && this.record.state === 'RECEIVING' && this.observed
      && !sameIdentity(this.observed, identity(stat))) fail('LOCAL_CHANGED');
    return stat;
  }
  private receiving(): void {
    if (this.record.state === 'CANCELLED') fail('LOCAL_CANCELLED');
    if (this.record.state !== 'RECEIVING' || this.faulted) fail('LOCAL_RECOVERY_REQUIRED');
    this.ensureNotExpired();
  }
  private ensureNotExpired(): number {
    const now = this.clock(); if (!timestamp(now)) fail('LOCAL_BAD_INPUT');
    if (this.expired || now >= this.record.expiresAtMs) { this.expired = true; fail('LOCAL_EXPIRED'); }
    return now;
  }
  private checkpointRecord(state: 'RECEIVING' | 'SUSPENDED'): Manifest {
    const now = this.ensureNotExpired();
    const next = { ...this.record, state, durableOffset: this.record.receivedBytes,
      durablePrefixSha256: this.rolling.copy().digest('hex') };
    if (next.durableOffset > this.record.durableOffset && next.createdAtMs !== null && next.lastProgressAtMs !== null) {
      next.lastProgressAtMs = Math.max(now, next.lastProgressAtMs);
      next.expiresAtMs = Math.min(cappedTimeAdd(next.createdAtMs, 7 * dayMs), cappedTimeAdd(next.lastProgressAtMs, dayMs));
    }
    return next;
  }
  private async saveCheckpoint(state: 'RECEIVING' | 'SUSPENDED'): Promise<LocalDownloadSnapshot> {
    this.receiving();
    const before = await this.checkedPart(true);
    if (Number(before.size) !== this.record.receivedBytes) { this.faulted = true; fail('LOCAL_CHANGED'); }
    await this.part.sync(); unchanged(before, await this.checkedPart(true));
    await this.persist(this.checkpointRecord(state));
    try { this.ensureNotExpired(); }
    catch (error) { this.persistenceFaulted = true; throw error; }
    return this.snapshot();
  }

  /** Admitted synchronously so FINISH cannot overtake queued DATA. */
  write(offset: number, bytes: Uint8Array): Promise<number> {
    if (this.persistenceFaulted) return Promise.reject(new LocalFileError('LOCAL_RECOVERY_REQUIRED'));
    if (this.cancellationRequested) return Promise.reject(new LocalFileError('LOCAL_CANCELLED'));
    if (!this.acceptingData) return Promise.reject(new LocalFileError(this.closing || this.closed ? 'LOCAL_CLOSED' : 'LOCAL_RECOVERY_REQUIRED'));
    if (this.closing || this.closed) return Promise.reject(new LocalFileError('LOCAL_CLOSED'));
    if (this.queued >= maxQueued) return Promise.reject(new LocalFileError('LOCAL_BUSY'));
    if (!safeSize(offset) || !(bytes instanceof Uint8Array) || bytes.byteLength < 1 || bytes.byteLength > chunkBytes
      || offset + bytes.byteLength > this.record.binding.size) return Promise.reject(new LocalFileError('LOCAL_BAD_INPUT'));
    const payload = Buffer.from(bytes);
    return this.run(async () => {
      this.receiving();
      if (offset !== this.record.receivedBytes) fail('LOCAL_BAD_INPUT');
      try {
        const before = await this.checkedPart(true);
        if (Number(before.size) !== offset) fail('LOCAL_CHANGED');
        let written = 0;
        while (written < payload.byteLength) {
          const length = payload.byteLength - written;
          const { bytesWritten } = await this.part.write(payload, written, length, offset + written);
          if (!Number.isInteger(bytesWritten) || bytesWritten <= 0 || bytesWritten > length) fail('LOCAL_IO');
          written += bytesWritten;
        }
        const after = await this.checkedPart(true, false);
        if (Number(after.size) !== offset + written) fail('LOCAL_CHANGED');
        this.ensureNotExpired();
        this.observed = identity(after);
        this.rolling.update(payload); this.record.receivedBytes += written; return this.record.receivedBytes;
      } catch (error) { this.faulted = true; throw error; }
    }).finally(() => { payload.fill(0); });
  }

  checkpoint(): Promise<LocalDownloadSnapshot> {
    if (this.persistenceFaulted) return Promise.reject(new LocalFileError('LOCAL_RECOVERY_REQUIRED'));
    if (this.cancellationRequested) return Promise.reject(new LocalFileError('LOCAL_CANCELLED'));
    if (!this.acceptingData) return Promise.reject(new LocalFileError(this.closing || this.closed ? 'LOCAL_CLOSED' : 'LOCAL_RECOVERY_REQUIRED'));
    return this.run(() => this.saveCheckpoint('RECEIVING'));
  }

  /** Fence admission immediately, then drain admitted operations before saving and closing. */
  suspend(): Promise<LocalDownloadSnapshot> {
    if (this.suspendPending) return this.suspendPending;
    if (this.closing || this.closed) return Promise.reject(new LocalFileError('LOCAL_CLOSED'));
    this.acceptingData = false; this.closing = true;
    this.suspendPending = this.run(async () => {
      try {
        if (this.persistenceFaulted || this.faulted || this.transitionUnpersisted) fail('LOCAL_RECOVERY_REQUIRED');
        if (['COMMITTING', 'LOCAL_COMMITTED', 'CANCELLED'].includes(this.record.state)) return this.snapshot();
        if (this.recoveryInstance && !this.resetRequested) fail('LOCAL_RECOVERY_REQUIRED');
        if (this.record.leaseEpoch === null) fail('LOCAL_RECOVERY_REQUIRED');
        return await this.saveCheckpoint('SUSPENDED');
      } finally { await this.closeHandles(); }
    }, true, true);
    return this.suspendPending;
  }

  publish(options: { hash?: LocalFileHasher } = {}): Promise<ReceiptProof> {
    if (this.persistenceFaulted) return Promise.reject(new LocalFileError('LOCAL_RECOVERY_REQUIRED'));
    if (this.publicationInstance) return Promise.reject(new LocalFileError('LOCAL_RECOVERY_REQUIRED'));
    if (this.cancellationRequested && this.record.state !== 'LOCAL_COMMITTED') return Promise.reject(new LocalFileError('LOCAL_CANCELLED'));
    if (!this.acceptingData && this.record.state !== 'LOCAL_COMMITTED') return Promise.reject(new LocalFileError(this.closing || this.closed ? 'LOCAL_CLOSED' : 'LOCAL_RECOVERY_REQUIRED'));
    const suppliedHasher = options.hash;
    if (suppliedHasher !== undefined && typeof suppliedHasher !== 'function') return Promise.reject(new LocalFileError('LOCAL_BAD_INPUT'));
    return this.run(() => this.publishContent(suppliedHasher));
  }

  /** Publish complete recovered evidence only after the caller proves a current
   * AWAITING_RECEIPT task and READ authorization. DATA admission stays closed.
   */
  publishRecovered(): Promise<ReceiptProof> {
    if (this.publicationPending) return this.publicationPending;
    if (this.persistenceFaulted || !this.recoveryInstance || this.resetRequested || this.acceptingData || this.publicationInstance
      || !['RECEIVING', 'SUSPENDED'].includes(this.record.state) || this.record.resetIntent !== null
      || this.record.durableOffset !== this.record.binding.size || this.record.durablePrefixSha256 !== this.record.binding.sha256) {
      return Promise.reject(new LocalFileError('LOCAL_RECOVERY_REQUIRED'));
    }
    if (this.closing || this.closed) return Promise.reject(new LocalFileError('LOCAL_CLOSED'));
    if (this.cancellationRequested) return Promise.reject(new LocalFileError('LOCAL_CANCELLED'));
    this.publicationInstance = true;
    this.publicationPending = this.run(() => this.publishContent()).then(receipt => Object.freeze(receipt));
    return this.publicationPending;
  }

  private async publishContent(suppliedHasher?: LocalFileHasher): Promise<ReceiptProof> {
    if (this.record.state === 'LOCAL_COMMITTED') return proof(this.record)!;
    if (this.record.state === 'CANCELLED') fail('LOCAL_CANCELLED');
    if (this.faulted) fail('LOCAL_RECOVERY_REQUIRED');
    this.ensureNotExpired();
    if (this.record.receivedBytes !== this.record.binding.size) fail('LOCAL_SIZE_MISMATCH');
    this.hasher = suppliedHasher ?? this.hasher;
    const hasher = this.hasher;
    if (this.record.state === 'COMMITTING' && await this.existingFinal()) return this.finishExisting(hasher);
    const before = await this.checkedPart(true);
    await this.verifyContent(before, hasher);
    await this.part.sync(); unchanged(before, await this.checkedPart(true));
    this.ensureNotExpired();
    // Keep the in-memory terminal barrier and receipt even if intent fsync
    // fails. A retry must never return to data reception or mint a new ID.
    this.transitionUnpersisted = true; this.record.state = 'COMMITTING'; this.record.receiptId ??= randomUUID();
    await this.persist({ ...this.record, durableOffset: this.record.binding.size,
      durablePrefixSha256: this.record.binding.sha256 });
    unchanged(before, await this.checkedPart(true));
    this.ensureNotExpired();
    return this.linkAndCommit(before);
  }

  /** Complete the original publish intent, after the caller has checked the current remote task and READ authorization. */
  resumePublication(): Promise<ReceiptProof> {
    if (this.persistenceFaulted) return Promise.reject(new LocalFileError('LOCAL_RECOVERY_REQUIRED'));
    if (this.publicationPending) return this.publicationPending;
    if (!this.publicationInstance) return Promise.reject(new LocalFileError('LOCAL_RECOVERY_REQUIRED'));
    if (this.closing || this.closed) return Promise.reject(new LocalFileError('LOCAL_CLOSED'));
    if (this.cancellationRequested && this.record.state !== 'LOCAL_COMMITTED') return Promise.reject(new LocalFileError('LOCAL_CANCELLED'));
    if (this.queued >= maxQueued) return Promise.reject(new LocalFileError('LOCAL_BUSY'));
    this.publicationPending = this.run(async () => {
      try {
        if (this.record.state === 'LOCAL_COMMITTED') return proof(this.record)!;
        if (this.record.state === 'CANCELLED') fail('LOCAL_CANCELLED');
        if (this.record.state !== 'COMMITTING') fail('LOCAL_RECOVERY_REQUIRED');
        if (await this.publicationTarget()) return await this.finishExisting(this.hasher, true);
        const before = await this.checkedPart(true);
        await this.verifyContent(before, this.hasher);
        await this.part.sync(); unchanged(before, await this.checkedPart(true));
        return await this.linkAndCommit(before);
      } catch (error) { this.persistenceFaulted = true; throw error; }
    }).then(receipt => Object.freeze(receipt));
    return this.publicationPending;
  }

  private async linkAndCommit(before: BigIntStats): Promise<ReceiptProof> {
    try { await fs.link(join(this.workspace.path, 'content.part'), this.selection.destinationPath); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST' || !await this.existingFinal()) throw error;
    }
    try {
      await this.parent.file.sync();
      const linked = await this.checkedPart();
      // link() changes ctime/nlink; content length and mtime must still match
      // the fully verified and synchronized inode.
      if (linked.size !== before.size || linked.mtimeNs !== before.mtimeNs || linked.nlink !== 2n) fail('LOCAL_CHANGED');
      if (!await this.existingFinal()) fail('LOCAL_CHANGED');
      await this.persist({ ...this.record, state: 'LOCAL_COMMITTED' });
      return proof(this.record)!;
    } catch (error) { this.persistenceFaulted = true; throw error; }
  }

  /** Cancellation and publication share one queue. Successful publication always wins over later cancel. */
  cancel(): Promise<LocalDownloadSnapshot> {
    if (this.persistenceFaulted) return Promise.reject(new LocalFileError('LOCAL_RECOVERY_REQUIRED'));
    if (this.cancelPending) return this.cancelPending;
    if (this.closing || this.closed) return Promise.reject(new LocalFileError('LOCAL_CLOSED'));
    this.cancellationRequested = true;
    const pending = this.run(async () => {
      if (this.record.state === 'LOCAL_COMMITTED') return this.snapshot();
      if (this.record.state === 'COMMITTING' && await this.existingFinal()) {
        await this.finishExisting(this.hasher); return this.snapshot();
      }
      this.transitionUnpersisted = true; this.record.state = 'CANCELLED';
      await this.persist({ ...this.record, receiptAcknowledged: false });
      const partPath = join(this.workspace.path, 'content.part');
      let present = true;
      try { await fs.lstat(partPath); }
      catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') present = false; else throw error; }
      if (present) {
        const stat = await this.checkedPart();
        if (stat.nlink !== 1n) fail('LOCAL_UNSAFE');
        await fs.unlink(partPath);
      }
      try { await this.workspace.file.sync(); return this.snapshot(); }
      catch (error) { this.persistenceFaulted = true; throw error; }
    }, true);
    this.cancelPending = pending;
    void pending.catch(() => { this.cancelPending = undefined; });
    return pending;
  }

  markReceiptAcknowledged(receiptId: string): Promise<LocalDownloadSnapshot> {
    return this.run(async () => {
      if (this.record.state !== 'LOCAL_COMMITTED' || receiptId !== this.record.receiptId || !isUuid(receiptId)) fail('LOCAL_BAD_INPUT');
      if (!this.record.receiptAcknowledged) await this.persist({ ...this.record, receiptAcknowledged: true });
      return this.snapshot();
    });
  }

  close(): Promise<void> {
    if (this.closePending) return this.closePending;
    this.acceptingData = false; this.closing = true;
    this.closePending = this.suspendPending
      ? this.suspendPending.then(() => this.closeHandles(), () => this.closeHandles())
      : this.run(() => this.closeHandles(), true, true);
    return this.closePending;
  }
  private closeHandles(): Promise<void> {
    if (this.handleClosePending) return this.handleClosePending;
    this.closed = true; this.acceptingData = false;
    this.handleClosePending = closeDownloadHandles(this.owner, [this.part, this.workspace.file, this.parent.file])
      .catch((error: unknown) => { this.persistenceFaulted = true; throw translate(error); });
    return this.handleClosePending;
  }

  private async verifyContent(before: BigIntStats, hasher: LocalFileHasher): Promise<void> {
    if (Number(before.size) !== this.record.binding.size) fail('LOCAL_SIZE_MISMATCH');
    const file = await fs.open(join(this.workspace.path, 'content.part'), readFlags);
    try { unchanged(before, await checkNamedFile(join(this.workspace.path, 'content.part'), file, this.record.partIdentity, true)); }
    catch (error) { await file.close(); throw error; }
    const result = await hasher(file, identity(before));
    if (!sameIdentity(result.identity, identity(before))) fail('LOCAL_CHANGED');
    if (result.size !== this.record.binding.size) fail('LOCAL_SIZE_MISMATCH');
    if (result.sha256 !== this.record.binding.sha256) fail('LOCAL_HASH_MISMATCH');
    unchanged(before, await this.checkedPart());
  }
  /** An unrelated existing target is a conflict; symlinks never establish ownership. */
  private async existingFinal(): Promise<boolean> {
    await checkDirectory(this.parent); await checkDirectory(this.workspace);
    let stat: BigIntStats;
    try { stat = await fs.lstat(this.selection.destinationPath, { bigint: true }); }
    catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return false; throw error; }
    if (!stat.isFile() || !sameInode(inode(stat), this.record.partIdentity)) return false;
    regular(stat, true);
    if (Number(stat.size) !== this.record.binding.size) fail('LOCAL_CHANGED');
    return true;
  }
  private async publicationTarget(): Promise<boolean> {
    const stat = await this.checkedPart(), existing = await this.existingFinal();
    if (!existing) await this.ensureDestinationAbsent();
    if (stat.nlink !== (existing ? 2n : 1n)) fail('LOCAL_UNSAFE');
    if (Number(stat.size) !== this.record.binding.size) fail('LOCAL_SIZE_MISMATCH');
    return existing;
  }
  private async finishExisting(hasher: LocalFileHasher, publication = false): Promise<ReceiptProof> {
    try {
      const before = await this.checkedPart();
      if (publication && before.nlink !== 2n) fail('LOCAL_UNSAFE');
      await this.verifyContent(before, hasher);
      if (publication) { await this.part.sync(); unchanged(before, await this.checkedPart()); }
      if (!await this.existingFinal()) fail('LOCAL_CHANGED');
      await this.parent.file.sync();
      unchanged(before, await this.checkedPart());
      if (publication && !await this.existingFinal()) fail('LOCAL_CHANGED');
      await this.persist({ ...this.record, state: 'LOCAL_COMMITTED', durableOffset: this.record.binding.size,
        durablePrefixSha256: this.record.binding.sha256 });
      return proof(this.record)!;
    } catch (error) { this.persistenceFaulted = true; throw error; }
  }

  private async persist(next: Manifest): Promise<void> {
    if (this.persistenceFaulted) fail('LOCAL_RECOVERY_REQUIRED');
    await checkDirectory(this.parent); await checkDirectory(this.workspace);
    const path = join(this.workspace.path, 'state.json');
    if (this.manifestIdentity) {
      const existing = await fs.open(path, readFlags);
      try {
        const stat = await checkNamedFile(path, existing, this.manifestIdentity, true);
        if (stat.nlink !== 1n || stat.size > BigInt(manifestLimit)) fail('LOCAL_UNSAFE');
      } finally { await existing.close(); }
    }
    const bytes = Buffer.from(JSON.stringify(next));
    if (bytes.length > manifestLimit) fail('LOCAL_BAD_INPUT');
    const temporaryPath = join(this.workspace.path, `.state-${randomUUID()}.tmp`);
    const temporary = await fs.open(temporaryPath, newFlags, 0o600);
    let visible = false;
    try {
      try {
        let offset = 0;
        while (offset < bytes.length) {
          const { bytesWritten } = await temporary.write(bytes, offset, bytes.length - offset, offset);
          if (bytesWritten <= 0 || bytesWritten > bytes.length - offset) fail('LOCAL_IO'); offset += bytesWritten;
        }
        await temporary.sync(); await checkDirectory(this.workspace);
        if (this.manifestIdentity) await fs.rename(temporaryPath, path);
        else await fs.link(temporaryPath, path);
        visible = true;
        // Retain the new inode even if subsequent validation or sync fails.
        this.manifestIdentity = inode(await temporary.stat({ bigint: true }));
        await fs.unlink(temporaryPath).catch((error: NodeJS.ErrnoException) => { if (error.code !== 'ENOENT') throw error; });
        await checkNamedFile(path, temporary, this.manifestIdentity, true);
        await this.workspace.file.sync();
      } finally {
        try {
          await temporary.close().catch((error: unknown) => { this.persistenceFaulted = true; return Promise.reject(error); });
        }
        finally { bytes.fill(0); await fs.unlink(temporaryPath).catch(() => undefined); }
      }
      this.record = next; this.transitionUnpersisted = false;
    } catch (error) { if (visible) this.persistenceFaulted = true; throw error; }
  }
}
