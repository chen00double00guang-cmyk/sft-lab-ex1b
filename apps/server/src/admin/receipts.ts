import { createHash, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import fs, { type FileHandle } from 'node:fs/promises';
import { isAbsolute, join, relative, sep } from 'node:path';
import { validateRule, type AccessRule } from '../../../../packages/domain/src/access.js';
import { parseStrictJson } from '../../../../packages/protocol/src/strict-json.js';
import { fields, id, number } from './input.js';
import { AdminError } from './protocol.js';
import { MUTEX_FILE, PrivateFileMutex } from '../file-mutex.js';

export type SecurityChange = { kind: 'USER_DISABLED' | 'USER_ENABLED' | 'PASSWORD_RESET'; userId: string }
  | { kind: 'KEY_REVOKED'; userId: string; keyId: string }
  | { kind: 'ACL_REPLACED'; userId: string; rules: AccessRule[] };
export interface ReceiptCheckpoint { ledgerId: string; sequence: number; hash: string }
export interface SecurityReceipt {
  version: 1; ledgerId: string; sequence: number; previousHash: string; atMs: number;
  phase: 'INTENT' | 'APPLIED'; operationId: string; change: SecurityChange; hash: string;
}
const zero = '0'.repeat(64), recordLimit = 16 * 1024, maxRecords = 4096, maxBytes = 16 * 1024 ** 2;
const sequenceName = (sequence: number) => `${String(sequence).padStart(8, '0')}.json`;
function hash(value: unknown): string { return createHash('sha256').update(JSON.stringify(value)).digest('hex'); }
function validHash(value: unknown): string {
  if (typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value)) throw new AdminError('RECEIPT_CORRUPT'); return value;
}
function change(value: unknown): SecurityChange {
  const raw = fields(value, ['kind', 'userId'], ['keyId', 'rules']), userId = id(raw.userId);
  if (['USER_DISABLED', 'USER_ENABLED', 'PASSWORD_RESET'].includes(String(raw.kind))) {
    fields(raw, ['kind', 'userId']); return { kind: raw.kind as 'USER_DISABLED' | 'USER_ENABLED' | 'PASSWORD_RESET', userId };
  }
  if (raw.kind === 'KEY_REVOKED') { fields(raw, ['kind', 'userId', 'keyId']); return { kind: raw.kind, userId, keyId: id(raw.keyId) }; }
  if (raw.kind !== 'ACL_REPLACED' || !Array.isArray(raw.rules) || raw.rules.length > 256) throw new AdminError('RECEIPT_CORRUPT');
  fields(raw, ['kind', 'userId', 'rules']);
  const rules = raw.rules.map(value => {
    const item = fields(value, ['userId', 'resourceKind', 'resourceId', 'actions', 'effect', 'inherit']);
    const rule = { userId: item.userId, resourceKind: item.resourceKind, resourceId: item.resourceId,
      actions: item.actions, effect: item.effect, inherit: item.inherit } as AccessRule;
    validateRule(rule); if (rule.userId !== userId) throw new AdminError('RECEIPT_CORRUPT');
    return { ...rule, actions: [...rule.actions] };
  });
  return { kind: raw.kind, userId, rules };
}
async function readPrivate(path: string, limit: number): Promise<Buffer> {
  const file = await fs.open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = await file.stat();
    if (!before.isFile() || before.nlink !== 1 || before.uid !== process.getuid?.() || (before.mode & 0o7777) !== 0o600
      || before.size < 2 || before.size > limit) throw new AdminError('RECEIPT_UNSAFE_PATH');
    const bytes = Buffer.alloc(before.size + 1); let count = 0;
    while (count < bytes.length) { const result = await file.read(bytes, count, bytes.length - count, count); if (!result.bytesRead) break; count += result.bytesRead; }
    const after = await file.stat();
    if (count !== before.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs || after.nlink !== 1) throw new AdminError('RECEIPT_UNSAFE_PATH');
    return bytes.subarray(0, count);
  } finally { await file.close(); }
}
async function syncDirectory(path: string): Promise<void> { const dir = await fs.open(path, constants.O_RDONLY); try { await dir.sync(); } finally { await dir.close(); } }
async function privateDirectory(path: string): Promise<void> {
  if (!isAbsolute(path) || path.includes('\0')) throw new AdminError('RECEIPT_UNSAFE_PATH');
  try { await fs.mkdir(path, { mode: 0o700 }); } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error; }
  const info = await fs.lstat(path);
  if (!info.isDirectory() || info.isSymbolicLink() || (info.mode & 0o7777) !== 0o700 || info.uid !== process.getuid?.() || await fs.realpath(path) !== path) throw new AdminError('RECEIPT_UNSAFE_PATH');
}
async function acquireLock(directory: string): Promise<FileHandle> {
  const path = join(directory, 'owner.lock');
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const file = await fs.open(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600);
      try { await file.writeFile(JSON.stringify({ pid: process.pid, token: randomUUID(), version: 2 })); await file.sync(); await syncDirectory(directory); return file; }
      catch (error) { await file.close(); throw error; }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
      const before = await fs.lstat(path), owner = fields(parseStrictJson(await readPrivate(path, 256)), ['pid', 'token'], ['version']);
      const pid = number(owner.pid, 1, 0x7fffffff); id(owner.token);
      if (owner.version !== undefined && owner.version !== 2) throw new AdminError('RECEIPT_CORRUPT');
      // Version 2 owners always hold the kernel lease acquired by open().
      // Legacy live or ambiguous PID locks stay closed during migration.
      if (owner.version === undefined) {
        try { process.kill(pid, 0); throw new AdminError('RECEIPT_IN_USE'); }
        catch (probe) { if ((probe as NodeJS.ErrnoException).code !== 'ESRCH') throw probe; }
      }
      const after = await fs.lstat(path);
      if (after.ino !== before.ino || after.dev !== before.dev) throw new AdminError('RECEIPT_IN_USE');
      await fs.unlink(path); await syncDirectory(directory);
    }
  }
  throw new AdminError('RECEIPT_IN_USE');
}

/** Separate from the business volume. Every successful safety mutation has a synced receipt. */
export class SecurityReceipts {
  private readonly records: SecurityReceipt[] = [];
  private readonly pending = new Map<string, SecurityChange>();
  private bytes = 0;
  private recoveredTail = false;
  private failed = false;
  private closed = false;
  private accepted = 0;
  private lane: Promise<void> = Promise.resolve();
  private closePromise: Promise<void> | null = null;
  private ledgerId = '';
  private constructor(readonly directory: string, private readonly lock: FileHandle, private readonly limits: { records: number; bytes: number }, private readonly mutex: PrivateFileMutex) {}

  static async forData(dataDir: string, directory: string): Promise<SecurityReceipts> {
    const inside = (parent: string, child: string) => { const path = relative(parent, child); return path === '' || path !== '..' && !path.startsWith(`..${sep}`) && !isAbsolute(path); };
    if (!isAbsolute(dataDir) || !isAbsolute(directory) || inside(dataDir, directory) || inside(directory, dataDir)
      || await fs.realpath(dataDir) !== dataDir) throw new AdminError('RECEIPT_UNSAFE_PATH');
    const dataInfo = await fs.lstat(dataDir);
    if (!dataInfo.isDirectory() || dataInfo.uid !== process.getuid?.() || (dataInfo.mode & 0o7777) !== 0o700) throw new AdminError('RECEIPT_UNSAFE_PATH');
    const referencePath = join(dataDir, 'security-reference.json'); let reference: string | undefined;
    try {
      const value = fields(parseStrictJson(await readPrivate(referencePath, 256)), ['version', 'ledgerId']);
      if (value.version !== 1) throw new AdminError('RECEIPT_CORRUPT'); reference = id(value.ledgerId);
    } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
    const value = await SecurityReceipts.open(directory, { create: reference === undefined });
    try {
      if (reference !== undefined && reference !== value.checkpoint().ledgerId) throw new AdminError('RECEIPT_CHECKPOINT_MISMATCH');
      if (reference === undefined) {
        if (value.checkpoint().sequence !== 0) throw new AdminError('RECEIPT_REFERENCE_REQUIRED');
        const file = await fs.open(referencePath, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600);
        try { await file.writeFile(JSON.stringify({ version: 1, ledgerId: value.checkpoint().ledgerId }) + '\n'); await file.sync(); }
        finally { await file.close(); }
        await syncDirectory(dataDir);
      }
      return value;
    } catch (error) { await value.close(); throw error; }
  }

  static async open(directory: string, options: { create?: boolean; maxRecords?: number; maxBytes?: number } = {}): Promise<SecurityReceipts> {
    const limits = { records: number(options.maxRecords ?? maxRecords, 2, maxRecords), bytes: number(options.maxBytes ?? maxBytes, 512, maxBytes) };
    if (options.create === false) await fs.access(join(directory, 'identity.json'));
    await privateDirectory(directory);
    let mutex: PrivateFileMutex;
    try { mutex = PrivateFileMutex.acquire(join(directory, MUTEX_FILE)); }
    catch (error) { throw new AdminError((error as { code?: string }).code === 'MUTEX_IN_USE' ? 'RECEIPT_IN_USE' : 'RECEIPT_UNSAFE_PATH'); }
    let value: SecurityReceipts | undefined;
    try {
      value = new SecurityReceipts(directory, await acquireLock(directory), limits, mutex);
      await value.load(options.create !== false); return value;
    } catch (error) {
      if (value) await value.releaseLock(); else mutex.close();
      throw error instanceof AdminError ? error : new AdminError('RECEIPT_CORRUPT');
    }
  }
  private async atomic(name: string, value: unknown, replace = false): Promise<number> {
    const bytes = Buffer.from(JSON.stringify(value) + '\n');
    if (bytes.length > recordLimit) throw new AdminError('RECEIPT_LIMIT');
    const temporary = join(this.directory, `.pending-${randomUUID()}`), target = join(this.directory, name);
    const file = await fs.open(temporary, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600);
    try { await file.writeFile(bytes); await file.sync(); } finally { await file.close(); }
    // Final records are no-replace links. Head replacement is confined to this owned private directory.
    if (replace) { await readPrivate(target, recordLimit); await fs.rename(temporary, target); }
    else { await fs.link(temporary, target); await fs.unlink(temporary); }
    await syncDirectory(this.directory); return bytes.length;
  }
  private async load(create: boolean): Promise<void> {
    let names: string[] = [];
    const directory = await fs.opendir(this.directory);
    for await (const entry of directory) {
      if (names.length >= maxRecords + 20) throw new AdminError('RECEIPT_LIMIT'); names.push(entry.name);
    }
    // A crash can leave a temporary inode or a second link to a complete final record.
    for (const name of names.filter(name => /^\.pending-[a-f0-9-]{36}$/.test(name))) {
      const path = join(this.directory, name), info = await fs.lstat(path);
      if (!info.isFile() || info.isSymbolicLink() || info.uid !== process.getuid?.() || (info.mode & 0o7777) !== 0o600 || info.nlink > 2) throw new AdminError('RECEIPT_UNSAFE_PATH');
      await fs.unlink(path);
    }
    names = names.filter(name => !/^\.pending-[a-f0-9-]{36}$/.test(name));
    if (!names.includes('identity.json')) {
      if (!create || names.some(name => name !== 'owner.lock' && name !== MUTEX_FILE)) throw new AdminError('RECEIPT_CORRUPT');
      this.ledgerId = randomUUID(); await this.atomic('identity.json', { version: 1, ledgerId: this.ledgerId });
      await this.atomic('head.json', { ...this.checkpoint(), bytes: 0 });
      return;
    }
    const identity = fields(parseStrictJson(await readPrivate(join(this.directory, 'identity.json'), 256)), ['version', 'ledgerId']);
    if (identity.version !== 1) throw new AdminError('RECEIPT_CORRUPT'); this.ledgerId = id(identity.ledgerId);
    const head = fields(parseStrictJson(await readPrivate(join(this.directory, 'head.json'), 512)), ['ledgerId', 'sequence', 'hash', 'bytes']);
    if (head.ledgerId !== this.ledgerId) throw new AdminError('RECEIPT_CORRUPT');
    const savedSequence = number(head.sequence, 0, this.limits.records), savedBytes = number(head.bytes, 0, this.limits.bytes); validHash(head.hash);
    const files = names.filter(name => /^\d{8}\.json$/.test(name)).sort();
    if (names.some(name => !['identity.json', 'head.json', 'owner.lock', MUTEX_FILE].includes(name) && !files.includes(name)) || files.length > this.limits.records) throw new AdminError('RECEIPT_CORRUPT');
    let anchored = savedSequence === 0 && head.hash === zero && savedBytes === 0;
    for (const [index, name] of files.entries()) {
      if (name !== sequenceName(index + 1)) throw new AdminError('RECEIPT_CORRUPT');
      const bytes = await readPrivate(join(this.directory, name), recordLimit), raw = fields(parseStrictJson(bytes, { maxBytes: recordLimit, maxDepth: 12, maxNodes: 2048 }),
        ['version', 'ledgerId', 'sequence', 'previousHash', 'atMs', 'phase', 'operationId', 'change', 'hash']);
      const body = { version: 1 as const, ledgerId: this.ledgerId, sequence: index + 1, previousHash: this.checkpoint().hash,
        atMs: number(raw.atMs, 0, Number.MAX_SAFE_INTEGER), phase: raw.phase as 'INTENT' | 'APPLIED', operationId: id(raw.operationId), change: change(raw.change) };
      if (raw.version !== 1 || raw.ledgerId !== body.ledgerId || raw.sequence !== body.sequence || raw.previousHash !== body.previousHash
        || !['INTENT', 'APPLIED'].includes(body.phase) || validHash(raw.hash) !== hash(body)) throw new AdminError('RECEIPT_CORRUPT');
      this.accept({ ...body, hash: raw.hash as string }, bytes.length);
      if (this.bytes > this.limits.bytes) throw new AdminError('RECEIPT_LIMIT');
      if (index + 1 === savedSequence) anchored = head.hash === raw.hash && savedBytes === this.bytes;
    }
    if (!anchored) throw new AdminError('RECEIPT_CORRUPT');
    this.recoveredTail = this.records.length !== savedSequence;
  }
  checkpoint(): ReceiptCheckpoint { return { ledgerId: this.ledgerId, sequence: this.records.length, hash: this.records.at(-1)?.hash ?? zero }; }
  stats() { const exhausted = this.records.length >= this.limits.records - 1 || this.bytes + 1024 > this.limits.bytes;
    return { ...this.checkpoint(), bytes: this.bytes, pendingIntents: this.pending.size, accepted: this.accepted, exhausted,
      maintenanceRequired: this.failed || this.recoveredTail || this.pending.size > 0 || exhausted, failed: this.failed, recoveredTail: this.recoveredTail, closed: this.closed }; }
  since(checkpoint: ReceiptCheckpoint): SecurityReceipt[] {
    if (checkpoint.ledgerId !== this.ledgerId || !Number.isInteger(checkpoint.sequence) || checkpoint.sequence < 0 || checkpoint.sequence > this.records.length
      || checkpoint.hash !== (checkpoint.sequence ? this.records[checkpoint.sequence - 1]!.hash : zero)) throw new AdminError('RECEIPT_CHECKPOINT_MISMATCH');
    return structuredClone(this.records.slice(checkpoint.sequence));
  }
  begin(input: SecurityChange): Promise<string> {
    const value = change(input), operationId = randomUUID();
    return this.enqueue(async () => { await this.append('INTENT', operationId, value); return operationId; });
  }
  complete(operationId: string): Promise<ReceiptCheckpoint> {
    id(operationId);
    return this.enqueue(async () => {
      const value = this.pending.get(operationId); if (!value) throw new AdminError('RECEIPT_BAD_STATE');
      await this.append('APPLIED', operationId, value); return this.checkpoint();
    });
  }
  private accept(record: SecurityReceipt, bytes: number): void {
    if (record.phase === 'INTENT') {
      if (this.pending.has(record.operationId) || this.records.some(value => value.operationId === record.operationId)) throw new AdminError('RECEIPT_CORRUPT');
      this.pending.set(record.operationId, record.change);
    } else {
      if (JSON.stringify(this.pending.get(record.operationId)) !== JSON.stringify(record.change)) throw new AdminError('RECEIPT_CORRUPT');
      this.pending.delete(record.operationId);
    }
    this.records.push(record); this.bytes += bytes;
  }
  private async append(phase: 'INTENT' | 'APPLIED', operationId: string, value: SecurityChange): Promise<void> {
    const head = this.checkpoint(), body = { version: 1 as const, ledgerId: this.ledgerId, sequence: head.sequence + 1, previousHash: head.hash,
      atMs: Date.now(), phase, operationId, change: value }, record: SecurityReceipt = { ...body, hash: hash(body) };
    const size = Buffer.byteLength(JSON.stringify(record) + '\n');
    // Reserve a matching APPLIED record for every accepted INTENT.
    const reserved = [...this.pending.values()].reduce((sum, change) => sum + recordLimitFor(change), 0);
    if (head.sequence + (phase === 'INTENT' ? this.pending.size + 2 : 1) > this.limits.records
      || this.bytes + size + (phase === 'INTENT' ? reserved + recordLimitFor(value) : reserved - recordLimitFor(value)) > this.limits.bytes) throw new AdminError('RECEIPT_LIMIT');
    await this.atomic(sequenceName(record.sequence), record);
    await this.atomic('head.json', { ledgerId: this.ledgerId, sequence: record.sequence, hash: record.hash, bytes: this.bytes + size }, true);
    this.accept(record, size);
  }
  private enqueue<T>(action: () => Promise<T>): Promise<T> {
    if (this.closed) return Promise.reject(new AdminError('RECEIPT_CLOSED'));
    if (this.failed || this.recoveredTail) return Promise.reject(new AdminError('RECEIPT_MAINTENANCE_REQUIRED'));
    if (this.accepted >= 16) return Promise.reject(new AdminError('RECEIPT_BUSY'));
    this.accepted++;
    const job = this.lane.then(async () => { if (this.failed) throw new AdminError('RECEIPT_MAINTENANCE_REQUIRED');
      try { return await action(); } catch { this.failed = true; throw new AdminError('RECEIPT_MAINTENANCE_REQUIRED'); } });
    this.lane = job.then(() => {}, () => {});
    return job.finally(() => { this.accepted--; });
  }
  private async releaseLock(): Promise<void> {
    try { const own = await this.lock.stat(), current = await fs.lstat(join(this.directory, 'owner.lock'));
      if (own.ino !== current.ino || own.dev !== current.dev) throw new AdminError('RECEIPT_IN_USE');
      await fs.unlink(join(this.directory, 'owner.lock')); await syncDirectory(this.directory);
    } finally { try { await this.lock.close(); } finally { this.mutex.close(); } }
  }
  close(): Promise<void> { this.closed = true; this.closePromise ??= this.lane.finally(() => this.releaseLock()); return this.closePromise; }
}
function recordLimitFor(value: SecurityChange): number { return Buffer.byteLength(JSON.stringify(value)) + 512; }
