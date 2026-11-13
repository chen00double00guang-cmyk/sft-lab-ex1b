import { constants, type Stats } from 'node:fs';
import fs, { type FileHandle } from 'node:fs/promises';
import { isAbsolute, join, resolve } from 'node:path';

export const LOG_FILE_BYTES = 10 * 1024 ** 2;
export const LOG_FILE_COUNT = 5;
export const LOG_LINE_BYTES = 1024;
export const LOG_PENDING_RECORDS = 128;
export const LOG_RATE_WINDOW_MS = 60000;
const batchBytes = 64 * 1024, rateKeys = 64;
const token = /^[A-Z][A-Z0-9_]{0,63}$/, uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const optionalIds = ['connectionId', 'userId', 'requestId', 'transferId'] as const;
const optionalNumbers = ['bytes', 'durationMs', 'count'] as const;
const allowed = new Set(['event', 'code', ...optionalIds, ...optionalNumbers, 'taskRevision', 'sourceEvent']);
const missing = (error: unknown) => (error as NodeJS.ErrnoException | null)?.code === 'ENOENT';
const same = (a: Stats, b: Stats) => a.dev === b.dev && a.ino === b.ino;
const add = (value: number, amount = 1) => Math.min(Number.MAX_SAFE_INTEGER, value + amount);
export class RuntimeLogError extends Error {
  constructor(readonly code: 'LOG_STATE_UNSAFE' | 'LOG_IO' | 'LOG_CLOSE_UNCERTAIN') { super(code); }
}
export interface RuntimeLogEntry {
  event: string; code: string;
  connectionId?: string; userId?: string; requestId?: string; transferId?: string;
  taskRevision?: string; bytes?: number; durationMs?: number; count?: number; sourceEvent?: string;
}
interface Directory { path: string; file: FileHandle; identity: Stats }
interface Rate { event: string; code: string; began: number; suppressed: number }
/** Trusted monotonic clock seam for tests; never a config/CLI option. */
export interface RuntimeLogClock { now(): number; every(ms: number, action: () => void): () => void }
const clock: RuntimeLogClock = { now: () => performance.now(), every: (ms, action) => {
  const timer = setInterval(action, ms); timer.unref(); return () => clearInterval(timer);
} };

function privateFile(value: Stats): void {
  if (!value.isFile() || value.isSymbolicLink() || value.uid !== process.getuid?.() || value.nlink !== 1
    || (value.mode & 0o7777) !== 0o600 || value.size > LOG_FILE_BYTES) throw new RuntimeLogError('LOG_STATE_UNSAFE');
}
async function checkDirectory(value: Directory): Promise<void> {
  const info = await fs.lstat(value.path), held = await value.file.stat();
  if (!info.isDirectory() || info.isSymbolicLink() || info.uid !== process.getuid?.() || (info.mode & 0o7777) !== 0o700
    || !same(info, value.identity) || !same(held, value.identity)) throw new RuntimeLogError('LOG_STATE_UNSAFE');
}
async function directory(path: string): Promise<Directory> {
  const file = await fs.open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY);
  try { const result = { path, file, identity: await file.stat() }; await checkDirectory(result); return result; }
  catch (error) { await file.close(); throw error; }
}
function encode(input: RuntimeLogEntry): Buffer | null {
  if (!input || typeof input !== 'object' || Object.keys(input).some(key => !allowed.has(key))
    || typeof input.event !== 'string' || typeof input.code !== 'string' || !token.test(input.event) || !token.test(input.code)) return null;
  for (const key of optionalIds) if (input[key] !== undefined && (typeof input[key] !== 'string' || !uuid.test(input[key]))) return null;
  for (const key of optionalNumbers) if (input[key] !== undefined && (!Number.isSafeInteger(input[key]) || input[key]! < 0)) return null;
  if (input.taskRevision !== undefined && (typeof input.taskRevision !== 'string' || !/^[1-9][0-9]{0,19}$/.test(input.taskRevision)
    || BigInt(input.taskRevision) > 18446744073709551615n)) return null;
  if (input.sourceEvent !== undefined && (typeof input.sourceEvent !== 'string' || !token.test(input.sourceEvent))) return null;
  const bytes = Buffer.from(`${JSON.stringify({ timestamp: new Date().toISOString(), ...input })}\n`);
  return bytes.length <= LOG_LINE_BYTES ? bytes : null;
}

/** Observational log with a bounded async writer. Critical business audit stays
 * in SQLite transactions. Only fixed private leaves may be rotated/deleted.
 */
export class RuntimeLog {
  private file: FileHandle | null = null;
  private identity: Stats | null = null;
  private bytes = 0;
  private readonly queue: Buffer[] = [];
  private pendingRecords = 0;
  private pendingBytes = 0;
  private running: Promise<void> | null = null;
  private readonly rates = new Map<string, Rate>();
  private cancelTimer: (() => void) | null = null;
  private failure: RuntimeLogError['code'] | null = null;
  private closeUncertain = false;
  private closing = false;
  private closePromise: Promise<void> | null = null;
  private written = 0;
  private dropped = 0;
  private invalid = 0;
  private merged = 0;
  private rotations = 0;
  private tailRecoveredBytes = 0;
  private constructor(private readonly root: Directory, private readonly logs: Directory,
    private readonly onFailure: (code: string) => void, private readonly time: RuntimeLogClock) {}
  static async open(dataDir: string, onFailure: (code: string) => void = () => {}, time: RuntimeLogClock = clock): Promise<RuntimeLog> {
    if (!isAbsolute(dataDir) || resolve(dataDir) !== dataDir || await fs.realpath(dataDir) !== dataDir) throw new RuntimeLogError('LOG_STATE_UNSAFE');
    const root = await directory(dataDir); let logs: Directory | undefined, result: RuntimeLog | undefined;
    try {
      const path = join(dataDir, 'logs');
      try { await fs.mkdir(path, { mode: 0o700 }); } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error; }
      logs = await directory(path); await root.file.sync(); await logs.file.sync();
      result = new RuntimeLog(root, logs, onFailure, time);
      const names = await fs.readdir(path);
      if (names.some(name => !Array.from({ length: LOG_FILE_COUNT }, (_, i) => result!.name(i)).includes(name))) throw new RuntimeLogError('LOG_STATE_UNSAFE');
      for (let i = 0; i < LOG_FILE_COUNT; i++) await result.leaf(i);
      await result.openActive(false); await result.recoverTail();
      result.cancelTimer = time.every(1000, () => result!.summaries(false));
      if (result.tailRecoveredBytes) result.record({ event: 'LOG_TAIL_RECOVERED', code: 'OK', bytes: result.tailRecoveredBytes });
      return result;
    } catch (error) {
      let closeFailed = false;
      for (const file of [result?.file, logs?.file, root.file]) if (file) {
        try { await file.close(); } catch { closeFailed = true; }
      }
      if (closeFailed) throw new RuntimeLogError('LOG_CLOSE_UNCERTAIN');
      throw error instanceof RuntimeLogError ? error : new RuntimeLogError('LOG_IO');
    }
  }
  private name(index: number): string { return index === 0 ? 'server.jsonl' : `server.jsonl.${index}`; }
  private path(index: number): string { return join(this.logs.path, this.name(index)); }
  private async safe(): Promise<void> { await checkDirectory(this.root); await checkDirectory(this.logs); }
  private async leaf(index: number): Promise<Stats | null> {
    await this.safe();
    try { const value = await fs.lstat(this.path(index)); privateFile(value); return value; }
    catch (error) { if (missing(error)) return null; throw error; }
  }
  private async openActive(fresh: boolean): Promise<void> {
    const existing = await this.leaf(0); if (fresh && existing) throw new RuntimeLogError('LOG_STATE_UNSAFE');
    this.file = await fs.open(this.path(0), constants.O_RDWR | constants.O_APPEND | constants.O_NOFOLLOW | constants.O_NONBLOCK
      | (existing ? 0 : constants.O_CREAT | constants.O_EXCL), 0o600);
    const info = await this.file.stat(); privateFile(info);
    if (existing && !same(info, existing)) throw new RuntimeLogError('LOG_STATE_UNSAFE');
    this.identity = info; this.bytes = info.size; await this.checkActive(); await this.logs.file.sync();
  }
  private async checkActive(): Promise<void> {
    const named = await this.leaf(0), held = await this.file!.stat(); privateFile(held);
    if (!named || !this.identity || !same(named, this.identity) || !same(held, this.identity)
      || held.size !== this.bytes || named.size !== this.bytes) throw new RuntimeLogError('LOG_STATE_UNSAFE');
  }
  private async recoverTail(): Promise<void> {
    if (!this.bytes) return;
    const tail = Buffer.alloc(Math.min(LOG_LINE_BYTES, this.bytes)), start = this.bytes - tail.length;
    const read = await this.file!.read(tail, 0, tail.length, start); await this.checkActive();
    if (read.bytesRead !== tail.length) throw new RuntimeLogError('LOG_IO');
    if (tail.at(-1) === 10) return;
    const newline = tail.lastIndexOf(10);
    if (newline < 0 && start !== 0) throw new RuntimeLogError('LOG_STATE_UNSAFE');
    const end = start + newline + 1; this.tailRecoveredBytes = this.bytes - end;
    await this.file!.truncate(end); this.bytes = end; await this.file!.sync(); await this.checkActive();
  }
  stats() { return { failed: this.failure !== null, lastCode: this.failure, closing: this.closing, closeUncertain: this.closeUncertain,
    pendingRecords: this.pendingRecords, pendingBytes: this.pendingBytes, maxPendingRecords: LOG_PENDING_RECORDS, maxLineBytes: LOG_LINE_BYTES,
    maxFileBytes: LOG_FILE_BYTES, fileCountLimit: LOG_FILE_COUNT, currentBytes: this.bytes, writtenRecords: this.written,
    droppedRecords: this.dropped, invalidRecords: this.invalid, mergedRateEvents: this.merged, rateKeys: this.rates.size,
    rotations: this.rotations, tailRecoveredBytes: this.tailRecoveredBytes }; }
  record(input: RuntimeLogEntry): boolean {
    if (this.closing || this.failure) { this.dropped = add(this.dropped); return false; }
    const bytes = encode(input); if (!bytes) { this.invalid = add(this.invalid); return false; }
    if (input.code === 'RATE_LIMITED') {
      this.summaries(false); const key = `${input.event}:${input.code}`, previous = this.rates.get(key);
      if (previous) { previous.suppressed = add(previous.suppressed); this.merged = add(this.merged); return true; }
      if (this.rates.size >= rateKeys) { this.dropped = add(this.dropped); return false; }
      if (!this.enqueue(bytes)) return false;
      this.rates.set(key, { event: input.event, code: input.code, began: this.time.now(), suppressed: 0 }); return true;
    }
    return this.enqueue(bytes);
  }
  private summaries(all: boolean): void {
    if (this.closing || this.failure) return;
    const now = this.time.now();
    for (const [key, value] of this.rates) if (all || now - value.began >= LOG_RATE_WINDOW_MS) {
      if (value.suppressed) this.enqueue(encode({ event: 'RATE_LIMIT_SUMMARY', code: value.code, sourceEvent: value.event,
        count: value.suppressed, durationMs: Math.max(0, Math.round(now - value.began)) })!);
      this.rates.delete(key);
    }
  }
  private enqueue(bytes: Buffer): boolean {
    if (this.pendingRecords >= LOG_PENDING_RECORDS) { this.dropped = add(this.dropped); return false; }
    this.queue.push(bytes); this.pendingRecords++; this.pendingBytes += bytes.length; this.drain(); return true;
  }
  private drain(): void {
    if (this.running || this.failure) return;
    const job = this.writeQueue(); this.running = job;
    void job.finally(() => { if (this.running === job) this.running = null; if (this.queue.length) this.drain(); }).catch(() => {});
  }
  private fail(error: unknown): void {
    if (!this.failure) {
      this.failure = error instanceof RuntimeLogError ? error.code : 'LOG_IO';
      try { this.onFailure(this.failure); } catch { /* A bounded observer cannot restart the writer. */ }
    }
    this.dropped = add(this.dropped, this.pendingRecords); this.queue.length = 0; this.pendingRecords = 0; this.pendingBytes = 0;
    this.rates.clear(); this.cancelTimer?.(); this.cancelTimer = null;
  }
  private async writeQueue(): Promise<void> {
    await Promise.resolve();
    try {
      do {
        while (this.queue.length) {
          if (this.bytes + this.queue[0]!.length > LOG_FILE_BYTES) await this.rotate();
          const lines: Buffer[] = []; let size = 0;
          while (this.queue.length && size + this.queue[0]!.length <= Math.min(batchBytes, LOG_FILE_BYTES - this.bytes)) {
            const line = this.queue.shift()!; lines.push(line); size += line.length;
          }
          await this.checkActive(); const content = Buffer.concat(lines, size); let offset = 0;
          while (offset < content.length) {
            const result = await this.file!.write(content, offset, content.length - offset, null);
            if (result.bytesWritten <= 0) throw new RuntimeLogError('LOG_IO'); offset += result.bytesWritten;
          }
          this.bytes += size; await this.checkActive(); this.pendingRecords -= lines.length; this.pendingBytes -= size;
          this.written = add(this.written, lines.length);
        }
        await this.file!.sync();
      } while (this.queue.length);
    } catch (error) { this.fail(error); }
  }
  private async closeOwned(file: FileHandle): Promise<void> {
    try { await file.close(); } catch { this.closeUncertain = true; throw new RuntimeLogError('LOG_CLOSE_UNCERTAIN'); }
  }
  private async rotate(): Promise<void> {
    await this.checkActive(); await this.file!.sync(); await this.closeOwned(this.file!); this.file = null;
    if (await this.leaf(LOG_FILE_COUNT - 1)) { await fs.unlink(this.path(LOG_FILE_COUNT - 1)); await this.safe(); }
    for (let i = LOG_FILE_COUNT - 2; i >= 0; i--) if (await this.leaf(i)) {
      if (await this.leaf(i + 1)) throw new RuntimeLogError('LOG_STATE_UNSAFE');
      await fs.rename(this.path(i), this.path(i + 1)); await this.safe();
    }
    await this.openActive(true); await this.logs.file.sync(); this.rotations = add(this.rotations);
  }
  async flush(): Promise<void> {
    while (this.running) await this.running;
    if (this.failure) throw new RuntimeLogError(this.failure);
  }
  close(): Promise<void> {
    if (this.closePromise) return this.closePromise;
    this.cancelTimer?.(); this.cancelTimer = null; this.summaries(true); this.closing = true;
    this.closePromise = (async () => {
      try {
        await this.flush();
        // The final counters must survive a normal exit even if the queue was
        // full when a close-time rate summary was offered.
        if (this.dropped) this.enqueue(encode({ event: 'LOG_DROPPED_SUMMARY', code: 'LOG_DROPPED', count: this.dropped })!);
        if (this.invalid) this.enqueue(encode({ event: 'LOG_INVALID_SUMMARY', code: 'LOG_INVALID', count: this.invalid })!);
        await this.flush();
      }
      catch (error) { this.fail(error); }
      for (const file of [this.file, this.logs.file, this.root.file]) if (file) {
        try { await this.closeOwned(file); } catch (error) { this.fail(error); }
      }
      this.file = null;
      if (this.closeUncertain) throw new RuntimeLogError('LOG_CLOSE_UNCERTAIN');
      if (this.failure) throw new RuntimeLogError(this.failure);
    })(); return this.closePromise;
  }
}
