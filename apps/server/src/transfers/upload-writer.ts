import { createHash, type Hash } from 'node:crypto';
import type { FileHandle } from 'node:fs/promises';
import { LIMITS } from '../../../../packages/domain/src/limits.js';
import { writeAll } from '../../../../packages/storage/src/server-files.js';

export interface DurablePoint { durableOffset: number; durablePrefixSha256: string }
export class UploadWriteError extends Error {
  constructor(readonly code: string) { super(code); this.name = 'UploadWriteError'; }
}
export interface UploadWriterOptions {
  close?(file: FileHandle): Promise<void>;
  /** Internal only: file and prefix were independently verified after a durable reset intent. */
  initial?: DurablePoint & { hash: Hash };
  /** Persist metadata after the staging file sync; do not send acknowledgments here. */
  checkpoint(point: DurablePoint): Promise<void>;
  /** Runs only after both file and metadata durability, and may issue fresh credit. */
  committed?(point: DurablePoint): Promise<void>;
  failed?(error: Error): void;
  checkpointObserved?(durationMs: number): void;
  checkpointMs?: number;
}

/** One owned staging descriptor and one bounded ordered lane per upload lease. */
export class UploadWriter {
  private readonly hash: Hash;
  private accepted = 0;
  private written = 0;
  private durable = 0;
  private prefix = createHash('sha256').digest('hex');
  private sendLimit = 0;
  private queuedBytes = 0;
  private tail: Promise<void> = Promise.resolve();
  private timer: ReturnType<typeof setTimeout> | null = null;
  private timerQueued = false;
  private fault: Error | null = null;
  private sealed = false;
  private finishPromise: Promise<DurablePoint> | null = null;
  private pausePromise: Promise<DurablePoint> | null = null;
  private closePromise: Promise<void> | null = null;

  constructor(private readonly file: FileHandle, readonly size: number, private readonly options: UploadWriterOptions) {
    if (!Number.isSafeInteger(size) || size < 0 || size > LIMITS.maxFileBytes
      || !Number.isInteger(options.checkpointMs ?? LIMITS.checkpointMs)
      || (options.checkpointMs ?? LIMITS.checkpointMs) < 1 || (options.checkpointMs ?? LIMITS.checkpointMs) > LIMITS.checkpointMs) {
      throw new UploadWriteError('INVALID_INPUT');
    }
    const initial = options.initial;
    if (initial) {
      if (!Number.isSafeInteger(initial.durableOffset) || initial.durableOffset < 0 || initial.durableOffset > size
        || typeof initial.durablePrefixSha256 !== 'string' || !/^[0-9a-f]{64}$/.test(initial.durablePrefixSha256)
        || (initial.durableOffset === 0 && initial.durablePrefixSha256 !== this.prefix)) throw new UploadWriteError('INVALID_INPUT');
      // Copy the rolling state, rather than retaining a mutable caller-owned Hash.
      // A final digest alone cannot initialize incremental SHA-256.
      try {
        this.hash = initial.hash.copy();
        if (this.hash.copy().digest('hex') !== initial.durablePrefixSha256) throw new Error('Mismatch');
      } catch { throw new UploadWriteError('INVALID_INPUT'); }
      this.accepted = this.written = this.durable = this.sendLimit = initial.durableOffset;
      this.prefix = initial.durablePrefixSha256;
    } else this.hash = createHash('sha256');
  }
  snapshot(): DurablePoint & { acceptedOffset: number; writtenOffset: number; sendLimit: number; queuedBytes: number; sealed: boolean } {
    return { acceptedOffset: this.accepted, writtenOffset: this.written, durableOffset: this.durable,
      durablePrefixSha256: this.prefix, sendLimit: this.sendLimit, queuedBytes: this.queuedBytes, sealed: this.sealed };
  }
  grant(limit: number): void {
    if (this.fault) throw this.fault;
    if (this.sealed || !Number.isSafeInteger(limit) || limit < this.sendLimit || limit > this.size
      || limit > this.durable + LIMITS.taskWindowBytes) throw new UploadWriteError('FLOW_CONTROL');
    this.sendLimit = limit;
  }
  /** The caller keeps bytes unchanged until the returned promise settles. */
  receive(offset: number, bytes: Uint8Array): Promise<void> {
    if (this.fault) return Promise.reject(this.fault);
    if (this.sealed) return Promise.reject(new UploadWriteError('BAD_STATE'));
    if (!(bytes instanceof Uint8Array) || bytes.byteLength < 1 || bytes.byteLength > 64 * 1024
      || offset !== this.accepted || offset + bytes.byteLength > this.sendLimit
      || this.queuedBytes + bytes.byteLength > LIMITS.taskWindowBytes) return Promise.reject(new UploadWriteError('FLOW_CONTROL'));
    this.accepted += bytes.byteLength; this.queuedBytes += bytes.byteLength;
    const job = this.enqueue(async () => {
      await writeAll(this.file, bytes, offset);
      if (this.fault) throw this.fault;
      this.hash.update(bytes); this.written += bytes.byteLength;
      if (this.written - this.durable >= LIMITS.checkpointBytes || this.written === this.size) await this.sync();
      else this.armTimer();
    });
    return job.finally(() => { this.queuedBytes -= bytes.byteLength; });
  }
  private enqueue(operation: () => Promise<void>): Promise<void> {
    const job = this.tail.then(async () => {
      if (this.fault) throw this.fault;
      await operation();
    });
    this.tail = job.catch(error => { this.fail(error); });
    return job;
  }
  private fail(error: unknown): void {
    if (this.fault) return;
    this.fault = error instanceof Error ? error : new UploadWriteError('STORAGE_UNAVAILABLE');
    this.clearTimer();
    try { this.options.failed?.(this.fault); } catch { /* Observation cannot reopen a failed writer. */ }
  }
  private clearTimer(): void { if (this.timer) clearTimeout(this.timer); this.timer = null; }
  private armTimer(): void {
    if (this.timer || this.timerQueued || this.sealed || this.fault) return;
    this.timer = setTimeout(() => {
      this.timer = null; this.timerQueued = true;
      void this.enqueue(async () => {
        try { await this.sync(); } finally { this.timerQueued = false; }
      }).catch(() => { this.timerQueued = false; });
    }, this.options.checkpointMs ?? LIMITS.checkpointMs);
    this.timer.unref();
  }
  private async sync(force = false): Promise<void> {
    this.clearTimer();
    if (!force && this.written === this.durable) return;
    const started = performance.now();
    const point = { durableOffset: this.written, durablePrefixSha256: this.hash.copy().digest('hex') };
    try {
      await this.file.sync();
      if (this.fault) throw this.fault;
      // Only a successful durable metadata transaction advances this writer's checkpoint.
      await this.options.checkpoint(point);
    } finally {
      try { this.options.checkpointObserved?.(performance.now() - started); } catch { /* Metrics never alter persistence. */ }
    }
    this.durable = point.durableOffset; this.prefix = point.durablePrefixSha256;
    if (this.fault) throw this.fault;
    await this.options.committed?.(point);
    if (this.fault) throw this.fault;
  }
  /** Fences further DATA immediately; queued writes and the final checkpoint precede return. */
  finish(): Promise<DurablePoint> {
    if (this.finishPromise) return this.finishPromise;
    if (this.pausePromise) return Promise.reject(new UploadWriteError('BAD_STATE'));
    this.sealed = true; this.clearTimer();
    this.finishPromise = (async () => {
      try {
        await this.enqueue(async () => {
          if (this.written !== this.size || this.accepted !== this.size) throw new UploadWriteError('SIZE_MISMATCH');
          await this.sync(true);
        });
      } finally { await this.close(); }
      if (this.fault) throw this.fault;
      return { durableOffset: this.durable, durablePrefixSha256: this.prefix };
    })();
    return this.finishPromise;
  }
  /** Fences admission synchronously and durably saves all already accepted bytes, without publishing. */
  pause(): Promise<DurablePoint> {
    if (this.pausePromise) return this.pausePromise;
    if (this.finishPromise) return Promise.reject(new UploadWriteError('BAD_STATE'));
    this.sealed = true; this.clearTimer();
    this.pausePromise = (async () => {
      try {
        await this.enqueue(() => this.sync(true));
      } finally { await this.close(); }
      if (this.fault) throw this.fault;
      return { durableOffset: this.durable, durablePrefixSha256: this.prefix };
    })();
    return this.pausePromise;
  }
  /** Cancellation freezes admission, drains bounded I/O, then closes the owned descriptor. */
  async abort(code = 'CANCELLED'): Promise<void> {
    this.sealed = true; this.fail(new UploadWriteError(code));
    await this.tail;
    await this.close();
  }
  private close(): Promise<void> { this.closePromise ??= this.options.close ? this.options.close(this.file) : this.file.close(); return this.closePromise; }
}
