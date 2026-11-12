import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto';

export interface PasswordCredential {
  algorithm: 'scrypt-v1';
  salt: Uint8Array;
  hash: Uint8Array;
}

export const SCRYPT_PARAMETERS = Object.freeze({ N: 2 ** 17, r: 8, p: 1,
  maxmem: 192 * 1024 ** 2, keyLength: 32, saltLength: 16 });

export class PasswordError extends Error {
  constructor(public readonly code: 'KDF_BUSY' | 'KDF_ABORTED' | 'KDF_CLOSED'
    | 'INVALID_PASSWORD' | 'INVALID_CREDENTIAL' | 'KDF_FAILED') {
    super(code);
    this.name = 'PasswordError';
  }
}

interface Job {
  password: Buffer;
  salt: Buffer;
  signal: AbortSignal | undefined;
  onAbort: () => void;
  resolve: (hash: Buffer) => void;
  reject: (error: PasswordError) => void;
  started: boolean;
  settled: boolean;
}

/** Versioned parameters are fixed; untrusted database values cannot select KDF cost. */
export function validateCredential(value: PasswordCredential): void {
  if (!value || value.algorithm !== 'scrypt-v1' || !(value.salt instanceof Uint8Array)
    || value.salt.byteLength !== 16 || !(value.hash instanceof Uint8Array) || value.hash.byteLength !== 32) {
    throw new PasswordError('INVALID_CREDENTIAL');
  }
}

export function createDummyCredential(): PasswordCredential {
  return { algorithm: 'scrypt-v1', salt: randomBytes(16), hash: randomBytes(32) };
}

export class PasswordService {
  private readonly queue: Job[] = [];
  private readonly running = new Set<Job>();
  private closed = false;
  readonly maxConcurrent: number;
  readonly maxQueued: number;

  constructor(options: { maxConcurrent?: number; maxQueued?: number } = {}) {
    this.maxConcurrent = options.maxConcurrent ?? 2;
    this.maxQueued = options.maxQueued ?? 8;
    if (!Number.isInteger(this.maxConcurrent) || this.maxConcurrent < 1 || this.maxConcurrent > 2
      || !Number.isInteger(this.maxQueued) || this.maxQueued < 0 || this.maxQueued > 8) {
      throw new RangeError('KDF limits must be within 1–2 running and 0–8 queued');
    }
  }

  getStats(): { running: number; queued: number; closed: boolean } {
    return { running: this.running.size, queued: this.queue.length, closed: this.closed };
  }

  async hash(password: Uint8Array, options: { signal?: AbortSignal } = {}): Promise<PasswordCredential> {
    const salt = randomBytes(16);
    const hash = await this.derive(password, salt, options.signal);
    return { algorithm: 'scrypt-v1', salt, hash };
  }

  async verify(password: Uint8Array, credential: PasswordCredential,
    options: { signal?: AbortSignal } = {}): Promise<boolean> {
    validateCredential(credential);
    const expected = Buffer.from(credential.hash);
    try {
      const actual = await this.derive(password, credential.salt, options.signal);
      try { return timingSafeEqual(actual, expected); } finally { actual.fill(0); }
    } finally { expected.fill(0); }
  }

  close(): void {
    this.closed = true;
    for (const job of [...this.queue, ...this.running]) this.cancel(job, 'KDF_CLOSED');
  }

  private derive(password: Uint8Array, salt: Uint8Array, signal?: AbortSignal): Promise<Buffer> {
    if (!(password instanceof Uint8Array) || password.byteLength < 1 || password.byteLength > 1024) {
      return Promise.reject(new PasswordError('INVALID_PASSWORD'));
    }
    if (this.closed) return Promise.reject(new PasswordError('KDF_CLOSED'));
    if (signal?.aborted) return Promise.reject(new PasswordError('KDF_ABORTED'));
    if (this.running.size >= this.maxConcurrent && this.queue.length >= this.maxQueued) {
      return Promise.reject(new PasswordError('KDF_BUSY'));
    }
    return new Promise<Buffer>((resolve, reject) => {
      const job: Job = { password: Buffer.from(password), salt: Buffer.from(salt), signal,
        onAbort: () => this.cancel(job, 'KDF_ABORTED'), resolve, reject, started: false, settled: false };
      signal?.addEventListener('abort', job.onAbort, { once: true });
      this.queue.push(job);
      this.pump();
    });
  }

  private cancel(job: Job, code: 'KDF_ABORTED' | 'KDF_CLOSED'): void {
    if (job.settled) return;
    job.settled = true;
    job.signal?.removeEventListener('abort', job.onAbort);
    if (!job.started) {
      const index = this.queue.indexOf(job);
      if (index >= 0) this.queue.splice(index, 1);
      job.password.fill(0);
      job.salt.fill(0);
    }
    // An in-flight native scrypt cannot be cancelled; its slot remains occupied.
    job.reject(new PasswordError(code));
  }

  private pump(): void {
    while (!this.closed && this.running.size < this.maxConcurrent && this.queue.length > 0) {
      const job = this.queue.shift();
      if (!job) break;
      job.started = true;
      this.running.add(job);
      const complete = (error: Error | null, hash?: Buffer): void => {
        this.running.delete(job);
        job.password.fill(0);
        job.salt.fill(0);
        job.signal?.removeEventListener('abort', job.onAbort);
        if (job.settled) hash?.fill(0);
        else {
          job.settled = true;
          if (error || !hash) job.reject(new PasswordError('KDF_FAILED'));
          else job.resolve(hash);
        }
        this.pump();
      };
      try {
        scrypt(job.password, job.salt, SCRYPT_PARAMETERS.keyLength, SCRYPT_PARAMETERS, complete);
      } catch (error) {
        complete(error instanceof Error ? error : new Error('KDF failed'));
      }
    }
  }
}
