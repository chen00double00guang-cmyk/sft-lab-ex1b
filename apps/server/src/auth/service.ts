import { randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { AuthRateLimiter, PasswordError, createDummyCredential, validateCredential } from '../../../../packages/security/src/index.js';
import type { PasswordService } from '../../../../packages/security/src/index.js';
import { DEFAULT_RESOURCES, type ResourceLimits } from '../../../../packages/domain/src/resources.js';
import type { DatabaseClient } from '../db/client.js';
import { DatabaseError } from '../db/types.js';
import type { PasswordCredential, Principal, PublicUser } from '../db/types.js';

export type AuthErrorCode = 'AUTH_FAILED' | 'AUTH_IN_PROGRESS' | 'ALREADY_AUTHENTICATED'
  | 'CONNECTION_CLOSED' | 'AUTH_TIMEOUT' | 'RATE_LIMITED' | 'SERVER_BUSY' | 'SESSION_LIMIT'
  | 'SERVICE_CLOSED' | 'SERVICE_MAINTENANCE' | 'AUTH_UNAVAILABLE' | 'INVALID_INPUT';

export class AuthError extends Error {
  readonly retryAfterMs: number | undefined;
  constructor(readonly code: AuthErrorCode, options: { cause?: unknown; retryAfterMs?: number } = {}) {
    super(code, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = 'AuthError';
    this.retryAfterMs = options.retryAfterMs;
  }
}

interface GateJob { run(): Promise<void>; reject(error: AuthError): void }

/** Confirmation/binding and security mutations have one bounded ordering point. */
class SecurityGate {
  private readonly queue: GateJob[] = [];
  private running = false;
  private closed = false;
  get pending(): number { return this.queue.length; }

  run<T>(action: () => Promise<T>): Promise<T> {
    if (this.closed) throw new AuthError('SERVICE_CLOSED');
    if (this.running && this.queue.length >= 32) throw new AuthError('SERVER_BUSY');
    return new Promise<T>((resolve, reject) => {
      this.queue.push({ reject, run: async () => { try { resolve(await action()); } catch (error) { reject(error); } } });
      this.pump();
    });
  }

  close(): void {
    this.closed = true;
    for (const job of this.queue.splice(0)) job.reject(new AuthError('SERVICE_CLOSED'));
  }

  private pump(): void {
    if (this.running || this.closed) return;
    const job = this.queue.shift();
    if (!job) return;
    this.running = true;
    void job.run().finally(() => { this.running = false; this.pump(); });
  }
}

interface Connection {
  id: string;
  remoteAddress: string;
  deadlineMs: number;
  timer: ReturnType<typeof setTimeout> | null;
  externalSignal: AbortSignal | undefined;
  onAbort(): void;
  controller: AbortController;
  principal: Readonly<Principal> | null;
  attemptUserId: string | null;
  busy: boolean;
  invalidReason: AuthErrorCode | null;
}

export interface AuthServiceOptions {
  database: Pick<DatabaseClient, 'call'> & Partial<Pick<DatabaseClient, 'resources'>>;
  passwords: Pick<PasswordService, 'verify'>;
  limiter?: AuthRateLimiter;
  onInvalidated?: (connectionId: string, code: AuthErrorCode) => void;
  /** Monotonic milliseconds; register.deadlineMs uses this same clock. */
  now?: () => number;
}

const identifierPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export class AuthService {
  private readonly connections = new Map<string, Connection>();
  private readonly barriers = new Map<string, number>();
  private readonly gate = new SecurityGate();
  private readonly dummy = createDummyCredential();
  private readonly limiter: AuthRateLimiter;
  private readonly now: () => number;
  private readonly resources: Readonly<ResourceLimits>;
  private maintenance = false;
  private closed = false;

  constructor(private readonly options: AuthServiceOptions) {
    this.now = options.now ?? (() => performance.now());
    this.resources = options.database.resources ?? DEFAULT_RESOURCES;
    this.limiter = options.limiter ?? new AuthRateLimiter({ now: this.now });
  }

  stats(): { connections: number; authenticated: number; pendingSecurity: number; maintenance: boolean; closed: boolean } {
    return { connections: this.connections.size,
      authenticated: [...this.connections.values()].filter(connection => connection.principal !== null).length,
      pendingSecurity: this.gate.pending, maintenance: this.maintenance, closed: this.closed };
  }

  register(input: { connectionId: string; remoteAddress: string; deadlineMs: number; signal?: AbortSignal }): void {
    this.ensureAvailable();
    const remaining = input.deadlineMs - this.now();
    if (!identifierPattern.test(input.connectionId) || isIP(input.remoteAddress) === 0
      || !Number.isFinite(remaining) || remaining > 60_000 || this.connections.has(input.connectionId)) {
      throw new AuthError('INVALID_INPUT');
    }
    if (remaining <= 0) throw new AuthError('AUTH_TIMEOUT');
    if (input.signal?.aborted) throw new AuthError('CONNECTION_CLOSED');
    if (this.connections.size >= this.resources.maxConnections) throw new AuthError('SERVER_BUSY');
    const connection: Connection = { id: input.connectionId, remoteAddress: input.remoteAddress,
      deadlineMs: input.deadlineMs, timer: null, externalSignal: input.signal,
      onAbort: () => this.invalidate(connection, 'CONNECTION_CLOSED', true), controller: new AbortController(),
      principal: null, attemptUserId: null, busy: false, invalidReason: null };
    this.connections.set(connection.id, connection);
    input.signal?.addEventListener('abort', connection.onAbort, { once: true });
    connection.timer = setTimeout(() => this.invalidate(connection, 'AUTH_TIMEOUT', true), remaining);
    connection.timer.unref();
  }

  principal(connectionId: string): Principal | null {
    const connection = this.connections.get(connectionId);
    if (!connection?.principal || this.barriers.has(connection.principal.userId)) return null;
    return { ...connection.principal };
  }

  disconnect(connectionId: string): void {
    const connection = this.connections.get(connectionId);
    if (connection) this.invalidate(connection, 'CONNECTION_CLOSED', false);
  }

  async loginPassword(connectionId: string, input: { username: string; password: Uint8Array }): Promise<Principal> {
    this.ensureAvailable();
    const connection = this.connections.get(connectionId);
    if (!connection) throw new AuthError('CONNECTION_CLOSED');
    this.ensureConnection(connection);
    if (connection.principal) throw new AuthError('ALREADY_AUTHENTICATED');
    if (connection.busy) throw new AuthError('AUTH_IN_PROGRESS');
    if (typeof input.username !== 'string' || Buffer.byteLength(input.username) < 1
      || Buffer.byteLength(input.username) > 64 || /[\p{C}]/u.test(input.username)
      || !(input.password instanceof Uint8Array) || input.password.byteLength < 1 || input.password.byteLength > 1024) {
      throw new AuthError('INVALID_INPUT');
    }
    const limit = this.limiter.consume({ usernameKey: input.username, remoteAddress: connection.remoteAddress });
    if (!limit.allowed) throw new AuthError(limit.reason === 'CAPACITY' ? 'SERVER_BUSY' : 'RATE_LIMITED', { retryAfterMs: limit.retryAfterMs });
    const attemptId = randomUUID();
    const password = Buffer.from(input.password);
    connection.busy = true;
    let failureRecorded = false;
    let phase: 'lookup' | 'verify' | 'confirm' = 'lookup';
    try {
      const record = await this.options.database.call('auth.lookupPassword', { username: input.username });
      this.ensureConnection(connection);
      connection.attemptUserId = record?.userId ?? null;
      phase = 'verify';
      // Missing/disabled users consume the same bounded KDF path without revealing a real hash.
      const matches = await this.options.passwords.verify(password, record?.enabled ? record.credential : this.dummy,
        { signal: connection.controller.signal });
      this.ensureConnection(connection);
      if (!record?.enabled || !matches) throw new AuthError('AUTH_FAILED');
      return await this.gate.run(async () => {
        this.ensureAvailable();
        this.ensureConnection(connection);
        if (this.barriers.has(record.userId)) throw new AuthError('AUTH_FAILED');
        const sessions = [...this.connections.values()].filter(item => item.principal?.userId === record.userId).length;
        if (sessions >= this.resources.maxUserConnections) throw new AuthError('SESSION_LIMIT');
        phase = 'confirm';
        const confirmed = await this.options.database.call('auth.confirmPassword', { userId: record.userId,
          expectedAuthVersion: record.authVersion, attemptId, connectionId });
        if (!confirmed) { failureRecorded = true; throw new AuthError('AUTH_FAILED'); }
        // A disconnect or immediate revocation barrier can happen while the Worker replies.
        this.ensureAvailable();
        this.ensureConnection(connection);
        if (this.barriers.has(record.userId)) throw new AuthError('AUTH_FAILED');
        connection.principal = Object.freeze({ ...confirmed });
        if (connection.timer) clearTimeout(connection.timer);
        connection.timer = null;
        return { ...confirmed };
      });
    } catch (error) {
      const failure = this.translateFailure(error, connection, phase);
      if (!failureRecorded && !(error instanceof DatabaseError)) {
        try { await this.options.database.call('auth.recordFailure', { attemptId, connectionId }); }
        catch (auditError) { throw this.storageFailure(auditError); }
      }
      throw failure;
    } finally {
      password.fill(0);
      connection.busy = false;
      connection.attemptUserId = null;
    }
  }

  async setEnabled(userId: string, enabled: boolean): Promise<PublicUser> {
    if (!identifierPattern.test(userId) || typeof enabled !== 'boolean') throw new AuthError('INVALID_INPUT');
    return this.mutateUser(userId, () => this.options.database.call('users.setEnabled', { userId, enabled }));
  }

  async setPassword(userId: string, credential: PasswordCredential): Promise<PublicUser> {
    if (!identifierPattern.test(userId)) throw new AuthError('INVALID_INPUT');
    try { validateCredential(credential); } catch { throw new AuthError('INVALID_INPUT'); }
    const copy: PasswordCredential = { algorithm: 'scrypt-v1', salt: Buffer.from(credential.salt), hash: Buffer.from(credential.hash) };
    try { return await this.mutateUser(userId, () => this.options.database.call('users.setPassword', { userId, credential: copy })); }
    finally { copy.hash.fill(0); copy.salt.fill(0); }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.gate.close();
    for (const connection of this.connections.values()) this.invalidate(connection, 'SERVICE_CLOSED', true);
  }

  private async mutateUser(userId: string, action: () => Promise<PublicUser>): Promise<PublicUser> {
    this.ensureAvailable();
    this.barriers.set(userId, (this.barriers.get(userId) ?? 0) + 1);
    for (const connection of this.connections.values()) {
      if (connection.principal?.userId === userId || connection.attemptUserId === userId) {
        this.invalidate(connection, 'AUTH_FAILED', true);
      }
    }
    try {
      const user = await this.gate.run(action);
      const pending = this.barriers.get(userId)! - 1;
      if (pending === 0) this.barriers.delete(userId); else this.barriers.set(userId, pending);
      return user;
    } catch (error) { throw this.storageFailure(error); }
  }

  private ensureAvailable(): void {
    if (this.closed) throw new AuthError('SERVICE_CLOSED');
    if (this.maintenance) throw new AuthError('SERVICE_MAINTENANCE');
  }

  private ensureConnection(connection: Connection): void {
    if (connection.invalidReason || this.connections.get(connection.id) !== connection) {
      throw new AuthError(connection.invalidReason ?? 'CONNECTION_CLOSED');
    }
    if (!connection.principal && this.now() >= connection.deadlineMs) {
      this.invalidate(connection, 'AUTH_TIMEOUT', true);
      throw new AuthError('AUTH_TIMEOUT');
    }
  }

  private invalidate(connection: Connection, code: AuthErrorCode, notify: boolean): void {
    if (connection.invalidReason) return;
    connection.invalidReason = code;
    connection.principal = null;
    this.connections.delete(connection.id);
    if (connection.timer) clearTimeout(connection.timer);
    connection.timer = null;
    connection.externalSignal?.removeEventListener('abort', connection.onAbort);
    connection.controller.abort();
    if (notify) {
      try { void Promise.resolve(this.options.onInvalidated?.(connection.id, code)).catch(() => undefined); }
      catch { /* Notifications cannot roll back revocation or prevent cleanup. */ }
    }
  }

  private translateFailure(error: unknown, connection: Connection, phase: string): AuthError {
    if (error instanceof AuthError) return error;
    if (error instanceof PasswordError) {
      if (error.code === 'KDF_BUSY') return new AuthError('SERVER_BUSY');
      if (error.code === 'KDF_ABORTED') return new AuthError(connection.invalidReason ?? 'CONNECTION_CLOSED');
      return new AuthError('AUTH_UNAVAILABLE', { cause: error });
    }
    if (error instanceof DatabaseError) {
      if (phase === 'lookup' && error.code === 'DB_QUEUE_FULL') return new AuthError('AUTH_UNAVAILABLE', { cause: error });
      return this.storageFailure(error);
    }
    return new AuthError('AUTH_UNAVAILABLE');
  }

  private storageFailure(error: unknown): AuthError {
    this.maintenance = true;
    return new AuthError('AUTH_UNAVAILABLE', error instanceof DatabaseError || error instanceof AuthError ? { cause: error } : {});
  }
}
