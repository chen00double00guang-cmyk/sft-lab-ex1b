import { randomBytes, randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { AuthRateLimiter, PasswordError, createDummyCredential, validateCredential, KEY_AUTH_CHALLENGE_MS,
  readEd25519PublicKey, verifyKeyProof, type KeyChallenge } from '../../../../packages/security/src/index.js';
import type { PasswordService } from '../../../../packages/security/src/index.js';
import { DEFAULT_RESOURCES, type ResourceLimits } from '../../../../packages/domain/src/resources.js';
import type { DatabaseClient } from '../db/client.js';
import { DatabaseError } from '../db/types.js';
import { auditRefusal } from '../db/audit-budget.js';
import type { KeyRecord, PasswordCredential, Principal, PublicUser, RegisteredKey } from '../db/types.js';

export type AuthErrorCode = 'AUTH_FAILED' | 'AUTH_IN_PROGRESS' | 'ALREADY_AUTHENTICATED'
  | 'CONNECTION_CLOSED' | 'AUTH_TIMEOUT' | 'RATE_LIMITED' | 'SERVER_BUSY' | 'SESSION_LIMIT'
  | 'SERVICE_CLOSED' | 'SERVICE_MAINTENANCE' | 'AUTH_UNAVAILABLE' | 'INVALID_INPUT' | 'CREDENTIAL_REVOKED';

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
  attemptKeyId: string | null;
  exporter: Buffer | null;
  challenge: PendingChallenge | null;
  busy: boolean;
  invalidReason: AuthErrorCode | null;
}
interface PendingChallenge { value: KeyChallenge; record: KeyRecord; deadlineMs: number }

export interface AuthServiceOptions {
  database: Pick<DatabaseClient, 'call'> & Partial<Pick<DatabaseClient, 'resources'>>;
  passwords: Pick<PasswordService, 'verify'>;
  limiter?: AuthRateLimiter;
  onInvalidated?: (connectionId: string, code: AuthErrorCode) => void;
  /** Join local transfer I/O after affected principals have been fenced synchronously. */
  onKeyRevoked?: (userId: string, keyId: string) => Promise<void>;
  /** Monotonic milliseconds; register.deadlineMs uses this same clock. */
  now?: () => number;
  wallNow?: () => number;
}

const identifierPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export class AuthService {
  private readonly connections = new Map<string, Connection>();
  private readonly barriers = new Map<string, number>();
  private readonly keyBarriers = new Map<string, number>();
  private readonly gate = new SecurityGate();
  private readonly dummy = createDummyCredential();
  private readonly limiter: AuthRateLimiter;
  private readonly now: () => number;
  private readonly wallNow: () => number;
  private readonly resources: Readonly<ResourceLimits>;
  private maintenance = false;
  private closed = false;

  constructor(private readonly options: AuthServiceOptions) {
    this.now = options.now ?? (() => performance.now());
    this.wallNow = options.wallNow ?? Date.now;
    this.resources = options.database.resources ?? DEFAULT_RESOURCES;
    this.limiter = options.limiter ?? new AuthRateLimiter({ now: this.now });
  }

  stats(): { connections: number; authenticated: number; pendingSecurity: number; maintenance: boolean; closed: boolean } {
    return { connections: this.connections.size,
      authenticated: [...this.connections.values()].filter(connection => connection.principal !== null).length,
      pendingSecurity: this.gate.pending, maintenance: this.maintenance, closed: this.closed };
  }

  register(input: { connectionId: string; remoteAddress: string; deadlineMs: number; signal?: AbortSignal; exporter?: Uint8Array }): void {
    this.ensureAvailable();
    const remaining = input.deadlineMs - this.now();
    if (!identifierPattern.test(input.connectionId) || isIP(input.remoteAddress) === 0
      || !Number.isFinite(remaining) || remaining > 60_000 || this.connections.has(input.connectionId)
      || input.exporter !== undefined && (!(input.exporter instanceof Uint8Array) || input.exporter.byteLength !== 32)) {
      throw new AuthError('INVALID_INPUT');
    }
    if (remaining <= 0) throw new AuthError('AUTH_TIMEOUT');
    if (input.signal?.aborted) throw new AuthError('CONNECTION_CLOSED');
    if (this.connections.size >= this.resources.maxConnections) throw new AuthError('SERVER_BUSY');
    const connection: Connection = { id: input.connectionId, remoteAddress: input.remoteAddress,
      deadlineMs: input.deadlineMs, timer: null, externalSignal: input.signal,
      onAbort: () => this.invalidate(connection, 'CONNECTION_CLOSED', true), controller: new AbortController(),
      principal: null, attemptUserId: null, attemptKeyId: null, challenge: null,
      exporter: input.exporter ? Buffer.from(input.exporter) : null, busy: false, invalidReason: null };
    this.connections.set(connection.id, connection);
    input.signal?.addEventListener('abort', connection.onAbort, { once: true });
    connection.timer = setTimeout(() => this.invalidate(connection, 'AUTH_TIMEOUT', true), remaining);
    connection.timer.unref();
  }

  principal(connectionId: string): Principal | null {
    const connection = this.connections.get(connectionId);
    if (!connection?.principal || this.barriers.has(connection.principal.userId)
      || connection.principal.authMethod === 'ed25519' && this.keyBarriers.has(`${connection.principal.userId}:${connection.principal.keyId}`)) return null;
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
    connection.challenge = null;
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
        catch (auditError) { if (auditRefusal(auditError)) throw new AuthError('AUTH_UNAVAILABLE', { cause: auditError }); throw this.storageFailure(auditError); }
      }
      throw failure;
    } finally {
      password.fill(0);
      connection.busy = false;
      connection.attemptUserId = null;
    }
  }

  async beginKey(connectionId: string, input: { username: string; keyId: string }): Promise<KeyChallenge & { username: string; fingerprint: string }> {
    const { username, keyId } = input;
    this.ensureAvailable();
    const connection = this.connections.get(connectionId);
    if (!connection) throw new AuthError('CONNECTION_CLOSED');
    this.ensureConnection(connection);
    if (connection.principal) throw new AuthError('ALREADY_AUTHENTICATED');
    if (connection.busy) throw new AuthError('AUTH_IN_PROGRESS');
    // A new attempt invalidates any prior challenge, including rejected new attempts.
    connection.challenge = null;
    if (typeof username !== 'string' || Buffer.byteLength(username) < 1 || Buffer.byteLength(username) > 64
      || /[\p{C}]/u.test(username) || !identifierPattern.test(keyId) || !connection.exporter) throw new AuthError('INVALID_INPUT');
    this.limit(connection, username);
    const attemptId = randomUUID(); connection.busy = true; connection.attemptKeyId = keyId;
    try {
      return await this.gate.run(async () => {
        const record = await this.options.database.call('auth.lookupKey', { username, keyId });
        this.ensureAvailable(); this.ensureConnection(connection);
        connection.attemptUserId = record?.user.userId ?? null;
        if (!record || !record.user.enabled || record.key.status !== 'ACTIVE' || record.user.username !== username || record.key.keyId !== keyId
          || this.barriers.has(record.user.userId) || this.keyBarriers.has(`${record.user.userId}:${keyId}`)) throw new AuthError('AUTH_FAILED');
        const now = this.now(), deadlineMs = Math.min(now + KEY_AUTH_CHALLENGE_MS, connection.deadlineMs);
        const value: KeyChallenge = { challengeId: randomUUID(), userId: record.user.userId, keyId: record.key.keyId, connectionId,
          nonce: randomBytes(32).toString('hex'), expiryUnixSeconds: String(Math.floor((this.wallNow() + deadlineMs - now) / 1000)) };
        connection.challenge = { value, record, deadlineMs };
        return { ...value, username: record.user.username, fingerprint: record.key.fingerprint };
      });
    } catch (error) {
      const failure = this.translateFailure(error, connection, 'lookup');
      if (!(error instanceof DatabaseError)) {
        try { await this.options.database.call('auth.recordFailure', { attemptId, connectionId }); }
        catch (auditError) { if (auditRefusal(auditError)) throw new AuthError('AUTH_UNAVAILABLE', { cause: auditError }); throw this.storageFailure(auditError); }
      }
      throw failure;
    } finally { connection.busy = false; connection.attemptUserId = null; connection.attemptKeyId = null; }
  }

  async proveKey(connectionId: string, input: { challengeId: string; signature: string }): Promise<Principal> {
    this.ensureAvailable();
    const connection = this.connections.get(connectionId);
    if (!connection) throw new AuthError('CONNECTION_CLOSED');
    this.ensureConnection(connection);
    if (connection.principal) throw new AuthError('ALREADY_AUTHENTICATED');
    if (connection.busy) throw new AuthError('AUTH_IN_PROGRESS');
    // Consume synchronously, before validation, queuing, crypto or any await.
    const pending = connection.challenge; connection.challenge = null;
    if (!pending) this.limit(connection, `key-proof:${connection.id}`);
    const attemptId = randomUUID(); let failureRecorded = false;
    connection.busy = true; connection.attemptUserId = pending?.record.user.userId ?? null; connection.attemptKeyId = pending?.value.keyId ?? null;
    try {
      if (!pending || input.challengeId !== pending.value.challengeId || !connection.exporter
        || typeof input.signature !== 'string' || !/^[a-f0-9]{128}$/.test(input.signature)) throw new AuthError('AUTH_FAILED');
      const signature = input.signature;
      return await this.gate.run(async () => {
        this.checkChallenge(connection, pending);
        let key: ReturnType<typeof readEd25519PublicKey>;
        try { key = readEd25519PublicKey(pending.record.publicKey); }
        catch { throw new DatabaseError('DB_CORRUPT'); }
        if (key.fingerprint !== pending.record.key.fingerprint) throw new DatabaseError('DB_CORRUPT');
        if (!verifyKeyProof(key.publicKey, pending.value, connection.exporter!, signature)) throw new AuthError('AUTH_FAILED');
        const sessions = [...this.connections.values()].filter(item => item.principal?.userId === pending.value.userId).length;
        if (sessions >= this.resources.maxUserConnections) throw new AuthError('SESSION_LIMIT');
        const confirmed = await this.options.database.call('auth.confirmKey', { userId: pending.value.userId, keyId: pending.value.keyId,
          fingerprint: pending.record.key.fingerprint, expectedAuthVersion: pending.record.user.authVersion, attemptId, connectionId });
        if (!confirmed) { failureRecorded = true; throw new AuthError('AUTH_FAILED'); }
        this.checkChallenge(connection, pending);
        connection.principal = Object.freeze({ ...confirmed });
        if (connection.timer) clearTimeout(connection.timer); connection.timer = null;
        return { ...confirmed };
      });
    } catch (error) {
      const failure = this.translateFailure(error, connection, 'confirm');
      if (!failureRecorded && !(error instanceof DatabaseError)) {
        try { await this.options.database.call('auth.recordFailure', { attemptId, connectionId }); }
        catch (auditError) { if (auditRefusal(auditError)) throw new AuthError('AUTH_UNAVAILABLE', { cause: auditError }); throw this.storageFailure(auditError); }
      }
      throw failure;
    } finally { connection.busy = false; connection.attemptUserId = null; connection.attemptKeyId = null; }
  }

  private limit(connection: Connection, usernameKey: string): void {
    const result = this.limiter.consume({ usernameKey, remoteAddress: connection.remoteAddress });
    if (!result.allowed) throw new AuthError(result.reason === 'CAPACITY' ? 'SERVER_BUSY' : 'RATE_LIMITED', { retryAfterMs: result.retryAfterMs });
  }
  private checkChallenge(connection: Connection, pending: PendingChallenge): void {
    this.ensureAvailable(); this.ensureConnection(connection);
    if (this.now() >= pending.deadlineMs || BigInt(Math.floor(this.wallNow() / 1000)) >= BigInt(pending.value.expiryUnixSeconds)
      || this.barriers.has(pending.value.userId) || this.keyBarriers.has(`${pending.value.userId}:${pending.value.keyId}`)) throw new AuthError('AUTH_FAILED');
  }

  async revokeKey(userId: string, keyId: string): Promise<RegisteredKey> {
    if (!identifierPattern.test(userId) || !identifierPattern.test(keyId)) throw new AuthError('INVALID_INPUT');
    this.ensureAvailable();
    const barrier = `${userId}:${keyId}`; this.keyBarriers.set(barrier, (this.keyBarriers.get(barrier) ?? 0) + 1);
    for (const connection of this.connections.values()) {
      if (connection.principal?.authMethod === 'ed25519' && connection.principal.userId === userId && connection.principal.keyId === keyId
        || connection.attemptUserId === userId && connection.attemptKeyId === keyId
        || connection.challenge?.value.userId === userId && connection.challenge.value.keyId === keyId) this.invalidate(connection, 'CREDENTIAL_REVOKED', true);
    }
    const draining = (async () => { await this.options.onKeyRevoked?.(userId, keyId); })(); void draining.catch(() => undefined);
    try {
      const key = await this.gate.run(() => this.options.database.call('keys.revoke', { userId, keyId }));
      await draining;
      const pending = this.keyBarriers.get(barrier)! - 1;
      if (pending === 0) this.keyBarriers.delete(barrier); else this.keyBarriers.set(barrier, pending);
      return key;
    } catch (error) { await draining.catch(() => undefined); throw this.storageFailure(error); }
  }

  /** Trusted maintenance admission: install synchronously, release only after its durable receipt. */
  fenceUser(userId: string): () => void {
    if (!identifierPattern.test(userId)) throw new AuthError('INVALID_INPUT');
    this.ensureAvailable(); this.barriers.set(userId, (this.barriers.get(userId) ?? 0) + 1);
    for (const connection of this.connections.values()) {
      if (connection.principal?.userId === userId || connection.attemptUserId === userId || connection.challenge?.value.userId === userId) this.invalidate(connection, 'AUTH_FAILED', true);
    }
    let released = false;
    return () => { if (released) return; released = true; const remaining = this.barriers.get(userId)! - 1;
      if (remaining === 0) this.barriers.delete(userId); else this.barriers.set(userId, remaining); };
  }
  fenceKey(userId: string, keyId: string): () => void {
    if (!identifierPattern.test(userId) || !identifierPattern.test(keyId)) throw new AuthError('INVALID_INPUT');
    this.ensureAvailable(); const key = `${userId}:${keyId}`; this.keyBarriers.set(key, (this.keyBarriers.get(key) ?? 0) + 1);
    for (const connection of this.connections.values()) {
      if (connection.principal?.authMethod === 'ed25519' && connection.principal.userId === userId && connection.principal.keyId === keyId
        || connection.attemptUserId === userId && connection.attemptKeyId === keyId
        || connection.challenge?.value.userId === userId && connection.challenge.value.keyId === keyId) this.invalidate(connection, 'CREDENTIAL_REVOKED', true);
    }
    let released = false;
    return () => { if (released) return; released = true; const remaining = this.keyBarriers.get(key)! - 1;
      if (remaining === 0) this.keyBarriers.delete(key); else this.keyBarriers.set(key, remaining); };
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

  enterMaintenance(): void {
    this.maintenance = true;
    for (const connection of this.connections.values()) this.invalidate(connection, 'SERVICE_MAINTENANCE', true);
  }

  private async mutateUser(userId: string, action: () => Promise<PublicUser>): Promise<PublicUser> {
    const release = this.fenceUser(userId);
    try {
      const user = await this.gate.run(action);
      release();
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
    connection.challenge = null; connection.exporter?.fill(0); connection.exporter = null;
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
      if (auditRefusal(error)) return new AuthError('AUTH_UNAVAILABLE', { cause: error });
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
