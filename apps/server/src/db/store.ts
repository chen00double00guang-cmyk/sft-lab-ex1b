import Database from 'better-sqlite3';
import { randomUUID } from 'node:crypto';
import { chmodSync, lstatSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseError, type DbCommands, type DbRequest, type PasswordCredential, type PasswordRecord, type PublicUser } from './types.js';
import { CatalogStore } from './catalog.js';
import { migrateCatalog, migrateTasks, migrateTaskCompletion, migrateTaskResume } from './migrations.js';
import { TaskStore } from './tasks.js';
import { identifier, integer, object } from './validation.js';
import { resolveResources, type ResourceOverrides } from '../../../../packages/domain/src/resources.js';

type UserRow = {
  id: string; username: string; enabled: number; auth_version: number; acl_version: number;
  quota_bytes: number; upload_bps: number; download_bps: number; salt: Buffer; password_hash: Buffer;
};

function publicUser(row: UserRow): PublicUser {
  return { userId: row.id, username: row.username, enabled: row.enabled === 1, authVersion: row.auth_version,
    aclVersion: row.acl_version, quotaBytes: row.quota_bytes, uploadBps: row.upload_bps, downloadBps: row.download_bps };
}

function credential(value: unknown): PasswordCredential {
  const item = object(value, ['algorithm', 'salt', 'hash']);
  if (item.algorithm !== 'scrypt-v1' || !(item.salt instanceof Uint8Array) || item.salt.length !== 16 || !(item.hash instanceof Uint8Array) || item.hash.length !== 32) throw new DatabaseError('DB_BAD_REQUEST');
  return { algorithm: 'scrypt-v1', salt: item.salt, hash: item.hash };
}

function username(value: unknown, creating: boolean): string {
  if (typeof value !== 'string' || Buffer.byteLength(value) < 1 || Buffer.byteLength(value) > 64 || /[\p{C}]/u.test(value)) throw new DatabaseError('DB_BAD_REQUEST');
  // Authentication lookup deliberately does not alter the claimed account name.
  if (creating && (value !== value.normalize('NFC') || value !== value.trim())) throw new DatabaseError('DB_BAD_REQUEST');
  return value;
}

/** Synchronous implementation is private to the dedicated database Worker. */
export class MetadataStore {
  private readonly db: Database.Database;
  private readonly originalVersion: number;
  private catalog!: CatalogStore;
  private tasks!: TaskStore;
  private closed = false;

  static async open(databasePath: string, inputResources: ResourceOverrides = {}): Promise<MetadataStore> {
    const resources = resolveResources(inputResources);
    const store = new MetadataStore(databasePath);
    try {
      await migrateCatalog(store.db, databasePath, store.originalVersion === 1);
      await migrateTasks(store.db, databasePath, store.originalVersion === 2);
      await migrateTaskCompletion(store.db, databasePath, store.originalVersion === 3);
      await migrateTaskResume(store.db, databasePath, store.originalVersion === 4);
      store.catalog = new CatalogStore(store.db, (event, userId, code) => store.audit(event, userId, code),
        userId => store.tasks.invalidateUser(userId, 'ACCESS_DENIED', true));
      store.tasks = new TaskStore(store.db, store.catalog, (event, userId, code) => store.audit(event, userId, code), resources);
      return store;
    } catch (error) { store.db.close(); throw error; }
  }

  private constructor(databasePath: string) {
    const parent = dirname(databasePath);
    mkdirSync(parent, { recursive: true, mode: 0o700 });
    const parentInfo = lstatSync(parent);
    if (!parentInfo.isDirectory() || parentInfo.isSymbolicLink() || (parentInfo.mode & 0o022) !== 0) throw new DatabaseError('DB_UNSAFE_DIRECTORY');
    try {
      const fileInfo = lstatSync(databasePath);
      if (!fileInfo.isFile() || fileInfo.isSymbolicLink() || (fileInfo.mode & 0o077) !== 0) throw new DatabaseError('DB_UNSAFE_FILE');
    } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
    const db = new Database(databasePath);
    this.db = db;
    try {
      chmodSync(databasePath, 0o600);
      db.pragma('foreign_keys=ON');
      db.pragma('journal_mode=WAL');
      db.pragma('synchronous=FULL');
      db.pragma('busy_timeout=2000');
      const version = db.pragma('user_version', { simple: true });
      if (version !== 0 && version !== 1 && version !== 2 && version !== 3 && version !== 4 && version !== 5) throw new DatabaseError('DB_SCHEMA_UNSUPPORTED');
      this.originalVersion = version;
      if (version === 0) {
        const tables = db.prepare("SELECT COUNT(*) AS count FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").get() as { count: number };
        if (tables.count !== 0) throw new DatabaseError('DB_SCHEMA_UNSUPPORTED');
        db.transaction(() => {
          db.exec(`
            CREATE TABLE users (
              id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE,
              algorithm TEXT NOT NULL CHECK(algorithm='scrypt-v1'),
              salt BLOB NOT NULL CHECK(length(salt)=16), password_hash BLOB NOT NULL CHECK(length(password_hash)=32),
              enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
              auth_version INTEGER NOT NULL CHECK(auth_version>0), acl_version INTEGER NOT NULL CHECK(acl_version>0),
              quota_bytes INTEGER NOT NULL CHECK(quota_bytes>=0),
              upload_bps INTEGER NOT NULL CHECK(upload_bps BETWEEN 65536 AND 67108864),
              download_bps INTEGER NOT NULL CHECK(download_bps BETWEEN 65536 AND 67108864)
            );
            CREATE TABLE audit_events (
              id INTEGER PRIMARY KEY, occurred_at INTEGER NOT NULL, event TEXT NOT NULL,
              user_id TEXT, attempt_id TEXT, connection_id TEXT, code TEXT NOT NULL
            );
            CREATE INDEX audit_events_time ON audit_events(occurred_at);
            PRAGMA user_version=1;
          `);
        })();
      }
      if (db.pragma('quick_check', { simple: true }) !== 'ok') throw new DatabaseError('DB_CORRUPT');
    } catch (error) { db.close(); throw error; }
  }

  private getUser(id: string): UserRow | undefined {
    return this.db.prepare('SELECT * FROM users WHERE id=?').get(id) as UserRow | undefined;
  }

  private audit(event: string, userId: string | null, code: string, attemptId: string | null = null, connectionId: string | null = null): void {
    this.db.prepare('INSERT INTO audit_events(occurred_at,event,user_id,attempt_id,connection_id,code) VALUES(?,?,?,?,?,?)')
      .run(Date.now(), event, userId, attemptId, connectionId, code);
  }

  execute(request: DbRequest): unknown {
    if (this.closed) throw new DatabaseError('DB_CLOSED');
    const input: unknown = request.input;
    switch (request.command) {
      case 'health': {
        object(input, []);
        const counts = this.db.prepare('SELECT (SELECT COUNT(*) FROM users) AS users,(SELECT COUNT(*) FROM audit_events) AS auditEvents').get() as { users: number; auditEvents: number };
        return { schemaVersion: 5, journalMode: this.db.pragma('journal_mode', { simple: true }), synchronous: this.db.pragma('synchronous', { simple: true }), integrity: this.db.pragma('quick_check', { simple: true }), ...counts };
      }
      case 'users.create': {
        const data = object(input, ['username', 'credential'], ['quotaBytes', 'uploadBps', 'downloadBps']);
        const name = username(data.username, true);
        const secret = credential(data.credential);
        const quota = integer(data.quotaBytes ?? 8 * 1024 ** 3, 0, 32 * 1024 ** 3);
        const upload = integer(data.uploadBps ?? 4 * 1024 ** 2, 65536, 64 * 1024 ** 2);
        const download = integer(data.downloadBps ?? 4 * 1024 ** 2, 65536, 64 * 1024 ** 2);
        return this.db.transaction(() => {
          const id = randomUUID();
          this.db.prepare('INSERT INTO users(id,username,algorithm,salt,password_hash,enabled,auth_version,acl_version,quota_bytes,upload_bps,download_bps) VALUES(?,?,?,?,?,1,1,1,?,?,?)')
            .run(id, name, secret.algorithm, Buffer.from(secret.salt), Buffer.from(secret.hash), quota, upload, download);
          this.audit('USER_CREATED', id, 'OK');
          return publicUser(this.getUser(id)!);
        })();
      }
      case 'users.get': {
        const data = object(input, ['userId']);
        const row = this.getUser(identifier(data.userId));
        return row ? publicUser(row) : null;
      }
      case 'users.setPassword':
      case 'users.setEnabled': {
        const isPassword = request.command === 'users.setPassword';
        const data = object(input, ['userId', isPassword ? 'credential' : 'enabled']);
        const id = identifier(data.userId);
        const secret = isPassword ? credential(data.credential) : null;
        if (!isPassword && typeof data.enabled !== 'boolean') throw new DatabaseError('DB_BAD_REQUEST');
        return this.db.transaction(() => {
          if (!this.getUser(id)) throw new DatabaseError('DB_NOT_FOUND');
          if (secret) this.db.prepare('UPDATE users SET algorithm=?,salt=?,password_hash=?,auth_version=auth_version+1 WHERE id=?').run(secret.algorithm, Buffer.from(secret.salt), Buffer.from(secret.hash), id);
          else this.db.prepare('UPDATE users SET enabled=?,auth_version=auth_version+1 WHERE id=?').run(data.enabled ? 1 : 0, id);
          this.tasks.invalidateUser(id, 'AUTH_REQUIRED');
          this.audit(isPassword ? 'PASSWORD_RESET' : data.enabled ? 'USER_ENABLED' : 'USER_DISABLED', id, 'OK');
          return publicUser(this.getUser(id)!);
        })();
      }
      case 'auth.lookupPassword': {
        const data = object(input, ['username']);
        const row = this.db.prepare('SELECT * FROM users WHERE username=?').get(username(data.username, false)) as UserRow | undefined;
        if (!row) return null;
        return { ...publicUser(row), credential: { algorithm: 'scrypt-v1', salt: new Uint8Array(row.salt), hash: new Uint8Array(row.password_hash) } } satisfies PasswordRecord;
      }
      case 'auth.confirmPassword': {
        const data = object(input, ['userId', 'expectedAuthVersion', 'attemptId', 'connectionId']);
        const id = identifier(data.userId);
        const version = integer(data.expectedAuthVersion, 1, Number.MAX_SAFE_INTEGER);
        const attemptId = identifier(data.attemptId), connectionId = identifier(data.connectionId);
        return this.db.transaction(() => {
          const row = this.getUser(id);
          if (!row || row.enabled !== 1 || row.auth_version !== version) {
            this.audit('AUTH_FAILED', id, 'AUTH_FAILED', attemptId, connectionId);
            return null;
          }
          this.audit('AUTH_CONFIRMED', id, 'OK', attemptId, connectionId);
          return { userId: row.id, username: row.username, authVersion: row.auth_version, aclVersion: row.acl_version, authMethod: 'password' } satisfies DbCommands['auth.confirmPassword']['output'];
        })();
      }
      case 'auth.recordFailure': {
        const data = object(input, ['attemptId', 'connectionId']);
        this.audit('AUTH_FAILED', null, 'AUTH_FAILED', identifier(data.attemptId), identifier(data.connectionId));
        return null;
      }
      case 'directories.create': return this.catalog.create(input);
      case 'acl.replace': return publicUser(this.getUser(this.catalog.replace(input))!);
      case 'catalog.roots': return this.catalog.roots(input);
      case 'catalog.list': return this.catalog.list(input);
      case 'catalog.authorize': return this.catalog.authorize(input);
      case 'tasks.beginUpload': return this.tasks.begin(input, 'upload');
      case 'tasks.beginDownload': return this.tasks.begin(input, 'download');
      case 'tasks.get': return this.tasks.read(input);
      case 'tasks.list': return this.tasks.list(input);
      case 'tasks.ready': return this.tasks.ready(input);
      case 'tasks.start': return this.tasks.start(input);
      case 'tasks.checkpoint': return this.tasks.checkpoint(input);
      case 'tasks.pauseBegin': return this.tasks.pauseBegin(input);
      case 'tasks.suspend': return this.tasks.suspend(input);
      case 'tasks.resumeLookup': return this.tasks.resumeLookup(input);
      case 'tasks.resumePrepare': return this.tasks.resumePrepare(input);
      case 'tasks.resetCommit': return this.tasks.resetCommit(input);
      case 'tasks.expireUnfinished': return this.tasks.expireUnfinished(input);
      case 'tasks.verifying': return this.tasks.verifying(input);
      case 'tasks.committing': return this.tasks.committing(input);
      case 'tasks.commitUpload': return this.tasks.commitUpload(input);
      case 'tasks.awaitingReceipt': return this.tasks.awaitingReceipt(input);
      case 'tasks.receipt': return this.tasks.receipt(input);
      case 'tasks.expireAwaitingReceipts': return this.tasks.expireAwaitingReceipts(input);
      case 'tasks.cancel': return this.tasks.cancel(input);
      case 'tasks.terminate': return this.tasks.terminate(input);
      case 'tasks.recoveryFail': return this.tasks.recoveryFail(input);
      case 'tasks.cleanupComplete': return this.tasks.cleanupComplete(input);
      case 'tasks.recovery': return this.tasks.recovery(input);
      case 'tasks.usage': return this.tasks.usage(input);
      case 'close': object(input, []); this.close(); return null;
      default: throw new DatabaseError('DB_BAD_REQUEST');
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    try { this.db.pragma('wal_checkpoint(TRUNCATE)'); } finally { this.db.close(); }
  }
}

export function safeDatabaseCode(error: unknown): string {
  if (error instanceof DatabaseError) return error.code;
  const code = (error as { code?: unknown } | null)?.code;
  if (code === 'SQLITE_CONSTRAINT_UNIQUE' || code === 'SQLITE_CONSTRAINT_PRIMARYKEY') return 'DB_CONFLICT';
  if (code === 'SQLITE_FULL') return 'DISK_FULL';
  if (code === 'SQLITE_BUSY') return 'DB_BUSY';
  return 'DB_UNAVAILABLE';
}
