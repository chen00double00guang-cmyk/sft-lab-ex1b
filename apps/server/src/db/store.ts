import Database from 'better-sqlite3';
import { randomUUID } from 'node:crypto';
import { chmodSync, lstatSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseError, type DbCommands, type DbRequest, type PasswordCredential, type PasswordRecord, type PublicUser, type RegisteredKey } from './types.js';
import { CatalogStore } from './catalog.js';
import { migrateCatalog, migrateTasks, migrateTaskCompletion, migrateTaskResume, migrateUserKeys, migrateTaskCredentials, migrateFileRetirements } from './migrations.js';
import { TaskStore } from './tasks.js';
import { FileStore } from './files.js';
import { identifier, integer, object } from './validation.js';
import { resolveResources, type ResourceOverrides } from '../../../../packages/domain/src/resources.js';
import { readEd25519PublicKey } from '../../../../packages/security/src/key-auth.js';
import { WalBudget } from './wal-budget.js';
import { AuditBudget } from './audit-budget.js';
import { provableAclTightening } from '../../../../packages/domain/src/access.js';

type UserRow = {
  id: string; username: string; enabled: number; auth_version: number; acl_version: number;
  quota_bytes: number; upload_bps: number; download_bps: number; salt: Buffer; password_hash: Buffer;
};
type KeyRow = { id: string; user_id: string; public_key: string; fingerprint: string;
  status: 'ACTIVE' | 'REVOKED'; created_at_ms: number; revoked_at_ms: number | null };
function publicKey(row: KeyRow): RegisteredKey {
  return { keyId: row.id, userId: row.user_id, fingerprint: row.fingerprint, status: row.status,
    createdAtMs: row.created_at_ms, revokedAtMs: row.revoked_at_ms };
}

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
  private files!: FileStore;
  private wal!: WalBudget;
  private auditBudget!: AuditBudget;
  private closed = false;

  static async open(databasePath: string, inputResources: ResourceOverrides = {}): Promise<MetadataStore> {
    const resources = resolveResources(inputResources);
    const store = new MetadataStore(databasePath);
    try {
      await migrateCatalog(store.db, databasePath, store.originalVersion === 1);
      await migrateTasks(store.db, databasePath, store.originalVersion === 2);
      await migrateTaskCompletion(store.db, databasePath, store.originalVersion === 3);
      await migrateTaskResume(store.db, databasePath, store.originalVersion === 4);
      await migrateUserKeys(store.db, databasePath, store.originalVersion === 5);
      await migrateTaskCredentials(store.db, databasePath, store.originalVersion === 6);
      await migrateFileRetirements(store.db, databasePath, store.originalVersion === 7);
      // Additive receipt ledger: one durable operation per retired file. Existing v8 snapshots have no receipts.
      store.db.exec(`CREATE TABLE IF NOT EXISTS user_file_deletions(user_id TEXT NOT NULL REFERENCES users(id),operation_id TEXT NOT NULL,file_id TEXT NOT NULL UNIQUE REFERENCES files(id),version TEXT NOT NULL,PRIMARY KEY(user_id,operation_id))`);
      store.wal = new WalBudget(store.db, databasePath);
      store.auditBudget = new AuditBudget(store.db, databasePath);
      store.catalog = new CatalogStore(store.db, (event, userId, code) => store.audit(event, userId, code),
        userId => store.tasks.invalidateUser(userId, 'ACCESS_DENIED', true),
        (previous, next) => { if (!provableAclTightening(previous, next)) store.auditBudget.admitOrdinary(); });
      store.tasks = new TaskStore(store.db, store.catalog, (event, userId, code) => store.audit(event, userId, code), resources,
        () => store.wal.admitUpload(), () => store.auditBudget.admitOrdinary());
      store.files = new FileStore(store.db, (event, ownerId, fileId) => store.audit(event, ownerId, 'OK', null, null, null, fileId),
        fileId => store.tasks.invalidateFile(fileId));
      return store;
    } catch (error) { try { store.auditBudget?.close(); } finally { try { store.wal?.close(); } finally { store.db.close(); } } throw error; }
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
      if (typeof version !== 'number' || !Number.isInteger(version) || version < 0 || version > 8) throw new DatabaseError('DB_SCHEMA_UNSUPPORTED');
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

  private audit(event: string, userId: string | null, code: string, attemptId: string | null = null, connectionId: string | null = null,
    keyId: string | null = null, fileId: string | null = null): void {
    this.auditBudget.record(() => { this.db.prepare('INSERT INTO audit_events(occurred_at,event,user_id,attempt_id,connection_id,code,key_id,file_id) VALUES(?,?,?,?,?,?,?,?)')
      .run(Date.now(), event, userId, attemptId, connectionId, code, keyId, fileId); });
  }

  execute(request: DbRequest): unknown {
    if (this.closed) throw new DatabaseError('DB_CLOSED');
    const input: unknown = request.input;
    switch (request.command) {
      case 'maintenance.walStatus': object(input, []); return this.wal.status();
      case 'maintenance.walCheckpoint': object(input, []); return this.wal.passive();
      case 'maintenance.walRecover': object(input, []); return this.wal.recover(() => this.audit('WAL_RECOVERY_CHECKED', null, 'OK'));
      case 'maintenance.auditStatus': object(input, []); return this.auditBudget.status();
      case 'maintenance.auditCollect': object(input, []); return this.auditBudget.collect();
      case 'maintenance.auditRecover': object(input, []); return this.auditBudget.recover(() => this.audit('AUDIT_RECOVERY_CHECKED', null, 'OK'));
      case 'maintenance.auditAdmit': object(input, []); this.auditBudget.admitOrdinary(); return null;
      case 'acl.checkReplacement': return this.catalog.checkReplacement(input);
      case 'health': {
        object(input, []);
        const counts = this.db.prepare('SELECT (SELECT COUNT(*) FROM users) AS users,(SELECT COUNT(*) FROM audit_events) AS auditEvents').get() as { users: number; auditEvents: number };
        return { schemaVersion: 8, journalMode: this.db.pragma('journal_mode', { simple: true }), synchronous: this.db.pragma('synchronous', { simple: true }), integrity: this.db.pragma('quick_check', { simple: true }), ...counts };
      }
      case 'maintenance.inspect': {
        object(input, []);
        const tasks = this.db.prepare(`SELECT
          COALESCE(SUM(state IN ('PREPARING','READY','TRANSFERRING','VERIFYING','COMMITTING','PAUSING','AWAITING_RECEIPT')),0) AS active,
          COALESCE(SUM(state='PAUSED'),0) AS paused, COALESCE(SUM(state='INTERRUPTED'),0) AS interrupted,
          COALESCE(SUM(state NOT IN ('COMPLETED','FAILED','CANCELLED','EXPIRED')),0) AS unfinished,
          COALESCE(SUM(cleanup_pending=1),0) AS cleanup FROM transfers`).get() as Record<string, number>;
        const storage = this.db.prepare(`SELECT
          (SELECT COALESCE(SUM(CAST(size AS INTEGER)),0) FROM files WHERE status<>'RETIRED') AS committedBytes,
          (SELECT COALESCE(SUM(expected_size),0) FROM transfers WHERE direction='upload' AND reservation='HELD') AS reservedBytes,
          (SELECT COALESCE(SUM(storage_charge_bytes),0) FROM transfers WHERE cleanup_pending=1 AND reservation='RELEASED') AS cleanupBytes,
          (SELECT COALESCE(SUM(expected_size-durable_offset),0) FROM transfers WHERE direction='upload' AND reservation='HELD') AS remainingBytes`).get() as Record<string, number>;
        const files = this.db.prepare(`SELECT COALESCE(SUM(f.status='AVAILABLE'),0) AS available,
          COALESCE(SUM(f.status='UNAVAILABLE'),0) AS unavailable, COALESCE(SUM(f.status='RETIRED'),0) AS retired,
          COALESCE(SUM(r.file_id IS NOT NULL AND r.completed_at_ms IS NULL),0) AS retirementPending,
          COALESCE(SUM(CASE WHEN r.file_id IS NOT NULL AND r.completed_at_ms IS NULL THEN CAST(f.size AS INTEGER) ELSE 0 END),0) AS retirementBytes
          FROM files f LEFT JOIN file_retirements r ON r.file_id=f.id`).get() as Record<string, number>;
        if ([...Object.values(tasks), ...Object.values(storage), ...Object.values(files)].some(value => !Number.isSafeInteger(value) || value < 0)) throw new DatabaseError('DB_CORRUPT');
        return { tasks, storage, files };
      }
      case 'users.create': {
        const data = object(input, ['username', 'credential'], ['quotaBytes', 'uploadBps', 'downloadBps']);
        const name = username(data.username, true);
        const secret = credential(data.credential);
        const quota = integer(data.quotaBytes ?? 8 * 1024 ** 3, 0, 32 * 1024 ** 3);
        const upload = integer(data.uploadBps ?? 4 * 1024 ** 2, 65536, 64 * 1024 ** 2);
        const download = integer(data.downloadBps ?? 4 * 1024 ** 2, 65536, 64 * 1024 ** 2);
        this.auditBudget.admitOrdinary();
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
      case 'users.list': {
        const data = object(input, [], ['afterId', 'limit']), limit = integer(data.limit ?? 20, 1, 20);
        const after = data.afterId === undefined ? '' : identifier(data.afterId);
        const rows = this.db.prepare('SELECT * FROM users WHERE id>? ORDER BY id LIMIT ?').all(after, limit + 1) as UserRow[];
        return { users: rows.slice(0, limit).map(publicUser), nextId: rows.length > limit ? rows[limit - 1]!.id : null };
      }
      case 'users.setQuota': {
        const data = object(input, ['userId', 'quotaBytes']), userId = identifier(data.userId), quota = integer(data.quotaBytes, 0, 32 * 1024 ** 3);
        this.auditBudget.admitOrdinary();
        return this.db.transaction(() => {
          if (!this.getUser(userId)) throw new DatabaseError('DB_NOT_FOUND');
          const usage = this.tasks.usage({ userId });
          if (BigInt(usage.usedBytes) + BigInt(usage.reservedBytes) > BigInt(quota)) throw new DatabaseError('QUOTA_IN_USE');
          this.db.prepare('UPDATE users SET quota_bytes=? WHERE id=?').run(quota, userId);
          this.audit('QUOTA_CHANGED', userId, 'OK');
          return publicUser(this.getUser(userId)!);
        }).immediate();
      }
      case 'users.setBandwidth': {
        const data = object(input, ['userId', 'uploadBps', 'downloadBps']), userId = identifier(data.userId);
        const upload = integer(data.uploadBps, 65536, 64 * 1024 ** 2), download = integer(data.downloadBps, 65536, 64 * 1024 ** 2);
        this.auditBudget.admitOrdinary();
        return this.db.transaction(() => {
          if (!this.getUser(userId)) throw new DatabaseError('DB_NOT_FOUND');
          this.db.prepare('UPDATE users SET upload_bps=?,download_bps=? WHERE id=?').run(upload, download, userId);
          this.audit('BANDWIDTH_CHANGED', userId, 'OK');
          return publicUser(this.getUser(userId)!);
        }).immediate();
      }
      case 'users.setPassword':
      case 'users.setEnabled': {
        const isPassword = request.command === 'users.setPassword';
        const data = object(input, ['userId', isPassword ? 'credential' : 'enabled']);
        const id = identifier(data.userId);
        const secret = isPassword ? credential(data.credential) : null;
        if (!isPassword && typeof data.enabled !== 'boolean') throw new DatabaseError('DB_BAD_REQUEST');
        if (!isPassword && data.enabled === true) this.auditBudget.admitOrdinary();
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
        this.auditBudget.admitOrdinary();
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
        identifier(data.attemptId); identifier(data.connectionId); this.auditBudget.admitOrdinary();
        this.audit('AUTH_FAILED', null, 'AUTH_FAILED', identifier(data.attemptId), identifier(data.connectionId));
        return null;
      }
      case 'keys.register': {
        const data = object(input, ['userId', 'publicKey']), userId = identifier(data.userId);
        let key: ReturnType<typeof readEd25519PublicKey>;
        try { key = readEd25519PublicKey(data.publicKey); } catch { throw new DatabaseError('DB_BAD_REQUEST'); }
        this.auditBudget.admitOrdinary();
        return this.db.transaction(() => {
          if (!this.getUser(userId)) throw new DatabaseError('DB_NOT_FOUND');
          const counts = this.db.prepare('SELECT COUNT(*) AS total,SUM(CASE WHEN user_id=? THEN 1 ELSE 0 END) AS owned FROM user_keys').get(userId) as { total: number; owned: number | null };
          if (counts.total >= 4096 || (counts.owned ?? 0) >= 32) throw new DatabaseError('KEY_LIMIT');
          const keyId = randomUUID(), now = Date.now();
          this.db.prepare("INSERT INTO user_keys(id,user_id,public_key,fingerprint,status,created_at_ms,revoked_at_ms) VALUES(?,?,?,?,'ACTIVE',?,NULL)")
            .run(keyId, userId, key.pem, key.fingerprint, now);
          this.audit('KEY_REGISTERED', userId, 'OK', null, null, keyId);
          return { keyId, userId, fingerprint: key.fingerprint, status: 'ACTIVE', createdAtMs: now, revokedAtMs: null } satisfies RegisteredKey;
        }).immediate();
      }
      case 'keys.list': {
        const data = object(input, ['userId']), userId = identifier(data.userId);
        if (!this.getUser(userId)) throw new DatabaseError('DB_NOT_FOUND');
        return (this.db.prepare('SELECT * FROM user_keys WHERE user_id=? ORDER BY created_at_ms,id LIMIT 32').all(userId) as KeyRow[]).map(publicKey);
      }
      case 'keys.revoke': {
        const data = object(input, ['userId', 'keyId']), userId = identifier(data.userId), keyId = identifier(data.keyId);
        return this.db.transaction(() => {
          const row = this.db.prepare('SELECT * FROM user_keys WHERE id=? AND user_id=?').get(keyId, userId) as KeyRow | undefined;
          if (!row) throw new DatabaseError('DB_NOT_FOUND');
          if (row.status === 'REVOKED') { this.tasks.invalidateKey(userId, keyId); return publicKey(row); }
          const now = Math.max(Date.now(), row.created_at_ms);
          this.db.prepare("UPDATE user_keys SET status='REVOKED',revoked_at_ms=? WHERE id=?").run(now, keyId);
          this.tasks.invalidateKey(userId, keyId);
          this.audit('KEY_REVOKED', userId, 'OK', null, null, keyId);
          return publicKey({ ...row, status: 'REVOKED', revoked_at_ms: now });
        }).immediate();
      }
      case 'auth.lookupKey': {
        const data = object(input, ['username', 'keyId']), name = username(data.username, false), keyId = identifier(data.keyId);
        const user = this.db.prepare('SELECT * FROM users WHERE username=?').get(name) as UserRow | undefined;
        if (!user) return null;
        const row = this.db.prepare('SELECT * FROM user_keys WHERE id=? AND user_id=?').get(keyId, user.id) as KeyRow | undefined;
        return row ? { user: publicUser(user), key: publicKey(row), publicKey: row.public_key } : null;
      }
      case 'auth.confirmKey': {
        const data = object(input, ['userId', 'keyId', 'fingerprint', 'expectedAuthVersion', 'attemptId', 'connectionId']);
        const id = identifier(data.userId), keyId = identifier(data.keyId), attemptId = identifier(data.attemptId), connectionId = identifier(data.connectionId);
        const version = integer(data.expectedAuthVersion, 1, Number.MAX_SAFE_INTEGER);
        if (typeof data.fingerprint !== 'string' || !/^[a-f0-9]{64}$/.test(data.fingerprint)) throw new DatabaseError('DB_BAD_REQUEST');
        this.auditBudget.admitOrdinary();
        return this.db.transaction(() => {
          const user = this.getUser(id), key = this.db.prepare('SELECT * FROM user_keys WHERE id=? AND user_id=?').get(keyId, id) as KeyRow | undefined;
          if (!user || user.enabled !== 1 || user.auth_version !== version || key?.status !== 'ACTIVE' || key.fingerprint !== data.fingerprint) {
            this.audit('AUTH_FAILED', id, 'AUTH_FAILED', attemptId, connectionId, keyId); return null;
          }
          this.audit('AUTH_CONFIRMED', id, 'OK', attemptId, connectionId, keyId);
          return { userId: user.id, username: user.username, authVersion: user.auth_version, aclVersion: user.acl_version,
            authMethod: 'ed25519', keyId, fingerprint: key.fingerprint } satisfies DbCommands['auth.confirmKey']['output'];
        }).immediate();
      }
      case 'directories.create': this.auditBudget.admitOrdinary(); return this.catalog.create(input);
      case 'directories.list': {
        const data = object(input, [], ['afterId', 'limit']), limit = integer(data.limit ?? 20, 1, 20);
        const after = data.afterId === undefined ? '' : identifier(data.afterId);
        const rows = this.db.prepare('SELECT id,parent_id,name FROM directories WHERE id>? ORDER BY id LIMIT ?').all(after, limit + 1) as { id: string; parent_id: string | null; name: string }[];
        return { directories: rows.slice(0, limit).map(row => ({ dirId: row.id, parentId: row.parent_id, name: row.name })), nextId: rows.length > limit ? rows[limit - 1]!.id : null };
      }
      case 'acl.replace': return publicUser(this.getUser(this.catalog.replace(input))!);
      case 'catalog.roots': return this.catalog.roots(input);
      case 'catalog.list': return this.catalog.list(input);
      case 'catalog.authorize': return this.catalog.authorize(input);
      case 'files.inspect': return this.files.inspect(input);
      case 'files.get': return this.files.lookup(input);
      case 'files.retire': return this.files.retire(input);
      case 'files.deleteDenied': {const q=object(input,['userId','fileId','operationId','code']);
        this.audit('USER_FILE_DELETE_REJECTED',identifier(q.userId),typeof q.code==='string'&&/^[A-Z_]{1,64}$/.test(q.code)?q.code:'DENIED',identifier(q.operationId),null,null,identifier(q.fileId));return true;}
      case 'files.userControl': {
        const q=input as DbCommands['files.userControl']['input'];const uid=identifier(q.userId),fid=identifier(q.fileId),op=identifier(q.operationId);
        if(!['permissions','delete','delete_status'].includes(q.mode)||!Array.isArray(q.dirs)||q.dirs.length>256||!q.dirs.every(v=>identifier(v)===v)||typeof q.version!=='string'||!/^\d{1,20}$/.test(q.version))throw new DatabaseError('DB_BAD_REQUEST');
        return this.db.transaction(()=>{
          const actor=this.getUser(uid);if(!actor||!actor.enabled||actor.auth_version!==q.expectedAuthVersion)throw new DatabaseError('AUTH_REQUIRED');
          const receipt=this.db.prepare('SELECT file_id,version FROM user_file_deletions WHERE user_id=? AND operation_id=?').get(uid,op) as {file_id:string;version:string}|undefined;
          if(receipt){if(receipt.file_id!==fid||receipt.version!==q.version)throw new DatabaseError('OPERATION_CONFLICT');return q.mode!=='permissions';}
          if(q.mode==='delete_status')return false;
          const row=this.db.prepare("SELECT owner_id,dir_id,version,committed_at_ms FROM files WHERE id=? AND status='AVAILABLE'").get(fid) as {owner_id:string;dir_id:string;version:string;committed_at_ms:number}|undefined;
          if(!row||row.owner_id!==uid||row.version!==q.version||!q.dirs.includes(row.dir_id)){if(q.mode==='permissions')return false;throw new DatabaseError('ACCESS_DENIED');}
          for(const [resourceKind,resourceId,action] of [['directory',row.dir_id,'WRITE'],['file',fid,'READ']])this.catalog.authorize({userId:uid,expectedAuthVersion:q.expectedAuthVersion,resourceKind,resourceId,action});
          if(q.mode==='permissions')return true;
          if(this.db.prepare("SELECT 1 FROM transfers WHERE file_id=? AND direction='download' AND state NOT IN ('COMPLETED','FAILED','CANCELLED','EXPIRED') LIMIT 1").get(fid))throw new DatabaseError('FILE_IN_USE');
          this.auditBudget.admitOrdinary();this.wal.admitUpload();
          this.db.prepare('INSERT INTO user_file_deletions VALUES(?,?,?,?)').run(uid,op,fid,q.version);
          this.db.prepare('INSERT INTO file_retirements(file_id,requested_at_ms,completed_at_ms) VALUES(?,?,NULL)').run(fid,Math.max(Date.now(),row.committed_at_ms));
          this.db.prepare("UPDATE files SET status='UNAVAILABLE' WHERE id=?").run(fid);
          this.audit('USER_FILE_DELETED',uid,'OK',op,null,null,fid);return true;
        }).immediate();
      }
      case 'files.retirementComplete': return this.files.complete(input);
      case 'files.retirementDebts': return this.files.inspect(input, true);
      case 'files.retirementBatch': return this.files.inspect(input, true, true);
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
      case 'tasks.inspect': return this.tasks.inspect(input);
      case 'tasks.pruneHistory': return this.tasks.pruneHistory(input);
      case 'tasks.maintenanceBatch': return this.tasks.maintenanceBatch(input);
      case 'tasks.usage': return this.tasks.usage(input);
      case 'close': object(input, []); this.close(); return null;
      default: throw new DatabaseError('DB_BAD_REQUEST');
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    try { this.db.pragma('wal_checkpoint(TRUNCATE)'); } finally {
      try { this.auditBudget?.close(); } finally { try { this.wal?.close(); } finally { this.db.close(); } }
    }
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
