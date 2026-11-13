import type Database from 'better-sqlite3';
import Sqlite from 'better-sqlite3';
import { randomUUID } from 'node:crypto';
import { closeSync, fsyncSync, linkSync, openSync, unlinkSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseError } from './types.js';

function syncPath(path: string): void {
  const fd = openSync(path, 'r');
  try { fsyncSync(fd); } finally { closeSync(fd); }
}

/** SQLite's backup API includes committed WAL data; a plain .db copy does not. */
async function backupBeforeMigration(db: Database.Database, path: string, targetVersion: number): Promise<void> {
  const currentVersion = db.pragma('user_version', { simple: true });
  const target = `${path}.pre-v${targetVersion}-${randomUUID()}.bak`;
  const partial = `${target}.partial`;
  let created = false;
  try {
    closeSync(openSync(partial, 'wx', 0o600));
    created = true;
    await db.backup(partial);
    const snapshot = new Sqlite(partial, { readonly: true, fileMustExist: true });
    try {
      if (snapshot.pragma('quick_check', { simple: true }) !== 'ok'
        || snapshot.pragma('user_version', { simple: true }) !== currentVersion) throw new Error('Invalid snapshot');
    } finally { snapshot.close(); }
    syncPath(partial);
    linkSync(partial, target);
    unlinkSync(partial);
    created = false;
    syncPath(dirname(path));
  } catch {
    if (created) { try { unlinkSync(partial); } catch { /* Leave unverified partial visibly incomplete. */ } }
    throw new DatabaseError('DB_BACKUP_FAILED');
  }
}

export async function migrateCatalog(db: Database.Database, path: string, existing: boolean): Promise<void> {
  if ((db.pragma('user_version', { simple: true }) as number) >= 2) return;
  if (existing) await backupBeforeMigration(db, path, 2);
  db.transaction(() => {
    db.exec(`
      CREATE TABLE directories (
        id TEXT PRIMARY KEY, parent_id TEXT REFERENCES directories(id),
        name TEXT NOT NULL, name_key TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL CHECK(created_at_ms>=0),
        CHECK(parent_id IS NULL OR parent_id<>id), CHECK(name=name_key)
      );
      CREATE UNIQUE INDEX directory_names ON directories(COALESCE(parent_id,''),name_key);
      CREATE INDEX directory_children ON directories(parent_id,name_key,id);
      CREATE TRIGGER directory_tree_immutable BEFORE UPDATE OF id,parent_id ON directories
        WHEN NEW.id<>OLD.id OR NEW.parent_id IS NOT OLD.parent_id
        BEGIN SELECT RAISE(ABORT,'directory tree is immutable'); END;
      CREATE TABLE files (
        id TEXT PRIMARY KEY, dir_id TEXT NOT NULL REFERENCES directories(id),
        name TEXT NOT NULL, name_key TEXT NOT NULL, object_id TEXT NOT NULL UNIQUE,
        version TEXT NOT NULL, size TEXT NOT NULL, sha256 TEXT NOT NULL,
        owner_id TEXT NOT NULL REFERENCES users(id), committed_at_ms INTEGER NOT NULL CHECK(committed_at_ms>=0),
        status TEXT NOT NULL CHECK(status IN ('AVAILABLE','UNAVAILABLE','RETIRED')),
        CHECK(name=name_key)
      );
      CREATE UNIQUE INDEX available_file_names ON files(dir_id,name_key) WHERE status='AVAILABLE';
      CREATE INDEX file_children ON files(dir_id,status,name_key,id);
      CREATE TRIGGER directory_file_conflict BEFORE INSERT ON directories
        WHEN EXISTS(SELECT 1 FROM files WHERE dir_id=NEW.parent_id AND name_key=NEW.name_key AND status='AVAILABLE')
        BEGIN SELECT RAISE(ABORT,'catalog name conflict'); END;
      CREATE TRIGGER directory_rename_conflict BEFORE UPDATE OF name,name_key ON directories
        WHEN EXISTS(SELECT 1 FROM files WHERE dir_id=NEW.parent_id AND name_key=NEW.name_key AND status='AVAILABLE')
        BEGIN SELECT RAISE(ABORT,'catalog name conflict'); END;
      CREATE TRIGGER file_directory_conflict BEFORE INSERT ON files
        WHEN NEW.status='AVAILABLE' AND EXISTS(SELECT 1 FROM directories WHERE parent_id=NEW.dir_id AND name_key=NEW.name_key)
        BEGIN SELECT RAISE(ABORT,'catalog name conflict'); END;
      CREATE TRIGGER file_update_directory_conflict BEFORE UPDATE OF dir_id,name_key,status ON files
        WHEN NEW.status='AVAILABLE' AND EXISTS(SELECT 1 FROM directories WHERE parent_id=NEW.dir_id AND name_key=NEW.name_key)
        BEGIN SELECT RAISE(ABORT,'catalog name conflict'); END;
      CREATE TABLE acl_rules (
        user_id TEXT NOT NULL REFERENCES users(id), resource_kind TEXT NOT NULL CHECK(resource_kind IN ('directory','file')),
        resource_id TEXT NOT NULL, actions TEXT NOT NULL,
        effect TEXT NOT NULL CHECK(effect IN ('ALLOW','DENY')), inherit INTEGER NOT NULL CHECK(inherit IN (0,1)),
        PRIMARY KEY(user_id,resource_kind,resource_id,effect)
      );
      PRAGMA user_version=2;
    `);
    if ((db.pragma('foreign_key_check') as unknown[]).length !== 0) throw new DatabaseError('DB_CORRUPT');
  })();
}

export async function migrateTasks(db: Database.Database, path: string, existingVersionTwo: boolean): Promise<void> {
  if ((db.pragma('user_version', { simple: true }) as number) >= 3) return;
  if (existingVersionTwo) await backupBeforeMigration(db, path, 3);
  db.transaction(() => {
    db.exec(`
      CREATE TABLE transfers (
        id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), client_operation_id TEXT NOT NULL,
        direction TEXT NOT NULL CHECK(direction IN ('upload','download')),
        connection_id TEXT, auth_version INTEGER NOT NULL CHECK(auth_version>0),
        lease_epoch INTEGER NOT NULL CHECK(lease_epoch>=0), task_revision INTEGER NOT NULL CHECK(task_revision>0),
        state TEXT NOT NULL CHECK(state IN ('PREPARING','READY','TRANSFERRING','VERIFYING','COMMITTING','AWAITING_RECEIPT','PAUSING','PAUSED','INTERRUPTED','COMPLETED','FAILED','CANCELLED','EXPIRED')),
        dir_id TEXT NOT NULL REFERENCES directories(id), name TEXT NOT NULL, name_key TEXT NOT NULL,
        expected_size INTEGER NOT NULL CHECK(expected_size BETWEEN 0 AND 2147483648), sha256 TEXT NOT NULL,
        file_id TEXT, file_snapshot TEXT,
        durable_offset INTEGER NOT NULL CHECK(durable_offset>=0 AND durable_offset<=expected_size), durable_prefix_sha256 TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
        error_json TEXT, reservation TEXT NOT NULL CHECK(reservation IN ('HELD','CONVERTED','RELEASED')),
        cleanup_pending INTEGER NOT NULL CHECK(cleanup_pending IN (0,1)),
        storage_charge_bytes INTEGER NOT NULL CHECK(storage_charge_bytes>=0),
        UNIQUE(user_id,client_operation_id), CHECK(name=name_key), CHECK(updated_at_ms>=created_at_ms), CHECK(expires_at_ms>=created_at_ms)
      );
      CREATE INDEX transfer_user_page ON transfers(user_id,created_at_ms,id);
      CREATE INDEX transfer_recovery_page ON transfers(created_at_ms,id);
      CREATE INDEX transfer_user_state ON transfers(user_id,state,connection_id);
      CREATE INDEX transfer_reservation ON transfers(direction,reservation,cleanup_pending);
      CREATE INDEX file_owner_usage ON files(owner_id,status);
      CREATE TABLE name_reservations (
        dir_id TEXT NOT NULL REFERENCES directories(id), name_key TEXT NOT NULL,
        transfer_id TEXT NOT NULL UNIQUE REFERENCES transfers(id), PRIMARY KEY(dir_id,name_key)
      );
      CREATE TRIGGER directory_reserved_name BEFORE INSERT ON directories
        WHEN EXISTS(SELECT 1 FROM name_reservations WHERE dir_id=NEW.parent_id AND name_key=NEW.name_key)
        BEGIN SELECT RAISE(ABORT,'catalog name reserved'); END;
      CREATE TRIGGER directory_rename_reserved_name BEFORE UPDATE OF name,name_key ON directories
        WHEN EXISTS(SELECT 1 FROM name_reservations WHERE dir_id=NEW.parent_id AND name_key=NEW.name_key)
        BEGIN SELECT RAISE(ABORT,'catalog name reserved'); END;
      PRAGMA user_version=3;
    `);
    if ((db.pragma('foreign_key_check') as unknown[]).length !== 0) throw new DatabaseError('DB_CORRUPT');
  })();
}

export async function migrateTaskCompletion(db: Database.Database, path: string, existingVersionThree: boolean): Promise<void> {
  if ((db.pragma('user_version', { simple: true }) as number) >= 4) return;
  if (existingVersionThree) await backupBeforeMigration(db, path, 4);
  db.transaction(() => {
    db.exec(`
      CREATE TABLE upload_commit_intents (
        transfer_id TEXT PRIMARY KEY REFERENCES transfers(id), file_id TEXT NOT NULL UNIQUE, object_id TEXT NOT NULL UNIQUE,
        version TEXT NOT NULL, size INTEGER NOT NULL CHECK(size BETWEEN 0 AND 2147483648), sha256 TEXT NOT NULL,
        auth_version INTEGER NOT NULL CHECK(auth_version>0), acl_version INTEGER NOT NULL CHECK(acl_version>0),
        created_at_ms INTEGER NOT NULL CHECK(created_at_ms>=0)
      );
      CREATE TABLE download_receipts (
        user_id TEXT NOT NULL REFERENCES users(id), receipt_id TEXT NOT NULL,
        transfer_id TEXT NOT NULL UNIQUE REFERENCES transfers(id), object_id TEXT NOT NULL,
        version TEXT NOT NULL, size INTEGER NOT NULL CHECK(size BETWEEN 0 AND 2147483648), sha256 TEXT NOT NULL,
        received_at_ms INTEGER NOT NULL CHECK(received_at_ms>=0), PRIMARY KEY(user_id,receipt_id)
      );
      PRAGMA user_version=4;
    `);
    if ((db.pragma('foreign_key_check') as unknown[]).length !== 0) throw new DatabaseError('DB_CORRUPT');
  })();
}

export async function migrateTaskResume(db: Database.Database, path: string, existingVersionFour: boolean): Promise<void> {
  if ((db.pragma('user_version', { simple: true }) as number) >= 5) return;
  if (existingVersionFour) await backupBeforeMigration(db, path, 5);
  db.transaction(() => {
    db.exec(`
      ALTER TABLE transfers ADD COLUMN resume_enabled INTEGER NOT NULL DEFAULT 0 CHECK(resume_enabled IN (0,1));
      CREATE TABLE transfer_resume_operations (
        user_id TEXT NOT NULL REFERENCES users(id), resume_operation_id TEXT NOT NULL,
        transfer_id TEXT NOT NULL REFERENCES transfers(id), connection_id TEXT NOT NULL,
        request_fingerprint TEXT NOT NULL, old_lease_epoch INTEGER NOT NULL CHECK(old_lease_epoch>=0),
        prepared_revision INTEGER NOT NULL CHECK(prepared_revision>0), result_json TEXT,
        created_at_ms INTEGER NOT NULL CHECK(created_at_ms>=0),
        PRIMARY KEY(user_id,resume_operation_id)
      );
      CREATE INDEX transfer_resume_history ON transfer_resume_operations(transfer_id);
      CREATE TABLE transfer_reset_intents (
        transfer_id TEXT PRIMARY KEY REFERENCES transfers(id), resume_operation_id TEXT NOT NULL,
        direction TEXT NOT NULL CHECK(direction IN ('upload','download')),
        old_lease_epoch INTEGER NOT NULL CHECK(old_lease_epoch>=0),
        new_lease_epoch INTEGER NOT NULL CHECK(new_lease_epoch=old_lease_epoch+1),
        old_durable_offset INTEGER NOT NULL CHECK(old_durable_offset>=0), old_durable_prefix_sha256 TEXT NOT NULL,
        target_offset INTEGER NOT NULL CHECK(target_offset>=0 AND target_offset<=old_durable_offset), target_prefix_sha256 TEXT NOT NULL,
        connection_id TEXT NOT NULL, auth_version INTEGER NOT NULL CHECK(auth_version>0),
        task_revision INTEGER NOT NULL CHECK(task_revision>0), created_at_ms INTEGER NOT NULL CHECK(created_at_ms>=0)
      );
      CREATE INDEX transfer_expiry ON transfers(expires_at_ms,id);
      PRAGMA user_version=5;
    `);
    if ((db.pragma('foreign_key_check') as unknown[]).length !== 0) throw new DatabaseError('DB_CORRUPT');
  })();
}

export async function migrateUserKeys(db: Database.Database, path: string, existingVersionFive: boolean): Promise<void> {
  if ((db.pragma('user_version', { simple: true }) as number) >= 6) return;
  if (existingVersionFive) await backupBeforeMigration(db, path, 6);
  db.transaction(() => {
    db.exec(`
      CREATE TABLE user_keys (
        id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id),
        public_key TEXT NOT NULL, fingerprint TEXT NOT NULL UNIQUE CHECK(length(fingerprint)=64),
        status TEXT NOT NULL CHECK(status IN ('ACTIVE','REVOKED')),
        created_at_ms INTEGER NOT NULL CHECK(created_at_ms>=0), revoked_at_ms INTEGER,
        CHECK((status='ACTIVE' AND revoked_at_ms IS NULL) OR (status='REVOKED' AND revoked_at_ms>=created_at_ms))
      );
      CREATE INDEX user_key_owner ON user_keys(user_id,created_at_ms,id);
      ALTER TABLE audit_events ADD COLUMN key_id TEXT;
      PRAGMA user_version=6;
    `);
    if ((db.pragma('foreign_key_check') as unknown[]).length !== 0) throw new DatabaseError('DB_CORRUPT');
  })();
}

export async function migrateTaskCredentials(db: Database.Database, path: string, existingVersionSix: boolean): Promise<void> {
  if ((db.pragma('user_version', { simple: true }) as number) >= 7) return;
  if (existingVersionSix) await backupBeforeMigration(db, path, 7);
  db.transaction(() => {
    db.exec(`
      ALTER TABLE transfers ADD COLUMN auth_key_id TEXT REFERENCES user_keys(id);
      CREATE INDEX transfer_credential ON transfers(auth_key_id,state);
      PRAGMA user_version=7;
    `);
    if ((db.pragma('foreign_key_check') as unknown[]).length !== 0) throw new DatabaseError('DB_CORRUPT');
  })();
}

export async function migrateFileRetirements(db: Database.Database, path: string, existingVersionSeven: boolean): Promise<void> {
  if ((db.pragma('user_version', { simple: true }) as number) >= 8) return;
  if (existingVersionSeven) await backupBeforeMigration(db, path, 8);
  db.transaction(() => {
    db.exec(`
      CREATE TABLE file_retirements (
        file_id TEXT PRIMARY KEY REFERENCES files(id),
        requested_at_ms INTEGER NOT NULL CHECK(requested_at_ms>=0), completed_at_ms INTEGER,
        CHECK(completed_at_ms IS NULL OR completed_at_ms>=requested_at_ms)
      );
      CREATE INDEX retirement_debt_page ON file_retirements(requested_at_ms,file_id) WHERE completed_at_ms IS NULL;
      CREATE INDEX file_inspection_page ON files(committed_at_ms,id);
      CREATE INDEX transfer_file_state ON transfers(file_id,state) WHERE direction='download';
      CREATE INDEX transfer_file_cleanup ON transfers(file_id,cleanup_pending) WHERE direction='upload';
      ALTER TABLE audit_events ADD COLUMN file_id TEXT;
      PRAGMA user_version=8;
    `);
    if ((db.pragma('foreign_key_check') as unknown[]).length !== 0) throw new DatabaseError('DB_CORRUPT');
  })();
}
