import type Sqlite from 'better-sqlite3';
import { createHash, randomBytes } from 'node:crypto';
import { provableAclTightening, validateRule, type AccessRule } from '../../../../packages/domain/src/access.js';
import type { ReceiptCheckpoint, SecurityReceipt, SecurityReceipts } from '../admin/receipts.js';
import { AuditBudget } from '../db/audit-budget.js';
import { BackupError, type RestoreChanges } from './types.js';

function invalid(): never { throw new BackupError('RESTORE_SECURITY_MISMATCH'); }
/** Also bind catalog lineage and task checkpoints, independently of SQLite's
 * mutable journal/header bytes. Values are hashed inside the offline Worker. */
export function metadataStateDigest(db: Sqlite.Database): string {
  const hash = createHash('sha256');
  for (const sql of [
    'SELECT id,username,algorithm,hex(salt) AS salt,hex(password_hash) AS password_hash,enabled,auth_version,acl_version,quota_bytes,upload_bps,download_bps FROM users ORDER BY id',
    'SELECT * FROM user_keys ORDER BY id', 'SELECT * FROM acl_rules ORDER BY user_id,resource_kind,resource_id,effect',
    'SELECT * FROM directories ORDER BY id', 'SELECT * FROM files ORDER BY id', 'SELECT * FROM transfers ORDER BY id',
    'SELECT * FROM transfer_reset_intents ORDER BY transfer_id', 'SELECT * FROM file_retirements ORDER BY file_id',
  ]) {
    hash.update(sql + '\n'); for (const row of db.prepare(sql).iterate()) hash.update(JSON.stringify(row) + '\n');
  }
  // Empty/missing ledger hashes exactly as legacy v8 backups; bind any new receipts to their tombstones.
  if(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='user_file_deletions'").get()){
    for(const row of db.prepare('SELECT u.*,f.owner_id,f.version AS actual_version,r.file_id AS retired FROM user_file_deletions u LEFT JOIN files f ON f.id=u.file_id LEFT JOIN file_retirements r ON r.file_id=u.file_id ORDER BY u.user_id,u.operation_id').iterate() as Iterable<Record<string,unknown>>){if(row.user_id!==row.owner_id||row.version!==row.actual_version||row.file_id!==row.retired)invalid();hash.update('user-delete-v1:'+JSON.stringify(row)+'\n');}
  }
  return hash.digest('hex');
}
function previousAcl(db: Sqlite.Database, userId: string): AccessRule[] | null {
  const rows = db.prepare('SELECT resource_kind,resource_id,actions,effect,inherit FROM acl_rules WHERE user_id=? LIMIT 257').all(userId) as
    { resource_kind: AccessRule['resourceKind']; resource_id: string; actions: string; effect: AccessRule['effect']; inherit: number }[];
  if (rows.length > 256) return null;
  try { return rows.map(row => {
    const rule: AccessRule = { userId, resourceKind: row.resource_kind, resourceId: row.resource_id, actions: JSON.parse(row.actions) as AccessRule['actions'], effect: row.effect, inherit: row.inherit === 1 };
    validateRule(rule); return rule;
  }); } catch { return null; }
}
function reconstructible(db: Sqlite.Database, rules: AccessRule[]): boolean {
  if (new Set(rules.map(rule => `${rule.resourceKind}/${rule.resourceId}/${rule.effect}`)).size !== rules.length) return false;
  return rules.every(rule => !!db.prepare(rule.resourceKind === 'directory' ? 'SELECT id FROM directories WHERE id=?' : 'SELECT id FROM files WHERE id=?').get(rule.resourceId));
}
/** A snapshot checkpoint must end at a fully completed prefix. INTENTs after
 * that prefix are safety facts even when no matching APPLIED was saved. */
export function changesSince(receipts: SecurityReceipts, checkpoint: ReceiptCheckpoint): SecurityReceipt[] {
  const tail = receipts.since(checkpoint), all = receipts.since({ ledgerId: checkpoint.ledgerId, sequence: 0, hash: '0'.repeat(64) });
  const pending = new Set<string>();
  for (const record of all.slice(0, checkpoint.sequence)) {
    if (record.phase === 'INTENT') pending.add(record.operationId); else pending.delete(record.operationId);
  }
  if (pending.size) throw new BackupError('RESTORE_UNSAFE_CHECKPOINT');
  return tail.filter(record => record.phase === 'INTENT');
}
/** One fixed transaction and critical audit. Enable/expansion records never
 * undo a restore denial. New credentials are absent from receipts, so reset
 * subjects lose the old derivation as well as being disabled. */
export function replaySecurity(db: Sqlite.Database, databasePath: string, records: SecurityReceipt[], pendingIntents: number): RestoreChanges {
  const denied = new Set<string>(), burned = new Map<string, { salt: Buffer; hash: Buffer }>(), revoked = new Set<string>();
  let aclReplacements = 0;
  const audit = new AuditBudget(db, databasePath), now = Date.now();
  const recordAudit = (event: string, userId: string | null, code = 'OK', keyId: string | null = null) =>
    db.prepare('INSERT INTO audit_events(occurred_at,event,user_id,code,key_id) VALUES(?,?,?,?,?)').run(now, event, userId, code, keyId);
  const disable = (userId: string, clearAcl = false) => {
    if (!denied.has(userId)) {
      if (db.prepare('UPDATE users SET enabled=0,auth_version=auth_version+1 WHERE id=? AND auth_version<?').run(userId, Number.MAX_SAFE_INTEGER).changes !== 1) invalid();
      denied.add(userId);
    }
    if (clearAcl) { db.prepare('DELETE FROM acl_rules WHERE user_id=?').run(userId);
      if (db.prepare('UPDATE users SET acl_version=acl_version+1 WHERE id=? AND acl_version<?').run(userId, Number.MAX_SAFE_INTEGER).changes !== 1) invalid(); }
  };
  try {
    audit.record(() => {
      for (const { change } of records) {
        if (!db.prepare('SELECT id FROM users WHERE id=?').get(change.userId)) continue;
        switch (change.kind) {
          case 'USER_DISABLED': disable(change.userId); recordAudit('RESTORE_USER_DISABLED', change.userId); break;
          case 'USER_ENABLED': recordAudit('RESTORE_ENABLE_HELD', change.userId); break;
          case 'PASSWORD_RESET': {
            disable(change.userId);
            if (!burned.has(change.userId)) {
              const secret = { salt: randomBytes(16), hash: randomBytes(32) }; burned.set(change.userId, secret);
              db.prepare('UPDATE users SET salt=?,password_hash=? WHERE id=?').run(secret.salt, secret.hash, change.userId);
            }
            recordAudit('RESTORE_PASSWORD_BURNED', change.userId); break;
          }
          case 'KEY_REVOKED': {
            const key = db.prepare('SELECT user_id,created_at_ms FROM user_keys WHERE id=?').get(change.keyId) as { user_id: string; created_at_ms: number } | undefined;
            if (key && key.user_id !== change.userId) invalid();
            if (key) { db.prepare("UPDATE user_keys SET status='REVOKED',revoked_at_ms=? WHERE id=?").run(Math.max(now, key.created_at_ms), change.keyId); revoked.add(change.keyId); }
            recordAudit('RESTORE_KEY_REVOKED', change.userId, 'OK', change.keyId); break;
          }
          case 'ACL_REPLACED': {
            const previous = previousAcl(db, change.userId);
            if (!previous || !reconstructible(db, change.rules) || !provableAclTightening(previous, change.rules)) {
              disable(change.userId, true); recordAudit('RESTORE_ACL_DENIED', change.userId, 'ACL_UNPROVEN'); break;
            }
            db.prepare('DELETE FROM acl_rules WHERE user_id=?').run(change.userId);
            for (const rule of change.rules) db.prepare('INSERT INTO acl_rules VALUES(?,?,?,?,?,?)')
              .run(rule.userId, rule.resourceKind, rule.resourceId, JSON.stringify(rule.actions), rule.effect, Number(rule.inherit));
            if (db.prepare('UPDATE users SET acl_version=acl_version+1 WHERE id=? AND acl_version<?').run(change.userId, Number.MAX_SAFE_INTEGER).changes !== 1) invalid();
            aclReplacements++; recordAudit('RESTORE_ACL_TIGHTENED', change.userId); break;
          }
        }
      }
      for (const userId of denied) if ((db.prepare('SELECT enabled FROM users WHERE id=?').get(userId) as { enabled: number }).enabled !== 0) invalid();
      for (const [userId, secret] of burned) {
        const row = db.prepare('SELECT salt,password_hash FROM users WHERE id=?').get(userId) as { salt: Buffer; password_hash: Buffer };
        if (!secret.salt.equals(row.salt) || !secret.hash.equals(row.password_hash)) invalid();
      }
      for (const keyId of revoked) if ((db.prepare('SELECT status FROM user_keys WHERE id=?').get(keyId) as { status: string }).status !== 'REVOKED') invalid();
      recordAudit('RESTORE_SECURITY_REPLAY', null);
    });
    return { intents: records.length, disabledUsers: denied.size, passwordsDestroyed: burned.size, revokedKeys: revoked.size, aclReplacements, pendingIntents };
  } finally { for (const value of burned.values()) { value.salt.fill(0); value.hash.fill(0); } audit.close(); }
}
