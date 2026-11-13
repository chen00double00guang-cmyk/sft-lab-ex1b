import Sqlite from 'better-sqlite3';
import { lstatSync, unlinkSync, type Stats } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { directoryPath, validateRule, type AccessRule } from '../../../../packages/domain/src/access.js';
import { loadServerIdentity } from '../../../../packages/security/src/tls.js';
import { SecurityReceipts } from '../admin/receipts.js';
import { AuditBudget } from '../db/audit-budget.js';
import { auditArchiveProof } from '../db/audit-archive.js';
import { PrivateTree, same, unsafe } from './files.js';
import { recipe } from './metadata.js';
import { metadataStateDigest } from './replay.js';
import { activationPending, activationProof, readRestoreState, type RestoreState } from './restore-state.js';
import { BackupError, type RestoreChecked, type RestoreCheckRequest } from './types.js';

function invalid(): never { throw new BackupError('RESTORE_VERIFICATION_FAILED'); }
function closeDatabase(db: Sqlite.Database): void { try { db.close(); } catch { throw new BackupError('BACKUP_CLOSE_UNCERTAIN'); } }
function checkNames(tree: PrivateTree, state: RestoreState): void {
  const expected = new Set(state.entries.map(entry => entry.path));
  const controls = new Set(['restore-hold.json', 'restore-manifest.jsonl', 'restore-complete.json', 'restore-activated.json', 'restore-activating.json']);
  const directories = new Set(['metadata', 'metadata/audit-archives', 'objects', 'staging', 'quarantine', 'logs']);
  for (const path of expected) { const parts = path.split('/'); parts.pop(); while (parts.length) { directories.add(parts.join('/')); parts.pop(); } }
  const walk = (path = '') => {
    for (const name of tree.names(path)) {
      const leaf = path ? `${path}/${name}` : name;
      if (lstatSync(join(tree.path, leaf)).isDirectory()) { if (!directories.has(leaf)) unsafe(); walk(leaf); continue; }
      const info = tree.identity(leaf);
      if (leaf.startsWith('logs/')) { if (!/^logs\/server\.jsonl(?:\.[1-4])?$/.test(leaf) || info.size > 10 * 1024 ** 2) unsafe(); }
      else if (!expected.has(leaf) && !controls.has(leaf) && !['metadata/metadata.db-wal', 'metadata/metadata.db-shm', 'metadata/audit-pressure.json', 'metadata/wal-pressure.json'].includes(leaf)) unsafe();
    }
  };
  walk();
  for (const name of ['audit', 'wal']) {
    const path = `metadata/${name}-pressure.json`;
    try { if (!tree.read(path, 128).equals(Buffer.from(JSON.stringify({ version: 1, reason: name === 'audit' ? 'AUDIT_BLOCKED' : 'WAL_LIMIT' }) + '\n'))) invalid(); }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
  }
}
function verifyMetadata(db: Sqlite.Database, tree: PrivateTree, state: RestoreState) {
  const selected = recipe(db); if (metadataStateDigest(db) !== state.header.metadataStateSha256) invalid();
  const entries = new Map(state.entries.map(entry => [entry.path, entry]));
  for (const file of [...selected.objects, ...selected.uploads]) {
    const expected = entries.get(file.path); if (!expected || expected.bytes !== file.bytes || expected.sha256 !== file.sha256) invalid();
  }
  if (state.entries.filter(entry => entry.path.startsWith('objects/') || entry.path.startsWith('staging/')).length !== selected.objects.length + selected.uploads.length) invalid();
  for (const entry of state.entries) {
    if (entry.path === 'metadata/metadata.db') continue;
    const actual = tree.digest(entry.path); if (actual.bytes !== entry.bytes || actual.sha256 !== entry.sha256) invalid();
    if (entry.path.startsWith('metadata/audit-archives/')) auditArchiveProof(tree.read(entry.path, 1024 ** 2), entry.path.split('/').at(-1)!.slice(0, -6));
  }
  const parent = db.prepare('SELECT parent_id FROM directories WHERE id=?');
  const lineage = (id: string) => directoryPath(id, id => (parent.get(id) as { parent_id: string | null } | undefined)?.parent_id);
  const file = db.prepare('SELECT dir_id FROM files WHERE id=?'); let aclRules = 0;
  for (const raw of db.prepare('SELECT * FROM acl_rules').iterate()) {
    const row = raw as { user_id: string; resource_kind: AccessRule['resourceKind']; resource_id: string; actions: string; effect: AccessRule['effect']; inherit: number };
    const rule: AccessRule = { userId: row.user_id, resourceKind: row.resource_kind, resourceId: row.resource_id,
      actions: JSON.parse(row.actions) as AccessRule['actions'], effect: row.effect, inherit: row.inherit === 1 }; validateRule(rule);
    const dirId = rule.resourceKind === 'directory' ? rule.resourceId : (file.get(rule.resourceId) as { dir_id: string } | undefined)?.dir_id;
    if (!dirId) invalid(); lineage(dirId); aclRules++;
  }
  const count = (sql: string) => (db.prepare(sql).get() as { n: number }).n;
  return { objects: selected.objects.length, uploads: selected.uploads.length, users: count('SELECT COUNT(*) AS n FROM users'), aclRules,
    revokedKeys: count("SELECT COUNT(*) AS n FROM user_keys WHERE status='REVOKED'") };
}
/** Offline verification never trusts an earlier check result. Activation repeats
 * all checks under the current independent ledger lock and critical audit. */
export async function checkRestored(request: RestoreCheckRequest): Promise<RestoreChecked> {
  const began = performance.now(), config = request.config, state = readRestoreState(config); if (!state) throw new BackupError('RESTORE_REQUIRED');
  if (state.activated) throw new BackupError('RESTORE_ALREADY_ACTIVATED');
  const receipts = await SecurityReceipts.open(config.securityStateDir ?? join(dirname(config.dataDir), `${basename(config.dataDir)}-security`), { create: false });
  let closedReceipts = false, tree: PrivateTree | undefined;
  const identity = await loadServerIdentity(config).catch(async error => { await receipts.close(); closedReceipts = true; throw error; });
  try {
    receipts.since(state.header.securityCheckpoint);
    if (JSON.stringify(receipts.checkpoint()) !== JSON.stringify(state.header.securityCheckpoint) || receipts.stats().recoveredTail) throw new BackupError('RECEIPT_CHECKPOINT_MISMATCH');
    const activationAllowed = !receipts.stats().maintenanceRequired && state.header.changes.pendingIntents === 0;
    if (request.command === 'restore.activate' && !activationAllowed) throw new BackupError('RECEIPT_MAINTENANCE_REQUIRED');
    tree = new PrivateTree(config.dataDir); checkNames(tree, state); const rootIdentity = lstatSync(config.dataDir);
    const databasePath = join(config.dataDir, 'metadata/metadata.db'), before = tree.identity('metadata/metadata.db');
    let pending: Stats | undefined;
    if (request.command === 'restore.activate') {
      if (!state.activating) tree.write('restore-activating.json', activationPending(state.header.restoreId, state.manifestSha256));
      pending = tree.identity('restore-activating.json');
    }
    const db = new Sqlite(databasePath, { fileMustExist: true }); let facts: ReturnType<typeof verifyMetadata>;
    const checkedAtMs = Date.now();
    try {
      db.pragma('foreign_keys=ON'); db.pragma('synchronous=FULL'); db.pragma('busy_timeout=2000');
      if (db.pragma('journal_mode=DELETE', { simple: true }) !== 'delete') invalid();
      facts = verifyMetadata(db, tree, state);
      if (request.command === 'restore.activate') {
        const audit = new AuditBudget(db, databasePath);
        try { audit.record(() => {
          db.prepare("INSERT INTO audit_events(occurred_at,event,code) VALUES(?,'RESTORE_ACTIVATION_CHECKED','OK')").run(checkedAtMs);
          if (metadataStateDigest(db) !== state.header.metadataStateSha256) invalid();
        }); } finally { audit.close(); }
      }
    } finally { closeDatabase(db); }
    if (!same(before, tree.identity('metadata/metadata.db'))) unsafe(); checkNames(tree, state);
    if (request.command === 'restore.activate') {
      if (tree.names().includes('restore-activated.json')) tree.remove('restore-activated.json', tree.identity('restore-activated.json'));
      tree.write('restore-activated.json', activationProof(state, checkedAtMs));
    }
    tree.sync(); tree.close(); tree = undefined; identity.key.fill(0);
    await receipts.close(); closedReceipts = true;
    if (pending) {
      // Both records and their directory are already synced, and every owner
      // close is confirmed. Unlink is the final operation: an unsynced unlink
      // can reappear after power loss and conservatively re-hold the volume.
      // No unconfirmed descriptor close can occur after granting admission.
      const namedRoot = lstatSync(config.dataDir), named = lstatSync(join(config.dataDir, 'restore-activating.json'));
      if (!same(rootIdentity, namedRoot) || !same(pending, named) || named.nlink !== 1 || named.size !== pending.size
        || (named.mode & 0o7777) !== 0o600 || !namedRoot.isDirectory() || namedRoot.isSymbolicLink() || (namedRoot.mode & 0o7777) !== 0o700) unsafe();
      unlinkSync(join(config.dataDir, 'restore-activating.json'));
    }
    return { restoreId: state.header.restoreId, snapshotId: state.header.snapshotId, files: state.entries.length,
      bytes: state.entries.reduce((sum, entry) => sum + entry.bytes, 0), ...facts, securityCheckpoint: state.header.securityCheckpoint,
      checkedAtMs, durationMs: Math.round(performance.now() - began), activated: request.command === 'restore.activate', activationAllowed };
  } finally { identity.key.fill(0); try { tree?.close(); } finally { if (!closedReceipts) await receipts.close(); } }
}
