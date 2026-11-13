import Sqlite from 'better-sqlite3';
import { randomUUID } from 'node:crypto';
import { constants, fstatSync, fsyncSync, lstatSync, openSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, sep } from 'node:path';
import { loadServerConfig } from '../../../../packages/config/src/config.js';
import { SecurityReceipts } from '../admin/receipts.js';
import { close, PrivateTree, same, sha256, unsafe } from './files.js';
import { recipe } from './metadata.js';
import { changesSince, metadataStateDigest, replaySecurity } from './replay.js';
import { configurationDigest, encodeRestoreManifest, readRestoreState, restoreHold } from './restore-state.js';
import { verifySnapshot, withVerifiedSnapshot } from './snapshot.js';
import { BackupError, type RestoreCompleted, type RestoreHeader, type RestoreRequest, type SnapshotEntry } from './types.js';

const json = (value: unknown) => Buffer.from(JSON.stringify(value) + '\n');
function inside(parent: string, child: string): boolean { const path = relative(parent, child); return path === '' || path !== '..' && !path.startsWith(`..${sep}`) && !isAbsolute(path); }
function independent(a: string, b: string): void { if (inside(a, b) || inside(b, a)) unsafe(); }
function syncParent(path: string): void {
  const name = dirname(path), fd = openSync(name, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY);
  try { const held = fstatSync(fd), named = lstatSync(name);
    if (!held.isDirectory() || held.uid !== process.getuid?.() || (held.mode & 0o022) !== 0 || !same(held, named)) unsafe(); fsyncSync(fd); }
  finally { close(fd); }
}
function closeDatabase(db: Sqlite.Database): void { try { db.close(); } catch { throw new BackupError('BACKUP_CLOSE_UNCERTAIN'); } }

/** Restore into an exclusively created directory, never rename over a target.
 * The hold is durable before the first payload. Failures preserve the new
 * directory for inspection; no failed/partial restore is automatically deleted.
 */
export async function executeRestore(request: RestoreRequest): Promise<RestoreCompleted> {
  const began = performance.now(), config = request.config, targetPath = config.dataDir;
  const securityDir = config.securityStateDir ?? join(dirname(targetPath), `${basename(targetPath)}-security`);
  independent(request.root, targetPath); independent(securityDir, targetPath); independent(securityDir, request.root);
  if (inside(targetPath, config.certFile) || inside(targetPath, config.keyFile) || inside(request.root, config.certFile) || inside(request.root, config.keyFile)) unsafe();
  const receipts = await SecurityReceipts.open(securityDir, { create: false }); let receiptsClosed = false, target: PrivateTree | undefined;
  try {
    if (receipts.stats().failed || receipts.stats().recoveredTail) throw new BackupError('RESTORE_LEDGER_UNANCHORED');
    const current = receipts.checkpoint(); let manifestSha256 = '', header!: RestoreHeader;
    const result = await withVerifiedSnapshot(request.root, request.snapshotId, async (source, verified) => {
      const savedConfig = await loadServerConfig(join(source.path, 'config/server.json'));
      independent(savedConfig.dataDir, targetPath);
      const records = changesSince(receipts, verified.manifest.securityCheckpoint);
      try { target = new PrivateTree(targetPath, true); }
      catch (error) { if ((error as NodeJS.ErrnoException).code === 'EEXIST') throw new BackupError('RESTORE_TARGET_EXISTS'); throw error; }
      syncParent(targetPath);
      const identity = { restoreId: randomUUID(), snapshotId: request.snapshotId, snapshotManifestSha256: verified.summary.manifestSha256, configurationSha256: configurationDigest(config) };
      target.write('restore-hold.json', restoreHold(identity));
      for (const path of ['metadata/audit-archives', 'objects', 'staging', 'quarantine']) target.dir(path, true);
      const entries: SnapshotEntry[] = [];
      for (const entry of verified.manifest.entries.filter(entry => entry.path.startsWith('data/'))) {
        const copied = source.copy(entry.path, target, entry.path.slice(5), entry); entries.push(copied);
      }
      const databasePath = join(targetPath, 'metadata/metadata.db'), originalDb = target.identity('metadata/metadata.db');
      const db = new Sqlite(databasePath, { fileMustExist: true });
      let changes: RestoreHeader['changes'], metadataStateSha256: string;
      try {
        db.pragma('foreign_keys=ON'); db.pragma('synchronous=FULL'); db.pragma('busy_timeout=2000');
        if (db.pragma('journal_mode', { simple: true }) !== 'delete') throw new BackupError('RESTORE_METADATA_INVALID');
        recipe(db); changes = replaySecurity(db, databasePath, records, receipts.stats().pendingIntents); recipe(db);
        metadataStateSha256 = metadataStateDigest(db);
      } finally { closeDatabase(db); }
      if (!same(originalDb, target.identity('metadata/metadata.db'))) unsafe();
      const held = target.open('metadata/metadata.db');
      try { fsyncSync(held.fd); target.confirm('metadata/metadata.db', held.fd, held.info); } finally { close(held.fd); }
      entries[entries.findIndex(entry => entry.path === 'metadata/metadata.db')] = target.digest('metadata/metadata.db');
      // Replay may latch the existing audit budget. Preserve that additional
      // refusal state instead of silently omitting it from the restored proof.
      if (!entries.some(entry => entry.path === 'metadata/audit-pressure.json')) {
        try { entries.push(target.digest('metadata/audit-pressure.json')); }
        catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
      }
      entries.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
      for (const entry of entries) { const actual = target.digest(entry.path); if (actual.bytes !== entry.bytes || actual.sha256 !== entry.sha256) throw new BackupError('RESTORE_HASH_MISMATCH'); }
      header = { version: 1, ...identity, snapshotCheckpoint: verified.manifest.securityCheckpoint, securityCheckpoint: current,
        restoredAtMs: Date.now(), metadataStateSha256, changes };
      const manifest = encodeRestoreManifest(header, entries); target.write('restore-manifest.jsonl', manifest); manifestSha256 = sha256(manifest);
      const expected = new Set(['restore-hold.json', 'restore-manifest.jsonl', ...entries.map(entry => entry.path)]);
      const directories = new Set(['metadata', 'metadata/audit-archives', 'objects', 'staging', 'quarantine']);
      for (const path of expected) { const parts = path.split('/'); parts.pop(); while (parts.length) { directories.add(parts.join('/')); parts.pop(); } }
      const walk = (path = '') => {
        for (const name of target!.names(path)) { const leaf = path ? `${path}/${name}` : name;
          if (lstatSync(join(targetPath, leaf)).isDirectory()) { if (!directories.has(leaf)) unsafe(); walk(leaf); }
          else { if (!expected.delete(leaf)) unsafe(); target!.identity(leaf); }
        }
      };
      walk(); if (expected.size) unsafe();
      verifySnapshot(source, request.snapshotId); source.check(); target.sync(); target.close(); target = undefined;
      return { restoreId: identity.restoreId, snapshotId: request.snapshotId, files: entries.length,
        bytes: entries.reduce((sum, entry) => sum + entry.bytes, 0), objects: verified.manifest.objectCount, uploads: verified.manifest.uploadCount,
        changes, securityCheckpoint: current, durationMs: 0, maintenanceRequired: true as const };
    });
    if (JSON.stringify(receipts.checkpoint()) !== JSON.stringify(current)) throw new BackupError('RECEIPT_CHECKPOINT_MISMATCH');
    await receipts.close(); receiptsClosed = true;
    // All copy/SQL/source/repository/ledger owners have actually closed. This
    // completion proves a consistent offline restore, never permission to serve.
    target = new PrivateTree(targetPath); target.write('restore-complete.json', json({ version: 1, restoreId: header.restoreId, manifestSha256 })); target.close(); target = undefined;
    const state = readRestoreState(config); if (!state || state.manifestSha256 !== manifestSha256) throw new BackupError('RESTORE_INVALID_STATE');
    return { ...result, durationMs: Math.round(performance.now() - began) };
  } finally { try { target?.close(); } finally { if (!receiptsClosed) await receipts.close(); } }
}
