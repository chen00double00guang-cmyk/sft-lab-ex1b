import { basename, dirname, join } from 'node:path';
import type { ServerConfig } from '../../../../packages/config/src/config.js';
import { resolveResources } from '../../../../packages/domain/src/resources.js';
import { parseStrictJson } from '../../../../packages/protocol/src/strict-json.js';
import type { ReceiptCheckpoint } from '../admin/receipts.js';
import { identifier, integer, object } from '../db/validation.js';
import { PrivateTree, sha256 } from './files.js';
import { BackupError, SNAPSHOT_MANIFEST_BYTES, SNAPSHOT_MAX_BYTES, SNAPSHOT_MAX_FILES,
  type RestoreChanges, type RestoreHeader, type SnapshotEntry } from './types.js';

export const restoreNames = ['restore-hold.json', 'restore-manifest.jsonl', 'restore-complete.json'] as const;
const json = (value: unknown) => Buffer.from(JSON.stringify(value) + '\n');
const uuid = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const leaf = new RegExp(`^(?:metadata/metadata\\.db|metadata/(?:audit|wal)-pressure\\.json|security-reference\\.json|metadata/audit-archives/${uuid}\\.jsonl|objects/[0-9a-f]{2}/${uuid}|staging/${uuid}\\.part)$`);
function invalid(): never { throw new BackupError('RESTORE_INVALID_STATE'); }
function digest(input: unknown): string { if (typeof input !== 'string' || !/^[a-f0-9]{64}$/.test(input)) invalid(); return input; }
function checkpoint(input: unknown): ReceiptCheckpoint {
  const raw = object(input, ['ledgerId', 'sequence', 'hash']), sequence = integer(raw.sequence, 0, 4096), hash = digest(raw.hash);
  if (sequence === 0 && hash !== '0'.repeat(64)) invalid(); return { ledgerId: identifier(raw.ledgerId), sequence, hash };
}
export function configurationDigest(config: ServerConfig): string {
  return sha256(json({ schemaVersion: config.schemaVersion, host: config.host, port: config.port, listenScope: config.listenScope ?? null,
    dataDir: config.dataDir, certFile: config.certFile, keyFile: config.keyFile, adminSocketFile: config.adminSocketFile ?? null,
    securityStateDir: config.securityStateDir ?? join(dirname(config.dataDir), `${basename(config.dataDir)}-security`),
    backupDir: config.backupDir ?? join(dirname(config.dataDir), `${basename(config.dataDir)}-backups`), resources: resolveResources(config.resources) }));
}
export function encodeRestoreManifest(header: RestoreHeader, entries: SnapshotEntry[]): Buffer {
  const bytes = Buffer.concat([json({ kind: 'restore', ...header }), ...entries.map(entry => json({ kind: 'file', ...entry }))]);
  if (bytes.length > SNAPSHOT_MANIFEST_BYTES) throw new BackupError('BACKUP_LIMIT'); return bytes;
}
export function restoreHold(header: Pick<RestoreHeader, 'restoreId' | 'snapshotId' | 'snapshotManifestSha256' | 'configurationSha256'>): Buffer {
  return json({ version: 1, restoreId: header.restoreId, snapshotId: header.snapshotId, snapshotManifestSha256: header.snapshotManifestSha256,
    configurationSha256: header.configurationSha256 });
}
export interface RestoreState { header: RestoreHeader; entries: SnapshotEntry[]; manifestSha256: string; activated: boolean; activating: boolean }
export function activationPending(restoreId: string, manifestSha256: string): Buffer { return json({ version: 1, restoreId, manifestSha256 }); }
export function activationProof(state: Pick<RestoreState, 'header' | 'manifestSha256'>, checkedAtMs: number): Buffer {
  return json({ version: 1, restoreId: state.header.restoreId, manifestSha256: state.manifestSha256,
    configurationSha256: state.header.configurationSha256, securityCheckpoint: state.header.securityCheckpoint, checkedAtMs });
}
function decode(bytes: Buffer): { header: RestoreHeader; entries: SnapshotEntry[] } {
  if (!bytes.length || bytes.at(-1) !== 10) invalid(); const lines = bytes.toString('utf8').split('\n'); lines.pop();
  if (lines.length < 3 || lines.length > SNAPSHOT_MAX_FILES + 1 || lines.some(line => Buffer.byteLength(line) > 1024)) invalid();
  const raw = object(parseStrictJson(Buffer.from(lines.shift()!), { maxBytes: 1024, maxDepth: 4, maxNodes: 128 }),
    ['kind', 'version', 'restoreId', 'snapshotId', 'snapshotManifestSha256', 'configurationSha256', 'snapshotCheckpoint', 'securityCheckpoint', 'restoredAtMs', 'metadataStateSha256', 'changes']);
  if (raw.kind !== 'restore' || raw.version !== 1) invalid();
  const change = object(raw.changes, ['intents', 'disabledUsers', 'passwordsDestroyed', 'revokedKeys', 'aclReplacements', 'pendingIntents']);
  const changes = Object.fromEntries(Object.entries(change).map(([key, value]) => [key, integer(value, 0, 4096)])) as unknown as RestoreChanges;
  const header: RestoreHeader = { version: 1, restoreId: identifier(raw.restoreId), snapshotId: identifier(raw.snapshotId),
    snapshotManifestSha256: digest(raw.snapshotManifestSha256), configurationSha256: digest(raw.configurationSha256),
    snapshotCheckpoint: checkpoint(raw.snapshotCheckpoint), securityCheckpoint: checkpoint(raw.securityCheckpoint),
    restoredAtMs: integer(raw.restoredAtMs, 0, Number.MAX_SAFE_INTEGER), metadataStateSha256: digest(raw.metadataStateSha256), changes };
  if (header.snapshotCheckpoint.ledgerId !== header.securityCheckpoint.ledgerId || header.snapshotCheckpoint.sequence > header.securityCheckpoint.sequence) invalid();
  const entries = lines.map(line => {
    const entry = object(parseStrictJson(Buffer.from(line), { maxBytes: 1024, maxDepth: 2, maxNodes: 8 }), ['kind', 'path', 'bytes', 'sha256']);
    if (entry.kind !== 'file' || typeof entry.path !== 'string' || !leaf.test(entry.path)) invalid();
    return { path: entry.path, bytes: integer(entry.bytes, 0, SNAPSHOT_MAX_BYTES), sha256: digest(entry.sha256) };
  });
  if (entries.some((entry, index) => index > 0 && entries[index - 1]!.path >= entry.path)
    || ['metadata/metadata.db', 'security-reference.json'].some(path => !entries.some(entry => entry.path === path))
    || entries.reduce((sum, entry) => sum + entry.bytes, 0) > SNAPSHOT_MAX_BYTES || !encodeRestoreManifest(header, entries).equals(bytes)) invalid();
  return { header, entries };
}
/** Startup only, before any database is opened. An incomplete restored payload
 * cannot be mistaken for an ordinary initialized business volume. The permanent
 * hold is retained even after completion; explicit activation is a later gate. */
export function readRestoreState(config: ServerConfig): RestoreState | null {
  let tree: PrivateTree;
  try { tree = new PrivateTree(config.dataDir); } catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null; throw error; }
  try {
    const names = tree.names(), present = restoreNames.filter(name => names.includes(name));
    if (!present.length && !names.includes('restore-activated.json') && !names.includes('restore-activating.json')) return null;
    if (present.length !== restoreNames.length) throw new BackupError('RESTORE_INCOMPLETE');
    const bytes = tree.read('restore-manifest.jsonl', SNAPSHOT_MANIFEST_BYTES), value = decode(bytes), hash = sha256(bytes);
    if (!tree.read('restore-hold.json', 512).equals(restoreHold(value.header))
      || !tree.read('restore-complete.json', 256).equals(json({ version: 1, restoreId: value.header.restoreId, manifestSha256: hash }))) invalid();
    if (configurationDigest(config) !== value.header.configurationSha256) throw new BackupError('RESTORE_CONFIG_MISMATCH');
    const state = { ...value, manifestSha256: hash }, activating = names.includes('restore-activating.json');
    if (activating && !tree.read('restore-activating.json', 256).equals(activationPending(value.header.restoreId, hash))) invalid();
    if (names.includes('restore-activated.json')) {
      const bytes = tree.read('restore-activated.json', 1024), proof = object(parseStrictJson(bytes),
        ['version', 'restoreId', 'manifestSha256', 'configurationSha256', 'securityCheckpoint', 'checkedAtMs']);
      if (!bytes.equals(activationProof(state, integer(proof.checkedAtMs, 0, Number.MAX_SAFE_INTEGER)))) invalid();
      return { ...state, activating, activated: !activating };
    }
    return { ...state, activating, activated: false };
  } catch (error) { if (error instanceof BackupError) throw error; return invalid(); }
  finally { tree.close(); }
}
