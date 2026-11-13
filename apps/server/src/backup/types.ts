import type { ServerConfig } from '../../../../packages/config/src/config.js';
import type { ReceiptCheckpoint } from '../admin/receipts.js';

export class BackupError extends Error {
  constructor(readonly code: string) { super(code); this.name = 'BackupError'; }
}
export const SNAPSHOT_MAX_FILES = 65536;
export const SNAPSHOT_MAX_BYTES = 34 * 1024 ** 3;
export const SNAPSHOT_MANIFEST_BYTES = 16 * 1024 ** 2;
export const SNAPSHOT_KEEP = 7;
export interface SnapshotEntry { path: string; bytes: number; sha256: string }
export interface SnapshotManifest {
  version: 1; snapshotId: string; createdAtMs: number; databaseSchema: 8;
  securityCheckpoint: ReceiptCheckpoint; objectCount: number; uploadCount: number; totalBytes: number; entries: SnapshotEntry[];
}
export interface SnapshotSummary {
  snapshotId: string; createdAtMs: number; files: number; bytes: number; objects: number; uploads: number; manifestSha256: string;
}
export type SnapshotRequest = { root: string } & (
  { command: 'create'; dataDir: string; config: ServerConfig; checkpoint: ReceiptCheckpoint }
  | { command: 'verify'; snapshotId: string }
  | { command: 'prune' }
);
export interface RestoreRequest { command: 'restore'; root: string; snapshotId: string; config: ServerConfig }
export type RestoreCheckRequest = { root: string; config: ServerConfig } & ({ command: 'restore.check' } | { command: 'restore.activate' });
export interface RestoreChanges { intents: number; disabledUsers: number; passwordsDestroyed: number; revokedKeys: number; aclReplacements: number; pendingIntents: number }
export interface RestoreHeader {
  version: 1; restoreId: string; snapshotId: string; snapshotManifestSha256: string; configurationSha256: string;
  snapshotCheckpoint: ReceiptCheckpoint; securityCheckpoint: ReceiptCheckpoint; restoredAtMs: number;
  metadataStateSha256: string; changes: RestoreChanges;
}
export interface RestoreCompleted {
  restoreId: string; snapshotId: string; files: number; bytes: number; objects: number; uploads: number;
  changes: RestoreChanges; securityCheckpoint: ReceiptCheckpoint; durationMs: number; maintenanceRequired: true;
}
export interface RestoreChecked {
  restoreId: string; snapshotId: string; files: number; bytes: number; objects: number; uploads: number;
  users: number; aclRules: number; revokedKeys: number; securityCheckpoint: ReceiptCheckpoint;
  checkedAtMs: number; durationMs: number; activated: boolean; activationAllowed: boolean;
}
export type BackupRequest = SnapshotRequest | RestoreRequest | RestoreCheckRequest;
export interface SnapshotCreated { snapshot: SnapshotSummary; retention: { pruned: number; blocked: boolean } }
export type BackupResult = SnapshotCreated | SnapshotSummary | { pruned: number; blocked: boolean } | RestoreCompleted | RestoreChecked;
