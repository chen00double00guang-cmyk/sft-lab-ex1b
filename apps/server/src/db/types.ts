import type { AccessRule, Action, ResourcePath } from '../../../../packages/domain/src/access.js';
import type { DirectoryEntry, DownloadTaskSnapshot, ReceiptProof, ResumeRequestMetadata, TaskSnapshot, TransferFile, TransferLease } from '../../../../packages/protocol/src/transfer-messages.js';
import type { ErrorMetadata } from '../../../../packages/protocol/src/messages.js';
import type { AuditCollected, AuditStatus } from './audit-budget.js';

export interface PasswordCredential {
  algorithm: 'scrypt-v1';
  salt: Uint8Array;
  hash: Uint8Array;
}

export interface PublicUser {
  userId: string;
  username: string;
  enabled: boolean;
  authVersion: number;
  aclVersion: number;
  quotaBytes: number;
  uploadBps: number;
  downloadBps: number;
}

export interface PasswordRecord extends PublicUser {
  credential: PasswordCredential;
}

interface PrincipalBase {
  userId: string;
  username: string;
  authVersion: number;
  aclVersion: number;
}
export type Principal = PrincipalBase & ({ authMethod: 'password' } | { authMethod: 'ed25519'; keyId: string; fingerprint: string });
export interface RegisteredKey {
  keyId: string; userId: string; fingerprint: string; status: 'ACTIVE' | 'REVOKED'; createdAtMs: number; revokedAtMs: number | null;
}
export interface KeyRecord { user: PublicUser; key: RegisteredKey; publicKey: string }

export interface CatalogActor { userId: string; expectedAuthVersion: number }
export interface CatalogDirectory { dirId: string; parentId: string | null; name: string }
export interface CatalogRoots { aclVersion: number; roots: Array<{ dirId: string; name: string }> }
export interface CatalogPage {
  aclVersion: number; dirId: string; actions: Action[]; entries: DirectoryEntry[]; nextCursor: string | null;
}
export interface CatalogAuthorization {
  aclVersion: number; resource: ResourcePath; actions: Action[];
  directory?: CatalogDirectory; file?: TransferFile;
}

export interface TaskIdentity extends CatalogActor { authKeyId?: string }
export interface TaskActor extends TaskIdentity { connectionId: string }
export interface TaskLeaseActor extends TaskActor { transferId: string; leaseEpoch: string }
export interface TaskBeginResult { task: TaskSnapshot; lease: TransferLease | null; created: boolean }
export interface TaskReadyResult { task: TaskSnapshot; lease: TransferLease }
export interface TaskPage { tasks: TaskSnapshot[]; nextCursor: string | null }
export interface UploadCommitIntent {
  transferId: string; fileId: string; objectId: string; version: string; size: string; sha256: string;
  authVersion: number; aclVersion: number; createdAtMs: number;
}
export interface TaskCommittingResult { task: TaskSnapshot; intent: UploadCommitIntent }
export interface TaskResetIntent {
  transferId: string; resumeOperationId: string; direction: 'upload' | 'download';
  oldLeaseEpoch: string; newLeaseEpoch: string; oldDurableOffset: string; oldDurablePrefixSha256: string;
  targetOffset: string; targetPrefixSha256: string; connectionId: string; authVersion: number;
  taskRevision: string; createdAtMs: number;
}
export interface ResumePrepareResult {
  task: TaskSnapshot; intent: TaskResetIntent | null; completed: TaskResetCommitResult | null;
}
export interface TaskResetCommitResult { task: TaskSnapshot; lease: TransferLease | null }
export interface ResumeEvidence { targetOffset: string; targetPrefixSha256: string; verifiedSize: string; verifiedSha256: string }
export type ResumeLookupResult =
  /** Operation absence is a fact, not permission to prepare or install a runtime. */
  | { kind: 'absent'; task: TaskSnapshot }
  | { kind: 'prepared'; task: TaskSnapshot; intent: TaskResetIntent; evidence: ResumeEvidence }
  | { kind: 'completed'; result: TaskResetCommitResult }
  | { kind: 'terminal'; task: TaskSnapshot; lease: null };
export interface TaskRecoveryRecord {
  task: TaskSnapshot; userId: string; connectionId: string | null; expectedAuthVersion: number; cleanupPending: boolean;
  storageChargeBytes: string; commitIntent: UploadCommitIntent | null; resumable: boolean; resetIntent: TaskResetIntent | null;
}
export interface TaskRecoveryPage { tasks: TaskRecoveryRecord[]; nextCursor: string | null }
export interface TaskHistoryPruned {
  tasks: number; resumeOperations: number; receipts: number; commitIntents: number; retentionMs: number;
}
export interface TaskMaintenancePage {
  examined: number; expired: number; records: TaskRecoveryRecord[]; pruned: TaskHistoryPruned; nextCursor: string | null;
}
export interface InspectionInput { cursor?: string; limit?: number }
export interface TaskInspection {
  transferId: string; userId: string; direction: 'upload' | 'download'; state: TaskSnapshot['state'];
  fileId: string | null; dirId: string; size: string; durableOffset: string;
  createdAtMs: number; updatedAtMs: number; expiresAtMs: number;
  cleanupPending: boolean; storageChargeBytes: string; errorCode: string | null;
}
export interface TaskInspectionPage { tasks: TaskInspection[]; nextCursor: string | null }
export interface FileRetirement { requestedAtMs: number; completedAtMs: number | null }
export interface FileInspection {
  file: TransferFile; ownerId: string; status: 'AVAILABLE' | 'UNAVAILABLE' | 'RETIRED'; retirement: FileRetirement | null;
  /** A committed upload can still retain the object's staging hard link. */
  stagingTransferId: string | null;
}
export interface FileInspectionPage { files: FileInspection[]; nextCursor: string | null }
export interface FileRetirementEvidence { fileId: string; objectId: string; version: string; size: string; sha256: string }
export interface TaskUsage {
  usedBytes: string; reservedBytes: string; serviceCommittedBytes: string; serviceReservedBytes: string;
  serviceCleanupBytes: string;
  /** Conservative unwritten upper bound: uncheckpointed disk tails may also be counted by statfs. */
  serviceRemainingBytes: string;
}
export interface MaintenanceInspection {
  tasks: { active: number; paused: number; interrupted: number; unfinished: number; cleanup: number };
  storage: { committedBytes: number; reservedBytes: number; cleanupBytes: number; remainingBytes: number };
  files: { available: number; unavailable: number; retired: number; retirementPending: number; retirementBytes: number };
}
export interface WalStatus { bytes: number; warningBytes: number; stopNewWritesBytes: number; warning: boolean; blocked: boolean }
export interface WalCheckpoint extends WalStatus {
  checkpoint: { mode: 'PASSIVE' | 'TRUNCATE'; busy: number; logFrames: number; checkpointedFrames: number };
  durationMs: number;
}

export interface DbCommands {
  health: { input: Record<string, never>; output: { schemaVersion: number; journalMode: string; synchronous: number; integrity: string; users: number; auditEvents: number } };
  'maintenance.inspect': { input: Record<string, never>; output: MaintenanceInspection };
  'maintenance.walStatus': { input: Record<string, never>; output: WalStatus };
  'maintenance.walCheckpoint': { input: Record<string, never>; output: WalCheckpoint };
  'maintenance.walRecover': { input: Record<string, never>; output: WalCheckpoint };
  'maintenance.auditStatus': { input: Record<string, never>; output: AuditStatus };
  'maintenance.auditCollect': { input: Record<string, never>; output: AuditCollected };
  'maintenance.auditRecover': { input: Record<string, never>; output: AuditStatus };
  'maintenance.auditAdmit': { input: Record<string, never>; output: null };
  'acl.checkReplacement': { input: DbCommands['acl.replace']['input']; output: null };
  'users.create': { input: { username: string; credential: PasswordCredential; quotaBytes?: number; uploadBps?: number; downloadBps?: number }; output: PublicUser };
  'users.get': { input: { userId: string }; output: PublicUser | null };
  'users.list': { input: { afterId?: string; limit?: number }; output: { users: PublicUser[]; nextId: string | null } };
  'users.setQuota': { input: { userId: string; quotaBytes: number }; output: PublicUser };
  'users.setPassword': { input: { userId: string; credential: PasswordCredential }; output: PublicUser };
  'users.setEnabled': { input: { userId: string; enabled: boolean }; output: PublicUser };
  'users.setBandwidth': { input: { userId: string; uploadBps: number; downloadBps: number }; output: PublicUser };
  'auth.lookupPassword': { input: { username: string }; output: PasswordRecord | null };
  'auth.confirmPassword': { input: { userId: string; expectedAuthVersion: number; attemptId: string; connectionId: string }; output: Principal | null };
  'auth.recordFailure': { input: { attemptId: string; connectionId: string }; output: null };
  'keys.register': { input: { userId: string; publicKey: string }; output: RegisteredKey };
  'keys.list': { input: { userId: string }; output: RegisteredKey[] };
  'keys.revoke': { input: { userId: string; keyId: string }; output: RegisteredKey };
  'auth.lookupKey': { input: { username: string; keyId: string }; output: KeyRecord | null };
  'auth.confirmKey': { input: { userId: string; keyId: string; fingerprint: string; expectedAuthVersion: number; attemptId: string; connectionId: string }; output: Principal | null };
  'directories.create': { input: { parentId: string | null; name: string }; output: CatalogDirectory };
  'directories.list': { input: { afterId?: string; limit?: number }; output: { directories: CatalogDirectory[]; nextId: string | null } };
  'acl.replace': { input: { userId: string; rules: AccessRule[]; expectedAclVersion?: number }; output: PublicUser };
  'catalog.roots': { input: CatalogActor; output: CatalogRoots };
  'catalog.list': { input: CatalogActor & { dirId: string; cursor?: string; limit?: number }; output: CatalogPage };
  'catalog.authorize': { input: CatalogActor & { resourceKind: 'directory' | 'file'; resourceId: string; action: Action }; output: CatalogAuthorization };
  'files.inspect': { input: InspectionInput; output: FileInspectionPage };
  'files.get': { input: { fileId: string }; output: FileInspection };
  /** Internal only, after the online coordinator has fenced and drained this file's readers. */
  'files.retire': { input: { fileId: string }; output: { file: FileInspection; invalidatedDownloads: number } };
  'files.userControl': {input:{userId:string;expectedAuthVersion:number;fileId:string;version:string;operationId:string;dirs:string[];mode:'permissions'|'delete'|'delete_status'};output:boolean};
  'files.deleteDenied':{input:{userId:string;fileId:string;operationId:string;code:string};output:boolean};
  /** Internal only: successful object unlink and directory sync must precede this evidence. */
  'files.retirementComplete': { input: FileRetirementEvidence; output: { file: FileInspection; releasedBytes: string } };
  /** Explicit retirement debts only; UNAVAILABLE alone never authorizes deletion. */
  'files.retirementDebts': { input: InspectionInput; output: FileInspectionPage };
  /** Internal recurring collector; its cursor outlives the ten-minute interval. */
  'files.retirementBatch': { input: InspectionInput; output: FileInspectionPage };
  'tasks.beginUpload': { input: TaskActor & { clientOperationId: string; dirId: string; name: string; size: string; sha256: string; resumable?: boolean }; output: TaskBeginResult };
  'tasks.beginDownload': { input: TaskActor & { clientOperationId: string; fileId: string; resumable?: boolean }; output: TaskBeginResult };
  'tasks.get': { input: TaskIdentity & { transferId: string }; output: TaskSnapshot };
  'tasks.list': { input: TaskIdentity & { cursor?: string; limit?: number }; output: TaskPage };
  'tasks.ready': { input: TaskActor & { transferId: string }; output: TaskReadyResult };
  'tasks.start': { input: TaskLeaseActor; output: TaskSnapshot };
  'tasks.checkpoint': { input: TaskLeaseActor & { durableOffset: string; durablePrefixSha256: string }; output: TaskSnapshot };
  'tasks.pauseBegin': { input: TaskLeaseActor; output: TaskSnapshot };
  /** Internal coordinator only, after the I/O barrier and final durable checkpoint. */
  'tasks.suspend': { input: TaskLeaseActor & { state: 'PAUSED' | 'INTERRUPTED' }; output: TaskSnapshot };
  /** Read-only operation lookup. Returned evidence/results never authorize runtime installation by themselves. */
  'tasks.resumeLookup': { input: TaskActor & { transferId: string; request: ResumeRequestMetadata }; output: ResumeLookupResult };
  /** Evidence and target prefix must be independently verified by the coordinator, never forwarded from a client frame. */
  'tasks.resumePrepare': { input: TaskActor & { transferId: string; request: ResumeRequestMetadata;
    targetOffset: string; targetPrefixSha256: string; verifiedSize: string; verifiedSha256: string }; output: ResumePrepareResult };
  /** Call after truncation, file sync and prefix rehash. CAS binds this evidence to the persisted reset intent. */
  'tasks.resetCommit': { input: TaskActor & { transferId: string; expectedLeaseEpoch: string; resumeOperationId: string;
    taskRevision: string; verifiedOffset: string; verifiedPrefixSha256: string; mode: 'online' | 'recovery' }; output: TaskResetCommitResult };
  'tasks.expireUnfinished': { input: { limit?: number }; output: { tasks: TaskSnapshot[] } };
  'tasks.verifying': { input: TaskLeaseActor; output: TaskSnapshot };
  /** Internal coordinator: evidence comes from an independent hash of the synchronized staging file. */
  'tasks.committing': { input: TaskLeaseActor & { verifiedSize: string; verifiedSha256: string }; output: TaskCommittingResult };
  /** Internal coordinator: call only after the verified final object and its directory are synchronized. */
  'tasks.commitUpload': { input: TaskLeaseActor & { objectId: string; verifiedSize: string; verifiedSha256: string }; output: TaskSnapshot };
  'tasks.awaitingReceipt': { input: TaskLeaseActor; output: TaskSnapshot };
  'tasks.receipt': { input: TaskIdentity & { transferId: string; receipt: ReceiptProof }; output: TaskSnapshot };
  /** Internal maintenance only; the database clock decides expiry, without touching file objects. */
  'tasks.expireAwaitingReceipts': { input: { limit?: number }; output: { tasks: DownloadTaskSnapshot[] } };
  'tasks.cancel': { input: TaskActor & { transferId: string; leaseEpoch?: string }; output: TaskSnapshot };
  /** Internal coordinator only; never dispatch a client frame directly to this command. */
  'tasks.terminate': { input: { transferId: string; connectionId: string; leaseEpoch: string; state: 'FAILED' | 'CANCELLED' | 'EXPIRED'; error: ErrorMetadata;
    expectedResetOperationId?: string }; output: TaskSnapshot };
  /** Startup only: fail proven damage after comparing every persisted identity/version field, including explicit nulls. */
  'tasks.recoveryFail': { input: { transferId: string; expectedTaskRevision: string; expectedLeaseEpoch: string;
    expectedConnectionId: string | null; expectedResetOperationId: string | null; error: ErrorMetadata }; output: TaskSnapshot };
  'tasks.cleanupComplete': { input: { transferId: string }; output: { releasedBytes: string } };
  'tasks.recovery': { input: { cursor?: string; limit?: number }; output: TaskRecoveryPage };
  'tasks.inspect': { input: InspectionInput; output: TaskInspectionPage };
  /** Internal maintenance only; never clears physical cleanup debt or changes file accounting. */
  'tasks.pruneHistory': { input: { limit?: number; protectedTransferIds?: string[] }; output: TaskHistoryPruned };
  /** Internal collector: one shared budget for expiry, terminal cleanup debt and eligible history. */
  'tasks.maintenanceBatch': { input: { cursor?: string; limit?: number; protectedTransferIds?: string[] }; output: TaskMaintenancePage };
  'tasks.usage': { input: { userId: string }; output: TaskUsage };
  close: { input: Record<string, never>; output: null };
}

export type DbCommand = keyof DbCommands;
export type DbRequest = { [K in DbCommand]: { id: number; command: K; input: DbCommands[K]['input'] } }[DbCommand];
export type DbResponse = { id: number; ok: true; result: unknown } | { id: number; ok: false; code: string };

export class DatabaseError extends Error {
  constructor(readonly code: string) { super(code); this.name = 'DatabaseError'; }
}
