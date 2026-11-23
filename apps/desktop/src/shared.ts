import type { SessionSnapshot } from "../../../packages/client/src/session.js";
import type { ClientProfile } from "../../../packages/config/src/config.js";
import type { DirectoryEntry, ListRequestMetadata, TransferAction, TransferFile } from "../../../packages/protocol/src/index.js";
import type { DownloadPhase } from "../../../packages/client/src/transfers.js";
import type { DownloadSelection } from "../../../packages/storage/src/client-files.js";
import type { KeyEnrollment, KeyFileSelection } from "../../../packages/security/src/key-material.js";

export const IPC = {
  fileView:'sft:file-view', closeView:'sft:close-view', fileControl:'sft:file-control', pendingDelete:'sft:pending-delete',
  snapshot: "sft:snapshot", statusChanged: "sft:status-changed", rendererReady: "sft:renderer-ready",
  selectSource: "sft:select-source", selectDestination: "sft:select-destination", releaseSelection: "sft:release-selection",
  importProfile: "sft:import-profile", connect: "sft:connect", loginPassword: "sft:login-password",
  selectKey: "sft:select-key", unlockKey: "sft:unlock-key", loginKey: "sft:login-key", lockKey: "sft:lock-key",
  logout: "sft:logout", disconnect: "sft:disconnect", smokeBootstrap: "sft:smoke-bootstrap", smokeStep: "sft:smoke-step",
  directory: "sft:directory",
  startUpload: "sft:start-upload", taskCommand: "sft:task-command",
  selectUploadResume: "sft:select-upload-resume", resumeUpload: "sft:resume-upload",
  startDownload: "sft:start-download", downloadCommand: "sft:download-command",
  selectDownloadRetry: "sft:select-download-retry",
  smokeDestination: "sft:smoke-destination",
  smokeSource: "sft:smoke-source",
} as const;

export type AgentState = "starting" | "ready" | "restarting" | "failed" | "stopped";
export interface AgentRuntime {
  state: AgentState; pid: number | null; nodeVersion: string | null; platform: string | null;
  arch: string | null; startedAt: string | null; uptimeSeconds: number; restartCount: number;
}
export interface ProfileSummary { selectionId: string; displayName: string; host: string; port: number }
export type DirectoryCommand = { action: "open"; dirId: string } | { action: "refresh" | "next" | "previous" | "back" };
export interface DesktopDirectory {
  state: "idle" | "loading" | "ready" | "error";
  dirId: string | null;
  breadcrumbs: { dirId: string; name: string }[];
  entries: DirectoryEntry[];
  actions: TransferAction[];
  page: number;
  canPrevious: boolean;
  hasNext: boolean;
  code: string | null;
  needsRefresh: boolean;
  publication?: { name: string; fileId: string; sequence: number; failed: boolean; items:{name:string;fileId:string}[] };
}
export function emptyDirectory(): DesktopDirectory {
  return { state: "idle", dirId: null, breadcrumbs: [], entries: [], actions: [], page: 1,
    canPrevious: false, hasNext: false, code: null, needsRefresh: false };
}
export interface DesktopSession extends SessionSnapshot {
  fileControls?:boolean;
  filePrincipal?:string;
  revokedView?:string;
  requiresLoginAgain: boolean;
  directory: DesktopDirectory;
  uploads: UploadTaskView[];
  uploadAvailable: boolean;
  downloads: DownloadTaskView[];
  downloadAvailable: boolean;
  downloadRecoveryCode: string | null;
  uploadRecoveryCode: string | null;
  resumeEnabled: boolean;
  keyAuthentication: DesktopKeyAuthentication;
  retry: { state: "idle" | "scheduled" | "connecting" | "exhausted"; attempt: number; nextRetryAt: number | null; deadline: number | null };
}
export function emptySession(code: string | null = null): DesktopSession {
  return { state: "disconnected", connectionId: null, user: null, roots: [], code, heartbeat: null,
    requiresLoginAgain: false, directory: emptyDirectory(), uploads: [], uploadAvailable: false,
    downloads: [], downloadAvailable: false, downloadRecoveryCode: null, uploadRecoveryCode: null, resumeEnabled: false,
    keyAuthentication: { available: false, state: "disabled", enrollment: null, code: null },
    retry: { state: "idle", attempt: 0, nextRetryAt: null, deadline: null } };
}
export interface RuntimeSnapshot {
  schemaVersion: 1; revision: number; stage: "G2"; connection: "not-connected" | "connecting" | "secure";
  profile: ProfileSummary | null; session: DesktopSession;
  keySelection: KeySelectionSummary | null;
  main: { pid: number; electronVersion: string; nodeVersion: string; chromiumVersion: string; platform: string; arch: string };
  agent: AgentRuntime;
  security: { sandbox: true; contextIsolation: true; nodeIntegration: false; packagedContentOnly: true };
  capabilities: { nativeFileSelection: true; authentication: true; directoryBrowsing: true; upload: boolean; download: boolean; fileTransfer: boolean; tlsConnection: true };
}
export interface SelectionScope { profileId: string; connectionId: string; userId: string; agentPid: number }
export interface KeySelectionScope { profileId: string; connectionId: string; agentPid: number }
/** Main-process native authorization, never a renderer-supplied path or receipt. */
export interface AuthorizedKey { selection: KeyFileSelection; enrollment: KeyEnrollment; scope: KeySelectionScope }
export interface DesktopKeyAuthentication {
  available: boolean; state: "disabled" | "locked" | "unlocking" | "unlocked" | "locking" | "closed";
  enrollment: Readonly<KeyEnrollment> | null; code: string | null;
}
export interface KeySelectionSummary {
  selectionId: string; enrollment: Readonly<KeyEnrollment>; privateKeyName: string; receiptName: string; expiresAt: string;
}
export type KeySelectionResult = { status: "selected"; selection: KeySelectionSummary } | { status: "cancelled" }
  | Extract<ActionResult, { status: "error" }>;
export interface UploadInput { selectionId: string; dirId: string }
export interface UploadResumeInput { operationId: string; selectionId: string }
export interface TaskCommand { operationId: string; action: "cancel" | "refresh" | "pause" }
export interface DownloadInput { selectionId: string; fileId: string }
export interface DownloadCommand { operationId: string; action: "cancel" | "refresh" | "recover" | "cleanup" | "pause" }
export interface AuthorizedDownload {
  operationId: string; selection: DownloadSelection; file: TransferFile; scope: SelectionScope;
}
export interface DownloadTaskView {
  operationId: string; transferId: string | null; direction: "download"; name: string; localName: string;
  file: TransferFile;
  phase: DownloadPhase | "RECOVERY_REQUIRED";
  sizeBytes: string; durableBytes: string; receivedBytes: string; speedBytesPerSecond: number;
  code: string | null; commandCode: string | null; canCancel: boolean; canRefresh: boolean; refreshing: boolean;
  localCommitted: boolean; receiptAcknowledged: boolean; canRecover: boolean; cleanupPending: boolean;
  canRetry: boolean;
  canPause: boolean;
}
export interface AuthorizedUpload {
  operationId: string; dirId: string; name: string; path: string; identity: { dev: string; ino: string };
  size: number; scope: SelectionScope;
}
export interface UploadTaskView {
  operationId: string; transferId: string | null; direction: "upload"; name: string; dirId: string;
  phase: "QUEUED" | "OPENING" | "HASHING" | "PREPARING" | "TRANSFERRING" | "VERIFYING" | "COMMITTING"
    | "PAUSING" | "PAUSED" | "INTERRUPTED" | "RECOVERY_REQUIRED" | "CANCELLING" | "COMPLETED" | "CANCELLED" | "FAILED" | "EXPIRED";
  sizeBytes: string; durableBytes: string; sentBytes: string; speedBytesPerSecond: number;
  code: string | null; commandCode: string | null; canCancel: boolean; canRefresh: boolean; refreshing: boolean;
  canPause: boolean; canResume: boolean;
}
export type UploadResult = { status: "accepted"; operationId: string } | Extract<ActionResult, { status: "error" }>;
export interface FileSelection {
  selectionId: string; kind: "source" | "destination"; name: string; sizeBytes: string | null; expiresAt: string;
}
export type SelectionResult = { status: "selected"; selection: FileSelection } | { status: "cancelled" }
  | { status: "error"; code: "BUSY" | "INVALID_FILE" | "LOCAL_CONFLICT" | "UNAVAILABLE"; message: string };
export type ActionResult = { status: "ok" } | { status: "error"; code: string; message: string };
export type ProfileResult = { status: "selected"; profile: ProfileSummary } | { status: "cancelled" }
  | { status: "error"; code: string; message: string };
export type SmokeBootstrap = { flow: "g1" | "g2-directory" | "g2-upload" | "g2-download" } & (
  { phase: "authenticate"; profile: ProfileSummary; username: string; password: string }
  | { phase: "verify"; agentPid: number; connectionId: string; userId: string; uploadOperationId?: string; downloadOperationId?: string });
export interface DesktopApi {
  pendingDelete(fileId?:string):Promise<import('../../../packages/protocol/src/file-control.js').FileControl[]>;
  fileControl(op:import('../../../packages/protocol/src/file-control.js').FileControl):Promise<ActionResult>;
  fileView(fileId:string,version:string,token:string,page:number):Promise<import('./preview.js').PreviewPage|Extract<ActionResult,{status:'error'}>>;
  closeView(token:string):Promise<void>;
  getSnapshot(): Promise<RuntimeSnapshot>; rendererReady(): Promise<void>;
  importProfile(): Promise<ProfileResult>; connect(selectionId: string): Promise<ActionResult>;
  loginPassword(username: string, password: string): Promise<ActionResult>;
  selectKey(): Promise<KeySelectionResult>; unlockKey(selectionId: string, passphrase: string): Promise<ActionResult>;
  loginKey(): Promise<ActionResult>; lockKey(): Promise<ActionResult>;
  logout(): Promise<ActionResult>; disconnect(): Promise<ActionResult>;
  directory(command: DirectoryCommand): Promise<ActionResult>;
  startUpload(input: UploadInput): Promise<UploadResult>; taskCommand(command: TaskCommand): Promise<ActionResult>;
  selectUploadResume(operationId: string): Promise<SelectionResult>; resumeUpload(input: UploadResumeInput): Promise<ActionResult>;
  startDownload(input: DownloadInput): Promise<UploadResult>; downloadCommand(command: DownloadCommand): Promise<ActionResult>;
  selectSource(): Promise<SelectionResult>; selectDestination(fileId: string): Promise<SelectionResult>;
  selectDownloadRetry(operationId: string): Promise<SelectionResult>;
  releaseSelection(selectionId: string): Promise<boolean>;
  onStatusChanged(listener: (snapshot: RuntimeSnapshot) => void): () => void;
  smoke?: { bootstrap(): Promise<SmokeBootstrap>; step(stage: "authenticated" | "finished" | "failed"): Promise<void>;
    prepareUploadSource?: () => Promise<FileSelection>;
    prepareDownloadDestination?: () => Promise<{ selection: FileSelection; fileId: string }> };
}
export interface AgentStatusMessage {
  version: 1; type: "status"; pid: number; nodeVersion: string; platform: string; arch: string;
  startedAt: string; uptimeSeconds: number; session: DesktopSession;
}
export type AgentRequest = { version: 1; type: "request"; requestId: string } & (
  | {operation:'preview';download:AuthorizedDownload} | {operation:'close-preview';token:string}
  | {operation:'file-control';command:import('../../../packages/protocol/src/file-control.js').FileControl}
  | { operation: "connect"; profile: ClientProfile }
  | { operation: "login"; username: string; password: string }
  | { operation: "unlock-key"; key: AuthorizedKey; passphrase: Uint8Array }
  | { operation: "login-key" | "lock-key" }
  | { operation: "directory"; command: DirectoryCommand }
  | { operation: "upload"; upload: AuthorizedUpload }
  | { operation: "resume-upload"; upload: AuthorizedUpload }
  | { operation: "download"; download: AuthorizedDownload }
  | { operation: "download-task"; command: DownloadCommand }
  | { operation: "task"; command: TaskCommand }
  | { operation: "logout" | "disconnect" });
export type AgentReply = { version: 1; type: "reply"; requestId: string; result: ActionResult };
export interface AgentShutdownResult { version: 1; type: "shutdown-result"; pid: number; saved: boolean; code: string | null }
export type AgentCommand = AgentRequest | { version: 1; type: "probe" | "shutdown" };
export type AgentMessage = AgentStatusMessage | AgentReply | AgentShutdownResult;

export function isAgentStatusMessage(value: unknown): value is AgentStatusMessage {
  if (typeof value !== "object" || value === null) return false;
  const message = value as Record<string, unknown>;
  const session = message.session as Partial<DesktopSession> | null;
  return message.version === 1 && message.type === "status" && typeof message.pid === "number"
    && Number.isSafeInteger(message.pid) && message.pid > 0 && typeof message.nodeVersion === "string"
    && typeof message.platform === "string" && typeof message.arch === "string" && typeof message.startedAt === "string"
    && typeof message.uptimeSeconds === "number" && Number.isFinite(message.uptimeSeconds) && message.uptimeSeconds >= 0
    && !!session && ["disconnected", "connecting", "awaiting-auth", "authenticating", "authenticated", "logging-out"].includes(session.state ?? "")
    && Array.isArray(session.roots) && typeof session.requiresLoginAgain === "boolean" && !!session.retry
    && !!session.directory && Array.isArray(session.directory.entries) && session.directory.entries.length <= 20
    && Array.isArray(session.directory.breadcrumbs) && session.directory.breadcrumbs.length <= 32
    && typeof session.resumeEnabled === "boolean" && typeof session.uploadAvailable === "boolean" && Array.isArray(session.uploads) && session.uploads.length <= 100
    && typeof session.downloadAvailable === "boolean" && Array.isArray(session.downloads) && session.downloads.length <= 100
    && validKeyAuthentication(session.keyAuthentication);
}
export function validKeyAuthentication(value: unknown): value is DesktopKeyAuthentication {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const key = value as Partial<DesktopKeyAuthentication>, fields = ["available", "state", "enrollment", "code"];
  if (Object.keys(key).length !== fields.length || fields.some(field => !Object.hasOwn(key, field)) || typeof key.available !== "boolean"
    || !["disabled", "locked", "unlocking", "unlocked", "locking", "closed"].includes(key.state ?? "")
    || key.code !== null && (typeof key.code !== "string" || !/^[A-Z][A-Z0-9_]{0,63}$/.test(key.code))) return false;
  if (key.enrollment === null) return true;
  const receipt = key.enrollment, expected = ["schemaVersion", "algorithm", "username", "userId", "keyId", "fingerprint"];
  return !!receipt && typeof receipt === "object" && !Array.isArray(receipt) && Object.keys(receipt).length === expected.length && expected.every(field => Object.hasOwn(receipt, field))
    && receipt.schemaVersion === 1 && receipt.algorithm === "ed25519" && typeof receipt.username === "string" && receipt.username.length >= 1
    && receipt.username.length <= 64 && new TextEncoder().encode(receipt.username).byteLength <= 64 && !/[\p{C}]/u.test(receipt.username)
    && [receipt.userId, receipt.keyId].every(id => typeof id === "string" && validDirectoryId(id) && id === id.toLowerCase() && id !== "00000000-0000-0000-0000-000000000000")
    && typeof receipt.fingerprint === "string" && /^[a-f0-9]{64}$/.test(receipt.fingerprint);
}
export function validDownloadInput(value: unknown): value is DownloadInput {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const input = value as Record<string, unknown>;
  return Object.keys(input).length === 2 && Object.keys(input).every(key => ["selectionId", "fileId"].includes(key))
    && validDirectoryId(input.selectionId) && validDirectoryId(input.fileId);
}
export function validDownloadCommand(value: unknown): value is DownloadCommand {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const input = value as Record<string, unknown>;
  return Object.keys(input).length === 2 && Object.keys(input).every(key => ["operationId", "action"].includes(key))
    && validDirectoryId(input.operationId) && ["cancel", "refresh", "recover", "cleanup", "pause"].includes(input.action as string);
}
export function validUploadName(value: unknown): value is string {
  return typeof value === "string" && value.length >= 1 && value.length <= 255 && value !== "." && value !== ".."
    && value === value.normalize("NFC") && !/[/\\\p{Cc}]/u.test(value)
    && !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(value)
    && new TextEncoder().encode(value).length <= 255;
}
export function validUploadInput(value: unknown): value is UploadInput {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const input = value as Record<string, unknown>;
  return Object.keys(input).length === 2 && Object.keys(input).every(key => ["selectionId", "dirId"].includes(key))
    && validDirectoryId(input.selectionId) && validDirectoryId(input.dirId);
}
export function validTaskCommand(value: unknown): value is TaskCommand {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const input = value as Record<string, unknown>;
  return Object.keys(input).length === 2 && Object.keys(input).every(key => ["operationId", "action"].includes(key))
    && validDirectoryId(input.operationId) && ["cancel", "refresh", "pause"].includes(input.action as string);
}
export function validUploadResumeInput(value: unknown): value is UploadResumeInput {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const input = value as Record<string, unknown>;
  return Object.keys(input).length === 2 && Object.keys(input).every(key => ["operationId", "selectionId"].includes(key))
    && validDirectoryId(input.operationId) && validDirectoryId(input.selectionId);
}
export function validDirectoryId(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)
    && value !== "00000000-0000-0000-0000-000000000000";
}
/** Renderer commands carry only visible logical IDs; cursors and paths stay in the agent. */
export function validDirectoryCommand(value: unknown): value is DirectoryCommand {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const command = value as Record<string, unknown>;
  const keys = Object.keys(command);
  if (command.action === "open") return keys.length === 2 && keys.includes("action") && keys.includes("dirId") && validDirectoryId(command.dirId);
  return keys.length === 1 && keys[0] === "action" && ["refresh", "next", "previous", "back"].includes(command.action as string);
}
export function validDirectoryRequest(value: ListRequestMetadata): boolean {
  return validDirectoryId(value.dirId) && (value.limit === undefined || Number.isSafeInteger(value.limit) && value.limit >= 1 && value.limit <= 20)
    && (value.cursor === undefined || typeof value.cursor === "string" && value.cursor.length >= 1 && value.cursor.length <= 2048 && /^[A-Za-z0-9_-]+$/.test(value.cursor));
}
export function validCredentials(username: unknown, password: unknown): username is string {
  if (typeof username !== "string" || typeof password !== "string" || username.length < 1 || username.length > 64
    || password.length < 1 || password.length > 1024) return false;
  const encoder = new TextEncoder();
  const usernameBytes = encoder.encode(username);
  const passwordBytes = encoder.encode(password);
  return usernameBytes.length <= 64 && passwordBytes.length <= 1024 && ![...username].some(character => {
      const code = character.charCodeAt(0); return code <= 31 || (code >= 127 && code <= 159);
    });
}
export function validKeyPassphrase(value: unknown): value is string {
  return typeof value === "string" && value.length >= 1 && value.length <= 1024 && new TextEncoder().encode(value).byteLength <= 1024;
}
const descriptions: Record<string, string> = {
  KEY_AUTH_DISABLED: "当前连接未提供公钥登录，请核对服务器能力。",
  KEY_SELECTION_REQUIRED: "请先使用原生对话框选择登记回执与加密私钥。",
  KEY_SELECTION_EXPIRED: "密钥选择已过期，请在当前连接重新选择。",
  KEY_LOCKED: "请先选择登记回执与加密私钥并解锁。", KEY_BUSY: "密钥操作正在处理，请等待结束。",
  KEY_BAD_INPUT: "请输入非空、至多 1024 字节的私钥口令。", KEY_CLOSED: "密钥已释放，请重新启动应用后解锁。",
  KEY_ABORTED: "密钥操作已取消，请在当前连接重新选择并解锁。", KEY_TIMEOUT: "密钥处理超时，请核对文件后重新解锁。",
  KEY_WORKER_FAILED: "密钥处理未完成，已释放签名能力。请重新解锁。",
  KEY_FILE_UNREADABLE: "无法读取密钥材料，请检查访问权限后重新选择。",
  KEY_FILE_UNSAFE: "密钥文件的类型、权限或身份不符合要求；私钥须仅允许当前用户读写（0600）。",
  KEY_TOO_LARGE: "密钥材料过大，请选择正确的登记回执或加密私钥。",
  KEY_FORMAT_INVALID: "请选择单个加密 PKCS#8 PEM 私钥文件。", KEY_PARAMETERS_INVALID: "私钥加密参数与登记要求不符，请使用规定的离线生成工具。",
  KEY_ENROLLMENT_INVALID: "登记回执格式无效，请向维护者核对。", KEY_UNLOCK_FAILED: "无法解锁私钥，请核对口令并重新选择文件。",
  KEY_TYPE_INVALID: "只支持登记的 Ed25519 私钥。", KEY_FINGERPRINT_MISMATCH: "私钥与登记回执的指纹不一致，请核对所选材料。",
  KEY_BINDING_INVALID: "登录挑战与当前身份或连接不一致，请重新连接并解锁。",
  SOURCE_CHANGED: "重新选择的文件与原任务内容不同。请选回原文件，或取消原任务后从头上传。",
  LOCAL_CHANGED: "本地文件或目录已变化，恢复已停止。请保留现有文件并核对原始内容。",
  LOCAL_NOT_FOUND: "原下载残片或保存目录不存在，无法安全续传。请取消原任务后重新下载。",
  TASK_EXPIRED: "任务已超过保留期限，无法继续传输。请核实结果后创建新任务。",
  RESUME_DISABLED: "当前连接未启用续传，请核对服务器能力。",
  TASK_LIST_LIMIT: "服务器任务历史超过自动检查范围，请联系维护者清理历史记录后重试。",
  SAVE_TIMEOUT: "保存断点超时，未完成任务将在下次登录时重新核实。",
  SAVE_UNCONFIRMED: "断点保存尚未确认，请在下次登录后核实任务。",
  DOWNLOAD_UNAVAILABLE: "下载功能尚未就绪，请等待本地任务检查完成。", INVALID_DOWNLOAD: "请选择当前目录中有读取权限的文件。",
  DOWNLOAD_FAILED: "下载未完成，请检查任务状态；从头重试时重新选择保存位置。",
  DOWNLOAD_BEGIN_UNCONFIRMED: "下载创建结果尚未确认，请重新登录并核实任务状态。",
  DOWNLOAD_SCOPE: "服务器或账户身份与原任务不一致，无法恢复此任务。",
  DOWNLOAD_RETRY_UNAVAILABLE: "此任务需要先核实本地结果或处理回执、清理记录，暂不能从头重试。",
  DOWNLOAD_RETRY_DIRECTORY: "请先打开原下载目录并找到该文件，再点击任务中的从头重试。",
  DOWNLOAD_RETRY_CHANGED: "原文件的内容版本或读取权限已变化，请刷新目录后重新选择文件下载。",
  LOCAL_CONFLICT: "原保存位置已有同名文件，已停止写入。请保留并核对该文件；从头下载时可另选名称或位置。",
  LOCAL_NOT_COMMITTED: "尚未核实已保存文件，无法补发回执；请检查本地结果后从头重试。",
  LOCAL_RECOVERY_REQUIRED: "本地任务尚未满足安全清理条件，文件和任务记录已保留，请先核实本地结果。",
  LOCAL_EXPIRED: "本地未完成任务已超过保留期限，不能继续传输；请核实任务结果后重新下载。",
  TASK_INDEX_UNSAFE: "本地任务索引校验失败，下载已暂停。请保留现有文件并检查应用数据目录。",
  TASK_INDEX_FULL: "本地待处理任务记录已达上限，请先处理恢复或清理任务。",
  TASK_INDEX_UNAVAILABLE: "无法保存本地任务记录，下载已暂停。请检查磁盘和访问权限。",
  CLEANUP_REQUIRED: "文件结果已保留，但临时记录清理未完成，可稍后重试清理。",
  RECOVERY_REQUIRED: "已保留任务记录。恢复前须核实本地结果；已保存文件只补发回执。",
  BAD_STATE: "当前状态无法执行此操作，请等待当前操作结束。", BUSY: "已有操作正在进行，请稍后再试。",
  INVALID_INPUT: "请输入有效的用户名和密码。", PROFILE_REQUIRED: "请先导入并选择连接配置。",
  CONFIG_UNREADABLE: "无法读取连接配置，请检查权限后重新导入。", CONFIG_FILE_UNSAFE: "连接配置的文件类型或权限不符合要求。",
  CONFIG_TOO_LARGE: "连接配置文件过大，请选择正确的 JSON 配置。", CONFIG_INVALID: "连接配置格式无效，请重新导入。",
  TLS_TRUST_MISSING: "无法读取信任材料，请检查 CA 与吊销列表配置。", TLS_CONFIG_INVALID: "信任材料无效，请更新 CA 或吊销列表。",
  TLS_FILE_UNSAFE: "信任材料的文件类型或权限不符合要求。", CERT_REVOKED: "服务器证书已被吊销，连接已停止。",
  CERT_HAS_EXPIRED: "服务器证书已过期，请更新证书。", CRL_HAS_EXPIRED: "证书吊销列表已过期，请更新后重试。",
  ERR_TLS_CERT_ALTNAME_INVALID: "服务器身份与证书不匹配，连接已停止。",
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: "无法验证服务器证书，请核对连接配置。",
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: "服务器证书不受信任，请核对 CA。",
  DEPTH_ZERO_SELF_SIGNED_CERT: "服务器证书不受信任，连接已停止。",
  SELF_SIGNED_CERT_IN_CHAIN: "服务器证书链不受信任，连接已停止。",
  ECONNREFUSED: "服务器未接受连接，请确认服务已经启动。", ENOTFOUND: "无法解析服务器地址，请检查配置。",
  ETIMEDOUT: "连接超时，请确认服务器状态。", HEARTBEAT_TIMEOUT: "服务器心跳超时，正在恢复连接。",
  CONNECTION_CLOSED: "连接已断开。", ECONNRESET: "连接被中断，正在恢复连接。",
  PEER_ENDED: "服务器已关闭连接。若登录等待超时，请重新连接后登录。",
  AUTH_FAILED: "身份认证未通过，请核对凭据与账户状态。", AUTH_INVALID: "身份认证未通过，请核对凭据与账户状态。",
  AUTH_TIMEOUT: "登录等待已超时，请重新连接后登录。", AUTH_UNAVAILABLE: "身份服务暂不可用，请联系维护者。",
  SESSION_LIMIT: "账号连接数已达上限，请先退出其他连接。", SERVICE_MAINTENANCE: "服务器正在维护，稍后将尝试重新连接。",
  TLS_TIMEOUT: "服务器安全握手超时，请确认服务状态。", TLS_AUTH_FAILED: "服务器身份校验失败，连接已停止。",
  AUTH_RATE_LIMITED: "登录尝试过于频繁，请稍后重试。", RATE_LIMITED: "请求过于频繁，请稍后重试。",
  AUTH_REVOKED: "当前登录授权已撤销，请联系管理员。", USER_DISABLED: "账号不可用，请联系管理员。",
  CONNECTION_LIMIT: "账号连接数已达上限，请先退出其他连接。", SERVER_BUSY: "服务器繁忙，请稍后重试。",
  SERVER_SHUTDOWN: "服务器正在停止，稍后将尝试重新连接。", BAD_FRAME: "服务器响应不符合协议，连接已停止。",
  RECONNECT_EXHAUSTED: "自动重连已达到 5 分钟上限，请检查服务后手动连接。",
  AGENT_UNAVAILABLE: "连接进程暂不可用，请稍候；若仍未恢复，请重启应用。",
  AGENT_RESTARTED: "连接进程已重启，请重新连接并登录。", OPERATION_TIMEOUT: "操作超时，连接已停止，请重新连接。",
  LOGOUT: "已安全退出登录。", USER_DISCONNECT: "已断开连接。", UNAVAILABLE: "操作未完成，请检查运行状态后重试。",
  INVALID_DIRECTORY: "请选择当前授权根目录、可见子目录或面包屑中的目录。",
  DIRECTORY_DEPTH_LIMIT: "目录导航已达 32 层上限，请返回上级目录。",
  DIRECTORY_UNAVAILABLE: "目录浏览暂不可用，请重新连接后重试。",
  AUTH_REQUIRED: "请先登录再浏览目录。", FORBIDDEN: "当前账户没有访问此目录的权限。",
  ACCESS_DENIED: "当前账户没有访问此目录的权限。", NOT_FOUND: "目录不存在或当前账户不可访问，请返回授权根目录。",
  RESOURCE_NOT_FOUND: "目录不存在或当前账户不可访问，请返回授权根目录。",
  CURSOR_EXPIRED: "目录分页已过期，请刷新目录，从第一页重新浏览。",
  CURSOR_INVALID: "目录分页已失效，请刷新目录，从第一页重新浏览。",
  INVALID_CURSOR: "目录分页已失效，请刷新目录，从第一页重新浏览。",
  SELECTION_EXPIRED: "本地文件授权已失效，请重新选择文件。", SELECTION_SCOPE: "账号或连接已变化，请重新选择文件。",
  INVALID_UPLOAD: "请选择当前可写目录和有效文件名。", UPLOAD_UNAVAILABLE: "上传功能尚未就绪，请稍后重试。",
  TRANSFER_QUEUE_FULL: "传输待处理队列已满，请等待已有任务完成。", TRANSFER_DUPLICATE: "此传输请求已经受理，请查看任务列表。",
  TASK_NOT_FOUND: "当前会话中没有此任务。", TASK_NOT_STARTED: "任务正在准备，尚无服务端状态可查询。",
  TRANSFER_FAILED: "传输未完成，请检查错误后重新选择文件，从头重试。", TRANSFER_CANCELLED: "本次操作已取消。", CANCELLED: "任务已取消。",
  CANCEL_UNCONFIRMED: "取消结果尚未确认，连接已停止；请重新登录核实任务状态。",
  UPLOAD_BEGIN_UNCONFIRMED: "上传创建结果尚未确认，请重新登录核实，避免重复提交。",
  LOCAL_UNSAFE: "所选文件不符合安全要求，请重新选择普通文件。",
  FILE_TOO_LARGE: "文件超过 2 GiB 上限，请选择更小的文件。", HASH_FILE_CHANGED: "文件检查期间内容改变，请重新选择。",
  HASH_MISMATCH: "接收内容校验失败，文件未发布，请从头重试。", LOCAL_HASH_MISMATCH: "本地残片或文件的校验失败，已停止恢复。请保留现有文件并核对原始内容。",
  HASH_TIMEOUT: "文件检查超时，请检查磁盘后重试。", HASH_QUEUE_FULL: "文件检查队列已满，请稍后重试。",
  NAME_CONFLICT: "目标目录已有同名文件或任务，请修改远端名称后重试。", QUOTA_EXCEEDED: "账号存储配额不足，请联系维护者。",
  DISK_FULL: "可用磁盘空间不足，上传已停止，请联系维护者。",
  WAL_LIMIT: "服务器暂时停止接收新上传，请联系维护者处理后重试。",
};
export function safeCode(error: unknown, fallback = "UNAVAILABLE"): string {
  const code = typeof error === "string" ? error : (error as { code?: unknown } | null)?.code;
  return typeof code === "string" && /^[A-Z][A-Z0-9_]{0,63}$/.test(code) ? code : fallback;
}
export function describeCode(code: string | null): string {
  return code ? descriptions[code] ?? "操作未完成，请检查连接配置或服务状态后重试。" : "";
}
export function actionError(error: unknown): Extract<ActionResult, { status: "error" }> {
  const code = safeCode(error);
  return { status: "error", code, message: describeCode(code) };
}
