import type { SessionSnapshot } from "../../../packages/client/src/session.js";
import type { ClientProfile } from "../../../packages/config/src/config.js";

export const IPC = {
  snapshot: "sft:snapshot", statusChanged: "sft:status-changed", rendererReady: "sft:renderer-ready",
  selectSource: "sft:select-source", selectDestination: "sft:select-destination", releaseSelection: "sft:release-selection",
  importProfile: "sft:import-profile", connect: "sft:connect", loginPassword: "sft:login-password",
  logout: "sft:logout", disconnect: "sft:disconnect", smokeBootstrap: "sft:smoke-bootstrap", smokeStep: "sft:smoke-step",
} as const;

export type AgentState = "starting" | "ready" | "restarting" | "failed" | "stopped";
export interface AgentRuntime {
  state: AgentState; pid: number | null; nodeVersion: string | null; platform: string | null;
  arch: string | null; startedAt: string | null; uptimeSeconds: number; restartCount: number;
}
export interface ProfileSummary { selectionId: string; displayName: string; host: string; port: number }
export interface DesktopSession extends SessionSnapshot {
  requiresLoginAgain: boolean;
  retry: { state: "idle" | "scheduled" | "connecting" | "exhausted"; attempt: number; nextRetryAt: number | null; deadline: number | null };
}
export function emptySession(code: string | null = null): DesktopSession {
  return { state: "disconnected", connectionId: null, user: null, roots: [], code, heartbeat: null,
    requiresLoginAgain: false, retry: { state: "idle", attempt: 0, nextRetryAt: null, deadline: null } };
}
export interface RuntimeSnapshot {
  schemaVersion: 1; revision: number; stage: "G1"; connection: "not-connected" | "connecting" | "secure";
  profile: ProfileSummary | null; session: DesktopSession;
  main: { pid: number; electronVersion: string; nodeVersion: string; chromiumVersion: string; platform: string; arch: string };
  agent: AgentRuntime;
  security: { sandbox: true; contextIsolation: true; nodeIntegration: false; packagedContentOnly: true };
  capabilities: { nativeFileSelection: true; authentication: true; fileTransfer: false; tlsConnection: true };
}
export interface FileSelection {
  selectionId: string; kind: "source" | "destination"; name: string; sizeBytes: string | null; expiresAt: string;
}
export type SelectionResult = { status: "selected"; selection: FileSelection } | { status: "cancelled" }
  | { status: "error"; code: "BUSY" | "INVALID_FILE" | "LOCAL_CONFLICT" | "UNAVAILABLE"; message: string };
export type ActionResult = { status: "ok" } | { status: "error"; code: string; message: string };
export type ProfileResult = { status: "selected"; profile: ProfileSummary } | { status: "cancelled" }
  | { status: "error"; code: string; message: string };
export type SmokeBootstrap = { phase: "authenticate"; profile: ProfileSummary; username: string; password: string }
  | { phase: "verify"; agentPid: number; connectionId: string; userId: string };
export interface DesktopApi {
  getSnapshot(): Promise<RuntimeSnapshot>; rendererReady(): Promise<void>;
  importProfile(): Promise<ProfileResult>; connect(selectionId: string): Promise<ActionResult>;
  loginPassword(username: string, password: string): Promise<ActionResult>;
  logout(): Promise<ActionResult>; disconnect(): Promise<ActionResult>;
  selectSource(): Promise<SelectionResult>; selectDestination(): Promise<SelectionResult>;
  releaseSelection(selectionId: string): Promise<boolean>;
  onStatusChanged(listener: (snapshot: RuntimeSnapshot) => void): () => void;
  smoke?: { bootstrap(): Promise<SmokeBootstrap>; step(stage: "authenticated" | "finished" | "failed"): Promise<void> };
}
export interface AgentStatusMessage {
  version: 1; type: "status"; pid: number; nodeVersion: string; platform: string; arch: string;
  startedAt: string; uptimeSeconds: number; session: DesktopSession;
}
export type AgentRequest = { version: 1; type: "request"; requestId: string } & (
  | { operation: "connect"; profile: ClientProfile }
  | { operation: "login"; username: string; password: string }
  | { operation: "logout" | "disconnect" });
export type AgentReply = { version: 1; type: "reply"; requestId: string; result: ActionResult };
export type AgentCommand = AgentRequest | { version: 1; type: "probe" | "shutdown" };
export type AgentMessage = AgentStatusMessage | AgentReply;

export function isAgentStatusMessage(value: unknown): value is AgentStatusMessage {
  if (typeof value !== "object" || value === null) return false;
  const message = value as Record<string, unknown>;
  const session = message.session as Partial<DesktopSession> | null;
  return message.version === 1 && message.type === "status" && typeof message.pid === "number"
    && Number.isSafeInteger(message.pid) && message.pid > 0 && typeof message.nodeVersion === "string"
    && typeof message.platform === "string" && typeof message.arch === "string" && typeof message.startedAt === "string"
    && typeof message.uptimeSeconds === "number" && Number.isFinite(message.uptimeSeconds) && message.uptimeSeconds >= 0
    && !!session && ["disconnected", "connecting", "awaiting-auth", "authenticating", "authenticated", "logging-out"].includes(session.state ?? "")
    && Array.isArray(session.roots) && typeof session.requiresLoginAgain === "boolean" && !!session.retry;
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
const descriptions: Record<string, string> = {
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
  AUTH_FAILED: "用户名或密码不正确，请重新输入。", AUTH_INVALID: "用户名或密码不正确，请重新输入。",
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
