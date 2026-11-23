import {
  app,
  BrowserWindow,
  dialog,
  ipcMain,
  Menu,
  protocol,
  session,
  utilityProcess,
  type IpcMainInvokeEvent,
  type UtilityProcess,
} from "electron";
import { createHash, randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { lstat, mkdir, mkdtemp, open, readFile, readdir, realpath, rm } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadClientProfile, type ClientProfile } from "../../../packages/config/src/config.js";
import { terminateOwnedAgent, type TerminationResult } from "./agent-termination.js";
import { DirectorySmokeTracker } from "./directory-smoke.js";
import { UploadSmokeTracker } from "./upload-smoke.js";
import { DownloadSmokeTracker } from "./download-smoke.js";
import { resolveDownloadRetry } from "./download-retry.js";
import {previewRoot,previewDestination,renderPreview,previewKind} from './preview.js';
import {controlRequest,type FileControl} from '../../../packages/protocol/src/file-control.js';
import {DeleteJournal} from './delete-journal.js';
import type { TransferFile } from "../../../packages/protocol/src/index.js";
import { SelectionGrants, sameSelectionScope } from "./selection-grants.js";
import { KeySelectionGrants, captureKeyFile } from "./key-grants.js";
import { sameKeyScope } from "./key-controller.js";
import { readKeyEnrollment } from "../../../packages/security/src/key-material.js";
import {
  IPC,
  actionError,
  emptySession,
  isAgentStatusMessage,
  validCredentials,
  validKeyPassphrase,
  validDirectoryCommand,
  validDirectoryId,
  validTaskCommand,
  validUploadInput,
  validUploadName,
  safeCode,
  validUploadResumeInput,
  validDownloadInput,
  validDownloadCommand,
  type ActionResult,
  type AgentReply,
  type AgentRequest,
  type AgentRuntime,
  type AuthorizedUpload,
  type AuthorizedDownload,
  type AuthorizedKey,
  type KeySelectionScope,
  type KeySelectionResult,
  type DownloadCommand,
  type DirectoryCommand,
  type FileSelection,
  type ProfileResult,
  type ProfileSummary,
  type RuntimeSnapshot,
  type SelectionResult,
  type SelectionScope,
  type TaskCommand,
  type SmokeBootstrap,
  type AgentShutdownResult,
} from "./shared.js";

const APP_URL = "app://bundle/index.html";
const APP_ORIGIN = "app://bundle";
const outputDirectory = path.dirname(fileURLToPath(import.meta.url));
const rendererDirectory = path.join(outputDirectory, "renderer");
const instanceSmoke = process.env.SFT_SMOKE === "g4-instance";
const agentCrashSmoke = process.env.SFT_SMOKE === "g4-agent-crash";
const runtimeSmoke = process.env.SFT_SMOKE === "1" || instanceSmoke || agentCrashSmoke;
const loginSmoke = process.env.SFT_SMOKE === "g1";
const directorySmoke = process.env.SFT_SMOKE === "g2-directory";
const uploadSmoke = process.env.SFT_SMOKE === "g2-upload";
const downloadSmoke = process.env.SFT_SMOKE === "g2-download";
const sessionSmoke = loginSmoke || directorySmoke || uploadSmoke || downloadSmoke;
const smokeMode = runtimeSmoke || sessionSmoke;
app.setName("SFT 安全文件传输");
const instanceLock = app.requestSingleInstanceLock();
if (!instanceLock) {
  if (smokeMode) process.stdout.write('SFT_SINGLE_INSTANCE {"result":"secondary-refused"}\n');
  app.exit(0);
}
const smokeFlow = downloadSmoke ? "g2-download" : uploadSmoke ? "g2-upload" : directorySmoke ? "g2-directory" : "g1";
const directorySmokeTracker = new DirectorySmokeTracker();
const uploadSmokeTracker = new UploadSmokeTracker();
const downloadSmokeTracker = new DownloadSmokeTracker();
const MAX_SELECTIONS = 20;
const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'none'",
  "worker-src 'none'",
  "object-src 'none'",
  "frame-src 'none'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "form-action 'none'",
].join("; ");

protocol.registerSchemesAsPrivileged([
  { scheme: "app", privileges: { standard: true, secure: true, supportFetchAPI: true } },
]);

let window: BrowserWindow | null = null;
let agent: UtilityProcess | null = null;
let shuttingDown = false;
let shutdownComplete = false;
let rendererReady = false;
let smokeReported = false;
let crashedAgentPid: number | null = null;
let revision = 0;
let dialogOpen = false;
let exitCode = 0;
let restartTimer: ReturnType<typeof setTimeout> | null = null;
let startupTimer: ReturnType<typeof setTimeout> | null = null;
let smokeTimer: ReturnType<typeof setTimeout> | null = null;
const restartTimes: number[] = [];
const selections = new SelectionGrants();
const keySelections = new KeySelectionGrants();
const uploadAdmissions = new Set<string>();
const downloadAdmissions = new Set<string>();
let quitPromptOpen = false;
let currentSession = emptySession();
let profileGrant: { profile: ClientProfile; summary: ProfileSummary } | null = null;
const pendingRequests = new Map<string, { timer: ReturnType<typeof setTimeout>|undefined; resolve: (result: ActionResult) => void }>();
const terminations = new Map<UtilityProcess, Promise<TerminationResult>>();
const shutdownResults = new Map<UtilityProcess, AgentShutdownResult>();
let smokeCredentialsIssued = false;
let smokeVerifiedReload = false;
let smokeExpected: Extract<SmokeBootstrap, { phase: "verify" }> | null = null;
let smokeResumeNegotiated = false;
let smokeFixtureDirectory: string | null = null;
let smokeDownloadPath: string | null = null;
let smokeDownloadVerification: Promise<void> | null = null;
let taskIndexRoot: string | null = null;
let previewDir:string|null=null;
let journal:DeleteJournal;
const deletingLocally=new Set<string>();
type View={token:string;scope:SelectionScope;file:TransferFile;abort:AbortController;folder?:string;loading:boolean;ready:boolean;work?:Promise<unknown>};
let viewer:View|null=null;
let closingView:Promise<void>|null=null;
function authorizedView(v:View){return viewer===v&&currentSession.revokedView!==v.token&&!v.abort.signal.aborted&&sameSelectionScope(v.scope,selectionScope())&&visibleDownload(v.file.fileId)?.version===v.file.version;}
function dismissView(token?:string):Promise<void>{const v=viewer;if(!v||token&&v.token!==token)return closingView??Promise.resolve();viewer=null;v.abort.abort();
  const child=agent;const work=(async()=>{const stop=await requestAgent({operation:'close-preview',token:v.token});await v.work?.catch(()=>undefined);
    // An uncertain preview cleanup blocks only the viewer. Never kill a healthy shared Agent
    // to release this slot. Normal shutdown / an independently detected exit proves ownership ended.
    if(stop.status!=='ok'&&child&&child===agent){await new Promise<void>(resolve=>child.once('exit',()=>resolve()));}
    if(v.folder)await rm(v.folder,{recursive:true,force:true});})();
  closingView=work.catch(()=>{process.stderr.write('SFT_PREVIEW_CLEANUP_PENDING\n');}).finally(()=>{closingView=null;});return closingView;}
let directoryRequestPending = false;
let agentRuntime: AgentRuntime = {
  state: "starting",
  pid: null,
  nodeVersion: null,
  platform: null,
  arch: null,
  startedAt: null,
  uptimeSeconds: 0,
  restartCount: 0,
};

function snapshot(): RuntimeSnapshot {
  return {
    schemaVersion: 1,
    revision,
    stage: "G2",
    connection: currentSession.state === "disconnected" ? "not-connected" : currentSession.state === "connecting" ? "connecting" : "secure",
    profile: profileGrant ? { ...profileGrant.summary } : null,
    session: structuredClone(currentSession),
    keySelection: keySelections.summary(keySelectionScope()),
    main: {
      pid: process.pid,
      electronVersion: process.versions.electron ?? "unknown",
      nodeVersion: process.versions.node,
      chromiumVersion: process.versions.chrome ?? "unknown",
      platform: process.platform,
      arch: process.arch,
    },
    agent: { ...agentRuntime },
    security: {
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      packagedContentOnly: true,
    },
    capabilities: {
      nativeFileSelection: true,
      authentication: true,
      directoryBrowsing: true,
      upload: currentSession.uploadAvailable,
      download: currentSession.downloadAvailable,
      fileTransfer: currentSession.uploadAvailable && currentSession.downloadAvailable,
      tlsConnection: true,
    },
  };
}

function publishStatus(): void {
  revision += 1;
  if (window && !window.isDestroyed() && rendererReady) {
    window.webContents.send(IPC.statusChanged, snapshot());
  }
  finishSmokeIfReady();
}

function finishSmokeIfReady(): void {
  if (!runtimeSmoke || smokeReported || !rendererReady || agentRuntime.state !== "ready") return;
  if (agentCrashSmoke) {
    if (crashedAgentPid === null) {
      if (!agent?.pid || agent.pid !== agentRuntime.pid) return;
      crashedAgentPid = agent.pid;
      process.stdout.write(`SFT_AGENT_CRASH ${JSON.stringify({ originalAgentPid: crashedAgentPid })}\n`);
      process.kill(crashedAgentPid, "SIGKILL"); return;
    }
    if (agentRuntime.pid === crashedAgentPid || agentRuntime.restartCount < 1) return;
  }
  smokeReported = true;
  if (smokeTimer) clearTimeout(smokeTimer);
  process.stdout.write(`SFT_SMOKE ${JSON.stringify({
    result: instanceSmoke ? "single-instance-primary-ready" : agentCrashSmoke ? "g4-agent-restarted" : "g0-runtime-ready",
    rendererReady: true,
    connection: "not-connected",
    transfersStarted: 0,
    runtime: snapshot(),
  })}\n`);
  if (!instanceSmoke) app.quit();
}

function failSmoke(code: string, detail?: ReturnType<UploadSmokeTracker["diagnostics"]> | ReturnType<DownloadSmokeTracker["diagnostics"]>): void {
  if (!smokeMode || smokeReported) return;
  smokeReported = true;
  exitCode = 1;
  process.stdout.write(`SFT_SMOKE ${JSON.stringify({ result: "failed", code, ...(detail ? { detail } : {}) })}\n`);
  app.quit();
}

function isTrustedSender(event: IpcMainInvokeEvent): boolean {
  const frame = event.senderFrame;
  return Boolean(
    window &&
      !window.isDestroyed() &&
      event.sender === window.webContents &&
      frame &&
      frame === event.sender.mainFrame &&
      frame.origin === APP_ORIGIN &&
      frame.url === APP_URL,
  );
}

function validateInvocation(event: IpcMainInvokeEvent, args: unknown[], count = 0): void {
  if (!isTrustedSender(event) || args.length !== count || shuttingDown) {
    throw new Error("Request unavailable.");
  }
}

function pruneSelections(): void {
  selections.prune();
}
function selectionScope(): SelectionScope | null {
  return profileGrant && currentSession.state === "authenticated" && currentSession.user && currentSession.connectionId && agentRuntime.pid
    ? { profileId: profileGrant.profile.id, connectionId: currentSession.connectionId, userId: currentSession.user.userId, agentPid: agentRuntime.pid } : null;
}
function keySelectionScope(): KeySelectionScope | null {
  return profileGrant && currentSession.state === "awaiting-auth" && currentSession.connectionId && currentSession.keyAuthentication.available
    && agentRuntime.state === "ready" && agentRuntime.pid
    ? { profileId: profileGrant.profile.id, connectionId: currentSession.connectionId, agentPid: agentRuntime.pid } : null;
}
async function chooseKey(): Promise<KeySelectionResult> {
  const scope = keySelectionScope();
  if (!window || window.isDestroyed() || shuttingDown || !scope) return actionError("KEY_AUTH_DISABLED");
  if (dialogOpen || pendingRequests.size > 0) return actionError("BUSY");
  dialogOpen = true; keySelections.clear();
  try {
    if (currentSession.keyAuthentication.state !== "locked") {
      const result = await requestAgent({ operation: "lock-key" }); if (result.status === "error") return result;
    }
    if (!window || window.isDestroyed() || shuttingDown || !sameKeyScope(scope, keySelectionScope())) return { status: "cancelled" };
    const receipt = await dialog.showOpenDialog(window, { title: "选择维护者交付的公钥登记回执", buttonLabel: "选择回执",
      filters: [{ name: "登记回执", extensions: ["json"] }], properties: ["openFile", "dontAddToRecent"] });
    if (receipt.canceled || !receipt.filePaths[0] || shuttingDown || !sameKeyScope(scope, keySelectionScope())) return { status: "cancelled" };
    const enrollment = await readKeyEnrollment(await captureKeyFile(receipt.filePaths[0], false));
    if (!window || window.isDestroyed() || shuttingDown || !sameKeyScope(scope, keySelectionScope())) return actionError("SELECTION_SCOPE");
    const key = await dialog.showOpenDialog(window, { title: "选择本机加密 Ed25519 私钥 · 权限须为 0600", buttonLabel: "选择加密私钥",
      filters: [{ name: "加密 PKCS#8 私钥", extensions: ["pem", "key"] }], properties: ["openFile", "dontAddToRecent"] });
    if (key.canceled || !key.filePaths[0] || shuttingDown || !sameKeyScope(scope, keySelectionScope())) return { status: "cancelled" };
    const selection = await captureKeyFile(key.filePaths[0], true);
    if (!sameKeyScope(scope, keySelectionScope())) return actionError("SELECTION_SCOPE");
    return { status: "selected", selection: keySelections.add({ selection, enrollment, scope,
      privateKeyName: path.basename(key.filePaths[0]), receiptName: path.basename(receipt.filePaths[0]) }) };
  } catch (error) { return actionError(error); }
  finally { dialogOpen = false; publishStatus(); }
}
async function grantSelectedPath(kind: FileSelection["kind"], selectedPath: string, scope: SelectionScope | null, file?: TransferFile, uploadOperationId?: string): Promise<SelectionResult> {
  if (kind === "destination") {
    if (!file || !scope) return { status: "error", code: "UNAVAILABLE", message: "请先选择当前可读取的文件。" };
    try { await lstat(selectedPath); return { status: "error", code: "LOCAL_CONFLICT", message: "该位置已有同名文件，请另选名称或位置。" }; }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
  }
  const checkedPath = kind === "source" ? selectedPath : path.dirname(selectedPath);
  const info = await lstat(checkedPath, { bigint: true });
  if (info.isSymbolicLink() || (kind === "source" ? !info.isFile() : !info.isDirectory())) {
    return { status: "error", code: "INVALID_FILE", message: "请选择普通文件，或位于本地普通目录中的保存位置。" };
  }
  const canonical = await realpath(checkedPath);
  if (!sameSelectionScope(scope, selectionScope())) return { status: "error", code: "UNAVAILABLE", message: "账号或连接已变化，请重新选择文件。" };
  const selection = selections.add({ kind, name: path.basename(selectedPath), sizeBytes: kind === "source" ? info.size.toString() : null,
    selectedPath: kind === "source" ? canonical : path.join(canonical, path.basename(selectedPath)),
    identity: { dev: info.dev.toString(), ino: info.ino.toString() }, scope, ...(file ? { file } : {}),
    ...(uploadOperationId ? { uploadOperationId } : {}) });
  return { status: "selected", selection };
}

function visibleDownload(fileId: string): TransferFile | null {
  const entry = currentSession.directory.entries.find(entry => entry.kind === "file" && entry.file.fileId === fileId);
  return currentSession.state === "authenticated" && currentSession.directory.state === "ready"
    && entry?.kind === "file" && entry.actions.includes("READ") ? structuredClone(entry.file) : null;
}
async function chooseFile(kind: FileSelection["kind"], file?: TransferFile, uploadOperationId?: string): Promise<SelectionResult> {
  if (!window || window.isDestroyed() || shuttingDown) {
    return { status: "error", code: "UNAVAILABLE", message: "窗口暂不可用，请重新打开应用。" };
  }
  pruneSelections();
  if (dialogOpen || selections.size >= MAX_SELECTIONS) {
    return { status: "error", code: "BUSY", message: "请先完成当前选择，或清除已有选择后再试。" };
  }
  dialogOpen = true;
  const scope = selectionScope();
  if (kind === "destination" && (!scope || !file)) { dialogOpen = false; return { status: "error", code: "UNAVAILABLE", message: "请先登录并选择可读取的文件。" }; }
  try {
    let selectedPath: string;
    if (kind === "source") {
      const result = await dialog.showOpenDialog(window, {
        title: uploadOperationId ? "重新选择原上传文件 · 将核验完整内容" : "选择本地上传文件",
        buttonLabel: "选择文件",
        properties: ["openFile", "dontAddToRecent"],
      });
      if (result.canceled || !result.filePaths[0]) return { status: "cancelled" };
      selectedPath = result.filePaths[0];
    } else {
      const result = await dialog.showSaveDialog(window, {
        title: "选择保存位置 · 此步骤不会创建文件",
        buttonLabel: "选择位置",
        defaultPath: file!.name,
        properties: ["dontAddToRecent"],
      });
      if (result.canceled || !result.filePath) return { status: "cancelled" };
      selectedPath = result.filePath;
      try {
        await lstat(selectedPath);
        return {
          status: "error",
          code: "LOCAL_CONFLICT",
          message: "该位置已有同名文件，请另选名称或位置。现有文件未被修改。",
        };
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
    }
    if (shuttingDown || !window || window.isDestroyed()) return { status: "cancelled" };
    return await grantSelectedPath(kind, selectedPath, scope, file, uploadOperationId);
  } catch {
    return {
      status: "error",
      code: "UNAVAILABLE",
      message: "无法读取所选文件的信息，请检查访问权限后重新选择。",
    };
  } finally {
    dialogOpen = false;
  }
}

function canReplaceProfile(): boolean {
  return currentSession.state === "disconnected" && currentSession.retry.state !== "scheduled"
    && currentSession.retry.state !== "connecting" && pendingRequests.size === 0;
}

async function acceptProfile(filename: string): Promise<ProfileSummary> {
  const profile = await loadClientProfile(filename);
  if (!canReplaceProfile()) throw Object.assign(new Error("Active connection"), { code: "BAD_STATE" });
  const summary: ProfileSummary = { selectionId: randomUUID(), displayName: profile.displayName, host: profile.host, port: profile.port };
  profileGrant = { profile, summary };
  selections.clear(); keySelections.clear();
  publishStatus();
  return { ...summary };
}

async function importProfile(): Promise<ProfileResult> {
  if (!window || window.isDestroyed() || shuttingDown) return actionError("UNAVAILABLE");
  if (dialogOpen) return actionError("BUSY");
  if (!canReplaceProfile()) return actionError("BAD_STATE");
  dialogOpen = true;
  try {
    const selected = await dialog.showOpenDialog(window, {
      title: "导入服务器连接配置", buttonLabel: "导入配置", filters: [{ name: "连接配置", extensions: ["json"] }],
      properties: ["openFile", "dontAddToRecent"],
    });
    if (selected.canceled || !selected.filePaths[0] || shuttingDown) return { status: "cancelled" };
    return { status: "selected", profile: await acceptProfile(selected.filePaths[0]) };
  } catch (error) { return actionError(error); }
  finally { dialogOpen = false; }
}

type Operation = { operation: "connect"; profile: ClientProfile } | { operation: "login"; username: string; password: string }
  | {operation:'preview';download:AuthorizedDownload} | {operation:'close-preview';token:string}
  | {operation:'file-control';command:FileControl}
  | { operation: "unlock-key"; key: AuthorizedKey; passphrase: Uint8Array }
  | { operation: "login-key" | "lock-key" }
  | { operation: "logout" | "disconnect" } | { operation: "directory"; command: DirectoryCommand }
  | { operation: "upload"; upload: AuthorizedUpload } | { operation: "task"; command: TaskCommand }
  | { operation: "resume-upload"; upload: AuthorizedUpload }
  | { operation: "download"; download: AuthorizedDownload } | { operation: "download-task"; command: DownloadCommand };

function requestAgent(operation: Operation): Promise<ActionResult> {
  const child = agent;
  if (!child || agentRuntime.state !== "ready" || shuttingDown) return Promise.resolve(actionError("AGENT_UNAVAILABLE"));
  if (pendingRequests.size >= (operation.operation==='close-preview'?5:4)) return Promise.resolve(actionError("BUSY"));
  const requestId = randomUUID();
  const command: AgentRequest = { version: 1, type: "request", requestId, ...operation };
  return new Promise<ActionResult>(resolve => {
    // Close invalidated the token synchronously. Its sole reserved slot may await both
    // cancellation and unwatch; neither latency is evidence of process failure.
    const timer = operation.operation==='close-preview'?undefined:setTimeout(() => {
      pendingRequests.delete(requestId);
      resolve(actionError("OPERATION_TIMEOUT"));
      if (operation.operation==='preview'){void dismissView(operation.download.operationId);}
      else if (agent === child) {
        currentSession = emptySession("OPERATION_TIMEOUT"); agentRuntime = { ...agentRuntime, state: "restarting" }; publishStatus();
        void terminateAgent(child, "REQUEST_TIMEOUT");
      }
    }, operation.operation==='preview'?600_000:["login", "unlock-key", "login-key"].includes(operation.operation) ? 35_000 : operation.operation === "connect" ? 25_000 : 12_000);
    pendingRequests.set(requestId, { timer, resolve });
    try { child.postMessage(command); }
    catch {
      clearTimeout(timer); pendingRequests.delete(requestId); resolve(actionError("AGENT_UNAVAILABLE"));
    } finally {
      if (command.operation === "login") command.password = ""; if (operation.operation === "login") operation.password = "";
      if (command.operation === "unlock-key") command.passphrase.fill(0); if (operation.operation === "unlock-key") operation.passphrase.fill(0);
    }
  });
}

function rejectPending(code: string): void {
  for (const request of pendingRequests.values()) { clearTimeout(request.timer); request.resolve(actionError(code)); }
  pendingRequests.clear();
}

function terminateAgent(child: UtilityProcess, reason: string, graceful = false): Promise<TerminationResult> {
  const existing = terminations.get(child);
  if (existing) return existing;
  const result = terminateOwnedAgent({
    pid: () => child.pid,
    isCurrent: () => agent === child,
    requestStop: () => { if (graceful) child.postMessage({ version: 1, type: "shutdown" }); else child.kill(); },
    onExit: listener => { child.once("exit", listener); return () => child.removeListener("exit", listener); },
  }, {
    forceKill: pid => { process.kill(pid, "SIGKILL"); },
    graceMs: graceful ? 9_250 : 1_000,
    confirmMs: graceful ? 750 : 2_000,
  }).then(outcome => {
    terminations.delete(child);
    if (!outcome.exited) {
      exitCode = 1;
      process.stderr.write(`SFT_AGENT_TERMINATION ${JSON.stringify({ code: "AGENT_EXIT_UNCONFIRMED", reason })}\n`);
      if (agent === child && !shuttingDown) { agentRuntime = { ...agentRuntime, state: "failed" }; publishStatus(); failSmoke("AGENT_EXIT_UNCONFIRMED"); }
    }
    return outcome;
  });
  terminations.set(child, result);
  return result;
}

/** Explicit smoke mode only: read a bounded private fixture, never an arbitrary renderer path. */
async function smokeBootstrap(): Promise<SmokeBootstrap> {
  if (smokeExpected) {
    if (smokeVerifiedReload || currentSession.state !== "authenticated" || agentRuntime.pid !== smokeExpected.agentPid
      || currentSession.connectionId !== smokeExpected.connectionId || currentSession.user?.userId !== smokeExpected.userId) throw new Error("Smoke reload mismatch");
    if (directorySmoke) directorySmokeTracker.markReload(currentSession);
    if (uploadSmoke) uploadSmokeTracker.markReload(currentSession);
    if (downloadSmoke) downloadSmokeTracker.markReload(currentSession);
    smokeVerifiedReload = true;
    return { ...smokeExpected };
  }
  if (smokeCredentialsIssued || agentRuntime.state !== "ready") throw new Error("Smoke unavailable");
  smokeCredentialsIssued = true;
  const profileFile = process.env.SFT_SMOKE_PROFILE;
  const accountsFile = process.env.SFT_SMOKE_ACCOUNTS;
  if (!profileFile || !accountsFile || !path.isAbsolute(profileFile) || !path.isAbsolute(accountsFile)) throw new Error("Smoke fixtures missing");
  const profile = await acceptProfile(profileFile);
  const file = await open(accountsFile, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  let bytes: Buffer | undefined;
  try {
    const before = await file.stat();
    if (!before.isFile() || (before.mode & 0o077) !== 0 || before.size < 1 || before.size > 16_384) throw new Error("Smoke fixture unsafe");
    bytes = Buffer.alloc(before.size + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const result = await file.read(bytes, offset, bytes.length - offset, offset);
      if (result.bytesRead === 0) break;
      offset += result.bytesRead;
    }
    const after = await file.stat();
    if (offset !== before.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs) throw new Error("Smoke fixture changed");
    const value = JSON.parse(bytes.subarray(0, offset).toString("utf8")) as { schemaVersion?: unknown; accounts?: unknown };
    if (value.schemaVersion !== 1 || !Array.isArray(value.accounts)) throw new Error("Smoke fixture invalid");
    const first = value.accounts[0] as { username?: unknown; password?: unknown } | undefined;
    if (!first || typeof first.password !== "string" || !validCredentials(first.username, first.password)) throw new Error("Smoke account invalid");
    return { phase: "authenticate", flow: smokeFlow, profile, username: first.username, password: first.password };
  } finally { bytes?.fill(0); await file.close(); }
}

/** Explicit upload smoke only; creates its own synthetic file and never accepts a renderer path. */
async function prepareSmokeSource(): Promise<FileSelection> {
  const scope = selectionScope();
  if (!uploadSmoke || !scope || smokeFixtureDirectory) throw new Error("Upload smoke fixture unavailable");
  const expectedRoot = path.resolve(outputDirectory, "../../.runtime/local");
  const root = await realpath(expectedRoot), info = await lstat(root);
  if (root !== expectedRoot || !info.isDirectory() || (info.mode & 0o077) !== 0) throw new Error("Unsafe smoke fixture directory");
  smokeFixtureDirectory = await mkdtemp(path.join(root, "upload-smoke-"));
  const filename = path.join(smokeFixtureDirectory, `00-上传验收-${randomUUID()}.bin`);
  const file = await open(filename, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  const bytes = Buffer.alloc(8 * 1024 * 1024, 0x5a);
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  try { await file.writeFile(bytes); await file.sync(); }
  finally { bytes.fill(0); await file.close(); }
  const selected = await grantSelectedPath("source", filename, scope);
  if (selected.status !== "selected") throw new Error("Smoke selection failed");
  uploadSmokeTracker.prepare(selected.selection, sha256, currentSession);
  return selected.selection;
}

async function prepareSmokeDestination(): Promise<{ selection: FileSelection; fileId: string }> {
  const scope = selectionScope();
  if (!downloadSmoke || !scope || smokeFixtureDirectory) throw new Error("Download smoke unavailable");
  const digest = createHash("sha256").update(Buffer.alloc(8 * 1024 * 1024, 0x5a)).digest("hex");
  const entry = currentSession.directory.entries.find(entry => entry.kind === "file" && entry.actions.includes("READ")
    && /^00-上传验收-[0-9a-f-]+\.bin$/.test(entry.file.name) && entry.file.size === "8388608" && entry.file.sha256 === digest);
  if (currentSession.directory.state !== "ready" || entry?.kind !== "file") throw new Error("Controlled remote fixture missing");
  const expectedRoot = path.resolve(outputDirectory, "../../.runtime/local");
  const root = await realpath(expectedRoot), info = await lstat(root);
  if (root !== expectedRoot || !info.isDirectory() || (info.mode & 0o077) !== 0) throw new Error("Unsafe smoke directory");
  smokeFixtureDirectory = await mkdtemp(path.join(root, "download-smoke-"));
  smokeDownloadPath = path.join(smokeFixtureDirectory, entry.file.name);
  const selected = await grantSelectedPath("destination", smokeDownloadPath, scope, entry.file);
  if (selected.status !== "selected") throw new Error("Smoke destination selection failed");
  downloadSmokeTracker.prepare(selected.selection, entry.file, currentSession);
  return { selection: selected.selection, fileId: entry.file.fileId };
}
async function verifySmokeDownload(): Promise<void> {
  if (!smokeDownloadPath) throw new Error("Missing smoke destination");
  const file = await open(smokeDownloadPath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = await file.stat({ bigint: true });
    if (!before.isFile() || before.size !== 8388608n) throw new Error("Unexpected smoke result");
    const hash = createHash("sha256"); let offset = 0;
    const block = Buffer.alloc(256 * 1024);
    while (offset < Number(before.size)) {
      const { bytesRead } = await file.read(block, 0, Math.min(block.length, Number(before.size) - offset), offset);
      if (!bytesRead) throw new Error("Short smoke result"); hash.update(block.subarray(0, bytesRead)); offset += bytesRead;
    }
    const after = await file.stat({ bigint: true }), named = await lstat(smokeDownloadPath, { bigint: true });
    if (before.size !== after.size || before.mtimeNs !== after.mtimeNs || before.ctimeNs !== after.ctimeNs
      || named.dev !== before.dev || named.ino !== before.ino) throw new Error("Changed smoke result");
    downloadSmokeTracker.markLocalVerified(offset, hash.digest("hex"));
  } finally { await file.close(); }
}

/** Keep the temporary input string out of the asynchronous request's frame. */
function takeKeyPassphrase(args: unknown[]): Uint8Array | null {
  const value = args[1]; args[1] = "";
  return validKeyPassphrase(value) ? new TextEncoder().encode(value) : null;
}
function registerIpc(): void {
  ipcMain.handle(IPC.snapshot, (event, ...args: unknown[]) => {
    validateInvocation(event, args);
    return snapshot();
  });
  ipcMain.handle(IPC.rendererReady, (event, ...args: unknown[]) => {
    validateInvocation(event, args);
    rendererReady = true;
    publishStatus();
  });
  ipcMain.handle(IPC.importProfile, (event, ...args: unknown[]) => {
    validateInvocation(event, args); return importProfile();
  });
  ipcMain.handle(IPC.connect, (event, ...args: unknown[]) => {
    validateInvocation(event, args, 1);
    if (dialogOpen) return actionError("BUSY");
    if (typeof args[0] !== "string" || !profileGrant || args[0] !== profileGrant.summary.selectionId) return actionError("PROFILE_REQUIRED");
    if (currentSession.state !== "disconnected" || pendingRequests.size > 0) return actionError("BAD_STATE");
    return requestAgent({ operation: "connect", profile: profileGrant.profile });
  });
  ipcMain.handle(IPC.loginPassword, (event, ...args: unknown[]) => {
    validateInvocation(event, args, 2);
    const username = args[0];
    const password = args[1];
    args[1] = "";
    if (typeof password !== "string" || !validCredentials(username, password)) return actionError("INVALID_INPUT");
    if (dialogOpen || currentSession.state !== "awaiting-auth" || pendingRequests.size > 0) return actionError("BAD_STATE");
    keySelections.clear(); publishStatus();
    const result = requestAgent({ operation: "login", username, password });
    return result;
  });
  ipcMain.handle(IPC.selectKey, (event, ...args: unknown[]) => { validateInvocation(event, args); return chooseKey(); });
  ipcMain.handle(IPC.unlockKey, async (event, ...args: unknown[]) => {
    validateInvocation(event, args, 2); const selectionId = args[0], passphrase = takeKeyPassphrase(args);
    try {
      const scope = keySelectionScope();
      if (dialogOpen || !scope || pendingRequests.size > 0) return actionError("BAD_STATE");
      if (!validDirectoryId(selectionId) || !passphrase) return actionError("KEY_BAD_INPUT");
      const key = keySelections.consume(selectionId, scope); publishStatus();
      return await requestAgent({ operation: "unlock-key", key, passphrase });
    } catch (error) { return actionError(error); }
    finally { passphrase?.fill(0); }
  });
  for (const operation of ["login-key", "lock-key"] as const) {
    ipcMain.handle(operation === "login-key" ? IPC.loginKey : IPC.lockKey, (event, ...args: unknown[]) => {
      validateInvocation(event, args);
      if (dialogOpen || !keySelectionScope() || pendingRequests.size > 0) return actionError("BAD_STATE");
      keySelections.clear(); publishStatus(); return requestAgent({ operation });
    });
  }
  for (const operation of ["logout", "disconnect"] as const) {
    ipcMain.handle(IPC[operation], (event, ...args: unknown[]) => {
      validateInvocation(event, args);
      if (uploadSmoke && operation === "logout") {
        try { uploadSmokeTracker.markLogoutRequested(currentSession); }
        catch { failSmoke("SMOKE_UPLOAD_LOGOUT_FAILED", uploadSmokeTracker.diagnostics(currentSession)); return actionError("UNAVAILABLE"); }
      }
      if (downloadSmoke && operation === "logout") {
        try { downloadSmokeTracker.markLogoutRequested(currentSession); }
        catch { failSmoke("SMOKE_DOWNLOAD_LOGOUT_FAILED", downloadSmokeTracker.diagnostics(currentSession)); return actionError("UNAVAILABLE"); }
      }
      selections.clear(); keySelections.clear(); publishStatus(); return requestAgent({ operation });
    });
  }
  ipcMain.handle(IPC.startUpload, async (event, ...args: unknown[]) => {
    validateInvocation(event, args, 1);
    const input = args[0], scope = selectionScope();
    if (!validUploadInput(input)) return actionError("INVALID_UPLOAD");
    if (!scope) return actionError("AUTH_REQUIRED");
    if (!currentSession.uploadAvailable) return actionError("UPLOAD_UNAVAILABLE");
    if (dialogOpen || pendingRequests.size >= 4) return actionError("BUSY");
    if (currentSession.directory.state !== "ready" || currentSession.directory.dirId !== input.dirId
      || !currentSession.directory.actions.includes("WRITE")) return actionError("INVALID_UPLOAD");
    try {
      const grant = selections.consumeSource(input.selectionId, scope);
      const name = grant.selection.name.normalize('NFC');
      if (!validUploadName(name)) return actionError('INVALID_UPLOAD');
      const bytes = BigInt(grant.selection.sizeBytes ?? "-1");
      if (bytes < 0n || bytes > 2147483648n) return actionError("FILE_TOO_LARGE");
      const operationId = randomUUID(); uploadAdmissions.add(operationId);
      const admittedAt = performance.now();
      const result = await requestAgent({ operation: "upload", upload: { operationId, dirId: input.dirId, name,
        path: grant.selectedPath, identity: grant.identity, size: Number(bytes), scope } });
      if (result.status === "error") { uploadAdmissions.delete(operationId); return result; }
      if (uploadSmoke) uploadSmokeTracker.admitted({ ...input, name }, operationId, performance.now() - admittedAt, currentSession);
      return { status: "accepted", operationId };
    } catch (error) { return actionError(error); }
  });
  ipcMain.handle(IPC.closeView,async(event,...args:unknown[])=>{validateInvocation(event,args,1);if(validDirectoryId(args[0]))await dismissView(args[0]);});
  ipcMain.handle(IPC.pendingDelete,async(event,...args:unknown[])=>{validateInvocation(event,args,1);const key=currentSession.filePrincipal,id=args[0];if(!selectionScope()||!key||key==='null'||(id!==null&&!validDirectoryId(id)))return [];const ops=id===null?await journal.list(key):[await journal.get(key,id)].filter(Boolean);return currentSession.filePrincipal===key?ops:[];});
  ipcMain.handle(IPC.fileControl,async(event,...args:unknown[])=>{validateInvocation(event,args,1);const op=args[0],scope=selectionScope();
    if(!controlRequest(op)||!['permissions','delete','delete_status'].includes(op.action)||!currentSession.fileControls||!scope)return actionError('ACCESS_DENIED');
    if(op.action!=='delete_status'&&(visibleDownload(op.fileId)?.version!==op.version||!currentSession.directory.actions.includes('WRITE')))return actionError('ACCESS_DENIED');
    const key=currentSession.filePrincipal;if(!key||key==='null')return actionError('AUTH_REQUIRED');
    const slot=key+':'+op.fileId;if(op.action==='delete'&&deletingLocally.has(slot))return actionError('BUSY');if(op.action==='delete')deletingLocally.add(slot);let repeat=false;
    try{if(op.action==='delete'){repeat=!!await journal.get(key,op.fileId);await journal.put(key,op);}if(!sameSelectionScope(scope,selectionScope()))return actionError('CONNECTION_CLOSED');
      const r=await requestAgent({operation:'file-control',command:op});
      if((op.action==='delete'&&(r.status==='ok'||(!repeat&&['FILE_IN_USE','ACCESS_DENIED','RESOURCE_NOT_FOUND','OPERATION_CONFLICT'].includes(r.code))))||(op.action==='delete_status'&&r.status==='ok'))await journal.clear(key,op.fileId,op.operationId);
      return sameSelectionScope(scope,selectionScope())?r:actionError('CONNECTION_CLOSED');}catch{return actionError('DELETE_RECEIPT_UNAVAILABLE');}finally{if(op.action==='delete')deletingLocally.delete(slot);}});
  ipcMain.handle(IPC.fileView,async(event,...args:unknown[])=>{validateInvocation(event,args,4);const [id,version,token,page]=args;
    if(closingView)return actionError('BUSY');if(!validDirectoryId(id)||typeof version!=='string'||!validDirectoryId(token)||typeof page!=='number'||!Number.isInteger(page)||page<1||page>2000||!currentSession.fileControls||!previewDir)return actionError('PREVIEW_UNAVAILABLE');
    const file=visibleDownload(id),scope=selectionScope();if(!scope||!file||file.version!==version||!previewKind(file.name,file.size))return actionError('PREVIEW_UNAVAILABLE');
    if(viewer && (viewer.token!==token||viewer.file.fileId!==id||viewer.loading||!authorizedView(viewer)))return actionError('BUSY');
    const v:View=viewer??{token,scope,file,abort:new AbortController(),loading:false,ready:false};viewer=v;v.loading=true;
    const root=previewDir;const work=(async()=>{if(!v.ready){const dest=await previewDestination(root);v.folder=dest.folder;
      if(!authorizedView(v))throw Object.assign(new Error(),{code:'SELECTION_SCOPE'});const r=await requestAgent({operation:'preview',download:{operationId:token,scope,file,selection:dest.selection}});if(r.status!=='ok')throw Object.assign(new Error(),{code:r.code});if(!authorizedView(v))throw Object.assign(new Error(),{code:'SELECTION_SCOPE'});v.ready=true;}
      const out=await renderPreview(path.join(v.folder!,'content'),file,page,v.abort.signal);if(!authorizedView(v))throw new Error();return out;})();v.work=work;
    try{return await work;}catch(e){await dismissView(token);return actionError(safeCode(e,'PREVIEW_UNAVAILABLE'));}finally{v.loading=false;}
  });
  ipcMain.handle(IPC.taskCommand, (event, ...args: unknown[]) => {
    validateInvocation(event, args, 1); const command = args[0];
    if (!validTaskCommand(command)) return actionError("INVALID_INPUT");
    if (!selectionScope()) return actionError("AUTH_REQUIRED");
    if (!currentSession.uploads.some(task => task.operationId === command.operationId)) return actionError("TASK_NOT_FOUND");
    return requestAgent({ operation: "task", command });
  });
  ipcMain.handle(IPC.selectUploadResume, async (event, ...args: unknown[]) => {
    validateInvocation(event, args, 1); const operationId = args[0];
    if (!validDirectoryId(operationId)) return actionError("INVALID_INPUT");
    if (!selectionScope()) return actionError("AUTH_REQUIRED");
    if (!currentSession.resumeEnabled || !currentSession.uploads.some(task => task.operationId === operationId && task.canResume)) return actionError("BAD_STATE");
    return chooseFile("source", undefined, operationId);
  });
  ipcMain.handle(IPC.resumeUpload, async (event, ...args: unknown[]) => {
    validateInvocation(event, args, 1); const input = args[0], scope = selectionScope();
    if (!validUploadResumeInput(input)) return actionError("INVALID_UPLOAD");
    if (!scope) return actionError("AUTH_REQUIRED");
    if (dialogOpen || pendingRequests.size >= 4) return actionError("BUSY");
    const task = currentSession.uploads.find(task => task.operationId === input.operationId);
    if (!currentSession.resumeEnabled || !task?.canResume) return actionError("BAD_STATE");
    try {
      const grant = selections.consumeSource(input.selectionId, scope, input.operationId), bytes = BigInt(grant.selection.sizeBytes ?? "-1");
      if (bytes < 0n || bytes > 2147483648n || String(bytes) !== task.sizeBytes) return actionError("SOURCE_CHANGED");
      return await requestAgent({ operation: "resume-upload", upload: { operationId: input.operationId, dirId: task.dirId, name: task.name,
        path: grant.selectedPath, identity: grant.identity, size: Number(bytes), scope } });
    } catch (error) { return actionError(error); }
  });
  ipcMain.handle(IPC.startDownload, async (event, ...args: unknown[]) => {
    validateInvocation(event, args, 1);
    const input = args[0], scope = selectionScope();
    if (!validDownloadInput(input)) return actionError("INVALID_DOWNLOAD");
    if (!scope) return actionError("AUTH_REQUIRED");
    if (!currentSession.downloadAvailable) return actionError("DOWNLOAD_UNAVAILABLE");
    if (dialogOpen || pendingRequests.size >= 4) return actionError("BUSY");
    const file = visibleDownload(input.fileId);
    if (!file) return actionError("INVALID_DOWNLOAD");
    try {
      const grant = selections.consumeDestination(input.selectionId, input.fileId, scope);
      if (JSON.stringify(grant.file) !== JSON.stringify(file)) return actionError("INVALID_DOWNLOAD");
      const operationId = randomUUID(); downloadAdmissions.add(operationId); const admittedAt = performance.now();
      const result = await requestAgent({ operation: "download", download: { operationId, file: grant.file, scope,
        selection: { destinationPath: grant.selectedPath, parentIdentity: grant.identity } } });
      if (result.status === "error") { downloadAdmissions.delete(operationId); return result; }
      if (downloadSmoke) downloadSmokeTracker.admitted(input, operationId, performance.now() - admittedAt, currentSession);
      return { status: "accepted", operationId };
    } catch (error) { return actionError(error); }
  });
  ipcMain.handle(IPC.downloadCommand, (event, ...args: unknown[]) => {
    validateInvocation(event, args, 1); const command = args[0];
    if (!validDownloadCommand(command)) return actionError("INVALID_INPUT");
    if (!selectionScope()) return actionError("AUTH_REQUIRED");
    if (!currentSession.downloads.some(task => task.operationId === command.operationId)) return actionError("TASK_NOT_FOUND");
    return requestAgent({ operation: "download-task", command });
  });
  ipcMain.handle(IPC.directory, async (event, ...args: unknown[]) => {
    validateInvocation(event, args, 1);
    const command = args[0];
    if (!validDirectoryCommand(command)) return actionError("INVALID_DIRECTORY");
    if (currentSession.state !== "authenticated") return actionError("AUTH_REQUIRED");
    if (directoryRequestPending) return actionError("BUSY");
    directoryRequestPending = true;
    const before = directorySmoke ? structuredClone(currentSession) : null;
    try {
      const result = await requestAgent({ operation: "directory", command });
      if (directorySmoke && result.status === "ok" && before) {
        try { directorySmokeTracker.record(command, before, currentSession); }
        catch { failSmoke("SMOKE_DIRECTORY_EVIDENCE_FAILED"); return actionError("UNAVAILABLE"); }
      }
      if (uploadSmoke && result.status === "ok") {
        try { uploadSmokeTracker.listedDirectory(currentSession); }
        catch { failSmoke("SMOKE_UPLOAD_LIST_FAILED"); return actionError("UNAVAILABLE"); }
      }
      if (downloadSmoke && result.status === "ok") {
        try { downloadSmokeTracker.listedDirectory(currentSession); }
        catch { failSmoke("SMOKE_DOWNLOAD_LIST_FAILED"); return actionError("UNAVAILABLE"); }
      }
      return result;
    }
    finally { directoryRequestPending = false; }
  });
  if (sessionSmoke) {
    ipcMain.handle(IPC.smokeBootstrap, async (event, ...args: unknown[]) => {
      validateInvocation(event, args);
      try { return await smokeBootstrap(); }
      catch { failSmoke("SMOKE_BOOTSTRAP_FAILED"); throw new Error("Smoke bootstrap unavailable"); }
    });
    ipcMain.handle(IPC.smokeStep, async (event, ...args: unknown[]) => {
      validateInvocation(event, args, 1);
      if (downloadSmoke && args[0] === "authenticated") {
        try {
          downloadSmokeTracker.observe(currentSession);
          smokeDownloadVerification ??= verifySmokeDownload();
          await smokeDownloadVerification;
        } catch { failSmoke("SMOKE_DOWNLOAD_LOCAL_VERIFY_FAILED", downloadSmokeTracker.diagnostics(currentSession)); return; }
      }
      if (args[0] === "authenticated" && !smokeExpected && currentSession.state === "authenticated"
        && currentSession.connectionId && currentSession.user && agentRuntime.pid && (!directorySmoke || directorySmokeTracker.readyToReload)
        && (!uploadSmoke || uploadSmokeTracker.readyToReload) && (!downloadSmoke || downloadSmokeTracker.readyToReload)) {
        smokeResumeNegotiated = currentSession.resumeEnabled;
        smokeExpected = { phase: "verify", flow: smokeFlow, agentPid: agentRuntime.pid, connectionId: currentSession.connectionId,
          userId: currentSession.user.userId, ...(uploadSmoke ? { uploadOperationId: uploadSmokeTracker.operationId! } : {}),
          ...(downloadSmoke ? { downloadOperationId: downloadSmokeTracker.operationId! } : {}) };
        setTimeout(() => window?.webContents.reload(), 25);
      } else if (args[0] === "finished" && smokeVerifiedReload && smokeExpected && currentSession.state === "disconnected"
        && currentSession.code === "LOGOUT" && agentRuntime.pid === smokeExpected.agentPid && !smokeReported
        && (!directorySmoke || directorySmokeTracker.complete && currentSession.directory.state === "idle")
        && (!uploadSmoke || uploadSmokeTracker.complete && currentSession.uploads.length === 0)
        && (!downloadSmoke || downloadSmokeTracker.complete && currentSession.downloads.length === 0)) {
        smokeReported = true;
        if (smokeTimer) clearTimeout(smokeTimer);
        process.stdout.write(`SFT_SMOKE ${JSON.stringify({ result: downloadSmoke ? "g2-download-saved-receipt-reload-logout" : uploadSmoke ? "g2-upload-completed-list-reload-logout" : directorySmoke ? "g2-directory-login-reload-logout" : "g1-login-reload-logout", rendererReady: true,
          tlsVerified: true, passwordLogin: true, resumeNegotiated: smokeResumeNegotiated, sessionSurvivedReload: true, loggedOut: true, agentPid: agentRuntime.pid, transfersStarted: uploadSmoke || downloadSmoke ? 1 : 0,
          ...(uploadSmoke ? { uploadCompleted: true, ...uploadSmokeTracker.evidence() } : {}),
          ...(downloadSmoke ? { downloadCompleted: true, ...downloadSmokeTracker.evidence() } : {}),
          ...(directorySmoke ? { rootsListed: true, childEntered: true, returnedToRoot: true, refreshed: true,
            directorySurvivedReload: true, listedAfterReload: true, directoryClearedOnLogout: true } : {}) })}\n`);
        app.quit();
      } else failSmoke("SMOKE_FLOW_FAILED");
    });
  }
  if (uploadSmoke) ipcMain.handle(IPC.smokeSource, async (event, ...args: unknown[]) => {
    validateInvocation(event, args);
    try { return await prepareSmokeSource(); }
    catch { failSmoke("SMOKE_SOURCE_FAILED"); throw new Error("Smoke source unavailable"); }
  });
  if (downloadSmoke) ipcMain.handle(IPC.smokeDestination, async (event, ...args: unknown[]) => {
    validateInvocation(event, args);
    try { return await prepareSmokeDestination(); }
    catch { failSmoke("SMOKE_DESTINATION_FAILED"); throw new Error("Smoke destination unavailable"); }
  });
  ipcMain.handle(IPC.selectSource, (event, ...args: unknown[]) => {
    validateInvocation(event, args);
    return chooseFile("source");
  });
  ipcMain.handle(IPC.selectDestination, (event, ...args: unknown[]) => {
    validateInvocation(event, args, 1);
    const file = validDirectoryId(args[0]) ? visibleDownload(args[0]) : null;
    if (!file || !currentSession.downloadAvailable) return { status: "error", code: "UNAVAILABLE", message: "请选择当前可读取的文件。" };
    return chooseFile("destination", file);
  });
  ipcMain.handle(IPC.selectDownloadRetry, (event, ...args: unknown[]) => {
    validateInvocation(event, args, 1);
    if (!validDirectoryId(args[0]) || !currentSession.downloadAvailable) return { status: "error", code: "UNAVAILABLE", message: "请等待下载功能就绪。" };
    try { return chooseFile("destination", resolveDownloadRetry(currentSession, args[0])); }
    catch (error) { return { status: "error", code: "UNAVAILABLE", message: actionError(error).message }; }
  });
  ipcMain.handle(IPC.releaseSelection, (event, ...args: unknown[]) => {
    validateInvocation(event, args, 1);
    const id = args[0];
    if (!validDirectoryId(id)) throw new Error("Invalid selection.");
    return selections.release(id);
  });
}

async function rendererAssets(): Promise<Map<string, { file: string; type: string }>> {
  const root = await realpath(rendererDirectory);
  const assets = new Map<string, { file: string; type: string }>();
  const mimeTypes: Record<string, string> = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",
  };
  async function collect(directory: string, prefix: string): Promise<void> {
    const entries = await readdir(directory, { withFileTypes: true });
    for (const entry of entries) {
      const relative = `${prefix}${entry.name}`;
      if (entry.isSymbolicLink()) throw new Error("Symbolic renderer assets are not supported.");
      if (entry.isDirectory() && relative === "assets") {
        await collect(path.join(directory, entry.name), "assets/");
      } else if (
        entry.isFile() &&
        (relative === "index.html" || /^assets\/[A-Za-z0-9._-]+$/.test(relative))
      ) {
        const type = mimeTypes[path.extname(relative)];
        if (!type) continue;
        const file = await realpath(path.join(directory, entry.name));
        if (!file.startsWith(`${root}${path.sep}`)) throw new Error("Invalid renderer asset.");
        assets.set(`/${relative}`, { file, type });
      }
    }
  }
  await collect(root, "");
  if (!assets.has("/index.html")) throw new Error("Renderer build is missing.");
  return assets;
}

function startAgent(): void {
  if (agent || shuttingDown) return;
  const child = utilityProcess.fork(path.join(outputDirectory, "agent.js"), taskIndexRoot ? [`--task-index=${taskIndexRoot}`] : [], {
    serviceName: "SFT Session Agent",
    stdio: "ignore",
    env: Object.fromEntries(
      ["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TZ"]
        .map((key) => [key, process.env[key]])
        .filter((entry): entry is [string, string] => typeof entry[1] === "string"),
    ),
  });
  agent = child;
  agentRuntime = { ...agentRuntime, state: restartTimes.length ? "restarting" : "starting", pid: null };
  publishStatus();
  startupTimer = setTimeout(() => {
    if (agent === child && agentRuntime.state !== "ready") void terminateAgent(child, "STARTUP_TIMEOUT");
  }, 10_000);
  child.on("message", (message: unknown) => {
    if (agent !== child || typeof message !== "object" || message === null) return;
    const stopped = message as Partial<AgentShutdownResult>;
    if (stopped.version === 1 && stopped.type === "shutdown-result" && stopped.pid === child.pid && typeof stopped.saved === "boolean"
      && (stopped.code === null || typeof stopped.code === "string" && /^[A-Z][A-Z0-9_]{0,63}$/.test(stopped.code))) {
      shutdownResults.set(child, stopped as AgentShutdownResult); return;
    }
    if (shuttingDown || terminations.has(child)) return;
    const reply = message as Partial<AgentReply>;
    if (reply.version === 1 && reply.type === "reply" && typeof reply.requestId === "string") {
      const pending = pendingRequests.get(reply.requestId);
      if (!pending) return;
      clearTimeout(pending.timer); pendingRequests.delete(reply.requestId);
      pending.resolve(reply.result?.status === "ok" ? { status: "ok" }
        : actionError(reply.result?.status === "error" ? reply.result.code : "UNAVAILABLE"));
      return;
    }
    if (!isAgentStatusMessage(message) || message.pid !== child.pid) return;
    if (startupTimer) clearTimeout(startupTimer);
    const beforeScope = selectionScope();
    const beforeKeyScope = keySelectionScope();
    agentRuntime = {
      state: "ready",
      pid: message.pid,
      nodeVersion: message.nodeVersion,
      platform: message.platform,
      arch: message.arch,
      startedAt: message.startedAt,
      uptimeSeconds: message.uptimeSeconds,
      restartCount: restartTimes.length,
    };
    currentSession = message.session;
    if(viewer&&!authorizedView(viewer))void dismissView();
    if (!sameKeyScope(beforeKeyScope, keySelectionScope())) keySelections.clear();
    if (!sameSelectionScope(beforeScope, selectionScope())) { selections.clear(); uploadAdmissions.clear(); downloadAdmissions.clear(); }
    for (const task of currentSession.uploads) uploadAdmissions.delete(task.operationId);
    for (const task of currentSession.downloads) downloadAdmissions.delete(task.operationId);
    if (uploadSmoke) {
      try { uploadSmokeTracker.observe(currentSession); }
      catch { failSmoke("SMOKE_UPLOAD_STATE_FAILED", uploadSmokeTracker.diagnostics(currentSession)); }
    }
    if (downloadSmoke) {
      try { downloadSmokeTracker.observe(currentSession); }
      catch { failSmoke("SMOKE_DOWNLOAD_STATE_FAILED", downloadSmokeTracker.diagnostics(currentSession)); }
    }
    publishStatus();
  });
  child.on("error", () => {
    // Fatal diagnostics may contain host paths; recovery is handled by the exit event.
    if (agent === child && !shuttingDown) {
      agentRuntime = { ...agentRuntime, state: "restarting" };
      publishStatus();
    }
  });
  child.on("exit", () => {
    if (!shuttingDown) shutdownResults.delete(child);
    if (agent !== child) return;
    agent = null;
    void dismissView();
    rejectPending("AGENT_UNAVAILABLE");
    currentSession = emptySession("AGENT_RESTARTED");
    selections.clear(); keySelections.clear(); uploadAdmissions.clear(); downloadAdmissions.clear();
    if (startupTimer) clearTimeout(startupTimer);
    if (shuttingDown) {
      agentRuntime = { ...agentRuntime, state: "stopped", pid: null };
      return;
    }
    const now = Date.now();
    while (restartTimes[0] !== undefined && restartTimes[0] < now - 5 * 60_000) restartTimes.shift();
    if (restartTimes.length >= 3) {
      agentRuntime = { ...agentRuntime, state: "failed", pid: null };
      publishStatus();
      failSmoke("AGENT_RESTART_LIMIT");
      return;
    }
    restartTimes.push(now);
    agentRuntime = { ...agentRuntime, state: "restarting", pid: null, restartCount: restartTimes.length };
    publishStatus();
    restartTimer = setTimeout(startAgent, 500 * restartTimes.length);
  });
}

async function shutdownAndQuit(): Promise<void> {
  if (shuttingDown) return;
  const previewClosing=dismissView();
  shuttingDown = true;
  if (restartTimer) clearTimeout(restartTimer);
  if (startupTimer) clearTimeout(startupTimer);
  if (smokeTimer) clearTimeout(smokeTimer);
  selections.clear(); keySelections.clear();
  profileGrant = null;
  rejectPending("AGENT_UNAVAILABLE");
  const child = agent;
  if (child) {
    const outcome = await terminateAgent(child, "APP_QUIT", true);
    const saved = shutdownResults.get(child); shutdownResults.delete(child);
    if (!outcome.exited || outcome.forced || !saved?.saved) {
      exitCode = 1;
      process.stderr.write(`SFT_CHECKPOINT_SHUTDOWN ${JSON.stringify({ saved: false, code: saved?.code ?? "SAVE_UNCONFIRMED" })}\n`);
    }
  }
  if (smokeFixtureDirectory) await rm(smokeFixtureDirectory, { recursive: true, force: true }).catch(() => { exitCode = 1; });
  await previewClosing;shutdownComplete = true;
  app.exit(exitCode);
}
function hasActiveUploads(): boolean {
  return uploadAdmissions.size > 0 || downloadAdmissions.size > 0
    || currentSession.uploads.some(task => !["COMPLETED", "FAILED", "CANCELLED", "EXPIRED", "PAUSED", "INTERRUPTED", "RECOVERY_REQUIRED"].includes(task.phase))
    || currentSession.downloads.some(task => !["COMPLETED", "LOCAL_COMMITTED", "FAILED", "CANCELLED", "RECOVERY_REQUIRED", "PAUSED", "INTERRUPTED"].includes(task.phase));
}
async function requestQuit(): Promise<void> {
  if (shuttingDown || quitPromptOpen) return;
  if (!hasActiveUploads() || smokeMode || !window || window.isDestroyed()) { await shutdownAndQuit(); return; }
  quitPromptOpen = true;
  try {
    const resume = currentSession.resumeEnabled;
    const result = await dialog.showMessageBox(window, { type: "question", title: "传输尚未完成",
      message: resume ? "保存当前断点后退出？" : "退出会中断当前传输任务。",
      detail: resume ? "最多等待 10 秒保存断点。下次连接并登录后可核验恢复；上传需要重新选择原文件。已完成的文件会保留。"
        : "当前连接不支持断点续传，未完成任务需要从头重试。已完成的文件会保留。",
      buttons: ["继续运行", resume ? "保存断点并退出" : "中断传输并退出"], defaultId: 0, cancelId: 0, noLink: true });
    if (result.response === 1) await shutdownAndQuit();
  } finally { quitPromptOpen = false; }
}

async function createWindow(): Promise<void> {
  const assets = await rendererAssets();
  const isolatedSession = session.fromPartition("sft");
  isolatedSession.setPermissionRequestHandler((_contents, _permission, callback) => callback(false));
  isolatedSession.setPermissionCheckHandler(() => false);
  isolatedSession.setSpellCheckerEnabled(false);
  isolatedSession.webRequest.onBeforeRequest((details, callback) => {
    callback({ cancel: !details.url.startsWith(`${APP_ORIGIN}/`) });
  });
  isolatedSession.protocol.handle("app", async (request) => {
    const url = new URL(request.url);
    const asset = assets.get(url.pathname);
    if (
      url.protocol !== "app:" || url.host !== "bundle" || url.username || url.password ||
      url.search || url.pathname.includes("%") || !asset ||
      (request.method !== "GET" && request.method !== "HEAD")
    ) return new Response("Not found", { status: 404 });
    try {
      const body = request.method === "HEAD" ? null : new Uint8Array(await readFile(asset.file));
      return new Response(body, { headers: {
        "Content-Type": asset.type,
        "Content-Security-Policy": CSP,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
      } });
    } catch {
      return new Response("Unavailable", { status: 503 });
    }
  });
  window = new BrowserWindow({
    width: 1180,
    height: 830,
    minWidth: 920,
    minHeight: 680,
    title: "SFT · 安全文件传输",
    backgroundColor: "#f4f6f3",
    show: false,
    webPreferences: {
      preload: path.join(outputDirectory, "preload.cjs"),
      session: isolatedSession,
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      webviewTag: false,
      spellcheck: false,
      additionalArguments: sessionSmoke ? [downloadSmoke ? "--sft-g2-download-smoke" : uploadSmoke ? "--sft-g2-upload-smoke" : directorySmoke ? "--sft-g2-directory-smoke" : "--sft-g1-smoke"] : [],
    },
  });
  window.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  window.webContents.on("will-navigate", (event) => event.preventDefault());
  window.webContents.on("will-attach-webview", (event) => event.preventDefault());
  window.webContents.on("did-start-loading", () => { rendererReady = false; });
  window.webContents.on('did-start-loading',()=>{void dismissView();});
  window.webContents.on("render-process-gone", () => {
    void dismissView();
    rendererReady = false;
    failSmoke("RENDERER_EXITED");
  });
  window.webContents.on("did-fail-load", (_event, code, _description, _url, mainFrame) => {
    if (mainFrame && code !== -3) failSmoke("RENDERER_LOAD_FAILED");
  });
  window.once("ready-to-show", () => { if (!smokeMode) window?.show(); });
  window.on("close", event => {
    if (!shuttingDown && hasActiveUploads()) { event.preventDefault(); void requestQuit(); }
  });
  window.on("closed", () => { window = null; });
  await window.loadURL(APP_URL);
}

app.on("second-instance", () => {
  if (instanceSmoke) { process.stdout.write('SFT_SINGLE_INSTANCE {"result":"primary-received-secondary"}\n'); app.quit(); return; }
  if (window && !window.isDestroyed()) { if (window.isMinimized()) window.restore(); window.show(); window.focus(); }
});
app.on("before-quit", (event) => {
  if (shutdownComplete) return;
  event.preventDefault();
  void requestQuit();
});
app.on("window-all-closed", () => app.quit());
process.on("SIGINT", () => app.quit());
process.on("SIGTERM", () => app.quit());

void app.whenReady().then(async () => {
  if (!instanceLock) return;
  await mkdir(app.getPath("userData"), { recursive: true, mode: 0o700 });
  taskIndexRoot = path.join(await realpath(app.getPath("userData")), "sft-task-state");
  journal=new DeleteJournal(path.join(app.getPath('userData'),'sft-delete-journal'));
  previewDir=await previewRoot(app.getPath('userData')).catch(()=>null);
  Menu.setApplicationMenu(Menu.buildFromTemplate([
    { label: app.name, submenu: [{ role: "about" }, { type: "separator" }, { role: "quit", label: "退出 SFT" }] },
    { label: "编辑", submenu: [{ role: "undo", label: "撤销" }, { role: "redo", label: "重做" }, { type: "separator" },
      { role: "cut", label: "剪切" }, { role: "copy", label: "复制" }, { role: "paste", label: "粘贴" }, { role: "selectAll", label: "全选" }] },
    { label: "窗口", submenu: [{ role: "reload", label: "重新加载界面" }, { role: "minimize", label: "最小化" }] },
  ]));
  registerIpc();
  if (smokeMode) smokeTimer = setTimeout(() => failSmoke("STARTUP_TIMEOUT"), uploadSmoke || downloadSmoke ? 120_000 : directorySmoke ? 90_000 : loginSmoke ? 60_000 : 20_000);
  startAgent();
  await createWindow();
}).catch(() => {
  exitCode = 1;
  if (smokeMode) failSmoke("STARTUP_FAILED");
  else {
    dialog.showErrorBox("SFT 无法启动", "桌面资源或独立进程未能完成初始化。请确认已完成构建后重新启动。");
    app.quit();
  }
});
