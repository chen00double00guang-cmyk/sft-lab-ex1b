<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { canRetryDownload } from "../src/download-retry.js";
import { describeCode, validCredentials, validKeyPassphrase, validUploadName, type ActionResult, type DirectoryCommand, type FileSelection, type RuntimeSnapshot,
  type TaskCommand, type UploadTaskView, type DownloadTaskView, type DownloadCommand } from "../src/shared.js";

const runtime = ref<RuntimeSnapshot | null>(null);
const username = ref("");
const password = ref("");
const keyPassphrase = ref("");
const authMode = ref<"password" | "key">("password");
const busy = ref<string | null>(null);
const message = ref("");
const hasError = ref(false);
const source = ref<FileSelection | null>(null);
const directoryBusy = ref(false);
const directoryMessage = ref("");
const uploadName = ref("");
const uploadMessage = ref("");
const uploadError = ref(false);
const downloadMessage = ref("");
const downloadError = ref(false);
const taskBusy = ref<string[]>([]);
const now = ref(Date.now());
let unsubscribe: (() => void) | undefined;
let clock: ReturnType<typeof setInterval> | undefined;
const session = computed(() => runtime.value?.session);
const keyAuthentication = computed(() => session.value?.keyAuthentication);
const keyEnrollment = computed(() => runtime.value?.keySelection?.enrollment ?? keyAuthentication.value?.enrollment);
const directory = computed(() => session.value?.directory);
const directoryLoading = computed(() => directoryBusy.value || directory.value?.state === "loading");
const canUpload = computed(() => state.value === "authenticated" && runtime.value?.capabilities.upload
  && directory.value?.state === "ready" && directory.value.actions.includes("WRITE") && !directoryLoading.value && !busy.value);
const state = computed(() => session.value?.state ?? "disconnected");
const secure = computed(() => ["awaiting-auth", "authenticating", "authenticated", "logging-out"].includes(state.value));
const retrying = computed(() => ["scheduled", "connecting"].includes(session.value?.retry.state ?? ""));
const canImport = computed(() => state.value === "disconnected" && !retrying.value && !busy.value);
const agentLabel = computed(() => ({ starting: "正在启动", ready: "运行中", restarting: "正在恢复", failed: "需要重启应用", stopped: "已停止" }[runtime.value?.agent.state ?? "starting"]));
const stateLabel = computed(() => retrying.value ? "正在重新连接" : session.value?.requiresLoginAgain && state.value === "awaiting-auth" ? "请重新登录"
  : ({ disconnected: "尚未连接", connecting: "正在验证连接", "awaiting-auth": "安全连接已建立", authenticating: "正在登录", authenticated: "已登录", "logging-out": "正在退出" }[state.value]));
const headline = computed(() => state.value === "authenticated" ? `欢迎，${session.value?.user?.username ?? ""}` : state.value === "awaiting-auth" ? "安全连接已就绪，请登录" : retrying.value ? "连接中断，正在自动恢复" : "连接你的安全文件空间");
const statusText = computed(() => message.value || describeCode(session.value?.code ?? null));
const retrySeconds = computed(() => Math.max(0, Math.ceil(((session.value?.retry.nextRetryAt ?? now.value) - now.value) / 1000)));

function acceptSnapshot(next: RuntimeSnapshot): void {
  if (runtime.value && next.revision < runtime.value.revision) return;
  if (next.session.connectionId !== runtime.value?.session.connectionId || next.session.user?.userId !== runtime.value?.session.user?.userId
    || next.session.state !== "authenticated") {
    directoryMessage.value = ""; uploadMessage.value = ""; downloadMessage.value = ""; source.value = null; uploadName.value = "";
  }
  if (!runtime.value && (next.keySelection || next.session.keyAuthentication.enrollment)) authMode.value = "key";
  if (next.session.state !== "awaiting-auth") { password.value = ""; keyPassphrase.value = ""; }
  if (next.session.connectionId !== runtime.value?.session.connectionId || next.agent.pid !== runtime.value?.agent.pid) keyPassphrase.value = "";
  if (next.session.state === "disconnected" && runtime.value?.session.state !== "disconnected") { message.value = ""; hasError.value = false; }
  if (["disconnected", "connecting"].includes(runtime.value?.session.state ?? "") && next.session.state === "awaiting-auth") { message.value = ""; hasError.value = false; }
  runtime.value = next;
}
async function browse(command: DirectoryCommand): Promise<void> {
  const api = window.sftDesktop;
  if (!api || state.value !== "authenticated" || directoryLoading.value || busy.value) return;
  const connectionId = session.value?.connectionId;
  const userId = session.value?.user?.userId;
  directoryBusy.value = true; directoryMessage.value = "";
  try {
    const result = await api.directory(command);
    acceptSnapshot(await api.getSnapshot());
    if (session.value?.connectionId === connectionId && session.value?.user?.userId === userId && state.value === "authenticated"
      && result.status === "error" && !directory.value?.code) directoryMessage.value = result.message;
  } catch {
    if (session.value?.connectionId === connectionId && session.value?.user?.userId === userId && state.value === "authenticated") {
      directoryMessage.value = "目录读取未完成，请刷新后重试。";
    }
  } finally { directoryBusy.value = false; }
}
function formatSize(value: string): string {
  const bytes = BigInt(value);
  if (bytes < 1024n) return `${value} B`;
  const units = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
  let amount = Number(bytes) / 1024; let unit = 0;
  while (amount >= 1024 && unit < units.length - 1) { amount /= 1024; unit += 1; }
  return `${amount.toLocaleString("zh-CN", { maximumFractionDigits: 1 })} ${units[unit]}`;
}
function formatTime(value: number): string {
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toLocaleString("zh-CN", { hour12: false }) : "时间未知";
}
function actionLabel(value: string): string { return ({ LIST: "浏览", READ: "读取", WRITE: "写入" } as Record<string, string>)[value] ?? value; }
async function action(label: string, operation: () => Promise<ActionResult>): Promise<boolean> {
  if (busy.value) return false;
  busy.value = label; message.value = ""; hasError.value = false;
  try {
    const result = await operation();
    if (result.status === "error") { message.value = result.message; hasError.value = true; return false; }
    if (window.sftDesktop) acceptSnapshot(await window.sftDesktop.getSnapshot());
    return true;
  } catch { message.value = "操作未完成，请检查连接进程的状态后重试。"; hasError.value = true; return false; }
  finally { busy.value = null; }
}
async function importProfile(): Promise<void> {
  const api = window.sftDesktop;
  if (!api || !canImport.value) return;
  busy.value = "import"; message.value = ""; hasError.value = false;
  try {
    const result = await api.importProfile();
    if (result.status === "error") { message.value = result.message; hasError.value = true; }
    else if (result.status === "selected") { acceptSnapshot(await api.getSnapshot()); message.value = "配置已导入。连接时将验证服务器证书与吊销列表。"; }
  } catch { message.value = "配置导入未完成，请重新选择文件。"; hasError.value = true; }
  finally { busy.value = null; }
}
async function connectProfile(): Promise<boolean> {
  const api = window.sftDesktop;
  const profile = runtime.value?.profile;
  if (!api || !profile) return false;
  return action("connect", () => api.connect(profile.selectionId));
}
async function login(): Promise<boolean> {
  const api = window.sftDesktop;
  if (!api || state.value !== "awaiting-auth") return false;
  if (!validCredentials(username.value, password.value)) { message.value = "请输入有效的用户名和密码。"; hasError.value = true; return false; }
  let secret = password.value;
  password.value = "";
  const pending = action("login", () => api.loginPassword(username.value, secret));
  secret = "";
  return pending;
}
async function setAuthMode(mode: "password" | "key"): Promise<void> {
  if (busy.value || authMode.value === mode) return;
  password.value = ""; keyPassphrase.value = ""; const previous = authMode.value; authMode.value = mode;
  if (previous === "key" && mode === "password" && keyAuthentication.value?.available && window.sftDesktop) {
    await action("key-lock", () => window.sftDesktop!.lockKey());
  }
}
async function selectKey(): Promise<void> {
  const api = window.sftDesktop;
  if (!api || busy.value || state.value !== "awaiting-auth" || !keyAuthentication.value?.available) return;
  keyPassphrase.value = ""; busy.value = "key-select"; message.value = ""; hasError.value = false;
  try {
    const result = await api.selectKey(); acceptSnapshot(await api.getSnapshot());
    if (result.status === "error") { message.value = result.message; hasError.value = true; }
  } catch { message.value = "密钥选择未完成，请在当前连接重新选择。"; hasError.value = true; }
  finally { busy.value = null; }
}
async function unlockKey(): Promise<void> {
  const api = window.sftDesktop, selected = runtime.value?.keySelection;
  if (!api || !selected || busy.value || state.value !== "awaiting-auth") return;
  if (!validKeyPassphrase(keyPassphrase.value)) { message.value = describeCode("KEY_BAD_INPUT"); hasError.value = true; return; }
  let secret = keyPassphrase.value; keyPassphrase.value = "";
  const pending = action("key-unlock", () => api.unlockKey(selected.selectionId, secret)); secret = ""; await pending;
}
async function loginKey(): Promise<void> {
  const api = window.sftDesktop;
  if (!api || busy.value || state.value !== "awaiting-auth" || !keyAuthentication.value?.enrollment) return;
  keyPassphrase.value = ""; await action("key-login", () => api.loginKey());
}
async function logout(): Promise<boolean> {
  const api = window.sftDesktop;
  if (!api) return false;
  password.value = ""; keyPassphrase.value = "";
  return action("logout", () => api.logout());
}
async function disconnect(): Promise<void> {
  const api = window.sftDesktop;
  if (!api) return;
  password.value = ""; keyPassphrase.value = "";
  // Cancellation must remain available while connect/login is pending.
  try {
    const result = await api.disconnect();
    message.value = result.status === "error" ? result.message : "已断开连接，自动重连已停止。";
    hasError.value = result.status === "error";
  } catch { message.value = "暂时无法断开连接，请重启应用。"; hasError.value = true; }
}
async function select(kind: "source"): Promise<boolean> {
  const api = window.sftDesktop;
  if (!api || busy.value) return false;
  const connectionId = session.value?.connectionId, userId = session.value?.user?.userId;
  busy.value = kind;
  try {
    const result = await api.selectSource();
    if (connectionId !== session.value?.connectionId || userId !== session.value?.user?.userId) {
      if (result.status === "selected") await api.releaseSelection(result.selection.selectionId);
      return false;
    }
    if (result.status === "error") { message.value = result.message; hasError.value = true; }
    if (result.status === "selected") {
      const previous = source.value;
      if (previous) await api.releaseSelection(previous.selectionId);
      if (connectionId !== session.value?.connectionId || userId !== session.value?.user?.userId) {
        await api.releaseSelection(result.selection.selectionId); return false;
      }
      source.value = result.selection; uploadName.value = result.selection.name.normalize("NFC");
      return true;
    }
    return false;
  } catch {
    if (connectionId === session.value?.connectionId && userId === session.value?.user?.userId) { message.value = "文件选择未完成，请重试。"; hasError.value = true; }
    return false;
  }
  finally { busy.value = null; }
}
async function startDownload(fileId: string, retryTask?: DownloadTaskView): Promise<void> {
  const api = window.sftDesktop;
  if (!api || busy.value || !runtime.value?.capabilities.download) return;
  if (retryTask && !canRetryDownload(retryTask)) return;
  const connectionId = session.value?.connectionId, userId = session.value?.user?.userId;
  busy.value = "download-admit"; downloadMessage.value = ""; downloadError.value = false;
  let selectionId: string | null = null;
  try {
    const selected = await (retryTask ? api.selectDownloadRetry(retryTask.operationId) : api.selectDestination(fileId));
    if (selected.status === "cancelled") return;
    if (selected.status === "error") { downloadMessage.value = selected.message; downloadError.value = true; return; }
    selectionId = selected.selection.selectionId;
    if (state.value !== "authenticated" || session.value?.connectionId !== connectionId || session.value?.user?.userId !== userId) return;
    const result = await api.startDownload({ selectionId, fileId });
    if (result.status === "accepted") selectionId = null;
    acceptSnapshot(await api.getSnapshot());
    if (session.value?.connectionId !== connectionId || session.value?.user?.userId !== userId) return;
    downloadMessage.value = result.status === "accepted"
      ? retryTask ? "已创建新的下载任务，将从 0 字节开始；内容校验通过后保存到重新选择的位置。" : "下载任务已受理，将在校验内容后保存到所选位置。"
      : result.message;
    downloadError.value = result.status === "error";
  } catch { downloadMessage.value = "下载请求未完成，请查看任务状态后重试。"; downloadError.value = true; }
  finally { if (selectionId) await api.releaseSelection(selectionId).catch(() => undefined); busy.value = null; }
}
async function downloadAction(command: DownloadCommand): Promise<void> {
  const api = window.sftDesktop;
  if (!api || taskBusy.value.includes(command.operationId)) return;
  const connectionId = session.value?.connectionId, userId = session.value?.user?.userId;
  taskBusy.value.push(command.operationId);
  try {
    const result = await api.downloadCommand(command); acceptSnapshot(await api.getSnapshot());
    if (result.status === "error" && session.value?.connectionId === connectionId && session.value?.user?.userId === userId) {
      downloadMessage.value = result.message; downloadError.value = true;
    }
  } catch { downloadMessage.value = "任务操作未完成，请稍后重试。"; downloadError.value = true; }
  finally { taskBusy.value = taskBusy.value.filter(id => id !== command.operationId); }
}
function downloadPhase(task: DownloadTaskView): string {
  if (task.localCommitted) return task.receiptAcknowledged ? "已保存 · 回执已确认" : "已保存 · 回执待确认";
  return { QUEUED: "等待处理", PREPARING: "检查下载条件", TRANSFERRING: "下载中", VERIFYING: "校验内容",
    PAUSING: "正在保存断点", PAUSED: "已暂停", INTERRUPTED: "连接中断 · 可核实恢复",
    COMMITTING: "保存文件", CANCELLING: "正在取消", LOCAL_COMMITTED: "本地已保存", COMPLETED: "下载成功",
    CANCELLED: "已取消", FAILED: "下载未完成", RECOVERY_REQUIRED: "待核实本地结果" }[task.phase];
}
function downloadProgressPending(task: DownloadTaskView): boolean {
  return task.canRecover && !task.localCommitted && task.durableBytes === "0"
    && ["PAUSED", "INTERRUPTED", "RECOVERY_REQUIRED"].includes(task.phase);
}
async function submitUpload(): Promise<void> {
  const api = window.sftDesktop, selection = source.value, dirId = directory.value?.dirId;
  if (!api || !selection || !dirId || !canUpload.value) return;
  const name = uploadName.value.normalize("NFC");
  if (!validUploadName(name)) { uploadMessage.value = "请输入不含路径符号的文件名，UTF-8 长度最多 255 字节。"; uploadError.value = true; return; }
  const connectionId = session.value?.connectionId, userId = session.value?.user?.userId;
  busy.value = "upload-admit"; uploadMessage.value = ""; uploadError.value = false;
  source.value = null;
  try {
    const result = await api.startUpload({ selectionId: selection.selectionId, dirId, name });
    acceptSnapshot(await api.getSnapshot());
    if (state.value !== "authenticated" || session.value?.connectionId !== connectionId || session.value?.user?.userId !== userId) return;
    uploadMessage.value = result.status === "accepted" ? "上传任务已受理，文件检查和传输将在后台进行。" : result.message;
    uploadError.value = result.status === "error";
    if (result.status === "accepted") uploadName.value = "";
  } catch {
    if (state.value === "authenticated" && session.value?.connectionId === connectionId && session.value?.user?.userId === userId) {
      uploadMessage.value = "上传请求未完成，请查看任务区后重新选择文件。"; uploadError.value = true;
    }
  }
  finally { busy.value = null; }
}
async function taskAction(command: TaskCommand): Promise<void> {
  const api = window.sftDesktop;
  if (!api || taskBusy.value.includes(command.operationId)) return;
  const connectionId = session.value?.connectionId, userId = session.value?.user?.userId;
  taskBusy.value.push(command.operationId);
  try {
    const result = await api.taskCommand(command);
    acceptSnapshot(await api.getSnapshot());
    if (result.status === "error" && state.value === "authenticated" && connectionId === session.value?.connectionId && userId === session.value?.user?.userId) { uploadMessage.value = result.message; uploadError.value = true; }
  } catch { if (state.value === "authenticated" && connectionId === session.value?.connectionId && userId === session.value?.user?.userId) { uploadMessage.value = "任务操作未完成，请刷新状态。"; uploadError.value = true; } }
  finally { taskBusy.value = taskBusy.value.filter(id => id !== command.operationId); }
}
async function resumeUpload(task: UploadTaskView): Promise<void> {
  const api = window.sftDesktop;
  if (!api || busy.value || !task.canResume || taskBusy.value.includes(task.operationId)) return;
  const connectionId = session.value?.connectionId, userId = session.value?.user?.userId;
  let selectionId: string | null = null;
  busy.value = "resume-source"; taskBusy.value.push(task.operationId); uploadMessage.value = ""; uploadError.value = false;
  try {
    const selected = await api.selectUploadResume(task.operationId);
    if (selected.status === "cancelled") return;
    if (selected.status === "error") { uploadMessage.value = selected.message; uploadError.value = true; return; }
    selectionId = selected.selection.selectionId;
    if (session.value?.connectionId !== connectionId || session.value?.user?.userId !== userId || state.value !== "authenticated") return;
    const result = await api.resumeUpload({ operationId: task.operationId, selectionId });
    if (result.status === "ok") selectionId = null;
    acceptSnapshot(await api.getSnapshot());
    if (session.value?.connectionId !== connectionId || session.value?.user?.userId !== userId) return;
    uploadMessage.value = result.status === "ok" ? "原任务已受理恢复，将先核验完整源文件，再从双方确认的断点继续。" : result.message;
    uploadError.value = result.status === "error";
  } catch { uploadMessage.value = "恢复请求未完成，请查看原任务状态后重试。"; uploadError.value = true; }
  finally {
    if (selectionId) await api.releaseSelection(selectionId).catch(() => undefined);
    busy.value = null; taskBusy.value = taskBusy.value.filter(id => id !== task.operationId);
  }
}
async function retryUpload(task: UploadTaskView): Promise<void> {
  if (directory.value?.dirId !== task.dirId || !canUpload.value) {
    uploadMessage.value = "请先打开原上传目录，再重新选择文件；重试将从 0 字节开始。"; uploadError.value = true; return;
  }
  const selected = await select("source");
  if (selected && source.value) {
    uploadName.value = task.name; uploadMessage.value = "已重新选择文件。确认远端名称后点击上传，新任务将从 0 字节开始。"; uploadError.value = false;
  }
}
function taskPhase(phase: UploadTaskView["phase"]): string {
  return { QUEUED: "等待处理", OPENING: "检查本地文件", HASHING: "正在检查文件", PREPARING: "服务端预检", TRANSFERRING: "上传中",
    VERIFYING: "校验内容", COMMITTING: "确认发布", PAUSING: "正在保存断点", PAUSED: "已暂停", INTERRUPTED: "连接中断，可恢复",
    RECOVERY_REQUIRED: "待核实 · 重新授权源文件", EXPIRED: "已过期",
    CANCELLING: "正在取消", COMPLETED: "上传成功", CANCELLED: "已取消", FAILED: "上传失败" }[phase];
}
function taskPercent(task: UploadTaskView | DownloadTaskView): number {
  return task.sizeBytes === "0" ? ["COMPLETED", "LOCAL_COMMITTED"].includes(task.phase) ? 100 : 0
    : Math.min(100, Math.floor(Number(task.durableBytes) * 100 / Number(task.sizeBytes)));
}
async function runSmoke(): Promise<void> {
  const api = window.sftDesktop;
  if (!api?.smoke) return;
  const list = async (command: DirectoryCommand) => {
    const result = await api.directory(command);
    if (result.status !== "ok") throw new Error("Directory request failed");
    const current = await api.getSnapshot();
    acceptSnapshot(current);
    if (current.session.state !== "authenticated" || current.session.directory.state !== "ready") throw new Error("Directory unavailable");
    return current.session.directory;
  };
  const findUploadedFile = async (name: string, size: string) => {
    let page = await list({ action: "refresh" });
    for (let count = 0; count < 64; count += 1) {
      if (page.entries.some(entry => entry.kind === "file" && entry.file.name === name && entry.file.size === size)) return;
      if (!page.hasNext) break;
      page = await list({ action: "next" });
    }
    throw new Error("Uploaded file missing from normal LIST");
  };
  try {
    for (let count = 0; runtime.value?.agent.state !== "ready" && count < 100; count += 1) {
      await new Promise(resolve => setTimeout(resolve, 100));
      acceptSnapshot(await api.getSnapshot());
    }
    const bootstrap = await api.smoke.bootstrap();
    acceptSnapshot(await api.getSnapshot());
    if (bootstrap.phase === "authenticate") {
      if (!await connectProfile()) throw new Error("Connection failed");
      username.value = bootstrap.username; password.value = bootstrap.password; bootstrap.password = "";
      if (!await login()) throw new Error("Login failed");
      if (bootstrap.flow === "g2-directory") {
        const root = runtime.value?.session.roots[0];
        if (!root) throw new Error("Directory root missing");
        const first = await list({ action: "open", dirId: root.dirId });
        const child = first.entries.find(entry => entry.kind === "directory" && entry.actions.includes("LIST"));
        if (!child || child.kind !== "directory") throw new Error("Directory child missing");
        await list({ action: "open", dirId: child.dirId });
        await list({ action: "back" });
        const refreshed = await list({ action: "refresh" });
        if (refreshed.dirId !== root.dirId || refreshed.breadcrumbs.length !== 1) throw new Error("Directory navigation failed");
      }
      if (bootstrap.flow === "g2-upload") {
        if (!api.smoke.prepareUploadSource) throw new Error("Upload fixture unavailable");
        let writable = false;
        for (const root of runtime.value?.session.roots ?? []) {
          const page = await list({ action: "open", dirId: root.dirId });
          if (page.actions.includes("WRITE")) { writable = true; break; }
        }
        const dirId = directory.value?.dirId;
        if (!writable || !dirId) throw new Error("Writable upload directory missing");
        const selection = await api.smoke.prepareUploadSource();
        const accepted = await api.startUpload({ selectionId: selection.selectionId, dirId, name: selection.name });
        if (accepted.status !== "accepted") throw new Error("Upload admission failed");
        let completed = false;
        for (let count = 0; count < 1800; count += 1) {
          acceptSnapshot(await api.getSnapshot());
          const task = session.value?.uploads.find(row => row.operationId === accepted.operationId);
          if (task?.phase === "COMPLETED") { completed = true; break; }
          if (state.value !== "authenticated" || task && ["FAILED", "CANCELLED"].includes(task.phase)) throw new Error("Upload failed");
          await new Promise(resolve => setTimeout(resolve, 50));
        }
        if (!completed) throw new Error("Upload did not finish");
        await findUploadedFile(selection.name, selection.sizeBytes!);
      }
      if (bootstrap.flow === "g2-download") {
        if (!api.smoke.prepareDownloadDestination) throw new Error("Download fixture unavailable");
        let found = false;
        for (const root of runtime.value?.session.roots ?? []) {
          let page = await list({ action: "open", dirId: root.dirId });
          for (let count = 0; count < 64; count++) {
            if (page.entries.some(entry => entry.kind === "file" && entry.actions.includes("READ")
              && /^00-上传验收-[0-9a-f-]+\.bin$/.test(entry.file.name) && entry.file.size === "8388608")) { found = true; break; }
            if (!page.hasNext) break; page = await list({ action: "next" });
          }
          if (found) break;
        }
        if (!found) throw new Error("Controlled download fixture not listed");
        for (let count = 0; !session.value?.downloadAvailable && count < 100; count++) {
          await new Promise(resolve => setTimeout(resolve, 50)); acceptSnapshot(await api.getSnapshot());
        }
        const prepared = await api.smoke.prepareDownloadDestination();
        const accepted = await api.startDownload({ selectionId: prepared.selection.selectionId, fileId: prepared.fileId });
        if (accepted.status !== "accepted") throw new Error("Download admission failed");
        let completed = false;
        for (let count = 0; count < 1800; count++) {
          acceptSnapshot(await api.getSnapshot());
          const task = session.value?.downloads.find(row => row.operationId === accepted.operationId);
          if (task?.phase === "COMPLETED" && task.localCommitted && task.receiptAcknowledged) { completed = true; break; }
          if (state.value !== "authenticated" || task && ["FAILED", "CANCELLED"].includes(task.phase)) throw new Error("Download failed");
          await new Promise(resolve => setTimeout(resolve, 50));
        }
        if (!completed) throw new Error("Download receipt not confirmed");
      }
      await api.smoke.step("authenticated");
    } else {
      const current = await api.getSnapshot();
      if (current.agent.pid !== bootstrap.agentPid || current.session.connectionId !== bootstrap.connectionId
        || current.session.user?.userId !== bootstrap.userId || current.session.state !== "authenticated") throw new Error("Reload failed");
      if (bootstrap.flow === "g2-directory") {
        if (current.session.directory.state !== "ready" || !current.session.directory.dirId) throw new Error("Directory reload failed");
        const refreshed = await list({ action: "refresh" });
        if (refreshed.dirId !== current.session.directory.dirId) throw new Error("Directory changed after reload");
      }
      if (bootstrap.flow === "g2-upload") {
        const task = current.session.uploads.find(row => row.operationId === bootstrap.uploadOperationId);
        if (!task || task.phase !== "COMPLETED" || task.durableBytes !== task.sizeBytes) throw new Error("Upload task lost on reload");
        await findUploadedFile(task.name, task.sizeBytes);
      }
      if (bootstrap.flow === "g2-download") {
        const task = current.session.downloads.find(row => row.operationId === bootstrap.downloadOperationId);
        if (!task || task.phase !== "COMPLETED" || !task.localCommitted || !task.receiptAcknowledged) throw new Error("Download task lost on reload");
        await findUploadedFile(task.name, task.sizeBytes);
      }
      if (!await logout()) throw new Error("Logout failed");
      await api.smoke.step("finished");
    }
  } catch { password.value = ""; await api.smoke.step("failed").catch(() => undefined); }
}
onMounted(async () => {
  const api = window.sftDesktop;
  if (!api) { message.value = "桌面桥接未加载，请通过桌面应用打开。"; hasError.value = true; return; }
  clock = setInterval(() => { now.value = Date.now(); }, 1_000);
  try {
    unsubscribe = api.onStatusChanged(acceptSnapshot);
    acceptSnapshot(await api.getSnapshot());
    await api.rendererReady();
    void runSmoke();
  } catch { message.value = "无法读取运行状态，请重新加载界面或重启应用。"; hasError.value = true; }
});
onBeforeUnmount(() => { password.value = ""; keyPassphrase.value = ""; unsubscribe?.(); if (clock) clearInterval(clock); });
</script>

<template>
  <div class="desktop-shell">
    <aside class="sidebar" aria-label="应用信息">
      <div class="brand"><span class="brand-mark" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 3 4.5 6v5.5c0 4.2 2.7 7.7 7.5 9.5 4.8-1.8 7.5-5.3 7.5-9.5V6L12 3Z"/><path d="m8.5 11.7 2.4 2.4 4.7-4.7"/></svg></span><div><strong>SFT</strong><span>安全文件传输</span></div></div>
      <div class="workspace-label">实验 1B 工作台</div>
      <div class="nav-item active" aria-current="page"><svg viewBox="0 0 20 20" aria-hidden="true"><rect x="3" y="3" width="5" height="5" rx="1"/><rect x="12" y="3" width="5" height="5" rx="1"/><rect x="3" y="12" width="5" height="5" rx="1"/><rect x="12" y="12" width="5" height="5" rx="1"/></svg><span>安全文件空间</span></div>
      <div class="phase-card"><span class="eyebrow">安全文件空间</span><strong>文件上传与下载</strong><p>浏览授权目录，跟踪传输、内容校验和最终保存结果。</p><div class="phase-line"><span></span><span></span><span></span><i></i><i></i><i></i></div></div>
      <div class="sidebar-bottom"><span class="small-label">任务恢复</span><p>{{ session?.resumeEnabled ? '已启用断点续传' : '按当前连接能力传输' }}</p><span>{{ session?.resumeEnabled ? '恢复前核验身份与文件内容' : '连接后显示可用恢复操作' }}</span></div>
    </aside>
    <main class="workspace">
      <header class="topbar"><div class="breadcrumb">实验 1B <span>/</span> 安全文件空间</div><div :class="['connection-pill', { connected: secure }]"><span :class="['dot', { green: secure }]"></span>{{ stateLabel }}</div></header>
      <section class="hero" aria-labelledby="page-title"><div class="eyebrow accent">安全连接 · 授权访问</div><h1 id="page-title">{{ headline }}</h1><p>{{ state === 'authenticated' ? '从授权根目录开始浏览，在可写目录中上传文件。任务成功以服务器校验和发布结果为准。' : '导入实验服务器配置，建立经过验证的加密连接，再使用实验账户登录。' }}</p></section>
      <section class="runtime-grid" aria-label="会话状态">
        <article class="status-card"><div class="card-label"><span>服务器连接</span><span :class="['dot', { green: secure, amber: retrying }]"></span></div><strong>{{ secure ? '安全连接' : retrying ? '恢复连接中' : state === 'connecting' ? '验证中' : '未连接' }}</strong><p>{{ secure ? 'TLS 1.3 · 已验证服务器身份' : '连接成功后启用账户登录' }}</p><div class="card-foot">目标 <span>{{ runtime?.profile ? `${runtime.profile.host}:${runtime.profile.port}` : '尚未选择' }}</span></div></article>
        <article class="status-card"><div class="card-label"><span>账户状态</span><span :class="['dot', { green: state === 'authenticated' }]"></span></div><strong>{{ session?.user?.username ?? (state === 'authenticating' ? '认证中' : '尚未登录') }}</strong><p>{{ state === 'authenticated' ? '已通过服务器身份认证' : session?.requiresLoginAgain ? '连接已恢复，请重新验证身份' : '凭据仅用于本次登录' }}</p><div class="card-foot">授权目录 <span>{{ session?.roots.length ?? 0 }} 个</span></div></article>
        <article class="status-card"><div class="card-label"><span>连接进程</span><span :class="['dot', { green: runtime?.agent.state === 'ready', amber: runtime?.agent.state === 'failed' }]"></span></div><strong>{{ agentLabel }}</strong><p>{{ secure ? `心跳：已发送 ${session?.heartbeat?.sent ?? 0} · 已确认 ${session?.heartbeat?.received ?? 0}` : '独立进程维护连接与心跳' }}</p><div class="card-foot">运行时长 <span>{{ runtime?.agent.uptimeSeconds ?? 0 }} 秒</span></div></article>
      </section>
      <section v-if="state === 'authenticated'" class="directory-section" aria-labelledby="directory-title" :aria-busy="directoryLoading">
        <div class="section-heading"><div><h2 id="directory-title">服务器文件空间</h2><p>仅展示当前账户可见的条目，权限由服务器实时判定。</p></div><span class="subtle-tag">安全上传与下载</span></div>
        <div class="directory-browser">
          <div class="directory-roots"><span class="directory-label">授权根目录</span><button v-for="root in session?.roots" :key="root.dirId" class="root-button" :class="{ selected: directory?.breadcrumbs[0]?.dirId === root.dirId }" :disabled="directoryLoading || !!busy" @click="browse({ action: 'open', dirId: root.dirId })">{{ root.name }}</button><span v-if="!session?.roots.length" class="directory-muted">暂无授权根目录，请联系管理员。</span></div>
          <div v-if="directory?.dirId" class="directory-toolbar">
            <nav class="directory-breadcrumbs" aria-label="已访问目录"><template v-for="(crumb, index) in directory.breadcrumbs" :key="crumb.dirId"><span v-if="index" aria-hidden="true">/</span><button :aria-current="index === directory.breadcrumbs.length - 1 ? 'location' : undefined" :disabled="directoryLoading || !!busy" @click="browse({ action: 'open', dirId: crumb.dirId })">{{ crumb.name }}</button></template></nav>
            <div class="directory-tools"><button class="secondary-button" :disabled="directoryLoading || !!busy || directory.breadcrumbs.length < 2" @click="browse({ action: 'back' })">返回上级</button><button class="secondary-button" :disabled="directoryLoading || !!busy" @click="browse({ action: 'refresh' })">刷新目录</button></div>
          </div>
          <div v-if="directory?.state === 'ready'" class="directory-permissions"><span>目录权限</span><span v-for="permission in directory.actions" :key="permission" class="permission-tag">{{ actionLabel(permission) }}</span><span v-if="!directory.actions.length">暂无操作权限</span><span class="directory-count">本页 {{ directory.entries.length }} 项 · 每页最多 20 项</span></div>
          <div v-if="directory?.state === 'ready' && directory.entries.length" class="directory-table-wrap"><table class="directory-table"><caption class="visually-hidden">当前目录的可见文件和子目录</caption><thead><tr><th scope="col">名称</th><th scope="col">大小</th><th scope="col">提交时间</th><th scope="col">可用权限</th></tr></thead><tbody><tr v-for="entry in directory.entries" :key="entry.kind === 'directory' ? entry.dirId : entry.file.fileId"><td><div class="directory-name"><svg v-if="entry.kind === 'directory'" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 7a2 2 0 0 1 2-2h5l2 3h7a2 2 0 0 1 2 2v9H3Z"/></svg><svg v-else viewBox="0 0 24 24" aria-hidden="true"><path d="M6 3h8l4 4v14H6ZM14 3v5h4M9 12h6M9 16h6"/></svg><button v-if="entry.kind === 'directory'" class="directory-open" :disabled="directoryLoading || !!busy || !entry.actions.includes('LIST')" @click="browse({ action: 'open', dirId: entry.dirId })">{{ entry.name }}</button><span v-else :title="entry.file.name">{{ entry.file.name }}</span></div></td><td :title="entry.kind === 'file' ? `${entry.file.size} 字节` : undefined">{{ entry.kind === 'file' ? formatSize(entry.file.size) : '—' }}</td><td>{{ entry.kind === 'file' ? formatTime(entry.file.committedAtMs) : '—' }}</td><td><div class="entry-permissions"><span v-for="permission in entry.actions" :key="permission" class="permission-tag">{{ actionLabel(permission) }}</span><span v-if="!entry.actions.length">—</span><button v-if="entry.kind === 'file' && entry.actions.includes('READ')" class="secondary-button" :disabled="!!busy || directoryLoading || !runtime?.capabilities.download" @click="startDownload(entry.file.fileId)">下载</button></div></td></tr></tbody></table></div>
          <div v-else class="directory-empty" role="status" aria-live="polite"><strong>{{ directoryLoading ? '正在读取目录…' : directory?.state === 'error' ? '目录暂时无法显示' : directory?.state === 'ready' ? directory.hasNext ? '本页无可见条目，可继续下一页' : '当前页没有可见条目' : '选择授权根目录开始浏览' }}</strong><p>{{ directory?.state === 'error' ? describeCode(directory.code) : directoryLoading ? '正在通过安全连接获取服务器目录信息。' : directory?.state === 'ready' ? directory.hasNext ? '权限筛选后的页面可能为空，后续页面仍可能包含可见条目。' : '目录为空，或当前账户没有可见的条目。' : '目录浏览状态保存在连接进程中，重新加载界面后可以继续。' }}</p><span v-if="directory?.state === 'error'" class="directory-error-code">{{ directory.code }}</span></div>
          <div v-if="directory?.state === 'ready'" class="directory-pagination"><span>第 {{ directory.page }} 页<span v-if="directory.hasNext"> · 还有更多内容</span></span><div><button class="secondary-button" :disabled="directoryLoading || !!busy || !directory.canPrevious" @click="browse({ action: 'previous' })">上一页</button><button class="secondary-button" :disabled="directoryLoading || !!busy || !directory.hasNext" @click="browse({ action: 'next' })">下一页</button></div></div>
          <div v-if="directoryMessage" class="notice error directory-notice" role="status">{{ directoryMessage }}</div>
        </div>
        <div v-if="runtime?.capabilities.upload && directory?.state === 'ready'" class="upload-draft">
          <div><h3>上传到「{{ directory.breadcrumbs.at(-1)?.name }}」</h3><p>{{ directory.actions.includes('WRITE') ? '每个文件最多 2 GiB。同名文件不会被覆盖，上传前可修改远端名称。' : '此目录没有写入权限。你仍可浏览获授权的内容。' }}</p></div>
          <div v-if="directory.actions.includes('WRITE')" class="upload-controls"><button class="secondary-button" :disabled="!canUpload" @click="select('source')">{{ source ? '重新选择文件' : '选择本地文件' }}</button><span class="upload-source">{{ source ? `${source.name} · ${formatSize(source.sizeBytes ?? '0')}` : '尚未选择文件' }}</span><label for="upload-name">远端文件名</label><input id="upload-name" v-model="uploadName" :disabled="!canUpload || !source" maxlength="255" placeholder="选择文件后可修改名称" /><button class="primary-button" :disabled="!canUpload || !source || !uploadName" @click="submitUpload">{{ busy === 'upload-admit' ? '正在受理…' : '上传文件' }}</button></div>
          <p class="helper-text">{{ session?.resumeEnabled ? '暂停或保存断点退出后，可重新登录并选择原源文件继续上传。' : '上传时可继续浏览目录或重新加载界面；本次连接未启用续传，重试从头开始。' }}</p>
        </div>
        <div v-if="uploadMessage" :class="['notice', { error: uploadError }]" role="status" aria-live="polite">{{ uploadMessage }}</div>
      </section>
      <div v-if="state === 'authenticated' && session?.uploadRecoveryCode" class="notice error" role="status">{{ describeCode(session.uploadRecoveryCode) }} <span class="diagnostic-code">{{ session.uploadRecoveryCode }}</span></div>
      <section v-if="state === 'authenticated' && session?.uploads.length" class="upload-tasks" aria-labelledby="tasks-title"><div class="section-heading"><div><h2 id="tasks-title">上传任务</h2><p>进度按服务器已持久化字节计算；达到 100% 后仍需完成校验与发布。</p></div><span class="subtle-tag">{{ session.uploads.length }} 项</span></div><article v-for="task in session.uploads" :key="task.operationId" class="upload-task"><div class="task-heading"><div><span class="task-direction">上传</span><strong>{{ task.name }}</strong></div><span :class="['task-phase', { success: task.phase === 'COMPLETED', failed: task.phase === 'FAILED' }]">{{ taskPhase(task.phase) }}</span></div><progress :value="taskPercent(task)" max="100" :aria-label="`${task.name} 已持久化进度`"></progress><div class="task-metrics"><span>{{ formatSize(task.durableBytes) }} / {{ formatSize(task.sizeBytes) }} · {{ taskPercent(task) }}%</span><span>{{ task.phase === 'HASHING' || task.phase === 'OPENING' ? '本地检查不计入传输进度' : `${formatSize(String(task.speedBytesPerSecond))}/s` }}</span></div><div class="task-footer"><p v-if="task.code || task.commandCode" class="task-error">{{ describeCode(task.commandCode ?? task.code) }}<span>{{ task.commandCode ?? task.code }}</span></p><p v-else>{{ task.phase === 'COMPLETED' ? '服务器已确认发布，刷新目录可查看文件。' : task.phase === 'VERIFYING' || task.phase === 'COMMITTING' ? '数据已发送，正在等待服务器确认，暂未完成。' : task.canResume ? '断点记录已保留。恢复需重新选择原源文件并核验内容。' : '任务由独立连接进程执行。' }}</p><div class="task-buttons"><button v-if="task.canPause" class="secondary-button" :disabled="taskBusy.includes(task.operationId)" @click="taskAction({ operationId: task.operationId, action: 'pause' })">暂停上传</button><button v-if="task.canResume" class="primary-button" :disabled="!!busy || taskBusy.includes(task.operationId)" @click="resumeUpload(task)">重新选择源文件并恢复</button><button v-if="task.canCancel" class="secondary-button" :disabled="taskBusy.includes(task.operationId)" @click="taskAction({ operationId: task.operationId, action: 'cancel' })">取消上传</button><button v-if="task.transferId" class="secondary-button" :disabled="!task.canRefresh || taskBusy.includes(task.operationId)" @click="taskAction({ operationId: task.operationId, action: 'refresh' })">{{ task.refreshing ? '正在查询…' : '刷新状态' }}</button><button v-if="!task.canResume && (task.phase === 'FAILED' || task.phase === 'CANCELLED')" class="secondary-button" :disabled="!!busy || directoryLoading" @click="retryUpload(task)">从头重试</button></div></div><details class="task-diagnostics"><summary>任务标识</summary><span>操作 {{ task.operationId }}</span><span v-if="task.transferId">服务端任务 {{ task.transferId }}</span></details></article></section>
      <section v-if="state === 'authenticated'" class="upload-tasks" aria-labelledby="download-tasks-title">
        <div class="section-heading"><div><h2 id="download-tasks-title">下载任务</h2><p>内容校验通过后保存；本地保存结果与服务器回执分别显示。</p></div><span class="subtle-tag">{{ session?.downloads.length ?? 0 }} 项</span></div>
        <div v-if="session?.downloadRecoveryCode" class="notice error" role="status">{{ describeCode(session.downloadRecoveryCode) }} <span class="diagnostic-code">{{ session.downloadRecoveryCode }}</span></div>
        <div v-if="downloadMessage" :class="['notice', { error: downloadError }]" role="status" aria-live="polite">{{ downloadMessage }}</div>
        <p v-if="!session?.downloads.length" class="helper-text">在服务器文件列表中点击「下载」，选择一个尚不存在的保存名称。</p>
        <article v-for="task in session?.downloads" :key="task.operationId" class="upload-task">
          <div class="task-heading"><div><span class="task-direction">下载</span><strong>{{ task.name }}</strong></div><span :class="['task-phase', { success: task.localCommitted, failed: task.phase === 'FAILED' }]">{{ downloadPhase(task) }}</span></div>
          <progress :value="downloadProgressPending(task) ? undefined : taskPercent(task)" max="100" :aria-label="`${task.name} ${downloadProgressPending(task) ? '本地进度待核验' : '本地已持久化进度'}`"></progress>
          <div class="task-metrics"><span>{{ downloadProgressPending(task) ? `进度待核验 / ${formatSize(task.sizeBytes)}` : `${formatSize(task.durableBytes)} / ${formatSize(task.sizeBytes)} · ${taskPercent(task)}%` }}</span><span>{{ formatSize(String(task.speedBytesPerSecond)) }}/s · 保存为 {{ task.localName }}</span></div>
          <div class="task-footer"><div><p>{{ task.localCommitted ? task.receiptAcknowledged ? '文件已保存，服务器已确认回执。' : '文件已保存，可稍后补发回执，无需重新下载。' : task.phase === 'RECOVERY_REQUIRED' || downloadProgressPending(task) ? '任务记录已保留。恢复前会重新核验权限、固定版本与本地残片；已保存文件只补发回执。' : task.phase === 'FAILED' || task.phase === 'CANCELLED' ? '未确认文件保存完成。从头重试会重新选择保存位置，并从 0 字节开始。' : '进度按本地已持久化字节计算，100% 后还需校验并保存。' }}</p><p v-if="task.code || task.commandCode" class="task-error">{{ describeCode(task.commandCode ?? task.code) }}<span>{{ task.commandCode ?? task.code }}</span></p></div>
            <div class="task-buttons"><button v-if="task.canPause" class="secondary-button" :disabled="taskBusy.includes(task.operationId)" @click="downloadAction({ operationId: task.operationId, action: 'pause' })">暂停下载</button><button v-if="task.canCancel" class="secondary-button" :disabled="taskBusy.includes(task.operationId)" @click="downloadAction({ operationId: task.operationId, action: 'cancel' })">{{ task.phase === 'FAILED' && !task.canRecover ? '清理任务残片' : '取消下载' }}</button><button v-if="task.canRefresh" class="secondary-button" :disabled="task.refreshing || taskBusy.includes(task.operationId)" @click="downloadAction({ operationId: task.operationId, action: 'refresh' })">{{ task.refreshing ? '正在查询…' : '刷新状态' }}</button><button v-if="task.canRecover" class="primary-button" :disabled="taskBusy.includes(task.operationId) || task.refreshing" @click="downloadAction({ operationId: task.operationId, action: 'recover' })">{{ task.localCommitted ? '补发回执' : session?.resumeEnabled ? '核验并恢复下载' : '核实本地结果' }}</button><button v-if="task.cleanupPending" class="secondary-button" :disabled="taskBusy.includes(task.operationId) || task.refreshing" @click="downloadAction({ operationId: task.operationId, action: 'cleanup' })">重试清理记录</button><button v-if="canRetryDownload(task)" class="secondary-button" :disabled="!!busy || directoryLoading || !runtime?.capabilities.download" @click="startDownload(task.file.fileId, task)">从头重试</button></div>
          </div>
          <details class="task-diagnostics"><summary>任务标识</summary><span>操作 {{ task.operationId }}</span><span v-if="task.transferId">服务端任务 {{ task.transferId }}</span></details>
        </article>
      </section>
      <section class="connection-section" aria-labelledby="connection-title">
        <div class="section-heading"><div><h2 id="connection-title">连接与登录</h2><p>按顺序完成配置导入、安全连接和账户认证。</p></div><span class="subtle-tag">本机实验环境</span></div>
        <div class="connection-grid">
          <article class="connection-card">
            <div class="step-heading"><span>01</span><h3>选择服务器</h3></div>
            <div v-if="runtime?.profile" class="profile-summary"><strong>{{ runtime.profile.displayName }}</strong><span>{{ runtime.profile.host }} : {{ runtime.profile.port }}</span><small>已导入连接配置 · 连接时校验证书</small></div>
            <div v-else class="profile-summary empty"><strong>尚未导入配置</strong><span>选择实验环境生成的 client.json</span><small>配置包含服务器地址与信任材料引用</small></div>
            <div class="button-row"><button class="secondary-button" :disabled="!canImport || !runtime" @click="importProfile">{{ busy === 'import' ? '正在导入…' : runtime?.profile ? '更换配置' : '导入配置' }}</button><button v-if="state === 'disconnected' && !retrying" class="primary-button" :disabled="!runtime?.profile || !!busy || runtime?.agent.state !== 'ready'" @click="connectProfile">建立连接</button><button v-else class="secondary-button" :disabled="state === 'logging-out'" @click="disconnect">{{ retrying || state === 'connecting' ? '停止连接' : '断开连接' }}</button></div>
            <p v-if="retrying" class="helper-text">第 {{ session?.retry.attempt }} 次重连{{ session?.retry.state === 'scheduled' ? `，约 ${retrySeconds} 秒后重试` : '正在进行' }}。恢复后需要重新登录。</p>
            <p v-else class="helper-text">{{ secure ? '连接已通过证书、主机名与吊销状态校验。' : '连接配置保留到本次应用退出，断开后可更换。' }}</p>
          </article>
          <article class="connection-card">
            <div class="step-heading"><span>02</span><h3>{{ state === 'authenticated' ? '当前账户' : '账户登录' }}</h3></div>
            <div v-if="state === 'awaiting-auth' || state === 'authenticating'">
              <div class="auth-methods" role="group" aria-label="登录方式"><button type="button" class="secondary-button" :aria-pressed="authMode === 'password'" :disabled="!!busy" @click="setAuthMode('password')">密码登录</button><button type="button" class="secondary-button" :aria-pressed="authMode === 'key'" :disabled="!!busy || !keyAuthentication?.available" @click="setAuthMode('key')">公钥登录</button></div>
            <form v-if="authMode === 'password'" class="login-form" @submit.prevent="login">
              <label for="username">用户名</label><input id="username" v-model="username" type="text" autocomplete="username" autocapitalize="none" :spellcheck="false" :disabled="!!busy" maxlength="64" placeholder="输入实验账户" />
              <label for="password">密码</label><input id="password" v-model="password" type="password" autocomplete="off" :disabled="!!busy" maxlength="1024" placeholder="输入账户密码" />
              <div class="button-row"><button type="submit" class="primary-button" :disabled="!!busy || !username || !password">{{ state === 'authenticating' ? '正在登录…' : '安全登录' }}</button><span class="form-note">密码不会保留</span></div>
            </form>
            <form v-else class="login-form" @submit.prevent="unlockKey">
              <button type="button" class="secondary-button" :disabled="!!busy || state !== 'awaiting-auth' || !keyAuthentication?.available" @click="selectKey">{{ busy === 'key-select' ? '正在选择…' : '选择登记回执与加密私钥' }}</button>
              <div v-if="keyEnrollment" class="key-summary"><strong>{{ keyEnrollment.username }}</strong><span>{{ keyAuthentication?.enrollment ? '私钥已解锁' : runtime?.keySelection?.privateKeyName }}</span><span>登记指纹</span><code>{{ keyEnrollment.fingerprint }}</code></div>
              <template v-if="runtime?.keySelection"><label for="key-passphrase">私钥口令</label><input id="key-passphrase" v-model="keyPassphrase" type="password" autocomplete="off" :disabled="!!busy" maxlength="1024" placeholder="输入本机私钥口令" /><div class="button-row"><button type="submit" class="primary-button" :disabled="!!busy || !keyPassphrase">{{ busy === 'key-unlock' ? '正在解锁…' : '解锁私钥' }}</button><span class="form-note">口令不会保留</span></div></template>
              <button v-if="keyAuthentication?.enrollment" type="button" class="primary-button" :disabled="!!busy || state !== 'awaiting-auth'" @click="loginKey">{{ state === 'authenticating' ? '正在登录…' : '使用公钥安全登录' }}</button>
              <p class="helper-text">{{ keyAuthentication?.available ? '注销、断线或退出后释放私钥；重新连接时须重新选择并解锁。' : '当前连接未提供公钥登录，请核对服务器能力或选择密码登录。' }}</p>
            </form>
            </div>
            <div v-else-if="state === 'authenticated'" class="account-summary"><div class="account-avatar" aria-hidden="true">{{ session?.user?.username.slice(0, 1).toUpperCase() }}</div><div><strong>{{ session?.user?.username }}</strong><span>服务器认证已通过</span></div><p>可访问的授权根目录</p><div class="root-list"><span v-for="root in session?.roots" :key="root.dirId">{{ root.name }}</span><span v-if="!session?.roots.length">暂无授权目录</span></div><div class="button-row"><button class="secondary-button" :disabled="!!busy" @click="logout">退出登录</button></div></div>
            <div v-else class="login-placeholder"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3"/></svg><strong>{{ state === 'logging-out' ? '正在安全退出' : '先建立安全连接' }}</strong><p>{{ state === 'logging-out' ? '正在通知服务器并释放当前会话。' : '服务器身份验证成功后，这里将显示登录表单。' }}</p></div>
          </article>
        </div>
        <div v-if="statusText" :class="['notice', { error: hasError || (session?.code && !['LOGOUT', 'USER_DISCONNECT'].includes(session.code)) }]" role="status" aria-live="polite">{{ statusText }}<span v-if="hasError && session?.code" class="diagnostic-code">{{ session.code }}</span></div>
      </section>
      <details class="diagnostics"><summary>运行信息与本地选择验证</summary><dl><div><dt>Electron / Node</dt><dd>{{ runtime?.main.electronVersion ?? '—' }} / {{ runtime?.main.nodeVersion ?? '—' }}</dd></div><div><dt>Agent PID</dt><dd>{{ runtime?.agent.pid ?? '—' }}</dd></div><div><dt>连接标识</dt><dd>{{ session?.connectionId ?? '尚无连接' }}</dd></div></dl><div class="local-tools"><button class="text-button" :disabled="!!busy" @click="select('source')">选择本地文件</button><span>{{ source?.name ?? '尚未选择' }}</span></div><p>原生选择验证仅记录本次授权，不读取文件内容或创建传输任务；授权 10 分钟后失效。</p></details>
      <footer class="page-footer"><span>SFT · 软件与系统安全实验</span><span>安全文件传输</span></footer>
    </main>
  </div>
</template>
