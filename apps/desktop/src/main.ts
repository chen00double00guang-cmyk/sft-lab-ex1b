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
import { randomUUID } from "node:crypto";
import { lstat, readFile, readdir, realpath } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  IPC,
  isAgentStatusMessage,
  type AgentRuntime,
  type FileSelection,
  type RuntimeSnapshot,
  type SelectionResult,
} from "./shared.js";

const APP_URL = "app://bundle/index.html";
const APP_ORIGIN = "app://bundle";
const outputDirectory = path.dirname(fileURLToPath(import.meta.url));
const rendererDirectory = path.join(outputDirectory, "renderer");
const smokeMode = process.env.SFT_SMOKE === "1";
const SELECTION_TTL_MS = 10 * 60_000;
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

interface SelectionGrant {
  selection: FileSelection;
  selectedPath: string;
  identity: { dev: string; ino: string };
  expiresAt: number;
}

let window: BrowserWindow | null = null;
let agent: UtilityProcess | null = null;
let shuttingDown = false;
let shutdownComplete = false;
let rendererReady = false;
let smokeReported = false;
let revision = 0;
let dialogOpen = false;
let exitCode = 0;
let restartTimer: ReturnType<typeof setTimeout> | null = null;
let startupTimer: ReturnType<typeof setTimeout> | null = null;
let smokeTimer: ReturnType<typeof setTimeout> | null = null;
const restartTimes: number[] = [];
const selections = new Map<string, SelectionGrant>();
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
    stage: "G0",
    connection: "not-connected",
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
      authentication: false,
      fileTransfer: false,
      tlsConnection: false,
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
  if (!smokeMode || smokeReported || !rendererReady || agentRuntime.state !== "ready") return;
  smokeReported = true;
  if (smokeTimer) clearTimeout(smokeTimer);
  process.stdout.write(`SFT_SMOKE ${JSON.stringify({
    result: "g0-runtime-ready",
    rendererReady: true,
    connection: "not-connected",
    transfersStarted: 0,
    runtime: snapshot(),
  })}\n`);
  app.quit();
}

function failSmoke(code: string): void {
  if (!smokeMode || smokeReported) return;
  smokeReported = true;
  exitCode = 1;
  process.stdout.write(`SFT_SMOKE ${JSON.stringify({ result: "failed", code })}\n`);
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
  const now = Date.now();
  for (const [key, grant] of selections) if (grant.expiresAt <= now) selections.delete(key);
}

async function chooseFile(kind: FileSelection["kind"]): Promise<SelectionResult> {
  if (!window || window.isDestroyed() || shuttingDown) {
    return { status: "error", code: "UNAVAILABLE", message: "窗口暂不可用，请重新打开应用。" };
  }
  pruneSelections();
  if (dialogOpen || selections.size >= MAX_SELECTIONS) {
    return { status: "error", code: "BUSY", message: "请先完成当前选择，或清除已有选择后再试。" };
  }
  dialogOpen = true;
  try {
    let selectedPath: string;
    if (kind === "source") {
      const result = await dialog.showOpenDialog(window, {
        title: "选择本地文件 · G0 能力验证",
        buttonLabel: "选择文件",
        properties: ["openFile", "dontAddToRecent"],
      });
      if (result.canceled || !result.filePaths[0]) return { status: "cancelled" };
      selectedPath = result.filePaths[0];
    } else {
      const result = await dialog.showSaveDialog(window, {
        title: "选择保存位置 · 此步骤不会创建文件",
        buttonLabel: "选择位置",
        defaultPath: "实验文件.bin",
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
    const checkedPath = kind === "source" ? selectedPath : path.dirname(selectedPath);
    const info = await lstat(checkedPath, { bigint: true });
    if (info.isSymbolicLink() || (kind === "source" ? !info.isFile() : !info.isDirectory())) {
      return {
        status: "error",
        code: "INVALID_FILE",
        message: "请选择普通文件，或位于本地普通目录中的保存位置。",
      };
    }
    const canonical = await realpath(checkedPath);
    const expiresAt = Date.now() + SELECTION_TTL_MS;
    const selection: FileSelection = {
      selectionId: randomUUID(),
      kind,
      name: path.basename(selectedPath),
      sizeBytes: kind === "source" ? info.size.toString() : null,
      expiresAt: new Date(expiresAt).toISOString(),
    };
    selections.set(selection.selectionId, {
      selection,
      selectedPath: kind === "source" ? canonical : path.join(canonical, selection.name),
      identity: { dev: info.dev.toString(), ino: info.ino.toString() },
      expiresAt,
    });
    return { status: "selected", selection };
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
  ipcMain.handle(IPC.selectSource, (event, ...args: unknown[]) => {
    validateInvocation(event, args);
    return chooseFile("source");
  });
  ipcMain.handle(IPC.selectDestination, (event, ...args: unknown[]) => {
    validateInvocation(event, args);
    return chooseFile("destination");
  });
  ipcMain.handle(IPC.releaseSelection, (event, ...args: unknown[]) => {
    validateInvocation(event, args, 1);
    const id = args[0];
    if (typeof id !== "string" || !/^[0-9a-f-]{36}$/.test(id)) throw new Error("Invalid selection.");
    return selections.delete(id);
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
  const child = utilityProcess.fork(path.join(outputDirectory, "agent.js"), [], {
    serviceName: "SFT G0 Agent",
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
    if (agent === child && agentRuntime.state !== "ready") child.kill();
  }, 10_000);
  child.on("message", (message: unknown) => {
    if (agent !== child || shuttingDown || !isAgentStatusMessage(message) || message.pid !== child.pid) return;
    if (startupTimer) clearTimeout(startupTimer);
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
    if (agent !== child) return;
    agent = null;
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
  shuttingDown = true;
  if (restartTimer) clearTimeout(restartTimer);
  if (startupTimer) clearTimeout(startupTimer);
  if (smokeTimer) clearTimeout(smokeTimer);
  selections.clear();
  const child = agent;
  if (child) {
    await new Promise<void>((resolve) => {
      const hardStop = setTimeout(() => {
        child.kill();
      }, 1_500);
      const deadline = setTimeout(() => {
        child.kill();
        exitCode = 1;
        resolve();
      }, 4_000);
      child.once("exit", () => {
        clearTimeout(hardStop);
        clearTimeout(deadline);
        resolve();
      });
      try {
        child.postMessage({ version: 1, type: "shutdown" });
      } catch {
        child.kill();
      }
    });
  }
  shutdownComplete = true;
  app.exit(exitCode);
}

async function createWindow(): Promise<void> {
  const assets = await rendererAssets();
  const isolatedSession = session.fromPartition("sft-g0");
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
    },
  });
  window.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  window.webContents.on("will-navigate", (event) => event.preventDefault());
  window.webContents.on("will-attach-webview", (event) => event.preventDefault());
  window.webContents.on("did-start-loading", () => { rendererReady = false; });
  window.webContents.on("render-process-gone", () => {
    rendererReady = false;
    failSmoke("RENDERER_EXITED");
  });
  window.webContents.on("did-fail-load", (_event, code, _description, _url, mainFrame) => {
    if (mainFrame && code !== -3) failSmoke("RENDERER_LOAD_FAILED");
  });
  window.once("ready-to-show", () => { if (!smokeMode) window?.show(); });
  window.on("closed", () => { window = null; });
  await window.loadURL(APP_URL);
}

app.setName("SFT 安全文件传输");
app.on("before-quit", (event) => {
  if (shutdownComplete) return;
  event.preventDefault();
  void shutdownAndQuit();
});
app.on("window-all-closed", () => app.quit());
process.on("SIGINT", () => app.quit());
process.on("SIGTERM", () => app.quit());

void app.whenReady().then(async () => {
  Menu.setApplicationMenu(Menu.buildFromTemplate([
    { label: app.name, submenu: [{ role: "about" }, { type: "separator" }, { role: "quit", label: "退出 SFT" }] },
    { label: "编辑", submenu: [{ role: "copy", label: "复制" }, { role: "selectAll", label: "全选" }] },
    { label: "窗口", submenu: [{ role: "reload", label: "重新加载界面" }, { role: "minimize", label: "最小化" }] },
  ]));
  registerIpc();
  if (smokeMode) smokeTimer = setTimeout(() => failSmoke("STARTUP_TIMEOUT"), 20_000);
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
