import { AgentSessionController } from "./session-controller.js";
import { DownloadTaskIndex } from "./download-index.js";
import { actionError, safeCode, validDirectoryCommand, validDirectoryId, type AgentCommand, type AgentMessage, type AgentRequest } from "./shared.js";

interface ParentPort {
  postMessage(message: AgentMessage): void;
  on(event: "message", listener: (event: { data: unknown }) => void): unknown;
}
const parentPort = (process as NodeJS.Process & { parentPort?: ParentPort | null }).parentPort;
if (!parentPort) throw new Error("The session agent requires an Electron utility process.");
const startedAt = new Date().toISOString();
let stopping = false;
let downloadIndex: DownloadTaskIndex | undefined;
let downloadIndexCode: string | undefined;
try {
  const indexRoot = process.argv.find(argument => argument.startsWith("--task-index="))?.slice("--task-index=".length);
  if (!indexRoot) throw Object.assign(new Error("Missing private task index"), { code: "TASK_INDEX_UNAVAILABLE" });
  downloadIndex = await DownloadTaskIndex.open(indexRoot);
} catch (error) { downloadIndexCode = safeCode(error, "TASK_INDEX_UNAVAILABLE"); }
const controller = new AgentSessionController(() => publishStatus(), { ...(downloadIndex ? { downloadIndex, uploadIndex: downloadIndex } : {}),
  enableResume: true,
  enableKeyAuth: true,
  ...(downloadIndexCode ? { downloadIndexCode } : {}) });

function publishStatus(): void {
  if (stopping || !parentPort) return;
  parentPort.postMessage({ version: 1, type: "status", pid: process.pid, nodeVersion: process.versions.node,
    platform: process.platform, arch: process.arch, startedAt, uptimeSeconds: Math.floor(process.uptime()), session: controller.snapshot() });
}
const statusTimer = setInterval(publishStatus, 2_000);
async function shutdown(): Promise<void> {
  if (stopping) return;
  stopping = true; clearInterval(statusTimer);
  let result = { saved: false, code: "SAVE_UNCONFIRMED" as string | null };
  const report = (): void => parentPort!.postMessage({ version: 1, type: "shutdown-result", pid: process.pid, ...result });
  const deadline = setTimeout(() => {
    result = { saved: false, code: "SAVE_TIMEOUT" }; report(); controller.disconnect("APP_QUIT"); process.exit(1);
  }, 9_000);
  try {
    result = await controller.saveForExit();
    try { await controller.logout(); } catch { /* Durable pauses remain valid if LOGOUT cannot be acknowledged. */ }
    controller.disconnect("APP_QUIT"); await controller.close();
  } catch (error) { result = { saved: false, code: safeCode(error, "SAVE_UNCONFIRMED") }; }
  finally { clearTimeout(deadline); report(); process.exit(result.saved ? 0 : 1); }
}
async function request(command: AgentRequest): Promise<void> {
  if (stopping || !parentPort) return;
  try {
    switch (command.operation) {
      case "connect": await controller.connect(command.profile); break;
      case "login": {
        const pending = controller.login(command.username, command.password);
        command.password = "";
        await pending; break;
      }
      case "unlock-key": {
        const pending = controller.unlockKey(command.key, command.passphrase);
        if (command.passphrase instanceof Uint8Array) command.passphrase.fill(0);
        await pending; break;
      }
      case "login-key": await controller.loginKey(); break;
      case "lock-key": await controller.lockKey(); break;
      case "logout": await controller.logout(); break;
      case "disconnect": controller.disconnect(); break;
      case "directory": {
        if (!validDirectoryCommand(command.command)) throw Object.assign(new Error("Invalid directory command"), { code: "INVALID_DIRECTORY" });
        await controller.browseDirectory(command.command); break;
      }
      case "upload": controller.acceptUpload(command.upload); break;
      case 'preview': await controller.preview(command.download);break;
      case 'file-control': await controller.controlFile(command.command);break;
      case 'close-preview': await controller.closePreview(command.token);break;
      case "resume-upload": controller.resumeUpload(command.upload); break;
      case "download": controller.acceptDownload(command.download); break;
      case "download-task": controller.downloadCommand(command.command); break;
      case "task": controller.taskCommand(command.command); break;
      default: throw Object.assign(new Error("Invalid request"), { code: "INVALID_INPUT" });
    }
    parentPort.postMessage({ version: 1, type: "reply", requestId: command.requestId, result: { status: "ok" } });
  } catch (error) {
    parentPort.postMessage({ version: 1, type: "reply", requestId: command.requestId, result: actionError(error) });
  }
}
parentPort.on("message", ({ data }) => {
  if (typeof data !== "object" || data === null) return;
  const command = data as AgentCommand;
  if (command.version !== 1) return;
  if (command.type === "shutdown") void shutdown();
  if (command.type === "probe") publishStatus();
  if (command.type === "request" && validDirectoryId(command.requestId)) void request(command);
});
process.on("SIGTERM", () => { void shutdown(); });
process.on("SIGINT", () => { void shutdown(); });
publishStatus();
