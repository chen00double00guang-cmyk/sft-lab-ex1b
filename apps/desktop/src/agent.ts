import { AgentSessionController } from "./session-controller.js";
import { actionError, type AgentCommand, type AgentMessage, type AgentRequest } from "./shared.js";

interface ParentPort {
  postMessage(message: AgentMessage): void;
  on(event: "message", listener: (event: { data: unknown }) => void): unknown;
}
const parentPort = (process as NodeJS.Process & { parentPort?: ParentPort | null }).parentPort;
if (!parentPort) throw new Error("The session agent requires an Electron utility process.");
const startedAt = new Date().toISOString();
let stopping = false;
const controller = new AgentSessionController(() => publishStatus());

function publishStatus(): void {
  if (stopping || !parentPort) return;
  parentPort.postMessage({ version: 1, type: "status", pid: process.pid, nodeVersion: process.versions.node,
    platform: process.platform, arch: process.arch, startedAt, uptimeSeconds: Math.floor(process.uptime()), session: controller.snapshot() });
}
const statusTimer = setInterval(publishStatus, 2_000);
async function shutdown(): Promise<void> {
  if (stopping) return;
  stopping = true; clearInterval(statusTimer);
  const deadline = setTimeout(() => { controller.disconnect("APP_QUIT"); process.exit(0); }, 6_500);
  try { await controller.logout(); } catch { /* A disconnected peer cannot acknowledge shutdown. */ }
  finally { clearTimeout(deadline); controller.disconnect("APP_QUIT"); process.exit(0); }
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
      case "logout": await controller.logout(); break;
      case "disconnect": controller.disconnect(); break;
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
  if (command.type === "request" && typeof command.requestId === "string" && /^[0-9a-f-]{36}$/.test(command.requestId)) void request(command);
});
process.on("SIGTERM", () => { void shutdown(); });
process.on("SIGINT", () => { void shutdown(); });
publishStatus();
