import type { AgentCommand, AgentStatusMessage } from "./shared.js";

interface ParentPort {
  postMessage(message: AgentStatusMessage): void;
  on(event: "message", listener: (event: { data: unknown }) => void): unknown;
}

const parentPort = (process as NodeJS.Process & { parentPort?: ParentPort | null }).parentPort;
if (!parentPort) throw new Error("The G0 agent requires an Electron utility process.");

const startedAt = new Date().toISOString();
let stopping = false;

function publishStatus(): void {
  if (stopping || !parentPort) return;
  parentPort.postMessage({
    version: 1,
    type: "status",
    pid: process.pid,
    nodeVersion: process.versions.node,
    platform: process.platform,
    arch: process.arch,
    startedAt,
    uptimeSeconds: Math.floor(process.uptime()),
  });
}

const statusTimer = setInterval(publishStatus, 2_000);

function shutdown(): void {
  if (stopping) return;
  stopping = true;
  clearInterval(statusTimer);
  // G0 owns no network connection, transfer, or open user file.
  process.exit(0);
}

parentPort.on("message", ({ data }) => {
  if (typeof data !== "object" || data === null) return;
  const command = data as Partial<AgentCommand>;
  if (command.version !== 1) return;
  if (command.type === "shutdown") shutdown();
  if (command.type === "probe") publishStatus();
});

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
publishStatus();
