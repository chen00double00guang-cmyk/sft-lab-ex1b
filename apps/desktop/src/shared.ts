export const IPC = {
  snapshot: "sft:g0:snapshot",
  statusChanged: "sft:g0:status-changed",
  rendererReady: "sft:g0:renderer-ready",
  selectSource: "sft:g0:select-source",
  selectDestination: "sft:g0:select-destination",
  releaseSelection: "sft:g0:release-selection",
} as const;

export type AgentState = "starting" | "ready" | "restarting" | "failed" | "stopped";

export interface AgentRuntime {
  state: AgentState;
  pid: number | null;
  nodeVersion: string | null;
  platform: string | null;
  arch: string | null;
  startedAt: string | null;
  uptimeSeconds: number;
  restartCount: number;
}

export interface RuntimeSnapshot {
  schemaVersion: 1;
  revision: number;
  stage: "G0";
  connection: "not-connected";
  main: {
    pid: number;
    electronVersion: string;
    nodeVersion: string;
    chromiumVersion: string;
    platform: string;
    arch: string;
  };
  agent: AgentRuntime;
  security: {
    sandbox: true;
    contextIsolation: true;
    nodeIntegration: false;
    packagedContentOnly: true;
  };
  capabilities: {
    nativeFileSelection: true;
    authentication: false;
    fileTransfer: false;
    tlsConnection: false;
  };
}

export interface FileSelection {
  selectionId: string;
  kind: "source" | "destination";
  name: string;
  sizeBytes: string | null;
  expiresAt: string;
}

export type SelectionResult =
  | { status: "selected"; selection: FileSelection }
  | { status: "cancelled" }
  | {
      status: "error";
      code: "BUSY" | "INVALID_FILE" | "LOCAL_CONFLICT" | "UNAVAILABLE";
      message: string;
    };

export interface DesktopApi {
  getSnapshot(): Promise<RuntimeSnapshot>;
  rendererReady(): Promise<void>;
  selectSource(): Promise<SelectionResult>;
  selectDestination(): Promise<SelectionResult>;
  releaseSelection(selectionId: string): Promise<boolean>;
  onStatusChanged(listener: (snapshot: RuntimeSnapshot) => void): () => void;
}

export interface AgentStatusMessage {
  version: 1;
  type: "status";
  pid: number;
  nodeVersion: string;
  platform: string;
  arch: string;
  startedAt: string;
  uptimeSeconds: number;
}

export type AgentCommand = { version: 1; type: "probe" | "shutdown" };

export function isAgentStatusMessage(value: unknown): value is AgentStatusMessage {
  if (typeof value !== "object" || value === null) return false;
  const message = value as Record<string, unknown>;
  return (
    message.version === 1 &&
    message.type === "status" &&
    typeof message.pid === "number" &&
    Number.isSafeInteger(message.pid) &&
    message.pid > 0 &&
    typeof message.nodeVersion === "string" &&
    typeof message.platform === "string" &&
    typeof message.arch === "string" &&
    typeof message.startedAt === "string" &&
    typeof message.uptimeSeconds === "number" &&
    Number.isFinite(message.uptimeSeconds) &&
    message.uptimeSeconds >= 0
  );
}
