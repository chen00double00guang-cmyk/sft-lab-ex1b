import type { TransferFile } from "../../../packages/protocol/src/index.js";
import type { DesktopSession, DownloadTaskView } from "./shared.js";

export function canRetryDownload(task: DownloadTaskView): boolean {
  return task.canRetry && ["FAILED", "CANCELLED"].includes(task.phase) && !task.localCommitted && !task.receiptAcknowledged
    && !task.canRecover && !task.cleanupPending && !task.refreshing;
}
function fail(code: string): never { throw Object.assign(new Error(code), { code }); }
/** Main resolves an old task against its own current READ listing before native Save As. */
export function resolveDownloadRetry(session: DesktopSession, operationId: string): TransferFile {
  if (session.state !== "authenticated") fail("AUTH_REQUIRED");
  const task = session.downloads.find(task => task.operationId === operationId);
  if (!task || !canRetryDownload(task)) fail("DOWNLOAD_RETRY_UNAVAILABLE");
  if (session.directory.state !== "ready" || session.directory.dirId !== task.file.dirId) fail("DOWNLOAD_RETRY_DIRECTORY");
  const entry = session.directory.entries.find(entry => entry.kind === "file" && entry.file.fileId === task.file.fileId);
  if (entry?.kind !== "file") fail("DOWNLOAD_RETRY_DIRECTORY");
  if (!entry.actions.includes("READ")) fail("DOWNLOAD_RETRY_CHANGED");
  const fields: (keyof TransferFile)[] = ["fileId", "dirId", "objectId", "version", "name", "size", "sha256", "committedAtMs"];
  if (fields.some(field => entry.file[field] !== task.file[field])) fail("DOWNLOAD_RETRY_CHANGED");
  return structuredClone(entry.file);
}
