import type { TransferFile } from "../../../packages/protocol/src/index.js";
import type { DesktopSession, DownloadTaskView, FileSelection } from "./shared.js";

/** Main observes ordinary IPC/state and separately rereads the saved file. Renderer claims are insufficient. */
export class DownloadSmokeTracker {
  private selection: FileSelection | null = null;
  private file: TransferFile | null = null;
  private connectionId: string | null = null;
  private userId: string | null = null;
  private operation: string | null = null;
  private transferId: string | null = null;
  private readonly phases = new Set<DownloadTaskView["phase"]>();
  private finished = false;
  private verified = false;
  private reloaded = false;
  private listedAfterReload = false;
  private logoutRequested = false;
  private ackMs: number | null = null;

  get operationId(): string | null { return this.operation; }
  get needsLocalVerification(): boolean { return this.finished && !this.verified; }
  get readyToReload(): boolean { return this.finished && this.verified && !this.reloaded; }
  get complete(): boolean { return this.finished && this.verified && this.reloaded && this.listedAfterReload; }
  evidence() {
    return { ackMilliseconds: this.ackMs, observedStages: [...this.phases], selectionMode: "controlled-fixture",
      nativeDialogTested: false, durableBytes: this.file?.size ?? null, localDigestMatches: this.verified,
      receiptAcknowledged: this.finished, taskSurvivedReload: this.reloaded, listedAfterReload: this.listedAfterReload };
  }
  diagnostics(session: DesktopSession) {
    const task = session.downloads.find(row => row.operationId === this.operation);
    return { sessionState: session.state, sessionMatches: session.connectionId === this.connectionId && session.user?.userId === this.userId,
      taskPresent: !!task, phase: task?.phase ?? null, errorCode: task?.code ?? null,
      sizeBytes: task?.sizeBytes ?? null, receivedBytes: task?.receivedBytes ?? null, durableBytes: task?.durableBytes ?? null,
      localCommitted: task?.localCommitted ?? false, receiptAcknowledged: task?.receiptAcknowledged ?? false,
      completedPreviously: this.finished, localVerified: this.verified, logoutRequested: this.logoutRequested };
  }
  private require(value: unknown): asserts value { if (!value) throw new Error("Download smoke evidence mismatch"); }
  private sameSession(session: DesktopSession): void {
    this.require(session.state === "authenticated" && session.connectionId === this.connectionId && session.user?.userId === this.userId);
  }
  private listedFile(session: DesktopSession): void {
    this.require(this.file && session.directory.state === "ready" && session.directory.dirId === this.file.dirId);
    const entry = session.directory.entries.find(item => item.kind === "file" && item.file.fileId === this.file?.fileId);
    this.require(entry?.kind === "file" && entry.actions.includes("READ"));
    for (const key of Object.keys(this.file) as (keyof TransferFile)[]) this.require(entry.file[key] === this.file[key]);
  }
  prepare(selection: FileSelection, file: TransferFile, session: DesktopSession): void {
    this.require(!this.selection && session.state === "authenticated" && session.connectionId && session.user
      && selection.kind === "destination" && selection.name && /^[a-f0-9]{64}$/.test(file.sha256));
    this.selection = { ...selection }; this.file = { ...file };
    this.connectionId = session.connectionId; this.userId = session.user.userId;
    this.listedFile(session);
  }
  admitted(input: { selectionId: string; fileId: string }, operationId: string, elapsedMs: number, session: DesktopSession): void {
    this.sameSession(session);
    this.require(this.selection && this.file && !this.operation && input.selectionId === this.selection.selectionId
      && input.fileId === this.file.fileId && Number.isFinite(elapsedMs) && elapsedMs >= 0 && elapsedMs < 2_000);
    this.listedFile(session); this.operation = operationId; this.ackMs = Math.round(elapsedMs); this.observe(session);
  }
  observe(session: DesktopSession): void {
    if (!this.operation || session.state !== "authenticated") return;
    this.sameSession(session);
    if (this.logoutRequested) return;
    const task = session.downloads.find(row => row.operationId === this.operation);
    if (!task) { this.require(!this.finished); return; }
    this.require(task.direction === "download" && task.name === this.file?.name && task.localName === this.selection?.name
      && task.sizeBytes === this.file?.size && !["FAILED", "CANCELLED", "RECOVERY_REQUIRED"].includes(task.phase));
    this.phases.add(task.phase);
    if (this.finished) this.require(task.phase === "COMPLETED" && task.transferId === this.transferId);
    if (task.phase === "COMPLETED") {
      this.require(task.transferId && task.receivedBytes === task.sizeBytes && task.durableBytes === task.sizeBytes
        && task.localCommitted && task.receiptAcknowledged && task.code === null);
      this.transferId = task.transferId; this.finished = true;
    }
  }
  markLocalVerified(bytes: number, sha256: string): void {
    this.require(this.finished && this.file && Number.isSafeInteger(bytes) && bytes >= 0
      && String(bytes) === this.file.size && sha256 === this.file.sha256);
    this.verified = true;
  }
  markReload(session: DesktopSession): void {
    this.require(this.readyToReload); this.sameSession(session); this.observe(session);
    this.require(session.downloads.some(row => row.operationId === this.operation && row.phase === "COMPLETED"));
    this.reloaded = true;
  }
  listedDirectory(session: DesktopSession): void {
    if (!this.reloaded) return;
    this.sameSession(session); this.observe(session);
    if (session.directory.state !== "ready" || session.directory.dirId !== this.file?.dirId
      || !session.directory.entries.some(entry => entry.kind === "file" && entry.file.fileId === this.file?.fileId)) return;
    this.listedFile(session); this.listedAfterReload = true;
  }
  markLogoutRequested(session: DesktopSession): void {
    this.require(this.complete && !this.logoutRequested); this.sameSession(session); this.observe(session); this.logoutRequested = true;
  }
}
