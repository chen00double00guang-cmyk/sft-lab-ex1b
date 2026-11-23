import type { DesktopSession, FileSelection, UploadInput, UploadTaskView } from "./shared.js";

/** Main-side smoke evidence comes from ordinary IPC/state, never renderer success flags. */
export class UploadSmokeTracker {
  private fixture: { selection: FileSelection; sha256: string } | null = null;
  private connectionId: string | null = null;
  private userId: string | null = null;
  private dirId: string | null = null;
  private operation: string | null = null;
  private transferId: string | null = null;
  private readonly phases = new Set<UploadTaskView["phase"]>();
  private finished = false;
  private listed = false;
  private reloaded = false;
  private listedAfterReload = false;
  private logoutRequested = false;
  private ackMs: number | null = null;

  get operationId(): string | null { return this.operation; }
  get readyToReload(): boolean { return this.finished && this.listed && !this.reloaded; }
  get complete(): boolean { return this.finished && this.listed && this.reloaded && this.listedAfterReload; }
  evidence() { return { ackMilliseconds: this.ackMs, observedStages: [...this.phases],
    selectionMode: "controlled-fixture", nativeDialogTested: false,
    durableBytes: this.fixture?.selection.sizeBytes ?? null, listedDigestMatches: this.listed,
    taskSurvivedReload: this.reloaded, listedAfterReload: this.listedAfterReload }; }
  diagnostics(session: DesktopSession) {
    const task = session.uploads.find(row => row.operationId === this.operation);
    return { sessionState: session.state, sessionMatches: session.connectionId === this.connectionId && session.user?.userId === this.userId,
      taskPresent: !!task, phase: task?.phase ?? null, errorCode: task?.code ?? null,
      sizeBytes: task?.sizeBytes ?? null, sentBytes: task?.sentBytes ?? null, durableBytes: task?.durableBytes ?? null,
      completedPreviously: this.finished, logoutRequested: this.logoutRequested };
  }
  private require(value: unknown): asserts value { if (!value) throw new Error("Upload smoke evidence mismatch"); }
  private sameSession(session: DesktopSession): void {
    this.require(session.state === "authenticated" && session.connectionId === this.connectionId && session.user?.userId === this.userId);
  }
  prepare(selection: FileSelection, sha256: string, session: DesktopSession): void {
    this.require(!this.fixture && session.state === "authenticated" && session.connectionId && session.user
      && selection.kind === "source" && selection.sizeBytes && /^[a-f0-9]{64}$/.test(sha256));
    this.fixture = { selection: { ...selection }, sha256 }; this.connectionId = session.connectionId; this.userId = session.user.userId;
  }
  admitted(input: UploadInput & {name: string}, operationId: string, elapsedMs: number, session: DesktopSession): void {
    this.sameSession(session);
    this.require(this.fixture && !this.operation && input.selectionId === this.fixture.selection.selectionId
      && input.name === this.fixture.selection.name && session.directory.dirId === input.dirId
      && session.directory.state === "ready" && session.directory.actions.includes("WRITE")
      && Number.isFinite(elapsedMs) && elapsedMs >= 0 && elapsedMs < 2_000);
    this.operation = operationId; this.dirId = input.dirId; this.ackMs = Math.round(elapsedMs);
    this.observe(session);
  }
  observe(session: DesktopSession): void {
    if (!this.operation || session.state !== "authenticated") return;
    this.sameSession(session);
    // Normal logout clears task projections before SessionClient publishes logging-out.
    if (this.logoutRequested) return;
    const task = session.uploads.find(row => row.operationId === this.operation);
    if (!task) { this.require(!this.finished); return; }
    this.require(task.name === this.fixture?.selection.name && task.dirId === this.dirId
      && task.sizeBytes === this.fixture.selection.sizeBytes && !["FAILED", "CANCELLED"].includes(task.phase));
    this.phases.add(task.phase);
    if (this.finished) this.require(task.phase === "COMPLETED" && task.transferId === this.transferId);
    if (task.phase === "COMPLETED") {
      this.require(task.transferId && task.durableBytes === task.sizeBytes && task.sentBytes === task.sizeBytes && task.code === null);
      this.transferId = task.transferId; this.finished = true;
    }
  }
  listedDirectory(session: DesktopSession): void {
    if (!this.finished) return;
    this.sameSession(session);
    if (session.directory.state !== "ready" || session.directory.dirId !== this.dirId) return;
    const entry = session.directory.entries.find(item => item.kind === "file" && item.file.name === this.fixture?.selection.name);
    if (!entry || entry.kind !== "file") return;
    this.require(entry.file.dirId === this.dirId && entry.file.size === this.fixture?.selection.sizeBytes && entry.file.sha256 === this.fixture.sha256);
    this.listed = true; if (this.reloaded) this.listedAfterReload = true;
  }
  markReload(session: DesktopSession): void {
    this.require(this.readyToReload); this.sameSession(session); this.observe(session);
    this.require(session.uploads.some(row => row.operationId === this.operation && row.phase === "COMPLETED"));
    this.reloaded = true;
  }
  markLogoutRequested(session: DesktopSession): void {
    this.require(this.complete && !this.logoutRequested); this.sameSession(session); this.observe(session);
    this.logoutRequested = true;
  }
}
