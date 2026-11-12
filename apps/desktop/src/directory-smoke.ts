import type { DesktopSession, DirectoryCommand } from "./shared.js";

/** Records successful normal IPC operations only. No credentials or filesystem paths are retained. */
export class DirectorySmokeTracker {
  private step = 0;
  private rootId: string | null = null;
  private connectionId: string | null = null;
  private userId: string | null = null;
  private reloaded = false;

  get readyToReload(): boolean { return this.step === 4 && !this.reloaded; }
  get complete(): boolean { return this.step === 5 && this.reloaded; }

  private require(value: unknown): asserts value {
    if (!value) throw new Error("Directory smoke evidence mismatch");
  }
  private sameSession(session: DesktopSession): void {
    this.require(session.state === "authenticated" && session.connectionId === this.connectionId && session.user?.userId === this.userId);
  }
  private atRoot(session: DesktopSession): void {
    const directory = session.directory;
    this.require(directory.state === "ready" && directory.dirId === this.rootId && directory.breadcrumbs.length === 1
      && directory.breadcrumbs[0]?.dirId === this.rootId && directory.page === 1);
  }
  record(command: DirectoryCommand, before: DesktopSession, after: DesktopSession): void {
    this.require(before.state === "authenticated" && before.connectionId && before.user);
    if (this.step === 0) {
      this.require(command.action === "open" && before.roots.some(root => root.dirId === command.dirId));
      this.rootId = command.dirId; this.connectionId = before.connectionId; this.userId = before.user.userId;
    }
    this.sameSession(before); this.sameSession(after);
    const directory = after.directory;
    this.require(directory.state === "ready" && directory.actions.includes("LIST"));
    if (this.step === 0) this.atRoot(after);
    else if (this.step === 1) {
      this.atRoot(before);
      this.require(command.action === "open" && command.dirId !== this.rootId && before.directory.entries.some(entry =>
        entry.kind === "directory" && entry.dirId === command.dirId && entry.actions.includes("LIST")));
      this.require(directory.dirId === command.dirId && directory.breadcrumbs.length === 2
        && directory.breadcrumbs[0]?.dirId === this.rootId && directory.breadcrumbs[1]?.dirId === command.dirId);
    } else if (this.step === 2) { this.require(command.action === "back"); this.atRoot(after); }
    else if (this.step === 3 || this.step === 4) {
      this.require(command.action === "refresh" && (this.step === 3 ? !this.reloaded : this.reloaded));
      this.atRoot(before); this.atRoot(after);
    } else this.require(false);
    this.step += 1;
  }
  markReload(session: DesktopSession): void {
    this.require(this.readyToReload); this.sameSession(session); this.atRoot(session); this.reloaded = true;
  }
}
