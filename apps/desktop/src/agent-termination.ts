export interface TerminationTarget {
  pid(): number | undefined;
  isCurrent(): boolean;
  requestStop(): void;
  onExit(listener: () => void): () => void;
}
export interface TerminationOptions {
  forceKill(pid: number): void;
  graceMs: number;
  confirmMs: number;
  setTimer?: (callback: () => void, ms: number) => ReturnType<typeof setTimeout>;
  clearTimer?: (timer: ReturnType<typeof setTimeout>) => void;
}
export interface TerminationResult { exited: boolean; forced: boolean }

/** The parent clock works even when the utility event loop cannot process SIGTERM. */
export function terminateOwnedAgent(target: TerminationTarget, options: TerminationOptions): Promise<TerminationResult> {
  const ownedPid = target.pid();
  const setTimer = options.setTimer ?? setTimeout;
  const clearTimer = options.clearTimer ?? clearTimeout;
  return new Promise(resolve => {
    let completed = false;
    let forced = false;
    const handles: { grace?: ReturnType<typeof setTimeout>; confirmation?: ReturnType<typeof setTimeout>; unsubscribe?: () => void } = {};
    const finish = (exited: boolean): void => {
      if (completed) return;
      completed = true;
      if (handles.grace !== undefined) clearTimer(handles.grace);
      if (handles.confirmation !== undefined) clearTimer(handles.confirmation);
      handles.unsubscribe?.();
      resolve({ exited, forced });
    };
    handles.unsubscribe = target.onExit(() => finish(true));
    if (completed) { handles.unsubscribe(); return; }
    handles.grace = setTimer(() => {
      if (completed || !target.isCurrent() || target.pid() !== ownedPid || !Number.isSafeInteger(ownedPid) || !ownedPid || ownedPid <= 0) return;
      try { forced = true; options.forceKill(ownedPid); }
      catch { forced = false; /* The deadline reports failure unless an actual exit is observed. */ }
    }, options.graceMs);
    handles.confirmation = setTimer(() => finish(false), options.graceMs + options.confirmMs);
    if (target.isCurrent()) {
      try { target.requestStop(); }
      catch { /* The independent parent deadline still escalates to SIGKILL. */ }
    }
  });
}
