import { safeCode } from "./shared.js";

export interface CheckpointResult { saved: boolean; code: string | null }
interface CheckpointOptions {
  timeoutMs: number;
  setTimer?: (callback: () => void, ms: number) => ReturnType<typeof setTimeout>;
  clearTimer?: (timer: ReturnType<typeof setTimeout>) => void;
}
/** A timeout is an uncertain save, even if the abandoned drain later succeeds. */
export async function saveCheckpoints(drain: () => Promise<void>, interrupt: () => void, options: CheckpointOptions): Promise<CheckpointResult> {
  const schedule = options.setTimer ?? setTimeout, clear = options.clearTimer ?? clearTimeout;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<CheckpointResult>(resolve => {
    timer = schedule(() => resolve({ saved: false, code: "SAVE_TIMEOUT" }), options.timeoutMs);
  });
  const result = await Promise.race([deadline, Promise.resolve().then(drain).then(
    (): CheckpointResult => ({ saved: true, code: null }),
    (error: unknown): CheckpointResult => ({ saved: false, code: safeCode(error, "SAVE_UNCONFIRMED") }),
  )]);
  if (timer !== undefined) clear(timer);
  if (!result.saved) interrupt();
  return result;
}
