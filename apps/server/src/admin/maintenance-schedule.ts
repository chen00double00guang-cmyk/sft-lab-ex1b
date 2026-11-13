/** Trusted clock injection is for deterministic tests, never a service option. */
export interface MaintenanceClock { now(): number; after(ms: number, callback: () => void): () => void }
const clock: MaintenanceClock = { now: () => performance.now(), after: (ms, callback) => {
  const timer = setTimeout(callback, ms); timer.unref(); return () => clearTimeout(timer);
} };

export class MaintenanceSchedule {
  private started = false;
  private closing = false;
  private cancel: (() => void) | null = null;
  private due: number | null = null;
  private running: Promise<void> | null = null;
  private completed = 0;
  private failures = 0;
  private lastCode: string | null = null;
  constructor(private readonly intervalMs: number, private readonly action: () => Promise<unknown>, private readonly onError: (code: string) => void = () => {},
    private readonly time: MaintenanceClock = clock, private readonly failureCode = 'MAINTENANCE_FAILED') {}
  stats() { return { started: this.started, closing: this.closing, running: this.running !== null, intervalMs: this.intervalMs,
    nextInMs: this.due === null ? null : Math.max(0, Math.ceil(this.due - this.time.now())), completed: this.completed, failures: this.failures, lastCode: this.lastCode }; }
  start(): void { if (this.started || this.closing) return; this.started = true; this.arm(); }
  private arm(): void {
    if (this.closing) return;
    this.due = this.time.now() + this.intervalMs;
    this.cancel = this.time.after(this.intervalMs, () => {
      this.cancel = null; this.due = null; if (this.closing || this.running) return;
      const job = this.run(); this.running = job;
      void job.finally(() => { if (this.running === job) this.running = null; this.arm(); }).catch(() => {});
    });
  }
  private async run(): Promise<void> {
    try {
      // Yield once so close() can reject admission of a tick that has not started.
      await Promise.resolve(); if (this.closing) return;
      await this.action(); this.completed++; this.lastCode = 'OK';
    } catch (error) {
      const value: unknown = error && typeof error === 'object' && 'code' in error ? error.code : null;
      const code = typeof value === 'string' && /^[A-Z][A-Z0-9_]{0,63}$/.test(value) ? value : this.failureCode;
      this.failures++; this.lastCode = code;
      try { this.onError(code); } catch { /* Reporting must not lose the next bounded tick. */ }
    }
  }
  stop(): void { this.closing = true; this.cancel?.(); this.cancel = null; this.due = null; }
  async close(): Promise<void> { this.stop(); await this.running; }
}
