import { AdminError } from './admin/protocol.js';

/** The process owner must terminate on deadline; pending writes then require recovery. */
export class ShutdownDeadline {
  private stopping: Promise<void> | null = null;
  constructor(private readonly onDeadline: () => void, private readonly timeoutMs = 20000) {
    if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 20000) throw new AdminError('SHUTDOWN_BAD_OPTIONS');
  }
  stop(drain: () => Promise<void>): Promise<void> {
    if (this.stopping) return this.stopping;
    const timer = setTimeout(this.onDeadline, this.timeoutMs);
    this.stopping = (async () => { try { await drain(); } finally { clearTimeout(timer); } })();
    return this.stopping;
  }
}
