import { AdminError } from './protocol.js';

/** A known ordinary refusal whose transaction did not change persistent state. */
export class MaintenanceRefusal extends AdminError {
  constructor(code: string) {
    super(/^[A-Z][A-Z0-9_]{0,63}$/.test(code) ? code : 'ADMIN_OPERATION_REFUSED');
  }
}
export interface WriteFence {
  /** Join bounded local work, including work admitted before the fence. */
  drain(): Promise<void>;
  /** Called only after persistence, drain and any required receipt succeed. */
  release(): void;
}
export type MaintenanceWrite<T> = { execute(): Promise<T>; preflight?(): Promise<void> } & (
  // Fenced mutations must explicitly supply their independent receipt writer.
  { fence(): WriteFence; record(result: T): Promise<void> }
  // Storage lifecycle mutations carry their durable intent/audit in SQLite.
  | { durability: 'database'; fence(): WriteFence; record?: never }
  | { fence?: never; record?(result: T): Promise<void> }
);
interface Job {
  execute(): Promise<unknown>;
  resolve(value: unknown): void;
  reject(error: unknown): void;
}

/** One bounded write ordering point. Read probes remain independent of this lane. */
export class MaintenanceCoordinator {
  private readonly queue: Job[] = [];
  private running = false;
  private accepting = 0;
  private maintenance = false;
  private closing = false;
  private exclusive = false;
  private closePromise: Promise<void> | null = null;
  private resolveIdle: (() => void) | null = null;
  constructor(private readonly options: { limit?: number; onMaintenance?(): void } = {}) {
    if (!Number.isInteger(options.limit ?? 16) || (options.limit ?? 16) < 1 || (options.limit ?? 16) > 16) throw new AdminError('ADMIN_BAD_OPTIONS');
  }
  stats() { return { running: Number(this.running), queued: this.queue.length,
    pending: this.queue.length + Number(this.running) + this.accepting, limit: this.options.limit ?? 16, maintenance: this.maintenance, closing: this.closing, exclusive: this.exclusive }; }

  submit<T>(operation: MaintenanceWrite<T>, options: { signal?: AbortSignal } = {}): Promise<T> {
    if (this.closing) return Promise.reject(new AdminError('SERVICE_MAINTENANCE'));
    if (this.maintenance) return Promise.reject(new AdminError('ADMIN_MAINTENANCE_REQUIRED'));
    if (this.exclusive) return Promise.reject(new AdminError('BACKUP_BUSY'));
    if (options.signal?.aborted) return Promise.reject(new AdminError('ADMIN_ABORTED'));
    if (this.accepting || this.stats().pending >= (this.options.limit ?? 16)) return Promise.reject(new AdminError('ADMIN_BUSY'));
    const databaseDurable = 'durability' in operation && operation.durability === 'database';
    if ('durability' in operation && (!databaseDurable || !operation.fence || operation.record !== undefined)
      || operation.fence && !databaseDurable && typeof operation.record !== 'function') return Promise.reject(new AdminError('ADMIN_BAD_OPTIONS'));
    let fence: WriteFence | undefined, fenceFailed = false;
    // Reserve before trusted synchronous hooks, which may reenter admission/stop.
    this.accepting++;
    try { fence = operation.fence?.(); }
    catch { this.failClosed(); fenceFailed = true; }
    finally { this.accepting--; }
    if (fenceFailed) { this.pump(); return Promise.reject(new AdminError('ADMIN_MAINTENANCE_REQUIRED')); }
    // After acceptance a disconnected caller cannot cancel the write, undo a
    // security fence or free its slot. The process owner bounds shutdown time.
    return new Promise<T>((resolve, reject) => {
      this.queue.push({ execute: () => this.perform(operation, fence), resolve: value => resolve(value as T), reject });
      this.pump();
    });
  }
  /** Throws before acceptance. Once reserved, later writes cannot install even
   * their synchronous fences; already accepted writes and receipts finish first.
   * A failed exclusive operation keeps the lane and public service closed.
   */
  startExclusive<T>(execute: () => Promise<T>, signal?: AbortSignal): Promise<T> {
    if (this.closing) throw new AdminError('SERVICE_MAINTENANCE');
    if (this.maintenance) throw new AdminError('ADMIN_MAINTENANCE_REQUIRED');
    if (signal?.aborted) throw new AdminError('ADMIN_ABORTED');
    if (this.exclusive) throw new AdminError('BACKUP_BUSY');
    if (this.accepting || this.stats().pending >= (this.options.limit ?? 16)) throw new AdminError('ADMIN_BUSY');
    this.exclusive = true;
    return new Promise<T>((resolve, reject) => {
      this.queue.push({ execute: async () => {
        try {
          const result = await this.perform({ execute }, undefined);
          this.exclusive = false; return result;
        } catch (error) { this.failClosed(); throw error; }
      }, resolve: value => resolve(value as T), reject });
      this.pump();
    });
  }
  failClosed(): void {
    if (this.maintenance) return;
    this.maintenance = true;
    try { this.options.onMaintenance?.(); } catch { /* Callback failure cannot reopen the lane. */ }
  }
  private async perform<T>(operation: MaintenanceWrite<T>, fence: WriteFence | undefined): Promise<T> {
    let result!: T, failed = this.maintenance;
    if (!failed && operation.preflight) {
      try { await operation.preflight(); }
      catch (error) {
        // A proven refusal before intent/business persistence can release its
        // admission-time fence, after joining work already affected by it.
        if (error instanceof MaintenanceRefusal && !this.maintenance) {
          try { await fence?.drain(); if (this.maintenance) throw error; fence?.release(); }
          catch { this.failClosed(); throw new AdminError('ADMIN_MAINTENANCE_REQUIRED'); }
          throw error;
        }
        failed = true; this.failClosed();
      }
    }
    if (this.maintenance) failed = true;
    if (!failed) {
      try { result = await operation.execute(); }
      catch (error) {
        if (!fence && error instanceof MaintenanceRefusal) throw error;
        failed = true; this.failClosed();
      }
    }
    try { await fence?.drain(); }
    catch { failed = true; this.failClosed(); }
    // Another owner may have discovered a persistence fault while this write ran.
    if (failed || this.maintenance) throw new AdminError('ADMIN_MAINTENANCE_REQUIRED');
    try {
      await operation.record?.(result);
      if (this.maintenance) throw new AdminError('ADMIN_MAINTENANCE_REQUIRED');
      fence?.release();
    }
    catch { this.failClosed(); throw new AdminError('ADMIN_MAINTENANCE_REQUIRED'); }
    return result;
  }
  private pump(): void {
    if (this.running) return;
    const job = this.queue.shift();
    if (!job) { if (!this.accepting) { this.resolveIdle?.(); this.resolveIdle = null; } return; }
    this.running = true;
    void (async () => {
      try { const value = await job.execute(); this.running = false; job.resolve(value); }
      catch (error) { this.running = false; job.reject(error); }
      finally { this.pump(); }
    })();
  }
  close(): Promise<void> {
    this.closing = true;
    // Accepted changes finish in order, including receipts and existing fences.
    this.closePromise ??= new Promise<void>(resolve => { this.resolveIdle = resolve; if (!this.running && !this.queue.length) this.pump(); });
    return this.closePromise;
  }
}
