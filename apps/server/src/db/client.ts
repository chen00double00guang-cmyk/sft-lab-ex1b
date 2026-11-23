import { Worker } from 'node:worker_threads';
import { DatabaseError, type DbCommand, type DbCommands } from './types.js';
import { resolveResources, type ResourceLimits, type ResourceOverrides } from '../../../../packages/domain/src/resources.js';

interface Pending {
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}
export interface DbCallOptions {
  /** Trusted synchronous fence checked after readiness, immediately before IPC.
   * Never cloned into the Worker or supplied by an external request.
   */
  beforeDispatch?(): void;
}
const criticalCommands = new Set<DbCommand>(['files.deleteDenied','users.setEnabled', 'users.setPassword', 'keys.revoke', 'acl.replace', 'tasks.cancel', 'tasks.terminate',
  'tasks.recoveryFail', 'tasks.pauseBegin', 'tasks.suspend', 'tasks.resetCommit', 'tasks.expireUnfinished', 'tasks.cleanupComplete',
  'files.retire', 'files.retirementComplete', 'tasks.pruneHistory', 'tasks.maintenanceBatch', 'maintenance.walCheckpoint', 'maintenance.walRecover',
  'maintenance.auditCollect', 'maintenance.auditRecover', 'close']);

/** Only this transport crosses the main-thread/database-Worker boundary. */
export class DatabaseClient {
  readonly resources: Readonly<ResourceLimits>;
  private readonly worker: Worker;
  private readonly pending = new Map<number, Pending>();
  private readonly ready: Promise<void>;
  private nextId = 1;
  private ordinaryCount = 0;
  private criticalCount = 0;
  private fault: DatabaseError | null = null;
  private closing = false;
  private closePromise: Promise<void> | null = null;
  private resolveReady!: () => void;
  private rejectReady!: (error: Error) => void;
  private readonly readyTimer: ReturnType<typeof setTimeout>;

  constructor(databasePath: string, private readonly options: { workerUrl?: URL; timeoutMs?: number; ordinaryLimit?: number; criticalLimit?: number; resources?: ResourceOverrides } = {}) {
    this.resources = resolveResources(options.resources);
    for (const [value, max] of [[options.timeoutMs ?? 10000, 60000], [options.ordinaryLimit ?? 128, 128], [options.criticalLimit ?? 32, 32]] as const) {
      if (!Number.isInteger(value) || value < 1 || value > max) throw new DatabaseError('DB_BAD_CONFIG');
    }
    this.ready = new Promise((resolve, reject) => { this.resolveReady = resolve; this.rejectReady = reject; });
    // A constructor failure must not become an unhandled rejection before the first call.
    void this.ready.catch(() => undefined);
    this.worker = new Worker(options.workerUrl ?? new URL('./database-worker.js', import.meta.url), { workerData: { path: databasePath, resources: this.resources } });
    this.readyTimer = setTimeout(() => this.fail('DB_START_TIMEOUT'), options.timeoutMs ?? 10000);
    this.worker.on('message', value => this.receive(value));
    this.worker.on('error', () => this.fail('DB_WORKER_FAILED'));
    this.worker.on('exit', () => {
      if (!this.closing || this.pending.size) this.fail('DB_WORKER_EXITED');
    });
  }

  stats(): { ordinary: number; critical: number; pending: number; failed: boolean } {
    return { ordinary: this.ordinaryCount, critical: this.criticalCount, pending: this.pending.size, failed: this.fault !== null };
  }

  async call<K extends Exclude<DbCommand, 'close'>>(command: K, input: DbCommands[K]['input'], options: DbCallOptions = {}): Promise<DbCommands[K]['output']> {
    if (this.fault) throw this.fault;
    if (this.closing) throw new DatabaseError('DB_CLOSED');
    const critical = criticalCommands.has(command);
    if ((critical ? this.criticalCount >= (this.options.criticalLimit ?? 32) : this.ordinaryCount >= (this.options.ordinaryLimit ?? 128))) throw new DatabaseError('DB_QUEUE_FULL');
    if (critical) this.criticalCount++; else this.ordinaryCount++;
    try {
      await this.ready;
      if (this.fault) throw this.fault;
      options.beforeDispatch?.();
      return await this.dispatch(command, input) as DbCommands[K]['output'];
    } finally {
      if (critical) this.criticalCount--; else this.ordinaryCount--;
    }
  }

  private dispatch(command: DbCommand, input: unknown): Promise<unknown> {
    if (this.fault) return Promise.reject(this.fault);
    if (this.nextId >= Number.MAX_SAFE_INTEGER) { this.fail('DB_ID_EXHAUSTED'); return Promise.reject(this.fault); }
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => this.fail('DB_REQUEST_TIMEOUT'), this.options.timeoutMs ?? 10000);
      this.pending.set(id, { resolve, reject, timer });
      try { this.worker.postMessage({ id, command, input }); }
      catch { this.fail('DB_BAD_REQUEST'); }
    });
  }

  private receive(value: unknown): void {
    if (this.fault) return;
    if (!value || typeof value !== 'object') { this.fail('DB_BAD_RESPONSE'); return; }
    if ('ready' in value && value.ready === true) { clearTimeout(this.readyTimer); this.resolveReady(); return; }
    if ('fatal' in value && typeof value.fatal === 'string') { this.fail(value.fatal); return; }
    if (!('id' in value) || typeof value.id !== 'number' || !('ok' in value)) { this.fail('DB_BAD_RESPONSE'); return; }
    const pending = this.pending.get(value.id);
    if (!pending) { this.fail('DB_BAD_RESPONSE'); return; }
    this.pending.delete(value.id);
    clearTimeout(pending.timer);
    if (value.ok === true && 'result' in value) pending.resolve(value.result);
    else if (value.ok === false && 'code' in value && typeof value.code === 'string') pending.reject(new DatabaseError(value.code));
    else { pending.reject(new DatabaseError('DB_BAD_RESPONSE')); this.fail('DB_BAD_RESPONSE'); }
  }

  private fail(code: string): void {
    if (this.fault) return;
    this.fault = new DatabaseError(code);
    clearTimeout(this.readyTimer);
    this.rejectReady(this.fault);
    for (const request of this.pending.values()) { clearTimeout(request.timer); request.reject(this.fault); }
    this.pending.clear();
    void this.worker.terminate();
  }

  close(): Promise<void> {
    if (this.closePromise) return this.closePromise;
    this.closing = true;
    // Shutdown has a dedicated slot; already-admitted messages precede it in FIFO order.
    this.closePromise = (async () => {
      try {
        if (this.fault) return;
        await this.ready;
        await this.dispatch('close', {});
      } finally { await this.worker.terminate(); }
    })();
    return this.closePromise;
  }

  /** Fatal service shutdown; outstanding writes have unknown outcomes until restart/query. */
  async terminate(): Promise<void> { this.fail('DB_TERMINATED'); await this.worker.terminate(); }
}
