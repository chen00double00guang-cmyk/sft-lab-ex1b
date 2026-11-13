import { Worker } from 'node:worker_threads';
import type { ServerConfig } from '../../../../packages/config/src/config.js';
import type { ReceiptCheckpoint } from '../admin/receipts.js';
import { BackupError, type BackupRequest, type BackupResult, type SnapshotCreated, type SnapshotSummary, type RestoreCompleted, type RestoreChecked } from './types.js';
type WorkerResponse = { ok: true; result: BackupResult } | { ok: false; code: string };

/** One bounded private job. Resolve only after the Worker actually exits, so an
 * uncertain close or timeout never releases the maintenance window early.
 */
export class SnapshotRepository {
  private active = false;
  private failed = false;
  private closing = false;
  private job: Promise<BackupResult> | null = null;
  constructor(readonly root: string, private readonly options: { workerUrl?: URL; timeoutMs?: number } = {}) {
    if (!Number.isInteger(options.timeoutMs ?? 600000) || (options.timeoutMs ?? 600000) < 1 || (options.timeoutMs ?? 600000) > 3600000) throw new BackupError('BACKUP_BAD_OPTIONS');
  }
  stats() { return { active: this.active, failed: this.failed, closing: this.closing }; }
  create(dataDir: string, config: ServerConfig, checkpoint: ReceiptCheckpoint): Promise<SnapshotCreated> {
    return this.run({ command: 'create', root: this.root, dataDir, config, checkpoint }) as Promise<SnapshotCreated>;
  }
  verify(snapshotId: string): Promise<SnapshotSummary> { return this.run({ command: 'verify', root: this.root, snapshotId }) as Promise<SnapshotSummary>; }
  /** Offline only. The current independent ledger lock excludes a live server. */
  restore(snapshotId: string, config: ServerConfig): Promise<RestoreCompleted> {
    return this.run({ command: 'restore', root: this.root, snapshotId, config }) as Promise<RestoreCompleted>;
  }
  checkRestored(config: ServerConfig): Promise<RestoreChecked> { return this.run({ command: 'restore.check', root: this.root, config }) as Promise<RestoreChecked>; }
  activateRestored(config: ServerConfig): Promise<RestoreChecked> { return this.run({ command: 'restore.activate', root: this.root, config }) as Promise<RestoreChecked>; }
  prune(): Promise<{ pruned: number; blocked: boolean }> { return this.run({ command: 'prune', root: this.root }) as Promise<{ pruned: number; blocked: boolean }>; }
  private run(request: BackupRequest): Promise<BackupResult> {
    if (this.failed || this.closing) return Promise.reject(new BackupError('BACKUP_UNAVAILABLE'));
    if (this.active) return Promise.reject(new BackupError('BACKUP_BUSY'));
    this.active = true;
    this.job = new Promise<BackupResult>((resolveResult, reject) => {
      let response: WorkerResponse | null = null, uncertain = false;
      const worker = new Worker(this.options.workerUrl ?? new URL('./snapshot-worker.js', import.meta.url), { workerData: request });
      const timer = setTimeout(() => { uncertain = true; this.failed = true; void worker.terminate(); }, this.options.timeoutMs ?? 600000);
      worker.on('message', (input: unknown) => {
        if (response || !input || typeof input !== 'object' || !('ok' in input)
          || input.ok === true && !('result' in input) || input.ok === false && (!('code' in input) || typeof input.code !== 'string')
          || input.ok !== true && input.ok !== false) { uncertain = true; this.failed = true; void worker.terminate(); return; }
        response = input as WorkerResponse;
      });
      worker.on('error', () => { uncertain = true; this.failed = true; });
      worker.once('exit', code => {
        clearTimeout(timer);
        if (uncertain || code !== 0 || !response) { this.failed = true; reject(new BackupError('BACKUP_WORKER_FAILED')); }
        else if (response.ok) resolveResult(response.result);
        else { if (response.code === 'BACKUP_CLOSE_UNCERTAIN') this.failed = true; reject(new BackupError(response.code)); }
      });
    }).finally(() => { this.active = false; });
    return this.job;
  }
  async close(): Promise<void> { this.closing = true; await this.job?.catch(() => {}); }
}
