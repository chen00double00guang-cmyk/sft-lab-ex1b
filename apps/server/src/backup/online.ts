import { randomUUID } from 'node:crypto';
import { basename, dirname, join } from 'node:path';
import type { ServerConfig } from '../../../../packages/config/src/config.js';
import type { JsonObject } from '../../../../packages/protocol/src/types.js';
import { AdminError } from '../admin/protocol.js';
import type { MaintenanceCoordinator } from '../admin/coordinator.js';
import type { SecurityReceipts } from '../admin/receipts.js';
import type { SftServer } from '../server.js';
import { SnapshotRepository } from './repository.js';
import type { SnapshotCreated } from './types.js';

type Phase = 'QUEUED' | 'DRAINING' | 'COPYING' | 'REOPENING' | 'COMPLETED' | 'FAILED';
interface Job {
  jobId: string; phase: Phase; running: boolean; acceptedAtMs: number; finishedAtMs: number | null;
  durationMs: number | null; code: string | null; result: SnapshotCreated | null;
}
function failureCode(error: unknown): string {
  const code: unknown = error && typeof error === 'object' && 'code' in error ? error.code : null;
  return typeof code === 'string' && /^[A-Z][A-Z0-9_]{0,63}$/.test(code) ? code : 'BACKUP_FAILED';
}
/** One background job, one retained result. Maintenance socket deadlines never
 * own this job or release its write reservation and public admission barrier.
 */
export class OnlineBackup {
  private job: Job | null = null;
  private pending: Promise<void> | null = null;
  private closing = false;
  private readonly repository: SnapshotRepository;
  private readonly timeoutMs: number;
  constructor(private readonly config: ServerConfig, private readonly server: SftServer,
    private readonly writes: MaintenanceCoordinator, private readonly receipts: SecurityReceipts,
    options: { repository?: SnapshotRepository; timeoutMs?: number } = {}) {
    this.timeoutMs = options.timeoutMs ?? 600000;
    if (!Number.isInteger(this.timeoutMs) || this.timeoutMs < 1 || this.timeoutMs > 3600000) throw new AdminError('BACKUP_BAD_OPTIONS');
    this.repository = options.repository ?? new SnapshotRepository(config.backupDir ?? join(dirname(config.dataDir), `${basename(config.dataDir)}-backups`));
  }
  status(jobId?: string): JsonObject {
    if (jobId !== undefined && jobId !== this.job?.jobId) throw new AdminError('BACKUP_JOB_NOT_FOUND');
    return { closing: this.closing, repository: { ...this.repository.stats() }, job: this.job ? structuredClone(this.job) as unknown as JsonObject : null };
  }
  start(signal?: AbortSignal): JsonObject {
    if (this.closing) throw new AdminError('SERVICE_MAINTENANCE');
    if (this.pending) throw new AdminError('BACKUP_BUSY');
    if (this.receipts.stats().maintenanceRequired || this.receipts.stats().accepted) throw new AdminError('RECEIPT_MAINTENANCE_REQUIRED');
    const job: Job = { jobId: randomUUID(), phase: 'QUEUED', running: true, acceptedAtMs: Date.now(), finishedAtMs: null, durationMs: null, code: null, result: null };
    const began = performance.now(); let timedOut = false;
    // startExclusive throws synchronously on refusal, so no phantom accepted job.
    const execution = this.writes.startExclusive(async () => {
      try {
        const check = () => {
          if (timedOut || this.writes.stats().maintenance || this.receipts.stats().maintenanceRequired || this.receipts.stats().accepted) throw new AdminError('BACKUP_MAINTENANCE_REQUIRED');
        };
        check(); job.phase = 'DRAINING'; await this.server.quiesceForBackup(); check();
        const checkpoint = this.receipts.checkpoint(); job.phase = 'COPYING';
        const result = await this.repository.create(this.config.dataDir, this.config, checkpoint); check();
        const after = this.receipts.checkpoint();
        if (JSON.stringify(after) !== JSON.stringify(checkpoint)) throw new AdminError('RECEIPT_CHECKPOINT_MISMATCH');
        job.result = result; job.phase = 'REOPENING';
        if (this.closing) throw new AdminError('SERVICE_MAINTENANCE');
        await this.server.resumeAfterBackup(); check();
        job.phase = 'COMPLETED'; job.code = 'OK';
      } catch (error) { job.code ??= failureCode(error); throw error; }
    }, signal);
    this.job = job;
    const timer = setTimeout(() => { timedOut = true; job.phase = 'FAILED'; job.code = 'BACKUP_TIMEOUT'; this.writes.failClosed(); }, this.timeoutMs);
    this.pending = execution.catch(error => {
      job.phase = 'FAILED';
      job.code ??= failureCode(error);
    }).finally(() => {
      clearTimeout(timer); job.running = false; job.finishedAtMs = Date.now(); job.durationMs = Math.round(performance.now() - began); this.pending = null;
    });
    return this.status();
  }
  async close(): Promise<void> { this.closing = true; await this.pending; await this.repository.close(); }
}
