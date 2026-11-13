import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { monitorEventLoopDelay } from 'node:perf_hooks';
import type { DatabaseClient } from '../db/client.js';
import type { SftServer } from '../server.js';
import type { JsonObject } from '../../../../packages/protocol/src/types.js';
import type { RuntimeLog } from '../runtime-log.js';
import { AdminError } from './protocol.js';

export async function descriptorCount(): Promise<number> {
  const names = await fs.readdir(process.platform === 'linux' ? '/proc/self/fd' : '/dev/fd');
  return names.filter(name => /^\d+$/.test(name)).length;
}
async function storageProbe(dataDir: string, reserveBytes: number) {
  const info = await fs.lstat(dataDir);
  if (!info.isDirectory() || info.isSymbolicLink() || info.uid !== process.getuid?.() || (info.mode & 0o7777) !== 0o700) throw new AdminError('STORAGE_UNSAFE_PATH');
  const path = join(dataDir, `.health-${randomUUID()}`), file = await fs.open(path, constants.O_CREAT | constants.O_EXCL | constants.O_RDWR | constants.O_NOFOLLOW, 0o600);
  try {
    const marker = Buffer.from([0x53, 0x46, 0x54]); await file.writeFile(marker); await file.sync();
    const read = Buffer.alloc(3); const result = await file.read(read, 0, 3, 0);
    if (result.bytesRead !== 3 || !read.equals(marker)) throw new AdminError('STORAGE_IO');
  } finally { try { await file.close(); } finally { await fs.unlink(path); } }
  const disk = await fs.statfs(dataDir, { bigint: true }), free = disk.bavail * disk.bsize;
  if (free < BigInt(reserveBytes)) throw new AdminError('DISK_FULL');
  return { status: 'ok', freeBytes: String(free), reserveBytes, probe: 'create-write-sync-read-unlink', sampledAt: new Date().toISOString() };
}
/** One shared sample at a time; a burst of local probes cannot fan out DB/disk work. */
export class RuntimeHealth {
  private readonly delay = monitorEventLoopDelay({ resolution: 20 });
  private readonly started = performance.now();
  private pending: Promise<JsonObject> | null = null;
  private closed = false;
  constructor(private readonly database: DatabaseClient, private readonly dataDir: string, private readonly server: SftServer,
    private readonly runtimeLog?: () => ReturnType<RuntimeLog['stats']>) { this.delay.enable(); }
  sample(): Promise<JsonObject> {
    if (this.closed) return Promise.reject(new AdminError('SERVICE_MAINTENANCE'));
    if (!this.pending) {
      const job = this.capture(); this.pending = job;
      void job.finally(() => { if (this.pending === job) this.pending = null; }).catch(() => {});
    }
    return this.pending;
  }
  private async capture(): Promise<JsonObject> {
    const began = performance.now();
    const results = await Promise.allSettled([this.database.call('health', {}), this.database.call('maintenance.inspect', {}),
      storageProbe(this.dataDir, this.database.resources.diskReserveBytes), this.database.call('maintenance.walStatus', {}), descriptorCount(),
      this.database.call('maintenance.auditStatus', {})]);
    const [db, inspection, storage, wal, descriptors, audit] = results, warnings: string[] = [];
    const state = this.server.stats(), operational = this.server.operationalStats(), memory = process.memoryUsage(), logging = this.runtimeLog?.();
    const p95Ms = this.delay.count ? Math.round(this.delay.percentile(95) / 10000) / 100 : 0;
    if (p95Ms >= 100) warnings.push('EVENT_LOOP_DELAY');
    if (wal.status === 'fulfilled' && wal.value.warning) warnings.push('WAL_WARNING');
    if (wal.status === 'fulfilled' && wal.value.blocked) warnings.push('WAL_LIMIT');
    if (audit.status === 'fulfilled' && audit.value.measurement?.warning) warnings.push('AUDIT_WARNING');
    if (audit.status === 'rejected' || audit.value.blocked) warnings.push('AUDIT_RECOVERY_REQUIRED');
    if (descriptors.status === 'rejected') warnings.push('FD_UNAVAILABLE');
    if (memory.rss >= 900 * 1024 ** 2) warnings.push('MEMORY_PRESSURE');
    if (descriptors.status === 'fulfilled' && descriptors.value >= 900) warnings.push('FD_PRESSURE');
    if (logging?.failed) warnings.push('LOG_FAILED');
    if (logging?.droppedRecords) warnings.push('LOG_DROPPED');
    if (logging?.invalidRecords) warnings.push('LOG_INVALID');
    const databaseOk = db.status === 'fulfilled' && db.value.integrity === 'ok' && inspection.status === 'fulfilled';
    const healthy = state.ready && databaseOk && storage.status === 'fulfilled' && wal.status === 'fulfilled' && !wal.value.blocked
      && !state.authentication.maintenance && operational.transfers?.recovery?.status === 'completed'
      && !state.transfers?.bandwidth?.maintenance && !logging?.failed && audit.status === 'fulfilled' && !audit.value.blocked
      && !warnings.includes('MEMORY_PRESSURE') && !warnings.includes('FD_PRESSURE');
    return {
      schemaVersion: 1, sampledAt: new Date().toISOString(), healthy, ready: state.ready,
      phase: state.authentication.maintenance ? 'MAINTENANCE' : this.server.backupStats().window ? 'BACKUP' : state.admission.draining ? 'DRAINING' : state.ready ? 'READY' : 'STARTING', uptimeMs: Math.round(performance.now() - this.started), durationMs: Math.round(performance.now() - began),
      backup: { ...this.server.backupStats() },
      checks: { database: databaseOk ? 'ok' : 'failed', storage: storage.status === 'fulfilled' ? 'ok' : 'failed', eventLoop: this.delay.count ? 'sampled' : 'warming',
        logging: logging ? logging.failed ? 'failed' : 'ok' : 'not-configured',
        audit: audit.status === 'fulfilled' && !audit.value.blocked ? 'ok' : 'failed' },
      eventLoop: { samples: this.delay.count, p95Ms, maxMs: this.delay.count ? Math.round(this.delay.max / 10000) / 100 : 0, targetP95Ms: 100 },
      database: db.status === 'fulfilled' ? { ...db.value } : { status: 'failed' },
      persisted: inspection.status === 'fulfilled' ? { tasks: { ...inspection.value.tasks }, storage: { ...inspection.value.storage }, files: { ...inspection.value.files } } : { status: 'failed' },
      storage: storage.status === 'fulfilled' ? storage.value : { status: 'failed' },
      wal: wal.status === 'fulfilled' ? { ...wal.value } : { bytes: null, warningBytes: 64 * 1024 ** 2, stopNewWritesBytes: 256 * 1024 ** 2, blocked: true },
      logging: logging ? { ...logging } : null,
      audit: audit.status === 'fulfilled' ? { ...audit.value, measurement: audit.value.measurement ? { ...audit.value.measurement } : null }
        : { blocked: true, faultCode: 'AUDIT_UNAVAILABLE', measurement: null },
      resources: { memory: { ...memory }, descriptors: descriptors.status === 'fulfilled' ? descriptors.value : null, active: process.getActiveResourcesInfo().slice(0, 128) },
      connections: { ...state.admission, authenticated: state.authentication.authenticated, hello: state.peers.filter(value => value.hello).length },
      tasks: state.transfers ? { ...state.transfers, bandwidth: state.transfers.bandwidth ? { ...state.transfers.bandwidth, scheduler: { ...state.transfers.bandwidth.scheduler } } : null } : {},
      queues: { database: { ...operational.database }, kdf: { ...operational.kdf }, hashes: operational.transfers ? { ...operational.transfers.hashes } : {} },
      checkpoint: operational.transfers ? { ...operational.transfers.checkpoint } : {},
      recovery: operational.transfers?.recovery ? { ...operational.transfers.recovery } : {},
      users: operational.transfers?.users ?? [], warnings,
      metricScope: 'Payload upload admission and completed download writes; last ten one-second bins divided by ten. At most 32 active/recent users; counters may restart when an idle meter is evicted. Checkpoint timing covers server upload file sync + DB or download DB persistence, not client disk.'
    };
  }
  close(): void { this.closed = true; this.delay.disable(); }
}
