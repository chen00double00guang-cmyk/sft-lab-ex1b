export type TransferDirection = 'upload' | 'download';
export interface UserRates { uploadBps: number; downloadBps: number }
export const MIN_BANDWIDTH = 64 * 1024;
export const MAX_BANDWIDTH = 64 * 1024 * 1024;
export const DEFAULT_BANDWIDTH = 4 * 1024 * 1024;
export function bandwidthCapacity(rate: number): number {
  if (!Number.isSafeInteger(rate) || rate < MIN_BANDWIDTH || rate > MAX_BANDWIDTH) throw new BandwidthError('BANDWIDTH_INVALID');
  return Math.max(MIN_BANDWIDTH, Math.min(rate, 1024 * 1024));
}
export class BandwidthError extends Error {
  constructor(readonly code: 'BANDWIDTH_INVALID' | 'BANDWIDTH_LIMIT' | 'BANDWIDTH_UNKNOWN') { super(code); this.name = 'BandwidthError'; }
}

/** Payload bytes only. Rate changes first accrue at the old rate and never mint a new burst. */
class ByteBucket {
  private tokens: number;
  private last: number;
  capacity: number;
  constructor(public rate: number, private readonly now: () => number) {
    this.capacity = bandwidthCapacity(rate); this.tokens = this.capacity; this.last = this.time();
  }
  private time(): number {
    const value = this.now();
    if (!Number.isFinite(value) || value < 0) throw new BandwidthError('BANDWIDTH_INVALID');
    return value;
  }
  private refill(): void {
    const current = Math.max(this.last, this.time());
    this.tokens = Math.min(this.capacity, this.tokens + (current - this.last) * this.rate / 1000); this.last = current;
  }
  available(): number { this.refill(); return Math.floor(this.tokens); }
  take(bytes: number): boolean {
    this.refill();
    if (this.tokens < bytes) return false;
    this.tokens -= bytes; return true;
  }
  delay(bytes: number): number { this.refill(); return Math.max(0, Math.ceil((bytes - this.tokens) * 1000 / this.rate)); }
  configure(rate: number): void {
    const capacity = bandwidthCapacity(rate); this.refill();
    this.rate = rate; this.capacity = capacity; this.tokens = Math.min(this.tokens, capacity);
  }
}
interface UserBudget { upload: ByteBucket; download: ByteBucket; pendingUpload: number; references: number; uploadWaiters: string[]; downloadWaiters: string[] }
interface TaskBudget { userId: string; direction: TransferDirection; pending: number; waiting: boolean }

/** One service-wide owner, shared by every connection and lease. No per-connection refill. */
export class UserBandwidth {
  private readonly users = new Map<string, UserBudget>();
  private readonly tasks = new Map<string, TaskBudget>();
  constructor(private readonly now: () => number = () => performance.now()) {}
  hasUser(userId: string): boolean { return this.users.has(userId); }
  configure(userId: string, rates: UserRates): void {
    this.identifier(userId); bandwidthCapacity(rates.uploadBps); bandwidthCapacity(rates.downloadBps);
    const user = this.users.get(userId);
    if (user) { user.upload.configure(rates.uploadBps); user.download.configure(rates.downloadBps); return; }
    // Evict only idle, fully replenished users: recreating them cannot grant extra tokens.
    if (this.users.size >= 4096) {
      for (const [id, value] of this.users) {
        if (value.references === 0 && value.upload.available() === value.upload.capacity && value.download.available() === value.download.capacity) {
          this.users.delete(id); break;
        }
      }
    }
    if (this.users.size >= 4096) throw new BandwidthError('BANDWIDTH_LIMIT');
    this.users.set(userId, { upload: new ByteBucket(rates.uploadBps, this.now), download: new ByteBucket(rates.downloadBps, this.now),
      pendingUpload: 0, references: 0, uploadWaiters: [], downloadWaiters: [] });
  }
  attach(taskId: string, userId: string, direction: TransferDirection): void {
    this.identifier(taskId); this.identifier(userId);
    if (!['upload', 'download'].includes(direction) || this.tasks.has(taskId)) throw new BandwidthError('BANDWIDTH_INVALID');
    const user = this.user(userId);
    if (this.tasks.size >= 32) throw new BandwidthError('BANDWIDTH_LIMIT');
    this.tasks.set(taskId, { userId, direction, pending: 0, waiting: false }); user.references++;
  }
  private identifier(value: string): void {
    if (typeof value !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value)
      || value === '00000000-0000-0000-0000-000000000000') throw new BandwidthError('BANDWIDTH_INVALID');
  }
  private user(userId: string): UserBudget { const user = this.users.get(userId); if (!user) throw new BandwidthError('BANDWIDTH_UNKNOWN'); return user; }
  private task(taskId: string): TaskBudget { const task = this.tasks.get(taskId); if (!task) throw new BandwidthError('BANDWIDTH_UNKNOWN'); return task; }
  private count(bytes: number): void { if (!Number.isSafeInteger(bytes) || bytes < 1 || bytes > 64 * 1024) throw new BandwidthError('BANDWIDTH_INVALID'); }
  /** A complete next frame, never fractions that can deadlock several small windows. */
  take(taskId: string, bytes: number): boolean {
    this.count(bytes); const task = this.task(taskId), user = this.user(task.userId), bucket = user[task.direction];
    const waiters = task.direction === 'upload' ? user.uploadWaiters : user.downloadWaiters;
    if (!task.waiting) { task.waiting = true; waiters.push(taskId); }
    // Ready tasks retain their turn across token timers and unrelated I/O wakeups.
    // A fast callback cannot repeatedly overtake an older ready task.
    if (waiters[0] !== taskId) return false;
    if (task.direction === 'upload' && user.pendingUpload + bytes > bucket.capacity) return false;
    if (!bucket.take(bytes)) return false;
    waiters.shift(); task.waiting = false;
    if (task.direction === 'upload') { task.pending += bytes; user.pendingUpload += bytes; }
    return true;
  }
  /** Called synchronously only after DATA has passed the writer's offset/window admission. */
  consumeUpload(taskId: string, bytes: number): void {
    this.count(bytes); const task = this.task(taskId);
    if (task.direction !== 'upload' || bytes > task.pending) throw new BandwidthError('BANDWIDTH_INVALID');
    task.pending -= bytes; this.user(task.userId).pendingUpload -= bytes;
  }
  /** null means existing credit must be consumed/revoked, so a token timer cannot help. */
  delay(taskId: string, bytes: number): number | null {
    this.count(bytes); const task = this.task(taskId), user = this.user(task.userId), bucket = user[task.direction];
    const waiters = task.direction === 'upload' ? user.uploadWaiters : user.downloadWaiters;
    if (task.waiting && waiters[0] !== taskId) return null;
    if (task.direction === 'upload' && user.pendingUpload + bytes > bucket.capacity) return null;
    return bucket.delay(bytes);
  }
  /** A flow-controlled, paused or stopped task must not hold a ready task's turn. */
  withdraw(taskId: string): boolean {
    const task = this.tasks.get(taskId); if (!task?.waiting) return false;
    const user = this.user(task.userId), waiters = task.direction === 'upload' ? user.uploadWaiters : user.downloadWaiters;
    waiters.splice(waiters.indexOf(taskId), 1); task.waiting = false; return true;
  }
  /** Revoke a lease's unused permission without refunding its charged tokens. */
  detach(taskId: string): void {
    const task = this.tasks.get(taskId); if (!task) return;
    this.withdraw(taskId);
    const user = this.user(task.userId); user.pendingUpload -= task.pending; user.references--; this.tasks.delete(taskId);
  }
  snapshot(userId: string) {
    const user = this.user(userId);
    return { userId, uploadBps: user.upload.rate, downloadBps: user.download.rate,
      uploadCapacity: user.upload.capacity, downloadCapacity: user.download.capacity,
      uploadTokens: user.upload.available(), downloadTokens: user.download.available(), pendingUpload: user.pendingUpload, tasks: user.references };
  }
  stats() { return { users: this.users.size, tasks: this.tasks.size, pendingUpload: [...this.users.values()].reduce((sum, value) => sum + value.pendingUpload, 0) }; }
}
