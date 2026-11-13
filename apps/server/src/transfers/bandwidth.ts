import { UserBandwidth, bandwidthCapacity, type TransferDirection, type UserRates } from '../../../../packages/domain/src/bandwidth.js';
import { DatabaseClient } from '../db/client.js';
import { DatabaseError } from '../db/types.js';
import { FairScheduler } from './fair-scheduler.js';

/** Shared by upload and download coordinators, never constructed per peer. */
export class TransferBandwidth {
  private readonly budget = new UserBandwidth();
  private readonly scheduler: FairScheduler;
  private readonly loads = new Map<string, Promise<void>>();
  private readonly blocked = new Set<string>();
  private changes: Promise<void> = Promise.resolve();
  private changeCount = 0;
  private closed = false;
  private maintenance = false;
  constructor(private readonly db: DatabaseClient, private readonly wake: () => void, onError: (error: unknown, id: string) => void) {
    this.scheduler = new FairScheduler(onError);
  }
  async ensure(userId: string): Promise<void> {
    if (this.closed || this.maintenance) throw new DatabaseError('SERVICE_MAINTENANCE');
    if (this.budget.hasUser(userId)) return;
    let pending = this.loads.get(userId);
    if (!pending) {
      if (this.loads.size >= 32) throw new DatabaseError('SERVER_BUSY');
      pending = (async () => {
        const user = await this.db.call('users.get', { userId });
        if (!user?.enabled || this.closed) throw new DatabaseError('AUTH_REQUIRED');
        // A concurrent committed adjustment wins over an older load result.
        if (!this.budget.hasUser(userId)) this.budget.configure(userId, user);
      })();
      this.loads.set(userId, pending);
      void pending.finally(() => { if (this.loads.get(userId) === pending) this.loads.delete(userId); }).catch(() => {});
    }
    await pending;
  }
  attach(id: string, userId: string, direction: TransferDirection): void { this.budget.attach(id, userId, direction); }
  detach(id: string): void { this.scheduler.cancel(id); this.budget.detach(id); this.wake(); }
  allowed(userId: string): boolean { return !this.closed && !this.maintenance && !this.blocked.has(userId); }
  schedule(userId: string, id: string, work: () => Promise<number | null>): void {
    if (this.allowed(userId)) this.scheduler.schedule(userId, id, work);
  }
  take(id: string, bytes: number): boolean { const taken = this.budget.take(id, bytes); if (taken) this.wake(); return taken; }
  park(id: string): void { this.scheduler.cancel(id); if (this.budget.withdraw(id)) this.wake(); }
  delay(id: string, bytes: number): number | null { return this.budget.delay(id, bytes); }
  consume(id: string, bytes: number): void { this.budget.consumeUpload(id, bytes); this.wake(); }
  setRates(userId: string, rates: UserRates): Promise<void> {
    const limits = { uploadBps: rates.uploadBps, downloadBps: rates.downloadBps };
    bandwidthCapacity(limits.uploadBps); bandwidthCapacity(limits.downloadBps);
    if (this.closed || this.maintenance) return Promise.reject(new DatabaseError('SERVICE_MAINTENANCE'));
    if (this.changeCount >= 32) return Promise.reject(new DatabaseError('SERVER_BUSY'));
    this.changeCount++;
    const job = this.changes.then(async () => {
      if (this.closed || this.maintenance) throw new DatabaseError('SERVICE_MAINTENANCE');
      await this.ensure(userId); this.blocked.add(userId);
      try {
        const user = await this.db.call('users.setBandwidth', { userId, ...limits });
        this.budget.configure(userId, user); this.blocked.delete(userId); this.wake();
      } catch (error) { this.maintenance = true; throw error; }
    });
    this.changes = job.then(() => {}, () => {});
    return job.finally(() => { this.changeCount--; });
  }
  snapshot(userId: string) { return this.budget.snapshot(userId); }
  stats() { return { ...this.budget.stats(), scheduler: this.scheduler.stats(), loading: this.loads.size, changes: this.changeCount, maintenance: this.maintenance }; }
  async close(): Promise<void> {
    this.closed = true; await this.scheduler.close(); await this.changes; await Promise.allSettled([...this.loads.values()]);
  }
}
