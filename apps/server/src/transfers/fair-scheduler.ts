interface Work {
  id: string; userId: string; run(): Promise<number | null>;
  due: number; running: boolean; requested: boolean;
}
/** At most one queued callback per active task, one wakeup timer, no payload buffers. */
export class FairScheduler {
  private readonly tasks = new Map<string, Work>();
  private readonly groups = new Map<string, string[]>();
  private readonly users: string[] = [];
  private readonly running = new Set<Promise<void>>();
  private timer: ReturnType<typeof setTimeout> | null = null;
  private immediate: ReturnType<typeof setImmediate> | null = null;
  private armedAt = Infinity;
  private closed = false;
  constructor(private readonly onError: (error: unknown, id: string) => void) {}
  schedule(userId: string, id: string, run: () => Promise<number | null>): void {
    if (this.closed) return;
    const old = this.tasks.get(id);
    if (old) {
      if (old.userId !== userId) throw new Error('Scheduler ownership mismatch');
      if (old.running) old.requested = true; else old.due = performance.now();
    } else {
      const waiting = [...this.tasks.values()].filter(value => !value.running).length;
      if (this.running.size + waiting >= 32) throw Object.assign(new Error('Scheduler full'), { code: 'SERVER_BUSY' });
      this.tasks.set(id, { id, userId, run, due: performance.now(), running: false, requested: false });
      let group = this.groups.get(userId);
      if (!group) { group = []; this.groups.set(userId, group); this.users.push(userId); }
      group.push(id);
    }
    this.arm();
  }
  cancel(id: string): void {
    const work = this.tasks.get(id); if (!work) return;
    this.tasks.delete(id);
    const group = this.groups.get(work.userId)!; group.splice(group.indexOf(id), 1);
    if (group.length === 0) { this.groups.delete(work.userId); this.users.splice(this.users.indexOf(work.userId), 1); }
    this.arm();
  }
  private clearWakeup(): void {
    if (this.timer) clearTimeout(this.timer); if (this.immediate) clearImmediate(this.immediate);
    this.timer = null; this.immediate = null; this.armedAt = Infinity;
  }
  private arm(): void {
    const due = Math.min(Infinity, ...[...this.tasks.values()].filter(value => !value.running).map(value => value.due));
    if (this.closed || due === Infinity) { this.clearWakeup(); return; }
    if (this.armedAt <= due) return;
    this.clearWakeup(); this.armedAt = due;
    const delay = Math.max(0, Math.ceil(due - performance.now()));
    if (delay === 0) this.immediate = setImmediate(() => this.pump());
    else this.timer = setTimeout(() => this.pump(), delay);
  }
  private pump(): void {
    this.timer = null; this.immediate = null; this.armedAt = Infinity;
    if (this.closed) return;
    const now = performance.now(), count = this.users.length;
    // One quantum per user in this round, then rotate that user's task queue.
    for (let index = 0; index < count; index++) {
      const userId = this.users.shift()!; this.users.push(userId);
      const group = this.groups.get(userId)!;
      for (let turn = 0; turn < group.length; turn++) {
        const id = group.shift()!; group.push(id); const work = this.tasks.get(id)!;
        if (work.running || work.due > now) continue;
        this.dispatch(work); break;
      }
    }
    this.arm();
  }
  private dispatch(work: Work): void {
    work.running = true; work.requested = false;
    const job = Promise.resolve().then(() => work.run()).then(delay => {
      if (this.tasks.get(work.id) !== work || this.closed) return;
      if (delay !== null && (!Number.isFinite(delay) || delay < 0 || delay > 60000)) throw new Error('Invalid scheduler delay');
      work.running = false;
      if (work.requested) work.due = performance.now();
      else if (delay !== null) work.due = performance.now() + Math.max(1, delay);
      else this.cancel(work.id);
    }).catch(error => {
      if (this.tasks.get(work.id) === work) this.cancel(work.id);
      this.onError(error, work.id);
    }).finally(() => { this.running.delete(job); this.arm(); });
    this.running.add(job);
  }
  stats() { return { tasks: this.tasks.size, running: this.running.size,
    waiting: [...this.tasks.values()].filter(value => !value.running).length, timers: Number(!!this.timer || !!this.immediate) }; }
  async close(): Promise<void> {
    this.closed = true; this.clearWakeup(); this.tasks.clear(); this.groups.clear(); this.users.length = 0;
    await Promise.allSettled([...this.running]);
  }
}
