/** Counts future upload credit or unacknowledged download bytes, never both twice. */
interface TaskBudget { connectionId: string; userId: string; reserved: number }
export class CreditError extends Error {
  constructor(readonly code: 'TASK_LIMIT' | 'CREDIT_INVALID' | 'TASK_UNKNOWN') { super(code); this.name = 'CreditError'; }
}
export interface CreditLimits {
  taskBytes: number; connectionBytes: number; globalBytes: number;
  activeTasks: number; userTasks: number;
}
export const DEFAULT_CREDIT_LIMITS: Readonly<CreditLimits> = Object.freeze({
  taskBytes: 1024 * 1024, connectionBytes: 4 * 1024 * 1024, globalBytes: 32 * 1024 * 1024,
  activeTasks: 32, userTasks: 4,
});

/** All methods are synchronous, so admission and accounting form one event-loop operation. */
export class CreditLedger {
  private readonly tasks = new Map<string, TaskBudget>();
  private total = 0;
  private readonly limits: Readonly<CreditLimits>;

  constructor(limits: Partial<CreditLimits> = {}) {
    const values = { ...DEFAULT_CREDIT_LIMITS, ...limits };
    for (const key of Object.keys(values) as (keyof CreditLimits)[]) {
      if (!Number.isSafeInteger(values[key]) || values[key] < 1 || values[key] > DEFAULT_CREDIT_LIMITS[key]) throw new CreditError('CREDIT_INVALID');
    }
    if (values.taskBytes > values.connectionBytes || values.connectionBytes > values.globalBytes || values.userTasks > values.activeTasks) throw new CreditError('CREDIT_INVALID');
    this.limits = Object.freeze(values);
  }

  admit(taskId: string, connectionId: string, userId: string): void {
    const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
    if ([taskId, connectionId, userId].some(value => typeof value !== 'string' || !uuid.test(value) || value === '00000000-0000-0000-0000-000000000000') || this.tasks.has(taskId)) throw new CreditError('CREDIT_INVALID');
    if (this.tasks.size >= this.limits.activeTasks || [...this.tasks.values()].filter(task => task.userId === userId).length >= this.limits.userTasks) throw new CreditError('TASK_LIMIT');
    this.tasks.set(taskId, { connectionId, userId, reserved: 0 });
  }

  private get(taskId: string): TaskBudget {
    const task = this.tasks.get(taskId);
    if (!task) throw new CreditError('TASK_UNKNOWN');
    return task;
  }

  available(taskId: string): number {
    const task = this.get(taskId);
    let connection = 0;
    for (const item of this.tasks.values()) if (item.connectionId === task.connectionId) connection += item.reserved;
    return Math.min(this.limits.taskBytes - task.reserved, this.limits.connectionBytes - connection, this.limits.globalBytes - this.total);
  }

  /** Reserve before advertising upload credit or allocating a download read buffer. */
  reserve(taskId: string, bytes: number): boolean {
    if (!Number.isSafeInteger(bytes) || bytes < 0) throw new CreditError('CREDIT_INVALID');
    const task = this.get(taskId);
    if (bytes > this.available(taskId)) return false;
    task.reserved += bytes; this.total += bytes;
    return true;
  }

  /** Release only after durable acknowledgement, or after all task buffers/writers drain. */
  release(taskId: string, bytes: number): void {
    const task = this.get(taskId);
    if (!Number.isSafeInteger(bytes) || bytes < 0 || bytes > task.reserved) throw new CreditError('CREDIT_INVALID');
    task.reserved -= bytes; this.total -= bytes;
  }

  /** Lifecycle owner must drain data before removing a task; removal itself is idempotent. */
  remove(taskId: string): void {
    const task = this.tasks.get(taskId);
    if (!task) return;
    this.total -= task.reserved; this.tasks.delete(taskId);
  }

  stats(): { activeTasks: number; reservedBytes: number; connections: number; users: number } {
    return { activeTasks: this.tasks.size, reservedBytes: this.total,
      connections: new Set([...this.tasks.values()].map(task => task.connectionId)).size,
      users: new Set([...this.tasks.values()].map(task => task.userId)).size };
  }
}
