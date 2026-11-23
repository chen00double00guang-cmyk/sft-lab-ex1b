import type { DatabaseClient } from './db/client.js';
import { DatabaseError, type CatalogDirectory } from './db/types.js';
import { directoryPath, validateRule, type AccessRule, type Action, type ResourcePath } from '../../../packages/domain/src/access.js';
import type { TaskSnapshot } from '../../../packages/protocol/src/transfer-messages.js';

interface Masks { allow: number; deny: number; inheritedAllow: number; inheritedDeny: number }
interface Policy { entries: Map<string, Masks> }
const bits: Record<Action, number> = { LIST: 1, READ: 2, WRITE: 4 };

/** Admission-time policies only restrict the persistent authorization. A later
 * queued expansion cannot reopen access denied by an earlier pending policy.
 * Directory IDs/parents come from the trusted catalog, never client breadcrumbs.
 */
export class AccessBarriers {
  private readonly parents = new Map<string, string | null>();
  private readonly policies = new Map<string, Set<Policy>>();
  private readonly files = new Map<string, number>();
  private pending = 0;
  private revision = 0;
  constructor(directories: readonly CatalogDirectory[]) {
    if (directories.length > 10_000) throw new DatabaseError('CATALOG_LIMIT');
    for (const value of directories) {
      if (this.parents.has(value.dirId)) throw new DatabaseError('DB_CORRUPT');
      this.parents.set(value.dirId, value.parentId);
    }
    for (const id of this.parents.keys()) this.path(id);
  }
  static async open(db: DatabaseClient): Promise<AccessBarriers> {
    const directories: CatalogDirectory[] = []; let afterId: string | undefined;
    do {
      const page = await db.call('directories.list', { limit: 20, ...(afterId ? { afterId } : {}) });
      directories.push(...page.directories);
      if (directories.length > 10_000 || page.nextId === afterId) throw new DatabaseError('DB_CORRUPT');
      afterId = page.nextId ?? undefined;
    } while (afterId);
    return new AccessBarriers(directories);
  }
  register(value: CatalogDirectory): void {
    if (this.parents.has(value.dirId) || this.parents.size >= 10_000) throw new DatabaseError('DB_CORRUPT');
    this.parents.set(value.dirId, value.parentId);
    try { this.path(value.dirId); } catch (error) { this.parents.delete(value.dirId); throw error; }
  }
  private path(id: string): ResourcePath {
    if (!this.parents.has(id)) throw new DatabaseError('RESOURCE_NOT_FOUND');
    return directoryPath(id, key => this.parents.get(key));
  }
  private compile(userId: string, rules: readonly AccessRule[]): Policy {
    if (!Array.isArray(rules) || rules.length > 256) throw new DatabaseError('ACL_INVALID');
    const entries = new Map<string, Masks>();
    for (const rule of rules) {
      validateRule(rule);
      if (rule.userId !== userId) throw new DatabaseError('ACL_INVALID');
      if (rule.resourceKind === 'directory') this.path(rule.resourceId);
      const key = `${rule.resourceKind}:${rule.resourceId}`, masks = entries.get(key) ?? { allow: 0, deny: 0, inheritedAllow: 0, inheritedDeny: 0 };
      const mask = rule.actions.reduce((value: number, action: Action) => value | bits[action], 0);
      if (rule.effect === 'ALLOW') { masks.allow |= mask; if (rule.inherit) masks.inheritedAllow |= mask; }
      else { masks.deny |= mask; if (rule.inherit) masks.inheritedDeny |= mask; }
      entries.set(key, masks);
    }
    return { entries };
  }
  private permits(policy: Policy, path: ResourcePath, action: Action): boolean {
    const direct = policy.entries.get(`${path.kind}:${path.id}`); let allow = direct?.allow ?? 0, deny = direct?.deny ?? 0;
    for (const id of path.ancestorDirectoryIds) {
      const masks = policy.entries.get(`directory:${id}`);
      allow |= masks?.inheritedAllow ?? 0; deny |= masks?.inheritedDeny ?? 0;
    }
    return !!(allow & bits[action]) && !(deny & bits[action]);
  }
  private taskPath(task: TaskSnapshot): { path: ResourcePath; action: Action } {
    if (task.direction === 'upload') return { path: this.path(task.dirId), action: 'WRITE' };
    const parent = this.path(task.file.dirId);
    return { path: { kind: 'file', id: task.file.fileId, ancestorDirectoryIds: [parent.id, ...parent.ancestorDirectoryIds] }, action: 'READ' };
  }
  assertDirectory(userId: string, dirId: string, action: Action): void {
    const policies = this.policies.get(userId); if (!policies) return;
    const path = this.path(dirId);
    if ([...policies].some(policy => !this.permits(policy, path, action))) throw new DatabaseError('ACCESS_DENIED');
  }
  assertTask(userId: string, task: TaskSnapshot): void {
    if (task.direction === 'download') this.assertFile(task.file.fileId);
    const policies = this.policies.get(userId); if (!policies) return;
    const { path, action } = this.taskPath(task);
    if ([...policies].some(policy => !this.permits(policy, path, action))) throw new DatabaseError('ACCESS_DENIED');
  }
  /** Catalog replies crossing any policy admission/release must be retried. */
  capture(): number { return this.revision; }
  unchanged(userId: string, revision: number): boolean { return revision === this.revision && !this.policies.has(userId); }
  fileVisible(fileId: string): boolean { return !this.files.has(fileId); }
  assertFile(fileId: string): void { if (!this.fileVisible(fileId)) throw new DatabaseError('FILE_RETIRED'); }
  fenceFile(fileId: string): { release(): void } {
    if (this.pending >= 16 || this.revision >= Number.MAX_SAFE_INTEGER - 32) throw new DatabaseError('SERVICE_MAINTENANCE');
    this.files.set(fileId, (this.files.get(fileId) ?? 0) + 1); this.pending++; this.revision++;
    let released = false;
    return { release: () => {
      if (released) return; released = true;
      const remaining = this.files.get(fileId)! - 1;
      if (remaining) this.files.set(fileId, remaining); else this.files.delete(fileId);
      this.pending--; this.revision++;
    } };
  }
  fence(userId: string, rules: readonly AccessRule[]): { denied(task: TaskSnapshot): boolean; deniedRead(fileId:string,dirId:string):boolean;release(): void } {
    if (this.pending >= 16 || this.revision >= Number.MAX_SAFE_INTEGER - 32) throw new DatabaseError('SERVICE_MAINTENANCE');
    const policy = this.compile(userId, rules), policies = this.policies.get(userId) ?? new Set<Policy>();
    policies.add(policy); this.policies.set(userId, policies); this.pending++; this.revision++;
    let released = false;
    return { deniedRead:(id,dirId)=>!this.permits(policy,{kind:'file',id,ancestorDirectoryIds:[dirId,...this.path(dirId).ancestorDirectoryIds]},'READ'), denied: task => { const { path, action } = this.taskPath(task); return !this.permits(policy, path, action); },
      release: () => {
        if (released) return; released = true; policies.delete(policy); this.pending--; this.revision++;
        if (!policies.size) this.policies.delete(userId);
      } };
  }
  stats() { return { directories: this.parents.size, users: this.policies.size, pending: this.pending, revision: this.revision }; }
}
