export const ACTIONS = ['LIST', 'READ', 'WRITE'] as const;
export type Action = typeof ACTIONS[number];
export interface AccessRule {
  userId: string;
  resourceKind: 'directory' | 'file';
  resourceId: string;
  actions: readonly Action[];
  effect: 'ALLOW' | 'DENY';
  inherit: boolean;
}
export interface ResourcePath {
  kind: 'directory' | 'file';
  id: string;
  /** Direct parent through root, excluding this resource. Supplied by the trusted catalog. */
  ancestorDirectoryIds: readonly string[];
}

export class AccessError extends Error {
  constructor(readonly code: 'ACL_INVALID' | 'RESOURCE_TREE_INVALID') { super(code); this.name = 'AccessError'; }
}

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
function validId(value: unknown): value is string { return typeof value === 'string' && uuid.test(value) && value !== '00000000-0000-0000-0000-000000000000'; }

/** Validate once when trusted maintenance inputs enter the catalog, never execute them as SQL. */
export function validateRule(rule: AccessRule): void {
  if (!rule || Object.keys(rule).length !== 6 || !validId(rule.userId) || !validId(rule.resourceId)
    || !['directory', 'file'].includes(rule.resourceKind) || !['ALLOW', 'DENY'].includes(rule.effect)
    || typeof rule.inherit !== 'boolean' || !Array.isArray(rule.actions) || rule.actions.length < 1
    || rule.actions.length > ACTIONS.length || new Set(rule.actions).size !== rule.actions.length
    || rule.actions.some(action => !ACTIONS.includes(action))
    || (rule.resourceKind === 'file' && (rule.inherit || rule.effect !== 'DENY' || rule.actions.some(action => action !== 'READ')))) {
    throw new AccessError('ACL_INVALID');
  }
}

/** Default deny; an applicable explicit deny wins over every allow, independently per action. */
export function effectiveActions(userId: string, resource: ResourcePath, rules: readonly AccessRule[]): Action[] {
  if (!validId(userId) || !validId(resource.id) || !['directory', 'file'].includes(resource.kind)
    || !Array.isArray(resource.ancestorDirectoryIds) || resource.ancestorDirectoryIds.length > 32
    || resource.ancestorDirectoryIds.some(id => !validId(id))
    || new Set([resource.id, ...resource.ancestorDirectoryIds]).size !== resource.ancestorDirectoryIds.length + 1) {
    throw new AccessError('RESOURCE_TREE_INVALID');
  }
  const ancestors = new Set(resource.ancestorDirectoryIds);
  const allowed = new Set<Action>(), denied = new Set<Action>();
  for (const rule of rules) {
    validateRule(rule);
    if (rule.userId !== userId) continue;
    const direct = rule.resourceKind === resource.kind && rule.resourceId === resource.id;
    const inherited = rule.resourceKind === 'directory' && rule.inherit && ancestors.has(rule.resourceId);
    if (!direct && !inherited) continue;
    const target = rule.effect === 'DENY' ? denied : allowed;
    for (const action of rule.actions) target.add(action);
  }
  return ACTIONS.filter(action => allowed.has(action) && !denied.has(action)
    && (resource.kind === 'directory' || action === 'READ'));
}

/** Conservative bounded proof: new allows are covered by old allows and old
 * denies are retained or widened. Unproven rewrites need ordinary admission.
 */
export function provableAclTightening(previous: readonly AccessRule[], next: readonly AccessRule[]): boolean {
  for (const rule of [...previous, ...next]) validateRule(rule);
  if (!next.some(rule => rule.effect === 'ALLOW')) return true;
  const covered = (rule: AccessRule, candidates: readonly AccessRule[]) => rule.actions.every(action => candidates.some(candidate =>
    candidate.userId === rule.userId && candidate.resourceKind === rule.resourceKind && candidate.resourceId === rule.resourceId
    && candidate.effect === rule.effect && candidate.actions.includes(action) && (candidate.inherit || !rule.inherit)));
  return next.filter(rule => rule.effect === 'ALLOW').every(rule => covered(rule, previous))
    && previous.filter(rule => rule.effect === 'DENY').every(rule => covered(rule, next));
}

/** Build a bounded lineage from catalog IDs. Neither OS paths nor renderer breadcrumbs are accepted. */
export function directoryPath(id: string, parentOf: (id: string) => string | null | undefined): ResourcePath {
  if (!validId(id)) throw new AccessError('RESOURCE_TREE_INVALID');
  const ancestorDirectoryIds: string[] = [];
  const visited = new Set([id]);
  let parent = parentOf(id);
  while (parent !== null) {
    if (parent === undefined || !validId(parent) || visited.has(parent) || ancestorDirectoryIds.length >= 32) {
      throw new AccessError('RESOURCE_TREE_INVALID');
    }
    visited.add(parent); ancestorDirectoryIds.push(parent); parent = parentOf(parent);
  }
  return { kind: 'directory', id, ancestorDirectoryIds };
}
