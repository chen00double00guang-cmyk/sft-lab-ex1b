import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { directoryPath, effectiveActions, validateRule, type AccessRule, type ResourcePath } from '../packages/domain/src/access.js';

const alice = randomUUID(), bob = randomUUID(), root = randomUUID(), child = randomUUID(), file = randomUUID();
const dir: ResourcePath = { kind: 'directory', id: child, ancestorDirectoryIds: [root] };
const object: ResourcePath = { kind: 'file', id: file, ancestorDirectoryIds: [child, root] };
const allow: AccessRule = { userId: alice, resourceKind: 'directory', resourceId: root, actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true };

test('authorization defaults to deny and inherited grants stay scoped to their user and subtree', () => {
  assert.deepEqual(effectiveActions(alice, dir, []), []);
  assert.deepEqual(effectiveActions(alice, dir, [allow]), ['LIST', 'READ', 'WRITE']);
  assert.deepEqual(effectiveActions(alice, object, [allow]), ['READ']);
  assert.deepEqual(effectiveActions(bob, dir, [allow]), []);
  assert.deepEqual(effectiveActions(alice, { ...dir, ancestorDirectoryIds: [] }, [allow]), []);
});

test('non-inherited grants apply only to their named resource', () => {
  const local = { ...allow, inherit: false };
  assert.deepEqual(effectiveActions(alice, { kind: 'directory', id: root, ancestorDirectoryIds: [] }, [local]), ['LIST', 'READ', 'WRITE']);
  assert.deepEqual(effectiveActions(alice, dir, [local]), []);
  assert.deepEqual(effectiveActions(alice, object, [local]), []);
});

test('directory and single-file denies override grants independently of input ordering', () => {
  const deny: AccessRule = { ...allow, actions: ['WRITE'], effect: 'DENY' };
  for (const rules of [[allow, deny], [deny, allow]]) assert.deepEqual(effectiveActions(alice, dir, rules), ['LIST', 'READ']);
  const fileDeny: AccessRule = { ...deny, resourceKind: 'file', resourceId: file, actions: ['READ'], inherit: false };
  assert.deepEqual(effectiveActions(alice, object, [allow, fileDeny]), []);
  assert.deepEqual(effectiveActions(alice, dir, [allow, fileDeny]), ['LIST', 'READ', 'WRITE']);
  assert.deepEqual(effectiveActions(alice, { ...object, id: randomUUID() }, [allow, fileDeny]), ['READ']);
});

test('catalog lineage rejects missing parents, cycles, excessive depth and operating system paths', () => {
  const parents = new Map<string, string | null>([[root, null], [child, root]]);
  assert.deepEqual(directoryPath(child, id => parents.get(id)), dir);
  assert.throws(() => directoryPath(randomUUID(), id => parents.get(id)), { code: 'RESOURCE_TREE_INVALID' });
  parents.set(root, child);
  assert.throws(() => directoryPath(child, id => parents.get(id)), { code: 'RESOURCE_TREE_INVALID' });
  assert.throws(() => directoryPath('/etc/passwd', () => null), { code: 'RESOURCE_TREE_INVALID' });
  const ids = Array.from({ length: 34 }, () => randomUUID());
  const chain = new Map<string, string | null>(ids.map((id, i) => [id, ids[i + 1] ?? null]));
  assert.throws(() => directoryPath(ids[0]!, id => chain.get(id)), { code: 'RESOURCE_TREE_INVALID' });
  assert.equal(directoryPath(ids[1]!, id => chain.get(id)).ancestorDirectoryIds.length, 32);
});

test('malformed ACL actions and inappropriate single-file grants fail closed', () => {
  for (const bad of [
    { ...allow, actions: [] }, { ...allow, actions: ['READ', 'READ'] },
    { ...allow, actions: ['EXEC'] }, { ...allow, extra: 'ignored?' },
    { ...allow, resourceId: '../objects' }, { ...allow, resourceKind: 'file' },
    { ...allow, resourceKind: 'file', effect: 'DENY', inherit: false, actions: ['WRITE'] },
  ]) assert.throws(() => validateRule(bad as AccessRule), { code: 'ACL_INVALID' });
  assert.throws(() => effectiveActions(alice, { ...dir, ancestorDirectoryIds: [child] }, [allow]), { code: 'RESOURCE_TREE_INVALID' });
});
