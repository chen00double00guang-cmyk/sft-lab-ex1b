import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { AccessBarriers } from '../apps/server/src/access-barriers.js';
import { directoryPath, effectiveActions, type AccessRule, type Action } from '../packages/domain/src/access.js';
import type { TaskSnapshot } from '../packages/protocol/src/transfer-messages.js';

const user = randomUUID(), other = randomUUID(), root = randomUUID(), child = randomUUID(), leaf = randomUUID(), file = randomUUID();
const directories = [{ dirId: root, parentId: null, name: 'root' }, { dirId: child, parentId: root, name: 'child' }, { dirId: leaf, parentId: child, name: 'leaf' }];
const rule = (resourceId: string, actions: Action[], effect: AccessRule['effect'] = 'ALLOW', inherit = true): AccessRule =>
  ({ userId: user, resourceKind: 'directory', resourceId, actions, effect, inherit });
function task(direction: 'upload' | 'download', dirId = leaf): TaskSnapshot {
  return (direction === 'upload' ? { direction, dirId } : { direction, file: { fileId: file, dirId } }) as TaskSnapshot;
}
test('file fences deny every reader, hide new catalog results and release only their own bounded admission', () => {
  const barrier = new AccessBarriers(directories), captured = barrier.capture(), first = barrier.fenceFile(file), second = barrier.fenceFile(file);
  for (const userId of [user, other]) assert.throws(() => barrier.assertTask(userId, task('download')), { code: 'FILE_RETIRED' });
  barrier.assertTask(user, task('upload')); barrier.assertFile(randomUUID()); assert.equal(barrier.fileVisible(file), false);
  assert.equal(barrier.unchanged(user, captured), false); assert.equal(barrier.unchanged(user, barrier.capture()), true);
  first.release(); first.release(); assert.equal(barrier.stats().pending, 1); assert.equal(barrier.fileVisible(file), false);
  second.release(); barrier.assertFile(file); assert.equal(barrier.stats().pending, 0);
  assert.equal(barrier.unchanged(other, captured), false);
});
test('file and ACL barriers share the sixteen accepted-write bound', () => {
  const barrier = new AccessBarriers(directories), fences = Array.from({ length: 8 }, () => barrier.fenceFile(file));
  fences.push(...Array.from({ length: 8 }, () => barrier.fence(user, [])));
  assert.throws(() => barrier.fenceFile(randomUUID()), { code: 'SERVICE_MAINTENANCE' });
  assert.throws(() => barrier.fence(other, []), { code: 'SERVICE_MAINTENANCE' });
  for (const fence of fences) fence.release(); assert.equal(barrier.stats().pending, 0);
});
test('compiled synchronous directory policies match the domain evaluator for each action and inheritance combination', () => {
  const barrier = new AccessBarriers(directories), path = directoryPath(leaf, id => directories.find(value => value.dirId === id)?.parentId);
  for (const actions of [['LIST'], ['READ', 'WRITE'], ['LIST', 'READ', 'WRITE']] as Action[][]) {
    for (const inherit of [false, true]) for (const effect of ['ALLOW', 'DENY'] as const) {
      const rules = [rule(root, ['LIST', 'READ', 'WRITE']), rule(child, actions, effect, inherit)];
      const fence = barrier.fence(user, rules), expected = effectiveActions(user, path, rules);
      for (const action of ['LIST', 'READ', 'WRITE'] as const) {
        if (expected.includes(action)) barrier.assertDirectory(user, leaf, action);
        else assert.throws(() => barrier.assertDirectory(user, leaf, action), { code: 'ACCESS_DENIED' });
      }
      fence.release();
    }
  }
});
test('file deny affects that download without stopping writes or another user', () => {
  const barrier = new AccessBarriers(directories), fence = barrier.fence(user, [rule(root, ['READ', 'WRITE']),
    { userId: user, resourceKind: 'file', resourceId: file, actions: ['READ'], effect: 'DENY', inherit: false }]);
  assert.equal(fence.denied(task('download')), true); assert.equal(fence.denied(task('upload')), false);
  assert.throws(() => barrier.assertTask(user, task('download')), { code: 'ACCESS_DENIED' });
  barrier.assertTask(user, task('upload')); barrier.assertTask(other, task('download'));
});
test('queued policies intersect and copied masks survive mutation of the caller rules', () => {
  const barrier = new AccessBarriers(directories), rules = [rule(root, ['READ'])], first = barrier.fence(user, rules);
  rules[0]!.actions = ['READ', 'WRITE'];
  const second = barrier.fence(user, [rule(root, ['READ', 'WRITE'])]);
  assert.throws(() => barrier.assertTask(user, task('upload')), { code: 'ACCESS_DENIED' });
  second.release(); second.release(); assert.equal(barrier.stats().pending, 1);
  assert.throws(() => barrier.assertTask(user, task('upload')), { code: 'ACCESS_DENIED' });
  first.release(); barrier.assertTask(user, task('upload')); assert.equal(barrier.stats().pending, 0);
});
test('catalog generations reject replies even if a complete policy change occurs during the database await', () => {
  const barrier = new AccessBarriers(directories), captured = barrier.capture(), fence = barrier.fence(user, []);
  assert.equal(barrier.unchanged(user, captured), false); fence.release(); assert.equal(barrier.unchanged(user, captured), false);
  assert.equal(barrier.unchanged(user, barrier.capture()), true);
});
test('new trusted directories inherit pending rules; unknown or malformed trees cannot supply lineage', () => {
  const barrier = new AccessBarriers(directories), fence = barrier.fence(user, [rule(root, ['WRITE'])]), id = randomUUID();
  barrier.register({ dirId: id, parentId: leaf, name: 'new' }); assert.equal(fence.denied(task('upload', id)), false);
  assert.throws(() => barrier.register({ dirId: randomUUID(), parentId: randomUUID(), name: 'orphan' }));
  assert.equal(barrier.stats().directories, 4);
  assert.throws(() => new AccessBarriers([{ dirId: root, parentId: child, name: 'a' }, { dirId: child, parentId: root, name: 'b' }]));
  assert.throws(() => new AccessBarriers([directories[0]!, directories[0]!]));
});
test('sixteen accepted policies are bounded; malformed and foreign-user rules do not install a fence', () => {
  const barrier = new AccessBarriers(directories);
  assert.throws(() => barrier.fence(user, [{ ...rule(root, ['READ']), userId: other }]));
  assert.equal(barrier.stats().pending, 0);
  const fences = Array.from({ length: 16 }, () => barrier.fence(user, []));
  assert.throws(() => barrier.fence(user, []), { code: 'SERVICE_MAINTENANCE' });
  for (const fence of fences) fence.release(); assert.equal(barrier.stats().pending, 0);
});
