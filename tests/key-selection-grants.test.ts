import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { after, before, test } from 'node:test';
import { KeySelectionGrants, captureKeyFile } from '../apps/desktop/src/key-grants.js';
import { readKeyEnrollment, type KeyEnrollment } from '../packages/security/src/key-material.js';
import { emptySession, isAgentStatusMessage, validKeyAuthentication, validKeyPassphrase, type KeySelectionScope } from '../apps/desktop/src/shared.js';

let root: string;
before(async () => { await fs.mkdir('.runtime', { recursive: true, mode: 0o700 }); root = await fs.mkdtemp(resolve('.runtime/key-grants-')); });
after(async () => { await fs.rm(root, { recursive: true, force: true }); });
const scope = (): KeySelectionScope => ({ profileId: randomUUID(), connectionId: randomUUID(), agentPid: process.pid });
const enrollment = (): KeyEnrollment => ({ schemaVersion: 1, algorithm: 'ed25519', username: 'alice', userId: randomUUID(), keyId: randomUUID(), fingerprint: 'a'.repeat(64) });
async function file(content: string | Uint8Array = 'encrypted-content-placeholder', mode = 0o600) {
  const path = join(root, randomUUID()); await fs.writeFile(path, content, { mode }); await fs.chmod(path, mode); return path;
}
async function input(context = scope()) {
  return { selection: await captureKeyFile(await file(), true), enrollment: enrollment(), scope: context, privateKeyName: 'alice-key.pem', receiptName: 'alice-receipt.json' };
}

test('native key capabilities expose public summaries, snapshot inputs and consume once', async () => {
  const grants = new KeySelectionGrants(), original = await input(), publicValue = grants.add(original);
  const oldPath = original.selection.path, oldUser = original.enrollment.userId, oldScope = { ...original.scope };
  original.scope.connectionId = randomUUID(); original.enrollment = enrollment(); publicValue.enrollment = enrollment();
  assert(!JSON.stringify(grants.summary(oldScope)).includes(oldPath)); assert.equal(grants.summary(oldScope)?.enrollment.userId, oldUser);
  const authorized = grants.consume(publicValue.selectionId, oldScope);
  assert.equal(authorized.selection.path, oldPath); assert.equal(authorized.enrollment.userId, oldUser); assert.deepEqual(authorized.scope, oldScope);
  assert.equal(grants.summary(oldScope), null); assert.throws(() => grants.consume(publicValue.selectionId, oldScope), { code: 'KEY_SELECTION_REQUIRED' });
});

for (const boundary of ['profile', 'connection', 'process', 'expired', 'wrong-id', 'clear', 'replace'] as const) {
  test(`native key capability is invalid after ${boundary}`, async () => {
    let now = 1000; const grants = new KeySelectionGrants(() => now), original = await input(), selected = grants.add(original), context = { ...original.scope };
    if (boundary === 'profile') context.profileId = randomUUID();
    if (boundary === 'connection') context.connectionId = randomUUID();
    if (boundary === 'process') context.agentPid++;
    if (boundary === 'expired') now += 600_000;
    if (boundary === 'clear') grants.clear();
    if (boundary === 'replace') grants.add(await input(context));
    const code = ['profile', 'connection', 'process'].includes(boundary) ? 'SELECTION_SCOPE' : boundary === 'expired' ? 'KEY_SELECTION_EXPIRED' : 'KEY_SELECTION_REQUIRED';
    assert.throws(() => grants.consume(boundary === 'wrong-id' ? randomUUID() : selected.selectionId, context), { code });
    assert.equal(grants.summary(original.scope), null);
  });
}

test('a mismatched public-summary query invalidates the old capability permanently', async () => {
  const grants = new KeySelectionGrants(), original = await input(), value = grants.add(original);
  assert.equal(grants.summary({ ...original.scope, connectionId: randomUUID() }), null);
  assert.equal(grants.summary(original.scope), null); assert.throws(() => grants.consume(value.selectionId, original.scope), { code: 'KEY_SELECTION_REQUIRED' });
});

test('native metadata capture refuses link/special/permissions/size problems and reads a public receipt safely', async () => {
  const valid = await file(), selected = await captureKeyFile(valid, true); assert.equal(selected.path, await fs.realpath(valid));
  for (const mode of [0o400, 0o644, 0o660, 0o700, 0o1600]) await assert.rejects(captureKeyFile(await file('test', mode), true), { code: 'KEY_FILE_UNSAFE' });
  const link = join(root, randomUUID()); await fs.symlink(valid, link); await assert.rejects(captureKeyFile(link, true), { code: 'KEY_FILE_UNSAFE' });
  const hard = join(root, randomUUID()); await fs.link(valid, hard); await assert.rejects(captureKeyFile(valid, true), { code: 'KEY_FILE_UNSAFE' }); await fs.unlink(hard);
  await assert.rejects(captureKeyFile(root, true), { code: 'KEY_FILE_UNSAFE' });
  await assert.rejects(captureKeyFile(await file(''), true), { code: 'KEY_FORMAT_INVALID' });
  await assert.rejects(captureKeyFile(await file(Buffer.alloc(16385)), true), { code: 'KEY_TOO_LARGE' });
  await assert.rejects(captureKeyFile('relative-key.pem', true), { code: 'KEY_BAD_INPUT' });
  await assert.rejects(captureKeyFile(join(root, 'missing'), true), { code: 'KEY_FILE_UNREADABLE', message: 'KEY_FILE_UNREADABLE' });
  const receipt = enrollment(); assert.deepEqual(await readKeyEnrollment(await captureKeyFile(await file(JSON.stringify(receipt), 0o644), false)), receipt);
  await assert.rejects(captureKeyFile(await file(JSON.stringify(receipt), 0o666), false), { code: 'KEY_FILE_UNSAFE' });
  await assert.rejects(captureKeyFile(await file(Buffer.alloc(4097)), false), { code: 'KEY_TOO_LARGE' });
});

test('key passphrase validation bounds input before encoding and accepts only 1–1024 UTF-8 bytes', () => {
  for (const value of [null, 4, '', 'x'.repeat(1025), '密'.repeat(342)]) assert.equal(validKeyPassphrase(value), false);
  assert.equal(validKeyPassphrase('x'.repeat(1024)), true); assert.equal(validKeyPassphrase('密'.repeat(341)), true);
});

test('Agent public-key status accepts only public identity fields and bounded status codes', () => {
  const state = { available: true, state: 'unlocked', enrollment: enrollment(), code: null };
  assert(validKeyAuthentication(state)); assert(validKeyAuthentication(emptySession().keyAuthentication));
  for (const invalid of [{ ...state, privateKey: 'forbidden' }, { ...state, code: '/private/material' }, { ...state, state: 'secret' },
    { ...state, enrollment: { ...state.enrollment, path: '/private/key' } }, { ...state, enrollment: { ...state.enrollment, username: 'a\n' } },
    { ...state, enrollment: { ...state.enrollment, keyId: '00000000-0000-0000-0000-000000000000' } }]) assert(!validKeyAuthentication(invalid));
  const message = { version: 1, type: 'status', pid: process.pid, nodeVersion: process.versions.node, platform: process.platform, arch: process.arch,
    startedAt: new Date().toISOString(), uptimeSeconds: 1, session: { ...emptySession(), keyAuthentication: state } };
  assert(isAgentStatusMessage(message));
  assert(!isAgentStatusMessage({ ...message, session: { ...message.session, keyAuthentication: { ...state, privateKey: 'forbidden' } } }));
});
