import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { build } from 'esbuild';
import { SecurityReceipts } from '../apps/server/src/admin/receipts.js';
import type { SecurityChange } from '../apps/server/src/admin/receipts.js';

async function root() { return fs.mkdtemp(resolve('.runtime/admin-receipts-')); }
const disabled = (): SecurityChange => ({ kind: 'USER_DISABLED', userId: randomUUID() });
test('independent receipts sync a linked intent/applied chain and keep immutable bounded checkpoints through reopen', async t => {
  const directory = await root(); t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const ledger = await SecurityReceipts.open(directory), origin = ledger.checkpoint(), change = disabled(), originalUserId = change.userId;
  const operation = ledger.begin(change); change.userId = randomUUID(); const operationId = await operation;
  assert.equal(ledger.stats().pendingIntents, 1); assert.equal(ledger.stats().maintenanceRequired, true);
  const checkpoint = await ledger.complete(operationId); assert.equal(checkpoint.sequence, 2); assert.equal(ledger.stats().maintenanceRequired, false);
  const records = ledger.since(origin); assert.deepEqual(records.map(value => value.phase), ['INTENT', 'APPLIED']);
  assert.equal(records[0]!.change.userId, originalUserId); records[0]!.change.userId = randomUUID();
  assert.equal(ledger.since(origin)[0]!.change.userId, originalUserId);
  for (const name of await fs.readdir(directory)) assert.equal((await fs.lstat(join(directory, name))).mode & 0o777, 0o600);
  assert.equal((await fs.stat(directory)).mode & 0o777, 0o700); await ledger.close();
  const reopened = await SecurityReceipts.open(directory, { create: false });
  try { assert.deepEqual(reopened.checkpoint(), checkpoint); assert.equal(reopened.stats().maintenanceRequired, false); assert.equal(reopened.since(origin).length, 2); }
  finally { await reopened.close(); }
});
test('an unfinished safety intent survives restart and cannot be hidden by a stale snapshot checkpoint', async t => {
  const directory = await root(); t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const ledger = await SecurityReceipts.open(directory), origin = ledger.checkpoint(), operationId = await ledger.begin(disabled()); await ledger.close();
  const reopened = await SecurityReceipts.open(directory, { create: false });
  try {
    assert.equal(reopened.stats().pendingIntents, 1); assert.equal(reopened.stats().maintenanceRequired, true);
    assert.equal(reopened.since(origin)[0]!.operationId, operationId);
    for (const invalid of [{ ...origin, ledgerId: randomUUID() }, { ...origin, sequence: 2 }, { ...origin, hash: '1'.repeat(64) }]) {
      assert.throws(() => reopened.since(invalid), { code: 'RECEIPT_CHECKPOINT_MISMATCH' });
    }
    await reopened.complete(operationId); assert.equal(reopened.stats().maintenanceRequired, false);
  } finally { await reopened.close(); }
});
test('receipt record deletion, truncation, content tampering and an orphan applied record are rejected', async () => {
  for (const damage of ['delete', 'truncate', 'change', 'orphan'] as const) {
    const directory = await root(), ledger = await SecurityReceipts.open(directory), operation = await ledger.begin(disabled());
    await ledger.complete(operation); await ledger.close();
    try {
      const path = join(directory, '00000001.json');
      if (damage === 'delete') await fs.unlink(join(directory, '00000002.json'));
      if (damage === 'truncate') await fs.truncate(path, 12);
      if (damage === 'change') { const value = JSON.parse(await fs.readFile(path, 'utf8')); value.change.userId = randomUUID(); await fs.writeFile(path, JSON.stringify(value)); }
      if (damage === 'orphan') {
        const value = JSON.parse(await fs.readFile(path, 'utf8')); delete value.hash; value.phase = 'APPLIED';
        value.hash = createHash('sha256').update(JSON.stringify(value)).digest('hex'); await fs.writeFile(path, JSON.stringify(value));
      }
      await assert.rejects(SecurityReceipts.open(directory, { create: false }));
      assert(!((await fs.readdir(directory)).includes('owner.lock')));
    } finally { await fs.rm(directory, { recursive: true, force: true }); }
  }
});
test('the saved high-water anchor detects a removed suffix while a durable unanchored suffix requires maintenance', async t => {
  const directory = await root(); t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const ledger = await SecurityReceipts.open(directory), origin = ledger.checkpoint(), operation = await ledger.begin(disabled());
  const oldHead = await fs.readFile(join(directory, 'head.json')); await ledger.complete(operation); await ledger.close();
  await fs.writeFile(join(directory, 'head.json'), oldHead);
  const reopened = await SecurityReceipts.open(directory, { create: false });
  try {
    assert.equal(reopened.checkpoint().sequence, 2); assert.equal(reopened.stats().recoveredTail, true); assert.equal(reopened.stats().maintenanceRequired, true);
    assert.equal(reopened.since(origin).length, 2);
    await assert.rejects(reopened.begin(disabled()), { code: 'RECEIPT_MAINTENANCE_REQUIRED' });
  } finally { await reopened.close(); }
  const again = await SecurityReceipts.open(directory, { create: false }); assert.equal(again.stats().recoveredTail, true); await again.close();
});
test('matching applied slots are reserved and record/byte budgets fail closed without overwriting prior evidence', async () => {
  for (const options of [{ maxRecords: 2 }, { maxBytes: 512 }]) {
    const directory = await root(), ledger = await SecurityReceipts.open(directory, options);
    try {
      if ('maxRecords' in options) { const id = await ledger.begin(disabled()); await ledger.complete(id); assert.equal(ledger.checkpoint().sequence, 2); }
      const checkpoint = ledger.checkpoint(); await assert.rejects(ledger.begin(disabled()), { code: 'RECEIPT_MAINTENANCE_REQUIRED' });
      assert.deepEqual(ledger.checkpoint(), checkpoint); assert.equal(ledger.stats().failed, true);
    } finally { await ledger.close(); await fs.rm(directory, { recursive: true, force: true }); }
  }
});
test('at most sixteen accepted ledger writes retain their slots; close shares a full drain and rejects later writes', async t => {
  const directory = await root(); t.after(() => fs.rm(directory, { recursive: true, force: true })); const ledger = await SecurityReceipts.open(directory);
  const writes = Array.from({ length: 16 }, () => ledger.begin(disabled()));
  assert.equal(ledger.stats().accepted, 16); await assert.rejects(ledger.begin(disabled()), { code: 'RECEIPT_BUSY' });
  const ids = await Promise.all(writes), completions = ids.map(id => ledger.complete(id));
  const closing = ledger.close(); assert.equal(ledger.close(), closing);
  await assert.rejects(ledger.begin(disabled()), { code: 'RECEIPT_CLOSED' }); await Promise.all(completions); await closing;
  const reopened = await SecurityReceipts.open(directory); assert.equal(reopened.checkpoint().sequence, 32); assert.equal(reopened.stats().pendingIntents, 0); await reopened.close();
});
test('private paths reject symlinks, hardlinks, permissive files, foreign names and a second live owner', async () => {
  for (const damage of ['symlink', 'hardlink', 'permissions', 'unknown'] as const) {
    const parent = await root(), directory = join(parent, 'receipts'), ledger = await SecurityReceipts.open(directory); await ledger.close();
    try {
      const path = join(directory, 'head.json');
      if (damage === 'symlink') { await fs.rename(path, join(parent, 'head')); await fs.symlink(join(parent, 'head'), path); }
      if (damage === 'hardlink') await fs.link(path, join(parent, 'head-link'));
      if (damage === 'permissions') await fs.chmod(path, 0o644);
      if (damage === 'unknown') await fs.writeFile(join(directory, '.pending-unknown'), '{}', { mode: 0o600 });
      await assert.rejects(SecurityReceipts.open(directory));
    } finally { await fs.rm(parent, { recursive: true, force: true }); }
  }
  const directory = await root(), ledger = await SecurityReceipts.open(directory);
  try { await assert.rejects(SecurityReceipts.open(directory), { code: 'RECEIPT_IN_USE' }); assert.equal((await fs.readdir(directory)).includes('owner.lock'), true); }
  finally { await ledger.close(); await fs.rm(directory, { recursive: true, force: true }); }
});
test('actual head write failure never acknowledges applied state; a complete tail remains visibly uncertain on reopen', async t => {
  const directory = await root(); t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const ledger = await SecurityReceipts.open(directory), operation = await ledger.begin(disabled());
  await fs.chmod(join(directory, 'head.json'), 0o400);
  await assert.rejects(ledger.complete(operation), { code: 'RECEIPT_MAINTENANCE_REQUIRED' });
  assert.equal(ledger.stats().failed, true); assert.equal(ledger.checkpoint().sequence, 1); await ledger.close();
  await fs.chmod(join(directory, 'head.json'), 0o600); const reopened = await SecurityReceipts.open(directory);
  assert.equal(reopened.checkpoint().sequence, 2); assert.equal(reopened.stats().recoveredTail, true); assert.equal(reopened.stats().maintenanceRequired, true); await reopened.close();
});
test('real SIGKILL reclaims a dead receipt owner despite PID reuse and preserves its durable intent', async t => {
  const parent = await root(), directory = join(parent, 'receipts'), outfile = join(parent, 'receipts.mjs');
  t.after(() => fs.rm(parent, { recursive: true, force: true }));
  await build({ entryPoints: ['apps/server/src/admin/receipts.ts'], outfile, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  const code = "const {SecurityReceipts}=await import(process.argv[1]);const ledger=await SecurityReceipts.open(process.argv[2]);await ledger.begin({kind:'USER_DISABLED',userId:process.argv[3]});process.stdout.write('DURABLE\\n');setInterval(()=>{},1000);";
  const child = spawn(process.execPath, ['--input-type=module', '-e', code, outfile, directory, randomUUID()], { stdio: ['ignore', 'pipe', 'pipe'] });
  const exit = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolveExit, reject) => { child.once('error', reject); child.once('exit', (code, signal) => resolveExit({ code, signal })); });
  let output = ''; child.stdout!.on('data', value => { output += value; }); child.stderr!.on('data', value => { output += value; });
  try {
    const end = performance.now() + 5000; while (!output.includes('DURABLE') && performance.now() < end) await delay(5);
    assert(output.includes('DURABLE')); await assert.rejects(SecurityReceipts.open(directory), { code: 'RECEIPT_IN_USE' });
    child.kill('SIGKILL'); assert.equal((await exit).signal, 'SIGKILL');
    const lockPath = join(directory, 'owner.lock'), oldOwner = JSON.parse(await fs.readFile(lockPath, 'utf8'));
    await fs.writeFile(lockPath, JSON.stringify({ ...oldOwner, pid: process.pid }));
    const reopened = await SecurityReceipts.open(directory, { create: false });
    try { assert.equal(reopened.stats().pendingIntents, 1); assert.equal(reopened.stats().maintenanceRequired, true); assert.equal(reopened.checkpoint().sequence, 1); }
    finally { await reopened.close(); }
    t.diagnostic('SECURITY_RECEIPT_EVIDENCE {"realSigkill":true,"deadOwnerReclaimed":true,"durableIntents":1,"requiresMaintenance":true}');
  } finally { child.kill('SIGKILL'); await exit; }
});
test('only explicit nonsecret safety changes are recordable, including a copied validated ACL', async t => {
  const directory = await root(), ledger = await SecurityReceipts.open(directory);
  t.after(async () => { await ledger.close(); await fs.rm(directory, { recursive: true, force: true }); });
  assert.throws(() => ledger.begin({ ...disabled(), password: 'never-persist' } as never));
  assert.throws(() => ledger.begin({ kind: 'PASSWORD_RESET', userId: 'bad' }));
  const userId = randomUUID(), rules = [{ userId, resourceKind: 'directory' as const, resourceId: randomUUID(), actions: ['READ' as const], effect: 'DENY' as const, inherit: true }];
  const origin = ledger.checkpoint(), operation = ledger.begin({ kind: 'ACL_REPLACED', userId, rules }); rules.length = 0;
  const operationId = await operation; await ledger.complete(operationId);
  const record = ledger.since(origin)[0]!; assert.equal(record.change.kind, 'ACL_REPLACED');
  if (record.change.kind === 'ACL_REPLACED') assert.equal(record.change.rules.length, 1);
  assert(!JSON.stringify(ledger.since(origin)).includes('never-persist'));
});
test('legacy live PID locks and unsupported lock versions remain closed during kernel-lease migration', async t => {
  const directory = await root(); t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const ledger = await SecurityReceipts.open(directory); await ledger.close();
  const path = join(directory, 'owner.lock'), owner = { pid: process.pid, token: randomUUID() };
  await fs.writeFile(path, JSON.stringify(owner), { mode: 0o600 });
  await assert.rejects(SecurityReceipts.open(directory), { code: 'RECEIPT_IN_USE' });
  assert.deepEqual(JSON.parse(await fs.readFile(path, 'utf8')), owner);
  await fs.writeFile(path, JSON.stringify({ ...owner, version: 3 }));
  await assert.rejects(SecurityReceipts.open(directory), { code: 'RECEIPT_CORRUPT' });
  assert.equal(JSON.parse(await fs.readFile(path, 'utf8')).version, 3);
});
test('business-volume reference requires its original independent ledger and rejects overlapping or replaced state', async t => {
  const parent = await root(); t.after(() => fs.rm(parent, { recursive: true, force: true }));
  const data = join(parent, 'data'), directory = join(parent, 'security'); await fs.mkdir(data, { mode: 0o700 });
  await assert.rejects(SecurityReceipts.forData(data, data), { code: 'RECEIPT_UNSAFE_PATH' });
  await assert.rejects(SecurityReceipts.forData(data, join(data, 'nested')), { code: 'RECEIPT_UNSAFE_PATH' });
  await assert.rejects(SecurityReceipts.forData(data, parent), { code: 'RECEIPT_UNSAFE_PATH' });
  const first = await SecurityReceipts.forData(data, directory), checkpoint = first.checkpoint(); await first.close();
  const reopened = await SecurityReceipts.forData(data, directory); assert.deepEqual(reopened.checkpoint(), checkpoint); await reopened.close();
  await fs.rename(directory, join(parent, 'saved'));
  await assert.rejects(SecurityReceipts.forData(data, directory), { code: 'ENOENT' });
  const replacement = await SecurityReceipts.open(directory); await replacement.close();
  await assert.rejects(SecurityReceipts.forData(data, directory), { code: 'RECEIPT_CHECKPOINT_MISMATCH' });
});
test('an independent ledger with existing facts cannot be silently adopted by an unrelated fresh business volume', async t => {
  const parent = await root(); t.after(() => fs.rm(parent, { recursive: true, force: true }));
  const data = join(parent, 'new-data'), directory = join(parent, 'security'); await fs.mkdir(data, { mode: 0o700 });
  const ledger = await SecurityReceipts.open(directory), operation = await ledger.begin(disabled()); await ledger.complete(operation); await ledger.close();
  await assert.rejects(SecurityReceipts.forData(data, directory), { code: 'RECEIPT_REFERENCE_REQUIRED' });
  await assert.rejects(fs.stat(join(data, 'security-reference.json')), { code: 'ENOENT' });
});
