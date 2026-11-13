import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { copyFileSync, readFileSync, readdirSync, renameSync, writeFileSync } from 'node:fs';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { after, before, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import Database from 'better-sqlite3';
import { build } from 'esbuild';
import { AuditArchive, AUDIT_BATCH_ROWS, AUDIT_MAX_BYTES, AUDIT_ORDINARY_STOP_BYTES, AUDIT_RETENTION_MS } from '../apps/server/src/db/audit-archive.js';

let childRoot: string, childPath: string;
before(async () => {
  childRoot = await fs.mkdtemp(resolve('.runtime/audit-crash-worker-')); childPath = join(childRoot, 'child.mjs');
  await build({ entryPoints: ['tests/helpers/crash-audit-archive.ts'], outfile: childPath, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
});
after(() => fs.rm(childRoot, { recursive: true, force: true }));
async function fixture() {
  const root = await fs.mkdtemp(resolve('.runtime/audit-archive-')), metadata = join(root, 'metadata'); await fs.mkdir(metadata, { mode: 0o700 });
  const path = join(metadata, 'metadata.db'), db = new Database(path); await fs.chmod(path, 0o600);
  db.pragma('journal_mode=WAL'); db.pragma('synchronous=FULL');
  db.exec(`CREATE TABLE audit_events(id INTEGER PRIMARY KEY,occurred_at INTEGER NOT NULL,event TEXT NOT NULL,user_id TEXT,attempt_id TEXT,
    connection_id TEXT,code TEXT NOT NULL,key_id TEXT,file_id TEXT); CREATE INDEX audit_events_time ON audit_events(occurred_at)`);
  const insert = db.prepare('INSERT INTO audit_events(occurred_at,event,user_id,attempt_id,connection_id,code,key_id,file_id) VALUES(?,?,?,?,?,?,?,?)');
  const identity = randomUUID(), ids = [identity, randomUUID(), randomUUID(), randomUUID(), randomUUID()];
  const seed = (count: number, now = Date.now(), wide = false) => db.transaction(() => {
    for (let i = 0; i < count; i++) insert.run(now, wide ? 'E'.repeat(64) : 'TEST_AUDIT', ids[0], wide ? ids[1] : null,
      wide ? ids[2] : null, wide ? 'C'.repeat(64) : 'OK', wide ? ids[3] : null, wide ? ids[4] : null);
  }).immediate();
  return { root, path, metadata, archives: join(metadata, 'audit-archives'), db, seed,
    count: () => (db.prepare('SELECT COUNT(*) AS n FROM audit_events').get() as { n: number }).n,
    close: async () => { if (db.open) db.close(); await fs.rm(root, { recursive: true, force: true }); } };
}
async function exported(path: string) {
  const bytes = await fs.readFile(path), lines = bytes.toString('utf8').trimEnd().split('\n');
  const footer = JSON.parse(lines.pop()!) as { kind: string; sha256: string };
  assert.equal(footer.kind, 'complete'); assert.equal(createHash('sha256').update(`${lines.join('\n')}\n`).digest('hex'), footer.sha256);
  return { header: JSON.parse(lines[0]!) as { records: number; firstId: number; lastId: number },
    rows: lines.slice(1).map(line => JSON.parse(line) as Record<string, unknown>), bytes: bytes.length };
}

test('bounded private exports delete only their exact committed rows and completed archives tolerate later ID reuse', async t => {
  const f = await fixture(); t.after(() => f.close()); f.seed(2507); let archive = new AuditArchive(f.db, f.path);
  t.after(() => archive.close()); const initial = archive.status(); assert.equal(initial.archiveBytes, 0); assert(initial.liveBytes >= 8192);
  const batches = [archive.archiveBatch(), archive.archiveBatch(), archive.archiveBatch()]; assert.deepEqual(batches.map(value => value.rows), [1000, 1000, 507]);
  assert.equal(f.count(), 0); const names = await fs.readdir(f.archives); assert.equal(names.length, 3);
  let total = 0;
  for (const name of names) { const info = await fs.lstat(join(f.archives, name)), evidence = await exported(join(f.archives, name)); total += evidence.bytes;
    assert.equal(info.mode & 0o777, 0o600); assert.equal(info.nlink, 1); assert(evidence.rows.length <= AUDIT_BATCH_ROWS); assert.equal(evidence.header.records, evidence.rows.length);
    assert.equal(evidence.rows[0]?.id, evidence.header.firstId); assert.equal(evidence.rows.at(-1)?.id, evidence.header.lastId); }
  assert.equal(archive.status().archiveBytes, total); archive.close(); f.seed(1);
  assert.equal((f.db.prepare('SELECT id FROM audit_events').get() as { id: number }).id, 1);
  archive = new AuditArchive(f.db, f.path); assert.equal(f.count(), 1); assert.equal(archive.status().archiveFiles, 3);
  t.diagnostic(`AUDIT_ARCHIVE_EVIDENCE ${JSON.stringify({ scenario: 'bounded-export', batches: batches.map(value => value.rows),
    independentDigests: true, privateModes: true, oldIdReusePreserved: true, archiveBytes: total })}`);
});

test('seven-day pruning retains every younger record and uses the youngest archived timestamp', async t => {
  const f = await fixture(); t.after(() => f.close()); const began = Date.UTC(2026, 10, 1); let now = began + 2000;
  f.seed(1, began - 1000); f.seed(1, began + 1000); const archive = new AuditArchive(f.db, f.path, { now: () => now }); t.after(() => archive.close());
  assert.equal(archive.archiveBatch().rows, 2); f.seed(1, began);
  now = began + AUDIT_RETENTION_MS - 1; assert.deepEqual(archive.prune(), { liveRows: 0, archives: 0, archiveBytes: 0 }); assert.equal(f.count(), 1);
  now++; assert.equal(archive.prune().liveRows, 1); assert.equal(archive.status().archiveFiles, 1);
  now = began + AUDIT_RETENTION_MS + 1000; const result = archive.prune(); assert.equal(result.archives, 1); assert(result.archiveBytes > 0);
  assert.deepEqual(archive.prune(), { liveRows: 0, archives: 0, archiveBytes: 0 });
  t.diagnostic('AUDIT_ARCHIVE_EVIDENCE {"scenario":"seven-days","clock":"controlled-worker-clock","retainedBeforeBoundary":true,"youngestArchiveTimestampRespected":true,"duplicatePruned":0}');
});

test('each pruning call is bounded to one thousand live rows and eight expired archives', async t => {
  const f = await fixture(); t.after(() => f.close()); const now = Date.now(), old = now - AUDIT_RETENTION_MS - 1000;
  const archive = new AuditArchive(f.db, f.path, { now: () => now }); t.after(() => archive.close());
  for (let i = 0; i < 12; i++) { f.seed(2, old); archive.archiveBatch(); }
  f.seed(2505, old); const first = archive.prune(), second = archive.prune(), third = archive.prune();
  assert.deepEqual([first.liveRows, second.liveRows, third.liveRows], [1000, 1000, 505]); assert.deepEqual([first.archives, second.archives, third.archives], [8, 4, 0]);
  assert.equal(f.count(), 0); assert.equal(archive.status().archiveFiles, 0);
});

for (const boundary of ['published', 'deleted']) {
  test(`a real process SIGKILL after archive ${boundary} reconciles once before new writes`, { timeout: 30000 }, async t => {
    const f = await fixture(); t.after(() => f.close()); f.seed(7); f.db.close();
    const child = spawn(process.execPath, [childPath, f.path, boundary], { stdio: ['ignore', 'pipe', 'pipe', 'ipc'] });
    let point: { phase?: string; pid?: number; failed?: boolean } | null = null, exit: { code: number | null; signal: NodeJS.Signals | null } | null = null;
    child.on('message', value => { point = value as typeof point; });
    const exited = new Promise<void>((resolveExit, reject) => { child.once('error', reject); child.once('exit', (code, signal) => { exit = { code, signal }; resolveExit(); }); });
    t.after(async () => { if (!exit) child.kill('SIGKILL'); await exited; });
    const end = performance.now() + 10000;
    while (!point && !exit && performance.now() < end) await delay(5);
    assert.deepEqual(point, { phase: boundary, pid: child.pid }); child.kill('SIGKILL'); await exited;
    assert.deepEqual(exit, { code: null, signal: 'SIGKILL' }); assert.throws(() => process.kill(child.pid!, 0), { code: 'ESRCH' });
    const reopened = new Database(f.path); t.after(() => reopened.close());
    const before = (reopened.prepare('SELECT COUNT(*) AS n FROM audit_events').get() as { n: number }).n; assert.equal(before, boundary === 'published' ? 7 : 0);
    const archive = new AuditArchive(reopened, f.path); t.after(() => archive.close()); assert.equal(archive.status().archiveFiles, 1); assert.equal(archive.status().liveRows, 0);
    assert.equal((await fs.readdir(f.archives)).some(name => name.endsWith('.pending') || name.endsWith('.partial')), false);
    assert.equal((await exported(join(f.archives, (await fs.readdir(f.archives))[0]!))).rows.length, 7);
    assert.deepEqual(archive.archiveBatch(), { archiveId: null, rows: 0, bytes: 0 });
    t.diagnostic(`AUDIT_ARCHIVE_EVIDENCE ${JSON.stringify({ scenario: `crash-${boundary}`, actualProcessExit: true, signal: 'SIGKILL',
      liveRowsBeforeReopen: before, archivedRows: 7, independentDigest: true, reconciledOnce: true })}`);
  });
}

test('a real DELETE trigger failure rolls back the whole live batch and leaves a durable retryable export', async t => {
  const f = await fixture(); t.after(() => f.close()); f.seed(10); let archive = new AuditArchive(f.db, f.path); t.after(() => archive.close());
  f.db.exec("CREATE TRIGGER fail_audit_prune BEFORE DELETE ON audit_events WHEN OLD.id=2 BEGIN SELECT RAISE(ABORT,'controlled audit delete failure'); END");
  assert.throws(() => archive.archiveBatch(), { code: 'AUDIT_IO' }); assert.equal(f.count(), 10);
  const names = await fs.readdir(f.archives); assert.equal(names.length, 1); assert(names[0]!.endsWith('.pending'));
  assert.equal((await exported(join(f.archives, names[0]!))).rows.length, 10);
  archive.close(); f.db.exec('DROP TRIGGER fail_audit_prune'); archive = new AuditArchive(f.db, f.path);
  assert.equal(archive.status().liveRows, 0); assert.equal(archive.status().archiveFiles, 1);
});

test('a pending export with a changed or partially missing live batch refuses recovery and preserves remaining rows', async t => {
  const f = await fixture(); t.after(() => f.close()); f.seed(5);
  const archive = new AuditArchive(f.db, f.path, { boundary: phase => { if (phase === 'published') throw new Error('stop after durable export'); } });
  assert.throws(() => archive.archiveBatch(), { code: 'AUDIT_IO' }); archive.close();
  f.db.prepare("UPDATE audit_events SET code='CHANGED' WHERE id=1").run(); assert.throws(() => new AuditArchive(f.db, f.path), { code: 'AUDIT_STATE_UNSAFE' }); assert.equal(f.count(), 5);
  f.db.prepare("UPDATE audit_events SET code='OK' WHERE id=1").run(); f.db.prepare('DELETE FROM audit_events WHERE id=1').run();
  assert.throws(() => new AuditArchive(f.db, f.path), { code: 'AUDIT_STATE_UNSAFE' }); assert.equal(f.count(), 4);
  assert((await fs.readdir(f.archives))[0]!.endsWith('.pending'));
});

test('duplicate archive identities are rejected before any pending live rows are removed', async t => {
  const f = await fixture(); t.after(() => f.close()); f.seed(5);
  const archive = new AuditArchive(f.db, f.path, { boundary: phase => { if (phase === 'published') throw new Error('hold durable pending'); } });
  assert.throws(() => archive.archiveBatch(), { code: 'AUDIT_IO' }); archive.close();
  const pending = (await fs.readdir(f.archives))[0]!, final = pending.replace(/\.pending$/, '.jsonl');
  await fs.copyFile(join(f.archives, pending), join(f.archives, final));
  assert.throws(() => new AuditArchive(f.db, f.path), { code: 'AUDIT_STATE_UNSAFE' }); assert.equal(f.count(), 5);
  assert.equal((await exported(join(f.archives, pending))).rows.length, 5);
  assert.equal((await exported(join(f.archives, final))).rows.length, 5);
});

for (const mutation of ['replace-pending', 'create-final'] as const) {
  test(`a published ${mutation} is rejected before deleting live facts`, async t => {
    const f = await fixture(); t.after(() => f.close()); f.seed(6);
    const archive = new AuditArchive(f.db, f.path, { boundary: phase => {
      if (phase !== 'published') return;
      const pending = join(f.archives, readdirSync(f.archives).find(name => name.endsWith('.pending'))!);
      if (mutation === 'create-final') copyFileSync(pending, pending.replace(/\.pending$/, '.jsonl'));
      else { const bytes = readFileSync(pending); renameSync(pending, join(f.root, 'original-pending')); writeFileSync(pending, bytes, { mode: 0o600, flag: 'wx' }); }
    } });
    t.after(() => archive.close()); assert.throws(() => archive.archiveBatch(), { code: 'AUDIT_STATE_UNSAFE' }); assert.equal(f.count(), 6);
    t.diagnostic(`AUDIT_ARCHIVE_EVIDENCE ${JSON.stringify({ scenario: mutation, rejectedBeforeLiveDelete: true, liveRowsPreserved: 6 })}`);
  });
}

test('bad digest, unsafe links and changed permissions retain evidence and never delete archive targets', async t => {
  const f = await fixture(); t.after(() => f.close()); f.seed(3); let now = Date.now(); const archive = new AuditArchive(f.db, f.path, { now: () => now });
  archive.archiveBatch(); const name = (await fs.readdir(f.archives))[0]!, path = join(f.archives, name), original = await fs.readFile(path);
  const alias = join(f.root, 'archive-alias'); await fs.link(path, alias); now += AUDIT_RETENTION_MS + 1000;
  assert.throws(() => archive.prune(), { code: 'AUDIT_STATE_UNSAFE' }); assert.deepEqual(await fs.readFile(alias), original); assert.deepEqual(await fs.readFile(path), original);
  archive.close(); await fs.unlink(alias); await fs.chmod(path, 0o644); assert.throws(() => new AuditArchive(f.db, f.path), { code: 'AUDIT_STATE_UNSAFE' });
  await fs.chmod(path, 0o600); const corrupted = Buffer.from(original); corrupted[corrupted.length - 5] = corrupted[corrupted.length - 5]! ^ 1; await fs.writeFile(path, corrupted);
  assert.throws(() => new AuditArchive(f.db, f.path), { code: 'AUDIT_STATE_UNSAFE' }); assert.deepEqual(await fs.readFile(path), corrupted);
});

test('unsafe partial links and unknown names are not reclaimed; a genuine bounded partial leaves all live facts', async t => {
  const f = await fixture(); t.after(() => f.close()); f.seed(4); await fs.mkdir(f.archives, { mode: 0o700 });
  const target = join(f.root, 'target'), partial = join(f.archives, `${randomUUID()}.partial`); await fs.writeFile(target, 'preserve target', { mode: 0o600 });
  await fs.symlink(target, partial); assert.throws(() => new AuditArchive(f.db, f.path), { code: 'AUDIT_STATE_UNSAFE' }); assert.equal(await fs.readFile(target, 'utf8'), 'preserve target');
  await fs.unlink(partial); await fs.writeFile(join(f.archives, 'unknown'), 'preserve', { mode: 0o600 });
  assert.throws(() => new AuditArchive(f.db, f.path), { code: 'AUDIT_STATE_UNSAFE' }); assert.equal(f.count(), 4);
  await fs.unlink(join(f.archives, 'unknown')); await fs.writeFile(partial, '{"partial":', { mode: 0o600 });
  const archive = new AuditArchive(f.db, f.path); t.after(() => archive.close()); assert.equal(archive.status().liveRows, 4); assert.equal(archive.status().archiveFiles, 0);
  assert.deepEqual(await fs.readdir(f.archives), []);
});

test('real audit table/index pages cross 124/128 MiB and refuse an export that would exceed the hard budget', { timeout: 60000 }, async t => {
  const f = await fixture(); t.after(() => f.close()); const now = Date.now(), old = now - AUDIT_RETENTION_MS - 1000;
  const archive = new AuditArchive(f.db, f.path, { now: () => now }); t.after(() => archive.close());
  let count = 0, status = archive.status(), ordinaryBytesObserved = 0;
  while (status.totalBytes < AUDIT_MAX_BYTES) {
    const batch = status.totalBytes < AUDIT_ORDINARY_STOP_BYTES - 20 * 1024 ** 2 ? 50000 : 1000;
    f.seed(batch, old, true); count += batch; assert(count <= 1000000); status = archive.status();
    if (!ordinaryBytesObserved && status.totalBytes >= AUDIT_ORDINARY_STOP_BYTES) {
      ordinaryBytesObserved = status.totalBytes; assert.equal(status.ordinaryBlocked, true); assert.equal(status.overLimit, false);
    }
  }
  assert.equal(status.hardLimitBytes, AUDIT_MAX_BYTES); assert.equal(status.stopOrdinaryBytes, AUDIT_ORDINARY_STOP_BYTES);
  assert(status.liveBytes >= AUDIT_MAX_BYTES); assert.equal(status.ordinaryBlocked, true); assert.equal(status.overLimit, true);
  assert.throws(() => archive.archiveBatch(), { code: 'AUDIT_LIMIT' }); assert.equal(f.count(), count); assert.deepEqual(await fs.readdir(f.archives), []);
  assert.equal(archive.prune().liveRows, 1000); assert.equal(f.count(), count - 1000);
  t.diagnostic(`AUDIT_ARCHIVE_EVIDENCE ${JSON.stringify({ scenario: 'real-page-budget', livePageBytes: status.liveBytes, fixtureRows: count,
    ordinaryStopBytes: status.stopOrdinaryBytes, ordinaryBytesObserved, hardLimitBytes: status.hardLimitBytes, overBudgetExportRefused: true,
    liveFactsPreservedBeforeExpiryPrune: true, pruneBatch: 1000,
    scope: 'Explicit trusted pre-existing metadata size fixture; production admission gates are not yet wired.' })}`);
});
