import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import fs, { type FileHandle } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { LOG_FILE_BYTES, LOG_FILE_COUNT, LOG_PENDING_RECORDS, RuntimeLog, type RuntimeLogClock, type RuntimeLogEntry } from '../apps/server/src/runtime-log.js';

const quietClock: RuntimeLogClock = { now: () => 0, every: () => () => {} };
async function fixture() {
  const root = await fs.mkdtemp(resolve('.runtime/log-budget-'));
  return { root, path: join(root, 'logs/server.jsonl'), close: () => fs.rm(root, { recursive: true, force: true }) };
}
async function rows(path: string): Promise<Record<string, unknown>[]> {
  const text = await fs.readFile(path, 'utf8'); assert(text.endsWith('\n'));
  return text.trimEnd().split('\n').filter(Boolean).map(line => JSON.parse(line) as Record<string, unknown>);
}

test('actual writes rotate five private 10 MiB files, preserve JSON lines and resume after reopen', { timeout: 60000 }, async t => {
  const f = await fixture(); t.after(() => f.close()); const log = await RuntimeLog.open(f.root, undefined, quietClock);
  t.after(() => log.close());
  const entry: RuntimeLogEntry = { event: 'E'.repeat(64), code: 'C'.repeat(64), connectionId: randomUUID(), userId: randomUUID(),
    requestId: randomUUID(), transferId: randomUUID(), taskRevision: '18446744073709551615', bytes: Number.MAX_SAFE_INTEGER,
    durationMs: Number.MAX_SAFE_INTEGER, count: Number.MAX_SAFE_INTEGER, sourceEvent: 'S'.repeat(64) };
  const lineBytes = Buffer.byteLength(`${JSON.stringify({ timestamp: new Date().toISOString(), ...entry })}\n`);
  let producedBytes = 0, events = 0;
  while (producedBytes < 62 * 1024 ** 2) {
    for (let i = 0; i < 120; i++) { assert.equal(log.record(entry), true); events++; }
    await log.flush();
    producedBytes = events * lineBytes;
  }
  await log.close(); assert.equal(log.stats().droppedRecords, 0); assert(log.stats().rotations >= 6);
  const names = await fs.readdir(join(f.root, 'logs')); assert.equal(names.length, LOG_FILE_COUNT);
  let total = 0;
  for (const name of names) {
    const path = join(f.root, 'logs', name), info = await fs.lstat(path); total += info.size;
    assert(info.size <= LOG_FILE_BYTES); assert.equal(info.mode & 0o777, 0o600); assert.equal(info.nlink, 1);
    if (name !== 'server.jsonl') assert(info.size > LOG_FILE_BYTES - 1024);
    const parsed = await rows(path); assert(parsed.length > 0);
    for (const row of parsed) { assert.equal(row.event, entry.event); assert.equal(row.transferId, entry.transferId); assert.equal(typeof row.timestamp, 'string'); }
  }
  assert(total <= LOG_FILE_BYTES * LOG_FILE_COUNT); assert.equal((await fs.stat(join(f.root, 'logs'))).mode & 0o777, 0o700);
  const reopened = await RuntimeLog.open(f.root, undefined, quietClock); assert(reopened.record({ event: 'RESTARTED', code: 'OK' })); await reopened.close();
  assert.equal((await rows(f.path)).at(-1)?.event, 'RESTARTED');
  t.diagnostic(`RUNTIME_LOG_EVIDENCE ${JSON.stringify({ scenario: 'real-rotation', maxFileBytes: LOG_FILE_BYTES, files: names.length,
    writtenRecords: events, producedBytesAtLeast: producedBytes, retainedBytes: total, rotations: log.stats().rotations,
    allLinesParsed: true, privateModes: true, normalReopenAppended: true })}`);
});

test('only declared structured fields enter logs; secrets, paths and malformed identifiers are rejected', async t => {
  const f = await fixture(); t.after(() => f.close()); const log = await RuntimeLog.open(f.root, undefined, quietClock);
  t.after(() => log.close());
  const secret = randomUUID();
  for (const input of [{ event: 'LOGIN', code: 'OK', password: secret }, { event: 'LOGIN', code: 'OK', path: '/private/source' },
    { event: 'bad\nevent', code: 'OK' }, { event: 'LOGIN', code: secret }, { event: 'LOGIN', code: 'OK', userId: '/private/path' },
    { event: 'LOGIN', code: 'OK', taskRevision: '18446744073709551616' }, { event: 'LOGIN', code: 'OK', bytes: -1 }]) {
    assert.equal(log.record(input as RuntimeLogEntry), false);
  }
  assert(log.record({ event: 'LOGIN', code: 'OK', userId: randomUUID(), transferId: randomUUID() })); await log.close();
  const text = await fs.readFile(f.path, 'utf8'); assert(!text.includes(secret)); assert(!text.includes('/private'));
  assert.equal((await rows(f.path)).filter(row => row.event === 'LOGIN').length, 1); assert.equal(log.stats().invalidRecords, 7);
  assert.equal((await rows(f.path)).at(-1)?.event, 'LOG_INVALID_SUMMARY'); assert.equal((await rows(f.path)).at(-1)?.count, 7);
});

test('ordinary repeated rate limits merge by bounded event/code windows and flush their exact count on close', async t => {
  const f = await fixture(); t.after(() => f.close()); let now = 0, tick!: () => void, cancelled = false;
  const time: RuntimeLogClock = { now: () => now, every: (ms, action) => { assert.equal(ms, 1000); tick = action; return () => { cancelled = true; }; } };
  const log = await RuntimeLog.open(f.root, undefined, time); t.after(() => log.close());
  for (let i = 0; i < 1001; i++) assert(log.record({ event: 'ADMISSION_REJECTED', code: 'RATE_LIMITED', connectionId: randomUUID() }));
  await log.flush(); assert.equal((await rows(f.path)).length, 1); assert.equal(log.stats().rateKeys, 1); assert.equal(log.stats().mergedRateEvents, 1000);
  now = 60000; tick(); await log.flush(); assert.deepEqual((await rows(f.path)).at(-1), {
    timestamp: (await rows(f.path)).at(-1)!.timestamp, event: 'RATE_LIMIT_SUMMARY', code: 'RATE_LIMITED', sourceEvent: 'ADMISSION_REJECTED', count: 1000, durationMs: 60000 });
  for (let i = 0; i < 64; i++) assert(log.record({ event: `RATE_${i}`, code: 'RATE_LIMITED' }));
  assert.equal(log.record({ event: 'RATE_EXCESS', code: 'RATE_LIMITED' }), false); assert.equal(log.stats().rateKeys, 64);
  now = 120000; tick(); await log.flush();
  for (let i = 0; i < 8; i++) assert(log.record({ event: 'CONNECTION_CLOSED', code: 'RATE_LIMITED' }));
  await log.close(); assert.equal(cancelled, true); assert.equal((await rows(f.path)).filter(row => row.event === 'RATE_LIMIT_SUMMARY').at(-1)?.count, 7);
  assert.equal(log.stats().rateKeys, 0); assert.equal(log.stats().droppedRecords, 1);
  t.diagnostic('RUNTIME_LOG_EVIDENCE {"scenario":"rate-merge","firstWindowEvents":1001,"firstSummaryCount":1000,"closeSummaryCount":7,"clock":"controlled-monotonic-clock","keysBounded":true,"maximumKeys":64,"excessKeyRejected":true}');
});

test('the async queue counts in-flight records, rejects overflow and lets timers run while disk write is held', async t => {
  const f = await fixture(); t.after(() => f.close()); const original = fs.open; let release!: () => void, started = false;
  const held = new Promise<void>(resolveHeld => { release = resolveHeld; });
  const mock = t.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
    const file = await original(...args);
    if (args[0] === f.path) {
      const write = file.write.bind(file);
      t.mock.method(file, 'write', async (...input: Parameters<FileHandle['write']>) => { started = true; await held; return write(...input); });
    }
    return file;
  });
  const log = await RuntimeLog.open(f.root, undefined, quietClock); mock.mock.restore();
  t.after(async () => { release(); await log.close(); });
  for (let i = 0; i < LOG_PENDING_RECORDS; i++) assert(log.record({ event: 'QUEUED', code: 'OK' }));
  assert.equal(log.record({ event: 'OVERFLOW', code: 'OK' }), false);
  while (!started) await delay(1);
  assert.equal(log.stats().pendingRecords, LOG_PENDING_RECORDS); assert(log.stats().pendingBytes <= LOG_PENDING_RECORDS * 1024);
  assert.equal(log.record({ event: 'INFLIGHT_OVERFLOW', code: 'OK' }), false);
  let ticks = 0; const timer = setInterval(() => ticks++, 1); await delay(20); clearInterval(timer); assert(ticks > 0);
  let closed = false; const closing = log.close().then(() => { closed = true; }); await delay(5); assert.equal(closed, false);
  release(); await closing; assert.equal(log.stats().pendingRecords, 0); assert.equal(log.stats().droppedRecords, 2);
  assert.equal((await rows(f.path)).length, LOG_PENDING_RECORDS + 1);
  assert.equal((await rows(f.path)).at(-1)?.event, 'LOG_DROPPED_SUMMARY'); assert.equal((await rows(f.path)).at(-1)?.count, 2);
  t.diagnostic(`RUNTIME_LOG_EVIDENCE ${JSON.stringify({ scenario: 'bounded-queue', maximumPending: LOG_PENDING_RECORDS,
    inFlightCounted: true, overflowDropped: 2, timerTicks: ticks, closeWaited: true })}`);
});

test('symlinks, extra hardlinks, unsafe modes and unexpected leaves fail startup without modifying targets', async t => {
  const f = await fixture(); t.after(() => f.close());
  for (const kind of ['symlink', 'hardlink', 'permissions', 'directory', 'unexpected'] as const) {
    const root = join(f.root, kind), logs = join(root, 'logs'), path = join(logs, kind === 'unexpected' ? 'server.jsonl.5' : 'server.jsonl');
    await fs.mkdir(logs, { recursive: true, mode: 0o700 });
    const target = join(f.root, `${kind}-target`), bytes = '{"preserve":true}\n'; await fs.writeFile(target, bytes, { mode: 0o600 });
    if (kind === 'symlink') await fs.symlink(target, path); else if (kind === 'hardlink') await fs.link(target, path);
    else if (kind === 'directory') await fs.mkdir(path, { mode: 0o700 });
    else await fs.writeFile(path, bytes, { mode: kind === 'permissions' ? 0o644 : 0o600 });
    await assert.rejects(RuntimeLog.open(root), { code: 'LOG_STATE_UNSAFE' }); assert.equal(await fs.readFile(target, 'utf8'), bytes);
  }
});

test('real directory permission loss stops the writer, keeps a visible failure and rejects later records', async t => {
  const f = await fixture(); t.after(() => f.close()); const failures: string[] = [];
  const log = await RuntimeLog.open(f.root, code => failures.push(code), quietClock); assert(log.record({ event: 'BEFORE', code: 'OK' })); await log.flush();
  await fs.chmod(join(f.root, 'logs'), 0o500); assert(log.record({ event: 'FAILED', code: 'OK' }));
  await assert.rejects(log.flush(), { code: 'LOG_STATE_UNSAFE' }); await fs.chmod(join(f.root, 'logs'), 0o700);
  assert.equal(log.record({ event: 'AFTER', code: 'OK' }), false); assert.equal(log.stats().failed, true);
  await assert.rejects(log.close(), { code: 'LOG_STATE_UNSAFE' }); assert.deepEqual(failures, ['LOG_STATE_UNSAFE']);
  assert.deepEqual((await rows(f.path)).map(row => row.event), ['BEFORE']);
});

test('an extra link added to the oldest archive after open prevents rotation from deleting it', async t => {
  const f = await fixture(); t.after(() => f.close()); const archive = join(f.root, 'logs/server.jsonl.4'), alias = join(f.root, 'preserved-alias');
  await fs.mkdir(join(f.root, 'logs'), { mode: 0o700 });
  // Explicit trusted size fixture. The following rotation refusal uses the real
  // private leaves and link count, not a replacement rename/unlink function.
  await fs.writeFile(f.path, '{}\n'.repeat(Math.floor(LOG_FILE_BYTES / 3)), { mode: 0o600 });
  await fs.writeFile(archive, '{"preserve":true}\n', { mode: 0o600 });
  const log = await RuntimeLog.open(f.root, undefined, quietClock), before = await fs.stat(f.path); await fs.link(archive, alias);
  assert(log.record({ event: 'ROTATE', code: 'OK' })); await assert.rejects(log.flush(), { code: 'LOG_STATE_UNSAFE' });
  await assert.rejects(log.close(), { code: 'LOG_STATE_UNSAFE' }); assert.equal(log.stats().rotations, 0);
  const after = await fs.stat(f.path); assert.equal(after.ino, before.ino); assert.equal(after.size, before.size);
  assert.equal(await fs.readFile(archive, 'utf8'), '{"preserve":true}\n'); assert.equal(await fs.readFile(alias, 'utf8'), '{"preserve":true}\n');
});

test('a sync failure after a complete append never reports a successful flush or close', async t => {
  const f = await fixture(); t.after(() => f.close()); const original = fs.open;
  const mock = t.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
    const file = await original(...args);
    if (args[0] === f.path) t.mock.method(file, 'sync', async () => { throw new Error('controlled sync failure'); });
    return file;
  });
  const log = await RuntimeLog.open(f.root, undefined, quietClock); mock.mock.restore(); assert(log.record({ event: 'UNCONFIRMED', code: 'OK' }));
  await assert.rejects(log.flush(), { code: 'LOG_IO' }); await assert.rejects(log.close(), { code: 'LOG_IO' });
  assert.equal(log.stats().failed, true); assert.equal((await rows(f.path)).length, 1);
});

test('a real partial append followed by I/O failure remains failed; reopening removes only the incomplete tail', async t => {
  const f = await fixture(); t.after(() => f.close()); const original = fs.open;
  const mock = t.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
    const file = await original(...args);
    if (args[0] === f.path) {
      const write = file.write.bind(file);
      t.mock.method(file, 'write', async (buffer: Buffer) => { await write(buffer, 0, 16, null); throw Object.assign(new Error('injected disk full'), { code: 'ENOSPC' }); });
    }
    return file;
  });
  const log = await RuntimeLog.open(f.root, undefined, quietClock); mock.mock.restore(); assert(log.record({ event: 'PARTIAL', code: 'OK' }));
  await assert.rejects(log.flush(), { code: 'LOG_IO' }); await assert.rejects(log.close(), { code: 'LOG_IO' }); assert.equal((await fs.stat(f.path)).size, 16);
  const reopened = await RuntimeLog.open(f.root, undefined, quietClock); assert(reopened.record({ event: 'AFTER_RECOVERY', code: 'OK' })); await reopened.close();
  assert.equal(reopened.stats().tailRecoveredBytes, 16);
  assert.deepEqual((await rows(f.path)).map(row => row.event), ['LOG_TAIL_RECOVERED', 'AFTER_RECOVERY']);
  t.diagnostic('RUNTIME_LOG_EVIDENCE {"scenario":"io-recovery","realPartialBytes":16,"failedWriterNeverReopened":true,"reopenTrimmedOnlyIncompleteTail":true}');
});

test('a descriptor close failure remains uncertain and every later close reports the same failure', async t => {
  const f = await fixture(); t.after(() => f.close()); const original = fs.open;
  const mock = t.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
    const file = await original(...args);
    if (args[0] === f.path) { const close = file.close.bind(file); t.mock.method(file, 'close', async () => { await close(); throw new Error('controlled close failure'); }); }
    return file;
  });
  const log = await RuntimeLog.open(f.root, undefined, quietClock); mock.mock.restore(); assert(log.record({ event: 'LAST', code: 'OK' }));
  await assert.rejects(log.close(), { code: 'LOG_CLOSE_UNCERTAIN' }); await assert.rejects(log.close(), { code: 'LOG_CLOSE_UNCERTAIN' });
  assert.equal(log.stats().closeUncertain, true); assert.equal(log.record({ event: 'REOPEN', code: 'OK' }), false);
});
