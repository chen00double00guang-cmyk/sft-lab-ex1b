import assert from 'node:assert/strict';
import test from 'node:test';
import { SelectionGrants, sameSelectionScope } from '../apps/desktop/src/selection-grants.js';
import { DesktopUploadController, type UploadControllerOptions } from '../apps/desktop/src/upload-controller.js';
import { UploadSmokeTracker } from '../apps/desktop/src/upload-smoke.js';
import { emptySession, validTaskCommand, validUploadInput, validUploadResumeInput, validUploadName, type AuthorizedUpload, type DesktopSession, type SelectionScope } from '../apps/desktop/src/shared.js';
import type { UploadHandle, UploadProgress } from '../packages/client/src/transfers.js';
import type { SourceFile } from '../packages/storage/src/client-files.js';
import { EMPTY_SHA256, type UploadTaskSnapshot } from '../packages/protocol/src/index.js';

const id = (value: number): string => `00000000-0000-4000-8000-${value.toString(16).padStart(12, '0')}`;
const scope: SelectionScope = { profileId: id(1), connectionId: id(2), userId: id(3), agentPid: 123 };
const failure = (code: string): Error & { code: string } => Object.assign(new Error('/private/source secret'), { code });
const tick = (): Promise<void> => new Promise(resolve => setImmediate(resolve));
function deferred<T>() {
  let resolve!: (value: T) => void; let reject!: (error: unknown) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; });
  void promise.catch(() => undefined);
  return { promise, resolve, reject };
}
function input(value = 10): AuthorizedUpload {
  return { operationId: id(value), dirId: id(4), name: '实验文件.bin', path: '/private/source/file.bin',
    identity: { dev: '1', ino: '2' }, size: 100, scope: { ...scope } };
}
function grantInput() {
  return { selectedPath: '/private/source/file.bin', identity: { dev: '1', ino: '2' }, scope: { ...scope },
    kind: 'source' as const, name: 'file.bin', sizeBytes: '100' };
}
function fakeSource(size = 100) {
  const result = { size, closes: 0, async close() { this.closes += 1; } };
  return { source: result as unknown as SourceFile, details: result };
}
function remoteTask(value: UploadProgress, state: UploadTaskSnapshot['state']): UploadTaskSnapshot {
  return { transferId: value.transferId ?? id(800), clientOperationId: value.clientOperationId, direction: 'upload',
    state, taskRevision: '1', name: value.name, size: String(value.size), sha256: EMPTY_SHA256,
    durableOffset: String(value.durableOffset), durablePrefixSha256: EMPTY_SHA256, leaseEpoch: '1',
    createdAtMs: 1, updatedAtMs: 1, expiresAtMs: null, error: null, dirId: id(4), file: null,
    reservation: state === 'COMPLETED' ? 'CONVERTED' : state === 'CANCELLED' ? 'RELEASED' : 'HELD' };
}
function fixture(t: { after(fn: () => Promise<void>): void }) {
  let currentScope: SelectionScope | null = { ...scope }, now = 0, changes = 0, poolCloses = 0, engineCloses = 0;
  let observer!: (progress: UploadProgress) => void;
  let open: NonNullable<UploadControllerOptions['openSource']> = async () => fakeSource().source;
  let uploadError: Error | null = null, closeError: Error | null = null;
  const opens: string[] = [], sources: SourceFile[] = [];
  const jobs: { handle: UploadHandle; value: UploadProgress; cancelled: number; queried: number; settled: boolean;
    holdCancel: boolean; status: (() => Promise<UploadTaskSnapshot>) | null;
    publish(change: Partial<UploadProgress>): void; finish(phase: 'COMPLETED' | 'FAILED' | 'CANCELLED'): Promise<void> }[] = [];
  const controller = new DesktopUploadController({ scope: () => currentScope, now: () => now,
    onChange: () => { changes += 1; }, openSource: async (path, identity) => { opens.push(path); return open(path, identity); },
    hashPool: { hash: async () => { throw new Error('fake engine must own hashing'); }, close: async () => { poolCloses += 1; } },
    createEngine: onProgress => {
      observer = onProgress;
      return { upload(source, _dirId, name, options) {
        if (uploadError) throw uploadError;
        sources.push(source);
        const done = deferred<UploadTaskSnapshot>();
        const value: UploadProgress = { clientOperationId: options.clientOperationId!, transferId: null, phase: 'HASHING',
          name, size: source.size, sentBytes: 0, durableOffset: 0, sendLimit: 0, code: null, task: null };
        const job: (typeof jobs)[number] = { value, cancelled: 0, queried: 0, settled: false, holdCancel: false, status: null,
          publish(change) { this.value = { ...this.value, ...change }; observer(this.value); },
          async finish(phase) {
            if (this.settled) return;
            this.settled = true; await source.close();
            this.publish({ phase, code: phase === 'COMPLETED' ? null : phase === 'CANCELLED' ? 'TRANSFER_CANCELLED' : 'DISK_FULL' });
            const task = remoteTask(this.value, phase); this.value = { ...this.value, task };
            if (phase === 'COMPLETED') done.resolve(task); else done.reject(failure(this.value.code!));
          },
          handle: { clientOperationId: value.clientOperationId, done: done.promise,
            snapshot: () => structuredClone(job.value),
            pause: async () => { throw failure('RESUME_DISABLED'); },
            cancel: async () => { job.cancelled += 1; if (!job.holdCancel) await job.finish('CANCELLED'); return job.handle.snapshot(); },
            status: async () => { job.queried += 1; return job.status ? job.status() : remoteTask(job.value, 'TRANSFERRING'); },
          } };
        jobs.push(job); observer(value); return job.handle;
      }, async close() {
        engineCloses += 1;
        for (const job of jobs) await job.finish('CANCELLED');
        if (closeError) throw closeError;
      } };
    },
  });
  t.after(async () => { await controller.close().catch(() => undefined); });
  return { controller, jobs, opens, sources, setOpen: (next: typeof open) => { open = next; },
    setScope: (next: SelectionScope | null) => { currentScope = next; }, setNow: (next: number) => { now = next; },
    setUploadError: (next: Error) => { uploadError = next; }, setCloseError: (next: Error) => { closeError = next; },
    get changes() { return changes; }, get poolCloses() { return poolCloses; }, get engineCloses() { return engineCloses; } };
}

test('source grants are one-use capabilities and public selections contain no path or identity', () => {
  const grants = new SelectionGrants(); const selection = grants.add(grantInput());
  assert.equal(JSON.stringify(selection).includes('/private'), false);
  assert.deepEqual(Object.keys(selection).sort(), ['expiresAt', 'kind', 'name', 'selectionId', 'sizeBytes']);
  selection.name = 'tampered';
  const consumed = grants.consumeSource(selection.selectionId, scope);
  assert.equal(consumed.selection.name, 'file.bin'); assert.equal(consumed.selectedPath, grantInput().selectedPath);
  assert.throws(() => grants.consumeSource(selection.selectionId, scope), { code: 'SELECTION_EXPIRED' });
});
test('resume source grants bind a fresh native selection to exactly one original operation', () => {
  const grants = new SelectionGrants();
  const unbound = grants.add(grantInput());
  assert.throws(() => grants.consumeSource(unbound.selectionId, scope, id(50)), { code: 'SELECTION_SCOPE' });
  const fresh = () => grants.add({ ...grantInput(), uploadOperationId: id(50) });
  const wrong = fresh(); assert.throws(() => grants.consumeSource(wrong.selectionId, scope, id(51)), { code: 'SELECTION_SCOPE' });
  assert.throws(() => grants.consumeSource(wrong.selectionId, scope, id(50)), { code: 'SELECTION_EXPIRED' });
  const newUpload = fresh(); assert.throws(() => grants.consumeSource(newUpload.selectionId, scope), { code: 'SELECTION_SCOPE' });
  const accepted = fresh(); assert.equal(grants.consumeSource(accepted.selectionId, scope, id(50)).uploadOperationId, id(50));
  assert.throws(() => grants.consumeSource(accepted.selectionId, scope, id(50)), { code: 'SELECTION_EXPIRED' });
  const oldConnection = fresh();
  assert.throws(() => grants.consumeSource(oldConnection.selectionId, { ...scope, connectionId: id(7) }, id(50)), { code: 'SELECTION_SCOPE' });
  assert.equal(JSON.stringify(accepted).includes('uploadOperationId'), false);
});
test('resume renderer commands carry only a visible operation and a one-use selection identifier', () => {
  assert.equal(validUploadResumeInput({ operationId: id(1), selectionId: id(2) }), true);
  for (const input of [null, { operationId: id(1), path: '/private/source' }, { operationId: id(1), selectionId: id(2), sha256: EMPTY_SHA256 },
    { operationId: '/private/source', selectionId: id(2) }]) assert.equal(validUploadResumeInput(input), false);
  assert.equal(validTaskCommand({ operationId: id(1), action: 'pause' }), true);
});

test('every identity boundary invalidates a grant permanently, including diagnostic selections', () => {
  const grants = new SelectionGrants();
  for (const changed of [{ ...scope, profileId: id(7) }, { ...scope, userId: id(7) },
    { ...scope, connectionId: id(7) }, { ...scope, agentPid: 999 }]) {
    const selection = grants.add(grantInput());
    assert.throws(() => grants.consumeSource(selection.selectionId, changed), { code: 'SELECTION_SCOPE' });
    assert.throws(() => grants.consumeSource(selection.selectionId, scope), { code: 'SELECTION_EXPIRED' });
  }
  for (const change of [{ scope: null }, { kind: 'destination' as const }]) {
    const selection = grants.add({ ...grantInput(), ...change });
    assert.throws(() => grants.consumeSource(selection.selectionId, scope), { code: 'SELECTION_SCOPE' });
  }
  assert.equal(sameSelectionScope(null, null), true); assert.equal(sameSelectionScope(undefined, scope), false);
});

test('selection grants expire after ten minutes and enforce a bounded twenty-selection budget', () => {
  let now = 1000; const grants = new SelectionGrants(() => now);
  const selections = Array.from({ length: 20 }, () => grants.add(grantInput()));
  assert.throws(() => grants.add(grantInput()), { code: 'BUSY' });
  assert.equal(grants.release(selections[0]!.selectionId), true); grants.add(grantInput());
  assert.equal(grants.size, 20); now += 600_000;
  assert.equal(grants.size, 0);
  assert.throws(() => grants.consumeSource(selections[1]!.selectionId, scope), { code: 'SELECTION_EXPIRED' });
  grants.add(grantInput()); grants.clear(); assert.equal(grants.size, 0);
});

test('upload renderer commands reject raw paths, extra fields, malformed names and privileged task actions', () => {
  assert.equal(validUploadInput({ selectionId: id(1), dirId: id(2) }), true);
  assert.equal(validUploadInput({ selectionId: id(1), dirId: id(2), name: '实验.txt' }), false);
  for (const value of ['../file', 'a/b', 'a\\b', '.', '..', 'a\u0000b', '\ud800', 'e\u0301', '文'.repeat(86)]) assert.equal(validUploadName(value), false);
  assert.equal(validUploadName('文'.repeat(85)), true);
  for (const value of [{ selectionId: id(1), dirId: id(2), name: 'a', path: '/private' },
    { selectionId: '/private', dirId: id(2), name: 'a' }, null]) assert.equal(validUploadInput(value), false);
  assert.equal(validTaskCommand({ operationId: id(1), action: 'cancel' }), true);
  for (const value of [{ operationId: id(1), action: 'resume' }, { operationId: id(1), action: 'refresh', transferId: id(2) }]) assert.equal(validTaskCommand(value), false);
});

test('admission returns synchronously while opening and hashing remain pending; snapshots are safe copies', async t => {
  const f = fixture(t), pending = deferred<SourceFile>(), source = fakeSource(); f.setOpen(() => pending.promise);
  assert.equal(f.controller.accept(input()), undefined);
  assert.equal(f.controller.snapshot()[0]?.phase, 'OPENING'); assert.equal(f.jobs.length, 0);
  const view = f.controller.snapshot()[0]!; view.name = 'changed';
  assert.equal(f.controller.snapshot()[0]?.name, input().name);
  assert.equal(JSON.stringify(f.controller.snapshot()).includes('/private'), false);
  assert.equal(JSON.stringify(f.controller.snapshot()).includes('agentPid'), false);
  pending.resolve(source.source); await tick();
  assert.equal(f.jobs.length, 1); assert.equal(f.controller.snapshot()[0]?.phase, 'HASHING');
  assert.equal(source.details.closes, 0); await f.jobs[0]!.finish('COMPLETED'); await tick();
  assert.equal(source.details.closes, 1); assert.equal(f.controller.snapshot()[0]?.phase, 'COMPLETED');
});

test('desktop queue admits two active plus twenty waiting and does not open queued files', async t => {
  const f = fixture(t), pending = deferred<SourceFile>(); f.setOpen(() => pending.promise);
  try {
    for (let n = 10; n <= 31; n++) f.controller.accept(input(n));
    assert.equal(f.opens.length, 2); assert.equal(f.controller.snapshot().filter(row => row.phase === 'QUEUED').length, 20);
    assert.throws(() => f.controller.accept(input(32)), { code: 'TRANSFER_QUEUE_FULL' });
    f.controller.command({ operationId: id(12), action: 'cancel' });
    assert.equal(f.controller.snapshot().find(row => row.operationId === id(12))?.phase, 'CANCELLED');
    f.controller.accept(input(32)); assert.equal(f.opens.length, 2);
    f.controller.reset(); pending.resolve(fakeSource().source); await tick();
    assert.equal(f.jobs.length, 0); assert.deepEqual(f.controller.snapshot(), []);
  } finally { f.controller.reset(); pending.resolve(fakeSource().source); await tick(); }
});

test('two uploads keep independent progress and cancelling either frees only its own slot', async t => {
  const f = fixture(t);
  for (let n = 10; n <= 12; n++) f.controller.accept(input(n));
  await tick(); assert.equal(f.jobs.length, 2);
  const [first, second] = f.jobs;
  first!.publish({ transferId: id(800), phase: 'TRANSFERRING', sentBytes: 60, durableOffset: 40 });
  second!.publish({ transferId: id(801), phase: 'TRANSFERRING', sentBytes: 30, durableOffset: 20 });
  f.controller.command({ operationId: id(10), action: 'cancel' }); await tick();
  assert.equal(f.jobs.length, 3); assert.equal(first!.cancelled, 1); assert.equal(second!.cancelled, 0);
  second!.publish({ sentBytes: 80, durableOffset: 70 });
  const rows = f.controller.snapshot();
  assert.equal(rows.find(row => row.operationId === id(10))?.phase, 'CANCELLED');
  assert.equal(rows.find(row => row.operationId === id(11))?.durableBytes, '70');
  assert.equal(rows.find(row => row.operationId === id(12))?.durableBytes, '0');
  await second!.finish('COMPLETED'); await f.jobs[2]!.finish('COMPLETED');
});

test('a new identity waits for both old opening uploads to release their sources', async t => {
  const f = fixture(t), gates = [deferred<SourceFile>(), deferred<SourceFile>()], sources = [fakeSource(), fakeSource()];
  try {
    let next = 0; f.setOpen(() => gates[next++]!.promise);
    f.controller.accept(input(10)); f.controller.accept(input(11)); assert.equal(f.opens.length, 2);
    f.controller.reset(); const nextScope = { ...scope, connectionId: id(77), userId: id(78) }; f.setScope(nextScope);
    f.setOpen(async () => fakeSource().source); f.controller.accept({ ...input(12), scope: nextScope });
    assert.equal(f.opens.length, 2);
    gates[0]!.resolve(sources[0]!.source); await tick(); assert.equal(f.opens.length, 2);
    gates[1]!.resolve(sources[1]!.source); await tick();
    assert.equal(f.opens.length, 3); assert.equal(f.jobs.length, 1);
    assert.equal(f.jobs[0]!.value.clientOperationId, id(12));
    assert(sources.every(source => source.details.closes === 1));
  } finally { gates.forEach((gate, i) => gate.resolve(sources[i]!.source)); await tick(); }
});

test('invalid scope, changed file size, and rejected engine admission never transfer source ownership', async t => {
  const f = fixture(t), source = fakeSource(101); f.setOpen(async () => source.source);
  assert.throws(() => f.controller.accept({ ...input(), scope: { ...scope, userId: id(99) } }), { code: 'SELECTION_SCOPE' });
  assert.throws(() => f.controller.accept({ ...input(), size: 2 ** 31 + 1 }), { code: 'INVALID_UPLOAD' });
  assert.equal(f.opens.length, 0); f.controller.accept(input()); await tick();
  assert.equal(source.details.closes, 1); assert.equal(f.jobs.length, 0);
  assert.equal(f.controller.snapshot()[0]?.code, 'LOCAL_CHANGED');
  const rejected = fakeSource(); f.setOpen(async () => rejected.source); f.setUploadError(failure('TRANSFER_QUEUE_FULL'));
  f.controller.accept(input(11)); await tick();
  assert.equal(rejected.details.closes, 1); assert.equal(f.controller.snapshot()[0]?.code, 'TRANSFER_QUEUE_FULL');
});

test('cancelling an opening source closes it without starting a remote task', async t => {
  const f = fixture(t), pending = deferred<SourceFile>(), source = fakeSource(); f.setOpen(() => pending.promise);
  f.controller.accept(input()); f.controller.command({ operationId: id(10), action: 'cancel' });
  assert.equal(f.controller.snapshot()[0]?.phase, 'CANCELLING');
  pending.resolve(source.source); await tick();
  assert.equal(source.details.closes, 1); assert.equal(f.jobs.length, 0);
  assert.equal(f.controller.snapshot()[0]?.phase, 'CANCELLED');
});

test('session reset discards stale open completion and allows only the next identity to schedule work', async t => {
  const f = fixture(t), pending = deferred<SourceFile>(), oldSource = fakeSource(); f.setOpen(() => pending.promise);
  f.controller.accept(input()); f.controller.reset();
  const nextScope = { ...scope, connectionId: id(77), userId: id(78) }; f.setScope(nextScope);
  f.controller.accept({ ...input(11), scope: nextScope });
  assert.equal(f.opens.length, 1); f.setOpen(async () => fakeSource().source);
  pending.resolve(oldSource.source); await tick();
  assert.equal(oldSource.details.closes, 1); assert.equal(f.jobs.length, 1);
  assert.equal(f.jobs[0]?.value.clientOperationId, id(11));
  assert.deepEqual(f.controller.snapshot().map(row => row.operationId), [id(11)]);
});

test('stale progress after logout cannot reappear in a new session', async t => {
  const f = fixture(t); f.controller.accept(input()); await tick(); const job = f.jobs[0]!;
  job.holdCancel = true; f.controller.reset(); f.setScope(null);
  job.publish({ phase: 'TRANSFERRING', sentBytes: 90, durableOffset: 50 });
  await job.finish('COMPLETED'); await tick();
  assert.deepEqual(f.controller.snapshot(), []);
});

test('durable progress is independent of sent bytes and one hundred percent is not completion', async t => {
  const f = fixture(t); f.controller.accept(input()); await tick(); const job = f.jobs[0]!;
  job.publish({ transferId: id(800), phase: 'TRANSFERRING' });
  f.setNow(1000); job.publish({ transferId: id(800), phase: 'TRANSFERRING', sentBytes: 100, durableOffset: 50 });
  let row = f.controller.snapshot()[0]!;
  assert.equal(row.sentBytes, '100'); assert.equal(row.durableBytes, '50'); assert.equal(row.speedBytesPerSecond, 100);
  job.publish({ phase: 'VERIFYING', durableOffset: 100 }); row = f.controller.snapshot()[0]!;
  assert.equal(row.phase, 'VERIFYING'); assert.equal(row.speedBytesPerSecond, 0);
  job.publish({ phase: 'COMMITTING' }); assert.equal(f.controller.snapshot()[0]?.phase, 'COMMITTING');
  await job.finish('COMPLETED'); await tick(); assert.equal(f.controller.snapshot()[0]?.phase, 'COMPLETED');
});

test('recent transfer speed excludes hashing time and becomes zero after five seconds without progress', async t => {
  const f = fixture(t); f.controller.accept(input()); await tick(); const job = f.jobs[0]!;
  f.setNow(10_000); job.publish({ phase: 'TRANSFERRING', sentBytes: 0 });
  f.setNow(11_000); job.publish({ sentBytes: 100 });
  assert.equal(f.controller.snapshot()[0]?.speedBytesPerSecond, 100);
  f.setNow(17_000); assert.equal(f.controller.snapshot()[0]?.speedBytesPerSecond, 0);
});

test('active cancel is asynchronous and a confirmed completion wins the cancel race', async t => {
  const f = fixture(t); f.controller.accept(input()); await tick(); const job = f.jobs[0]!;
  job.holdCancel = true;
  assert.equal(f.controller.command({ operationId: id(10), action: 'cancel' }), undefined);
  assert.equal(job.cancelled, 1); assert.equal(f.controller.snapshot()[0]?.canCancel, false);
  f.controller.command({ operationId: id(10), action: 'cancel' }); assert.equal(job.cancelled, 1);
  await job.finish('COMPLETED'); await tick();
  assert.equal(f.controller.snapshot()[0]?.phase, 'COMPLETED'); assert.equal(f.controller.snapshot()[0]?.code, null);
});

test('status refresh returns promptly, deduplicates and preserves actual task outcome on request errors', async t => {
  const f = fixture(t); f.controller.accept(input()); await tick(); const job = f.jobs[0]!;
  job.publish({ transferId: id(800), phase: 'VERIFYING', durableOffset: 100 });
  const pending = deferred<UploadTaskSnapshot>(); job.status = () => pending.promise;
  assert.equal(f.controller.command({ operationId: id(10), action: 'refresh' }), undefined);
  assert.equal(f.controller.snapshot()[0]?.refreshing, true); assert.equal(job.queried, 1);
  assert.throws(() => f.controller.command({ operationId: id(10), action: 'refresh' }), { code: 'BUSY' });
  await job.finish('COMPLETED');
  assert.throws(() => f.controller.command({ operationId: id(10), action: 'refresh' }), { code: 'BUSY' });
  pending.reject(failure('REQUEST_TIMEOUT')); await tick();
  const row = f.controller.snapshot()[0]!;
  assert.equal(row.phase, 'COMPLETED'); assert.equal(row.code, null); assert.equal(row.commandCode, 'REQUEST_TIMEOUT');
  assert.equal(row.refreshing, false); assert.equal(row.canRefresh, true);
});

test('visible history remains bounded while terminal tasks are evicted in oldest-first order', async t => {
  const f = fixture(t);
  for (let n = 10; n < 115; n++) { f.controller.accept(input(n)); await tick(); await f.jobs.at(-1)!.finish('COMPLETED'); await tick(); }
  const rows = f.controller.snapshot(); assert.equal(rows.length, 100);
  assert.equal(rows[0]?.operationId, id(114)); assert.equal(rows.at(-1)?.operationId, id(15));
  assert.throws(() => f.controller.command({ operationId: id(10), action: 'refresh' }), { code: 'TASK_NOT_FOUND' });
});

test('many progress notifications coalesce and closing always releases the shared hash pool once', async t => {
  const f = fixture(t); f.controller.accept(input()); await tick();
  for (let n = 0; n < 100; n++) f.jobs[0]!.publish({ sentBytes: n });
  assert.equal(f.changes, 0);
  await new Promise(resolve => setTimeout(resolve, 220)); assert.equal(f.changes, 1);
  f.setCloseError(failure('TRANSFER_CLOSED'));
  const closing = f.controller.close(); assert.equal(f.controller.close(), closing);
  await assert.rejects(closing, { code: 'TRANSFER_CLOSED' });
  assert.equal(f.engineCloses, 1); assert.equal(f.poolCloses, 1);
  assert.throws(() => f.controller.accept(input(999)), { code: 'UPLOAD_UNAVAILABLE' });
});

function smokeFixture() {
  const tracker = new UploadSmokeTracker();
  const session: DesktopSession = { ...emptySession(), state: 'authenticated', connectionId: scope.connectionId,
    user: { userId: scope.userId, username: 'test' }, uploadAvailable: true };
  session.directory = { ...session.directory, state: 'ready', dirId: id(4), actions: ['LIST', 'WRITE'] };
  const selection = { selectionId: id(900), kind: 'source' as const, name: 'smoke.bin', sizeBytes: '100', expiresAt: new Date().toISOString() };
  tracker.prepare(selection, EMPTY_SHA256, session);
  const command = { selectionId: selection.selectionId, dirId: id(4), name: selection.name };
  const completed = () => {
    session.uploads = [{ operationId: id(10), transferId: id(800), direction: 'upload', name: selection.name, dirId: id(4),
      phase: 'COMPLETED', sizeBytes: '100', durableBytes: '100', sentBytes: '100', speedBytesPerSecond: 0,
      code: null, commandCode: null, canCancel: false, canRefresh: true, refreshing: false, canPause: false, canResume: false }];
    tracker.observe(session);
  };
  const listed = () => {
    session.directory.entries = [{ kind: 'file', actions: ['READ'], file: { fileId: id(20), dirId: id(4), objectId: id(21),
      version: '1', name: selection.name, size: '100', sha256: EMPTY_SHA256, committedAtMs: 1 } }];
    tracker.listedDirectory(session);
  };
  return { tracker, session, command, completed, listed };
}

test('upload smoke requires real admission, durable completion, matching LIST and retained task after reload', () => {
  const f = smokeFixture();
  assert.throws(() => f.tracker.markReload(f.session));
  f.tracker.admitted(f.command, id(10), 17, f.session); f.completed();
  assert.equal(f.tracker.readyToReload, false); f.listed(); assert.equal(f.tracker.readyToReload, true);
  f.tracker.markReload(structuredClone(f.session)); assert.equal(f.tracker.complete, false);
  f.listed(); assert.equal(f.tracker.complete, true);
  assert.deepEqual(f.tracker.evidence(), { ackMilliseconds: 17, observedStages: ['COMPLETED'], selectionMode: 'controlled-fixture',
    nativeDialogTested: false, durableBytes: '100', listedDigestMatches: true, taskSurvivedReload: true, listedAfterReload: true });
});

test('upload smoke rejects slow ACK, wrong identity, mismatching digest and missing post-reload task', () => {
  const slow = smokeFixture(); assert.throws(() => slow.tracker.admitted(slow.command, id(10), 2000, slow.session));
  const actor = smokeFixture(); actor.session.connectionId = id(999);
  assert.throws(() => actor.tracker.admitted(actor.command, id(10), 1, actor.session));
  const f = smokeFixture(); f.tracker.admitted(f.command, id(10), 1, f.session); f.completed(); f.listed();
  const entry = f.session.directory.entries[0]!; assert.equal(entry.kind, 'file');
  if (entry.kind === 'file') entry.file.sha256 = 'f'.repeat(64);
  assert.throws(() => f.tracker.listedDirectory(f.session));
  f.session.uploads = []; assert.throws(() => f.tracker.markReload(f.session));
});

test('upload smoke accepts normal logout clearing tasks before the session enters logging-out', () => {
  const f = smokeFixture();
  assert.throws(() => f.tracker.markLogoutRequested(f.session));
  f.tracker.admitted(f.command, id(10), 1, f.session); f.completed(); f.listed();
  f.tracker.markReload(f.session); f.listed();
  const cleared = { ...f.session, uploads: [] };
  assert.throws(() => f.tracker.observe(cleared));
  f.tracker.markLogoutRequested(f.session);
  assert.doesNotThrow(() => f.tracker.observe(cleared));
  assert.equal(f.tracker.complete, true);
  const diagnostic = f.tracker.diagnostics(cleared);
  assert.equal(diagnostic.logoutRequested, true); assert.equal(diagnostic.taskPresent, false);
  assert.equal(JSON.stringify(diagnostic).includes('/private'), false);
});
