import assert from 'node:assert/strict';
import test from 'node:test';
import { DesktopDownloadController } from '../apps/desktop/src/download-controller.js';
import { sameDownloadIdentity, type DownloadIdentity, type DownloadIndexPort, type IndexedDownload } from '../apps/desktop/src/download-index.js';
import { SelectionGrants } from '../apps/desktop/src/selection-grants.js';
import { canRetryDownload, resolveDownloadRetry } from '../apps/desktop/src/download-retry.js';
import { emptySession, validDownloadCommand, validDownloadInput, type AuthorizedDownload, type SelectionScope, type DesktopSession, type DownloadTaskView } from '../apps/desktop/src/shared.js';
import type { DownloadHandle, DownloadOptions, DownloadProgress, DownloadResult } from '../packages/client/src/transfers.js';
import type { DownloadBinding } from '../packages/storage/src/client-files.js';
import type { DownloadTaskSnapshot, TransferFile } from '../packages/protocol/src/index.js';

const id = (n: number): string => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;
const scope: SelectionScope = { profileId: id(1), connectionId: id(2), userId: id(3), agentPid: 321 };
const identity: DownloadIdentity = { profileId: scope.profileId, userId: scope.userId, serverIdentity: 'a'.repeat(64) };
const file: TransferFile = { fileId: id(4), dirId: id(5), objectId: id(6), version: '1', name: '实验.bin', size: '100', sha256: 'b'.repeat(64), committedAtMs: 1 };
const failure = (code: string) => Object.assign(new Error('/private/path must not leak'), { code });
const tick = () => new Promise<void>(resolve => setImmediate(resolve));
function deferred<T>() {
  let resolve!: (value: T) => void, reject!: (error: unknown) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; }); void promise.catch(() => undefined);
  return { promise, resolve, reject };
}
function input(n = 10): AuthorizedDownload {
  return { operationId: id(n), file: { ...file }, selection: { destinationPath: `/private/download-${n}/e\u0301.bin`, parentIdentity: { dev: '1', ino: '2' } }, scope: { ...scope } };
}
function binding(n = 10): DownloadBinding {
  return { ...identity, transferId: id(n + 1000), clientOperationId: id(n), objectId: file.objectId, version: file.version, size: Number(file.size), sha256: file.sha256 };
}
function indexed(n = 10): IndexedDownload {
  return { ...identity, operationId: id(n), file: { ...file }, selection: input(n).selection, binding: binding(n),
    state: 'BOUND', code: null, createdAtMs: 1, updatedAtMs: 1 };
}
class Index implements DownloadIndexPort {
  readonly entries = new Map<string, IndexedDownload>();
  readonly events: string[] = [];
  stageGate: Promise<void> | null = null; bindGate: Promise<void> | null = null;
  finishFailure: string | null = null; stageFailure: string | null = null;
  async list(value: DownloadIdentity) { this.events.push('list'); return [...this.entries.values()].filter(entry => sameDownloadIdentity(entry, value)).map(entry => structuredClone(entry)); }
  async stage(entry: IndexedDownload) {
    this.events.push('stage-start'); await this.stageGate;
    if (this.stageFailure) throw failure(this.stageFailure);
    this.entries.set(entry.operationId, structuredClone(entry)); this.events.push('stage-durable');
  }
  async bind(operationId: string, value: DownloadBinding) {
    this.events.push('bind-start'); await this.bindGate;
    const entry = this.entries.get(operationId)!; entry.binding = structuredClone(value); entry.state = 'BOUND'; this.events.push('bind-durable');
  }
  async finish(operationId: string, state: IndexedDownload['state'], code: string | null) {
    if (this.finishFailure) throw failure(this.finishFailure);
    const entry = this.entries.get(operationId)!; entry.state = state; entry.code = code; this.events.push(`finish-${state}`);
  }
  async remove(operationId: string) { this.entries.delete(operationId); this.events.push('remove'); }
  async close() {}
}
function fixture(t: { after(fn: () => Promise<void>): void }, index = new Index()) {
  let currentScope: SelectionScope | null = { ...scope }, currentIdentity: DownloadIdentity | null = { ...identity }, now = 0;
  let cleanupFailure: string | null = null, changes = 0;
  let cleanupGate: Promise<void> | null = null;
  const cleanups: DownloadBinding[] = [];
  const jobs: { value: DownloadProgress; handle: DownloadHandle; ready: Promise<void>; settled: boolean; holdCancel: boolean;
    queries: number; recovering: boolean; statusGate: Promise<DownloadTaskSnapshot> | null;
    publish(change: Partial<DownloadProgress>): void; finish(saved: boolean, acknowledged?: boolean, code?: string): void }[] = [];
  function task(job: (typeof jobs)[number]): DownloadTaskSnapshot {
    return { direction: 'download', transferId: job.value.transferId ?? id(1010), clientOperationId: job.value.clientOperationId,
      state: job.value.receiptAcknowledged ? 'COMPLETED' : job.value.localCommitted ? 'AWAITING_RECEIPT' : 'TRANSFERRING',
      taskRevision: '1', name: file.name, size: file.size, sha256: file.sha256, durableOffset: String(job.value.durableOffset),
      durablePrefixSha256: file.sha256, leaseEpoch: '1', createdAtMs: 1, updatedAtMs: 1, expiresAtMs: null, error: null, file: { ...file } };
  }
  function admit(options: DownloadOptions, recovering: boolean, recovered?: DownloadBinding): DownloadHandle {
    index.events.push(recovering ? 'recover' : 'begin');
    const done = deferred<DownloadResult>(), ready = deferred<void>(), operationId = options.clientOperationId ?? recovered!.clientOperationId;
    const value: DownloadProgress = { clientOperationId: operationId, transferId: recovered?.transferId ?? null, phase: 'PREPARING', name: file.name,
      size: 100, receivedBytes: 0, durableOffset: 0, sendLimit: 100, code: null, task: null, localCommitted: false, receiptAcknowledged: false };
    const job: (typeof jobs)[number] = { value, settled: false, holdCancel: false, ready: ready.promise, queries: 0, recovering, statusGate: null,
      publish(change) { this.value = { ...this.value, ...change }; controller.progress(this.value); },
      finish(saved, acknowledged = false, code = 'TRANSFER_CANCELLED') {
        if (this.settled) return; this.settled = true;
        this.publish({ localCommitted: saved, receiptAcknowledged: acknowledged, phase: saved ? acknowledged ? 'COMPLETED' : 'LOCAL_COMMITTED'
          : code === 'TRANSFER_CANCELLED' ? 'CANCELLED' : 'FAILED', code: saved && acknowledged ? null : code,
          ...(saved ? { durableOffset: 100, receivedBytes: 100 } : {}) });
        index.events.push('closed');
        if (saved) done.resolve({ task: task(job), receipt: { receiptId: id(999), objectId: file.objectId, version: file.version, size: file.size, sha256: file.sha256 }, receiptAcknowledged: acknowledged });
        else done.reject(failure(code));
      },
      handle: { clientOperationId: operationId, done: done.promise, snapshot: () => structuredClone(job.value),
        pause: async () => { throw failure('RESUME_DISABLED'); },
        cancel: async () => { if (!job.holdCancel) job.finish(false); await done.promise.catch(() => undefined); return job.handle.snapshot(); },
        status: async () => { job.queries++; return job.statusGate ? job.statusGate : task(job); } },
    };
    jobs.push(job);
    void (async () => {
      try {
        const value = recovered ?? { ...binding(), clientOperationId: operationId };
        if (!recovering) await options.onBinding?.(value);
        if (!job.settled) { job.publish({ phase: recovering ? 'VERIFYING' : 'TRANSFERRING', transferId: value.transferId }); index.events.push('window'); }
        ready.resolve();
      } catch (error) { job.finish(false, false, (error as { code: string }).code); ready.reject(error); }
    })();
    return job.handle;
  }
  const controller = new DesktopDownloadController({ scope: () => currentScope, identity: () => currentIdentity, index,
    now: () => now, onChange: () => { changes++; }, hashPool: { hash: async () => { throw new Error('not used by projection'); } },
    cleanup: async (_selection, expected) => { index.events.push('cleanup'); cleanups.push({ ...expected }); await cleanupGate; if (cleanupFailure) throw failure(cleanupFailure); },
    engine: { download: (_file, _selection, options) => admit(options, false),
      recoverDownloadReceipt: (_selection, expected, options) => admit(options, true, expected) } });
  t.after(async () => { for (const job of jobs) job.finish(false); await controller.close(); });
  return { controller, index, jobs, cleanups, setScope: (value: SelectionScope | null) => { currentScope = value; },
    setIdentity: (value: DownloadIdentity | null) => { currentIdentity = value; }, setNow: (value: number) => { now = value; },
    setCleanupFailure: (value: string | null) => { cleanupFailure = value; }, setCleanupGate: (value: Promise<void> | null) => { cleanupGate = value; },
    get changes() { return changes; } };
}

test('download commands contain only visible IDs, and destination grants are one-use and bound to file and actor', () => {
  assert.equal(validDownloadInput({ selectionId: id(10), fileId: file.fileId }), true);
  assert.equal(validDownloadInput({ selectionId: id(10), fileId: file.fileId, destinationPath: '/private' }), false);
  assert.equal(validDownloadCommand({ operationId: id(10), action: 'recover' }), true);
  assert.equal(validDownloadCommand({ operationId: id(10), action: 'resume' }), false);
  const grants = new SelectionGrants();
  const add = () => grants.add({ kind: 'destination', name: 'local.bin', sizeBytes: null, selectedPath: '/private/local.bin', identity: { dev: '1', ino: '2' }, scope, file });
  const selected = add(); assert.equal(JSON.stringify(selected).includes('/private'), false);
  assert.throws(() => grants.consumeDestination(selected.selectionId, id(99), scope), { code: 'SELECTION_SCOPE' });
  assert.throws(() => grants.consumeDestination(selected.selectionId, file.fileId, scope), { code: 'SELECTION_EXPIRED' });
  for (const changed of [{ ...scope, profileId: id(50) }, { ...scope, userId: id(50) }, { ...scope, connectionId: id(50) }, { ...scope, agentPid: 999 }]) {
    assert.throws(() => grants.consumeDestination(add().selectionId, file.fileId, changed), { code: 'SELECTION_SCOPE' });
  }
  const valid = add(); const grant = grants.consumeDestination(valid.selectionId, file.fileId, scope); assert.deepEqual(grant.file, file);
});

test('fast acceptance waits for durable index before BEGIN and durable binding before receive credit', async t => {
  const f = fixture(t); await f.controller.restore();
  const stage = deferred<void>(), bind = deferred<void>(); f.index.stageGate = stage.promise; f.index.bindGate = bind.promise;
  assert.equal(f.controller.accept(input()), undefined); assert.equal(f.jobs.length, 0);
  assert.equal(f.controller.snapshot()[0]?.phase, 'PREPARING');
  assert.equal(JSON.stringify(f.controller.snapshot()).includes('/private'), false);
  stage.resolve(); await tick(); assert.equal(f.jobs.length, 1); assert.equal(f.index.events.includes('window'), false);
  bind.resolve(); await f.jobs[0]!.ready;
  assert.ok(f.index.events.indexOf('stage-durable') < f.index.events.indexOf('begin'));
  assert.ok(f.index.events.indexOf('bind-durable') < f.index.events.indexOf('window'));
  assert.equal(f.controller.snapshot()[0]?.localName, 'e\u0301.bin');
});

test('an index failure rejects background work without issuing BEGIN; unsafe scopes do not create a row', async t => {
  const f = fixture(t); await f.controller.restore(); f.index.stageFailure = 'TASK_INDEX_UNAVAILABLE';
  assert.throws(() => f.controller.accept({ ...input(), scope: { ...scope, userId: id(99) } }), { code: 'SELECTION_SCOPE' });
  f.controller.accept(input()); await tick(); assert.equal(f.jobs.length, 0);
  assert.equal(f.controller.snapshot()[0]?.phase, 'FAILED'); assert.equal(f.controller.snapshot()[0]?.code, 'TASK_INDEX_UNAVAILABLE');
});

test('download queue has two active and twenty waiting; cancelling staged preparation never begins a transfer', async t => {
  const f = fixture(t); await f.controller.restore(); const stage = deferred<void>(); f.index.stageGate = stage.promise;
  try {
    for (let n = 10; n <= 31; n++) f.controller.accept(input(n));
    assert.equal(f.controller.snapshot().filter(row => row.phase === 'PREPARING').length, 2);
    assert.equal(f.controller.snapshot().filter(row => row.phase === 'QUEUED').length, 20);
    assert.throws(() => f.controller.accept(input(32)), { code: 'TRANSFER_QUEUE_FULL' });
    f.controller.command({ operationId: id(12), action: 'cancel' });
    assert.equal(f.controller.snapshot().find(row => row.operationId === id(12))?.phase, 'CANCELLED');
    f.controller.command({ operationId: id(10), action: 'cancel' }); f.controller.reset(); stage.resolve(); await tick();
    assert.equal(f.jobs.length, 0); assert.equal(f.index.entries.size, 0);
  } finally { f.controller.reset(); stage.resolve(); await tick(); }
});

test('two downloads have independent checkpoints and cancelling one admits a queued peer', async t => {
  const f = fixture(t); await f.controller.restore();
  for (let n = 10; n <= 12; n++) f.controller.accept(input(n));
  await tick(); assert.equal(f.jobs.length, 2);
  const [first, second] = f.jobs;
  first!.publish({ receivedBytes: 60, durableOffset: 40 }); second!.publish({ receivedBytes: 30, durableOffset: 20 });
  f.controller.command({ operationId: id(10), action: 'cancel' }); await tick();
  assert.equal(f.jobs.length, 3); assert.equal(second!.settled, false);
  second!.publish({ receivedBytes: 80, durableOffset: 70 });
  const rows = f.controller.snapshot();
  assert.equal(rows.find(row => row.operationId === id(10))?.phase, 'CANCELLED');
  assert.equal(rows.find(row => row.operationId === id(11))?.durableBytes, '70');
  assert.equal(rows.find(row => row.operationId === id(12))?.durableBytes, '0');
  second!.finish(true, true); f.jobs[2]!.finish(true, true); await tick();
  assert.deepEqual(f.controller.snapshot().map(row => row.phase).sort(), ['CANCELLED', 'COMPLETED', 'COMPLETED']);
});

test('download durable progress, save status and recent speed are independent of received bytes', async t => {
  const f = fixture(t); await f.controller.restore(); f.controller.accept(input()); await tick(); const job = f.jobs[0]!;
  f.setNow(1000); job.publish({ phase: 'TRANSFERRING', receivedBytes: 100, durableOffset: 50 });
  let view = f.controller.snapshot()[0]!; assert.equal(view.receivedBytes, '100'); assert.equal(view.durableBytes, '50'); assert.equal(view.speedBytesPerSecond, 100);
  f.setNow(7000); assert.equal(f.controller.snapshot()[0]?.speedBytesPerSecond, 0);
  job.publish({ phase: 'VERIFYING', durableOffset: 100 }); view = f.controller.snapshot()[0]!;
  assert.equal(view.localCommitted, false); assert.equal(view.phase, 'VERIFYING');
  const changed = f.controller.snapshot()[0]!; changed.name = 'tampered'; assert.equal(f.controller.snapshot()[0]?.name, file.name);
  changed.file.sha256 = 'f'.repeat(64); assert.equal(f.controller.snapshot()[0]?.file.sha256, file.sha256);
});

function retrySession(task: DownloadTaskView): DesktopSession {
  const session: DesktopSession = { ...emptySession(), state: 'authenticated', connectionId: scope.connectionId,
    user: { userId: scope.userId, username: 'test' }, downloads: [structuredClone(task)], downloadAvailable: true };
  session.directory = { ...session.directory, state: 'ready', dirId: file.dirId,
    entries: [{ kind: 'file', file: { ...file }, actions: ['READ'] }] };
  return session;
}

test('retry waits for terminal cleanup and a later status refresh does not remove the retry action', async t => {
  const f = fixture(t); await f.controller.restore(); const gate = deferred<void>(); f.setCleanupGate(gate.promise);
  f.controller.accept(input()); await tick(); f.jobs[0]!.finish(false, false, 'DISK_FULL'); await tick();
  assert.equal(f.controller.snapshot()[0]?.phase, 'FAILED'); assert.equal(canRetryDownload(f.controller.snapshot()[0]!), false);
  gate.resolve(); await tick(); assert.equal(canRetryDownload(f.controller.snapshot()[0]!), true);
  f.controller.command({ operationId: id(10), action: 'refresh' }); await tick();
  assert.equal(canRetryDownload(f.controller.snapshot()[0]!), true);
});

test('retry resolves only the full original identity in the current trusted READ listing', async t => {
  const f = fixture(t); await f.controller.restore(); f.controller.accept(input()); await tick();
  f.jobs[0]!.finish(false, false, 'DISK_FULL'); await tick();
  const task = f.controller.snapshot()[0]!, session = retrySession(task);
  assert.deepEqual(resolveDownloadRetry(session, task.operationId), file);
  for (const change of [{ objectId: id(77) }, { version: '2' }, { sha256: 'f'.repeat(64) }, { size: '101' }, { name: 'changed.bin' }, { committedAtMs: 2 }]) {
    session.directory.entries = [{ kind: 'file', file: { ...file, ...change }, actions: ['READ'] }];
    assert.throws(() => resolveDownloadRetry(session, task.operationId), { code: 'DOWNLOAD_RETRY_CHANGED' });
  }
  session.directory.entries = [{ kind: 'file', file: { ...file }, actions: [] }];
  assert.throws(() => resolveDownloadRetry(session, task.operationId), { code: 'DOWNLOAD_RETRY_CHANGED' });
  session.directory.entries = []; assert.throws(() => resolveDownloadRetry(session, task.operationId), { code: 'DOWNLOAD_RETRY_DIRECTORY' });
  session.state = 'disconnected'; assert.throws(() => resolveDownloadRetry(session, task.operationId), { code: 'AUTH_REQUIRED' });
});

test('saved results, uncertain recovery and cleanup debts cannot open a retry authorization', async t => {
  const f = fixture(t); await f.controller.restore(); f.controller.accept(input()); await tick();
  f.jobs[0]!.finish(false, false, 'DISK_FULL'); await tick(); const base = f.controller.snapshot()[0]!;
  for (const change of [{ localCommitted: true }, { receiptAcknowledged: true }, { canRecover: true }, { cleanupPending: true },
    { phase: 'RECOVERY_REQUIRED' as const }, { phase: 'LOCAL_COMMITTED' as const }, { phase: 'TRANSFERRING' as const }, { canRetry: false }]) {
    const task = { ...base, ...change }; assert.equal(canRetryDownload(task), false);
    assert.throws(() => resolveDownloadRetry(retrySession(task), task.operationId), { code: 'DOWNLOAD_RETRY_UNAVAILABLE' });
  }
});

test('from-zero retry consumes a new destination authorization and creates a distinct operation with zero bytes', async t => {
  const f = fixture(t); await f.controller.restore(); f.controller.accept(input()); await tick();
  f.jobs[0]!.publish({ receivedBytes: 90, durableOffset: 50 }); f.jobs[0]!.finish(false, false, 'DISK_FULL'); await tick();
  const task = f.controller.snapshot()[0]!, selectedFile = resolveDownloadRetry(retrySession(task), task.operationId);
  const grants = new SelectionGrants(), options = { kind: 'destination' as const, name: 'new.bin', sizeBytes: null, selectedPath: '/private/new.bin',
    identity: { dev: '1', ino: '2' }, scope, file: selectedFile };
  const old = grants.add(options); grants.consumeDestination(old.selectionId, file.fileId, scope);
  const fresh = grants.add(options); assert.notEqual(fresh.selectionId, old.selectionId);
  assert.throws(() => grants.consumeDestination(old.selectionId, file.fileId, scope), { code: 'SELECTION_EXPIRED' });
  const grant = grants.consumeDestination(fresh.selectionId, file.fileId, scope);
  f.controller.accept({ operationId: id(11), file: grant.file, selection: { destinationPath: grant.selectedPath, parentIdentity: grant.identity }, scope });
  await tick(); const newTask = f.controller.snapshot().find(row => row.operationId === id(11))!;
  assert.notEqual(newTask.operationId, task.operationId); assert.equal(newTask.receivedBytes, '0'); assert.equal(newTask.durableBytes, '0');
  assert.equal(f.controller.snapshot().find(row => row.operationId === id(10))?.phase, 'FAILED');
});

test('local commit with missing receipt stays successful and recover sends only a receipt', async t => {
  const f = fixture(t); await f.controller.restore(); f.controller.accept(input()); await tick();
  f.jobs[0]!.finish(true, false, 'CONNECTION_CLOSED'); await tick();
  let view = f.controller.snapshot()[0]!; assert.equal(view.phase, 'LOCAL_COMMITTED'); assert.equal(view.localCommitted, true);
  assert.equal(view.receiptAcknowledged, false); assert.equal(view.canRecover, true); assert.equal(f.cleanups.length, 0);
  assert.equal(f.index.entries.get(id(10))?.state, 'LOCAL_COMMITTED');
  f.controller.command({ operationId: id(10), action: 'recover' }); await tick();
  assert.equal(f.jobs[1]?.recovering, true); assert.equal(f.index.events.filter(event => event === 'begin').length, 1);
  f.jobs[1]!.finish(true, true); await tick(); view = f.controller.snapshot()[0]!;
  assert.equal(view.phase, 'COMPLETED'); assert.equal(view.receiptAcknowledged, true); assert.equal(f.index.entries.size, 0);
  assert.ok(f.index.events.lastIndexOf('closed') < f.index.events.lastIndexOf('cleanup'));
});

test('cancel racing local publication preserves saved success; index fsync failure cannot downgrade it', async t => {
  const f = fixture(t); await f.controller.restore(); f.controller.accept(input()); await tick(); const job = f.jobs[0]!;
  job.holdCancel = true; f.controller.command({ operationId: id(10), action: 'cancel' });
  f.index.finishFailure = 'TASK_INDEX_UNAVAILABLE'; job.finish(true, true); await tick();
  const view = f.controller.snapshot()[0]!; assert.equal(view.phase, 'COMPLETED'); assert.equal(view.localCommitted, true);
  assert.equal(view.cleanupPending, true); assert.equal(view.commandCode, 'TASK_INDEX_UNAVAILABLE'); assert.equal(f.index.entries.size, 1);
});

test('failed receipt recovery before local reopen preserves the previously verified save and never asks to redownload', async t => {
  const f = fixture(t); await f.controller.restore(); f.controller.accept(input()); await tick();
  f.jobs[0]!.finish(true, false, 'CONNECTION_CLOSED'); await tick();
  f.controller.command({ operationId: id(10), action: 'recover' }); await tick();
  assert.equal(f.controller.snapshot()[0]?.localCommitted, true);
  f.jobs[1]!.finish(false, false, 'REQUEST_TIMEOUT'); await tick();
  const view = f.controller.snapshot()[0]!;
  assert.equal(view.phase, 'LOCAL_COMMITTED'); assert.equal(view.localCommitted, true); assert.equal(view.durableBytes, '100');
  assert.equal(view.receiptAcknowledged, false); assert.equal(view.canRecover, true); assert.equal(view.code, 'REQUEST_TIMEOUT');
  assert.equal(f.index.entries.get(id(10))?.state, 'LOCAL_COMMITTED'); assert.equal(f.cleanups.length, 0);
});

test('a changed local file during receipt recovery invalidates current proof while preserving the file and index', async t => {
  const f = fixture(t); await f.controller.restore(); f.controller.accept(input()); await tick();
  f.jobs[0]!.finish(true, false, 'CONNECTION_CLOSED'); await tick();
  f.controller.command({ operationId: id(10), action: 'recover' }); await tick();
  f.jobs[1]!.finish(false, false, 'LOCAL_HASH_MISMATCH'); await tick();
  const view = f.controller.snapshot()[0]!;
  assert.equal(view.phase, 'RECOVERY_REQUIRED'); assert.equal(view.localCommitted, false); assert.equal(view.receiptAcknowledged, false);
  assert.equal(view.canRecover, true); assert.equal(view.code, 'LOCAL_HASH_MISMATCH');
  assert.equal(f.index.entries.get(id(10))?.state, 'RECOVERY_REQUIRED'); assert.equal(f.cleanups.length, 0);
});

test('cleanup failure retains registry debt and retry cleans only terminal owned temporary state', async t => {
  const f = fixture(t); await f.controller.restore(); f.setCleanupFailure('LOCAL_UNSAFE');
  f.controller.accept(input()); await tick(); f.jobs[0]!.finish(true, true); await tick();
  let view = f.controller.snapshot()[0]!; assert.equal(view.phase, 'COMPLETED'); assert.equal(view.cleanupPending, true);
  assert.equal(f.index.entries.get(id(10))?.state, 'ACKNOWLEDGED');
  f.setCleanupFailure(null); assert.equal(f.controller.command({ operationId: id(10), action: 'cleanup' }), undefined); await tick();
  view = f.controller.snapshot()[0]!; assert.equal(view.cleanupPending, false); assert.equal(f.index.entries.size, 0);
});

test('reset still persists old final result, and reauthentication restores only same trusted identity', async t => {
  const f = fixture(t); await f.controller.restore(); f.controller.accept(input()); await tick(); const job = f.jobs[0]!;
  job.holdCancel = true; f.controller.reset(); f.setScope(null); f.setIdentity(null);
  job.finish(true, false, 'CONNECTION_CLOSED'); await tick();
  assert.deepEqual(f.controller.snapshot(), []); assert.equal(f.index.entries.get(id(10))?.state, 'LOCAL_COMMITTED');
  f.setScope({ ...scope, connectionId: id(88) }); f.setIdentity({ ...identity, serverIdentity: 'c'.repeat(64) }); await f.controller.restore();
  assert.deepEqual(f.controller.snapshot(), []);
  f.controller.reset(); f.setIdentity(identity); await f.controller.restore();
  const view = f.controller.snapshot()[0]!; assert.equal(view.phase, 'RECOVERY_REQUIRED'); assert.equal(view.localCommitted, false); assert.equal(view.canRecover, true);
  f.controller.command({ operationId: id(10), action: 'recover' }); await tick(); assert.equal(f.jobs[1]?.recovering, true);
});

test('a restarted controller treats BOUND entries as uncertain and rechecks the manifest before claiming saved', async t => {
  const index = new Index(); index.entries.set(id(10), indexed()); index.entries.set(id(11), { ...indexed(11), userId: id(99), binding: { ...binding(11), userId: id(99) } });
  const f = fixture(t, index); await f.controller.restore();
  assert.equal(f.controller.snapshot().length, 1); assert.equal(f.controller.snapshot()[0]?.localCommitted, false);
  f.controller.command({ operationId: id(10), action: 'recover' }); await tick();
  assert.equal(f.jobs.length, 1); assert.equal(f.jobs[0]?.recovering, true);
  f.setCleanupFailure('LOCAL_NOT_COMMITTED'); f.jobs[0]!.finish(false, false, 'LOCAL_NOT_COMMITTED'); await tick();
  assert.equal(f.controller.snapshot()[0]?.localCommitted, false); assert.equal(index.entries.has(id(10)), true);
  assert.equal(f.controller.snapshot()[0]?.phase, 'RECOVERY_REQUIRED'); assert.equal(index.entries.get(id(10))?.state, 'RECOVERY_REQUIRED');
  assert.equal(f.cleanups.length, 0);
});

test('status queries acknowledge immediately, deduplicate and preserve a saved result on transport error', async t => {
  const f = fixture(t); await f.controller.restore(); f.controller.accept(input()); await tick(); const job = f.jobs[0]!;
  const pending = deferred<DownloadTaskSnapshot>(); job.statusGate = pending.promise;
  assert.equal(f.controller.command({ operationId: id(10), action: 'refresh' }), undefined);
  assert.throws(() => f.controller.command({ operationId: id(10), action: 'refresh' }), { code: 'BUSY' });
  job.finish(true, false, 'CONNECTION_CLOSED'); await tick(); pending.reject(failure('REQUEST_TIMEOUT')); await tick();
  const view = f.controller.snapshot()[0]!; assert.equal(view.localCommitted, true); assert.equal(view.commandCode, 'REQUEST_TIMEOUT'); assert.equal(view.refreshing, false);
});

test('many transfer updates coalesce to at most five notifications per second', async t => {
  const f = fixture(t); await f.controller.restore(); f.controller.accept(input()); await tick();
  for (let n = 0; n < 100; n++) f.jobs[0]!.publish({ receivedBytes: n });
  assert.equal(f.changes, 0); await new Promise(resolve => setTimeout(resolve, 220)); assert.equal(f.changes, 1);
});
