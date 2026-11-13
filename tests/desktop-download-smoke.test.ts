import assert from 'node:assert/strict';
import test from 'node:test';
import { DownloadSmokeTracker } from '../apps/desktop/src/download-smoke.js';
import { emptySession, type DesktopSession, type DownloadTaskView } from '../apps/desktop/src/shared.js';
import { EMPTY_SHA256, type TransferFile } from '../packages/protocol/src/index.js';

const id = (n: number) => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;
function fixture(size = '100') {
  const tracker = new DownloadSmokeTracker();
  const file: TransferFile = { fileId: id(5), dirId: id(6), objectId: id(7), version: '1', name: '远端 文件.bin',
    size, sha256: EMPTY_SHA256, committedAtMs: 1 };
  const selection = { selectionId: id(8), kind: 'destination' as const, name: '本地 文件.bin', sizeBytes: null, expiresAt: new Date().toISOString() };
  const session: DesktopSession = { ...emptySession(), state: 'authenticated', connectionId: id(1), user: { userId: id(2), username: 'test' } };
  session.directory = { ...session.directory, state: 'ready', dirId: file.dirId, actions: ['LIST', 'READ'],
    entries: [{ kind: 'file', file: { ...file }, actions: ['READ'] }] };
  const command = { selectionId: selection.selectionId, fileId: file.fileId };
  const row: DownloadTaskView = { operationId: id(9), transferId: id(10), direction: 'download', name: file.name,
    file: { ...file }, canRetry: false, canPause: false,
    localName: selection.name, phase: 'TRANSFERRING', sizeBytes: size, durableBytes: '0', receivedBytes: '0', speedBytesPerSecond: 0,
    code: null, commandCode: null, canCancel: true, canRefresh: true, refreshing: false,
    localCommitted: false, receiptAcknowledged: false, canRecover: false, cleanupPending: false };
  function prepare() { tracker.prepare(selection, file, session); tracker.admitted(command, row.operationId, 2, session); }
  function completed() {
    Object.assign(row, { phase: 'COMPLETED', durableBytes: size, receivedBytes: size, localCommitted: true, receiptAcknowledged: true, canCancel: false });
    session.downloads = [{ ...row }]; tracker.observe(session);
  }
  return { tracker, file, selection, session, command, row, prepare, completed };
}

test('download smoke requires authoritative receipt, independent local hash, retained task and post-reload LIST', () => {
  const f = fixture(); f.prepare(); f.completed();
  assert.equal(f.tracker.needsLocalVerification, true); assert.equal(f.tracker.readyToReload, false);
  assert.throws(() => f.tracker.markReload(f.session));
  f.tracker.markLocalVerified(100, f.file.sha256); assert.equal(f.tracker.readyToReload, true);
  f.tracker.markReload(structuredClone(f.session)); assert.equal(f.tracker.complete, false);
  f.tracker.listedDirectory({ ...f.session, directory: { ...f.session.directory, entries: [] } });
  assert.equal(f.tracker.complete, false);
  f.tracker.listedDirectory(f.session); assert.equal(f.tracker.complete, true);
  assert.deepEqual(f.tracker.evidence(), { ackMilliseconds: 2, observedStages: ['COMPLETED'], selectionMode: 'controlled-fixture',
    nativeDialogTested: false, durableBytes: '100', localDigestMatches: true, receiptAcknowledged: true,
    taskSurvivedReload: true, listedAfterReload: true });
});

test('all received bytes and a saved file with a pending receipt cannot make the download smoke pass', () => {
  const f = fixture(); f.prepare();
  f.session.downloads = [{ ...f.row, phase: 'VERIFYING', receivedBytes: '100', durableBytes: '100' }];
  f.tracker.observe(f.session); assert.equal(f.tracker.needsLocalVerification, false);
  f.session.downloads[0] = { ...f.session.downloads[0]!, phase: 'LOCAL_COMMITTED', localCommitted: true, canRecover: true };
  f.tracker.observe(f.session); assert.equal(f.tracker.readyToReload, false);
  assert.throws(() => f.tracker.markLocalVerified(100, f.file.sha256));
  f.session.downloads[0]!.phase = 'COMPLETED';
  assert.throws(() => f.tracker.observe(f.session));
});

test('download smoke rejects slow admission, changed identity, false local content and changed remote version', () => {
  const slow = fixture(); slow.tracker.prepare(slow.selection, slow.file, slow.session);
  assert.throws(() => slow.tracker.admitted(slow.command, id(9), 2000, slow.session));
  const actor = fixture(); actor.prepare(); actor.session.user!.userId = id(99);
  assert.throws(() => actor.completed());
  const f = fixture(); f.prepare(); f.completed();
  assert.throws(() => f.tracker.markLocalVerified(99, f.file.sha256));
  assert.throws(() => f.tracker.markLocalVerified(100, 'f'.repeat(64)));
  f.tracker.markLocalVerified(100, f.file.sha256); f.tracker.markReload(f.session);
  const entry = f.session.directory.entries[0]!; assert.equal(entry.kind, 'file');
  if (entry.kind === 'file') entry.file.version = '2';
  assert.throws(() => f.tracker.listedDirectory(f.session));
});

test('download smoke preserves reload assertions but permits normal logout to clear task projections', () => {
  const f = fixture('0'); f.prepare(); f.completed(); f.tracker.markLocalVerified(0, f.file.sha256);
  const cleared = { ...f.session, downloads: [] };
  assert.throws(() => f.tracker.markReload(cleared)); f.tracker.markReload(f.session);
  assert.throws(() => f.tracker.markLogoutRequested(f.session)); f.tracker.listedDirectory(f.session);
  assert.throws(() => f.tracker.observe(cleared)); f.tracker.markLogoutRequested(f.session);
  assert.doesNotThrow(() => f.tracker.observe(cleared)); assert.equal(f.tracker.complete, true);
  assert.equal(f.tracker.diagnostics(cleared).logoutRequested, true);
  assert.equal(JSON.stringify(f.tracker.diagnostics(cleared)).includes('远端'), false);
});

test('download smoke cannot bind an upload selection, invisible file or a file without READ', () => {
  const source = fixture(); assert.throws(() => source.tracker.prepare({ ...source.selection, kind: 'source' }, source.file, source.session));
  const missing = fixture(); missing.session.directory.entries = [];
  assert.throws(() => missing.tracker.prepare(missing.selection, missing.file, missing.session));
  const denied = fixture(); denied.session.directory.entries[0]!.actions = ['LIST'];
  assert.throws(() => denied.tracker.prepare(denied.selection, denied.file, denied.session));
});
