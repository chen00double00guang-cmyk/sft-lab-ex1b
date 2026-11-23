import assert from 'node:assert/strict';
import test from 'node:test';
import {setTimeout as delay} from 'node:timers/promises';
import { AgentSessionController, type SessionPort } from '../apps/desktop/src/session-controller.js';
import { DirectorySmokeTracker } from '../apps/desktop/src/directory-smoke.js';
import { emptySession, validDirectoryCommand, validDirectoryRequest, type DirectoryCommand } from '../apps/desktop/src/shared.js';
import type { SessionSnapshot } from '../packages/client/src/session.js';
import type { ClientProfile } from '../packages/config/src/config.js';
import type { DirectoryEntry, ListRequestMetadata, ListResponseMetadata } from '../packages/protocol/src/index.js';

const id = (value: number): string => `00000000-0000-4000-8000-${value.toString(16).padStart(12, '0')}`;
const root = id(1); const child = id(2); const otherRoot = id(3);
const profile: ClientProfile = { schemaVersion: 1, id: id(900), displayName: '测试', host: '127.0.0.1', port: 14443,
  servername: 'localhost', caFile: '/private/ca.pem', crlFile: '/private/crl.pem' };
const failure = (code: string): Error & { code: string } => Object.assign(new Error('internal secret /private/server'), { code });
function directory(dirId: string, name = '子目录', actions: ('LIST' | 'READ' | 'WRITE')[] = ['LIST']): DirectoryEntry {
  return { kind: 'directory', dirId, name, actions };
}
function response(dirId: string, entries: DirectoryEntry[] = [], nextCursor: string | null = null): ListResponseMetadata {
  return { ok: true, code: 'OK', message: '', retryable: false, dirId, actions: ['LIST', 'READ'], entries, nextCursor };
}
function deferred<T>() {
  let resolve!: (value: T) => void; let reject!: (error: unknown) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}
class FakeSession implements SessionPort {
  value: SessionSnapshot = emptySession();
  readonly requests: ListRequestMetadata[] = [];
  handler: (input: ListRequestMetadata) => Promise<ListResponseMetadata> = async input => response(input.dirId);
  private count = 0;
  constructor(private readonly listener: (value: SessionSnapshot) => void) {}
  snapshot(): SessionSnapshot { return structuredClone(this.value); }
  emit(): void { this.listener(this.snapshot()); }
  async connect(): Promise<SessionSnapshot> {
    this.count += 1;
    this.value = { ...emptySession(), state: 'awaiting-auth', connectionId: id(100 + this.count) }; this.emit(); return this.snapshot();
  }
  async loginPassword(username: string): Promise<SessionSnapshot> {
    this.value.state = 'authenticated'; this.value.user = { userId: id(200 + this.count), username };
    this.value.roots = [{ dirId: root, name: '直授目录' }, { dirId: otherRoot, name: '共享目录' }]; this.emit(); return this.snapshot();
  }
  async logout(): Promise<void> { this.value.state = 'logging-out'; this.emit(); this.disconnect('LOGOUT'); }
  disconnect(code = 'CONNECTION_CLOSED'): void { this.value = { ...emptySession(), code }; this.emit(); }
  async listDirectory(input: ListRequestMetadata): Promise<ListResponseMetadata> {
    this.requests.push(structuredClone(input)); return this.handler(input);
  }
}
function fixture(t: { after(fn: () => void): void }) {
  let fake!: FakeSession;
  const controller = new AgentSessionController(() => undefined, {
    createSession: listener => (fake = new FakeSession(listener)),
    loadTrust: async () => ({ ca: Buffer.from('ca'), crl: Buffer.from('crl') }),
  });
  t.after(() => controller.disconnect());
  const login = async (): Promise<void> => { await controller.connect(profile); await controller.login('alice', 'test'); };
  return { controller, get fake() { return fake; }, login };
}

test('directory IPC commands strictly reject arbitrary paths, cursors, limits and extra keys', () => {
  for (const command of [null, [], {}, { action: 'open', dirId: '/private' }, { action: 'open', dirId: '0'.repeat(36) },
    { action: 'open', dirId: '00000000-0000-0000-0000-000000000000' }, { action: 'open', dirId: root, path: '/private' },
    { action: 'next', cursor: 'untrusted' }, { action: 'refresh', limit: 21 }, { action: 'delete', dirId: root }]) {
    assert.equal(validDirectoryCommand(command), false);
  }
  for (const command of [{ action: 'open', dirId: root }, { action: 'next' }, { action: 'previous' }, { action: 'refresh' }, { action: 'back' }]) {
    assert.equal(validDirectoryCommand(command), true);
  }
  assert.equal(validDirectoryRequest({ dirId: root, limit: 20, cursor: 'a'.repeat(2048) }), true);
  for (const value of [{ dirId: root, limit: 21 }, { dirId: root, limit: 0 }, { dirId: root, limit: 1.5 },
    { dirId: root, cursor: '' }, { dirId: root, cursor: '../' }, { dirId: root, cursor: 'a'.repeat(2049) }]) {
    assert.equal(validDirectoryRequest(value), false);
  }
});

test('publication preserves the page cursor, coalesces a burst and issues one trailing LIST', async t=>{
  const f=fixture(t);await f.login();f.fake.handler=async input=>response(input.dirId,[directory(child)],input.cursor?null:'cursor_page_2');
  await f.controller.browseDirectory({action:'open',dirId:root});await f.controller.browseDirectory({action:'next'});
  const started=deferred<void>(),release=deferred<void>(),trailing=deferred<void>();let n=0;
  f.fake.handler=async q=>{assert.equal(q.cursor,'cursor_page_2');if(++n===1){started.resolve();await release.promise;}else trailing.resolve();return response(root,[directory(child)]);};
  for(let i=0;i<4;i++)f.controller['publishedFile'](root,`file-${i}`,id(20+i));await started.promise;
  assert.equal(f.controller.snapshot().directory.state,'ready');assert.equal(f.controller.snapshot().directory.page,2);
  for(let i=0;i<4;i++)f.controller['publishedFile'](root,`later-${i}`,id(30+i));release.resolve();await trailing.promise;await delay(0);
  assert.equal(n,2);assert.deepEqual(f.controller.snapshot().directory.publication?.items.map(i=>i.name),['later-0','later-1','later-2','later-3']);assert(f.controller.snapshot().directory.canPrevious);
});
test('a slow background LIST never delays foreground navigation or reinstates old entries',async t=>{
 const f=fixture(t);await f.login();await f.controller.browseDirectory({action:'open',dirId:root});const started=deferred<void>(),release=deferred<void>();
 f.fake.handler=async q=>{if(q.dirId===root){started.resolve();await release.promise;return response(root,[directory(child)]);}return response(otherRoot);};
 f.controller['publishedFile'](root,'new.pdf',id(13));await started.promise;await f.controller.browseDirectory({action:'open',dirId:otherRoot});release.resolve();await delay(0);
 assert.equal(f.controller.snapshot().directory.dirId,otherRoot);assert.deepEqual(f.controller.snapshot().directory.entries,[]);
});
test('directory revalidation clears entries and effective rights on revocation',async t=>{
 const f=fixture(t);await f.login();f.fake.handler=async()=>response(root,[directory(child)]);await f.controller.browseDirectory({action:'open',dirId:root});
 const seen=deferred<void>();f.fake.handler=async()=>{seen.resolve();throw failure('RESOURCE_NOT_FOUND')};f.controller['publishedFile'](root,'x',id(12));await seen.promise;await delay(0);
 const d=f.controller.snapshot().directory;assert.deepEqual(d.entries,[]);assert.deepEqual(d.actions,[]);assert(d.publication?.failed);
});

test('directory requires login and accepts only roots, visible children and visited breadcrumbs', async t => {
  const f = fixture(t);
  await assert.rejects(f.controller.browseDirectory({ action: 'open', dirId: root }), { code: 'AUTH_REQUIRED' });
  await f.login();
  f.fake.handler = async input => response(input.dirId, input.dirId === root ? [directory(child), directory(id(4), '不可浏览', ['READ'])] : []);
  await assert.rejects(f.controller.browseDirectory({ action: 'open', dirId: id(999) }), { code: 'INVALID_DIRECTORY' });
  await f.controller.browseDirectory({ action: 'open', dirId: root });
  assert.deepEqual(f.controller.snapshot().directory.breadcrumbs, [{ dirId: root, name: '直授目录' }]);
  await assert.rejects(f.controller.browseDirectory({ action: 'open', dirId: id(4) }), { code: 'FORBIDDEN' });
  await f.controller.browseDirectory({ action: 'open', dirId: child });
  assert.deepEqual(f.controller.snapshot().directory.breadcrumbs.map(item => item.name), ['直授目录', '子目录']);
  await f.controller.browseDirectory({ action: 'back' });
  assert.equal(f.controller.snapshot().directory.dirId, root);
  await f.controller.browseDirectory({ action: 'open', dirId: otherRoot });
  assert.deepEqual(f.controller.snapshot().directory.breadcrumbs, [{ dirId: otherRoot, name: '共享目录' }]);
  await assert.rejects(f.controller.browseDirectory({ action: 'back' }), { code: 'BAD_STATE' });
  assert.equal(f.fake.requests.length, 4);
  assert.ok(f.fake.requests.every(request => request.limit === 20));
});

test('pagination permits sparse empty pages and previous/refresh use only agent-held cursors', async t => {
  const f = fixture(t); await f.login();
  f.fake.handler = async input => input.cursor ? response(root, [directory(child)]) : response(root, [], 'page2');
  await f.controller.browseDirectory({ action: 'open', dirId: root });
  assert.equal(f.controller.snapshot().directory.entries.length, 0);
  assert.equal(f.controller.snapshot().directory.hasNext, true);
  await f.controller.browseDirectory({ action: 'next' });
  assert.equal(f.fake.requests.at(-1)?.cursor, 'page2');
  assert.equal(f.controller.snapshot().directory.page, 2);
  assert.equal(f.controller.snapshot().directory.canPrevious, true);
  assert.equal(f.controller.snapshot().directory.hasNext, false);
  await f.controller.browseDirectory({ action: 'previous' });
  assert.equal(f.fake.requests.at(-1)?.cursor, undefined);
  assert.equal(f.controller.snapshot().directory.page, 1);
  await f.controller.browseDirectory({ action: 'next' });
  await f.controller.browseDirectory({ action: 'refresh' });
  assert.equal(f.fake.requests.at(-1)?.cursor, undefined);
  assert.equal(f.controller.snapshot().directory.canPrevious, false);
  assert.equal(f.controller.snapshot().directory.page, 1);
  assert.ok(!JSON.stringify(f.controller.snapshot()).includes('page2'));
});

test('expired pagination clears stale rows and provides an explicit first-page refresh path', async t => {
  const f = fixture(t); await f.login();
  f.fake.handler = async input => { if (input.cursor) throw failure('CURSOR_EXPIRED'); return response(root, [directory(child)], 'expired'); };
  await f.controller.browseDirectory({ action: 'open', dirId: root });
  await assert.rejects(f.controller.browseDirectory({ action: 'next' }), { code: 'CURSOR_EXPIRED' });
  const expired = f.controller.snapshot().directory;
  assert.equal(expired.state, 'error'); assert.equal(expired.needsRefresh, true);
  assert.deepEqual(expired.entries, []); assert.deepEqual(expired.actions, []);
  assert.equal(expired.hasNext, false); assert.equal(expired.canPrevious, false);
  assert.equal(expired.breadcrumbs[0]?.dirId, root);
  await f.controller.browseDirectory({ action: 'refresh' });
  assert.equal(f.controller.snapshot().directory.state, 'ready');
  assert.equal(f.controller.snapshot().directory.needsRefresh, false);
  assert.equal(f.controller.snapshot().directory.page, 1);
});

test('only one LIST runs per session and snapshots cannot mutate owned directory state', async t => {
  const f = fixture(t); await f.login();
  const pending = deferred<ListResponseMetadata>(); f.fake.handler = () => pending.promise;
  const first = f.controller.browseDirectory({ action: 'open', dirId: root });
  assert.equal(f.controller.snapshot().directory.state, 'loading');
  await assert.rejects(f.controller.browseDirectory({ action: 'open', dirId: otherRoot }), { code: 'BUSY' });
  assert.equal(f.fake.requests.length, 1);
  pending.resolve(response(root, [directory(child)])); await first;
  const snapshot = f.controller.snapshot(); snapshot.directory.breadcrumbs.length = 0; snapshot.directory.entries.length = 0;
  snapshot.directory.actions.push('WRITE');
  assert.equal(f.controller.snapshot().directory.breadcrumbs.length, 1);
  assert.equal(f.controller.snapshot().directory.entries.length, 1);
  assert.deepEqual(f.controller.snapshot().directory.actions, ['LIST', 'READ']);
});

test('a late previous-session response cannot populate or unlock the new session directory', async t => {
  const f = fixture(t); await f.login();
  const old = deferred<ListResponseMetadata>(); f.fake.handler = () => old.promise;
  const oldRequest = f.controller.browseDirectory({ action: 'open', dirId: root });
  const oldRejected = assert.rejects(oldRequest, { code: 'CONNECTION_CLOSED' });
  f.controller.disconnect();
  assert.equal(f.controller.snapshot().directory.state, 'idle');
  await f.login();
  const current = deferred<ListResponseMetadata>(); f.fake.handler = () => current.promise;
  const currentRequest = f.controller.browseDirectory({ action: 'open', dirId: otherRoot });
  old.resolve(response(root, [directory(child, '旧会话私有数据')])); await oldRejected;
  assert.equal(f.controller.snapshot().directory.state, 'loading');
  assert.equal(f.controller.snapshot().directory.dirId, otherRoot);
  await assert.rejects(f.controller.browseDirectory({ action: 'refresh' }), { code: 'BUSY' });
  current.resolve(response(otherRoot)); await currentRequest;
  assert.equal(f.controller.snapshot().directory.state, 'ready');
  assert.ok(!JSON.stringify(f.controller.snapshot()).includes('旧会话私有数据'));
});

test('logout, network loss and late failures immediately clear directory data', async t => {
  const f = fixture(t); await f.login();
  f.fake.handler = async () => response(root, [directory(child)]);
  await f.controller.browseDirectory({ action: 'open', dirId: root });
  f.fake.disconnect('ECONNRESET');
  assert.equal(f.controller.snapshot().directory.state, 'idle');
  assert.deepEqual(f.controller.snapshot().directory.breadcrumbs, []);
  f.controller.disconnect(); await f.login();
  const pending = deferred<ListResponseMetadata>(); f.fake.handler = () => pending.promise;
  const request = f.controller.browseDirectory({ action: 'open', dirId: root });
  const rejected = assert.rejects(request, { code: 'FORBIDDEN' });
  await f.controller.logout();
  pending.reject(failure('FORBIDDEN')); await rejected;
  assert.equal(f.controller.snapshot().directory.state, 'idle');
  assert.equal(f.controller.snapshot().directory.code, null);
  assert.ok(!JSON.stringify(f.controller.snapshot()).includes('/private/server'));
});

test('revoked directory permission removes rows and retains only visited navigation', async t => {
  const f = fixture(t); await f.login();
  f.fake.handler = async () => response(root, [directory(child)]);
  await f.controller.browseDirectory({ action: 'open', dirId: root });
  f.fake.handler = async () => { throw failure('RESOURCE_NOT_FOUND'); };
  await assert.rejects(f.controller.browseDirectory({ action: 'refresh' }), { code: 'RESOURCE_NOT_FOUND' });
  const state = f.controller.snapshot().directory;
  assert.equal(state.state, 'error'); assert.equal(state.code, 'RESOURCE_NOT_FOUND');
  assert.deepEqual(state.entries, []); assert.deepEqual(state.actions, []);
  await assert.rejects(f.controller.browseDirectory({ action: 'open', dirId: child }), { code: 'INVALID_DIRECTORY' });
});

test('navigation has a hard depth bound and a rolling 64-page cursor history', async t => {
  const f = fixture(t); await f.login();
  f.fake.handler = async input => response(input.dirId, [directory(id(Number.parseInt(input.dirId.slice(-12), 16) + 1))]);
  // Root 3 would reset breadcrumbs, so use a separate sequence below it.
  await f.controller.browseDirectory({ action: 'open', dirId: root });
  f.fake.handler = async input => response(input.dirId, [directory(input.dirId === root ? id(1000) : id(Number.parseInt(input.dirId.slice(-12), 16) + 1))]);
  await f.controller.browseDirectory({ action: 'refresh' });
  for (let index = 0; index < 31; index += 1) await f.controller.browseDirectory({ action: 'open', dirId: id(1000 + index) });
  assert.equal(f.controller.snapshot().directory.breadcrumbs.length, 32);
  await assert.rejects(f.controller.browseDirectory({ action: 'open', dirId: id(1031) }), { code: 'DIRECTORY_DEPTH_LIMIT' });
  f.fake.handler = async input => response(input.dirId, [], `page${Number(input.cursor?.slice(4) ?? '1') + 1}`);
  await f.controller.browseDirectory({ action: 'open', dirId: root });
  for (let index = 0; index < 70; index += 1) await f.controller.browseDirectory({ action: 'next' });
  assert.equal(f.controller.snapshot().directory.page, 71);
  for (let index = 0; index < 64; index += 1) await f.controller.browseDirectory({ action: 'previous' });
  assert.equal(f.controller.snapshot().directory.page, 7);
  assert.equal(f.controller.snapshot().directory.canPrevious, false);
  await assert.rejects(f.controller.browseDirectory({ action: 'previous' }), { code: 'BAD_STATE' });
  await f.controller.browseDirectory({ action: 'refresh' });
  assert.equal(f.controller.snapshot().directory.page, 1);
});

test('local bounds reject oversized page data and invalid response cursors', async t => {
  const f = fixture(t); await f.login();
  for (const result of [response(root, Array.from({ length: 21 }, (_, i) => directory(id(1000 + i)))),
    response(root, [], 'a'.repeat(2049)), response(root, [], '../bad'), response(otherRoot)]) {
    f.fake.handler = async () => result;
    await assert.rejects(f.controller.browseDirectory({ action: 'open', dirId: root }), { code: 'BAD_FRAME' });
    assert.deepEqual(f.controller.snapshot().directory.entries, []);
  }
  await assert.rejects(f.controller.browseDirectory({ action: 'open', dirId: root, path: '/private' } as DirectoryCommand), { code: 'INVALID_DIRECTORY' });
});

test('directory smoke requires normal LIST evidence before and after the same-session reload', async t => {
  const f = fixture(t); await f.login();
  const tracker = new DirectorySmokeTracker();
  f.fake.handler = async input => response(input.dirId, input.dirId === root ? [directory(child)] : []);
  const record = async (command: DirectoryCommand): Promise<void> => {
    const before = f.controller.snapshot(); await f.controller.browseDirectory(command); tracker.record(command, before, f.controller.snapshot());
  };
  assert.equal(tracker.readyToReload, false); assert.equal(tracker.complete, false);
  assert.throws(() => tracker.markReload(f.controller.snapshot()));
  await record({ action: 'open', dirId: root });
  await record({ action: 'open', dirId: child });
  await record({ action: 'back' });
  await record({ action: 'refresh' });
  assert.equal(tracker.readyToReload, true); assert.equal(tracker.complete, false);
  const wrongConnection = f.controller.snapshot(); wrongConnection.connectionId = id(999);
  assert.throws(() => tracker.markReload(wrongConnection));
  tracker.markReload(f.controller.snapshot());
  assert.equal(tracker.readyToReload, false); assert.equal(tracker.complete, false);
  await record({ action: 'refresh' });
  assert.equal(tracker.complete, true);
});

test('directory smoke rejects skipped child navigation and a refresh before reload', async t => {
  const f = fixture(t); await f.login();
  f.fake.handler = async input => response(input.dirId, input.dirId === root ? [directory(child)] : []);
  const tracker = new DirectorySmokeTracker();
  let before = f.controller.snapshot(); await f.controller.browseDirectory({ action: 'open', dirId: root });
  tracker.record({ action: 'open', dirId: root }, before, f.controller.snapshot());
  assert.throws(() => tracker.record({ action: 'refresh' }, f.controller.snapshot(), f.controller.snapshot()));
  before = f.controller.snapshot(); await f.controller.browseDirectory({ action: 'open', dirId: child });
  tracker.record({ action: 'open', dirId: child }, before, f.controller.snapshot());
  before = f.controller.snapshot(); await f.controller.browseDirectory({ action: 'back' });
  tracker.record({ action: 'back' }, before, f.controller.snapshot());
  tracker.record({ action: 'refresh' }, f.controller.snapshot(), f.controller.snapshot());
  assert.throws(() => tracker.record({ action: 'refresh' }, f.controller.snapshot(), f.controller.snapshot()));
  assert.equal(tracker.complete, false);
});
