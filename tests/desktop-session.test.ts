import assert from 'node:assert/strict';
import test from 'node:test';
import { AgentSessionController, type SessionPort } from '../apps/desktop/src/session-controller.js';
import { actionError, emptySession, validCredentials, type DesktopSession } from '../apps/desktop/src/shared.js';
import type { SessionSnapshot } from '../packages/client/src/session.js';
import type { ClientProfile } from '../packages/config/src/config.js';
import type { ClientTrust } from '../packages/security/src/tls.js';

const profile: ClientProfile = { schemaVersion: 1, id: 'e64048ad-a1a8-467b-84de-8d630b50d398', displayName: '本地测试',
  host: '127.0.0.1', port: 14443, servername: 'localhost', caFile: '/private/ca.pem', crlFile: '/private/crl.pem' };
const trust: ClientTrust = { ca: Buffer.from('test ca'), crl: Buffer.from('test crl') };
const error = (code: string): Error & { code: string } => Object.assign(new Error('secret path /private/material'), { code });
const settle = async (): Promise<void> => { for (let i = 0; i < 12; i += 1) await Promise.resolve(); };

class FakeClock {
  now = 0;
  private id = 0;
  readonly timers = new Map<number, { due: number; callback: () => void }>();
  set = (callback: () => void, ms: number): ReturnType<typeof setTimeout> => {
    const id = ++this.id; this.timers.set(id, { due: this.now + ms, callback });
    return id as unknown as ReturnType<typeof setTimeout>;
  };
  clear = (timer: ReturnType<typeof setTimeout>): void => { this.timers.delete(timer as unknown as number); };
  async next(): Promise<void> {
    const next = [...this.timers.entries()].sort((a, b) => a[1].due - b[1].due)[0];
    assert.ok(next, 'A timer should be scheduled');
    this.timers.delete(next[0]); this.now = next[1].due; next[1].callback(); await settle();
  }
}
class FakeSession implements SessionPort {
  value: SessionSnapshot = emptySession();
  connects = 0; logins = 0; logouts = 0;
  connectionFailure: string | null = null;
  loginFailure: string | null = null;
  constructor(private readonly listener: (value: SessionSnapshot) => void) {}
  snapshot(): SessionSnapshot { return structuredClone(this.value); }
  emit(): void { this.listener(this.snapshot()); }
  async connect(): Promise<SessionSnapshot> {
    this.connects += 1; this.value = { ...emptySession(), state: 'connecting' }; this.emit();
    if (this.connectionFailure) { this.disconnect(this.connectionFailure); throw error(this.connectionFailure); }
    this.value = { ...emptySession(), state: 'awaiting-auth', connectionId: `connection-${this.connects}` }; this.emit();
    return this.snapshot();
  }
  async loginPassword(username: string, _password: string): Promise<SessionSnapshot> {
    this.logins += 1; this.value.state = 'authenticating'; this.value.code = null; this.emit();
    if (this.loginFailure) { this.value.state = 'awaiting-auth'; this.value.code = this.loginFailure; this.emit(); throw error(this.loginFailure); }
    this.value.state = 'authenticated'; this.value.user = { userId: 'user-id', username };
    this.value.roots = [{ dirId: 'root-id', name: '个人目录' }]; this.emit(); return this.snapshot();
  }
  async logout(): Promise<void> { this.logouts += 1; this.value.state = 'logging-out'; this.emit(); this.disconnect('LOGOUT'); }
  disconnect(code = 'CONNECTION_CLOSED'): void { this.value = { ...emptySession(), code }; this.emit(); }
}
function fixture(options: { loadTrust?: () => Promise<ClientTrust>; random?: () => number } = {}) {
  const clock = new FakeClock();
  const states: DesktopSession[] = [];
  let fake!: FakeSession;
  let trustLoads = 0;
  const controller = new AgentSessionController(state => states.push(state), {
    createSession: listener => (fake = new FakeSession(listener)),
    loadTrust: async () => { trustLoads += 1; return options.loadTrust ? options.loadTrust() : trust; },
    now: () => clock.now, random: options.random ?? (() => 0.5), setTimer: clock.set, clearTimer: clock.clear,
  });
  return { controller, clock, states, get fake() { return fake; }, get trustLoads() { return trustLoads; } };
}

test('desktop only permits password login after verified connection; snapshots exclude paths and credentials', async () => {
  const f = fixture();
  await assert.rejects(f.controller.login('alice', 'test-password'), { code: 'BAD_STATE' });
  assert.equal(f.fake.logins, 0);
  await f.controller.connect(profile);
  assert.equal(f.controller.snapshot().state, 'awaiting-auth');
  await f.controller.login('alice', 'test-password');
  assert.equal(f.controller.snapshot().state, 'authenticated');
  assert.equal(f.controller.snapshot().user?.username, 'alice');
  assert.equal(f.trustLoads, 1);
  const serialized = JSON.stringify(f.states);
  assert.ok(!serialized.includes('/private/') && !serialized.includes('test-password'));
  await f.controller.logout();
  assert.equal(f.controller.snapshot().state, 'disconnected');
  assert.equal(f.controller.snapshot().user, null);
  assert.equal(f.clock.timers.size, 0);
});

test('desktop rejects invalid credentials locally and allows retry after wrong password', async () => {
  const f = fixture();
  await f.controller.connect(profile);
  await assert.rejects(f.controller.login('alice\n', 'test'), { code: 'INVALID_INPUT' });
  await assert.rejects(f.controller.login('alice', ''), { code: 'INVALID_INPUT' });
  f.fake.loginFailure = 'AUTH_FAILED';
  await assert.rejects(f.controller.login('alice', 'wrong'), { code: 'AUTH_FAILED' });
  assert.equal(f.controller.snapshot().state, 'awaiting-auth');
  assert.equal(f.clock.timers.size, 0);
  f.fake.loginFailure = null;
  await f.controller.login('alice', 'right');
  assert.equal(f.controller.snapshot().code, null);
  assert.equal(f.controller.snapshot().state, 'authenticated');
  f.controller.disconnect();
});

test('network loss reloads trust and reconnects without replaying password or identity', async () => {
  const f = fixture();
  await f.controller.connect(profile); await f.controller.login('alice', 'secret');
  f.fake.disconnect('ECONNRESET');
  assert.equal(f.controller.snapshot().retry.nextRetryAt, 1000);
  assert.equal(f.controller.snapshot().user, null);
  f.fake.connectionFailure = 'ECONNREFUSED';
  await f.clock.next();
  assert.equal(f.controller.snapshot().retry.nextRetryAt, 3000);
  assert.equal(f.trustLoads, 2);
  f.fake.connectionFailure = null;
  await f.clock.next();
  assert.equal(f.controller.snapshot().state, 'awaiting-auth');
  assert.equal(f.controller.snapshot().requiresLoginAgain, true);
  assert.equal(f.controller.snapshot().user, null);
  assert.equal(f.fake.logins, 1);
  assert.equal(f.trustLoads, 3);
  assert.equal(f.clock.timers.size, 0);
  await f.controller.login('alice', 'new-secret');
  assert.equal(f.controller.snapshot().requiresLoginAgain, false);
  f.controller.disconnect();
});

test('certificate and config failures stop immediately without automatic retries', async () => {
  for (const code of ['TLS_TRUST_MISSING', 'TLS_CONFIG_INVALID', 'CERT_REVOKED', 'CERT_HAS_EXPIRED', 'ERR_TLS_CERT_ALTNAME_INVALID']) {
    const f = fixture({ loadTrust: async () => { throw error(code); } });
    await assert.rejects(f.controller.connect(profile), { code });
    assert.equal(f.fake.connects, 0);
    assert.equal(f.clock.timers.size, 0);
    assert.equal(f.controller.snapshot().code, code);
    assert.equal(f.controller.snapshot().state, 'disconnected');
  }
  const f = fixture();
  await f.controller.connect(profile); await f.controller.login('alice', 'test');
  f.fake.disconnect('AUTH_FAILED');
  assert.equal(f.clock.timers.size, 0);
  assert.equal(f.controller.snapshot().user, null);
});

test('bounded exponential retries stop at five minutes and user can start a new attempt', async () => {
  const f = fixture(); f.fake.connectionFailure = 'ECONNREFUSED';
  await assert.rejects(f.controller.connect(profile), { code: 'ECONNREFUSED' });
  const delays: number[] = [];
  while (f.clock.timers.size) {
    const before = f.clock.now; await f.clock.next(); delays.push(f.clock.now - before);
    assert.ok(delays.length < 30);
  }
  assert.deepEqual(delays.slice(0, 6), [1000, 2000, 4000, 8000, 16000, 30000]);
  assert.equal(f.clock.now, 300000);
  assert.equal(f.controller.snapshot().retry.state, 'exhausted');
  assert.equal(f.controller.snapshot().code, 'RECONNECT_EXHAUSTED');
  assert.equal(f.controller.snapshot().state, 'disconnected');
  f.fake.connectionFailure = null;
  await f.controller.connect(profile);
  assert.equal(f.controller.snapshot().state, 'awaiting-auth');
  assert.equal(f.clock.timers.size, 0);
  f.controller.disconnect();
});

test('retry jitter is bounded and explicit logout/disconnect cancels every scheduled retry', async () => {
  for (const random of [0, 1]) {
    const f = fixture({ random: () => random }); f.fake.connectionFailure = 'ECONNREFUSED';
    await assert.rejects(f.controller.connect(profile));
    assert.equal(f.controller.snapshot().retry.nextRetryAt, random === 0 ? 800 : 1200);
    if (random === 0) f.controller.disconnect(); else await f.controller.logout();
    assert.equal(f.clock.timers.size, 0);
    assert.equal(f.controller.snapshot().retry.state, 'idle');
    assert.equal(f.controller.snapshot().state, 'disconnected');
  }
});

test('disconnect while loading trust prevents a late connection from starting', async () => {
  let release!: (trust: ClientTrust) => void;
  const f = fixture({ loadTrust: () => new Promise(resolve => { release = resolve; }) });
  const connecting = f.controller.connect(profile);
  assert.equal(f.controller.snapshot().state, 'connecting');
  f.controller.disconnect(); release(trust);
  await assert.rejects(connecting, { code: 'USER_DISCONNECT' });
  assert.equal(f.fake.connects, 0);
  assert.equal(f.controller.snapshot().code, 'USER_DISCONNECT');
  assert.equal(f.clock.timers.size, 0);
});

test('the recovery deadline cancels a stalled trust load and ignores its eventual completion', async () => {
  let loadCount = 0; let release!: (trust: ClientTrust) => void;
  const f = fixture({ loadTrust: async () => {
    loadCount += 1;
    if (loadCount === 1) return trust;
    return new Promise(resolve => { release = resolve; });
  } });
  f.fake.connectionFailure = 'ECONNREFUSED';
  await assert.rejects(f.controller.connect(profile));
  await f.clock.next();
  assert.equal(f.controller.snapshot().retry.state, 'connecting');
  await f.clock.next();
  assert.equal(f.clock.now, 300000);
  assert.equal(f.controller.snapshot().code, 'RECONNECT_EXHAUSTED');
  release(trust); await settle();
  assert.equal(f.fake.connects, 1);
  assert.equal(f.controller.snapshot().state, 'disconnected');
  assert.equal(f.clock.timers.size, 0);
});

test('renderer-facing error translation never forwards raw exception text', () => {
  const result = actionError(error('CERT_REVOKED'));
  assert.equal(result.code, 'CERT_REVOKED');
  assert.ok(!JSON.stringify(result).includes('/private/'));
  assert.equal(actionError(new Error('private secret')).code, 'UNAVAILABLE');
  assert.equal(actionError({ code: '/private/material' }).code, 'UNAVAILABLE');
  assert.equal(validCredentials('用'.repeat(22), 'x'), false);
  assert.equal(validCredentials('alice', '密'.repeat(342)), false);
});

test('credentials check UTF-16 bounds before allocating UTF-8 buffers and encode each field once', () => {
  const OriginalEncoder = globalThis.TextEncoder;
  let calls = 0;
  class CountingEncoder extends OriginalEncoder {
    override encode(input?: string): Uint8Array<ArrayBuffer> { calls += 1; return super.encode(input); }
  }
  globalThis.TextEncoder = CountingEncoder;
  try {
    for (const [username, password] of [[null, 'x'], ['a', null], ['', 'x'], ['a', ''], ['x'.repeat(65), 'x'], ['a', 'x'.repeat(1025)]]) {
      assert.equal(validCredentials(username, password), false);
    }
    assert.equal(calls, 0);
    assert.equal(validCredentials('a'.repeat(64), 'x'.repeat(1024)), true);
    assert.equal(calls, 2);
    assert.equal(validCredentials('用'.repeat(21), '密'.repeat(341)), true);
    assert.equal(calls, 4);
    assert.equal(validCredentials('用'.repeat(22), 'x'), false);
    assert.equal(calls, 6);
    assert.equal(validCredentials('a', '密'.repeat(342)), false);
    assert.equal(calls, 8);
    assert.equal(validCredentials('a\u0085', 'x'), false);
  } finally { globalThis.TextEncoder = OriginalEncoder; }
});
