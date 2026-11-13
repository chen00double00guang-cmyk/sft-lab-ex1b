import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createReadStream } from 'node:fs';
import fs from 'node:fs/promises';
import { basename } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { app, utilityProcess, type UtilityProcess } from 'electron';
import { captureKeyFile, KeySelectionGrants } from '../../apps/desktop/src/key-grants.js';
import { isAgentStatusMessage, safeCode, type ActionResult, type AgentRequest, type AgentShutdownResult, type AgentStatusMessage } from '../../apps/desktop/src/shared.js';
import type { ClientProfile } from '../../packages/config/src/config.js';
import { readKeyEnrollment } from '../../packages/security/src/key-material.js';

export interface KeyAgentFixture {
  agentEntry: string; taskIndex: string; profile: ClientProfile; privateKey: string; receipt: string;
}
type Operation = AgentRequest extends infer Request ? Request extends AgentRequest ? Omit<Request, 'version' | 'type' | 'requestId'> : never : never;
const agents: HarnessAgent[] = [];
const statuses: AgentStatusMessage[] = [];
async function until(probe: () => boolean, timeout = 15000): Promise<void> {
  const limit = performance.now() + timeout;
  while (!probe()) { assert(performance.now() < limit, 'KEY_AGENT_DEADLINE'); await delay(10); }
}
async function readSecret(): Promise<Uint8Array> {
  const stream = createReadStream('', { fd: 3, autoClose: true, highWaterMark: 1025 }), chunks: Buffer[] = [];
  let length = 0;
  try {
    for await (const chunk of stream) {
      const value = chunk as Buffer; chunks.push(value); length += value.length;
      assert(length <= 1024, 'KEY_AGENT_SECRET_BOUNDS');
    }
    assert(length > 0, 'KEY_AGENT_SECRET_EMPTY');
    const secret = new Uint8Array(length); let offset = 0;
    for (const chunk of chunks) { secret.set(chunk, offset); offset += chunk.length; }
    return secret;
  } finally { for (const chunk of chunks) chunk.fill(0); stream.destroy(); }
}
class HarnessAgent {
  readonly child: UtilityProcess;
  status: AgentStatusMessage | null = null;
  shutdownResult: AgentShutdownResult | null = null;
  exitCode: number | undefined;
  readonly replies = new Map<string, ActionResult>();
  constructor(fixture: KeyAgentFixture) {
    this.child = utilityProcess.fork(fixture.agentEntry, [`--task-index=${fixture.taskIndex}`], { serviceName: 'SFT key acceptance Agent', stdio: 'pipe' });
    this.child.stdout?.resume(); this.child.stderr?.resume();
    this.child.on('message', (value: unknown) => {
      if (isAgentStatusMessage(value)) { this.status = value; assert(statuses.length < 256); statuses.push(value); return; }
      if (!value || typeof value !== 'object') return;
      const message = value as Record<string, unknown>;
      if (message.version !== 1) return;
      if (message.type === 'reply' && typeof message.requestId === 'string') this.replies.set(message.requestId, message.result as ActionResult);
      if (message.type === 'shutdown-result') this.shutdownResult = value as AgentShutdownResult;
    });
    this.child.once('exit', code => { this.exitCode = code; }); agents.push(this);
  }
  async ready(): Promise<void> { await until(() => !!this.status || this.exitCode !== undefined); assert(this.status); assert.equal(this.exitCode, undefined); }
  async request(operation: Operation): Promise<ActionResult> {
    const requestId = randomUUID();
    try { this.child.postMessage({ version: 1, type: 'request', requestId, ...operation }); }
    finally { if (operation.operation === 'unlock-key') operation.passphrase.fill(0); }
    await until(() => this.replies.has(requestId) || this.exitCode !== undefined, 35000);
    assert.equal(this.exitCode, undefined); const result = this.replies.get(requestId); assert(result); this.replies.delete(requestId); return result;
  }
  async ok(operation: Operation): Promise<void> { assert.deepEqual(await this.request(operation), { status: 'ok' }); }
  async shutdown(): Promise<void> {
    this.child.postMessage({ version: 1, type: 'shutdown' }); await until(() => this.exitCode !== undefined);
    assert.equal(this.exitCode, 0); assert.equal(this.shutdownResult?.saved, true); this.confirmGone();
  }
  confirmGone(): void { assert(this.status); assert.throws(() => process.kill(this.status!.pid, 0), { code: 'ESRCH' }); }
}
async function unlock(agent: HarnessAgent, fixture: KeyAgentFixture, secret: Uint8Array): Promise<void> {
  const status = agent.status; assert(status?.session.connectionId);
  const scope = { profileId: fixture.profile.id, connectionId: status.session.connectionId, agentPid: status.pid };
  const grants = new KeySelectionGrants(), enrollment = await readKeyEnrollment(await captureKeyFile(fixture.receipt, false));
  const summary = grants.add({ scope, enrollment, selection: await captureKeyFile(fixture.privateKey, true),
    privateKeyName: basename(fixture.privateKey), receiptName: basename(fixture.receipt) });
  const bytes = new Uint8Array(secret), pending = agent.ok({ operation: 'unlock-key', key: grants.consume(summary.selectionId, scope), passphrase: bytes });
  assert(bytes.every(value => value === 0)); await pending;
  assert.equal(agent.status?.session.keyAuthentication.state, 'unlocked');
  assert.equal(agent.status?.session.keyAuthentication.enrollment?.keyId, enrollment.keyId);
}
async function run(): Promise<void> {
let secret: Uint8Array | undefined, phase = 'bootstrap';
const deadline = setTimeout(() => { for (const agent of agents) if (agent.exitCode === undefined) agent.child.kill(); process.stderr.write(`KEY_AGENT_DEADLINE ${phase}\n`); app.exit(1); }, 90000);
try {
  const fixturePath = process.argv.find(value => value.startsWith('--key-fixture='))?.slice('--key-fixture='.length); assert(fixturePath);
  const fixture = JSON.parse(await fs.readFile(fixturePath, 'utf8')) as KeyAgentFixture;
  phase = 'read-secret'; secret = await readSecret(); phase = 'app-ready'; await app.whenReady(); app.dock?.hide();
  phase = 'normal-agent';
  const normal = new HarnessAgent(fixture); await normal.ready();
  assert.equal(normal.status?.session.keyAuthentication.state, 'locked');
  await normal.ok({ operation: 'connect', profile: fixture.profile }); await unlock(normal, fixture, secret);
  const firstConnectionId = normal.status?.session.connectionId;
  await normal.ok({ operation: 'login-key' }); assert.equal(normal.status?.session.state, 'authenticated');
  assert.equal(normal.status?.session.connectionId, firstConnectionId);
  const userId = normal.status?.session.user?.userId; assert(userId);
  await normal.ok({ operation: 'logout' }); assert.equal(normal.status?.session.state, 'disconnected');
  assert.equal(normal.status?.session.keyAuthentication.state, 'locked'); assert.equal(normal.status?.session.keyAuthentication.enrollment, null);
  await normal.shutdown();

  phase = 'crash-agent';
  const crash = new HarnessAgent(fixture); await crash.ready(); await crash.ok({ operation: 'connect', profile: fixture.profile });
  await unlock(crash, fixture, secret); await crash.ok({ operation: 'login-key' }); assert.equal(crash.status?.session.state, 'authenticated');
  const crashedPid = crash.status!.pid; process.kill(crashedPid, 'SIGKILL'); await until(() => crash.exitCode !== undefined); crash.confirmGone();
  phase = 'restarted-agent';
  const restarted = new HarnessAgent(fixture); await restarted.ready(); assert.notEqual(restarted.status?.pid, crashedPid);
  assert.equal(restarted.status?.session.state, 'disconnected'); assert.equal(restarted.status?.session.keyAuthentication.state, 'locked');
  assert.equal(restarted.status?.session.keyAuthentication.enrollment, null);
  await restarted.ok({ operation: 'connect', profile: fixture.profile });
  const refused = await restarted.request({ operation: 'login-key' }); assert.equal(refused.status, 'error');
  assert.equal(refused.status === 'error' ? refused.code : null, 'KEY_LOCKED'); assert.equal(restarted.status?.session.state, 'awaiting-auth');
  await until(() => restarted.status?.session.keyAuthentication.state === 'locked'); await restarted.shutdown();
  const publicBytes = Buffer.from(JSON.stringify(statuses));
  assert(!publicBytes.includes(Buffer.from(secret.buffer, secret.byteOffset, secret.byteLength))); assert(!publicBytes.includes(fixture.privateKey)); assert(!publicBytes.includes(fixture.receipt));
  assert(!publicBytes.includes('PRIVATE KEY')); publicBytes.fill(0);
  process.stdout.write(`KEY_AGENT_EVIDENCE ${JSON.stringify({ status: 'passed', scope: 'Actual Electron utilityProcess and encrypted-key Worker over real TLS. Selection uses trusted fixture paths through native grant validation; no native dialog or renderer is exercised.',
    desktopPid: process.pid, electronVersion: process.versions.electron, nodeVersion: process.versions.node, agentNodeVersion: normal.status?.nodeVersion,
    defaultAgentKeyCapability: true, keyCapabilityArguments: false,
    userId, normalAgentPid: normal.status?.pid, crashedAgentPid: crashedPid, restartedAgentPid: restarted.status?.pid,
    sameConnectionAuthenticated: true, callerBytesClearedBeforeReply: true, publicStatusesExcludeSecretsAndPaths: true,
    logoutLockedAndDisconnected: true, crashSignal: 'SIGKILL', oldProcessExitConfirmed: true, restartedLockedAndDisconnected: true,
    missingKeyLoginCode: 'KEY_LOCKED', automaticAuthentication: false, normalExitCode: normal.exitCode, restartedExitCode: restarted.exitCode,
    allAgentExitsConfirmed: true, statusMessagesChecked: statuses.length })}\n`);
  secret.fill(0); clearTimeout(deadline); app.exit(0);
} catch (error) {
  secret?.fill(0); clearTimeout(deadline);
  for (const agent of agents) if (agent.exitCode === undefined) agent.child.kill();
  process.stderr.write(`KEY_AGENT_FAILED ${phase} ${safeCode(error, 'HARNESS_FAILED')}\n`); app.exit(1);
}
}
// Let Electron finish evaluating its entry module before waiting for app readiness.
void run();
