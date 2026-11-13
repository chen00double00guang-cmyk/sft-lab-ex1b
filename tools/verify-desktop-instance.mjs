import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import electron from 'electron';

const root = resolve(import.meta.dirname, '..');
const directory = await fs.mkdtemp(join(root, '.runtime/e01d3-instance-'));
const children = [];
function launch(mode) {
  const child = spawn(electron, [join(root, 'dist/desktop/main.js'), `--user-data-dir=${directory}`], {
    cwd: root, env: { ...process.env, SFT_SMOKE: mode }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  const item = { child, stdout: '', stderr: '', exited: false, result: null };
  child.stdout.on('data', data => { item.stdout = (item.stdout + data).slice(-1024 * 1024); });
  child.stderr.on('data', data => { item.stderr = (item.stderr + data).slice(-1024 * 1024); });
  item.done = new Promise((resolve, reject) => {
    child.once('error', reject); child.once('exit', (code, signal) => { item.exited = true; item.result = { code, signal }; resolve(item.result); });
  });
  children.push(item); return item;
}
async function until(predicate, timeoutMs = 15000) {
  const deadline = performance.now() + timeoutMs;
  while (performance.now() < deadline) { if (predicate()) return; await delay(20); }
  throw new Error('SINGLE_INSTANCE_DEADLINE');
}
function ready(item) {
  const line = item.stdout.split('\n').find(line => line.startsWith('SFT_SMOKE '));
  return line ? JSON.parse(line.slice('SFT_SMOKE '.length)) : null;
}
try {
  const primary = launch('g4-instance'); await until(() => !!ready(primary) || primary.exited);
  const first = ready(primary); assert.equal(first?.result, 'single-instance-primary-ready');
  assert(first.runtime.agent.pid > 0); assert.equal(primary.exited, false);
  const secondary = launch('g4-instance'); await until(() => secondary.exited && primary.exited);
  assert.deepEqual(await secondary.done, { code: 0, signal: null });
  assert.match(secondary.stdout, /secondary-refused/); assert.doesNotMatch(secondary.stdout, /primary-ready/);
  assert.match(primary.stdout, /primary-received-secondary/); assert.deepEqual(await primary.done, { code: 0, signal: null });
  assert.throws(() => process.kill(first.runtime.agent.pid, 0), { code: 'ESRCH' });
  const reopened = launch('1'); await until(() => reopened.exited);
  const next = ready(reopened); assert.equal(next?.result, 'g0-runtime-ready'); assert.deepEqual(await reopened.done, { code: 0, signal: null });
  assert.notEqual(next.runtime.agent.pid, first.runtime.agent.pid);
  assert.throws(() => process.kill(next.runtime.agent.pid, 0), { code: 'ESRCH' });
  const crash = launch('g4-agent-crash'); await until(() => crash.exited);
  const restarted = ready(crash); assert.equal(restarted?.result, 'g4-agent-restarted'); assert.deepEqual(await crash.done, { code: 0, signal: null });
  const originalAgentPid = JSON.parse(crash.stdout.split('\n').find(line => line.startsWith('SFT_AGENT_CRASH ')).slice('SFT_AGENT_CRASH '.length)).originalAgentPid;
  assert.notEqual(restarted.runtime.agent.pid, originalAgentPid); assert.equal(restarted.runtime.agent.restartCount, 1);
  assert.equal(restarted.runtime.session.downloadRecoveryCode, null);
  assert.throws(() => process.kill(originalAgentPid, 0), { code: 'ESRCH' });
  assert.throws(() => process.kill(restarted.runtime.agent.pid, 0), { code: 'ESRCH' });
  process.stdout.write(`DESKTOP_INSTANCE_EVIDENCE ${JSON.stringify({ primaryPid: primary.child.pid,
    originalAgentPid: first.runtime.agent.pid, secondaryPid: secondary.child.pid, secondaryRefused: true,
    originalAgentExitConfirmed: true, reopenedPid: reopened.child.pid, reopenedAgentPid: next.runtime.agent.pid,
    reopenedAgentExitConfirmed: true, crashedAgentPid: originalAgentPid, restartedAgentPid: restarted.runtime.agent.pid,
    crashedAgentExitConfirmed: true, restartedAgentExitConfirmed: true, result: 'passed' })}\n`);
} catch (error) {
  for (const child of children) process.stderr.write(JSON.stringify({ pid: child.child.pid, exited: child.exited, stdout: child.stdout, stderr: child.stderr }) + '\n');
  throw error;
} finally {
  for (const item of children) if (!item.exited) item.child.kill('SIGTERM');
  if (children.some(item => !item.exited)) {
    let timer;
    try { await Promise.race([Promise.allSettled(children.map(item => item.done)), new Promise(resolve => { timer = setTimeout(resolve, 11000); })]); }
    finally { clearTimeout(timer); }
  }
  for (const item of children) if (!item.exited) item.child.kill('SIGKILL');
  await Promise.allSettled(children.map(item => item.done)); await fs.rm(directory, { recursive: true, force: true });
}
