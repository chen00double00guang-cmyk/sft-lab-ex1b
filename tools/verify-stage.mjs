import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import { basename, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { prepareTestRuntime } from './test-runtime.mjs';

// Run from a frozen source tree. Logs and the complete source manifest remain
// private; the reviewable evidence contains their hashes and actual exit status.
const root = fileURLToPath(new URL('..', import.meta.url));
const stage = process.argv[2] ?? 'e01c3';
const evidenceName = process.argv[3] ?? 'G4-E01C3-网络续传回归.json';
if (!/^[a-z0-9-]{1,32}$/.test(stage) || evidenceName !== basename(evidenceName) || !evidenceName.endsWith('.json')) {
  throw new Error('Usage: node tools/verify-stage.mjs <stage> <evidence.json>');
}
const sha = value => createHash('sha256').update(value).digest('hex');
const startedAt = new Date().toISOString(), prefix = `.runtime/${stage}-${startedAt.replaceAll(':', '-')}`;
const checks = [];
async function snapshot() {
  const names = [];
  async function walk(directory) {
    for (const item of await fs.readdir(join(root, directory), { withFileTypes: true })) {
      const path = `${directory}/${item.name}`;
      if (item.isDirectory()) await walk(path);
      else if (item.isFile() && !path.endsWith('.md')) names.push(path);
      else if (!item.isFile()) throw new Error('Unexpected source entry');
    }
  }
  for (const path of ['apps', 'packages', 'tests', 'tools', 'deploy']) await walk(path);
  names.push('package.json', 'package-lock.json', 'tsconfig.json', 'vite.config.ts', 'eslint.config.mjs', '.npmrc', '.gitignore', '.dockerignore');
  names.sort();
  const files = [];
  for (const path of names) { const content = await fs.readFile(join(root, path)); files.push({ path, bytes: content.length, sha256: sha(content) }); }
  return { files, fileCount: files.length, sha256: sha(JSON.stringify(files)) };
}
async function run(name, command, args) {
  const logPath = `${prefix}-${name}.log`, started = performance.now(), began = new Date().toISOString();
  const handle = await fs.open(join(root, logPath), 'wx', 0o600);
  let result;
  try {
    result = await new Promise(resolve => {
      const child = spawn(command, args, { cwd: root, stdio: ['ignore', handle.fd, handle.fd] });
      child.once('error', error => resolve({ code: null, signal: null, errorCode: error.code ?? 'SPAWN_FAILED' }));
      child.once('exit', (code, signal) => resolve({ code, signal }));
    });
    await handle.sync();
  } finally { await handle.close(); }
  const content = await fs.readFile(join(root, logPath));
  checks.push({ name, command: [command, ...args], startedAt: began, finishedAt: new Date().toISOString(),
    durationMs: Math.round(performance.now() - started), result, logPath, logSha256: sha(content) });
  process.stdout.write(`${name}: ${result.code === 0 ? 'PASS' : 'FAIL'} (${checks.at(-1).durationMs} ms)\n`);
  return { ok: result.code === 0, output: content.toString('utf8') };
}

await prepareTestRuntime(root);
await fs.mkdir(join(root, 'docs/验收证据'), { recursive: true });
const before = await snapshot();
await fs.writeFile(join(root, `${prefix}-source.json`), `${JSON.stringify(before, null, 2)}\n`, { flag: 'wx', mode: 0o600 });
const guiPath = stage === 'e02' ? 'docs/验收证据/G4-E02-原生图形并行.json' : 'docs/验收证据/G4-E01D4-原生图形续传.json';
const keyGuiPath = 'docs/验收证据/G4-E03D-原生公钥业务.json';
const bandwidthPath = 'docs/验收证据/G4-E04-用户聚合带宽.json';
let passed = true, testOutput = '', instanceOutput = '', entrypointOutput = '', keyAgentOutput = '', keyEntrypointOutput = '', guiContent = null, keyGuiContent = null, bandwidthContent = null, bandwidthRaw = null, bandwidthEntrypointOutput = '', adminEntrypointOutput = '', maintenanceEntrypointOutput = '', securityEntrypointOutput = '', aclEntrypointOutput = '', retirementEntrypointOutput = '', cleanupEntrypointOutput = '', walEntrypointOutput = '', runtimeLogEntrypointOutput = '', auditEntrypointOutput = '', backupEntrypointOutput = '';
try {
  if (['e01d4', 'e02'].includes(stage)) guiContent = await fs.readFile(join(root, guiPath));
  if (['e03d', 'e04', 'g5a2', 'g5b3b', 'g5b3c', 'g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) keyGuiContent = await fs.readFile(join(root, keyGuiPath));
  if (['e04', 'g5a2', 'g5b3b', 'g5b3c', 'g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) { bandwidthContent = await fs.readFile(join(root, bandwidthPath)); bandwidthRaw = await fs.readFile(join(root, JSON.parse(bandwidthContent).input.path)); }
  for (const name of ['typecheck', 'lint', 'build']) {
    if (!(await run(name, 'npm', ['run', name])).ok) { passed = false; break; }
  }
  if (passed) {
    const files = (await fs.readdir(join(root, 'tests'))).filter(path => /\.test\.(ts|mjs)$/.test(path)).sort().map(path => `tests/${path}`);
    const tests = await run('tests', process.execPath, ['--import', 'tsx', '--test', '--test-reporter=tap', ...files]);
    passed = tests.ok; testOutput = tests.output;
  }
  if (passed) passed = (await run('preflight', 'npm', ['run', 'server:preflight'])).ok;
  if (passed) passed = (await run('desktop', 'npm', ['run', 'test:desktop'])).ok;
  if (passed && ['e01d3', 'e01d4', 'e02', 'e03a', 'e03b', 'e03c1', 'e03c2a', 'e03c2b', 'e03d', 'e04', 'g5a2', 'g5b3b', 'g5b3c', 'g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
    const instance = await run('desktop-instance-agent', process.execPath, ['tools/verify-desktop-instance.mjs']);
    passed = instance.ok; instanceOutput = instance.output;
  }
  if (passed && ['e01d4', 'e02', 'e03a', 'e03b', 'e03c1', 'e03c2a', 'e03c2b', 'e03d', 'e04', 'g5a2', 'g5b3b', 'g5b3c', 'g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
    passed = (await run('platform', 'npm', ['run', 'test:platform'])).ok;
    if (passed) {
      const entrypoint = await run('production-entrypoints', process.execPath, ['--import', 'tsx', 'tools/verify-resume-entrypoints.ts']);
      passed = entrypoint.ok; entrypointOutput = entrypoint.output;
    }
  }
  if (passed && ['e03c2b', 'e03d', 'e04', 'g5a2', 'g5b3b', 'g5b3c', 'g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
    const keyAgent = await run('key-utility-agent', process.execPath, ['--import', 'tsx', 'tools/verify-key-agent.ts']);
    passed = keyAgent.ok; keyAgentOutput = keyAgent.output;
  }
  if (passed && ['e03d', 'e04', 'g5a2', 'g5b3b', 'g5b3c', 'g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
    const entrypoint = await run('key-production-entrypoint', process.execPath, ['--import', 'tsx', 'tools/verify-key-agent.ts', '--production-server']);
    passed = entrypoint.ok; keyEntrypointOutput = entrypoint.output;
  }
  if (passed && ['e04', 'g5a2', 'g5b3b', 'g5b3c', 'g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
    const entrypoint = await run('bandwidth-production-entrypoint', process.execPath, ['--import', 'tsx', 'tools/verify-bandwidth-entrypoint.ts']);
    passed = entrypoint.ok; bandwidthEntrypointOutput = entrypoint.output;
  }
  if (passed && ['g5a2', 'g5b3b', 'g5b3c', 'g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
    const entrypoint = await run('admin-production-entrypoint', process.execPath, ['--import', 'tsx', 'tools/verify-admin-entrypoint.ts']);
    passed = entrypoint.ok; adminEntrypointOutput = entrypoint.output;
  }
  if (passed && ['g5b3b', 'g5b3c', 'g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
    const ordinary = await run('maintenance-production-entrypoint', process.execPath, ['--import', 'tsx', 'tools/verify-maintenance-entrypoint.ts']);
    passed = ordinary.ok; maintenanceEntrypointOutput = ordinary.output;
    if (passed) {
      const security = await run('security-production-entrypoint', process.execPath, ['--import', 'tsx', 'tools/verify-security-entrypoint.ts']);
      passed = security.ok; securityEntrypointOutput = security.output;
    }
  }
  if (passed && ['g5b3c', 'g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
    const acl = await run('acl-production-entrypoint', process.execPath, ['--import', 'tsx', 'tools/verify-acl-entrypoint.ts']);
    passed = acl.ok; aclEntrypointOutput = acl.output;
  }
  if (passed && ['g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
    const retirement = await run('retirement-production-entrypoint', process.execPath, ['--import', 'tsx', 'tools/verify-file-retirement-entrypoint.ts']);
    passed = retirement.ok; retirementEntrypointOutput = retirement.output;
  }
  if (passed && ['g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
    const cleanup = await run('cleanup-production-entrypoint', process.execPath, ['--import', 'tsx', 'tools/verify-cleanup-entrypoint.ts']);
    passed = cleanup.ok; cleanupEntrypointOutput = cleanup.output;
  }
  if (passed && ['g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
    const wal = await run('wal-production-entrypoint', process.execPath, ['--import', 'tsx', 'tools/verify-wal-entrypoint.ts']);
    passed = wal.ok; walEntrypointOutput = wal.output;
  }
  if (passed && ['g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
    const logging = await run('runtime-log-production-entrypoint', process.execPath, ['--import', 'tsx', 'tools/verify-runtime-log-entrypoint.ts']);
    passed = logging.ok; runtimeLogEntrypointOutput = logging.output;
  }
  if (passed && ['g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
    const audit = await run('audit-production-entrypoint', process.execPath, ['--import', 'tsx', 'tools/verify-audit-entrypoint.ts']);
    passed = audit.ok; auditEntrypointOutput = audit.output;
  }
  if (passed && stage === 'g5c4') {
    const backup = await run('backup-production-entrypoint', process.execPath, ['--import', 'tsx', 'tools/verify-backup-entrypoint.ts']);
    passed = backup.ok; backupEntrypointOutput = backup.output;
  }
} catch (error) {
  passed = false; process.stderr.write(`${error.code ?? 'VERIFICATION_FAILED'}\n`);
}
const counts = {};
for (const match of testOutput.matchAll(/^# (tests|suites|pass|fail|cancelled|skipped|todo|duration_ms) ([\d.]+)/gm)) counts[match[1]] = Number(match[2]);
if (!counts.tests || counts.fail !== 0 || counts.cancelled !== 0 || counts.skipped !== 0 || counts.todo !== 0) passed = false;
const after = await snapshot(), sourceDigestUnchangedDuringRun = before.sha256 === after.sha256;
if (!sourceDigestUnchangedDuringRun) passed = false;
const networkEvidence = [...testOutput.matchAll(/^# NETWORK_RESUME_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const clientUploadEvidence = [...testOutput.matchAll(/^# CLIENT_UPLOAD_RESUME_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const clientDownloadEvidence = [...testOutput.matchAll(/^# CLIENT_DOWNLOAD_RESUME_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const desktopUploadEvidence = [...testOutput.matchAll(/^# DESKTOP_UPLOAD_INDEX_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const desktopDownloadEvidence = [...testOutput.matchAll(/^# DESKTOP_DOWNLOAD_INDEX_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const desktopProcessEvidence = [...testOutput.matchAll(/^# DESKTOP_PROCESS_RESUME_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const desktopInstanceEvidence = [...instanceOutput.matchAll(/^DESKTOP_INSTANCE_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const productionEntrypointEvidence = [...entrypointOutput.matchAll(/^RESUME_ENTRYPOINT_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const desktopParallelEvidence = [...testOutput.matchAll(/^# DESKTOP_PARALLEL_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const keyAuthEvidence = [...testOutput.matchAll(/^# KEY_AUTH_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const keySignerEvidence = [...testOutput.matchAll(/^# KEY_SIGNER_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const desktopKeyEvidence = [...testOutput.matchAll(/^# DESKTOP_KEY_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const keyAgentEvidence = [...keyAgentOutput.matchAll(/^KEY_AGENT_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const keyEntrypointEvidence = [...keyEntrypointOutput.matchAll(/^KEY_AGENT_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
let desktopGuiEvidence = null, desktopParallelGuiEvidence = null, desktopKeyGuiEvidence = null;
if (stage === 'e01d4') {
  try {
    const gui = JSON.parse(guiContent), afterGui = await fs.readFile(join(root, 'docs/验收证据/G4-E01D4-原生图形续传.json'));
    desktopGuiEvidence = { path: 'docs/验收证据/G4-E01D4-原生图形续传.json', sha256: sha(guiContent),
      digestUnchangedDuringRun: sha(guiContent) === sha(afterGui), transfers: gui.transfers };
    if (gui.status !== 'passed' || !desktopGuiEvidence.digestUnchangedDuringRun || gui.transfers.length !== 2
      || gui.transfers.some(value => value.state !== 'COMPLETED' || value.finalStartOffset <= 0
        || value.finalEpochDataBytes !== value.totalBytes - value.finalStartOffset)
      || gui.safety.length !== 4 || gui.safety.some(value => value.newDataBytes !== 0)
      || gui.activeAgentCrash.activeSnapshot.state !== 'TRANSFERRING' || !gui.activeAgentCrash.oldExitConfirmed
      || gui.idleAgentCrash.activeCrashAcceptance !== false || gui.changedSourceCancellation.newDataBytes !== 0
      || gui.changedSourceCancellation.finalState !== 'CANCELLED' || gui.applications.some(value => !value.exited || value.exitCode !== 0)
      || desktopInstanceEvidence.length !== 1 || desktopInstanceEvidence[0]?.result !== 'passed'
      || productionEntrypointEvidence.length !== 1 || productionEntrypointEvidence[0]?.status !== 'passed'
      || productionEntrypointEvidence[0]?.p0NegotiatedResume !== false || productionEntrypointEvidence[0]?.p1NegotiatedResume !== true
      || productionEntrypointEvidence[0]?.desktopSmoke.resumeNegotiated !== true) passed = false;
  } catch { passed = false; }
}
if (stage === 'e02') {
  try {
    const gui = JSON.parse(guiContent), afterGui = await fs.readFile(join(root, guiPath));
    desktopParallelGuiEvidence = { path: guiPath, sha256: sha(guiContent), digestUnchangedDuringRun: sha(guiContent) === sha(afterGui),
      userId: gui.userId, connectionId: gui.connectionId, simultaneous: gui.simultaneous, cancellation: gui.cancellation, completed: gui.completed };
    if (gui.status !== 'passed' || !desktopParallelGuiEvidence.digestUnchangedDuringRun || gui.simultaneous.tasks.length !== 4
      || gui.simultaneous.tasks.filter(value => value.direction === 'upload').length !== 2
      || gui.simultaneous.tasks.some(value => value.state !== 'TRANSFERRING' || value.durableBytes <= 0 || value.durableBytes >= value.totalBytes)
      || gui.cancellation.state !== 'CANCELLED' || gui.cancellation.peers.length !== 3
      || gui.cancellation.peers.some(value => value.state !== 'TRANSFERRING') || gui.completed.length !== 3
      || gui.completed.some(value => value.state !== 'COMPLETED' || value.dataBytes !== value.totalBytes
        || !/^[a-f0-9]{64}$/.test(value.independentSha256)) || gui.applications.some(value => !value.exited || value.exitCode !== 0)
      || desktopParallelEvidence.length !== 2 || new Set(desktopParallelEvidence.map(value => value.cancelled.direction)).size !== 2
      || desktopParallelEvidence.some(value => value.simultaneous.tasks.length !== 4 || value.simultaneous.tasks.some(task => task.durableBytes <= 0)
        || value.completed.length !== 3 || value.completed.some(task => task.state !== 'COMPLETED' || task.dataBytes !== task.totalBytes))
      || desktopInstanceEvidence.length !== 1 || desktopInstanceEvidence[0]?.result !== 'passed'
      || productionEntrypointEvidence.length !== 1 || productionEntrypointEvidence[0]?.status !== 'passed'
      || productionEntrypointEvidence[0]?.p0NegotiatedResume !== false || productionEntrypointEvidence[0]?.p1NegotiatedResume !== true
      || productionEntrypointEvidence[0]?.desktopSmoke.resumeNegotiated !== true) passed = false;
  } catch { passed = false; }
}
if (stage === 'e01c3' && networkEvidence.length !== 6) passed = false;
if (stage === 'e01d1' && clientUploadEvidence.length !== 5) passed = false;
if (stage === 'e01d2' && (clientDownloadEvidence.length !== 7 || clientDownloadEvidence.some(value =>
  value.startOffset !== Math.min(value.localDurableOffset, value.remoteDurableOffset)
  || value.resumedDataBytes !== value.totalBytes - value.startOffset || value.state !== 'COMPLETED'))) passed = false;
if (stage === 'e01d3') {
  const boundaries = ['upload-stage', 'upload-bound', 'upload-data', 'download-stage', 'download-bound', 'download-checkpoint'];
  if (desktopUploadEvidence.length !== 1 || desktopDownloadEvidence.length !== 1 || desktopProcessEvidence.length !== 6
    || boundaries.some(boundary => desktopProcessEvidence.filter(value => value.boundary === boundary).length !== 1)
    || [...desktopUploadEvidence, ...desktopDownloadEvidence, ...desktopProcessEvidence].some(value => value.state !== 'COMPLETED'
      || value.resumedDataBytes !== value.totalBytes - value.durableOffset || !/^[a-f0-9]{64}$/.test(value.independentSha256))
    || desktopProcessEvidence.some(value => !value.originalExitConfirmed || value.signal !== 'SIGKILL' || value.originalPid === value.recoveredPid)
    || desktopProcessEvidence.find(value => value.boundary === 'upload-data')?.durableOffset <= 0
    || desktopInstanceEvidence.length !== 1 || desktopInstanceEvidence[0]?.result !== 'passed') passed = false;
}
if (['e03b', 'e03c1', 'e03c2a', 'e03c2b', 'e03d', 'e04', 'g5a2', 'g5b3b', 'g5b3c', 'g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
  const scenarios = ['key-login-upload', 'cross-connection-refused', 'key-revocation-isolation', 'active-revocation-password',
    'active-revocation-other-key', 'publication-before-commit', 'publication-after-commit', 'publication-audit-failure',
    'resume-preparation-revoked', 'real-auth-deadline-expiry'];
  const find = scenario => keyAuthEvidence.find(value => value.scenario === scenario);
  if (keyAuthEvidence.length !== scenarios.length || scenarios.some(scenario => keyAuthEvidence.filter(value => value.scenario === scenario).length !== 1)
    || find('key-login-upload')?.state !== 'COMPLETED' || !/^[a-f0-9]{64}$/.test(find('key-login-upload')?.independentSha256)
    || find('cross-connection-refused')?.targetAuthenticated !== false || find('cross-connection-refused')?.sourceAuthenticated !== true
    || find('key-revocation-isolation')?.oldSessionClosed !== true || find('key-revocation-isolation')?.oldChallengeClosed !== true
    || find('key-revocation-isolation')?.otherSessionAuthenticated !== true || find('key-revocation-isolation')?.revokedLoginRefused !== true
    || ['active-revocation-password', 'active-revocation-other-key'].some(scenario => {
      const value = find(scenario);
      return !value || value.simultaneous.length !== 4 || value.simultaneous.filter(task => task.direction === 'upload').length !== 2
        || value.simultaneous.some(task => task.state !== 'TRANSFERRING' || BigInt(task.durableOffset) <= 0n)
        || value.cancelled.length !== 2 || value.cancelled.some(task => task.state !== 'CANCELLED' || task.code !== 'CREDENTIAL_REVOKED')
        || value.completed.length !== 2 || value.completed.some(task => task.state !== 'COMPLETED' || !/^[a-f0-9]{64}$/.test(task.independentSha256))
        || value.victimLocalPublished !== false || value.activeSlotsAfterRevocation !== 2 || value.activeSlotsFinally !== 0;
    })
    || ['publication-before-commit', 'publication-after-commit', 'publication-audit-failure'].some(scenario => {
      const value = find(scenario);
      return !value || value.state !== (scenario === 'publication-after-commit' ? 'COMPLETED' : 'CANCELLED')
        || value.revocationWaitedForLocalPublication !== true || value.activeSlotsFinally !== 0
        || value.keyPersistedRevoked !== (scenario !== 'publication-audit-failure') || value.maintenance !== (scenario === 'publication-audit-failure');
    }) || find('resume-preparation-revoked')?.state !== 'CANCELLED' || find('resume-preparation-revoked')?.code !== 'CREDENTIAL_REVOKED'
    || find('resume-preparation-revoked')?.revocationWaitedForPreparation !== true || find('resume-preparation-revoked')?.resetIntentFinally !== null
    || find('resume-preparation-revoked')?.resumedDataBytes !== 0 || find('resume-preparation-revoked')?.activeSlotsFinally !== 0
    || find('real-auth-deadline-expiry')?.elapsedMs < 29000 || find('real-auth-deadline-expiry')?.elapsedMs >= 38000
    || find('real-auth-deadline-expiry')?.expiryUnchanged !== true || find('real-auth-deadline-expiry')?.connectionClosed !== true
    || find('real-auth-deadline-expiry')?.authenticated !== false
    || desktopInstanceEvidence.length !== 1 || desktopInstanceEvidence[0]?.result !== 'passed'
    || productionEntrypointEvidence.length !== 1 || productionEntrypointEvidence[0]?.status !== 'passed') passed = false;
}
if (['e03c1', 'e03c2a', 'e03c2b', 'e03d', 'e04', 'g5a2', 'g5b3b', 'g5b3c', 'g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
  const scenarios = ['real-worker-signature', 'real-unlock-event-loop', 'late-unlock-generation', 'real-worker-tls-bidirectional'];
  const find = scenario => keySignerEvidence.find(value => value.scenario === scenario);
  const signature = find('real-worker-signature'), timers = find('real-unlock-event-loop'), late = find('late-unlock-generation'), tls = find('real-worker-tls-bidirectional');
  if (keySignerEvidence.length !== scenarios.length || scenarios.some(scenario => keySignerEvidence.filter(value => value.scenario === scenario).length !== 1)
    || signature?.publicOnlyReplies !== true || signature?.signatureBytes !== 64 || signature?.signatureVerified !== true
    || signature?.callerPasswordCleared !== true || signature?.staleCallbackRefusedAfterSameKeyReload !== true || signature?.workersFinally !== 0
    || timers?.timerTicks < 2 || timers?.maximumTimerDelayMs >= timers?.elapsedMs || timers?.intervalMs !== 5
    || late?.lateRepliesObserved !== 1 || late?.lateResultActivated !== false || late?.slotHeldUntilExit !== true || late?.rejectionAfterExit !== true || late?.workersFinally !== 0
    || !tls || [tls.upload, tls.download].some(task => task.state !== 'COMPLETED' || task.bytes !== 262267 || !/^[a-f0-9]{64}$/.test(task.independentSha256))
    || tls.upload.independentSha256 !== tls.download.independentSha256 || tls.download.receiptAcknowledged !== true
    || tls.staleCallbackRefused !== true || tls.sameKeyFreshUnlockLoggedIn !== true || tls.workersFinally !== 0) passed = false;
}
if (['e03c2a', 'e03c2b', 'e03d', 'e04', 'g5a2', 'g5b3b', 'g5b3c', 'g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
  const scenarios = ['controller-tls-login-logout', 'late-controller-unlock', 'late-controller-other-user', 'logout-during-signature', 'controller-reconnect'];
  const find = scenario => desktopKeyEvidence.find(value => value.scenario === scenario);
  const login = find('controller-tls-login-logout'), late = find('late-controller-unlock'), other = find('late-controller-other-user'),
    logout = find('logout-during-signature'), reconnect = find('controller-reconnect');
  if (desktopKeyEvidence.length !== scenarios.length || scenarios.some(scenario => desktopKeyEvidence.filter(value => value.scenario === scenario).length !== 1)
    || desktopKeyEvidence.some(value => value.workersFinally !== 0)
    || login?.sameConnectionAuthenticated !== true || login?.callerPasswordCleared !== true || login?.snapshotsExcludeSecretsAndPaths !== true || login?.logoutDisconnected !== true
    || late?.oldGrantRefusedAfterReconnect !== true || late?.lateUnlockRefused !== true || late?.freshSameKeyIdentityPreserved !== true || late?.freshLoginAuthenticated !== true
    || other?.oldUserId === other?.newUserId || other?.lateOldIdentityRefused !== true || other?.newIdentityPreserved !== true || other?.newIdentityAuthenticated !== true
    || logout?.tlsClosedBeforeLateResult !== true || logout?.lateSignatureCleared !== true || logout?.proofRequests !== 0 || logout?.authenticatedFinally !== 0
    || reconnect?.oldConnectionId === reconnect?.newConnectionId || reconnect?.oldGrantRefused !== true
    || reconnect?.requiredExplicitFreshUnlockAndLogin !== true || reconnect?.autoAuthenticated !== false || reconnect?.freshLoginAuthenticated !== true) passed = false;
}
if (['e03c2b', 'e03d', 'e04', 'g5a2', 'g5b3b', 'g5b3c', 'g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
  const value = keyAgentEvidence[0];
  if (keyAgentEvidence.length !== 1 || value?.status !== 'passed' || value?.sameConnectionAuthenticated !== true
    || value?.callerBytesClearedBeforeReply !== true || value?.publicStatusesExcludeSecretsAndPaths !== true
    || value?.logoutLockedAndDisconnected !== true || value?.crashSignal !== 'SIGKILL' || value?.oldProcessExitConfirmed !== true
    || value?.restartedLockedAndDisconnected !== true || value?.missingKeyLoginCode !== 'KEY_LOCKED' || value?.automaticAuthentication !== false
    || value?.normalExitCode !== 0 || value?.restartedExitCode !== 0 || value?.allAgentExitsConfirmed !== true
    || value?.serverAuthenticatedFinally !== 0 || value?.desktopExit?.code !== 0 || value?.desktopExit?.signal !== null
    || value?.statusMessagesChecked < 20 || !value?.agentNodeVersion || value?.agentNodeVersion !== value?.nodeVersion
    || new Set([value?.normalAgentPid, value?.crashedAgentPid, value?.restartedAgentPid]).size !== 3) passed = false;
}
if (['e03d', 'e04', 'g5a2', 'g5b3b', 'g5b3c', 'g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
  try {
    const gui = JSON.parse(keyGuiContent), afterGui = await fs.readFile(join(root, keyGuiPath));
    desktopKeyGuiEvidence = { path: keyGuiPath, sha256: sha(keyGuiContent), digestUnchangedDuringRun: sha(keyGuiContent) === sha(afterGui),
      application: gui.application, userId: gui.userId, keyId: gui.keyId, negativeSelections: gui.negativeSelections,
      nativeReload: gui.nativeReload, transfers: gui.transfers, logout: gui.logout, agentCrash: gui.agentCrash, revocation: gui.revocation, limitations: gui.limitations };
    if (gui.status !== 'passed' || !desktopKeyGuiEvidence.digestUnchangedDuringRun || !gui.application.exited || gui.application.exitCode !== 0 || gui.application.signal !== null
      || gui.negativeSelections.length !== 3 || gui.negativeSelections.some(value => value.authRequests !== 0 || value.dataBytes !== 0)
      || ['unsafe-key', 'wrong-passphrase', 'wrong-fingerprint'].some(name => !gui.negativeSelections.some(value => value.name === name))
      || gui.nativeReload.sameConnection !== true || gui.nativeReload.noNewAuthentication !== true || gui.nativeReload.completedTasksPreserved !== true
      || gui.transfers.length !== 2 || new Set(gui.transfers.map(value => value.direction)).size !== 2
      || gui.transfers.some(value => value.state !== 'COMPLETED' || value.totalBytes !== 2097275 || value.dataBytes !== value.totalBytes
        || value.persistedCredentialKeyId !== gui.keyId || value.independentSha256 !== gui.transfers[0].independentSha256)
      || !/^[a-f0-9]{64}$/.test(gui.transfers[0].independentSha256) || gui.transfers.find(value => value.direction === 'download')?.receiptAcknowledged !== true
      || gui.logout.disconnected !== true || gui.logout.authenticatedFinally !== 0
      || gui.agentCrash.signal !== 'SIGKILL' || gui.agentCrash.oldExitConfirmed !== true || gui.agentCrash.oldPid === gui.agentCrash.newPid
      || gui.agentCrash.authenticatedAfter !== 0 || gui.agentCrash.reconnectedWithoutCredentialReplay !== true
      || gui.agentCrash.freshNativeSelectionAndUnlockRequired !== true || gui.agentCrash.freshLoginAuthenticated !== true
      || gui.revocation.persistedStatus !== 'REVOKED' || gui.revocation.oldSessionInvalidated !== true || gui.revocation.freshLoginCode !== 'AUTH_FAILED'
      || gui.revocation.passwordFallbackRequests !== 0 || gui.revocation.newDataBytes !== 0
      || Object.entries(gui.nativeObservations).some(([key, value]) => key !== 'tool' && value !== true)) passed = false;
    const value = keyEntrypointEvidence[0];
    if (keyEntrypointEvidence.length !== 1 || value?.status !== 'passed' || value?.productionServer !== true
      || value?.defaultAgentKeyCapability !== true || value?.keyCapabilityArguments !== false || value?.capabilityEnvironmentSwitch !== false
      || value?.sameConnectionAuthenticated !== true || value?.publicStatusesExcludeSecretsAndPaths !== true || value?.callerBytesClearedBeforeReply !== true
      || value?.logoutLockedAndDisconnected !== true || value?.crashSignal !== 'SIGKILL' || value?.oldProcessExitConfirmed !== true
      || value?.restartedLockedAndDisconnected !== true || value?.missingKeyLoginCode !== 'KEY_LOCKED' || value?.automaticAuthentication !== false
      || value?.allAgentExitsConfirmed !== true || value?.serverExitConfirmed !== true || value?.authenticatedConnections !== 2
      || value?.authenticatedConnectionsClosedBeforeStop !== true || value?.serverAuthenticatedFinally !== 0
      || value?.serverExit?.code !== 0 || value?.serverExit?.signal !== null || value?.desktopExit?.code !== 0 || value?.desktopExit?.signal !== null) passed = false;
  } catch { passed = false; }
}
const bandwidthEvidence = [...testOutput.matchAll(/^# BANDWIDTH_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const bandwidthEntrypointEvidence = [...bandwidthEntrypointOutput.matchAll(/^BANDWIDTH_ENTRYPOINT_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
let bandwidthMeasurementEvidence = null;
if (['e04', 'g5a2', 'g5b3b', 'g5b3c', 'g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
  try {
    const value = JSON.parse(bandwidthContent), raw = JSON.parse(bandwidthRaw);
    const unchanged = sha(bandwidthContent) === sha(await fs.readFile(join(root, bandwidthPath)))
      && sha(bandwidthRaw) === sha(await fs.readFile(join(root, value.input.path)));
    bandwidthMeasurementEvidence = { path: bandwidthPath, sha256: sha(bandwidthContent), rawSha256: sha(bandwidthRaw), digestUnchangedDuringRun: unchanged, ...value };
    const scenarios = ['minimum-rate-resume', 'bidirectional-two-connections', 'online-adjustment-cancel', 'audit-failure-fence'];
    if (!unchanged || sha(bandwidthRaw) !== value.input.sha256 || value.status !== 'passed'
      || value.stableWindow.durationSeconds < 30 || value.stableWindow.samples < 30 || value.stableWindow.allEightActive !== true
      || raw.samples.length !== value.stableWindow.samples || raw.samples.some(sample => sample.active !== 8 || sample.scheduler.timers > 1)
      || value.measurements.length !== 4 || JSON.stringify(raw.measurements) !== JSON.stringify(value.measurements)
      || new Set(value.measurements.map(item => item.userId)).size !== 2
      || value.measurements.some(item => !['upload','download'].includes(item.direction) || ![1048576,4194304].includes(item.rate)
        || item.measuredBytes <= 0 || item.measuredBytes > item.upperBound || item.upperBound !== item.rate * item.durationSeconds + item.capacity + item.initialAllowance
        || item.withinBound !== true || item.taskShareRatio >= 2
        || item.tasks.length !== 2 || new Set(item.tasks.map(task => task.connectionId)).size !== 2 || item.tasks.some(task => task.measuredBytes <= 0))
      || value.completed.length !== 8 || new Set(value.completed.map(item => item.connectionId)).size !== 4
      || value.completed.some(item => item.state !== 'COMPLETED' || item.dataBytes !== item.totalBytes || item.independentSha256 !== value.source.independentSha256
        || item.direction === 'download' && item.receiptAcknowledged !== true)
      || value.finally.activeTasks !== 0 || value.finally.authenticated !== 0 || value.finally.serverStopped !== true || value.finally.workersClosed !== true
      || bandwidthEvidence.length !== scenarios.length || scenarios.some(scenario => bandwidthEvidence.filter(item => item.scenario === scenario).length !== 1)
      || bandwidthEvidence.find(item => item.scenario === 'minimum-rate-resume')?.reconfigurationBurst !== false
      || bandwidthEvidence.find(item => item.scenario === 'bidirectional-two-connections')?.receiptsAcknowledged !== true
      || bandwidthEvidence.find(item => item.scenario === 'online-adjustment-cancel')?.activeFinally !== 0
      || bandwidthEvidence.find(item => item.scenario === 'audit-failure-fence')?.newCreditAfterSettling !== 0) passed = false;
    const entrypoint = bandwidthEntrypointEvidence[0];
    if (bandwidthEntrypointEvidence.length !== 1 || entrypoint?.status !== 'passed' || entrypoint?.serverExitConfirmed !== true
      || entrypoint?.serverExit.code !== 0 || entrypoint?.serverExit.signal !== null || entrypoint?.persistedRatesChecked !== true
      || entrypoint?.measurements.length !== 2 || entrypoint?.measurements.some(item => item.rate !== 65536 || item.bytes > item.upperBound || item.withinBound !== true)
      || entrypoint?.completed.length !== 4 || entrypoint?.completed.some(item => item.bytes !== item.totalBytes || item.state !== 'COMPLETED'
        || item.independentSha256 !== entrypoint.independentSha256 || item.direction === 'download' && item.receiptAcknowledged !== true)) passed = false;
  } catch { passed = false; }
}
const adminHealthEvidence = [...testOutput.matchAll(/^# ADMIN_HEALTH_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const adminEntrypointEvidence = [...adminEntrypointOutput.matchAll(/^ADMIN_ENTRYPOINT_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
if (['g5a2', 'g5b3b', 'g5b3c', 'g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
  const live = adminHealthEvidence[0], value = adminEntrypointEvidence[0];
  if (adminHealthEvidence.length !== 1 || live?.healthy !== true || live?.tasks !== 4 || live?.directionsMeasured !== 2
    || live?.activeFinally !== 0 || live?.checkpoint.count < 1 || live?.recovery.status !== 'completed'
    || adminEntrypointEvidence.length !== 1 || value?.status !== 'passed' || value?.productionEntrypoint !== true || value?.actualCli !== true
    || value?.socketMode !== '0600' || value?.allProcessExitsConfirmed !== true || value?.health.healthy !== true
    || value?.active.tasks !== 4 || value?.active.connections !== 2 || value?.active.sample.healthy !== true
    || value?.normalStop.exitCode !== 0 || value?.normalStop.durationMs >= 20000 || value?.normalStop.goawayAcknowledgments !== 2 || value?.normalStop.socketRemoved !== true
    || value?.stalledDrain.controlledFaultInjection !== true || value?.stalledDrain.productionWatchdogUnchanged !== true
    || value?.stalledDrain.deadlineMs !== 20000 || value?.stalledDrain.durationMs < 19900 || value?.stalledDrain.durationMs >= 22000
    || value?.stalledDrain.exit.code !== 1 || value?.stalledDrain.exit.signal !== null || value?.stalledDrain.noFakeStopped !== true
    || value?.rejectedDrain.exitCode !== 1 || value?.rejectedDrain.durationMs >= 20000 || value?.rejectedDrain.noFakeStopped !== true
    || value?.recovery.databaseIntegrity !== 'ok' || value?.recovery.tasks.length !== 8
    || value?.recovery.tasks.some(task => task.state !== 'INTERRUPTED' || Number(task.durableOffset) <= 0 || Number(task.durableOffset) >= value.recovery.completedSeedBytes)
    || !/^[a-f0-9]{64}$/.test(value?.recovery.completedSeedSha256)) passed = false;
}
const maintenanceSecurityEvidence = [...testOutput.matchAll(/^# MAINTENANCE_SECURITY_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const securityReceiptEvidence = [...testOutput.matchAll(/^# SECURITY_RECEIPT_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const maintenanceEntrypointEvidence = [...maintenanceEntrypointOutput.matchAll(/^G5B2_PRODUCTION_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const securityEntrypointEvidence = [...securityEntrypointOutput.matchAll(/^G5B3B_PRODUCTION_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
if (['g5b3b', 'g5b3c', 'g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
  const live = maintenanceSecurityEvidence[0], receipt = securityReceiptEvidence[0];
  const ordinary = maintenanceEntrypointEvidence[0], security = securityEntrypointEvidence[0], value = security?.observed;
  if (maintenanceSecurityEvidence.length !== 1 || live?.scenario !== 'queued-disable-four-live-tasks'
    || live?.tasks !== 4 || live?.relatedDrainedBeforeReply !== true || live?.durableOffsets.length !== 4
    || live?.durableOffsets.some(offset => BigInt(offset) <= 0n) || live?.unrelatedTasksPreserved !== 2
    || live?.intentAndAppliedSynced !== true || live?.dataAfterSuccess !== 0
    || securityReceiptEvidence.length !== 1 || receipt?.realSigkill !== true || receipt?.deadOwnerReclaimed !== true
    || receipt?.durableIntents !== 1 || receipt?.requiresMaintenance !== true
    || maintenanceEntrypointEvidence.length !== 1 || ordinary?.status !== 'passed' || ordinary?.observed.realCliRuns !== 18
    || ordinary?.inspection.cleanCompletedTaskVisible !== true || ordinary?.inspection.availableFileVisible !== true
    || ordinary?.observed.createdUserAuthenticatedOverTls !== true || ordinary?.observed.auditFailureRolledBack !== true
    || ordinary?.schemaVersion !== 2 || ordinary?.observed.oldSessionDisconnected !== false || ordinary?.observed.oldSessionPreserved !== true
    || ordinary?.observed.auditGate !== true || ordinary?.observed.maintenance !== false || ordinary?.observed.laterWriteRefused !== true
    || ordinary?.observed.passwordAbsentFromPublicResultsAndServerLogs !== true || ordinary?.observed.processExitConfirmed !== true
    || securityEntrypointEvidence.length !== 1 || security?.status !== 'passed' || value?.cliRuns !== 14 || value?.builtServerRuns !== 3
    || value?.disableEnableResetAndKeyRevocation !== true || value?.passwordAndKeyAuthenticatedOverTls !== true
    || value?.oldPasswordAndRevokedKeyRejected !== true || value?.independentAppliedReceipts !== 4
    || value?.sequenceBeforeFault !== 8 || value?.sequenceAfterFault !== 9 || value?.auditFailureRollback !== true
    || value?.durableUnfinishedIntent !== 1 || value?.restartKeepsMaintenance !== true || value?.publicListenerNotOpened !== true
    || value?.readHealthAvailable !== true || value?.normalRestartWithCompleteReceipts !== true
    || value?.allProcessExitsConfirmed !== true || value?.socketRemoved !== true) passed = false;
}
const aclMaintenanceEvidence = [...testOutput.matchAll(/^# ACL_MAINTENANCE_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const aclEntrypointEvidence = [...aclEntrypointOutput.matchAll(/^G5B3C_PRODUCTION_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
if (['g5b3c', 'g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
  const scenarios = ['file-revocation-isolation', 'directory-revocation-isolation', 'late-begin',
    'publication-before-commit', 'publication-after-commit', 'publication-audit-failure', 'resume-preparation'];
  const find = scenario => aclMaintenanceEvidence.find(value => value.scenario === scenario);
  const file = find('file-revocation-isolation'), directory = find('directory-revocation-isolation');
  const production = aclEntrypointEvidence[0], value = production?.observed;
  if (aclMaintenanceEvidence.length !== scenarios.length || scenarios.some(scenario => aclMaintenanceEvidence.filter(value => value.scenario === scenario).length !== 1)
    || file?.affected !== 2 || file?.unaffectedSameUser !== 2 || file?.unaffectedOtherUser !== 2 || file?.synchronousQueuedFence !== true
    || file?.dataAfterSuccess !== 0 || file?.appliedReceiptSynced !== true || file?.originalSessionPreserved !== true
    || file?.durableOffsets.length !== 2 || file?.durableOffsets.some(offset => BigInt(offset) <= 0n)
    || directory?.affected !== 2 || directory?.unaffectedSameUser !== 2 || directory?.directions !== 2
    || directory?.dataAfterSuccess !== 0 || directory?.originalSessionPreserved !== true
    || find('late-begin')?.dataBytes !== 0 || find('late-begin')?.drainWaited !== true || find('late-begin')?.activeFinally !== 0
    || ['before-commit', 'after-commit', 'audit-failure'].some(boundary => {
      const value = find(`publication-${boundary}`); return value?.state !== (boundary === 'after-commit' ? 'COMPLETED' : 'FAILED')
        || value?.drainWaited !== true || value?.activeFinally !== 0 || value?.pendingIntents !== (boundary === 'audit-failure' ? 1 : 0)
        || value?.maintenance !== (boundary === 'audit-failure');
    }) || find('resume-preparation')?.drainWaited !== true || find('resume-preparation')?.resetIntentFinally !== null
    || find('resume-preparation')?.resumedDataBytes !== 0 || find('resume-preparation')?.activeFinally !== 0
    || aclEntrypointEvidence.length !== 1 || production?.status !== 'passed' || value?.cliRuns !== 12 || value?.builtServerRuns !== 3
    || value?.newlyCreatedDirectoryInPolicy !== true || value?.realTlsTasks !== 4 || value?.affectedDownloads !== 2 || value?.sameUserUploadsPreserved !== 2
    || value?.affectedDurableOffsets.length !== 2 || value?.affectedDurableOffsets.some(offset => BigInt(offset) <= 0n)
    || value?.dataAfterSuccess !== 0 || value?.originalSessionPreserved !== true || value?.completeReceiptSequence !== 4
    || value?.restartEnforcesFileDeny !== true || value?.auditFailureRollback !== true || value?.durableUnfinishedIntent !== 1
    || value?.restartKeepsMaintenance !== true || value?.publicListenerNotOpened !== true || value?.readHealthAvailable !== true
    || value?.allProcessExitsConfirmed !== true || value?.socketRemoved !== true) passed = false;
}
const fileRetirementPersistenceEvidence = [...testOutput.matchAll(/^# FILE_RETIREMENT_PERSISTENCE_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
if (['g5b4a', 'g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
  const value = fileRetirementPersistenceEvidence[0]?.observed;
  if (fileRetirementPersistenceEvidence.length !== 1 || value?.accounting.chargedBeforeDeletion !== '19'
    || value?.accounting.releasedAfterDeletion !== '19' || value?.accounting.duplicateReleasedBytes !== '0'
    || value?.accounting.requestedAuditRows !== 1 || value?.accounting.completedAuditRows !== 1 || value?.accounting.fileIdAudited !== true
    || value?.isolation.invalidatedDownloads !== 5 || value?.isolation.resetIntentsRemaining !== 0 || value?.isolation.preserved.length !== 4
    || value?.requestAuditRollback.fileAvailable !== true || value?.requestAuditRollback.resetAndTaskUnchanged !== true
    || value?.requestAuditRollback.deletionDebts !== 0 || value?.requestAuditRollback.auditCountUnchanged !== true
    || value?.deletionFailure.code !== 'STORAGE_UNSAFE_PATH' || value?.deletionFailure.debtAfterWorkerRestart !== 1
    || value?.deletionFailure.chargedBytes !== '19' || value?.deletionFailure.retryReleased !== true
    || value?.completionAuditRollback.objectAlreadyDeleted !== true || value?.completionAuditRollback.chargedDebtSurvivedRestart !== true
    || value?.completionAuditRollback.absentLeafRetrySynchronized !== true || value?.completionAuditRollback.releasedExactlyOnce !== true
    || value?.stagingHardLink.initialLinks !== 2 || value?.stagingHardLink.quotaHeldAfterObjectUnlink !== true
    || value?.stagingHardLink.sourceCleanupRequired !== true || value?.stagingHardLink.releasedAfterLastLinkRemoved !== true
    || value?.inspection.cleanTerminalTasks !== 24 || value?.inspection.allFiles !== 23 || value?.inspection.explicitDebts !== 21
    || value?.inspection.publicLimit !== 10 || value?.inspection.maximumInternalLimit !== 100 || value?.inspection.ordinaryUnavailableExcluded !== true
    || value?.cursor.expiresAfterMs !== 300000 || value?.cursor.boundScope !== true || value?.cursor.tamperAndRestartRefused !== true
    || value?.migration.from !== 7 || value?.migration.to !== 8 || value?.migration.backups !== 1 || value?.migration.backupMode !== '0600'
    || value?.migration.committedWalValueInBackup !== 123456 || value?.migration.integrity !== 'ok'
    || value?.failedMigration.schemaVersion !== 7 || value?.failedMigration.partialRetirementTableRolledBack !== true
    || value?.failedMigration.auditColumnAbsent !== true) passed = false;
}
const fileRetirementOnlineEvidence = [...testOutput.matchAll(/^# FILE_RETIREMENT_ONLINE_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const retirementEntrypointEvidence = [...retirementEntrypointOutput.matchAll(/^G5B4B_PRODUCTION_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
if (['g5b4b', 'g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
  const scenarios = ['cross-user-isolation', 'directory-mode', 'extra-link', 'unlink', 'directory-sync', 'request-audit-failure',
    'late-begin', 'late-list', 'resume-before-prepare', 'resume-after-prepare', 'resume-before-reset', 'download-close-failure',
    'late-upload-release', 'staging-cleanup-debt', 'completion-audit-failure', 'final-download-dispatch', 'resume-close-failure'];
  const find = name => fileRetirementOnlineEvidence.find(value => value.scenario === name), isolation = find('cross-user-isolation');
  const production = retirementEntrypointEvidence[0], value = production?.observed;
  if (fileRetirementOnlineEvidence.length !== scenarios.length || scenarios.some(name => fileRetirementOnlineEvidence.filter(value => value.scenario === name).length !== 1)
    || isolation?.affected !== 2 || isolation?.unaffectedCompleted !== 4 || isolation?.queuedCatalogHidesFile !== true || isolation?.queuedBeginRefused !== true
    || isolation?.queuedDataBytes !== 0 || isolation?.dataAfterSuccess !== 0 || isolation?.sessionsPreserved !== true
    || isolation?.releasedBytes !== '1048699' || isolation?.duplicateReleasedBytes !== '0'
    || ['directory-mode', 'extra-link', 'unlink', 'directory-sync'].some(name => { const item = find(name); return item?.debtCharged !== true || item?.retryReleasedOnce !== true || item?.sessionsPreserved !== true; })
    || find('request-audit-failure')?.rollback !== true || find('request-audit-failure')?.objectPreserved !== true || find('request-audit-failure')?.accountingPreserved !== true
    || find('late-begin')?.drainWaited !== true || find('late-begin')?.dataBytes !== 0 || find('late-begin')?.activeFinally !== 0
    || find('late-list')?.staleReplyRefused !== true || find('late-list')?.sessionPreserved !== true
    || ['resume-before-prepare', 'resume-after-prepare', 'resume-before-reset'].some(name => { const item = find(name); return item?.drainWaited !== true || item?.newEpochInstalled !== false || item?.resumedDataBytes !== 0 || item?.resetIntentFinally !== null; })
    || find('download-close-failure')?.noDeletion !== true || find('download-close-failure')?.noQuotaRelease !== true || find('download-close-failure')?.maintenance !== true
    || find('resume-close-failure')?.noDeletion !== true || find('resume-close-failure')?.noQuotaRelease !== true || find('resume-close-failure')?.maintenance !== true
    || find('late-upload-release')?.drainWaited !== true || find('late-upload-release')?.initialLinks !== 2 || find('late-upload-release')?.sourceHistoryCompleted !== true
    || find('late-upload-release')?.lastLinkRemoved !== true || find('late-upload-release')?.accountingReleasedOnce !== true
    || find('staging-cleanup-debt')?.initialLinks !== 2 || find('staging-cleanup-debt')?.bothExpectedLinksRemoved !== true || find('staging-cleanup-debt')?.sourceCleanupRecorded !== true || find('staging-cleanup-debt')?.releasedOnce !== true
    || find('completion-audit-failure')?.objectDeleted !== true || find('completion-audit-failure')?.chargedDebtPreserved !== true || find('completion-audit-failure')?.maintenance !== true
    || find('final-download-dispatch')?.finalSqlDispatched !== false || find('final-download-dispatch')?.taskFailed !== true || find('final-download-dispatch')?.retired !== true
    || retirementEntrypointEvidence.length !== 1 || production?.schemaVersion !== 2 || production?.status !== 'passed' || value?.cliRuns !== 23 || value?.builtServerRuns !== 3
    || value?.realTlsTasks !== 4 || value?.affectedDownloads !== 2 || value?.unrelatedUploadsPreserved !== 2 || value?.dataAfterRetirement !== 0 || value?.sessionsPreserved !== true
    || value?.realDirectoryFailure !== true || value?.chargedDebtSurvivedRestart !== true || value?.restartRefusesDownload !== true
    || value?.retryReleasedBytes !== '1048699' || value?.duplicateReleasedBytes !== '0' || value?.completionAuditRollback !== true || value?.missingLeafDebtSurvivedRestart !== true
    || value?.missingLeafRetryReleasedOnce !== true || value?.auditFaultLatchSurvivedRestart !== true || value?.auditedExplicitRecovery !== true
    || value?.finalChargedBytes !== '0' || value?.requestedAuditRows !== 2 || value?.completedAuditRows !== 2
    || value?.independentSecurityReceiptSequence !== 0 || value?.allProcessExitsConfirmed !== true || value?.socketRemoved !== true) passed = false;
}
const taskHistoryEvidence = [...testOutput.matchAll(/^# TASK_HISTORY_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const taskMaintenanceEvidence = [...testOutput.matchAll(/^# TASK_MAINTENANCE_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const cleanupScheduleEvidence = [...testOutput.matchAll(/^# CLEANUP_SCHEDULE_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const cleanupOnlineEvidence = [...testOutput.matchAll(/^# CLEANUP_ONLINE_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const cleanupEntrypointEvidence = [...cleanupEntrypointOutput.matchAll(/^G5B5B_PRODUCTION_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
if (['g5b5b', 'g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
  const history = name => taskHistoryEvidence.find(value => value.scenario === name), maintenance = name => taskMaintenanceEvidence.find(value => value.scenario === name);
  const online = name => cleanupOnlineEvidence.find(value => value.scenario === name), schedule = cleanupScheduleEvidence[0];
  const scenarios = ['retired-source-three-links', 'mixed-online', 'combined-budget', 'maintenance-lane', 'unlink-close-failure'];
  const production = cleanupEntrypointEvidence[0], value = production?.observed;
  if (taskHistoryEvidence.length !== 5 || history('seven-days')?.retainedBeforeBoundary !== true || history('seven-days')?.prunedAtBoundary !== 1
    || history('seven-days')?.duplicatePruned !== 0 || history('seven-days')?.clock !== 'controlled-worker-clock'
    || JSON.stringify(history('bounded-batch')?.batches) !== '[100,1,2]' || history('bounded-batch')?.protectedIdentityPreserved !== true
    || history('debt-and-intents')?.preservedTasks !== 6 || history('debt-and-intents')?.accountingUnchanged !== true
    || history('audit-rollback')?.batchRolledBack !== true || history('audit-rollback')?.workerRestartPreserved !== true
    || history('live-object')?.independentObjectHashPreserved !== true || history('live-object')?.quotaAndAclUnchanged !== true
    || taskMaintenanceEvidence.length !== 2 || maintenance('shared-task-budget')?.examined !== 24 || maintenance('shared-task-budget')?.historyPruned !== 22
    || maintenance('shared-task-budget')?.expired !== 2 || maintenance('shared-task-budget')?.cursorSurvivesTenMinutes !== true
    || maintenance('combined-audit-rollback')?.expiryAndHistoryRolledBack !== true || maintenance('combined-audit-rollback')?.workerRestartPreserved !== true
    || cleanupScheduleEvidence.length !== 1 || schedule?.intervalMs !== 600000 || schedule?.beforeBoundaryRuns !== 0 || schedule?.overlapRuns !== 0
    || schedule?.rearmedAfterDrain !== true || schedule?.clock !== 'controlled-monotonic-clock'
    || cleanupOnlineEvidence.length !== scenarios.length || scenarios.some(name => cleanupOnlineEvidence.filter(value => value.scenario === name).length !== 1)
    || online('retired-source-three-links')?.initialLinks !== 3 || online('retired-source-three-links')?.genericCleanupAttempts !== 0
    || online('retired-source-three-links')?.allLinksAndChargePreserved !== true || online('retired-source-three-links')?.releasedOnce !== true
    || online('mixed-online')?.expiredTasks !== 1 || online('mixed-online')?.historyPruned !== 3 || online('mixed-online')?.ordinaryFailureContinued !== true
    || online('mixed-online')?.unrelatedTlsCompleted !== 2 || online('mixed-online')?.independentDownloadHash !== true || online('mixed-online')?.retiredOnce !== true
    || JSON.stringify(online('combined-budget')?.batches) !== '[100,10,0]' || online('combined-budget')?.candidateMaximum !== 100
    || online('maintenance-lane')?.configurationWaited !== true || online('maintenance-lane')?.healthReadIndependent !== true
    || online('maintenance-lane')?.externalBudgetOverrideRejected !== true || online('unlink-close-failure')?.leafRemoved !== true
    || online('unlink-close-failure')?.chargeRetained !== true || online('unlink-close-failure')?.maintenance !== true || online('unlink-close-failure')?.laterWriteRefused !== true
    || cleanupEntrypointEvidence.length !== 1 || production?.status !== 'passed' || value?.cliRuns !== 19 || value?.builtServerRuns !== 2
    || value?.productionScheduleStarted !== true || value?.intervalMs !== 600000 || value?.initialTickCompleted !== 0 || value?.actualTenMinuteTickObserved !== false
    || value?.historyPruned !== 12 || value?.historyClock !== 'trusted-aged-fixtures' || value?.realTlsExpiredTask !== true || value?.expiredStagingRemovedBeforeAccounting !== true
    || value?.realDirectoryFailure !== true || value?.retirementDebtCharged !== true || value?.retryReleasedBytes !== '1048699' || value?.duplicateReleasedBytes !== '0'
    || value?.unrelatedTlsCompleted !== 2 || value?.independentDownloadHash !== true || value?.sessionsPreserved !== true || value?.restartNoDuplicate !== true
    || value?.finalChargedBytes !== '1048699' || value?.independentSecurityReceiptSequence !== 0 || value?.allProcessExitsConfirmed !== true || value?.socketRemoved !== true) passed = false;
}
const walBudgetEvidence = [...testOutput.matchAll(/^# WAL_BUDGET_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const walEntrypointEvidence = [...walEntrypointOutput.matchAll(/^G5B5C1_PRODUCTION_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
if (['g5b5c1', 'g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
  const scenarios = ['real-pressure', 'durable-restart', 'schedule'], find = name => walBudgetEvidence.find(value => value.scenario === name);
  const pressure = find('real-pressure'), restart = find('durable-restart'), schedule = find('schedule');
  const production = walEntrypointEvidence[0], value = production?.observed;
  if (walBudgetEvidence.length !== scenarios.length || scenarios.some(name => walBudgetEvidence.filter(value => value.scenario === name).length !== 1)
    || ![pressure?.warningBytesObserved, pressure?.stopBytesObserved, pressure?.networkLoopTicks,
      value?.warningBytesObserved, value?.stopBytesObserved, value?.cliRuns, value?.actualIntervalElapsedMs].every(Number.isSafeInteger)
    || pressure?.warningThreshold !== 67108864 || pressure?.stopThreshold !== 268435456
    || pressure?.warningBytesObserved < 67108864 || pressure?.warningBytesObserved >= 268435456 || pressure?.stopBytesObserved < 268435456
    || pressure?.realPinnedReader !== true || pressure?.passiveReturnedWhilePinned !== true || pressure?.networkLoopTicks < 1
    || pressure?.newUploadCreated !== false || pressure?.resumeIntentCreated !== false || pressure?.oldCheckpointPreserved !== true
    || pressure?.unaffectedDownloadHash !== true || pressure?.sessionPreserved !== true || pressure?.busyRecoveryRetainedLatch !== true
    || pressure?.controlledRecoveryClearedLatch !== true || pressure?.resumedEpoch !== '2' || pressure?.independentCompletedHash !== true
    || restart?.actualWorkerExit !== true || restart?.walResetToZero !== true || restart?.latchPreserved !== true
    || restart?.passiveCannotReopen !== true || restart?.recoveryAuditFailureKeepsLatch !== true || restart?.explicitRecoveryRequired !== true
    || restart?.newUploadAdmittedAfterRecovery !== true || schedule?.intervalMs !== 60000 || schedule?.overlapRuns !== 0
    || schedule?.closeWaited !== true || schedule?.clock !== 'controlled-monotonic-clock'
    || walEntrypointEvidence.length !== 1 || production?.status !== 'passed' || value?.cliRuns < 12 || value?.builtServerRuns !== 2
    || value?.intervalMs !== 60000 || value?.realScheduledTick !== true || value?.actualIntervalElapsedMs < 59000
    || value?.pinnedReaderDuringTick !== true || value?.warningBytesObserved < 67108864 || value?.warningBytesObserved >= 268435456
    || value?.stopBytesObserved < 268435456 || value?.newTlsUploadRefused !== true || value?.newTaskCreated !== false
    || value?.unaffectedDownloadHash !== true || value?.busyRecoveryKeptLatch !== true || value?.busyRecoveryDidNotSealMaintenance !== true
    || value?.sessionsPreserved !== true || value?.latchSurvivedBuiltServiceRestart !== true || value?.walResetToZeroBeforeRestart !== true
    || value?.explicitRecoveryRequired !== true || value?.resumedTlsUploadEpoch !== '2' || value?.independentCompletedHash !== true
    || value?.recoveryAuditRows !== 1 || value?.independentSecurityReceiptSequence !== 0
    || value?.allProcessExitsConfirmed !== true || value?.socketRemoved !== true) passed = false;
}
const runtimeLogEvidence = [...testOutput.matchAll(/^# RUNTIME_LOG_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const runtimeLogEntrypointEvidence = [...runtimeLogEntrypointOutput.matchAll(/^G5B5C2_PRODUCTION_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
if (['g5b5c2', 'g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
  const scenarios = ['real-rotation', 'rate-merge', 'bounded-queue', 'io-recovery'], find = name => runtimeLogEvidence.find(value => value.scenario === name);
  const rotation = find('real-rotation'), merge = find('rate-merge'), queue = find('bounded-queue'), io = find('io-recovery');
  const production = runtimeLogEntrypointEvidence[0], value = production?.observed;
  if (keyEntrypointEvidence[0]?.serverLogSource !== 'private-jsonl'
    || runtimeLogEvidence.length !== scenarios.length || scenarios.some(name => runtimeLogEvidence.filter(value => value.scenario === name).length !== 1)
    || ![rotation?.writtenRecords, rotation?.producedBytesAtLeast, rotation?.retainedBytes, rotation?.rotations, queue?.timerTicks,
      value?.cliRuns, value?.localLogBytes, value?.linesParsed, value?.mergedRateEvents].every(Number.isSafeInteger)
    || rotation?.maxFileBytes !== 10485760 || rotation?.files !== 5 || rotation?.writtenRecords < 1000
    || rotation?.producedBytesAtLeast < 65011712 || rotation?.retainedBytes > 52428800 || rotation?.rotations < 6
    || rotation?.allLinesParsed !== true || rotation?.privateModes !== true || rotation?.normalReopenAppended !== true
    || merge?.firstWindowEvents !== 1001 || merge?.firstSummaryCount !== 1000 || merge?.closeSummaryCount !== 7
    || merge?.clock !== 'controlled-monotonic-clock' || merge?.keysBounded !== true || merge?.maximumKeys !== 64 || merge?.excessKeyRejected !== true
    || queue?.maximumPending !== 128 || queue?.inFlightCounted !== true || queue?.overflowDropped !== 2 || queue?.timerTicks < 1 || queue?.closeWaited !== true
    || io?.realPartialBytes !== 16 || io?.failedWriterNeverReopened !== true || io?.reopenTrimmedOnlyIncompleteTail !== true
    || runtimeLogEntrypointEvidence.length !== 1 || production?.status !== 'passed' || value?.cliRuns < 6 || value?.builtServerRuns !== 3
    || value?.fileCountLimit !== 5 || value?.maxFileBytes !== 10485760 || value?.localLogBytes <= 0 || value?.localLogBytes > 10485760
    || !/^[a-f0-9]{64}$/.test(value?.localLogSha256) || value?.linesParsed < 10 || value?.realAdmissionBurst !== 32 || value?.mergedRateEvents < 1
    || value?.exactSummaryCount !== true || value?.noQueueDrop !== true || value?.independentUploadHash !== true || value?.independentDownloadHash !== true
    || value?.normalRestartPreservedPrefix !== true || value?.realDirectoryPermissionFault !== true || value?.healthReportedLogFailure !== true
    || value?.unaffectedDownloadAfterFault !== true || value?.originalSessionPreserved !== true || value?.logFailureExitCode !== 1
    || value?.repairedRestartHealthy !== true || value?.allProcessExitsConfirmed !== true || value?.independentSecurityReceiptSequence !== 0 || value?.socketRemoved !== true) passed = false;
}
const auditArchiveEvidence = [...testOutput.matchAll(/^# AUDIT_ARCHIVE_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const auditBudgetEvidence = [...testOutput.matchAll(/^# AUDIT_BUDGET_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const auditEntrypointEvidence = [...auditEntrypointOutput.matchAll(/^G5B5C3B_PRODUCTION_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
if (['g5b5c3b', 'g5c2', 'g5c4'].includes(stage)) {
  const archiveScenarios = ['bounded-export', 'seven-days', 'crash-published', 'crash-deleted', 'replace-pending', 'create-final', 'real-page-budget'];
  const budgetScenarios = ['real-pressure', 'durable-fault', 'post-insert-hard-budget', 'archive-fault', 'ordinary-fault-read-isolation', 'bounded-old-collection', 'schedule'];
  const find = name => auditBudgetEvidence.find(value => value.scenario === name);
  const pressure = find('real-pressure'), restart = find('durable-fault'), hard = find('post-insert-hard-budget'), isolation = find('ordinary-fault-read-isolation');
  const archive = auditArchiveEvidence.find(value => value.scenario === 'bounded-export'), retention = find('bounded-old-collection'), schedule = find('schedule');
  const production = auditEntrypointEvidence[0], value = production?.observed;
  if (auditArchiveEvidence.length !== archiveScenarios.length || archiveScenarios.some(name => auditArchiveEvidence.filter(value => value.scenario === name).length !== 1)
    || auditBudgetEvidence.length !== budgetScenarios.length || budgetScenarios.some(name => auditBudgetEvidence.filter(value => value.scenario === name).length !== 1)
    || JSON.stringify(archive?.batches) !== '[1000,1000,507]' || archive?.independentDigests !== true || archive?.privateModes !== true || archive?.oldIdReusePreserved !== true
    || ['published', 'deleted'].some(name => { const event = auditArchiveEvidence.find(value => value.scenario === `crash-${name}`);
      return event?.actualProcessExit !== true || event?.signal !== 'SIGKILL' || event?.archivedRows !== 7 || event?.reconciledOnce !== true || event?.independentDigest !== true; })
    || ['replace-pending', 'create-final'].some(name => auditArchiveEvidence.find(value => value.scenario === name)?.rejectedBeforeLiveDelete !== true)
    || ![pressure?.warningBytesObserved, pressure?.ordinaryBytesObserved, hard?.beforeBytes, value?.warningBytesObserved, value?.ordinaryBytesObserved,
      value?.cliRuns, value?.actualIntervalElapsedMs, value?.boundedCollectionRounds, value?.livePruned, value?.archivedPruned].every(Number.isSafeInteger)
    || pressure?.warningThreshold !== 67108864 || pressure?.ordinaryStop !== 130023424 || pressure?.hardLimit !== 134217728
    || pressure?.warningBytesObserved < 67108864 || pressure?.warningBytesObserved >= 130023424
    || pressure?.ordinaryBytesObserved < 130023424 || pressure?.ordinaryBytesObserved >= 134217728
    || pressure?.newTaskCreated !== false || pressure?.resumeIntentCreated !== false || pressure?.oldCheckpointPreserved !== true
    || pressure?.expansionRefusedBeforeReceipt !== true || pressure?.tighteningCompleted !== true || pressure?.exportedRows !== 1000
    || pressure?.busyRecoveryRetainsLatch !== true || pressure?.oldDownloadIndependentHash !== true || pressure?.originalSessionPreserved !== true
    || restart?.actualWorkerExit !== true || restart?.ordinaryTransactionRolledBack !== true || restart?.smallDatabaseStillLatched !== true
    || restart?.collectionCannotUnlock !== true || restart?.recoveryAuditFailureKeepsLatch !== true || restart?.auditedExplicitRecovery !== true
    || hard?.beforeBytes < 130023424 || hard?.beforeBytes >= 134217728 || hard?.triggerExtraRows !== 8000 || hard?.criticalMutationAndAuditRolledBack !== true
    || find('archive-fault')?.badEvidencePreserved !== true || find('archive-fault')?.repairedArchiveRevalidated !== true
    || isolation?.newAuthenticationRefused !== true || isolation?.existingAuthenticationPreserved !== true || isolation?.bandwidthAuditRolledBack !== true
    || isolation?.oldLiveRatesPreserved !== true || isolation?.oldDownloadIndependentHash !== true || isolation?.globalMaintenance !== false
    || JSON.stringify(retention?.batches) !== '[1000,5,0]' || retention?.youngFactRetained !== true || retention?.clock !== 'production-worker-time-with-explicit-old-fixture'
    || schedule?.intervalMs !== 60000 || schedule?.overlapRuns !== 0 || schedule?.closeWaited !== true || schedule?.clock !== 'controlled-monotonic-clock'
    || auditEntrypointEvidence.length !== 1 || production?.status !== 'passed' || value?.cliRuns < 40 || value?.builtServerRuns !== 3
    || value?.realScheduledTick !== true || value?.intervalMs !== 60000 || value?.actualIntervalElapsedMs < 59000
    || value?.scheduledOldRowsPruned !== 1000 || value?.manualOldRowsPruned !== 5 || value?.actualInsertTriggerFault !== true
    || value?.ordinaryMutationRolledBack !== true || value?.faultLatchSurvivedRestart !== true || value?.failedRecoveryRetainedLatch !== true
    || value?.expansionRefusedBeforeReceipt !== true || value?.tighteningAppliedWithReceipt !== true || value?.originalAuthorizedDownloadHash !== true
    || value?.warningBytesObserved < 67108864 || value?.warningBytesObserved >= 130023424
    || value?.ordinaryBytesObserved < 130023424 || value?.ordinaryBytesObserved >= 134217728 || value?.pressureLatchSurvivedRestart !== true
    || value?.newTlsUploadCreated !== false || value?.exportedRows !== 1000 || value?.independentArchiveDigest !== true || value?.pressureReadIndependentHash !== true
    || value?.boundedCollectionRounds < 1 || value?.boundedCollectionRounds > 400 || value?.livePruned < 1000
    || value?.collectionDidNotUnlock !== true || value?.auditedExplicitRecoveries !== 2 || value?.liveRecoveryRows !== 1 || value?.archivedRecoveryRows !== 1
    || value?.independentRecoveryArchiveDigest !== true || value?.resumedTlsUploadEpoch !== '2' || value?.independentCompletedHash !== true
    || value?.independentSafetyReceiptSequence !== 2 || value?.allProcessExitsConfirmed !== true || value?.socketRemoved !== true
    || bandwidthEvidence.find(value => value.scenario === 'audit-failure-fence')?.transportReportedUnknownOutcome !== true) passed = false;
}
const snapshotFoundationEvidence = [...testOutput.matchAll(/^# SNAPSHOT_FOUNDATION_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const onlineBackupEvidence = [...testOutput.matchAll(/^# ONLINE_BACKUP_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
if (['g5c2', 'g5c4'].includes(stage)) {
  const snapshots = ['consistent-copy','failed-copy','large-manifest','quiescence','source-boundaries','retention','crash','close-uncertain','worker-lifetime'];
  const online = ['four-live-tasks','late-network-handlers','unknown-close','actual-handle-close','late-resume-reset','shutdown-reopen','timeout-shutdown'];
  const live = onlineBackupEvidence.find(value => value.scenario === 'four-live-tasks');
  if (counts.tests < 1296 || counts.pass !== counts.tests || snapshotFoundationEvidence.length !== snapshots.length || onlineBackupEvidence.length !== online.length
    || snapshots.some(name => snapshotFoundationEvidence.filter(value => value.scenario === name).length !== 1)
    || online.some(name => onlineBackupEvidence.filter(value => value.scenario === name).length !== 1)
    || live?.tasks !== 4 || live?.savedOffsets?.length !== 4 || live?.savedOffsets?.some(offset => offset <= 0)
    || live?.earlierReceiptSequence !== 2 || live?.laterWritesRefused !== 7 || live?.independentDigests !== true
    || live?.snapshotIndependentAfterRetirement !== true || live?.authenticatedAgain !== true) passed = false;
}
const offlineRestoreEvidence = [...testOutput.matchAll(/^# OFFLINE_RESTORE_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const restoreActivationEvidence = [...testOutput.matchAll(/^# RESTORE_ACTIVATION_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
const backupEntrypointEvidence = [...backupEntrypointOutput.matchAll(/^G5C4_PRODUCTION_EVIDENCE (.+)$/gm)].map(match => JSON.parse(match[1]));
if (stage === 'g5c4') {
  const restores = ['safety-replay','new-directory-only','current-ledger-required','pending-intent','snapshot-refusals','audit-failure','crash','close-uncertain','checkpoint-anchor','source-replacement','startup-hold'];
  const activations = ['explicit-activation','fresh-rechecks','ledger-fence','audit-failure','close-uncertain'];
  const activation = name => restoreActivationEvidence.find(value => value.scenario === name);
  const production = backupEntrypointEvidence[0], value = production?.observed;
  if (counts.tests < 1312 || counts.pass !== counts.tests || checks.length !== 22 || offlineRestoreEvidence.length !== restores.length
    || restoreActivationEvidence.length !== activations.length || restores.some(name => offlineRestoreEvidence.filter(value => value.scenario === name).length !== 1)
    || activations.some(name => restoreActivationEvidence.filter(value => value.scenario === name).length !== 1)
    || activation('explicit-activation')?.verifyDoesNotGrantAdmission !== true || activation('explicit-activation')?.criticalAuditSaved !== true
    || activation('fresh-rechecks')?.postVerifyCorruptionRefused !== true || activation('fresh-rechecks')?.changedPolicyRefused !== true
    || activation('ledger-fence')?.advancedAfterCheckRefused !== true || activation('ledger-fence')?.unresolvedIntentRefused !== true
    || activation('audit-failure')?.auditFailureLatchNotCleared !== true || activation('audit-failure')?.walPressureLatchNotCleared !== true
    || activation('audit-failure')?.malformedPressureRefused !== true || activation('close-uncertain')?.proofAloneInsufficient !== true
    || activation('close-uncertain')?.actualCloseAndWorkerExitJoined !== true || activation('close-uncertain')?.pendingHoldPreserved !== true
    || backupEntrypointEvidence.length !== 1 || production?.status !== 'passed' || value?.fixedCliRuns !== 41
    || !Number.isSafeInteger(value?.backupStatusPolls) || value?.backupStatusPolls < 1 || value?.backupStatusPolls > 1000
    || value?.cliRuns !== value?.fixedCliRuns + value?.backupStatusPolls || value?.builtServerRuns !== 6
    || value?.actualFourTlsTasks !== 4 || value?.savedOffsets?.length !== 4 || value?.savedOffsets?.some(offset => offset <= 0)
    || value?.datasetObjectBytes !== 8388731 || value?.snapshotCheckpointSequence !== 10 || value?.currentReplaySequence !== 20 || value?.finalReceiptSequence !== 22
    || ['disabledThenEnabledStillDenied','oldAndPostSnapshotPasswordRefused','revokedKeyRefused','tightenedAclWriteRefused',
      'snapshotIndependentAfterRetirement','candidateHeldBeforeSamples','liveLedgerRefused','allPayloadsAndPolicyVerified',
      'isolatedTrialFourResumesCompleted','independentObjectAndDownloadDigests','downloadReceiptsAcknowledged',
      'corruptedPartialManifestLinkWrongLedgerAndExistingTargetRefused','currentExternalIdentityPreserved','oldCaRefusedAfterLeafChange',
      'currentCrlRevocationRefused','oldReceiptIdentityRefusedAfterLeafChange','explicitCandidateSwitchAfterSamples',
      'activatedRestartAllowsLaterReceipts','finalHealth','allProcessesExited','socketsRemoved'].some(name => value?.[name] !== true)) passed = false;
}
const evidence = { schemaVersion: 25, stage, startedAt, finishedAt: new Date().toISOString(), environment: {
  node: process.version, platform: process.platform, architecture: process.arch }, checks, counts,
  source: { fileCount: before.fileCount, sha256: before.sha256, manifestPath: `${prefix}-source.json` }, sourceDigestUnchangedDuringRun,
  networkEvidence, clientUploadEvidence, clientDownloadEvidence, desktopUploadEvidence, desktopDownloadEvidence, desktopProcessEvidence, desktopInstanceEvidence,
  desktopGuiEvidence, productionEntrypointEvidence, desktopParallelEvidence, desktopParallelGuiEvidence, keyAuthEvidence, keySignerEvidence, desktopKeyEvidence, keyAgentEvidence,
  desktopKeyGuiEvidence, keyEntrypointEvidence, bandwidthEvidence, bandwidthMeasurementEvidence, bandwidthEntrypointEvidence,
  adminHealthEvidence, adminEntrypointEvidence, maintenanceSecurityEvidence, securityReceiptEvidence, maintenanceEntrypointEvidence, securityEntrypointEvidence, aclMaintenanceEvidence, aclEntrypointEvidence, fileRetirementPersistenceEvidence,
  fileRetirementOnlineEvidence, retirementEntrypointEvidence, taskHistoryEvidence, taskMaintenanceEvidence, cleanupScheduleEvidence, cleanupOnlineEvidence, cleanupEntrypointEvidence, walBudgetEvidence, walEntrypointEvidence, runtimeLogEvidence, runtimeLogEntrypointEvidence, auditArchiveEvidence, auditBudgetEvidence, auditEntrypointEvidence,
  snapshotFoundationEvidence, onlineBackupEvidence, offlineRestoreEvidence, restoreActivationEvidence, backupEntrypointEvidence,
  scope: stage === 'g5c4'
    ? 'Frozen G5-C4 explicit restore verification/activation and actual built backup/recovery CLI, retaining every P0/P1 and G5 regression, historical native record and production entrypoint. Current independent safety ledger and TLS identity remain external; restores only acquire a new directory and replay conservative safety facts. Verification and activation independently reread all payloads, metadata policy, ACL references and current checkpoint. Pending activation remains durable until every owner close is confirmed; an activation proof alone cannot open admission. Audit and WAL latches are preserved. A held candidate stays closed while a separate restored trial proves real authentication refusals, four nonzero TLS resumptions and independent disk/receipt hashes; a changed-leaf trial proves current CA/CRL and old resume identity refusal. Only then is the candidate explicitly activated and health/download/later-receipt restart observed. Reference dataset sizes and actual timings are recorded, with no arbitrary-size guarantee. Final image is prepared but not rebuilt in this gate. Two-hour mixed runtime, real ten-minute cleanup tick and final isolated image/report/video remain unfinished. Final submission directory/ZIP waits for user acceptance.'
    : stage === 'g5c2'
    ? 'Frozen G5-C2 online backup window and background job, retaining all P0/P1 and G5 regressions and existing built entrypoints. Acceptance reserves the single maintenance lane synchronously; earlier writes and receipts finish, later writes cannot install fences. Public admission and actual network handlers, resume/reset preparation, publication and local handles are joined before exclusive reconciliation and API snapshot. Four real TLS tasks retain nonzero durable checkpoints, reauthenticate and complete with independent hashes after reopening. Snapshot objects remain independent after online retirement. Worker close uncertainty, delayed actual close, deadline and shutdown/reopen races keep denial and join real work. Backup commands accept no paths/SQL/timeout overrides. Container backup volume/build entries are prepared; final image is not rebuilt in this gate. Offline independent-security new-volume recovery and new built backup/restore entrypoint verification remain C3/C4. Two-hour runtime, real ten-minute cleanup tick and final isolated image/report/video remain unfinished. Final submission directory/ZIP waits for user acceptance.'
    : stage === 'g5b5c3b'
    ? 'Frozen G5-B5c3b audit retention/budget with every prior P0/P1 and G5 regression and actual built entrypoint retained. Allocated live audit B-tree pages plus private immutable archives have a 128 MiB cap; ordinary writes stop at 124 MiB with a durable pressure/fault latch. Audits remain in their business transactions and post-insert page growth rolls back the whole critical mutation. Bounded seven-day collection, archive crash reconciliation, independent hashes, permission-expansion preflight and tightening fail-closed paths are verified. Actual built server/CLI waits for a real sixty-second collector tick, preserves old authorized downloads, retains both fault and pressure latches across service restarts and requires audited explicit recovery before real upload resume. Size and aged timestamp fixtures are explicit, not seven elapsed days or two-hour load. Consistent backup/restore, two-hour mixed runtime, real ten-minute cleanup tick and final isolated container/report/video remain unfinished. Final submission directory/ZIP waits for user acceptance.'
    : stage === 'g5b5c2'
    ? 'Frozen G5-B5c2 private local JSONL budget with all B5c1/B5b/B4b/B4a/B3c/B3b/A2/E04 regressions, historical native records and actual production entrypoints retained. Actual logger writes exceed 62 MiB and rotate at least six times within five 10 MiB files. The async queue includes in-flight records, rejects overflow and leaves timers running. Strict field/path/secret rejection, ordinary rate summaries, private leaves, partial append recovery and monotonic close failure are checked. Three built-service runs verify real TLS hashes, a real admission burst, exact close summaries, prefix-preserving restart, directory-mode fault health, authorized download preservation, failed shutdown exit and repaired restart. Audit retention/budget, consistent backup/restore, two-hour runtime, real ten-minute cleanup tick and final container/materials remain unfinished. Final submission package waits for user acceptance.'
    : stage === 'g5b5c1'
    ? 'Frozen G5-B5c1 WAL budget with all B5b/B4b/B4a/B3c/B3b/A2/E04 regressions, historical native records and actual production entrypoints retained. Real committed WAL pages exceed 64/256 MiB with an independent pinned reader. A fixed sixty-second PASSIVE schedule runs in the database Worker through the maintenance lane; new upload/resume admissions stop while existing tasks and unrelated reads remain available. The private durable latch survives Worker and built-service restart even after the physical WAL resets. Busy recovery and audit failure retain the latch; only explicit checked recovery permits resume. The built-service entrypoint waits for an actual sixty-second scheduled tick. Size fixtures are explicitly trusted metadata, not production load. Local log/audit budgets, consistent backup/restore, two-hour runtime, real ten-minute cleanup tick and final container/materials remain unfinished. Final submission package waits for user acceptance.'
    : stage === 'g5b5b'
    ? 'Frozen G5-B5b bounded periodic collector, retaining all B4b/B4a/B3c/B3b/A2/E04 regressions, historical native evidence and actual production entrypoints. A fixed ten-minute nonoverlapping schedule and manual cleanup share the maintenance write lane; each round processes at most one hundred task/file candidates. Worker-time expiry/history transactions, internal cursor lifetime, runtime ownership, strict retired source links, ordinary disk debt and close/audit failures are exercised. Two built-service runs and nineteen CLI calls verify formal timer start, manual cleanup, a real paused TLS upload expiry, retirement retry and unrelated TLS completion. Ten-minute timing uses an explicitly controlled clock; this short freeze does not claim a real ten-minute tick or seven elapsed days. WAL/log/audit budgets, backup mutual exclusion/consistent restore, two-hour runtime and final container/report/video remain unfinished. Final submission package waits for user acceptance.'
    : stage === 'g5b4b'
    ? 'Frozen G5-B4b online retirement with all B4a/B3c/B3b/A2/E04 regressions, native historical evidence and production entrypoints retained. Admission-time single-file barriers hide queued catalog entries and drain affected downloads, resume preparations and committed upload sources. Strict handle-close proofs survive runtime removal, worker close failure joins exit, both expected hard links are verified and unknown extra links keep charged debt. Real TLS tests cover late BEGIN/LIST/final IPC/recovery fallback, audit/close/unlink/sync faults and isolation. Three actual built-service runs and twenty CLI calls verify charged-debt and missing-leaf restarts with exactly-once accounting. Cleanup/WAL/log budgets, backup windows and consistent restore, two-hour runtime and final container/report/video remain unfinished. Final submission package waits for user acceptance.'
    : stage === 'g5b4a'
    ? 'Frozen G5-B4a persistent retirement foundation and complete read-only inspection, retaining all B3c/B3b/A2/E04 regressions, historical native evidence and production entrypoints. Schema 8 migration uses one verified private backup including committed WAL rows. Explicit retirement debt, exact download invalidation, audit rollback, deletion-before-accounting, missing-object retry and Worker restart are verified. Complete task/file pages are bounded and use signed expiring cursors; actual built server/CLI sees clean terminal history. Online retirement fencing/drain/CLI is not yet exposed. Cleanup/WAL/log budgets, backup/restore, two-hour runtime and final container/report/video remain unfinished. Final submission package waits for user acceptance.'
    : stage === 'g5b3c'
    ? 'Frozen G5-B3c regression retaining all G5-B3b/A2/E04 tests, historical native records and actual production entrypoints. ACL admission barriers use trusted immutable directory lineage, compiled per-action deny precedence and intersections across pending policies. Real TLS cases verify same-user/other-user isolation, catalog reply generations, late BEGIN, final publication ordering and audit fault, and persisted resume-preparation drain. Actual built service/CLI verifies four live tasks, new directory registration, complete-receipt restart and failed-audit startup latch. Retirement/cleanup/WAL/log budgets, consistent backup/restore, two-hour runtime and final container/report/video remain unfinished. Final submission package waits for user acceptance.'
    : stage === 'g5b3b'
    ? 'Frozen G5-B3b regression retaining all G5-A2/E04 tests, historical native records and actual production entrypoints. Added ordinary maintenance CLI, independent safety receipts, synchronous account/key fences, real four-task drain with unrelated-user preservation, shared password reset and key-only isolation, durable audit/head fault maintenance and startup latch. Actual built service runs verify complete-receipt restart and pending-intent startup without public TLS. ACL, retirement/cleanup/WAL/log budgets, consistent backup/restore, two-hour runtime and final container/report/video remain unfinished. Final submission package waits for user acceptance.'
    : stage === 'g5a2'
    ? 'Frozen G5-A2 regression retaining all E04 tests, native records and production entrypoints. Actual built service and local CLI verify private health, startup order, four live TLS tasks, normal GOAWAY/stop, real 20-second process deadline under isolated injected drain stall, explicit abnormal exit on rejected drain, and normal restart with eight real durable interrupted tasks and intact seed content. Health fault probes and maximum envelope bounds are tested. Mutating maintenance, backup/restore, final container, two-hour runtime, report/MP4/ZIP remain unfinished.'
    : stage === 'e04'
    ? 'Frozen E04 regression with default production user bandwidth enabled. Separately hashed 32-second four-connection/eight-task TLS DATA measurement, per-task progress/fairness and eight independent disk/receipt completions are checked against the retained raw samples. New actual built --config service at 64 KiB/s confirms aggregate upload/download limits across two connections and all exits. Existing password/resume/parallel, E03 TLS/Worker/controller/native evidence, utility-Agent, production key entrypoint, platform/SQLite/Electron checks are retained. G5 maintenance, two-hour mixed runtime and final MP4/report/ZIP delivery remain unfinished.'
    : stage === 'e03d'
    ? 'Frozen E03 regression retaining the ten TLS security/revocation scenarios, four real-Worker scenarios and five controller lifecycle scenarios. Separately hashed native dialog/GUI evidence covers public-key bidirectional transfer, reload/logout, real Agent SIGKILL, fresh explicit authorization and revoked-key refusal; that native run used the staged switch. New actual built server --config and default utility-Agent runs use no capability switch and confirm fd3-only passphrase supply, normal logout, crash/recreation refusal and all process exits. Existing password/resume/parallel/platform/SQLite/Electron checks are retained. Native rejection wording is fixed and build-checked. E04 and G5 remain unfinished; no final video or delivery is claimed.'
    : stage === 'e03c2b'
    ? 'Frozen regression of native key-selection capability rules, renderer/preload/main key form wiring and opt-in utility-Agent key authentication. Actual Electron utilityProcess and encrypted-key Workers authenticate over real TLS; a private fd3 pipe supplies the passphrase, sender bytes are cleared immediately, logout locks ownership, and SIGKILL/recreation never restores credentials. The Agent harness uses trusted fixture paths with the same file/grant validation, so it does not claim native dialog/renderer business acceptance. Existing password/resume/parallel, platform, SQLite and Electron lifecycle checks are retained. Native GUI key business and default production key capability remain D; full E03, E04 and G5 remain open.'
    : stage === 'e03c2a'
    ? 'Frozen regression of opt-in AgentSessionController key authentication in Node test processes using real TLS and encrypted-key Workers. Signing capabilities bind profile/connection/process; logout, disconnect, explicit password login, save and close invalidate key ownership. Controlled public-result/signature Promise gates test late completion after real cryptographic work, same-key reload and Alice-to-Bob isolation. Actual TLS close triggers the normal reconnect without credential replay. Existing native Electron lifecycle and production password/resume entrypoints are regressed, but native key grants/GUI, default utility-Agent key capability and full E03 remain unfinished; E04/G5 remain open.'
    : stage === 'e03c1'
    ? 'Frozen regression of strict encrypted PKCS#8/enrollment parsing, native-selection snapshots, bounded no-link private file reads and one private-key Worker with no waiting queue. Real OpenSSL fixed-cost unlock, public-only replies, context-restricted Ed25519 signatures, main-loop timers, actual Worker exits and stale callback invalidation are exercised. A controlled delayed-termination Worker tests late reply isolation. A real encrypted-key Worker performs TLS login and bidirectional hash-verified transfer. Native key selection/GUI, Agent identity lifecycle, production key capability and full E03 remain unfinished; E04 and G5 remain open.'
    : stage === 'e03b'
    ? 'Frozen regression of opt-in real TLS Ed25519 authentication, single-use exporter-bound challenges, shared password limits, credential-bound task persistence and schema 7 backup migration. Real TLS evidence covers both active directions, isolation from password/other-key tasks, publication ordering, audit failure and an actual 30-second authentication deadline. Password, resume, parallel, SQLite, platform, Electron lifecycle and current production entrypoints are regressed. Encrypted private-key Worker, native key login, production key capability and complete operations acceptance remain unfinished; E03 remains open.'
    : stage === 'e03a'
    ? 'Frozen regression of E03 foundation: exact challenge signature encoding, strict key message schemas, bounded public-key registry/tombstones and schema 6 migration with private backup. Existing password, transfer, resume, parallel, platform and Electron lifecycle regressions are retained. Key authentication handlers/client/GUI and revocation of live key sessions are not yet implemented or advertised. E03 remains open.'
    : stage === 'e02'
    ? 'Frozen regression of two executors per desktop direction, independent cancellation/pause/finalization and four-task checkpoint exit. Real TLS evidence shares one user/session/TransferClient/HashPool/TaskIndex. Native four-task GUI record is separately hashed. Platform, SQLite, Electron lifecycle, production entrypoints and E01 regressions run against this frozen source. E03/E04 and G5 remain unfinished.'
    : stage === 'e01d4'
    ? 'Frozen full regression, platform/SQLite/Electron checks, actual single-instance/Agent lifecycle, and actual production server --config plus default desktop Agent negotiation and transfer. Native GUI records are separately hashed and cover nonzero bidirectional resume, active download Agent SIGKILL, native source grants, save-and-quit, reload and four refusal cases. Production resume is enabled; E02/E03/E04 and G5 remain separate unfinished gates.'
    : stage === 'e01d3'
    ? 'Frozen regression of persistent desktop controllers, original-operation discovery, initialization intent, cancellation, checkpoint shutdown and real TLS resume. Six SIGKILL boundaries use separate Node business processes with the desktop controllers; actual Electron tests cover single-instance exclusion and idle utility-Agent SIGKILL/restart. Active Electron GUI business resume remains D4; production resume stays disabled.'
    : stage === 'e01d2'
    ? 'Frozen regression of opt-in download pause, retained interruption, bounded data reset and receipt/publication recovery over real TLS, plus actual platform smoke. Persistent task discovery, Agent lifecycle and GUI resume acceptance remain D3/D4; production resume stays disabled.'
    : stage === 'e01d1'
    ? 'Frozen regression of opt-in SessionClient and upload engine resume over real TLS, plus actual platform smoke. Desktop download resume, persistent index wiring and GUI resume acceptance remain separate gates; production resume stays disabled.'
    : 'Frozen automated regression and actual platform smoke. Network resume is negotiated only in staged test servers; desktop resume and final operations acceptance remain separate gates.',
  status: passed ? 'passed' : 'failed' };
const path = join(root, 'docs/验收证据', evidenceName);
// Preserve any earlier attempt, including a failure, before writing the new result.
try { await fs.copyFile(path, `${path}.${startedAt.replaceAll(':', '-')}.previous.json`, 1); }
catch (error) { if (error.code !== 'ENOENT') throw error; }
await fs.writeFile(path, `${JSON.stringify(evidence, null, 2)}\n`);
process.stdout.write(`${JSON.stringify({ status: evidence.status, counts, sourceDigestUnchangedDuringRun, evidence: path })}\n`);
process.exitCode = passed ? 0 : 1;
