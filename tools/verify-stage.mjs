import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import { basename, join } from 'node:path';
import { fileURLToPath } from 'node:url';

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

await fs.mkdir(join(root, '.runtime'), { recursive: true, mode: 0o700 });
await fs.mkdir(join(root, 'docs/验收证据'), { recursive: true });
const before = await snapshot();
await fs.writeFile(join(root, `${prefix}-source.json`), `${JSON.stringify(before, null, 2)}\n`, { flag: 'wx', mode: 0o600 });
const guiPath = stage === 'e02' ? 'docs/验收证据/G4-E02-原生图形并行.json' : 'docs/验收证据/G4-E01D4-原生图形续传.json';
let passed = true, testOutput = '', instanceOutput = '', entrypointOutput = '', guiContent = null;
try {
  if (['e01d4', 'e02'].includes(stage)) guiContent = await fs.readFile(join(root, guiPath));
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
  if (passed && ['e01d3', 'e01d4', 'e02', 'e03a'].includes(stage)) {
    const instance = await run('desktop-instance-agent', process.execPath, ['tools/verify-desktop-instance.mjs']);
    passed = instance.ok; instanceOutput = instance.output;
  }
  if (passed && ['e01d4', 'e02', 'e03a'].includes(stage)) {
    passed = (await run('platform', 'npm', ['run', 'test:platform'])).ok;
    if (passed) {
      const entrypoint = await run('production-entrypoints', process.execPath, ['--import', 'tsx', 'tools/verify-resume-entrypoints.ts']);
      passed = entrypoint.ok; entrypointOutput = entrypoint.output;
    }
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
let desktopGuiEvidence = null, desktopParallelGuiEvidence = null;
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
const evidence = { schemaVersion: 8, stage, startedAt, finishedAt: new Date().toISOString(), environment: {
  node: process.version, platform: process.platform, architecture: process.arch }, checks, counts,
  source: { fileCount: before.fileCount, sha256: before.sha256, manifestPath: `${prefix}-source.json` }, sourceDigestUnchangedDuringRun,
  networkEvidence, clientUploadEvidence, clientDownloadEvidence, desktopUploadEvidence, desktopDownloadEvidence, desktopProcessEvidence, desktopInstanceEvidence,
  desktopGuiEvidence, productionEntrypointEvidence, desktopParallelEvidence, desktopParallelGuiEvidence,
  scope: stage === 'e03a'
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
