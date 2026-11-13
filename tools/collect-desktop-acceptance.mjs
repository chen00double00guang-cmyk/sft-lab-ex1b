import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import { join, relative, resolve } from 'node:path';

// Collect previously observed native GUI actions and independently recorded wire,
// disk and process facts. This tool does not automate or invent native UI actions.
const root = resolve(import.meta.dirname, '..'), directory = resolve(process.argv[2] ?? '');
assert(directory.startsWith(join(root, '.runtime/e01d4-gui-')));
const sha = value => createHash('sha256').update(value).digest('hex');
const inputs = [];
async function read(path) {
  const data = await fs.readFile(path); inputs.push({ path: relative(root, path), bytes: data.length, sha256: sha(data) });
  return JSON.parse(data);
}
const raw = await read(join(directory, 'evidence.json'));
const faults = await read(join(directory, 'safety-faults.json'));
const crash = await read(join(directory, 'download-active-agent-kill.json'));
const idle = await read(join(directory, 'active-agent-kill.json'));
const cleanup = await read(join(directory, 'terminal-cleanup.json'));
const first = await read(join(root, '.runtime/e01d4-gui-QVgP15/failed-attempt.json'));
assert.equal(raw.status, 'passed'); assert.equal(first.status, 'failed');
const mark = name => { const found = raw.marks.filter(value => value.name === name); assert.equal(found.length, 1); return found[0]; };
const task = (name, id) => { const row = mark(name).tasks.find(value => value.transferId === id); assert(row); return row; };
const bytes = (name, id) => mark(name).data.filter(value => value.transferId === id).reduce((sum, value) => sum + value.bytes, 0);
const unchanged = (before, after, id) => {
  const a = task(before, id), b = task(after, id);
  assert.equal(bytes(before, id), bytes(after, id)); assert.equal(a.durableOffset, b.durableOffset); assert.equal(a.leaseEpoch, b.leaseEpoch);
  return { transferId: id, beforeMark: before, afterMark: after, durableOffset: Number(b.durableOffset), epoch: b.leaseEpoch,
    newDataBytes: bytes(after, id) - bytes(before, id), state: b.state };
};
assert.equal(raw.evidence.length, 2);
for (const row of raw.evidence) {
  assert.equal(row.state, 'COMPLETED'); assert(row.finalStartOffset > 0);
  assert.equal(row.finalEpochDataBytes, row.totalBytes - row.finalStartOffset); assert.equal(row.independentSha256, raw.expectedSha256);
}
const upload = raw.evidence.find(row => row.direction === 'upload'), download = raw.evidence.find(row => row.direction === 'download');
assert(upload && download);
assert.equal(task('upload-after-exit', upload.transferId).state, 'PAUSED');
assert.equal(task('download-after-exit', download.transferId).state, 'PAUSED');
assert.equal(task('download-save-exit', download.transferId).state, 'PAUSED');
const changedSource = unchanged('upload-after-exit', 'changed-source-rejected', upload.transferId);
assert.equal(changedSource.state, 'PAUSED');
const safety = [
  ['corrupt', 'safety-baseline', 'safety-corrupt-rejected', faults.transferId],
  ['conflict', 'safety-corrupt-rejected', 'safety-conflict-rejected', faults.transferId],
  ['revoke', 'safety-conflict-rejected', 'safety-revoked', faults.transferId],
  ['expire', 'expiry-baseline', 'safety-expired', faults.expire.taskBefore.id],
].map(([fault, before, after, id]) => {
  assert.equal(faults[fault].observedUiCode, faults[fault].expectedCode);
  return { fault, ...unchanged(before, after, id), observedUiCode: faults[fault].observedUiCode, injection: faults[fault] };
});
assert.equal(crash.activeSnapshot.id, download.transferId); assert.equal(crash.activeSnapshot.state, 'TRANSFERRING');
assert.equal(crash.signal, 'SIGKILL'); assert.equal(crash.ownershipVerified, true); assert.equal(crash.oldExitConfirmed, true);
assert.notEqual(crash.pid, crash.restartedPid); assert.equal(idle.activeCrashAcceptance, false);
assert(raw.applications.length >= 4 && raw.applications.every(app => app.exited && app.exitCode === 0 && app.signal === null));
const cancelId = mark('changed-source-cancel-baseline').tasks.find(row => row.name === '变化源取消验收.bin')?.transferId;
assert(cancelId);
const sourceCancellation = unchanged('changed-source-cancel-baseline', 'changed-source-cancel-rejected', cancelId);
assert.equal(sourceCancellation.state, 'PAUSED'); assert(sourceCancellation.durableOffset > 0);
assert.equal(task('changed-source-original-cancelled', cancelId).state, 'CANCELLED');
assert.equal(bytes('changed-source-original-cancelled', cancelId), bytes('changed-source-cancel-baseline', cancelId));
for (const row of cleanup.checks) await assert.rejects(fs.access(join(directory, 'downloads', `.sft-${row.id}`)), { code: 'ENOENT' });
assert.equal(sha(await fs.readFile(join(directory, 'downloads/恢复结果.bin'))), raw.expectedSha256);
const result = { schemaVersion: 1, status: 'passed', stage: 'e01d4-gui', recordedAt: new Date().toISOString(),
  scope: raw.scope, inputs, transfers: raw.evidence, applications: raw.applications,
  checkpoints: raw.marks.map(value => ({ name: value.name, at: value.at,
    tasks: value.tasks.map(row => ({ transferId: row.transferId, state: row.state, epoch: row.leaseEpoch, durableOffset: row.durableOffset })) })),
  changedSource, safety, activeAgentCrash: crash, idleAgentCrash: idle, terminalCleanup: cleanup,
  changedSourceCancellation: { ...sourceCancellation, finalState: 'CANCELLED', rendererReloadPreserved: true },
  nativeObservations: { tool: 'mcp__cua_repl', sourceAndDestinationDialogs: true, pauseButtons: true,
    loginRequiredAfterRestart: true, saveCheckpointQuitDialog: true, unverifiedRestoredProgressLabel: true,
    terminalResumeRemovedAfterStatus: true, explicitTerminalCleanup: true,
    evidenceKind: 'Native accessibility observations in this chat, correlated with independent server counters and disk/process records; no video claimed.' },
  earlierFailedFixture: first,
  limitations: ['Controlled server CHECKPOINT/DATA delays are not E04 rate enforcement.',
    'Remote expiry was injected by setting the fixture task deadline; no 24-hour wait claimed.',
    'The upload Agent SIGKILL occurred after upload completion; active SIGKILL acceptance is the separately recorded download.',
    'GUI checks were performed iteratively; the final frozen source and automated regression are recorded separately.'] };
const output = join(root, 'docs/验收证据/G4-E01D4-原生图形续传.json');
await fs.writeFile(output, `${JSON.stringify(result, null, 2)}\n`, { flag: 'wx' });
process.stdout.write(`${JSON.stringify({ status: result.status, path: output, sha256: sha(await fs.readFile(output)), transfers: result.transfers })}\n`);
