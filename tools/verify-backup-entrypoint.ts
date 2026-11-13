import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import fs from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import Sqlite from 'better-sqlite3';
import { SecurityReceipts } from '../apps/server/src/admin/receipts.js';
import { SessionClient } from '../packages/client/src/session.js';
import { TransferClient } from '../packages/client/src/transfers.js';
import { createClientTrust } from '../packages/security/src/tls.js';
import type { ServerConfig } from '../packages/config/src/config.js';
import type { DownloadBinding } from '../packages/storage/src/client-files.js';
import type { JsonObject } from '../packages/protocol/src/types.js';
import type { RestoreChecked, RestoreCompleted, SnapshotManifest } from '../apps/server/src/backup/types.js';
import { createBandwidthFixture, fileSha256 } from '../tests/helpers/bandwidth-fixture.js';
import { createTlsFixture } from '../tests/helpers/tls-fixture.js';

const startedAt = new Date().toISOString(), f = await createBandwidthFixture({ bytes: 8 * 1024 ** 2 + 123, rates: [65536], retain: true });
await f.stopLocalService();
const securityStateDir = join(f.directory, 'security'), backupDir = join(f.directory, 'backups');
const config: ServerConfig = { ...f.serverConfig as ServerConfig, securityStateDir, backupDir };
const sourceConfig = join(f.directory, 'backup-source.json'); await fs.writeFile(sourceConfig, JSON.stringify(config), { mode: 0o600 });
const socketRoot = await fs.mkdtemp(join(await fs.realpath('/tmp'), 'sft-backup-entry-'));
const trust = createClientTrust({ ca: await fs.readFile(join(dirname(config.certFile), 'ca.pem')), crl: await fs.readFile(join(dirname(config.certFile), 'valid-crl.pem')) });
let cliRuns = 0, backupStatusPolls = 0;
const sessions: SessionClient[] = [], engines: TransferClient[] = [];
async function until(probe: () => boolean | Promise<boolean>, limit = 20000) {
  const end = performance.now() + limit; while (!await probe()) { assert(performance.now() < end, 'backup production deadline exceeded'); await delay(10); }
}
async function command<T>(args: string[], expected = 0): Promise<T> {
  return new Promise<T>((done, reject) => {
    const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] }); let output = '', errors = '';
    const timer = setTimeout(() => child.kill('SIGKILL'), 60000);
    child.stdout.on('data', bytes => { output += bytes; }); child.stderr.on('data', bytes => { errors += bytes; }); child.once('error', reject);
    child.once('exit', (code, signal) => { clearTimeout(timer); try { assert.equal(signal, null); assert.equal(code, expected, errors); cliRuns++; done(JSON.parse(code === 0 ? output : errors) as T); } catch (error) { reject(error); } });
  });
}
async function admin<T = JsonObject>(path: string, name: string, input?: JsonObject, expected = 0): Promise<T> {
  const args = ['dist/tools/admin.js', '--config', path, name], file = join(f.directory, `backup-input-${randomUUID()}.json`);
  if (input) { await fs.writeFile(file, JSON.stringify(input), { mode: 0o600 }); args.push('--input-file', file); }
  try { return await command<T>(args, expected); } finally { if (input) await fs.unlink(file); }
}
const recovery = <T = JsonObject>(path: string, action: string, snapshotId?: string, expected = 0) => command<T>(
  ['dist/tools/recovery.js', '--config', path, action, ...(snapshotId ? ['--snapshot', snapshotId] : [])], expected);
interface Service { child: ChildProcess; ready(held?: boolean): Promise<void>; stop(): Promise<void>; output(): string }
const services: Service[] = [];
function launch(path: string, label: string): Service {
  const child = spawn(process.execPath, ['dist/server/main.js', '--config', path], { stdio: ['ignore', 'pipe', 'pipe'] }); let logs = '', exited = false;
  child.stdout.on('data', bytes => { logs = (logs + bytes).slice(-1024 * 1024); }); child.stderr.on('data', bytes => { logs = (logs + bytes).slice(-1024 * 1024); });
  const done = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolveExit, reject) => { child.once('error', reject); child.once('exit', (code, signal) => { exited = true; resolveExit({ code, signal }); }); });
  const value = { child, ready: async (held = false) => { await until(() => exited || logs.includes(held ? 'SERVER_MAINTENANCE' : 'SERVER_LISTENING')); assert(!exited, logs); assert(logs.includes('ADMIN_READY')); if (held) assert(!logs.includes('SERVER_READY')); },
    stop: async () => { if (!exited) child.kill('SIGTERM'); await until(() => exited, 23000).catch(() => child.kill('SIGKILL'));
      assert.deepEqual(await done, { code: 0, signal: null }); await fs.writeFile(join(f.directory, `${label}.log`), logs, { mode: 0o600 }); }, output: () => logs };
  services.push(value); return value;
}
async function connect(username: string, password: string, selectedTrust = trust) {
  const session = new SessionClient(undefined, { enableResume: true, enableKeyAuth: true }); sessions.push(session);
  await session.connect({ host: config.host, port: config.port, servername: 'localhost', trust: selectedTrust }); await session.loginPassword(username, password);
  const engine = new TransferClient(session); engines.push(engine); return { session, engine };
}
const password = randomBytes(24).toString('base64url'), oldSafetyPassword = randomBytes(24).toString('base64url'), newSafetyPassword = randomBytes(24).toString('base64url');
const pair = generateKeyPairSync('ed25519'); let rotated: Awaited<ReturnType<typeof createTlsFixture>> | undefined;
try {
  const source = launch(sourceConfig, 'backup-source'); await source.ready();
  await admin(sourceConfig, 'users.resetPassword', { userId: f.users[0]!.userId, password });
  const subjects: { userId: string; username: string }[] = [];
  for (const name of ['backup-disabled', 'backup-password', 'backup-key', 'backup-acl']) {
    const value = await admin<{ user: { userId: string; username: string } }>(sourceConfig, 'users.create', { username: name, password: oldSafetyPassword }); subjects.push(value.user);
    await admin(sourceConfig, 'acl.replace', { userId: value.user.userId, rules: [{ userId: value.user.userId, resourceKind: 'directory', resourceId: f.root.dirId,
      actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  }
  const key = (await admin<{ key: { keyId: string; fingerprint: string } }>(sourceConfig, 'keys.register', { userId: subjects[2]!.userId,
    publicKey: pair.publicKey.export({ type: 'spki', format: 'pem' }).toString() })).key;
  const client = await connect(f.users[0]!.username, password), serverIdentity = client.session.acquireTransferChannel().serverIdentity!;
  const uploads = [0, 1].map(n => f.openSource().then(file => client.engine.upload(file, f.root.dirId, `backup-real-upload-${n}.bin`, { hashPool: f.hashes })));
  const uploading = await Promise.all(uploads); for (const handle of uploading) void handle.done.catch(() => {});
  const parent = await fs.stat(f.directory, { bigint: true });
  const downloads = [0, 1].map(n => {
    const selection = { destinationPath: join(f.directory, `backup-real-download-${n}.bin`), parentIdentity: { dev: String(parent.dev), ino: String(parent.ino) } };
    const options = { profileId: randomUUID(), serverIdentity, hashPool: f.hashes }; let binding: DownloadBinding | undefined;
    const handle = client.engine.download(f.seed.file!, selection, { ...options, onBinding: async value => { binding = value; } }); void handle.done.catch(() => {});
    return { handle, selection, options, binding: () => { assert(binding); return binding; } };
  });
  await until(() => [...uploading, ...downloads.map(value => value.handle)].every(handle => handle.snapshot().durableOffset > 0));
  const ids = [...uploading, ...downloads.map(value => value.handle)].map(handle => handle.snapshot().transferId!);
  assert.equal((await admin(sourceConfig, 'backup.start', { path: '/forbidden' }, 1)).code, 'ADMIN_BAD_INPUT');
  const began = performance.now(); const job = (await admin<{ job: { jobId: string } }>(sourceConfig, 'backup.start')).job;
  interface Job { phase: string; running: boolean; code: string; durationMs: number; result: { snapshot: { snapshotId: string; uploads: number; objects: number; bytes: number } } }
  let status!: Job;
  await until(async () => { backupStatusPolls++; status = (await admin<{ job: Job }>(sourceConfig, 'backup.status', { jobId: job.jobId })).job; return !status.running; }, 60000);
  assert.equal(status.phase, 'COMPLETED'); assert.equal(status.code, 'OK'); assert.equal(status.result.snapshot.uploads, 2);
  const backupWallMs = Math.round(performance.now() - began), snapshotId = status.result.snapshot.snapshotId, snapshotRoot = join(backupDir, snapshotId);
  const snapshotHeader = JSON.parse((await fs.readFile(join(snapshotRoot, 'manifest.jsonl'), 'utf8')).split('\n')[0]!) as Omit<SnapshotManifest, 'entries'>;
  assert.equal(snapshotHeader.securityCheckpoint.sequence, 10);
  await Promise.all([...uploading.map(handle => handle.done.catch(() => null)), ...downloads.map(value => value.handle.done.catch(() => null))]);
  const savedDb = new Sqlite(join(snapshotRoot, 'data/metadata/metadata.db'), { readonly: true });
  let saved: { id: string; direction: string; durable_offset: number; connection_id: string | null }[];
  try { saved = (savedDb.prepare('SELECT id,direction,durable_offset,connection_id FROM transfers').all() as typeof saved).filter(row => ids.includes(row.id));
    assert.equal(saved.length, 4); assert(saved.every(row => row.connection_id === null && row.durable_offset > 0)); }
  finally { savedDb.close(); }
  await admin(sourceConfig, 'users.setEnabled', { userId: subjects[0]!.userId, enabled: false });
  await admin(sourceConfig, 'users.setEnabled', { userId: subjects[0]!.userId, enabled: true });
  await admin(sourceConfig, 'users.resetPassword', { userId: subjects[1]!.userId, password: newSafetyPassword });
  await admin(sourceConfig, 'keys.revoke', { userId: subjects[2]!.userId, keyId: key.keyId });
  await admin(sourceConfig, 'acl.replace', { userId: subjects[3]!.userId, rules: [{ userId: subjects[3]!.userId, resourceKind: 'directory', resourceId: f.root.dirId,
    actions: ['LIST'], effect: 'ALLOW', inherit: true }] });
  const safety = await admin(sourceConfig, 'security.status'); assert.equal(safety.sequence, 20);
  await admin(sourceConfig, 'files.retire', { fileId: f.seed.file!.fileId });
  assert.equal(await fileSha256(join(snapshotRoot, 'data/objects', f.seed.file!.objectId.slice(0, 2), f.seed.file!.objectId)), f.digest);
  await source.stop();
  for (const engine of engines) await engine.close(); for (const session of sessions) session.disconnect();
  const candidate: ServerConfig = { ...config, dataDir: join(f.directory, 'restored-candidate'), adminSocketFile: join(socketRoot, 'candidate.sock') };
  const candidateConfig = join(f.directory, 'candidate.json'); await fs.writeFile(candidateConfig, JSON.stringify(candidate), { mode: 0o600 });
  const bad: ServerConfig = { ...candidate, dataDir: join(f.directory, 'rejected-target') }, badConfig = join(f.directory, 'rejected.json');
  await fs.writeFile(badConfig, JSON.stringify(bad), { mode: 0o600 });
  const object = join(snapshotRoot, 'data/objects', f.seed.file!.objectId.slice(0, 2), f.seed.file!.objectId), originalByte = Buffer.alloc(1);
  const mutation = await fs.open(object, 'r+'); try { await mutation.read(originalByte, 0, 1, 0); await mutation.write(Buffer.from([originalByte[0]! ^ 1]), 0, 1, 0); await mutation.sync(); } finally { await mutation.close(); }
  assert.equal((await recovery(badConfig, 'restore', snapshotId, 1)).code, 'BACKUP_INVALID_SNAPSHOT');
  const repair = await fs.open(object, 'r+'); try { await repair.write(originalByte, 0, 1, 0); await repair.sync(); } finally { await repair.close(); }
  const completePath = join(snapshotRoot, 'COMPLETE.json'), complete = await fs.readFile(completePath); await fs.unlink(completePath);
  await recovery(badConfig, 'restore', snapshotId, 1); await fs.writeFile(completePath, complete, { mode: 0o600 });
  const manifestPath = join(snapshotRoot, 'manifest.jsonl'), manifest = await fs.readFile(manifestPath), lines = manifest.toString('utf8').trimEnd().split('\n'); lines.push(lines[1]!);
  const duplicate = Buffer.from(lines.join('\n') + '\n'); await fs.writeFile(manifestPath, duplicate);
  await fs.writeFile(completePath, JSON.stringify({ version: 1, snapshotId, manifestSha256: createHash('sha256').update(duplicate).digest('hex') }) + '\n');
  assert.equal((await recovery(badConfig, 'restore', snapshotId, 1)).code, 'BACKUP_INVALID_SNAPSHOT');
  await fs.writeFile(manifestPath, manifest); await fs.writeFile(completePath, complete);
  const alias = join(f.directory, 'preserved-snapshot-alias'); await fs.link(object, alias);
  assert.equal((await recovery(badConfig, 'restore', snapshotId, 1)).code, 'BACKUP_UNSAFE_PATH'); assert.equal(await fileSha256(alias), f.digest); await fs.unlink(alias);
  const wrongDir = join(f.directory, 'wrong-security'), wrongLedger = await SecurityReceipts.open(wrongDir); await wrongLedger.close();
  await fs.writeFile(badConfig, JSON.stringify({ ...bad, securityStateDir: wrongDir }), { mode: 0o600 });
  assert.equal((await recovery(badConfig, 'restore', snapshotId, 1)).code, 'RECEIPT_CHECKPOINT_MISMATCH');
  await assert.rejects(fs.stat(bad.dataDir), { code: 'ENOENT' });
  const restored = await recovery<RestoreCompleted>(candidateConfig, 'restore', snapshotId); assert.equal(restored.maintenanceRequired, true); assert.equal(restored.changes.disabledUsers, 2);
  assert.equal(restored.changes.passwordsDestroyed, 1); assert.equal(restored.changes.revokedKeys, 1); assert.equal(restored.changes.aclReplacements, 1); assert.equal(restored.securityCheckpoint.sequence, 20);
  assert.equal((await recovery(candidateConfig, 'restore', snapshotId, 1)).code, 'RESTORE_TARGET_EXISTS');
  const held = launch(candidateConfig, 'backup-candidate-held'); await held.ready(true); assert.equal((await admin(candidateConfig, 'health')).phase, 'MAINTENANCE');
  assert.equal((await recovery(candidateConfig, 'verify', undefined, 1)).code, 'RECEIPT_IN_USE'); await assert.rejects(connect(f.users[0]!.username, password)); await held.stop();
  const checked = await recovery<RestoreChecked>(candidateConfig, 'verify'); assert.equal(checked.objects, 1); assert.equal(checked.uploads, 2); assert.equal(checked.activated, false);
  const trial: ServerConfig = { ...candidate, dataDir: join(f.directory, 'isolated-trial'), adminSocketFile: join(socketRoot, 'trial.sock') };
  const trialConfig = join(f.directory, 'trial.json'); await fs.writeFile(trialConfig, JSON.stringify(trial), { mode: 0o600 });
  await recovery(trialConfig, 'restore', snapshotId); await recovery(trialConfig, 'verify'); await recovery(trialConfig, 'activate');
  const trialService = launch(trialConfig, 'backup-trial'); await trialService.ready();
  const fresh = await connect(f.users[0]!.username, password); assert.equal(fresh.session.acquireTransferChannel().serverIdentity, serverIdentity);
  for (const [subject, secret] of [[subjects[0]!, oldSafetyPassword], [subjects[1]!, oldSafetyPassword], [subjects[1]!, newSafetyPassword]] as const) await assert.rejects(connect(subject.username, secret), { code: 'AUTH_FAILED' });
  const revoked = new SessionClient(undefined, { enableKeyAuth: true }); sessions.push(revoked); await revoked.connect({ host: config.host, port: config.port, servername: 'localhost', trust });
  await assert.rejects(revoked.loginKey({ username: subjects[2]!.username, userId: subjects[2]!.userId, ...key, sign: async message => sign(null, message, pair.privateKey) }), { code: 'AUTH_FAILED' }); revoked.disconnect();
  const restricted = await connect(subjects[3]!.username, oldSafetyPassword); await restricted.session.listDirectory({ dirId: f.root.dirId });
  const denied = restricted.engine.upload(await f.openSource(), f.root.dirId, 'must-not-write.bin', { hashPool: f.hashes });
  // Initial catalog authorization hides resources lacking the requested action.
  // LIST just succeeded, so this exact refusal proves WRITE remains unavailable.
  await assert.rejects(denied.done, { code: 'RESOURCE_NOT_FOUND' }); assert.equal(denied.snapshot().transferId, null);
  await admin(trialConfig, 'users.setBandwidth', { userId: f.users[0]!.userId, uploadBps: 33554432, downloadBps: 33554432 });
  const uploadingAgain = [];
  for (const id of ids.slice(0, 2)) { const task = await fresh.engine.taskStatus(id); assert(task.direction === 'upload'); uploadingAgain.push(fresh.engine.resumeUpload(await f.openSource(), { task, userId: f.users[0]!.userId, serverIdentity }, { hashPool: f.hashes }).done); }
  const downloadingAgain = downloads.map(item => fresh.engine.resumeDownload(item.selection, item.binding(), item.options).done);
  const [completedUploads, completedDownloads] = await Promise.all([Promise.all(uploadingAgain), Promise.all(downloadingAgain)]);
  assert(completedUploads.every(task => task.state === 'COMPLETED')); assert(completedDownloads.every(value => value.task.state === 'COMPLETED' && value.receiptAcknowledged));
  for (const task of completedUploads) assert.equal(await fileSha256(join(trial.dataDir, 'objects', task.file!.objectId.slice(0, 2), task.file!.objectId)), f.digest);
  for (const item of downloads) assert.equal(await fileSha256(item.selection.destinationPath), f.digest);
  for (const session of sessions) session.disconnect(); await trialService.stop();
  // A distinct current external leaf demonstrates that old CA/receipt identity
  // cannot silently win over the operator-selected configuration and CRL.
  rotated = await createTlsFixture(); const rotatedTrust = createClientTrust({ ca: rotated.ca, crl: rotated.validCrl });
  const trustConfig: ServerConfig = { ...trial, dataDir: join(f.directory, 'trust-trial'), certFile: join(rotated.directory, 'server.pem'), keyFile: join(rotated.directory, 'server.key'), adminSocketFile: join(socketRoot, 'trust.sock') };
  const trustPath = join(f.directory, 'trust-trial.json'); await fs.writeFile(trustPath, JSON.stringify(trustConfig), { mode: 0o600 });
  const identityHash = await fileSha256(trustConfig.keyFile); await recovery(trustPath, 'restore', snapshotId); await recovery(trustPath, 'activate');
  const trustService = launch(trustPath, 'backup-trust-trial'); await trustService.ready(); await assert.rejects(connect(f.users[0]!.username, password, trust));
  const rotatedClient = await connect(f.users[0]!.username, password, rotatedTrust); assert.notEqual(rotatedClient.session.acquireTransferChannel().serverIdentity, serverIdentity);
  const task = await rotatedClient.engine.taskStatus(ids[0]!); assert(task.direction === 'upload'); const selected = await f.openSource();
  try { assert.throws(() => rotatedClient.engine.resumeUpload(selected, { task, userId: f.users[0]!.userId, serverIdentity }, { hashPool: f.hashes }), { code: 'RESUME_IDENTITY_MISMATCH' }); } finally { await selected.close(); }
  await assert.rejects(connect(f.users[0]!.username, password, createClientTrust({ ca: rotated.ca, crl: rotated.revokedCrl })));
  assert.equal(await fileSha256(trustConfig.keyFile), identityHash); for (const session of sessions) session.disconnect(); await trustService.stop();
  // The candidate was never opened to users while its isolated samples ran.
  // Activation repeats the complete local checks before the explicit switch.
  const activation = await recovery<RestoreChecked>(candidateConfig, 'activate'); assert.equal(activation.activated, true);
  const finalStarted = performance.now(), final = launch(candidateConfig, 'backup-final'); await final.ready();
  await admin(candidateConfig, 'users.setBandwidth', { userId: f.users[0]!.userId, uploadBps: 33554432, downloadBps: 33554432 });
  const finalClient = await connect(f.users[0]!.username, password), finalDestination = join(f.directory, 'candidate-independent-download.bin');
  const downloaded = await finalClient.engine.download(f.seed.file!, { destinationPath: finalDestination, parentIdentity: { dev: String(parent.dev), ino: String(parent.ino) } },
    { profileId: randomUUID(), serverIdentity, hashPool: f.hashes }).done;
  assert.equal(downloaded.receiptAcknowledged, true); assert.equal(await fileSha256(finalDestination), f.digest); assert.equal((await admin(candidateConfig, 'health')).healthy, true);
  const finalStartupMs = Math.round(performance.now() - finalStarted);
  await admin(candidateConfig, 'users.setEnabled', { userId: subjects[3]!.userId, enabled: false });
  for (const session of sessions) session.disconnect(); await final.stop();
  const restarted = launch(candidateConfig, 'backup-final-restart'); await restarted.ready(); assert.equal((await admin(candidateConfig, 'security.status')).sequence, 22);
  assert.equal((await admin(candidateConfig, 'health')).healthy, true); const again = await connect(f.users[0]!.username, password); await again.session.logout(); await restarted.stop();
  for (const service of services) assert.throws(() => process.kill(service.child.pid!, 0), { code: 'ESRCH' });
  for (const name of ['candidate.sock', 'trial.sock', 'trust.sock']) await assert.rejects(fs.stat(join(socketRoot, name)), { code: 'ENOENT' });
  assert.equal(cliRuns - backupStatusPolls, 41);
  const evidence = { schemaVersion: 1, stage: 'g5c4-production', status: 'passed', startedAt, finishedAt: new Date().toISOString(),
    observed: { cliRuns, backupStatusPolls, fixedCliRuns: cliRuns - backupStatusPolls, builtServerRuns: services.length, actualFourTlsTasks: 4, savedOffsets: saved.map(row => row.durable_offset), datasetObjectBytes: f.size,
      snapshotBytes: status.result.snapshot.bytes, backupWindowMs: status.durationMs, backupCommandWallMs: backupWallMs, restoreBytes: restored.bytes, restoreMs: restored.durationMs,
      activationMs: activation.durationMs, candidateStartupAndIndependentDownloadMs: finalStartupMs, snapshotCheckpointSequence: snapshotHeader.securityCheckpoint.sequence, currentReplaySequence: 20, finalReceiptSequence: 22,
      disabledThenEnabledStillDenied: true, oldAndPostSnapshotPasswordRefused: true, revokedKeyRefused: true, tightenedAclWriteRefused: true,
      snapshotIndependentAfterRetirement: true, candidateHeldBeforeSamples: true, liveLedgerRefused: true, allPayloadsAndPolicyVerified: true,
      isolatedTrialFourResumesCompleted: true, independentObjectAndDownloadDigests: true, downloadReceiptsAcknowledged: true,
      corruptedPartialManifestLinkWrongLedgerAndExistingTargetRefused: true, currentExternalIdentityPreserved: true,
      oldCaRefusedAfterLeafChange: true, currentCrlRevocationRefused: true, oldReceiptIdentityRefusedAfterLeafChange: true,
      explicitCandidateSwitchAfterSamples: true, activatedRestartAllowsLaterReceipts: true, finalHealth: true, allProcessesExited: true, socketsRemoved: true },
    scope: 'Actual dist service/admin/recovery CLI with private fixtures. Candidate stays held while a separately restored isolated trial exercises real authentication, permissions, four nonzero resumptions and independent hashes. A separate changed-leaf trial proves current external trust and CRL refusal and intentionally refuses old resume receipts. The final candidate is activated only after those samples and a fresh complete local verification; startup/download and later safety-receipt restart are observed. Durations describe this reference dataset, not arbitrary-size guarantees. Two-hour runtime, real ten-minute cleanup tick and final image/report/video remain separate.' };
  await fs.writeFile('.runtime/g5c4-production-evidence.json', JSON.stringify(evidence, null, 2) + '\n', { mode: 0o600 });
  process.stdout.write(`G5C4_PRODUCTION_EVIDENCE ${JSON.stringify(evidence)}\n`);
} finally {
  for (const session of sessions) session.disconnect(); await Promise.allSettled(engines.map(engine => engine.close()));
  for (const service of services) await service.stop(); await rotated?.cleanup(); await f.close(); await fs.rm(socketRoot, { recursive: true, force: true });
}
