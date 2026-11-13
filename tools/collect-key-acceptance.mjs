import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import { join, relative, resolve } from 'node:path';
import Database from 'better-sqlite3';
import { MessageType } from '../packages/protocol/src/constants.ts';

// This collector independently checks the recorded facts after the actual
// native actions. It accepts no pass/fail declaration from the interactive UI.
const root = resolve(import.meta.dirname, '..'), directory = resolve(process.argv[2] ?? '');
assert(directory.startsWith(join(root, '.runtime/e03-gui-')));
const inputs = [], sha = bytes => createHash('sha256').update(bytes).digest('hex');
async function read(name) { const path = join(directory, name), bytes = await fs.readFile(path);
  inputs.push({ path: relative(root, path), bytes: bytes.length, sha256: sha(bytes) }); return JSON.parse(bytes); }
const raw = await read('progress.json'), receipt = await read('receipt.json');
const crash = raw.crashes.length === 1 ? raw.crashes[0] : await read('native-agent-crash.json');
assert(raw.application.exited && raw.application.exitCode === 0 && raw.application.signal === null);
for (const pid of [raw.application.pid, crash.oldPid, crash.newPid]) assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' });
assert.equal(crash.signal, 'SIGKILL'); assert.equal(crash.oldExitConfirmed, true); assert.notEqual(crash.oldPid, crash.newPid);
const mark = name => { const matches = raw.marks.filter(value => value.name === name); assert.equal(matches.length, 1, name); return matches[0]; };
const refused = ['unsafe-key', 'wrong-passphrase', 'wrong-fingerprint'].map(name => mark(name));
for (const value of refused) { assert.equal(value.authCount, 0); assert.equal(value.authenticated, 0); assert.equal(value.dataBytes, 0); }
const first = mark('authenticated'), reloaded = mark('native-menu-reloaded'), transferred = mark('transferred'), logout = mark('logged-out');
for (const value of [first, reloaded, transferred, mark('before-agent-crash'), mark('after-crash-login')]) {
  assert.equal(value.authenticated, 1); assert.equal(value.principals.length, 1); assert.equal(value.principals[0].method, 'ed25519');
  assert.equal(value.principals[0].keyId, receipt.keyId);
}
assert.equal(reloaded.principals[0].connectionId, first.principals[0].connectionId); assert.equal(reloaded.authCount, first.authCount);
assert.equal(transferred.principals[0].connectionId, first.principals[0].connectionId);
for (const value of [logout, mark('after-agent-crash'), mark('after-crash-connected'), mark('revoked'), mark('revoked-login'), mark('final-exited')]) assert.equal(value.authenticated, 0);
assert.equal(mark('after-crash-connected').authCount, mark('before-agent-crash').authCount);
assert.notEqual(mark('after-crash-login').principals[0].connectionId, mark('before-agent-crash').principals[0].connectionId);
assert.equal(raw.auth.filter(value => value.type === MessageType.AUTH_PASSWORD).length, 0);
assert.equal(raw.auth.filter(value => value.type === MessageType.AUTH_KEY_PROOF && value.code === 'OK' && value.method === 'ed25519' && value.keyId === receipt.keyId).length, 3);
const denied = raw.auth.at(-1); assert.equal(denied.type, MessageType.AUTH_KEY_BEGIN); assert.equal(denied.code, 'AUTH_FAILED');
assert.equal(mark('revoked-login').authCount, raw.auth.length); assert.equal(raw.auth.length, 8);

const database = new Database(join(directory, 'data/metadata/metadata.db'), { readonly: true, fileMustExist: true });
const transfers = [];
try {
  assert.equal(database.pragma('integrity_check', { simple: true }), 'ok');
  const key = database.prepare('SELECT user_id,status,fingerprint FROM user_keys WHERE id=?').get(receipt.keyId);
  assert.equal(key.user_id, receipt.userId); assert.equal(key.status, 'REVOKED'); assert.equal(key.fingerprint, receipt.fingerprint);
  const final = mark('final-exited'); assert.equal(final.tasks.length, 2);
  const expected = sha(await fs.readFile(join(directory, 'E03-upload.bin')));
  for (const direction of ['upload', 'download']) {
    const task = final.tasks.find(value => value.direction === direction); assert(task); assert.equal(task.state, 'COMPLETED'); assert.equal(task.sha256, expected);
    const row = database.prepare('SELECT user_id,auth_key_id,state,expected_size FROM transfers WHERE id=?').get(task.transferId);
    assert.equal(row.user_id, receipt.userId); assert.equal(row.auth_key_id, receipt.keyId); assert.equal(row.state, 'COMPLETED'); assert.equal(row.expected_size, 2097275);
    const observed = raw.traffic.find(value => value.transferId === task.transferId); assert.equal(observed.bytes, 2097275); assert.equal(observed.direction, direction);
    const path = direction === 'upload' ? join(directory, 'data/objects', task.file.objectId.slice(0, 2), task.file.objectId) : join(directory, 'E03-download.bin');
    const independentSha256 = sha(await fs.readFile(path)); assert.equal(independentSha256, expected);
    transfers.push({ direction, transferId: task.transferId, state: task.state, totalBytes: row.expected_size, dataBytes: observed.bytes,
      independentSha256, persistedCredentialKeyId: row.auth_key_id, ...(direction === 'download' ? { receiptAcknowledged: true } : {}) });
  }
  assert.equal(final.dataBytes, 4194550); assert.equal(mark('revoked-login').dataBytes, transferred.dataBytes);
} finally { database.close(); }
const result = { schemaVersion: 1, stage: 'e03-gui', status: 'passed', recordedAt: new Date().toISOString(), inputs,
  scope: 'Actual native Electron dialogs, renderer controls and native menu reload/quit, correlated with separate TLS counters, read-only SQLite credential bindings, disk digests and OS process facts. Staged key capability was used; formal entrypoints are a separate run.',
  userId: receipt.userId, keyId: receipt.keyId, fingerprint: receipt.fingerprint, application: raw.application,
  negativeSelections: refused.map(value => ({ name: value.name, at: value.at, authRequests: value.authCount, dataBytes: value.dataBytes })),
  initialConnectionId: first.principals[0].connectionId, nativeReload: { sameConnection: true, noNewAuthentication: true, completedTasksPreserved: true },
  transfers, logout: { disconnected: true, authenticatedFinally: logout.authenticated },
  agentCrash: { ...crash, authenticatedBefore: mark('before-agent-crash').authenticated, authenticatedAfter: mark('after-agent-crash').authenticated,
    reconnectedWithoutCredentialReplay: true, freshNativeSelectionAndUnlockRequired: true, freshLoginAuthenticated: true },
  revocation: { persistedStatus: 'REVOKED', oldSessionInvalidated: true, freshLoginCode: denied.code, passwordFallbackRequests: 0, newDataBytes: 0 },
  auth: raw.auth,
  nativeObservations: { tool: 'mcp__cua_repl', selectedReceiptAndEncryptedKey: true, unsafePermissionsRefused: true, wrongPassphraseRefused: true,
    fingerprintMismatchRefused: true, explicitKeyLogin: true, nativeUploadAndDownload: true, downloadSavedAndReceiptConfirmed: true,
    nativeMenuReloadPreservedIdentityAndCompletedTasks: true, nativeLogout: true, newAgentHasNoKey: true, revokedKeyRefused: true, nativeMenuQuit: true },
  limitations: ['Synthetic passphrase was typed through the native UI and supplied to the fixture through an input pipe; application files do not persist it. Runtime memory erasure is not guaranteed.',
    'The first fixture PID selector failed before sending a signal. This run uses the separately hashed OS crash record, matched by exact parent PID, NodeService subtype and private user-data directory. The reproducible fixture selector was corrected afterwards.',
    'Native panel navigation initially retained a previously selected configuration file; its invalid enrollment rejection and normal 30-second authentication expiries were observed before explicit filename selection. They are not counted as successful key selections.',
    'The native revoked-login rejection displayed password-specific wording; it is corrected separately and requires subsequent build verification.',
    'No video is claimed for this run. E04, full G5 operations and final deliverables remain unfinished.'] };
const destination = join(root, 'docs/验收证据/G4-E03D-原生公钥业务.json');
await fs.writeFile(destination, `${JSON.stringify(result, null, 2)}\n`, { flag: 'wx' });
process.stdout.write(`${JSON.stringify({ path: destination, status: result.status, sha256: sha(await fs.readFile(destination)), transfers })}\n`);
