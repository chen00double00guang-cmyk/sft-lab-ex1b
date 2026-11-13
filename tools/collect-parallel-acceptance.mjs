import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import fs from 'node:fs/promises';
import { join, relative, resolve } from 'node:path';

// Archive independently recorded facts after native actions observed in this chat.
const root = resolve(import.meta.dirname, '..'), directory = resolve(process.argv[2] ?? '');
assert(directory.startsWith(join(root, '.runtime/e02-gui-')));
const sourcePath = join(directory, 'evidence.json'), data = await fs.readFile(sourcePath), raw = JSON.parse(data);
const sha = value => createHash('sha256').update(value).digest('hex');
assert.equal(raw.status, 'passed'); assert.equal(raw.stage, 'e02-gui');
assert.equal(raw.applications.length, 1);
assert(raw.applications.every(value => value.exited && value.exitCode === 0 && value.signal === null));
for (const value of raw.applications) assert.throws(() => process.kill(value.pid, 0), { code: 'ESRCH' });
const mark = name => { const matches = raw.marks.filter(value => value.name === name); assert.equal(matches.length, 1); return matches[0]; };
const four = mark('four-active'), cancelled = mark('cancelled-one'), final = mark('final-exited');
assert.equal(four.tasks.length, 4); assert.equal(new Set(four.tasks.map(task => task.transferId)).size, 4);
assert.equal(four.tasks.filter(task => task.direction === 'upload').length, 2);
assert(four.tasks.every(task => task.state === 'TRANSFERRING' && BigInt(task.durableOffset) > 0n && BigInt(task.durableOffset) < BigInt(task.size)));
const connections = four.tasks.map(task => raw.responses.find(value => value.task.transferId === task.transferId)?.connectionId);
assert(connections.every(value => typeof value === 'string')); assert.equal(new Set(connections).size, 1);
assert.equal(raw.cancelled.state, 'CANCELLED');
assert.equal(cancelled.tasks.find(value => value.transferId === raw.cancelled.transferId)?.state, 'CANCELLED');
assert(cancelled.tasks.filter(value => value.transferId !== raw.cancelled.transferId).every(value => value.state === 'TRANSFERRING'));
assert.equal(raw.completed.length, 3);
for (const row of raw.completed) {
  assert.equal(row.state, 'COMPLETED'); assert.equal(row.dataBytes, row.totalBytes);
  const task = final.tasks.find(value => value.transferId === row.transferId); assert.equal(task?.state, 'COMPLETED');
  assert.equal(task.sha256, row.independentSha256); assert(row.dataBytes > cancelled.data.find(value => value.transferId === row.transferId).bytes);
  const path = row.direction === 'upload'
    ? join(directory, 'data/objects', task.file.objectId.slice(0, 2), task.file.objectId)
    : join(directory, 'downloads', row.name.replace('.bin', '-result.bin'));
  const hash = createHash('sha256'); for await (const chunk of createReadStream(path)) hash.update(chunk);
  assert.equal(hash.digest('hex'), row.independentSha256);
}
assert.equal(final.tasks.find(value => value.transferId === raw.cancelled.transferId)?.file, null);
const result = { schemaVersion: 1, stage: 'e02-gui', status: 'passed', recordedAt: new Date().toISOString(), scope: raw.scope,
  input: { path: relative(root, sourcePath), bytes: data.length, sha256: sha(data) },
  userId: raw.userId, connectionId: connections[0], applications: raw.applications,
  simultaneous: { at: four.at, tasks: four.tasks.map(task => ({ transferId: task.transferId, operationId: task.clientOperationId,
    direction: task.direction, name: task.name, state: task.state, durableBytes: Number(task.durableOffset), totalBytes: Number(task.size) })) },
  cancellation: { at: cancelled.at, ...raw.cancelled, peers: cancelled.tasks.filter(task => task.transferId !== raw.cancelled.transferId)
    .map(task => ({ transferId: task.transferId, state: task.state, durableBytes: Number(task.durableOffset), dataBytes: cancelled.data.find(value => value.transferId === task.transferId).bytes })) },
  completed: raw.completed, traffic: raw.traffic,
  nativeObservations: { tool: 'mcp__cua_repl', nativeSourceDialogs: 2, nativeDestinationDialogs: 2,
    simultaneousIndependentProgress: true, cancelSecondUpload: true, otherThreeCompleted: true,
    bothDownloadReceiptsConfirmed: true, rendererReloadPreserved: true, nativeNormalExit: true,
    scope: 'Native accessibility observations in this chat; correlated with separately recorded wire/SQLite/disk/process facts. No video claimed.' },
  limitations: ['Controlled outgoing delays keep concurrent tasks observable and are not E04 bandwidth enforcement.',
    'Native GUI and frozen automated regression are distinct runs; the frozen check separately hashes this record.'] };
const path = join(root, 'docs/验收证据/G4-E02-原生图形并行.json');
await fs.writeFile(path, `${JSON.stringify(result, null, 2)}\n`, { flag: 'wx' });
process.stdout.write(`${JSON.stringify({ path, sha256: sha(await fs.readFile(path)), status: result.status })}\n`);
