import { context, fs, join, assert, delay, until, randomUUID, fileSha } from './common.mjs';
const c = await context((await fs.readFile(process.env.SFT_ACCEPTANCE_CONTEXT_FILE ?? '.runtime/g5e-current-context.txt', 'utf8')).trim());
const ref = JSON.parse(await fs.readFile(join(c.directory, 'baseline-reference.json'), 'utf8'));
const startedAt = new Date().toISOString(), command = '五个独立用户真实TLS并发：4上传 + 1下载，64KiB/s，非零重叠保持15秒';
await fs.writeFile(join(c.directory, 'video-command.json'), JSON.stringify({ command, startedAt }), { mode: 0o600 });
await fs.writeFile(join(c.directory, 'video-command.log'), '正在等待五个独立主体同时产生非零持久进度。\n', { mode: 0o600 });
try {
  await c.start(); const peers = await Promise.all(c.accounts.map((_, i) => c.connect(i)));
  for (const user of ref.users) await c.admin('users.setBandwidth', { userId: user.userId, uploadBps: 65536, downloadBps: 65536 });
  const uploads = await Promise.all(peers.slice(0, 4).map(async (p, i) => p.engine.upload(await c.openSource(ref.source.path), ref.roots[i], `录屏五用户-${i}-${randomUUID()}.bin`, { hashPool: c.hashes })));
  const selection = await c.selection('visible-five'), eve = peers[4];
  const down = eve.engine.download(ref.seed, selection, { hashPool: c.hashes, profileId: c.profile.id, serverIdentity: eve.session.acquireTransferChannel().serverIdentity });
  const handles = [...uploads, down]; for (const h of handles) void h.done.catch(() => {});
  await until(() => handles.every(h => h.snapshot().durableOffset > 0));
  const overlapStart = Date.now(), before = handles.map(h => h.snapshot()); await delay(15000);
  const after = handles.map(h => h.snapshot()), active = await c.admin('health');
  assert(active.tasks.activeTasks >= 5); assert(after.every((p, i) => p.durableOffset > before[i].durableOffset && p.state !== 'COMPLETED'));
  const observedMs = Date.now() - overlapStart;
  for (const user of ref.users) await c.admin('users.setBandwidth', { userId: user.userId, uploadBps: 16 * 1024 ** 2, downloadBps: 16 * 1024 ** 2 });
  for (const task of await Promise.all(uploads.map(h => h.done))) { assert.equal(task.state, 'COMPLETED'); assert.equal(await c.objectDigest(task.file.objectId), ref.source.sha256); }
  const result = await down.done; assert.equal(result.task.state, 'COMPLETED'); assert.equal(result.receiptAcknowledged, true);
  assert.equal(await fileSha(selection.destinationPath), ref.source.sha256);
  const evidence = { schemaVersion: 1, status: 'passed', imageId: c.imageId, startedAt, finishedAt: new Date().toISOString(), independentUsers: 5, directions: { uploads: 4, downloads: 1 }, bandwidthBps: 65536, nonzeroOverlapMs: observedMs,
    snapshots: after.map((p, i) => ({ userId: ref.users[i].userId, transferId: p.transferId, direction: p.direction, beforeDurable: before[i].durableOffset, afterDurable: p.durableOffset, stateDuringOverlap: p.state })),
    completed: 5, independentObjectAndDownloadHashes: true, downloadReceiptAcknowledged: true, sha256: ref.source.sha256 };
  await c.record('five-visible-evidence', evidence);
  const output = JSON.stringify({ status: 'passed', independentUsers: 5, completed: 5, nonzeroOverlapMs: observedMs, independentHashesAndReceipt: true });
  await fs.writeFile(join(c.directory, 'video-command.log'), output + '\n', { mode: 0o600 });
  await fs.writeFile(join(c.directory, 'video-command.json'), JSON.stringify({ command, startedAt, finishedAt: new Date().toISOString(), code: 0 }), { mode: 0o600 });
  console.log(output); await delay(5000); await c.close(); await c.stop();
} finally { await c.close(); }
