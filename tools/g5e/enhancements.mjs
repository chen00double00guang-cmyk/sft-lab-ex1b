// G5-E real container acceptance. Run from the repository root with --import tsx.
import { context, assert, fs, join, randomUUID, delay, fileSha, until } from "./common.mjs";
import { generateKeyPairSync, sign } from "node:crypto";
import { bandwidthCapacity } from "../../packages/domain/src/bandwidth.js";
const c = await context((await fs.readFile(process.env.SFT_ACCEPTANCE_CONTEXT_FILE ?? ".runtime/g5e-current-context.txt", "utf8")).trim());
const ref = JSON.parse(await fs.readFile(join(c.directory, "baseline-reference.json"), "utf8"));
const startedAt = (/* @__PURE__ */ new Date()).toISOString(), phases = {};
let stage = "startup", failure, gracefulStop;
const sizes = ref.source.size;
async function upload(peer, name) {
  return peer.engine.upload(await c.openSource(ref.source.path), ref.shared.dirId, name, { hashPool: c.hashes });
}
async function four(peer, label) {
  const serverIdentity = peer.session.acquireTransferChannel().serverIdentity;
  const uploads = await Promise.all([0, 1].map((n) => upload(peer, `${label}-U${n}-${randomUUID()}.bin`)));
  const downloads = await Promise.all([0, 1].map(async (n) => {
    const selection = await c.selection(`${label}-D${n}`);
    let binding;
    const options = { hashPool: c.hashes, profileId: c.profile.id, serverIdentity };
    const handle = peer.engine.download(ref.seed, selection, { ...options, onBinding: async (v) => {
      binding = v;
    } });
    return { selection, options, handle, binding: () => {
      assert(binding);
      return binding;
    } };
  }));
  const handles = [...uploads, ...downloads.map((v) => v.handle)];
  for (const h of handles) void h.done.catch(() => {
  });
  await until(() => handles.every((h) => h.snapshot().durableOffset > 0));
  await delay(1e3);
  const ids = handles.map((h) => h.snapshot().transferId);
  const tasks = await Promise.all(ids.map((id) => peer.engine.taskStatus(id)));
  assert(tasks.every((t) => t.state === "TRANSFERRING" && Number(t.durableOffset) > 0 && Number(t.durableOffset) < sizes));
  return { uploads, downloads, handles, ids, tasks, serverIdentity };
}
async function verifyCompleted(uploadTasks, downloadResults, downloads) {
  for (const t of uploadTasks) {
    assert.equal(t.state, "COMPLETED");
    assert.equal(await c.objectDigest(t.file.objectId), ref.source.sha256);
  }
  for (let i = 0; i < downloadResults.length; i++) {
    assert.equal(downloadResults[i].task.state, "COMPLETED");
    assert.equal(downloadResults[i].receiptAcknowledged, true);
    assert.equal(await fileSha(downloads[i].selection.destinationPath), ref.source.sha256);
  }
}
try {
  await c.start();
  let peer = await c.connect(0);
  const alice = peer.session.snapshot().user.userId;
  const modes = [];
  for (const mode of ["pause-restart", "disconnect", "cancel-one"]) {
    stage = mode;
    await c.admin("users.setBandwidth", { userId: alice, uploadBps: 65536, downloadBps: 65536 });
    const wave = await four(peer, mode);
    const offsets = wave.tasks.map((t) => Number(t.durableOffset));
    if (mode === "pause-restart") {
      const result = await Promise.all(wave.handles.map((h) => h.pause()));
      assert(result.every((v) => v.phase === "PAUSED"));
      assert((await Promise.all(wave.uploads.map((h) => h.done))).every((t) => t.state === "PAUSED"));
      for (const d of wave.downloads) await assert.rejects(d.handle.done, { code: "DOWNLOAD_PAUSED" });
      const task = await peer.engine.taskStatus(wave.ids[0]);
      assert(task.direction === "upload");
      const changedPath = join(c.directory, "changed-source.bin");
      await fs.writeFile(changedPath, Buffer.alloc(sizes, 116), { mode: 384 });
      await assert.rejects(peer.engine.resumeUpload(await c.openSource(changedPath), { task, userId: alice, serverIdentity: wave.serverIdentity }, { hashPool: c.hashes }).done, { code: "SOURCE_CHANGED" });
      const outsider = await c.connect(1);
      await assert.rejects(outsider.engine.taskStatus(wave.ids[0]), { code: "RESOURCE_NOT_FOUND" });
      await c.disconnect(outsider);
      await c.disconnect(peer);
      await c.stop();
      await c.start();
      peer = await c.connect(0);
    } else if (mode === "disconnect") {
      peer.session.disconnect();
      assert((await Promise.allSettled(wave.handles.map((h) => h.done))).every((v) => v.status === "rejected"));
      await c.disconnect(peer);
      peer = await c.connect(0);
      await until(async () => (await Promise.all(wave.ids.map((id) => peer.engine.taskStatus(id)))).every((t) => t.state === "INTERRUPTED"));
    } else {
      assert.equal((await wave.uploads[0].cancel()).phase, "CANCELLED");
      await assert.rejects(wave.uploads[0].done, { code: "TRANSFER_CANCELLED" });
      assert.equal((await peer.engine.taskStatus(wave.ids[0])).state, "CANCELLED");
      const others = await Promise.all(wave.ids.slice(1).map((id) => peer.engine.taskStatus(id)));
      assert(others.every((t) => t.state === "TRANSFERRING"));
    }
    await c.admin("users.setBandwidth", { userId: alice, uploadBps: 16 * 1024 ** 2, downloadBps: 16 * 1024 ** 2 });
    const resumed = mode !== "cancel-one", uploads = await Promise.all(wave.uploads.slice(mode === "cancel-one" ? 1 : 0).map(async (h, i) => {
      if (!resumed) return h.done;
      const task = await peer.engine.taskStatus(wave.ids[i]);
      assert(task.direction === "upload");
      return peer.engine.resumeUpload(await c.openSource(ref.source.path), { task, userId: alice, serverIdentity: wave.serverIdentity }, { hashPool: c.hashes }).done;
    }));
    const downloads = await Promise.all(wave.downloads.map((d) => resumed ? peer.engine.resumeDownload(d.selection, d.binding(), d.options).done : d.handle.done));
    await verifyCompleted(uploads, downloads, wave.downloads);
    modes.push({ mode, offsets, completed: uploads.length + downloads.length, cancelled: mode === "cancel-one" ? 1 : 0, hashesAndReceipts: true });
    await peer.engine.close();
    peer.engine = new peer.engine.constructor(peer.session);
  }
  phases.resumeAndParallel = modes;
  await c.disconnect(peer);
  stage = "public-key";
  const pair = generateKeyPairSync("ed25519"), carol = ref.users[2];
  const enrolled = (await c.admin("keys.register", { userId: carol.userId, publicKey: pair.publicKey.export({ type: "spki", format: "pem" }).toString() })).key;
  const keyPeer = await c.connect(2, false);
  const credential = { username: carol.username, userId: carol.userId, keyId: enrolled.keyId, fingerprint: enrolled.fingerprint, sign: async (bytes) => sign(null, bytes, pair.privateKey) };
  await keyPeer.session.loginKey(credential);
  const seed = await (await upload(keyPeer, `key-auth-${randomUUID()}.bin`)).done;
  assert.equal(seed.state, "COMPLETED");
  assert.equal(await c.objectDigest(seed.file.objectId), ref.source.sha256);
  const keyDownload = await c.selection("key-download");
  const read = await keyPeer.engine.download(ref.seed, keyDownload, { hashPool: c.hashes, profileId: c.profile.id, serverIdentity: keyPeer.session.acquireTransferChannel().serverIdentity }).done;
  assert(read.receiptAcknowledged);
  assert.equal(await fileSha(keyDownload.destinationPath), ref.source.sha256);
  const invalid = await c.connect(2, false);
  await assert.rejects(invalid.session.loginKey({ ...credential, sign: async () => Buffer.alloc(64) }), { code: "AUTH_FAILED" });
  await c.disconnect(invalid);
  const passwordPeer = await c.connect(2);
  await c.admin("users.setBandwidth", { userId: carol.userId, uploadBps: 65536, downloadBps: 65536 });
  const keyWave = await four(keyPeer, "revoked-key");
  await c.admin("keys.revoke", { userId: carol.userId, keyId: enrolled.keyId });
  await until(() => keyPeer.session.snapshot().state === "disconnected");
  assert((await Promise.allSettled(keyWave.handles.map((h) => h.done))).every((v) => v.status === "rejected"));
  await passwordPeer.session.listDirectory({ dirId: ref.shared.dirId });
  const revoked = await c.connect(2, false);
  await assert.rejects(revoked.session.loginKey(credential), { code: "AUTH_FAILED" });
  await c.disconnect(revoked);
  await c.disconnect(keyPeer);
  await c.disconnect(passwordPeer);
  phases.publicKey = { validLogin: true, realUploadDownload: true, independentHashesAndReceipt: true, invalidProofRefused: true, revokedProofRefused: true, fourNonzeroTasksDrained: true, passwordSessionPreserved: true, offsets: keyWave.tasks.map((t) => t.durableOffset) };
  stage = "bandwidth";
  const largePath = join(c.directory, "bandwidth96MiB.bin"), file = await fs.open(largePath, "wx", 384), block = Buffer.alloc(1024 ** 2, 97);
  try {
    for (let n = 0; n < 96; n++) await file.write(block, 0, block.length, n * block.length);
    await file.sync();
  } finally {
    await file.close();
  }
  const largeSha = await fileSha(largePath), seeder = await c.connect(0);
  await c.admin("users.setBandwidth", { userId: alice, uploadBps: 16 * 1024 ** 2, downloadBps: 16 * 1024 ** 2 });
  const large = await seeder.engine.upload(await c.openSource(largePath), ref.shared.dirId, `rate-source-${randomUUID()}.bin`, { hashPool: c.hashes }).done;
  assert(large.file);
  await c.disconnect(seeder);
  const clients = await Promise.all([0, 0, 1, 1].map((i) => c.connect(i))), rates = [1024 ** 2, 4 * 1024 ** 2];
  for (let i = 0; i < 2; i++) await c.admin("users.setBandwidth", { userId: ref.users[i].userId, uploadBps: rates[i], downloadBps: rates[i] });
  const rateUps = await Promise.all(clients.map(async (p, i) => p.engine.upload(await c.openSource(largePath), ref.shared.dirId, `rate-${i}-${randomUUID()}.bin`, { hashPool: c.hashes })));
  const rateDowns = await Promise.all(clients.map(async (p, i) => {
    const selection = await c.selection(`rate-${i}`);
    const handle = p.engine.download(large.file, selection, { hashPool: c.hashes, profileId: c.profile.id, serverIdentity: p.session.acquireTransferChannel().serverIdentity });
    return { selection, handle };
  }));
  const rateHandles = [...rateUps, ...rateDowns.map((v) => v.handle)];
  for (const h of rateHandles) void h.done.catch(() => {
  });
  await until(() => rateHandles.every((h) => h.snapshot().durableOffset >= 262144));
  await delay(2e3);
  const begin = await c.admin("health"), start = performance.now();
  assert.equal(begin.tasks.activeTasks, 8);
  const samples = [];
  while (performance.now() - start < 32e3) {
    await delay(1e3);
    const h = await c.admin("health");
    assert.equal(h.tasks.activeTasks, 8);
    assert(h.tasks.reservedBytes <= 32 * 1024 ** 2);
    assert(h.tasks.bandwidth.scheduler.timers <= 1);
    samples.push(h);
  }
  const end = await c.admin("health"), seconds = (performance.now() - start) / 1e3;
  const measurements = [];
  for (let i = 0; i < 2; i++) {
    const userId = ref.users[i].userId, a = begin.users.find((v) => v.userId === userId), b = end.users.find((v) => v.userId === userId);
    assert(a && b);
    for (const direction of ["upload", "download"]) {
      const key = `${direction}Bytes`, bytes = b[key] - a[key], rate = rates[i], initialAllowance = 2 * 1024 ** 2, capacity = bandwidthCapacity(rate), upperBound = rate * seconds + capacity + initialAllowance;
      assert(bytes > 0 && bytes <= upperBound);
      measurements.push({ userId, direction, rate, seconds, bytes, meanBytesPerSecond: bytes / seconds, capacity, initialAllowance, upperBound, withinBound: true });
    }
  }
  const progress = rateHandles.map((h) => h.snapshot());
  assert(progress.every((p) => p.durableOffset > 262144));
  for (let i = 0; i < 2; i++) await c.admin("users.setBandwidth", { userId: ref.users[i].userId, uploadBps: 32 * 1024 ** 2, downloadBps: 32 * 1024 ** 2 });
  const doneUps = await Promise.all(rateUps.map((h) => h.done)), doneDowns = await Promise.all(rateDowns.map((v) => v.handle.done));
  for (const t of doneUps) {
    assert.equal(t.state, "COMPLETED");
    assert.equal(await c.objectDigest(t.file.objectId), largeSha);
  }
  for (let i = 0; i < 4; i++) {
    assert(doneDowns[i].receiptAcknowledged);
    assert.equal(await fileSha(rateDowns[i].selection.destinationPath), largeSha);
  }
  await c.record("bandwidth-raw", { begin, end, samples, progress });
  phases.bandwidth = { durationSeconds: seconds, samples: samples.length, simultaneousTasks: 8, users: 2, connections: 4, measurements, completed: 8, sourceBytes: 96 * 1024 ** 2, sha256: largeSha, independentHashesAndReceipts: true, measurementScope: "Server payload admission/completed write counters; excludes TCP/TLS/control overhead. Conservative allowance includes two 1MiB task windows per user/direction." };
  stage = "final-health";
  for (const p of clients) await c.disconnect(p);
  assert((await c.admin("health")).healthy);
} catch (error) {
  failure = { stage, code: error.code, message: error instanceof Error ? error.message : String(error) };
  console.error(JSON.stringify(failure));
} finally {
  await c.close();
  try {
    gracefulStop = await c.stop();
  } catch (error) {
    failure ??= { stage: "stop", message: String(error) };
  }
}
const evidence = { schemaVersion: 1, status: failure ? "failed" : "passed", startedAt, finishedAt: (/* @__PURE__ */ new Date()).toISOString(), imageId: c.imageId, scope: "Actual isolated business runtime container with real macOS TLS clients. P1 resume/restart/disconnect, same-user four tasks and isolated cancellation, public-key lifecycle, two-user four-connection eight-task real bandwidth window.", phases, gracefulStop, failure: failure ?? null };
await c.record("enhancements-evidence", evidence);
console.log(JSON.stringify({ status: evidence.status, evidence: join(c.directory, "enhancements-evidence.json") }));
if (failure) process.exitCode = 1;
