// G5-E real container acceptance. Run from the repository root with --import tsx.
import { setup, context, execute, assert, fs, join, delay, until, fileSha, randomUUID } from "./common.mjs";
import { connect as tcpConnect } from "node:net";
import { MessageType, validateG2Response } from "../../packages/protocol/src/index.js";
const contextPath = await setup(17447), c = await context(contextPath), startedAt = (/* @__PURE__ */ new Date()).toISOString(), observed = {};
let stage = "setup", failure, gracefulStop;
const sockets = [];
try {
  await c.start();
  let peer = await c.connect(0);
  const alice = peer.session.snapshot().user, root = peer.session.snapshot().roots[0].dirId;
  const source = join(c.directory, "source.bin"), bytes = 4 * 1024 ** 2 + 123;
  await fs.writeFile(source, Buffer.alloc(bytes, 57), { mode: 384 });
  const sha256 = await fileSha(source);
  const seedTask = await peer.engine.upload(await c.openSource(source), root, "\u6545\u969C\u53C2\u8003.bin", { hashPool: c.hashes }).done;
  assert(seedTask.file);
  const seed = seedTask.file;
  stage = "quota";
  const quotaUser = (await c.admin("users.create", { username: "quota-probe", password: c.accounts[0].password, quotaBytes: 0 })).user;
  await c.admin("acl.replace", { userId: quotaUser.userId, rules: [{ userId: quotaUser.userId, resourceKind: "directory", resourceId: root, actions: ["LIST", "READ", "WRITE"], effect: "ALLOW", inherit: true }] });
  const q = await c.connect(0, false);
  await q.session.loginPassword("quota-probe", c.accounts[0].password);
  await assert.rejects(q.engine.upload(await c.openSource(source), root, "quota-denied.bin", { hashPool: c.hashes }).done, { code: "QUOTA_EXCEEDED" });
  await c.disconnect(q);
  assert.equal(await c.objectDigest(seed.objectId), sha256);
  observed.quota = { zeroQuotaRejected: true, existingObjectUnchanged: true };
  stage = "digest-mismatch";
  const raw = await c.connect(1);
  const bobRoot = raw.session.snapshot().roots[0].dirId;
  await raw.engine.close();
  const channel = raw.session.acquireTransferChannel(), events = [];
  raw.session.attachTransferHandler((frame) => {
    events.push(frame);
  });
  const begin = validateG2Response(await channel.request(MessageType.UPLOAD_BEGIN, { clientOperationId: randomUUID(), dirId: bobRoot, name: "must-not-publish.bin", size: "100", sha256: "0".repeat(64) }), "server");
  assert.equal(begin.type, MessageType.UPLOAD_BEGIN);
  if (begin.type !== MessageType.UPLOAD_BEGIN || !begin.metadata.lease) throw new Error("missing lease");
  const task = begin.metadata.task, lease = begin.metadata.lease, id = Buffer.from(task.transferId.replaceAll("-", ""), "hex");
  await until(() => events.some((v) => v.header.type === MessageType.WINDOW));
  await channel.event(MessageType.DATA, { leaseEpoch: lease.leaseEpoch }, { transferId: id, offset: 0n, payload: Buffer.alloc(100, 97) });
  await channel.request(MessageType.FINISH, { leaseEpoch: lease.leaseEpoch, size: "100", sha256: task.sha256 }, { transferId: id });
  await until(async () => (await c.sql("SELECT state FROM transfers WHERE id=?", [task.transferId]))[0].state === "FAILED");
  const rejected = await c.sql("SELECT state,error_json FROM transfers WHERE id=?", [task.transferId]);
  assert.equal(JSON.parse(rejected[0].error_json).code, "HASH_MISMATCH");
  assert.equal((await raw.session.listDirectory({ dirId: bobRoot })).entries.some((v) => v.kind === "file" && v.file.name === "must-not-publish.bin"), false);
  observed.digestMismatch = { taskState: "FAILED", code: "HASH_MISMATCH", published: false };
  await c.disconnect(raw);
  stage = "task-limit";
  await c.admin("users.setBandwidth", { userId: alice.userId, uploadBps: 65536, downloadBps: 65536 });
  const handles = await Promise.all([0, 1, 2, 3].map(async (n) => peer.engine.upload(await c.openSource(source), root, `task-limit-${n}.bin`, { hashPool: c.hashes })));
  for (const h of handles) void h.done.catch(() => {
  });
  await until(() => handles.every((h) => h.snapshot().durableOffset > 0));
  const other = await c.connect(0);
  await assert.rejects(other.engine.upload(await c.openSource(source), root, "fifth-task.bin", { hashPool: c.hashes }).done, { code: "TASK_LIMIT" });
  const live = await c.admin("health");
  assert.equal(live.tasks.activeTasks, 4);
  for (const h of handles) await h.cancel();
  await c.disconnect(other);
  await until(async () => (await c.admin("health")).tasks.activeTasks === 0);
  observed.taskLimit = { limit: 4, submitted: 5, rejected: "TASK_LIMIT", observedMaximum: live.tasks.activeTasks, afterPressureActive: 0 };
  stage = "real-sigkill";
  const crashUpload = peer.engine.upload(await c.openSource(source), root, "SIGKILL\u6062\u590D.bin", { hashPool: c.hashes });
  void crashUpload.done.catch(() => {
  });
  await until(() => crashUpload.snapshot().durableOffset > 0);
  const transferId = crashUpload.snapshot().transferId, serverIdentity = peer.session.acquireTransferChannel().serverIdentity, saved = await peer.engine.taskStatus(transferId);
  assert(Number(saved.durableOffset) > 0);
  const servicePids = JSON.parse(await c.exec("import{readdir,readFile,readlink}from'node:fs/promises';const ids=[];for(const p of await readdir('/proc')){if(!Number.isInteger(Number(p)))continue;try{const args=(await readFile('/proc/'+p+'/cmdline','utf8')).split(String.fromCharCode(0));if(args.includes('dist/server/main.js')&&(await readlink('/proc/'+p+'/exe')).endsWith('/node'))ids.push(Number(p));}catch{}}process.stdout.write(JSON.stringify(ids));"));
  assert.equal(servicePids.length, 1);
  const killedPid = servicePids[0];
  await execute(["exec", "--detach", await c.id(), "node", "-e", `process.kill(${killedPid},'SIGKILL')`]);
  await until(() => peer.session.snapshot().state === 'disconnected', 10000);
  await assert.rejects(crashUpload.done);
  await c.disconnect(peer);
  await until(async () => {
    try {
      return (await c.admin("health")).healthy === true;
    } catch {
      return false;
    }
  }, 45e3);
  const state = JSON.parse(await execute(["inspect", await c.id()]))[0];
  assert(state.RestartCount >= 1);
  const contender = await c.dc(['run', '--rm', '--no-deps', '-T', 'server'], undefined, 1);
  assert.match(contender, /RECEIPT_IN_USE/);
  peer = await c.connect(0);
  const interrupted = await peer.engine.taskStatus(transferId);
  assert.equal(interrupted.state, "INTERRUPTED");
  assert(Number(interrupted.durableOffset) >= Number(saved.durableOffset));
  assert(Number(interrupted.durableOffset) < bytes);
  await c.admin("users.setBandwidth", { userId: alice.userId, uploadBps: 16 * 1024 ** 2, downloadBps: 16 * 1024 ** 2 });
  assert(interrupted.direction === "upload");
  const resumed = await peer.engine.resumeUpload(await c.openSource(source), { task: interrupted, userId: alice.userId, serverIdentity }, { hashPool: c.hashes }).done;
  assert.equal(resumed.state, "COMPLETED");
  assert.equal(await c.objectDigest(resumed.file.objectId), sha256);
  observed.sigkill = { killedServicePid: killedPid, signal: "SIGKILL", restartCount: state.RestartCount, sharedVolumeContenderRefused: 'RECEIPT_IN_USE', preKillAcknowledgedOffset: saved.durableOffset, acknowledgedPrefixNotLost: true, recoveredOffset: interrupted.durableOffset, recoveredState: interrupted.state, resumedCompleted: true, independentSha256: sha256 };
  stage = "inflight-revocation";
  const independent = await c.connect(1), bob = independent.session.snapshot().user;
  await c.admin("users.setBandwidth", { userId: alice.userId, uploadBps: 65536, downloadBps: 65536 });
  await c.admin("users.setBandwidth", { userId: bob.userId, uploadBps: 65536, downloadBps: 65536 });
  const aliceTask = peer.engine.upload(await c.openSource(source), root, "disabled-in-flight.bin", { hashPool: c.hashes }), bobTask = independent.engine.upload(await c.openSource(source), bobRoot, "unaffected-user.bin", { hashPool: c.hashes });
  void aliceTask.done.catch(() => {
  });
  void bobTask.done.catch(() => {
  });
  await until(() => aliceTask.snapshot().durableOffset > 0 && bobTask.snapshot().durableOffset > 0);
  await c.admin("users.setEnabled", { userId: alice.userId, enabled: false });
  await assert.rejects(aliceTask.done);
  assert.equal(peer.session.snapshot().state, "disconnected");
  assert.equal(independent.session.snapshot().state, "authenticated");
  await c.admin("users.setBandwidth", { userId: bob.userId, uploadBps: 16 * 1024 ** 2, downloadBps: 16 * 1024 ** 2 });
  const unaffected = await bobTask.done;
  assert.equal(unaffected.state, "COMPLETED");
  assert.equal(await c.objectDigest(unaffected.file.objectId), sha256);
  observed.revocation = { disabledTaskStopped: true, otherUserStayedAuthenticated: true, otherTaskCompleted: true };
  await c.disconnect(peer);
  await c.disconnect(independent);
  stage = "slow-handshake-overload";
  await c.admin("users.setEnabled", { userId: alice.userId, enabled: true });
  peer = await c.connect(0);
  const baseline = await c.admin("health");
  let closed = 0;
  for (let i = 0; i < 24; i++) {
    const socket = tcpConnect({ host: "127.0.0.1", port: c.profile.port });
    socket.on("error", () => {
    });
    socket.on("close", () => closed++);
    sockets.push(socket);
    await delay(20);
  }
  await delay(1e3);
  const pressure = await c.admin("health");
  const closedBeforeRelease = closed;
  assert(pressure.connections.connected <= 16);
  assert(closed > 0);
  assert(pressure.resources.descriptors < 900);
  await peer.session.listDirectory({ dirId: root });
  for (const socket of sockets) socket.destroy();
  await c.disconnect(peer);
  await until(async () => (await c.admin("health")).connections.connected === 0);
  peer = await c.connect(0);
  await c.admin("users.setBandwidth", { userId: alice.userId, uploadBps: 16 * 1024 ** 2, downloadBps: 16 * 1024 ** 2 });
  const healthy = await peer.engine.upload(await c.openSource(source), root, "after-overload.bin", { hashPool: c.hashes }).done;
  assert.equal(healthy.state, "COMPLETED");
  assert.equal(await c.objectDigest(healthy.file.objectId), sha256);
  observed.slowHandshake = { submitted: 24, connectionsAccepted: pressure.connections.connected, unauthenticated: pressure.connections.unauthenticated, closedBeforeRelease, totalClosedAfterRelease: closed, baselineFd: baseline.resources.descriptors, pressureFd: pressure.resources.descriptors, pressureRss: pressure.resources.memory.rss, existingAuthenticatedUserResponsiveDuringPressure: true, postPressureAuthenticatedUpload: true, scope: "Controlled loopback slow TCP handshakes; bounded address/unauthenticated admission. Does not simulate Internet link saturation." };
  await c.disconnect(peer);
  assert.equal((await c.admin("health")).healthy, true);
} catch (error) {
  failure = { stage, code: error.code, message: error instanceof Error ? error.message : String(error) };
  console.error(JSON.stringify(failure));
} finally {
  for (const socket of sockets) socket.destroy();
  await c.close();
  try {
    gracefulStop = await c.stop();
  } catch (error) {
    failure ??= { stage: "stop", message: String(error) };
  }
}
const evidence = { schemaVersion: 1, status: failure ? "failed" : "passed", startedAt, finishedAt: (/* @__PURE__ */ new Date()).toISOString(), imageId: c.imageId, contextPath, observed, gracefulStop, failure: failure ?? null };
await c.record("faults-evidence", evidence);
console.log(JSON.stringify({ status: evidence.status, evidence: join(c.directory, "faults-evidence.json") }));
if (failure) process.exitCode = 1;
