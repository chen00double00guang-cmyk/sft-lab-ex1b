// G5-E real container acceptance. Run from the repository root with --import tsx.
import { context, assert, fs, join, delay, fileSha, until } from "./common.mjs";
import { connectVerifiedTls } from "../../packages/security/src/index.js";
import { WireConnection } from "../../packages/transport/src/connection.js";
import { MessageType, validateG2Response } from "../../packages/protocol/src/index.js";
const path = (await fs.readFile(process.env.SFT_ACCEPTANCE_CONTEXT_FILE ?? ".runtime/g5e-current-context.txt", "utf8")).trim(), c = await context(path);
const startedAt = (/* @__PURE__ */ new Date()).toISOString(), phases = {};
let stage = "startup", failure;
const rejected = {};
async function reject(label, operation, expected) {
  try {
    await operation();
    assert.fail(`Unexpected success: ${label}`);
  } catch (error) {
    if (error instanceof assert.AssertionError) throw error;
    const code = error.code;
    assert(code);
    if (expected) assert.equal(code, expected);
    rejected[label] = code;
  }
}
async function fixture(label, size) {
  const path2 = join(c.directory, label), f = await fs.open(path2, "wx", 384), block = Buffer.alloc(1024 * 1024);
  try {
    for (let offset = 0; offset < size; ) {
      block.fill(Math.floor(offset / block.length) % 251 + 1);
      const n = Math.min(block.length, size - offset);
      await f.write(block, 0, n, offset);
      offset += n;
    }
    await f.sync();
  } finally {
    await f.close();
  }
  return { path: path2, size, sha256: await fileSha(path2) };
}
async function upload(peer, dirId, source, name) {
  const task = await peer.engine.upload(await c.openSource(source.path), dirId, name, { hashPool: c.hashes }).done;
  assert.equal(task.state, "COMPLETED");
  assert(task.file);
  assert.equal(task.file.sha256, source.sha256);
  assert.equal(task.file.size, String(source.size));
  assert.equal(await c.objectDigest(task.file.objectId), source.sha256);
  return task.file;
}
async function download(peer, file, expected, label) {
  const selection = await c.selection(label), serverIdentity = peer.session.acquireTransferChannel().serverIdentity;
  const result = await peer.engine.download(file, selection, { hashPool: c.hashes, profileId: c.profile.id, serverIdentity }).done;
  assert.equal(result.task.state, "COMPLETED");
  assert.equal(result.receiptAcknowledged, true);
  assert.equal(await fileSha(selection.destinationPath), expected);
  return { transferId: result.task.transferId, receiptAcknowledged: true };
}
let stop;
try {
  const inspect = await c.start();
  phases.deployment = { imageId: inspect.Image, uid: inspect.Config.User, readOnlyRoot: inspect.HostConfig.ReadonlyRootfs, mounts: inspect.Mounts.map((m) => ({ name: m.Name, destination: m.Destination, writable: m.RW })) };
  phases.isolation = JSON.parse(await c.dc(["exec", "-T", "server", "node", "tools/container-isolation.mjs"]));
  stage = "prepare-five-users";
  const peers = await Promise.all(c.accounts.map((_, i) => c.connect(i)));
  const roots = peers.map((p) => p.session.snapshot().roots[0].dirId), users = peers.map((p) => p.session.snapshot().user);
  const shared = (await c.admin("directories.create", { parentId: null, name: "\u6700\u7EC8\u9694\u79BB\u9A8C\u6536\u5171\u4EAB\u76EE\u5F55" })).directory;
  for (let i = 0; i < 5; i++) await c.admin("acl.replace", { userId: users[i].userId, rules: [{ userId: users[i].userId, resourceKind: "directory", resourceId: roots[i], actions: i === 4 ? ["LIST", "READ"] : ["LIST", "READ", "WRITE"], effect: "ALLOW", inherit: true }, { userId: users[i].userId, resourceKind: "directory", resourceId: shared.dirId, actions: i === 4 ? ["LIST", "READ"] : ["LIST", "READ", "WRITE"], effect: "ALLOW", inherit: true }] });
  const source = await fixture("small-reference.bin", 2 * 1024 ** 2 + 123), seed = await upload(peers[0], shared.dirId, source, "\u5171\u4EAB \u4E2D\u6587 \u6E90\u6587\u4EF6.bin");
  const durable = { users, roots, shared, source, seed };
  await c.record("baseline-reference", durable);
  stage = "long-session-initial";
  const longPeer = await c.connect(0);
  const connectionId = longPeer.session.snapshot().connectionId, sessionStart = performance.now();
  const longFirst = await upload(longPeer, roots[0], source, "\u957F\u8FDE\u63A5\u521D\u59CB.bin");
  await download(longPeer, longFirst, source.sha256, "long-initial");
  const idleStart = performance.now(), idleBefore = longPeer.session.snapshot();
  const idleJob = (async () => {
    await delay(300100);
    const after = longPeer.session.snapshot();
    assert.equal(after.state, "authenticated");
    assert.equal(after.connectionId, connectionId);
    assert(after.heartbeat.received - idleBefore.heartbeat.received >= 19);
    return { durationMs: Math.round(performance.now() - idleStart), before: idleBefore.heartbeat, after: after.heartbeat, businessOperationsDuringInterval: 0 };
  })();
  stage = "five-user-concurrency";
  for (const user of users) await c.admin("users.setBandwidth", { userId: user.userId, uploadBps: 65536, downloadBps: 65536 });
  const uploads = await Promise.all(peers.slice(0, 4).map(async (peer, i) => peer.engine.upload(await c.openSource(source.path), roots[i], `\u4E94\u7528\u6237-${i}.bin`, { hashPool: c.hashes })));
  const eveSelection = await c.selection("five-user-eve"), eve = peers[4], eveDownload = eve.engine.download(seed, eveSelection, { hashPool: c.hashes, profileId: c.profile.id, serverIdentity: eve.session.acquireTransferChannel().serverIdentity });
  const handles = [...uploads, eveDownload];
  for (const h of handles) void h.done.catch(() => {
  });
  await until(() => handles.every((h) => h.snapshot().durableOffset > 0));
  const active = await c.admin("health");
  assert(active.tasks.activeTasks >= 5);
  const progress = handles.map((h) => h.snapshot());
  for (const user of users) await c.admin("users.setBandwidth", { userId: user.userId, uploadBps: 16 * 1024 ** 2, downloadBps: 16 * 1024 ** 2 });
  const completed = await Promise.all(uploads.map((h) => h.done));
  const eveResult = await eveDownload.done;
  assert(eveResult.receiptAcknowledged);
  assert.equal(await fileSha(eveSelection.destinationPath), source.sha256);
  for (const task of completed) {
    assert.equal(task.state, "COMPLETED");
    assert.equal(await c.objectDigest(task.file.objectId), source.sha256);
  }
  phases.fiveUsers = { independentUsers: 5, simultaneouslyActive: active.tasks.activeTasks, progress: progress.map((p) => ({ direction: p.direction, transferId: p.transferId, durableOffset: p.durableOffset })), completed: 5, independentHashes: true, downloadReceipt: true };
  stage = "security-rejections";
  await reject("cross-user-directory", () => peers[1].session.listDirectory({ dirId: roots[0] }), "RESOURCE_NOT_FOUND");
  await reject("read-only-upload", async () => eve.engine.upload(await c.openSource(source.path), roots[4], "\u62D2\u7EDD\u53EA\u8BFB.bin", { hashPool: c.hashes }).done, "RESOURCE_NOT_FOUND");
  await reject("same-name-no-overwrite", async () => peers[0].engine.upload(await c.openSource(source.path), shared.dirId, seed.name, { hashPool: c.hashes }).done, "NAME_CONFLICT");
  assert.equal(await c.objectDigest(seed.objectId), source.sha256);
  for (const bad of ["../escape.bin", "/etc/shadow", "x\\y", "x\0y"]) await reject(`invalid-name-${Object.keys(rejected).length}`, async () => {
    const opened = await c.openSource(source.path);
    let handle;
    try {
      handle = peers[0].engine.upload(opened, roots[0], bad, { hashPool: c.hashes });
    } catch (error) {
      await opened.close();
      throw error;
    }
    return await handle.done;
  });
  const anon = await c.connect(0, false);
  await reject("sql-injection-login", () => anon.session.loginPassword("alice' OR 1=1 --", "not-a-secret"), "AUTH_FAILED");
  await c.disconnect(anon);
  const wrong = new peers[0].session.constructor();
  await reject("wrong-server-identity", () => wrong.connect({ host: c.profile.host, port: c.profile.port, servername: "untrusted.invalid", trust: c.trust }));
  wrong.disconnect();
  const socket = await connectVerifiedTls({ host: c.profile.host, port: c.profile.port, servername: c.profile.servername, trust: c.trust });
  const wire = new WireConnection(socket, "client", { onRequest: () => {
  } });
  await wire.request(MessageType.HELLO, { version: 1, clientName: "Final isolated verifier", capabilities: ["password"] });
  const unauth = validateG2Response(await wire.request(MessageType.LIST, { dirId: roots[0] }), "server");
  assert.equal(unauth.type, MessageType.ERROR);
  if (unauth.type === MessageType.ERROR) rejected["unauthenticated-list"] = unauth.metadata.code;
  wire.close("DONE");
  const malformed = await connectVerifiedTls({ host: c.profile.host, port: c.profile.port, servername: c.profile.servername, trust: c.trust });
  let closed = false;
  malformed.on("data", () => {
  });
  malformed.on("error", () => {
  });
  malformed.on("close", () => closed = true);
  const header = Buffer.alloc(48);
  header.write("SFT1");
  header[4] = 1;
  header[5] = MessageType.HELLO;
  header.writeUInt32BE(16385, 8);
  header.writeBigUInt64BE(1n, 16);
  malformed.write(header);
  await until(() => closed);
  rejected["oversized-header"] = "connection-closed";
  phases.rejections = rejected;
  assert.equal((await c.admin("health")).healthy, true);
  stage = "file-boundaries";
  const boundaries = [];
  for (const [label, size] of [["\u7A7A\u6587\u4EF6.bin", 0], ["\u666E\u901A \u6587\u672C.txt", 103], ["\u4E2D\u6587 \u4E8C\u8FDB\u5236.bin", 65539], ["\u4E00GiB.bin", 1024 ** 3]]) {
    const value = await fixture(`boundary-${size}.bin`, size);
    const file = await upload(peers[0], roots[0], value, label);
    await download(peers[0], file, value.sha256, `boundary-${size}`);
    boundaries.push({ name: label, size, sha256: value.sha256, serverReadback: true, downloadReadback: true, receiptAcknowledged: true });
  }
  phases.fileBoundaries = boundaries;
  stage = "long-session-idle";
  const idle = await idleJob;
  assert(idle.durationMs >= 3e5);
  await longPeer.session.listDirectory({ dirId: roots[0] });
  const afterIdle = await upload(longPeer, roots[0], source, "\u7A7A\u95F2\u540E.bin");
  await download(longPeer, afterIdle, source.sha256, "after-idle");
  while (performance.now() - sessionStart < 600100) await delay(1e3);
  stage = "long-session-final";
  const finalFile = await upload(longPeer, roots[0], source, "\u5341\u5206\u949F\u540E.bin");
  await download(longPeer, finalFile, source.sha256, "after-ten-minutes");
  assert.equal(longPeer.session.snapshot().connectionId, connectionId);
  assert(longPeer.session.snapshot().heartbeat.received >= 39);
  phases.longSession = { durationMs: Math.round(performance.now() - sessionStart), sameConnection: true, idle, cycles: 3, heartbeat: longPeer.session.snapshot().heartbeat };
  await c.record("baseline-reference", { ...durable, longSession: phases.longSession });
  stage = "logout-and-health";
  for (const peer of peers) {
    await peer.engine.close();
    await peer.session.logout();
    assert.equal(peer.session.snapshot().state, "disconnected");
  }
  await c.disconnect(longPeer);
  assert.equal((await c.admin("health")).healthy, true);
} catch (error) {
  failure = { stage, code: error.code, message: error instanceof Error ? error.message : String(error) };
  console.error(JSON.stringify(failure));
} finally {
  await c.close();
  try {
    stop = await c.stop();
  } catch (error) {
    failure ??= { stage: "graceful-stop", message: String(error) };
  }
}
const evidence = { schemaVersion: 1, status: failure ? "failed" : "passed", startedAt, finishedAt: (/* @__PURE__ */ new Date()).toISOString(), scope: "Actual immutable isolated Linux runtime image; real macOS TLS clients. Five-user, file boundary including 1GiB, permission/input/trust rejection, actual ten-minute connection with uninterrupted five-minute business idle, independent object/download hashes and receipts. Desktop and additional overload/fault/P1/restore runs are separately recorded.", imageId: c.imageId, project: c.project, phases, gracefulStop: stop, failure: failure ?? null };
await c.record("baseline-evidence", evidence);
console.log(JSON.stringify({ status: evidence.status, stage, evidence: join(c.directory, "baseline-evidence.json") }));
if (failure) process.exitCode = 1;
