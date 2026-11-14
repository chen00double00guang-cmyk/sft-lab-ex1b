// G5-E real container acceptance. Run from the repository root with --import tsx.
import { setup, context, execute, assert, fs, join, delay, until, fileSha } from "./common.mjs";
import { generateKeyPairSync, sign, randomBytes } from "node:crypto";
const contextPath = await setup(17445), c = await context(contextPath), startedAt = (/* @__PURE__ */ new Date()).toISOString(), observed = {};
let stage = "setup", failure;
const exits = [], refused = [];
const compose = JSON.parse(await fs.readFile(c.composePath, "utf8")), base = compose.services.server;
compose.volumes.wrong = {};
for (const volume of ["restored", "trial", "bad", "wrong", "wrongsecurity"]) await execute(["run", "--rm", "--network", "none", "--read-only", "--user", "10001:10001", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--mount", `type=volume,src=${c.project}_${volume},dst=/data`, c.imageId, "node", "--input-type=module", "-e", "import{statSync}from'node:fs';import assert from'node:assert/strict';const s=statSync('/data');assert.equal(s.uid,10001);assert.equal(s.mode&0o077,0);"]);
for (const [name, volume] of [["candidate", "restored"], ["trial", "trial"], ["bad", "bad"], ["wrong", "wrong"]]) {
  compose.services[name] = { ...base, volumes: [`${volume}:/restore`, `${name === "wrong" ? "wrongsecurity" : "security"}:/security`, "backups:/backups", "secrets:/run/secrets/sft:ro"], command: ["node", "dist/server/main.js", "--config", "/restore/server.json"] };
}
await fs.writeFile(c.composePath, JSON.stringify(compose), { mode: 384 });
const config = { schemaVersion: 1, host: "0.0.0.0", listenScope: "container", port: 7443, dataDir: "/restore/data", securityStateDir: "/security", backupDir: "/backups", certFile: "/run/secrets/sft/server.pem", keyFile: "/run/secrets/sft/server.key" };
async function offline(service, code, input, expected = 0) {
  return await c.dc(["run", "--rm", "--no-deps", "-T", service, "node", "--input-type=module", "-e", code], input, expected);
}
async function writeConfig(service, target = "/restore/data") {
  await offline(service, "import{writeFile}from'node:fs/promises';let s='';for await(const b of process.stdin)s+=b;await writeFile('/restore/server.json',s,{mode:0o600});", JSON.stringify({ ...config, dataDir: target }));
}
async function recovery(service, action, snapshot, expected = 0) {
  const text = await c.dc(["run", "--rm", "--no-deps", "-T", service, "node", "dist/tools/recovery.js", "--config", "/restore/server.json", action, ...snapshot ? ["--snapshot", snapshot] : []], void 0, expected);
  const lines = text.split("\n").filter((v) => v.startsWith("{"));
  assert(lines.length);
  const value = JSON.parse(lines.at(-1));
  if (expected) {
    assert.equal(value.ok, false);
    assert(!["RESTORE_USAGE", "RESTORE_FAILED"].includes(value.code), JSON.stringify(value));
    refused.push({ service, action, code: value.code });
  }
  return value;
}
async function admin(service, command, input = {}) {
  if (service === "server") return await c.admin(command, input);
  const code = "import{mkdtemp,writeFile,rm}from'node:fs/promises';import{spawnSync}from'node:child_process';let s='';for await(const b of process.stdin)s+=b;const d=await mkdtemp('/tmp/sft-input-');try{const p=d+'/input.json';await writeFile(p,s,{mode:0o600});const r=spawnSync(process.execPath,['dist/tools/admin.js','--socket','/run/app/admin.sock'," + JSON.stringify(command) + ",'--input-file',p],{encoding:'utf8'});process.stdout.write(r.stdout);process.stderr.write(r.stderr);process.exitCode=r.status??1;}finally{await rm(d,{recursive:true,force:true});}";
  return JSON.parse(await c.dc(["exec", "-T", service, "node", "--input-type=module", "-e", code], JSON.stringify(input)));
}
async function start(service, held = false) {
  await c.dc(["up", "-d", "--no-build", service]);
  await until(async () => {
    try {
      const h = await admin(service, "health");
      return held ? h.phase === "MAINTENANCE" : h.healthy === true;
    } catch {
      return false;
    }
  }, 45e3);
  const id = await c.dc(["ps", "-a", "-q", service]);
  const state = JSON.parse(await execute(["inspect", id]))[0];
  assert.equal(state.Image, c.imageId);
  return state;
}
async function stop(service) {
  await c.dc(["stop", service]);
  const id = await c.dc(["ps", "-a", "-q", service]);
  if (!id) return;
  const state = JSON.parse(await execute(["inspect", "--format", "{{json .State}}", id]));
  assert.equal(state.Running, false);
  assert.equal(state.ExitCode, 0);
  assert.equal(state.OOMKilled, false);
  exits.push({ service, exitCode: state.ExitCode, oomKilled: state.OOMKilled });
}
async function objectSha(service, id) {
  return await c.dc(["exec", "-T", service, "node", "--input-type=module", "-e", "import{createReadStream}from'node:fs';import{createHash}from'node:crypto';const h=createHash('sha256');for await(const b of createReadStream(" + JSON.stringify(`/restore/data/objects/${id.slice(0, 2)}/${id}`) + "))h.update(b);process.stdout.write(h.digest('hex'));"]);
}
const size = 8 * 1024 ** 2 + 123, source = join(c.directory, "source.bin");
await fs.writeFile(source, Buffer.alloc(size, 55), { mode: 384 });
const sha256 = await fileSha(source);
const oldPassword = randomBytes(24).toString("base64url"), newPassword = randomBytes(24).toString("base64url"), pair = generateKeyPairSync("ed25519");
try {
  await c.start();
  let peer = await c.connect(0);
  const alice = peer.session.snapshot().user, root = peer.session.snapshot().roots[0].dirId, serverIdentity = peer.session.acquireTransferChannel().serverIdentity;
  const subjects = [];
  for (let i = 0; i < 4; i++) {
    const user = (await c.admin("users.create", { username: `restore-subject-${i}`, password: oldPassword })).user;
    subjects.push(user);
    await c.admin("acl.replace", { userId: user.userId, rules: [{ userId: user.userId, resourceKind: "directory", resourceId: root, actions: ["LIST", "READ", "WRITE"], effect: "ALLOW", inherit: true }] });
  }
  const key = (await c.admin("keys.register", { userId: subjects[2].userId, publicKey: pair.publicKey.export({ type: "spki", format: "pem" }).toString() })).key;
  const seedTask = await peer.engine.upload(await c.openSource(source), root, "\u5907\u4EFD\u72EC\u7ACB\u53C2\u8003.bin", { hashPool: c.hashes }).done;
  assert(seedTask.file);
  const seed = seedTask.file;
  assert.equal(await c.objectDigest(seed.objectId), sha256);
  await c.admin("users.setBandwidth", { userId: alice.userId, uploadBps: 65536, downloadBps: 65536 });
  const uploads = await Promise.all([0, 1].map(async (n) => peer.engine.upload(await c.openSource(source), root, `\u5BB9\u5668\u6062\u590D-U${n}.bin`, { hashPool: c.hashes })));
  const downloads = await Promise.all([0, 1].map(async (n) => {
    const selection2 = await c.selection(`restore-D${n}`);
    let binding;
    const options = { hashPool: c.hashes, profileId: c.profile.id, serverIdentity };
    const handle = peer.engine.download(seed, selection2, { ...options, onBinding: async (v) => {
      binding = v;
    } });
    return { selection: selection2, options, handle, binding: () => {
      assert(binding);
      return binding;
    } };
  }));
  const handles = [...uploads, ...downloads.map((d) => d.handle)];
  for (const h of handles) void h.done.catch(() => {
  });
  await until(() => handles.every((h) => h.snapshot().durableOffset > 0));
  await delay(1e3);
  const ids = handles.map((h) => h.snapshot().transferId);
  const before = await Promise.all(ids.map((id) => peer.engine.taskStatus(id)));
  assert(before.every((t) => Number(t.durableOffset) > 0));
  stage = "online-backup";
  const begin = performance.now(), job = (await c.admin("backup.start")).job;
  let status;
  await until(async () => {
    status = await c.admin("backup.status", { jobId: job.jobId });
    return !status.job.running;
  }, 12e4);
  status = await c.admin("backup.status", { jobId: job.jobId });
  assert.equal(status.job.phase, "COMPLETED");
  const snapshot = status.job.result.snapshot.snapshotId;
  const backupWallMs = Math.round(performance.now() - begin);
  await Promise.allSettled(handles.map((h) => h.done));
  await c.disconnect(peer);
  const snapshotHeader = JSON.parse(await c.exec("import{readFile}from'node:fs/promises';const text=await readFile(" + JSON.stringify(`/backups/${snapshot}/manifest.jsonl`) + ",'utf8');process.stdout.write(text.split('\\n')[0]);"));
  stage = "post-snapshot-safety";
  await c.admin("users.setEnabled", { userId: subjects[0].userId, enabled: false });
  await c.admin("users.setEnabled", { userId: subjects[0].userId, enabled: true });
  await c.admin("users.resetPassword", { userId: subjects[1].userId, password: newPassword });
  await c.admin("keys.revoke", { userId: subjects[2].userId, keyId: key.keyId });
  await c.admin("acl.replace", { userId: subjects[3].userId, rules: [{ userId: subjects[3].userId, resourceKind: "directory", resourceId: root, actions: ["LIST", "READ"], effect: "ALLOW", inherit: true }] });
  const current = await c.admin("security.status");
  await c.admin("files.retire", { fileId: seed.fileId });
  await c.stop();
  observed.onlineBackup = { sourceBytes: size, sha256, offsets: before.map((t) => t.durableOffset), snapshotBytes: status.job.result.snapshot.bytes, windowMs: status.job.durationMs, wallMs: backupWallMs, snapshotCheckpoint: snapshotHeader.securityCheckpoint.sequence, currentSequence: current.sequence, snapshotSurvivesSourceRetirement: true };
  stage = "negative-snapshots";
  for (const service of ["candidate", "trial", "bad", "wrong"]) await writeConfig(service);
  const objectPath = `/backups/${snapshot}/data/objects/${seed.objectId.slice(0, 2)}/${seed.objectId}`;
  const flip = "import{open}from'node:fs/promises';const f=await open(" + JSON.stringify(objectPath) + ",'r+');try{const b=Buffer.alloc(1);await f.read(b,0,1,0);b[0]^=1;await f.write(b,0,1,0);await f.sync();}finally{await f.close();}";
  await offline("bad", flip);
  await recovery("bad", "restore", snapshot, 1);
  await offline("bad", flip);
  const complete = `/backups/${snapshot}/COMPLETE.json`;
  await offline("bad", "import{rename}from'node:fs/promises';await rename(" + JSON.stringify(complete) + "," + JSON.stringify(complete + ".withheld") + ");");
  await writeConfig("bad", "/restore/rejected-missing-complete");
  await recovery("bad", "restore", snapshot, 1);
  await offline("bad", "import{rename}from'node:fs/promises';await rename(" + JSON.stringify(complete + ".withheld") + "," + JSON.stringify(complete) + ");");
  await recovery("wrong", "restore", snapshot, 1);
  stage = "candidate-restore";
  const restored = await recovery("candidate", "restore", snapshot);
  assert(restored.maintenanceRequired);
  assert.equal(restored.changes.disabledUsers, 2);
  await recovery("candidate", "restore", snapshot, 1);
  const held = await start("candidate", true);
  assert.equal((await admin("candidate", "health")).phase, "MAINTENANCE");
  const heldLogs = await c.dc(["logs", "--no-color", "candidate"]);
  assert(!heldLogs.includes("SERVER_LISTENING"));
  await stop("candidate");
  const checked = await recovery("candidate", "verify");
  assert.equal(checked.activated, false);
  assert.equal(checked.objects, 1);
  assert.equal(checked.uploads, 2);
  stage = "isolated-trial";
  await recovery("trial", "restore", snapshot);
  await recovery("trial", "activate");
  await start("trial");
  peer = await c.connect(0);
  const deniedPasswords = [];
  for (const [index, password] of [[0, oldPassword], [1, oldPassword], [1, newPassword]]) {
    const p = await c.connect(0, false);
    await assert.rejects(p.session.loginPassword(subjects[index].username, password), { code: "AUTH_FAILED" });
    await c.disconnect(p);
    deniedPasswords.push({ subject: index, which: index === 1 && password === newPassword ? "post-snapshot-new" : "snapshot-old" });
  }
  const keyPeer = await c.connect(0, false);
  await assert.rejects(keyPeer.session.loginKey({ username: subjects[2].username, userId: subjects[2].userId, keyId: key.keyId, fingerprint: key.fingerprint, sign: async (bytes) => sign(null, bytes, pair.privateKey) }), { code: "AUTH_FAILED" });
  await c.disconnect(keyPeer);
  const readOnly = await c.connect(0, false);
  await readOnly.session.loginPassword(subjects[3].username, oldPassword);
  await readOnly.session.listDirectory({ dirId: root });
  await assert.rejects(readOnly.engine.upload(await c.openSource(source), root, "must-stay-denied.bin", { hashPool: c.hashes }).done, { code: "RESOURCE_NOT_FOUND" });
  await c.disconnect(readOnly);
  await admin("trial", "users.setBandwidth", { userId: alice.userId, uploadBps: 16 * 1024 ** 2, downloadBps: 16 * 1024 ** 2 });
  const resumedUploads = [];
  for (const id of ids.slice(0, 2)) {
    const task = await peer.engine.taskStatus(id);
    assert(task.direction === "upload");
    assert(Number(task.durableOffset) > 0);
    resumedUploads.push(peer.engine.resumeUpload(await c.openSource(source), { task, userId: alice.userId, serverIdentity }, { hashPool: c.hashes }).done);
  }
  const resumedDownloads = downloads.map((d) => peer.engine.resumeDownload(d.selection, d.binding(), d.options).done);
  const upDone = await Promise.all(resumedUploads), downDone = await Promise.all(resumedDownloads);
  for (const task of upDone) {
    assert.equal(task.state, "COMPLETED");
    assert.equal(await objectSha("trial", task.file.objectId), sha256);
  }
  for (let i = 0; i < 2; i++) {
    assert(downDone[i].receiptAcknowledged);
    assert.equal(await fileSha(downloads[i].selection.destinationPath), sha256);
  }
  assert.equal(await objectSha("trial", seed.objectId), sha256);
  await c.disconnect(peer);
  await stop("trial");
  observed.isolatedTrial = { fourResumesCompleted: true, deniedPasswords, revokedKeyDenied: true, tightenedWriteDenied: true, independentObjectAndDownloadHashes: true, downloadReceipts: true, candidateStillHeld: true };
  stage = "explicit-candidate-activation";
  const activation = await recovery("candidate", "activate");
  assert(activation.activated);
  const launchAt = performance.now();
  await start("candidate");
  peer = await c.connect(0);
  await admin("candidate", "users.setBandwidth", { userId: alice.userId, uploadBps: 16 * 1024 ** 2, downloadBps: 16 * 1024 ** 2 });
  const selection = await c.selection("final-candidate-download");
  const result = await peer.engine.download(seed, selection, { hashPool: c.hashes, profileId: c.profile.id, serverIdentity }).done;
  assert(result.receiptAcknowledged);
  assert.equal(await fileSha(selection.destinationPath), sha256);
  const startupAndDownloadMs = Math.round(performance.now() - launchAt);
  assert.equal((await admin("candidate", "health")).healthy, true);
  await admin("candidate", "users.setEnabled", { userId: subjects[3].userId, enabled: false });
  await c.disconnect(peer);
  await stop("candidate");
  await start("candidate");
  assert.equal((await admin("candidate", "health")).healthy, true);
  assert.equal((await admin("candidate", "security.status")).sequence, current.sequence + 2);
  await stop("candidate");
  observed.restoreActivation = { restoredBytes: restored.bytes, restoreMs: restored.durationMs, activationMs: activation.durationMs, startupAndIndependentDownloadMs: startupAndDownloadMs, heldUid: held.Config.User, explicitlyActivatedAfterTrial: true, laterSafetyReceiptsSurviveRestart: true, finalSequence: current.sequence + 2 };
} catch (error) {
  failure = { stage, code: error.code, message: error instanceof Error ? error.message : String(error) };
  console.error(JSON.stringify(failure));
} finally {
  await c.close();
  for (const name of ["server", "candidate", "trial"]) {
    const ids = await c.dc(["ps", "-q", name]);
    if (ids) try {
      await stop(name);
    } catch (error) {
      failure ??= { stage: "stop", service: name, message: String(error) };
    }
  }
}
const evidence = { schemaVersion: 1, status: failure ? "failed" : "passed", startedAt, finishedAt: (/* @__PURE__ */ new Date()).toISOString(), imageId: c.imageId, project: c.project, contextPath, scope: "Actual immutable Linux runtime image, independent business/security/backups/secrets volumes. Online consistent snapshot, current safety replay into new candidate and isolated trial volumes, real four-way TLS continuation and independent hashes, held candidate then explicit activation, refusal cases and later receipt restart.", observed, refused, exits, failure: failure ?? null };
await c.record("recovery-evidence", evidence);
console.log(JSON.stringify({ status: evidence.status, evidence: join(c.directory, "recovery-evidence.json") }));
if (failure) process.exitCode = 1;
