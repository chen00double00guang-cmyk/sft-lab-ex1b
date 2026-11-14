// G5-E real container acceptance. Run from the repository root with --import tsx.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { createReadStream } from "node:fs";
import fs from "node:fs/promises";
import { resolve, join } from "node:path";
import { pathToFileURL } from "node:url";
import { setTimeout as delay } from "node:timers/promises";
import { initLocal } from "../../tools/init-local.js";
import { SessionClient } from "../../packages/client/src/session.js";
import { TransferClient } from "../../packages/client/src/transfers.js";
import { loadClientProfile } from "../../packages/config/src/config.js";
import { loadClientTrust } from "../../packages/security/src/index.js";
import { SourceFile } from "../../packages/storage/src/client-files.js";
import { HashPool } from "../../packages/storage/src/hash-pool.js";
const imageId = await execute(["image", "inspect", process.env.SFT_ACCEPTANCE_IMAGE ?? "sft-lab-server:g5e-final", "--format", "{{.Id}}"]);
async function execute(args, input, expected = 0, timeout = 12e4) {
  return await new Promise((yes, no) => {
    const child = spawn("docker", args, { stdio: ["pipe", "pipe", "pipe"] });
    let out = "", err = "";
    const timer = setTimeout(() => child.kill("SIGKILL"), timeout);
    child.stdout.on("data", (b) => out += b);
    child.stderr.on("data", (b) => err += b);
    child.stdin.on("error", () => {
    });
    child.once("error", no);
    child.once("exit", (code, signal) => {
      clearTimeout(timer);
      try {
        assert.equal(signal, null);
        assert.equal(code, expected, err.slice(-4e3));
        yes(code === 0 ? out.trim() : err.trim());
      } catch (e) {
        no(e);
      }
    });
    child.stdin.end(input);
  });
}
async function until(probe, ms = 3e4) {
  const end = performance.now() + ms;
  while (!await probe()) {
    assert(performance.now() < end, "E_CONTAINER_DEADLINE");
    await delay(100);
  }
}
async function fileSha(path) {
  const h = createHash("sha256");
  for await (const bytes of createReadStream(path)) h.update(bytes);
  return h.digest("hex");
}
async function setup(port = 17443) {
  const directory = await fs.mkdtemp(resolve(".runtime/g5e-container-"));
  const project = `sft-g5e-${randomUUID().slice(0, 8)}`;
  const fixture = await initLocal({ directory: join(directory, "environment"), port, workerUrl: pathToFileURL(resolve("dist/server/database-worker.js")) });
  const runtime = {
    image: imageId,
    user: "10001:10001",
    init: true,
    read_only: true,
    cap_drop: ["ALL"],
    security_opt: ["no-new-privileges:true"],
    mem_limit: "1g",
    cpus: 2,
    pids_limit: 128,
    ulimits: { nofile: { soft: 1024, hard: 1024 } },
    tmpfs: ["/tmp:rw,noexec,nosuid,nodev,size=32m,mode=1777", "/run/app:rw,noexec,nosuid,nodev,size=1m,uid=10001,gid=10001,mode=700"],
    logging: { driver: "json-file", options: { "max-size": "10m", "max-file": "5" } }
  };
  const volumes = ["data:/data", "security:/security", "backups:/backups", "secrets:/run/secrets/sft:ro"];
  const compose = { name: project, services: {
    server: { ...runtime, ports: [`127.0.0.1:${port}:7443`], volumes, restart: "on-failure:5", stop_grace_period: "30s", healthcheck: { test: ["CMD", "node", "dist/tools/container-health.js"], interval: "30s", timeout: "7s", retries: 3, start_period: "10s" } },
    initialize: { ...runtime, profiles: ["setup"], network_mode: "none", volumes: ["data:/data", "security:/security", "secrets:/run/secrets/sft"], command: ["node", "tools/container-initialize.mjs"], restart: "no" }
  }, volumes: { data: {}, security: {}, backups: {}, secrets: {}, restored: {}, trial: {}, bad: {}, wrongsecurity: {} } };
  const composePath = join(directory, "compose.json");
  await fs.writeFile(composePath, JSON.stringify(compose), { mode: 384 });
  const payload = Buffer.from(JSON.stringify({ schemaVersion: 1, database: (await fs.readFile(join(fixture.directory, "data/metadata/metadata.db"))).toString("base64"), cert: (await fs.readFile(join(fixture.directory, "server-secrets/server.pem"))).toString("base64"), key: (await fs.readFile(join(fixture.directory, "server-secrets/server.key"))).toString("base64"), ca: (await fs.readFile(join(fixture.directory, "client-trust/ca.pem"))).toString("base64"), crl: (await fs.readFile(join(fixture.directory, "client-trust/crl.pem"))).toString("base64") }));
  try {
    await execute(["compose", "-f", composePath, "run", "--rm", "--no-deps", "-T", "initialize"], payload);
  } finally {
    payload.fill(0);
  }
  const ctx = { directory, project, composePath, fixture, imageId };
  const path = join(directory, "context.json");
  await fs.writeFile(path, JSON.stringify(ctx), { mode: 384 });
  return path;
}
async function context(path) {
  const c = JSON.parse(await fs.readFile(path, "utf8"));
  assert.equal(c.imageId, imageId);
  const dc = (args, input, expected = 0) => execute(["compose", "-f", c.composePath, ...args], input, expected);
  const id = async () => {
    const v = await dc(["ps", "-a", "-q", "server"]);
    assert(v);
    return v;
  };
  const exec = (code, input, expected = 0) => dc(["exec", "-T", "server", "node", "--input-type=module", "-e", code], input, expected);
  const admin = async (command, input, expected = 0) => JSON.parse(await exec(
    "import{mkdtemp,writeFile,rm}from'node:fs/promises';import{spawnSync}from'node:child_process';let s='';for await(const b of process.stdin)s+=b;const d=await mkdtemp('/tmp/sft-input-');try{const p=d+'/input.json';await writeFile(p,s,{mode:0o600});const r=spawnSync(process.execPath,['dist/tools/admin.js','--socket','/run/app/admin.sock',process.argv[1],'--input-file',p],{encoding:'utf8'});process.stdout.write(r.stdout);process.stderr.write(r.stderr);process.exitCode=r.status??1;}finally{await rm(d,{recursive:true,force:true});}".replace("process.argv[1]", JSON.stringify(command)),
    JSON.stringify(input ?? {}),
    expected
  ));
  async function start(held = false) {
    await dc(["up", "-d", "--no-build", "server"]);
    await until(async () => {
      try {
        const h = await admin("health");
        return held ? h.phase === "MAINTENANCE" : h.healthy === true;
      } catch {
        return false;
      }
    }, 45e3);
    const info = JSON.parse(await execute(["inspect", await id()]))[0];
    assert.equal(info.Image, imageId);
    return info;
  }
  async function stop() {
    const begin = performance.now();
    await dc(["stop", "server"]);
    const state = JSON.parse(await execute(["inspect", "--format", "{{json .State}}", await id()]));
    assert.equal(state.Running, false);
    assert.equal(state.ExitCode, 0);
    assert.equal(state.OOMKilled, false);
    return { durationMs: Math.round(performance.now() - begin), exitCode: state.ExitCode, oomKilled: state.OOMKilled };
  }
  const profile = await loadClientProfile(c.fixture.clientProfileFile), trust = await loadClientTrust(profile);
  const accounts = JSON.parse(await fs.readFile(c.fixture.accountsFile, "utf8")).accounts;
  const hashes = new HashPool({ workerUrl: pathToFileURL(resolve("dist/server/hash-worker.js")) });
  const peers = /* @__PURE__ */ new Set();
  async function connect(index = 0, login = true) {
    const session = new SessionClient(void 0, { enableResume: true, enableKeyAuth: true }), peer = { session, engine: new TransferClient(session) };
    peers.add(peer);
    await session.connect({ host: profile.host, port: profile.port, servername: profile.servername, trust });
    if (login) await session.loginPassword(accounts[index].username, accounts[index].password);
    return peer;
  }
  async function disconnect(peer) {
    peer.session.disconnect();
    await peer.engine.close();
    peers.delete(peer);
  }
  async function openSource(path2) {
    const v = await fs.stat(path2, { bigint: true });
    return await SourceFile.open(path2, { dev: String(v.dev), ino: String(v.ino) });
  }
  async function selection(label) {
    const p = await fs.stat(c.directory, { bigint: true });
    return { destinationPath: join(c.directory, `${label}-${randomUUID()}.bin`), parentIdentity: { dev: String(p.dev), ino: String(p.ino) } };
  }
  async function objectDigest(objectId) {
    return await exec("import{createHash}from'node:crypto';import{createReadStream}from'node:fs';const h=createHash('sha256');for await(const b of createReadStream(" + JSON.stringify(`/data/objects/${objectId.slice(0, 2)}/${objectId}`) + "))h.update(b);process.stdout.write(h.digest('hex'));");
  }
  async function sql(query, parameters = []) {
    return JSON.parse(await exec("import Database from'better-sqlite3';let s='';for await(const b of process.stdin)s+=b;const q=JSON.parse(s),d=new Database('/data/metadata/metadata.db',{readonly:true});try{process.stdout.write(JSON.stringify(d.prepare(q.sql).all(...q.params)));}finally{d.close();}", JSON.stringify({ sql: query, params: parameters })));
  }
  async function close() {
    for (const peer of peers) await disconnect(peer);
    await hashes.close();
  }
  async function record(label, value) {
    await fs.writeFile(join(c.directory, `${label}.json`), JSON.stringify(value, null, 2) + "\n", { mode: 384 });
  }
  return { ...c, dc, id, exec, admin, start, stop, profile, trust, accounts, hashes, peers, connect, disconnect, openSource, selection, objectDigest, sql, close, record };
}
export {
  SessionClient,
  TransferClient,
  assert,
  context,
  delay,
  execute,
  fileSha,
  fs,
  imageId,
  join,
  randomUUID,
  resolve,
  setup,
  until
};
