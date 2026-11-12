/** Runs as the real service UID inside the business container; emits no secrets. */
import assert from 'node:assert/strict';
import { constants } from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import { lstat, open, readFile, writeFile, unlink, readdir } from 'node:fs/promises';
import Database from 'better-sqlite3';

assert.equal(process.getuid(), 10001); assert.equal(process.getgid(), 10001);
const denied = error => ['EROFS', 'EACCES', 'EPERM', 'ENOENT'].includes(error.code);
await assert.rejects(writeFile(`/app/denied-${randomUUID()}`, 'probe', { flag: 'wx' }), denied);
await assert.rejects(writeFile(`/run/secrets/sft/denied-${randomUUID()}`, 'probe', { flag: 'wx' }), denied);
await assert.rejects(readFile('/etc/shadow'), denied);
await assert.rejects(lstat('/Users'), denied);
const key = await open('/run/secrets/sft/server.key', constants.O_RDONLY | constants.O_NOFOLLOW);
try { const info = await key.stat(); assert.equal(info.uid, 10001); assert.equal(info.mode & 0o077, 0); assert(info.size > 0); }
finally { await key.close(); }
const status = await readFile('/proc/self/status', 'utf8');
assert.match(status, /^CapEff:\s+0+$/m); assert.match(status, /^NoNewPrivs:\s+1$/m);
const memoryMax = (await readFile('/sys/fs/cgroup/memory.max', 'utf8')).trim();
const pidsMax = (await readFile('/sys/fs/cgroup/pids.max', 'utf8')).trim();
const cpuMax = (await readFile('/sys/fs/cgroup/cpu.max', 'utf8')).trim();
assert.equal(memoryMax, '1073741824'); assert.equal(pidsMax, '128'); assert.equal(cpuMax, '200000 100000');
const limits = await readFile('/proc/self/limits', 'utf8'); assert.match(limits, /^Max open files\s+1024\s+1024\s+files[ \t]*$/m);
const writable = `/data/.permission-${randomUUID()}`;
await writeFile(writable, 'data writable', { flag: 'wx', mode: 0o600 }); await unlink(writable);
const db = new Database('/data/metadata/metadata.db', { readonly: true, fileMustExist: true });
let integrity;
try { integrity = db.pragma('integrity_check', { simple: true }); assert.equal(integrity, 'ok'); } finally { db.close(); }
const processes = [];
for (const pid of (await readdir('/proc')).filter(value => /^\d+$/.test(value))) {
  const cmd = await readFile(`/proc/${pid}/cmdline`, 'utf8').catch(() => '');
  if (!cmd.includes('dist/server/main.js')) continue;
  const processStatus = await readFile(`/proc/${pid}/status`, 'utf8');
  assert.match(processStatus, /^Uid:\s+10001\s+10001\s+10001\s+10001$/m);
  assert.match(processStatus, /^CapEff:\s+0+$/m); assert.match(processStatus, /^NoNewPrivs:\s+1$/m);
  processes.push(Number(pid));
}
assert(processes.length > 0, 'Business service is not running');
let object = null;
if (process.argv[2]) {
  const id = process.argv[2]; assert.match(id, /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
  const path = `/data/objects/${id.slice(0, 2)}/${id}`;
  assert((await lstat(path)).isFile());
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW), hash = createHash('sha256'), chunk = Buffer.alloc(65536);
  let size = 0;
  try { for (;;) { const result = await file.read(chunk, 0, chunk.length, size); if (!result.bytesRead) break; hash.update(chunk.subarray(0, result.bytesRead)); size += result.bytesRead; } }
  finally { await file.close(); }
  object = { size, sha256: hash.digest('hex') };
}
const nativeBuild = JSON.parse(await readFile('/app/native-build.json', 'utf8'));
assert.equal(nativeBuild.arch, process.arch); assert.equal(nativeBuild.platform, process.platform);
assert.equal(createHash('sha256').update(await readFile(`/app/${nativeBuild.binary}`)).digest('hex'), nativeBuild.binarySha256);
process.stdout.write(JSON.stringify({ status: 'passed', uid: process.getuid(), gid: process.getgid(), node: process.version,
  platform: process.platform, arch: process.arch, businessProcessIds: processes,
  readOnlyApplication: true, readOnlySecrets: true, privateKeyReadableByOwnerOnly: true,
  protectedFileDenied: true, hostPrivatePathUnavailable: true, capabilities: 'none', noNewPrivileges: true,
  memoryMax, pidsMax, cpuMax, openFiles: 1024, dataWritable: true, databaseIntegrity: integrity, nativeBuild, object }) + '\n');
