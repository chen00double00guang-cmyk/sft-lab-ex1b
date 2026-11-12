import assert from 'node:assert/strict';
import { constants } from 'node:fs';
import { open, mkdir, readFile, writeFile, link, unlink, lstat } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomUUID } from 'node:crypto';

assert.equal(process.getuid(), 10001);
const root = '/data';
assert((await lstat(root)).isDirectory());
const dir = `${root}/storage-${randomUUID()}`;
await mkdir(dir, { mode: 0o700 });
const part = `${dir}/file.part`;
const final = `${dir}/file.bin`;
const bytes = Buffer.from('G0 volume durability probe');
const file = await open(part, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o600);
try { await file.writeFile(bytes); await file.sync(); } finally { await file.close(); }
await link(part, final);
await assert.rejects(link(part, final), { code: 'EEXIST' });
await unlink(part);
const parent = await open(dir, constants.O_RDONLY | constants.O_DIRECTORY);
try { await parent.sync(); } finally { await parent.close(); }
assert.deepEqual(await readFile(final), bytes);
await assert.rejects(writeFile('/app/forbidden-probe', 'forbidden'), error => ['EROFS', 'EACCES'].includes(error.code));
await assert.rejects(readFile('/etc/shadow'), { code: 'EACCES' });
const status = await readFile('/proc/self/status', 'utf8');
assert.match(status, /^CapEff:\s+0+$/m);
assert.match(status, /^NoNewPrivs:\s+1$/m);
const { stdout } = await promisify(execFile)(process.execPath, ['dist/server/main.js', '--preflight'], { timeout: 15_000 });
const database = JSON.parse(stdout);
assert.equal(database.database.ok, true);
assert.equal(database.database.journalMode, 'wal');
assert.equal(database.database.synchronous, 2);
assert.equal(database.database.integrity, 'ok');
const memoryMax = (await readFile('/sys/fs/cgroup/memory.max', 'utf8')).trim();
const pidsMax = (await readFile('/sys/fs/cgroup/pids.max', 'utf8')).trim();
assert.equal(memoryMax, '1073741824');
assert.equal(pidsMax, '128');
process.stdout.write(JSON.stringify({ stage: 'G0', status: 'passed', uid: process.getuid(), arch: process.arch, node: process.version, readOnlyRoot: true, protectedFileDenied: true, capabilities: 'none', noNewPrivileges: true, memoryMax, pidsMax, storage: { noOverwrite: true, fileSync: true, directorySync: true, readback: true }, database }) + '\n');
