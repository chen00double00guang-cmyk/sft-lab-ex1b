/** One-shot offline initialization. Bounded stdin, no host directory mounts. */
import assert from 'node:assert/strict';
import { constants } from 'node:fs';
import { lstat, mkdir, open, readdir, unlink, rmdir } from 'node:fs/promises';
import Database from 'better-sqlite3';

const created = [], directories = [], chunks = [];
let seed, bytes = 0;
try {
  assert.equal(process.getuid(), 10001);
  for (const path of ['/data', '/security', '/run/secrets/sft']) {
    const info = await lstat(path);
    assert(info.isDirectory() && !info.isSymbolicLink());
    assert.equal(info.uid, 10001); assert.equal(info.mode & 0o077, 0);
    assert.equal((await readdir(path)).length, 0, 'Destination must be empty');
  }
  for await (const chunk of process.stdin) {
    bytes += chunk.length; assert(bytes <= 8 * 1024 ** 2, 'Seed exceeds bounded input'); chunks.push(chunk);
  }
  seed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  assert.deepEqual(Object.keys(seed).sort(), ['ca', 'cert', 'crl', 'database', 'key', 'schemaVersion']);
  assert.equal(seed.schemaVersion, 1);
  await mkdir('/data/metadata', { mode: 0o700 }); directories.push('/data/metadata');
  for (const [field, path, limit] of [
    ['database', '/data/metadata/metadata.db', 4 * 1024 ** 2],
    ['cert', '/run/secrets/sft/server.pem', 1024 ** 2], ['key', '/run/secrets/sft/server.key', 1024 ** 2],
    ['ca', '/run/secrets/sft/ca.pem', 1024 ** 2], ['crl', '/run/secrets/sft/crl.pem', 1024 ** 2],
  ]) {
    assert.equal(typeof seed[field], 'string');
    const value = Buffer.from(seed[field], 'base64');
    assert(value.length > 0 && value.length <= limit && value.toString('base64') === seed[field]);
    const file = await open(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600);
    created.push(path);
    try { await file.writeFile(value); await file.sync(); } finally { value.fill(0); await file.close(); }
  }
  const db = new Database('/data/metadata/metadata.db', { readonly: true, fileMustExist: true });
  try { assert.equal(db.pragma('integrity_check', { simple: true }), 'ok'); }
  finally { db.close(); }
  for (const path of ['/data/metadata', '/data', '/run/secrets/sft']) {
    const directory = await open(path, constants.O_RDONLY | constants.O_DIRECTORY);
    try { await directory.sync(); } finally { await directory.close(); }
  }
  process.stdout.write(JSON.stringify({ status: 'initialized', uid: process.getuid(), database: 'ok', authorityPrivateKeyMounted: false }) + '\n');
} catch {
  for (const path of created.reverse()) await unlink(path).catch(() => undefined);
  for (const path of directories.reverse()) await rmdir(path).catch(() => undefined);
  process.stderr.write('CONTAINER_INIT_FAILED: empty owned volumes and valid seed required\n'); process.exitCode = 1;
} finally { for (const chunk of chunks) chunk.fill(0); }
