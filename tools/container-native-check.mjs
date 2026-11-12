/** Build-time check of npm lock integrity metadata, actual ELF and SQLite IO. */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFile, readdir, unlink, mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import Database from 'better-sqlite3';

assert.equal(process.platform, 'linux'); assert(['arm64', 'x64'].includes(process.arch));
const lock = JSON.parse(await readFile('package-lock.json', 'utf8')).packages['node_modules/better-sqlite3'];
const installed = JSON.parse(await readFile('node_modules/better-sqlite3/package.json', 'utf8'));
assert.equal(installed.version, lock.version); assert.equal(installed.version, '13.1.1');
assert.match(lock.resolved, /^https:\/\/registry\.npmjs\.org\/better-sqlite3\/-\/better-sqlite3-13\.1\.1\.tgz$/);
assert.match(lock.integrity, /^sha512-[A-Za-z0-9+/=]+$/);
const filename = `linux-${process.arch}.node`, folder = 'node_modules/better-sqlite3/prebuilds';
const binary = join(folder, filename), bytes = await readFile(binary);
assert.equal(bytes.subarray(0, 4).toString('hex'), '7f454c46'); assert.equal(bytes[4], 2); assert.equal(bytes[5], 1);
assert.equal(bytes.readUInt16LE(18), process.arch === 'arm64' ? 183 : 62);
const libraries = execFileSync('ldd', [binary], { encoding: 'utf8', timeout: 5000 });
assert(!libraries.includes('not found'));
const directory = await mkdtemp(join(tmpdir(), 'sft-native-'));
let database;
try {
  database = new Database(join(directory, 'probe.db'));
  assert.equal(database.pragma('journal_mode = WAL', { simple: true }), 'wal');
  database.pragma('synchronous = FULL'); assert.equal(database.pragma('synchronous', { simple: true }), 2);
  database.exec('CREATE TABLE probe (value TEXT NOT NULL)'); database.prepare('INSERT INTO probe VALUES (?)').run('linux-native-readback');
  database.close(); database = new Database(join(directory, 'probe.db'));
  assert.equal(database.prepare('SELECT value FROM probe').get().value, 'linux-native-readback');
  assert.equal(database.pragma('integrity_check', { simple: true }), 'ok');
} finally { database?.close(); await rm(directory, { recursive: true, force: true }); }
// Runtime includes only the Linux binary tested above; no foreign-platform binaries.
for (const entry of await readdir(folder)) if (entry !== filename) await unlink(join(folder, entry));
process.stdout.write(JSON.stringify({ dependency: 'better-sqlite3', version: installed.version,
  source: lock.resolved, npmLockIntegrity: lock.integrity, installation: 'npm ci --ignore-scripts; package-provided N-API binary',
  sourceCompiled: false, platform: process.platform, arch: process.arch, node: process.version,
  binary, binarySha256: createHash('sha256').update(bytes).digest('hex'), elfMachine: bytes.readUInt16LE(18),
  dynamicLibraries: libraries.trim().split('\n').map(value => value.trim().replace(/ \(0x[0-9a-f]+\)/g, '')),
  database: { journalMode: 'wal', synchronous: 2, closeReopenReadback: true, integrity: 'ok' } }) + '\n');
