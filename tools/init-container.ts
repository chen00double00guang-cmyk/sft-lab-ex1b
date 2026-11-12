/** Create isolated host trust/accounts and seed empty owned Docker volumes. */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { constants } from 'node:fs';
import { lstat, mkdir, open, readFile } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { initLocal } from './init-local.js';

const directory = resolve('.runtime/container');
const reuse = process.argv.length === 3 && process.argv[2] === '--seed-existing';
assert(process.argv.length === 2 || reuse, 'Usage: node --import tsx tools/init-container.ts [--seed-existing]');
await mkdir('.runtime', { recursive: true, mode: 0o700 });
const parent = await lstat('.runtime'); assert(parent.isDirectory() && !parent.isSymbolicLink() && (parent.mode & 0o077) === 0);
if (!reuse) await initLocal({ directory, workerUrl: pathToFileURL(resolve('dist/server/database-worker.js')), port: 7443 });
const root = await lstat(directory); assert(root.isDirectory() && !root.isSymbolicLink() && (root.mode & 0o077) === 0);
await readFile(join(directory, 'initialized.json'));
async function privateInput(path: string, limit: number): Promise<string> {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = await file.stat(); assert(before.isFile() && before.size > 0 && before.size <= limit && (before.mode & 0o077) === 0);
    const bytes = Buffer.alloc(before.size + 1); let length = 0;
    try {
      for (;;) { const result = await file.read(bytes, length, bytes.length - length, length); if (!result.bytesRead) break; length += result.bytesRead; if (length === bytes.length) break; }
      const after = await file.stat(); assert.equal(length, before.size); assert.equal(after.size, before.size); assert.equal(after.mtimeMs, before.mtimeMs);
      return bytes.subarray(0, length).toString('base64');
    } finally { bytes.fill(0); }
  } finally { await file.close(); }
}
const payload = Buffer.from(JSON.stringify({ schemaVersion: 1,
  database: await privateInput(join(directory, 'data/metadata/metadata.db'), 4 * 1024 ** 2),
  cert: await privateInput(join(directory, 'server-secrets/server.pem'), 1024 ** 2),
  key: await privateInput(join(directory, 'server-secrets/server.key'), 1024 ** 2),
  ca: await privateInput(join(directory, 'client-trust/ca.pem'), 1024 ** 2),
  crl: await privateInput(join(directory, 'client-trust/crl.pem'), 1024 ** 2),
}));
try {
  await new Promise<void>((resolveResult, reject) => {
    const child = spawn('docker', ['compose', '-f', 'deploy/compose.yaml', 'run', '--rm', '--no-deps', '-T', 'initialize'],
      { stdio: ['pipe', 'inherit', 'inherit'] });
    child.once('error', reject);
    child.stdin.on('error', reject);
    child.once('exit', (code, signal) => code === 0 ? resolveResult() : reject(new Error(`Container initialization failed (${code ?? signal})`)));
    child.stdin.end(payload);
  });
} finally { payload.fill(0); }
console.log('Container fixtures initialized; accounts and client trust remain under .runtime/container.');
