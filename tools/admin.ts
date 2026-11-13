import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { isAbsolute, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { callAdmin } from '../apps/server/src/admin/client.js';
import { adminSocketPath } from '../apps/server/src/admin/location.js';
import { loadServerConfig } from '../packages/config/src/config.js';
import { AdminError, ADMIN_MAX_BYTES } from '../apps/server/src/admin/protocol.js';
import { parseStrictJson } from '../packages/protocol/src/strict-json.js';
import type { JsonObject } from '../packages/protocol/src/types.js';

async function privateInput(path: string): Promise<JsonObject> {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  let bytes: Buffer | undefined;
  try {
    const before = await file.stat();
    if (!before.isFile() || before.nlink !== 1 || before.uid !== process.getuid?.() || (before.mode & 0o077) !== 0
      || before.size < 2 || before.size > ADMIN_MAX_BYTES) throw new AdminError('ADMIN_INPUT_UNSAFE');
    bytes = Buffer.alloc(before.size + 1); let count = 0;
    while (count < bytes.length) { const part = await file.read(bytes, count, bytes.length - count, count); if (!part.bytesRead) break; count += part.bytesRead; }
    const after = await file.stat();
    if (count !== before.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs
      || after.nlink !== 1 || (after.mode & 0o077) !== 0) throw new AdminError('ADMIN_INPUT_UNSAFE');
    return parseStrictJson(bytes.subarray(0, count));
  } finally { bytes?.fill(0); await file.close(); }
}
export async function adminCli(args: string[]): Promise<void> {
  if ((args.length !== 3 && args.length !== 5) || !['--socket', '--config'].includes(args[0] ?? '')
    || args.length === 5 && args[3] !== '--input-file') throw new AdminError('ADMIN_USAGE');
  if (!args[1] || args[0] === '--socket' && !isAbsolute(args[1])) throw new AdminError('ADMIN_USAGE');
  const input = args[4] ? await privateInput(resolve(args[4])) : {};
  const socket = args[0] === '--socket' ? args[1] : await adminSocketPath(await loadServerConfig(resolve(args[1])));
  const result = await callAdmin(socket, args[2]!, input);
  process.stdout.write(`${JSON.stringify(result)}\n`);
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  void adminCli(process.argv.slice(2)).catch(error => {
    const code = (error as { code?: unknown })?.code;
    process.stderr.write(`${JSON.stringify({ ok: false, code: typeof code === 'string' && /^[A-Z][A-Z0-9_]{0,63}$/.test(code) ? code : 'ADMIN_FAILED' })}\n`);
    process.exitCode = 1;
  });
}
