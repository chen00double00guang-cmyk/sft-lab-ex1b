import net from 'node:net';
import { lstat, realpath } from 'node:fs/promises';
import { dirname } from 'node:path';
import { AdminError, AdminFrameReader, adminRequest, encodeAdminMessage, parseAdminResponse } from './protocol.js';
import type { JsonObject } from '../../../../packages/protocol/src/types.js';

/** Same local owner and private directory must be verified before sending secrets. */
export async function callAdmin(path: string, command: string, input: JsonObject = {}, timeoutMs = 5000): Promise<JsonObject> {
  const [directory, info] = await Promise.all([lstat(dirname(path)), lstat(path)]);
  if (!directory.isDirectory() || directory.isSymbolicLink() || (directory.mode & 0o077) !== 0 || directory.uid !== process.getuid?.()
    || await realpath(dirname(path)) !== dirname(path) || !info.isSocket() || info.isSymbolicLink() || (info.mode & 0o777) !== 0o600 || info.uid !== process.getuid?.()) {
    throw new AdminError('ADMIN_SOCKET_UNSAFE');
  }
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 300000) throw new AdminError('ADMIN_BAD_OPTIONS');
  const request = adminRequest(command, input), packet = encodeAdminMessage(request);
  return new Promise<JsonObject>((resolve, reject) => {
    const socket = net.createConnection(path), reader = new AdminFrameReader(); let settled = false;
    const finish = (error: Error | null, result?: JsonObject) => {
      if (settled) return; settled = true; clearTimeout(timer); reader.dispose(); packet.fill(0); socket.destroy();
      if (error) reject(error); else resolve(result!);
    };
    const timer = setTimeout(() => finish(new AdminError('ADMIN_TIMEOUT')), timeoutMs);
    socket.once('connect', () => { socket.write(packet, () => packet.fill(0)); });
    socket.on('data', chunk => {
      try { const body = reader.push(chunk); if (!body) return;
        const response = parseAdminResponse(body, request.requestId); finish(response.ok ? null : new AdminError(response.code), response.ok ? response.result : undefined);
      } catch { finish(new AdminError('ADMIN_BAD_MESSAGE')); }
      finally { chunk.fill(0); }
    });
    socket.on('error', () => finish(new AdminError('ADMIN_UNAVAILABLE')));
    socket.once('close', () => finish(new AdminError('ADMIN_CONNECTION_CLOSED')));
  });
}
