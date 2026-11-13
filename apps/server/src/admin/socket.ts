import net from 'node:net';
import { chmod, lstat, mkdir, realpath, unlink } from 'node:fs/promises';
import { basename, dirname, isAbsolute, join } from 'node:path';
import { AdminError, AdminFrameReader, ADMIN_MAX_CONNECTIONS, encodeAdminMessage, parseAdminRequest } from './protocol.js';
import type { AdminRequest, AdminResponse } from './protocol.js';
import type { JsonObject } from '../../../../packages/protocol/src/types.js';

type Dispatch = (request: AdminRequest, signal: AbortSignal) => Promise<JsonObject>;
interface Connection { socket: net.Socket; controller: AbortController; job: Promise<void> | null }
async function privateSocketPath(path: string): Promise<string> {
  if (!isAbsolute(path) || path.includes('\0') || Buffer.byteLength(path) > 100) throw new AdminError('ADMIN_SOCKET_PATH');
  const parent = dirname(path);
  try { await mkdir(parent, { mode: 0o700 }); } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error; }
  const info = await lstat(parent);
  if (!info.isDirectory() || info.isSymbolicLink() || (info.mode & 0o077) !== 0 || info.uid !== process.getuid?.()
    || await realpath(parent) !== parent || basename(path) === '.') throw new AdminError('ADMIN_SOCKET_UNSAFE');
  return join(parent, basename(path));
}
async function removeStale(path: string): Promise<void> {
  let before;
  try { before = await lstat(path); } catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return; throw error; }
  if (!before.isSocket() || before.isSymbolicLink() || (before.mode & 0o077) !== 0 || before.uid !== process.getuid?.()) throw new AdminError('ADMIN_SOCKET_UNSAFE');
  const stale = await new Promise<boolean>((resolve, reject) => {
    const probe = net.createConnection(path); const timer = setTimeout(() => { probe.destroy(); reject(new AdminError('ADMIN_SOCKET_IN_USE')); }, 500);
    probe.once('connect', () => { clearTimeout(timer); probe.destroy(); resolve(false); });
    probe.once('error', error => { clearTimeout(timer); probe.destroy();
      if ((error as NodeJS.ErrnoException).code === 'ECONNREFUSED') resolve(true); else reject(new AdminError('ADMIN_SOCKET_UNSAFE')); });
  });
  if (!stale) throw new AdminError('ADMIN_SOCKET_IN_USE');
  const after = await lstat(path);
  if (after.dev !== before.dev || after.ino !== before.ino) throw new AdminError('ADMIN_SOCKET_UNSAFE');
  await unlink(path);
}
/** Local trusted-operator channel. Directory ownership plus 0600 socket is the boundary. */
export class AdminSocket {
  private readonly server = net.createServer({ allowHalfOpen: true }, socket => this.accept(socket));
  private readonly connections = new Set<Connection>();
  private ready = false;
  private closing = false;
  private closePromise: Promise<void> | null = null;
  private startPromise: Promise<void> | null = null;
  private path: string | null = null;
  constructor(private readonly dispatch: Dispatch, private readonly options: { timeoutMs?: number } = {}) {
    const timeout = options.timeoutMs ?? 5000;
    if (!Number.isInteger(timeout) || timeout < 1 || timeout > 300000) throw new AdminError('ADMIN_BAD_OPTIONS');
    this.server.on('error', () => {});
  }
  start(path: string): Promise<void> {
    if (this.startPromise || this.closing) return Promise.reject(new AdminError('ADMIN_LIFECYCLE'));
    this.startPromise = this.bind(path); return this.startPromise;
  }
  private async bind(path: string): Promise<void> {
    const safe = await privateSocketPath(path); await removeStale(safe);
    if (this.closing) throw new AdminError('ADMIN_LIFECYCLE');
    this.path = safe;
    try {
      await new Promise<void>((resolve, reject) => {
        const error = (value: Error) => { this.server.off('listening', listen); reject(value); };
        const listen = () => { this.server.off('error', error); resolve(); };
        this.server.once('error', error); this.server.once('listening', listen); this.server.listen(safe);
      });
      await chmod(safe, 0o600); this.ready = !this.closing;
      if (this.closing) throw new AdminError('ADMIN_LIFECYCLE');
    } catch (error) {
      this.ready = false;
      if (this.server.listening) await new Promise<void>(resolve => this.server.close(() => resolve()));
      throw error;
    }
  }
  stats() { return { ready: this.ready, connections: this.connections.size, executing: [...this.connections].filter(value => value.job).length }; }
  private accept(socket: net.Socket): void {
    socket.on('error', () => {});
    if (!this.ready || this.closing || this.connections.size >= ADMIN_MAX_CONNECTIONS) { socket.destroy(); return; }
    const value: Connection = { socket, controller: new AbortController(), job: null }, reader = new AdminFrameReader();
    this.connections.add(value);
    const timer = setTimeout(() => { value.controller.abort(); socket.destroy(); }, this.options.timeoutMs ?? 5000);
    socket.once('close', () => {
      clearTimeout(timer); value.controller.abort(); reader.dispose(); if (!value.job) this.connections.delete(value);
    });
    socket.on('end', () => { if (!value.job) socket.destroy(); });
    socket.on('data', chunk => {
      try {
        const body = reader.push(chunk); if (!body) return;
        const request = parseAdminRequest(body); reader.dispose(); socket.pause();
        value.job = this.execute(value, request).finally(() => {
          value.job = null; if (socket.destroyed) this.connections.delete(value);
        });
      } catch { socket.destroy(); }
      finally { chunk.fill(0); }
    });
  }
  private async execute(value: Connection, request: AdminRequest): Promise<void> {
    let response: AdminResponse;
    try { response = { version: 1, requestId: request.requestId, ok: true, result: await this.dispatch(request, value.controller.signal) }; }
    catch (error) {
      const code = (error as { code?: unknown })?.code;
      response = { version: 1, requestId: request.requestId, ok: false,
        code: typeof code === 'string' && /^[A-Z][A-Z0-9_]{0,63}$/.test(code) ? code : 'ADMIN_OPERATION_FAILED' };
    } finally { request.input = {}; }
    if (value.socket.destroyed) return;
    let bytes: Buffer;
    try { bytes = encodeAdminMessage(response); }
    catch { bytes = encodeAdminMessage({ version: 1, requestId: request.requestId, ok: false, code: 'ADMIN_RESULT_LIMIT' }); }
    await new Promise<void>(resolve => {
      value.socket.once('close', resolve); value.socket.end(bytes, () => { bytes.fill(0); value.socket.destroy(); resolve(); });
    });
    bytes.fill(0);
  }
  close(): Promise<void> {
    this.closing = true; this.ready = false;
    this.closePromise ??= (async () => {
      await this.startPromise?.catch(() => {});
      const closing = this.server.listening ? new Promise<void>(resolve => this.server.close(() => resolve())) : Promise.resolve();
      for (const value of this.connections) { value.controller.abort(); value.socket.destroy(); }
      await closing; await Promise.allSettled([...this.connections].flatMap(value => value.job ? [value.job] : []));
    })();
    return this.closePromise;
  }
}
