import { randomUUID } from 'node:crypto';
import { encodeStrictJson, parseStrictJson } from '../../../../packages/protocol/src/strict-json.js';
import type { JsonObject } from '../../../../packages/protocol/src/types.js';

export const ADMIN_MAX_BYTES = 16 * 1024;
export const ADMIN_MAX_CONNECTIONS = 16;
const limits = { maxBytes: ADMIN_MAX_BYTES, maxDepth: 12, maxNodes: 2048 };
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export class AdminError extends Error {
  constructor(readonly code: string) { super(code); this.name = 'AdminError'; }
}
export interface AdminRequest { version: 1; requestId: string; command: string; input: JsonObject }
export type AdminResponse = { version: 1; requestId: string; ok: true; result: JsonObject }
  | { version: 1; requestId: string; ok: false; code: string };
const object = (value: unknown): value is JsonObject => value !== null && typeof value === 'object' && !Array.isArray(value);
function keys(value: JsonObject, expected: string[]): void {
  if (Object.keys(value).length !== expected.length || expected.some(key => !Object.hasOwn(value, key))) throw new AdminError('ADMIN_BAD_MESSAGE');
}
export function parseAdminRequest(bytes: Uint8Array): AdminRequest {
  try {
    const value = parseStrictJson(bytes, limits); keys(value, ['version', 'requestId', 'command', 'input']);
    if (value.version !== 1 || typeof value.requestId !== 'string' || !uuid.test(value.requestId)
      || typeof value.command !== 'string' || !/^[a-z][a-zA-Z0-9.]{0,47}$/.test(value.command) || !object(value.input)) throw new AdminError('ADMIN_BAD_MESSAGE');
    return value as unknown as AdminRequest;
  } catch { throw new AdminError('ADMIN_BAD_MESSAGE'); }
}
export function parseAdminResponse(bytes: Uint8Array, requestId: string): AdminResponse {
  try {
    const value = parseStrictJson(bytes, limits); keys(value, value.ok === true ? ['version', 'requestId', 'ok', 'result'] : ['version', 'requestId', 'ok', 'code']);
    if (value.version !== 1 || value.requestId !== requestId || (value.ok !== true && value.ok !== false)
      || value.ok === true && !object(value.result) || value.ok === false && (typeof value.code !== 'string' || !/^[A-Z][A-Z0-9_]{0,63}$/.test(value.code))) throw new AdminError('ADMIN_BAD_MESSAGE');
    return value as unknown as AdminResponse;
  } catch { throw new AdminError('ADMIN_BAD_MESSAGE'); }
}
export function adminRequest(command: string, input: JsonObject = {}): AdminRequest {
  const value: AdminRequest = { version: 1, requestId: randomUUID(), command, input };
  const encoded = encodeStrictJson({ ...value }, limits);
  try { parseAdminRequest(encoded); return value; } finally { encoded.fill(0); }
}
export function encodeAdminMessage(value: AdminRequest | AdminResponse): Buffer {
  const body = encodeStrictJson({ ...value }, limits), frame = Buffer.alloc(4 + body.length);
  frame.writeUInt32BE(body.length); frame.set(body, 4); body.fill(0); return frame;
}
/** One bounded message per connection. Never allocate from an unchecked length. */
export class AdminFrameReader {
  private readonly header = Buffer.alloc(4);
  private headerBytes = 0;
  private body: Buffer | null = null;
  private bodyBytes = 0;
  private finished = false;
  push(chunk: Uint8Array): Buffer | null {
    if (this.finished) throw new AdminError('ADMIN_BAD_MESSAGE');
    let offset = 0;
    if (this.headerBytes < 4) {
      const count = Math.min(4 - this.headerBytes, chunk.length); this.header.set(chunk.subarray(0, count), this.headerBytes);
      this.headerBytes += count; offset += count;
      if (this.headerBytes < 4) return null;
      const length = this.header.readUInt32BE();
      if (length < 2 || length > ADMIN_MAX_BYTES) throw new AdminError('ADMIN_MESSAGE_LIMIT');
      this.body = Buffer.alloc(length);
    }
    const body = this.body!, count = Math.min(body.length - this.bodyBytes, chunk.length - offset);
    body.set(chunk.subarray(offset, offset + count), this.bodyBytes); this.bodyBytes += count; offset += count;
    if (offset !== chunk.length) throw new AdminError('ADMIN_BAD_MESSAGE');
    if (this.bodyBytes < body.length) return null;
    this.finished = true; return body;
  }
  dispose(): void { this.header.fill(0); this.body?.fill(0); this.body = null; this.finished = true; }
}
