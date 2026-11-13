import { identifier, integer, object } from '../db/validation.js';
import { normalizeName } from '../../../../packages/protocol/src/transfer-messages.js';
import { AdminError } from './protocol.js';

function validate<T>(action: () => T): T { try { return action(); } catch { throw new AdminError('ADMIN_BAD_INPUT'); } }
export const fields = (value: unknown, required: string[], optional: string[] = []) => validate(() => object(value, required, optional));
export const id = (value: unknown) => validate(() => identifier(value));
export const number = (value: unknown, min: number, max: number) => validate(() => integer(value, min, max));
export const name = (value: unknown) => validate(() => normalizeName(value));
export function username(value: unknown): string {
  if (typeof value !== 'string' || Buffer.byteLength(value) < 1 || Buffer.byteLength(value) > 64
    || /[\p{C}]/u.test(value) || value !== value.normalize('NFC') || value !== value.trim()) throw new AdminError('ADMIN_BAD_INPUT');
  return value;
}
export function page(value: unknown): { afterId?: string; limit: number } {
  const data = fields(value, [], ['afterId', 'limit']);
  return { ...(data.afterId === undefined ? {} : { afterId: id(data.afterId) }), limit: number(data.limit ?? 20, 1, 20) };
}
export function inspectionPage(value: unknown): { cursor?: string; limit: number } {
  const data = fields(value, [], ['cursor', 'limit']);
  if (data.cursor !== undefined && (typeof data.cursor !== 'string' || data.cursor.length > 512)) throw new AdminError('ADMIN_BAD_INPUT');
  return { ...(data.cursor === undefined ? {} : { cursor: data.cursor as string }), limit: number(data.limit ?? 10, 1, 10) };
}
