import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { DatabaseError } from './types.js';
import { identifier, integer, object } from './validation.js';

type Scope = 'tasks' | 'files' | 'retirement-debts' | 'retirement-sweep';
interface Position { time: number; id: string }

/** Read-only maintenance pages have no authority to mutate or recover a lease. */
export class InspectionCursor {
  private readonly key = randomBytes(32);
  encode(scope: Scope, position: Position): string {
    const payload = Buffer.from(JSON.stringify({ scope, expiresAt: scope === 'retirement-sweep' ? null : Date.now() + 300_000, position }));
    return Buffer.concat([createHmac('sha256', this.key).update(payload).digest(), payload]).toString('base64url');
  }
  decode(value: unknown, scope: Scope): Position {
    if (value === undefined) return { time: 0, id: '' };
    if (typeof value !== 'string' || value.length > 512 || !/^[A-Za-z0-9_-]+$/.test(value)) throw new DatabaseError('CURSOR_INVALID');
    let decoded: unknown;
    try {
      const bytes = Buffer.from(value, 'base64url'), payload = bytes.subarray(32);
      if (bytes.length < 33 || bytes.toString('base64url') !== value
        || !timingSafeEqual(bytes.subarray(0, 32), createHmac('sha256', this.key).update(payload).digest())) throw new Error();
      decoded = JSON.parse(payload.toString('utf8'));
    } catch { throw new DatabaseError('CURSOR_INVALID'); }
    const data = object(decoded, ['scope', 'expiresAt', 'position']);
    if (data.scope !== scope) throw new DatabaseError('CURSOR_INVALID');
    if (scope === 'retirement-sweep') { if (data.expiresAt !== null) throw new DatabaseError('CURSOR_INVALID'); }
    else if (typeof data.expiresAt !== 'number' || !Number.isSafeInteger(data.expiresAt) || data.expiresAt <= Date.now()) throw new DatabaseError('CURSOR_EXPIRED');
    const position = object(data.position, ['time', 'id']);
    return { time: integer(position.time, 0, Number.MAX_SAFE_INTEGER), id: identifier(position.id) };
  }
}
