import { isIP, SocketAddress } from 'node:net';

export type LimitDecision = { allowed: true } | {
  allowed: false; reason: 'RATE_LIMITED' | 'CAPACITY'; retryAfterMs: number;
};

interface Entry { attempts: number[]; expiresAt: number }

/** A rolling window shared by all connections; full tables never evict live budgets. */
export class AuthRateLimiter {
  private readonly entries = new Map<string, Entry>();
  private lastNow = 0;
  private readonly maxEntries: number;
  private readonly now: () => number;
  private readonly windowMs = 60_000;

  constructor(options: { maxEntries?: number; now?: () => number } = {}) {
    this.maxEntries = options.maxEntries ?? 4096;
    this.now = options.now ?? (() => performance.now());
    if (!Number.isInteger(this.maxEntries) || this.maxEntries < 2 || this.maxEntries > 4096) {
      throw new RangeError('Limiter table must contain 2–4096 entries');
    }
  }

  get size(): number { return this.entries.size; }

  consume(input: { usernameKey: string; remoteAddress: string }): LimitDecision {
    if (!input.usernameKey || Buffer.byteLength(input.usernameKey, 'utf8') > 256
      || isIP(input.remoteAddress) === 0) throw new TypeError('Invalid rate-limit identity');
    const sampled = this.now();
    if (!Number.isFinite(sampled) || sampled < 0) throw new RangeError('Invalid monotonic clock');
    const now = this.lastNow = Math.max(this.lastNow, sampled);
    for (const [key, entry] of this.entries) {
      if (entry.expiresAt <= now) this.entries.delete(key);
    }
    const canonicalAddress = new SocketAddress({ address: input.remoteAddress,
      family: isIP(input.remoteAddress) === 4 ? 'ipv4' : 'ipv6' }).address;
    const address = canonicalAddress.startsWith('::ffff:') && isIP(canonicalAddress.slice(7)) === 4
      ? canonicalAddress.slice(7) : canonicalAddress;
    // The caller supplies the same canonical username key used by the account store.
    const keys = [`account:${input.usernameKey}`, `ip:${address}`] as const;
    const limits = [5, 30] as const;
    let retryAfterMs = 0;
    for (let index = 0; index < keys.length; index++) {
      const entry = this.entries.get(keys[index]!);
      if (!entry) continue;
      while (entry.attempts.length > 0 && entry.attempts[0]! <= now - this.windowMs) entry.attempts.shift();
      if (entry.attempts.length >= limits[index]!) {
        retryAfterMs = Math.max(retryAfterMs, entry.attempts[0]! + this.windowMs - now);
      }
    }
    if (retryAfterMs > 0) return { allowed: false, reason: 'RATE_LIMITED', retryAfterMs: Math.ceil(retryAfterMs) };
    const missing = keys.filter(key => !this.entries.has(key)).length;
    if (this.entries.size + missing > this.maxEntries) {
      const earliest = Math.min(...[...this.entries.values()].map(entry => entry.expiresAt));
      return { allowed: false, reason: 'CAPACITY', retryAfterMs: Math.max(1, Math.ceil(earliest - now)) };
    }
    for (const key of keys) {
      const entry = this.entries.get(key) ?? { attempts: [], expiresAt: 0 };
      entry.attempts.push(now);
      entry.expiresAt = now + this.windowMs;
      this.entries.set(key, entry);
    }
    return { allowed: true };
  }
}
