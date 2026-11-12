import { randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { resolveResources, type ResourceLimits, type ResourceOverrides } from '../../../packages/domain/src/resources.js';

export class AdmissionError extends Error {
  constructor(readonly code: 'SERVER_BUSY' | 'RATE_LIMITED') { super(code); }
}

/** Fractional tokens, monotonic sampling, and a finite initial burst. */
export class TokenBucket {
  private tokens: number;
  private sampled: number;
  constructor(readonly rate: number, readonly burst: number, private readonly now: () => number = () => performance.now()) {
    if (!Number.isFinite(rate) || rate <= 0 || !Number.isFinite(burst) || burst < 1) throw new RangeError('Invalid token budget');
    this.tokens = burst;
    this.sampled = now();
  }
  take(amount = 1): boolean {
    if (!Number.isFinite(amount) || amount < 0 || amount > this.burst) return false;
    const current = this.now();
    if (!Number.isFinite(current)) throw new RangeError('Invalid clock');
    const elapsed = Math.max(0, current - this.sampled);
    this.sampled = Math.max(current, this.sampled);
    this.tokens = Math.min(this.burst, this.tokens + elapsed * this.rate / 1000);
    if (this.tokens < amount) return false;
    this.tokens -= amount;
    return true;
  }
}

interface Admission { address: string; authenticated: boolean }
interface AddressBudget { bucket: TokenBucket; expiresAt: number; connected: number; unauthenticated: number }

export function canonicalAddress(address: string): string {
  if (isIP(address) === 0) throw new AdmissionError('SERVER_BUSY');
  // WHATWG URL normalizes the spelling of IPv6, including hex-encoded mapped IPv4.
  if (isIP(address) === 4) return address;
  const normalized = new URL(`http://[${address}]/`).hostname.slice(1, -1);
  if (normalized.startsWith('::ffff:')) {
    const words = normalized.slice(7).split(':');
    if (words.length === 2) {
      const hi = parseInt(words[0]!, 16), lo = parseInt(words[1]!, 16);
      return `${hi >>> 8}.${hi & 255}.${lo >>> 8}.${lo & 255}`;
    }
  }
  return normalized;
}

/** Owns accepted TCP sockets from before TLS until their final close event. */
export class AdmissionController {
  private readonly connections = new Map<string, Admission>();
  private readonly addresses = new Map<string, AddressBudget>();
  private readonly globalRate: TokenBucket;
  private unauthenticated = 0;
  private draining = false;
  private readonly now: () => number;
  private readonly resources: Readonly<ResourceLimits>;

  constructor(options: { now?: () => number; resources?: ResourceOverrides } = {}) {
    this.now = options.now ?? (() => performance.now());
    this.resources = resolveResources(options.resources);
    this.globalRate = new TokenBucket(this.resources.connectionRate, this.resources.connectionBurst, this.now);
  }

  acquire(remoteAddress: string): string {
    if (this.draining) throw new AdmissionError('SERVER_BUSY');
    const address = canonicalAddress(remoteAddress), now = this.now();
    for (const [key, value] of this.addresses) if (value.connected === 0 && value.expiresAt <= now) this.addresses.delete(key);
    // Charge rejected handshakes too, so a full connection table is not free work.
    if (!this.globalRate.take()) throw new AdmissionError('RATE_LIMITED');
    let budget = this.addresses.get(address);
    if (!budget) {
      if (this.addresses.size >= 4096) throw new AdmissionError('SERVER_BUSY');
      budget = { bucket: new TokenBucket(this.resources.addressConnectionRate, this.resources.addressConnectionBurst, this.now),
        expiresAt: now + 60_000, connected: 0, unauthenticated: 0 };
      this.addresses.set(address, budget);
    }
    budget.expiresAt = now + 60_000;
    if (!budget.bucket.take()) throw new AdmissionError('RATE_LIMITED');
    if (this.connections.size >= this.resources.maxConnections || this.unauthenticated >= this.resources.maxUnauthenticatedConnections
      || budget.connected >= this.resources.maxAddressConnections || budget.unauthenticated >= this.resources.maxAddressUnauthenticatedConnections) {
      throw new AdmissionError('SERVER_BUSY');
    }
    const token = randomUUID();
    this.connections.set(token, { address, authenticated: false });
    this.unauthenticated++; budget.connected++; budget.unauthenticated++;
    return token;
  }

  promote(token: string): void {
    const lease = this.connections.get(token);
    if (!lease || lease.authenticated) return;
    lease.authenticated = true;
    this.unauthenticated--;
    this.addresses.get(lease.address)!.unauthenticated--;
  }

  release(token: string): void {
    const lease = this.connections.get(token);
    if (!lease) return;
    this.connections.delete(token);
    const budget = this.addresses.get(lease.address)!;
    budget.connected--;
    if (!lease.authenticated) { this.unauthenticated--; budget.unauthenticated--; }
    budget.expiresAt = this.now() + 60_000;
  }

  drain(): void { this.draining = true; }
  stats(): { connected: number; unauthenticated: number; addresses: number; draining: boolean } {
    return { connected: this.connections.size, unauthenticated: this.unauthenticated, addresses: this.addresses.size, draining: this.draining };
  }
}
