import { FrameFlag, isRequestType, MAX_UINT64, MessageType } from './constants.js';
import { ProtocolError, type EndpointRole, type FrameHeader } from './types.js';

export interface PendingRequest {
  readonly requestId: bigint;
  readonly type: MessageType;
  readonly deadlineMs: number;
}

export interface RequestLedgerOptions {
  readonly now?: () => number;
  readonly maxPending?: number;
  readonly maxTombstones?: number;
  readonly tombstoneTtlMs?: number;
  /** Defaults to 1 (client) / 2 (server); custom starts must retain the role parity. */
  readonly initialRequestId?: bigint;
}

export type ResponseResult =
  | { readonly status: 'matched'; readonly request: PendingRequest }
  | { readonly status: 'late' | 'duplicate'; readonly requestId: bigint };

type CorrelationHeader = Pick<FrameHeader, 'type' | 'flags' | 'requestId'>;
interface Tombstone {
  readonly request: PendingRequest;
  readonly reason: 'late' | 'duplicate';
  readonly expiresAt: number;
}

function positiveInteger(value: number, name: string): void {
  if (!Number.isSafeInteger(value) || value < 1) throw new RangeError(`${name} must be a positive safe integer`);
}

/** Own one ledger per connection. Persistent operation IDs are intentionally out of scope. */
export class RequestLedger {
  private readonly now: () => number;
  private readonly maxPending: number;
  private readonly maxTombstones: number;
  private readonly tombstoneTtlMs: number;
  private readonly ownParity: bigint;
  private nextId: bigint;
  private peerHighWater = 0n;
  private readonly pending = new Map<bigint, PendingRequest>();
  private readonly tombstones = new Map<bigint, Tombstone>();

  constructor(role: EndpointRole, options: RequestLedgerOptions = {}) {
    if (role !== 'client' && role !== 'server') throw new RangeError('Unknown endpoint role');
    this.ownParity = role === 'client' ? 1n : 0n;
    this.nextId = options.initialRequestId ?? (role === 'client' ? 1n : 2n);
    this.now = options.now ?? (() => performance.now());
    this.maxPending = options.maxPending ?? 32;
    this.maxTombstones = options.maxTombstones ?? 128;
    this.tombstoneTtlMs = options.tombstoneTtlMs ?? 30_000;
    positiveInteger(this.maxPending, 'maxPending');
    positiveInteger(this.maxTombstones, 'maxTombstones');
    positiveInteger(this.tombstoneTtlMs, 'tombstoneTtlMs');
    if (this.maxPending > 32 || this.maxTombstones > 128 || this.tombstoneTtlMs > 30_000) {
      throw new RangeError('Ledger options cannot exceed the connection budgets');
    }
    this.validateId(this.nextId, this.ownParity);
  }

  get pendingCount(): number { return this.pending.size; }
  get tombstoneCount(): number { this.prune(this.readTime()); return this.tombstones.size; }

  allocate(type: MessageType, timeoutMs = 10_000): bigint {
    if (!isRequestType(type)) throw new ProtocolError('BAD_FRAME', 'Message cannot initiate a request');
    positiveInteger(timeoutMs, 'timeoutMs');
    if (this.pending.size >= this.maxPending) throw new ProtocolError('REQUEST_LIMIT', 'Pending request budget exhausted');
    if (this.nextId > MAX_UINT64) throw new ProtocolError('REQUEST_ID_EXHAUSTED', 'Reconnect before sending another request');
    const now = this.readTime();
    const deadlineMs = now + timeoutMs;
    if (!Number.isFinite(deadlineMs) || deadlineMs <= now) throw new RangeError('Invalid request deadline');
    this.prune(now);
    const requestId = this.nextId;
    this.nextId += 2n;
    this.pending.set(requestId, Object.freeze({ requestId, type, deadlineMs }));
    return requestId;
  }

  acceptRequest(header: CorrelationHeader): void {
    if (header.flags !== FrameFlag.REQUEST || !isRequestType(header.type)) {
      throw new ProtocolError('BAD_FRAME', 'Expected a request message');
    }
    this.validateId(header.requestId, 1n - this.ownParity);
    if (header.requestId <= this.peerHighWater) {
      throw new ProtocolError('BAD_REQUEST_ID', 'Peer request identifiers must increase');
    }
    this.peerHighWater = header.requestId;
  }

  acceptResponse(header: CorrelationHeader): ResponseResult {
    if (header.flags !== FrameFlag.RESPONSE || (!isRequestType(header.type) && header.type !== MessageType.ERROR)) {
      throw new ProtocolError('BAD_FRAME', 'Expected a response message');
    }
    this.validateId(header.requestId, this.ownParity);
    const now = this.readTime();
    this.prune(now);
    const pending = this.pending.get(header.requestId);
    const tombstone = this.tombstones.get(header.requestId);
    const request = pending ?? tombstone?.request;
    if (request === undefined) throw new ProtocolError('UNEXPECTED_RESPONSE', 'No matching request');
    if (header.type !== request.type && header.type !== MessageType.ERROR) {
      throw new ProtocolError('UNEXPECTED_RESPONSE', 'Response type does not match request');
    }
    if (pending === undefined) {
      return { status: tombstone!.reason, requestId: header.requestId };
    }
    this.pending.delete(header.requestId);
    this.remember(pending, 'duplicate', now);
    return { status: 'matched', request: pending };
  }

  /** Call from the connection's timer; event-loop order settles deadline races. */
  expire(): readonly PendingRequest[] {
    const now = this.readTime();
    this.prune(now);
    const expired: PendingRequest[] = [];
    for (const [id, request] of this.pending) {
      if (request.deadlineMs <= now) {
        this.pending.delete(id);
        this.remember(request, 'late', now);
        expired.push(request);
      }
    }
    return expired;
  }

  private validateId(id: bigint, parity: bigint): void {
    if (typeof id !== 'bigint' || id <= 0n || id > MAX_UINT64 || id % 2n !== parity) {
      throw new ProtocolError('BAD_REQUEST_ID', 'Request identifier has an invalid range or role');
    }
  }

  private readTime(): number {
    const now = this.now();
    if (!Number.isFinite(now) || now < 0) throw new RangeError('Clock must return a nonnegative finite number');
    return now;
  }

  private remember(request: PendingRequest, reason: Tombstone['reason'], now: number): void {
    if (this.tombstones.size >= this.maxTombstones) {
      const oldest = this.tombstones.keys().next().value;
      if (oldest !== undefined) this.tombstones.delete(oldest);
    }
    this.tombstones.set(request.requestId, { request, reason, expiresAt: now + this.tombstoneTtlMs });
  }

  private prune(now: number): void {
    for (const [id, tombstone] of this.tombstones) {
      if (tombstone.expiresAt <= now) this.tombstones.delete(id);
    }
  }
}
