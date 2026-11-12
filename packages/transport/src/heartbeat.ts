import { randomBytes } from 'node:crypto';
import { MessageType, validateG1Response, type EndpointRole, type Frame, type JsonObject } from '../../protocol/src/index.js';

interface HeartbeatPeer {
  request(type: typeof MessageType.PING, metadata: JsonObject, options: { timeoutMs: number }): Promise<Frame>;
  close(code: string): void;
}

/** Business traffic never counts as a heartbeat response. */
export class Heartbeat {
  private readonly now: () => number;
  private readonly cancelRepeat: () => void;
  private readonly after: (callback: () => void, delayMs: number) => () => void;
  private cancelDeadline: (() => void) | null = null;
  private deadlineGeneration = 0;
  private lastPong: number;
  private pending = false;
  private stopped = false;
  private sent = 0;
  private received = 0;

  constructor(private readonly peer: HeartbeatPeer, private readonly peerRole: EndpointRole,
    options: {
      now?: () => number;
      repeat?: (callback: () => void, intervalMs: number) => () => void;
      after?: (callback: () => void, delayMs: number) => () => void;
    } = {}) {
    this.now = options.now ?? (() => performance.now());
    this.lastPong = this.now();
    const repeat = options.repeat ?? ((callback, intervalMs) => { const timer = setInterval(callback, intervalMs); timer.unref(); return () => clearInterval(timer); });
    this.after = options.after ?? ((callback, delayMs) => { const timer = setTimeout(callback, delayMs); timer.unref(); return () => clearTimeout(timer); });
    this.cancelRepeat = repeat(() => this.tick(), 15_000);
    this.armDeadline();
  }

  private expire(): boolean {
    if (this.stopped) return true;
    if (this.now() - this.lastPong < 45_000) return false;
    this.stop();
    this.peer.close('HEARTBEAT_TIMEOUT');
    return true;
  }

  private armDeadline(): void {
    this.cancelDeadline?.();
    const generation = ++this.deadlineGeneration;
    const remaining = this.lastPong + 45_000 - this.now();
    this.cancelDeadline = this.after(() => {
      if (this.stopped || generation !== this.deadlineGeneration) return;
      this.cancelDeadline = null;
      // Timers may run fractionally early; retain a callback until the deadline.
      if (!this.expire()) this.armDeadline();
    }, Math.max(1, Math.ceil(remaining)));
  }

  private tick(): void {
    if (this.expire()) return;
    if (this.pending) return;
    this.pending = true;
    this.sent++;
    const nonce = randomBytes(16).toString('hex');
    void this.peer.request(MessageType.PING, { nonce }, { timeoutMs: 30_000 }).then(frame => {
      // An overdue callback must not let a late PONG revive an expired peer.
      if (this.expire()) return;
      const reply = validateG1Response(frame, this.peerRole);
      if (reply.type !== MessageType.PING || reply.metadata.nonce !== nonce) throw new Error('Invalid heartbeat');
      this.lastPong = this.now();
      this.received++;
      this.armDeadline();
    }).catch(error => {
      // A control timeout does not extend liveness; the 45-second timer still closes it.
      if (!this.stopped && (error as { code?: string }).code !== 'REQUEST_TIMEOUT') {
        this.stop(); this.peer.close('HEARTBEAT_INVALID');
      }
    }).finally(() => { this.pending = false; });
  }

  stats(): { sent: number; received: number; pending: boolean; ageMs: number } {
    return { sent: this.sent, received: this.received, pending: this.pending, ageMs: Math.max(0, this.now() - this.lastPong) };
  }

  stop(): void {
    if (this.stopped) return;
    this.stopped = true;
    ++this.deadlineGeneration;
    this.cancelRepeat();
    this.cancelDeadline?.();
    this.cancelDeadline = null;
  }
}
