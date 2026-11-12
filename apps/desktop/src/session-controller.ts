import { SessionClient, type SessionSnapshot } from "../../../packages/client/src/session.js";
import type { ClientProfile } from "../../../packages/config/src/config.js";
import { loadClientTrust, type ClientTrust, type VerifiedTlsConnectionOptions } from "../../../packages/security/src/tls.js";
import { emptySession, safeCode, validCredentials, type DesktopSession } from "./shared.js";

export interface SessionPort {
  snapshot(): SessionSnapshot;
  connect(options: Omit<VerifiedTlsConnectionOptions, "signal">): Promise<SessionSnapshot>;
  loginPassword(username: string, password: string): Promise<SessionSnapshot>;
  logout(): Promise<void>;
  disconnect(code?: string): void;
}
export interface ControllerOptions {
  createSession?: (listener: (snapshot: SessionSnapshot) => void) => SessionPort;
  loadTrust?: (profile: ClientProfile) => Promise<ClientTrust>;
  now?: () => number; random?: () => number;
  setTimer?: (callback: () => void, ms: number) => ReturnType<typeof setTimeout>;
  clearTimer?: (timer: ReturnType<typeof setTimeout>) => void;
}
const retryable = new Set(["ECONNREFUSED", "ECONNRESET", "ECONNABORTED", "ETIMEDOUT", "EHOSTUNREACH",
  "ENETUNREACH", "ENETDOWN", "EPIPE", "ENOTFOUND", "EAI_AGAIN", "CONNECTION_CLOSED", "CONNECTION_TIMEOUT",
  "CONNECTION_FAILED", "TLS_TIMEOUT", "HEARTBEAT_TIMEOUT", "WRITE_TIMEOUT", "REQUEST_TIMEOUT", "SERVER_SHUTDOWN", "SERVER_BUSY", "SERVICE_UNAVAILABLE", "SERVICE_MAINTENANCE"]);
function failure(code: string): Error & { code: string } { return Object.assign(new Error(code), { code }); }

/** Only the utility process owns this controller and its one real session. */
export class AgentSessionController {
  private readonly session: SessionPort;
  private readonly trust: (profile: ClientProfile) => Promise<ClientTrust>;
  private readonly now: () => number;
  private readonly random: () => number;
  private readonly setTimer: NonNullable<ControllerOptions["setTimer"]>;
  private readonly clearTimer: NonNullable<ControllerOptions["clearTimer"]>;
  private profile: ClientProfile | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private recoveryTimer: ReturnType<typeof setTimeout> | null = null;
  private retry: DesktopSession["retry"] = emptySession().retry;
  private generation = 0;
  private connecting = false;
  private loginPending = false;
  private loggedInBefore = false;
  private requiresLoginAgain = false;
  private code: string | null = null;

  constructor(private readonly onState: (snapshot: DesktopSession) => void, options: ControllerOptions = {}) {
    this.now = options.now ?? Date.now; this.random = options.random ?? Math.random;
    this.setTimer = options.setTimer ?? setTimeout; this.clearTimer = options.clearTimer ?? clearTimeout;
    this.trust = options.loadTrust ?? loadClientTrust;
    this.session = (options.createSession ?? (listener => new SessionClient(listener)))(snapshot => this.changed(snapshot));
  }
  snapshot(): DesktopSession {
    const value = this.session.snapshot();
    return { ...value, state: this.connecting && value.state === "disconnected" ? "connecting" : value.state,
      code: this.code ?? value.code, retry: { ...this.retry }, requiresLoginAgain: this.requiresLoginAgain };
  }
  private publish(): void { this.onState(this.snapshot()); }
  private changed(value: SessionSnapshot): void {
    if (value.state === "authenticated") { this.loggedInBefore = true; this.requiresLoginAgain = false; }
    if (value.state === "disconnected" && this.profile && !this.connecting) {
      this.code = safeCode(value.code, "CONNECTION_CLOSED");
      if (retryable.has(this.code)) this.schedule();
    }
    this.publish();
  }
  private cancelTimer(): void {
    if (this.timer !== null) this.clearTimer(this.timer);
    this.timer = null;
  }
  private cancelRecovery(): void {
    if (this.recoveryTimer !== null) this.clearTimer(this.recoveryTimer);
    this.recoveryTimer = null;
  }
  async connect(profile: ClientProfile): Promise<void> {
    if (this.connecting || this.loginPending || this.session.snapshot().state !== "disconnected") throw failure("BAD_STATE");
    this.cancelTimer(); this.cancelRecovery(); this.generation += 1; this.profile = profile;
    this.retry = emptySession().retry; this.loggedInBefore = false; this.requiresLoginAgain = false;
    await this.open(this.generation, false);
  }
  private async open(generation: number, automatic: boolean): Promise<void> {
    const profile = this.profile;
    if (!profile || generation !== this.generation) return;
    this.connecting = true; this.code = null;
    if (automatic) this.retry = { ...this.retry, state: "connecting", nextRetryAt: null };
    this.publish();
    try {
      const trust = await this.trust(profile);
      if (generation !== this.generation) throw failure("USER_DISCONNECT");
      await this.session.connect({ host: profile.host, port: profile.port, servername: profile.servername, trust, timeoutMs: 10_000 });
      if (generation !== this.generation) throw failure("USER_DISCONNECT");
      this.retry = emptySession().retry;
      this.cancelRecovery();
      this.requiresLoginAgain = automatic && this.loggedInBefore;
    } catch (error) {
      if (generation === this.generation) this.code = safeCode(error, "CONNECTION_FAILED");
      throw error;
    } finally {
      if (generation === this.generation) {
        this.connecting = false;
        if (this.session.snapshot().state === "disconnected" && this.code && retryable.has(this.code)) this.schedule();
        else if (this.session.snapshot().state === "disconnected") { this.retry = emptySession().retry; this.cancelRecovery(); }
        this.publish();
      }
    }
  }
  private schedule(): void {
    if (!this.profile || this.timer !== null || this.retry.state === "exhausted") return;
    const now = this.now();
    const deadline = this.retry.deadline ?? now + 300_000;
    if (now >= deadline) { this.exhaust(); return; }
    if (this.recoveryTimer === null) {
      const recoveryGeneration = this.generation;
      this.recoveryTimer = this.setTimer(() => { if (recoveryGeneration === this.generation) this.exhaust(); }, deadline - now);
    }
    const attempt = this.retry.attempt + 1;
    const delay = Math.min(30_000, 1_000 * 2 ** Math.min(attempt - 1, 5) * (0.8 + this.random() * 0.4));
    const nextRetryAt = Math.min(deadline, now + Math.round(delay));
    this.retry = { state: "scheduled", attempt, nextRetryAt, deadline };
    const generation = this.generation;
    this.timer = this.setTimer(() => {
      this.timer = null;
      if (generation !== this.generation || !this.profile) return;
      if (this.now() >= deadline) { this.exhaust(); return; }
      void this.open(generation, true).catch(() => { /* State carries the bounded retry outcome. */ });
    }, nextRetryAt - now);
  }
  private exhaust(): void {
    this.profile = null; this.generation += 1; this.cancelTimer(); this.cancelRecovery(); this.connecting = false; this.loginPending = false;
    this.retry = { ...this.retry, state: "exhausted", nextRetryAt: null };
    this.code = "RECONNECT_EXHAUSTED"; this.session.disconnect("RECONNECT_EXHAUSTED"); this.publish();
  }
  async login(username: string, password: string): Promise<void> {
    if (!validCredentials(username, password)) throw failure("INVALID_INPUT");
    if (this.loginPending || this.connecting || this.session.snapshot().state !== "awaiting-auth") throw failure("BAD_STATE");
    this.loginPending = true; this.code = null;
    const generation = this.generation;
    try { await this.session.loginPassword(username, password); }
    catch (error) { if (generation === this.generation) this.code = safeCode(error); throw error; }
    finally { if (generation === this.generation) { this.loginPending = false; this.publish(); } }
  }
  disconnect(code = "USER_DISCONNECT"): void {
    this.profile = null; this.generation += 1; this.cancelTimer(); this.cancelRecovery(); this.connecting = false; this.loginPending = false;
    this.retry = emptySession().retry; this.requiresLoginAgain = false; this.loggedInBefore = false; this.code = code;
    this.session.disconnect(code); this.publish();
  }
  async logout(): Promise<void> {
    this.profile = null; this.cancelTimer(); this.cancelRecovery(); this.retry = emptySession().retry;
    if (this.connecting || this.loginPending || this.session.snapshot().state === "disconnected") { this.disconnect("LOGOUT"); return; }
    const generation = this.generation;
    try { await this.session.logout(); }
    finally { if (generation === this.generation) this.disconnect("LOGOUT"); }
  }
}
