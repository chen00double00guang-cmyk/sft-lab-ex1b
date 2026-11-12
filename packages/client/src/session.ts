import { connectVerifiedTls, type VerifiedTlsConnectionOptions } from '../../security/src/index.js';
import { MessageType, createSuccessMetadata, validateG1Request, validateG1Response, type AuthPasswordResponseMetadata, type ErrorMetadata, type Frame } from '../../protocol/src/index.js';
import { WireConnection } from '../../transport/src/connection.js';
import { Heartbeat } from '../../transport/src/heartbeat.js';

export type ConnectionState = 'disconnected' | 'connecting' | 'awaiting-auth' | 'authenticating' | 'authenticated' | 'logging-out';
export interface SessionSnapshot {
  state: ConnectionState;
  connectionId: string | null;
  user: AuthPasswordResponseMetadata['user'] | null;
  roots: AuthPasswordResponseMetadata['roots'];
  code: string | null;
  heartbeat: ReturnType<Heartbeat['stats']> | null;
}

export class RemoteError extends Error {
  readonly code: string;
  readonly retryable: boolean;
  readonly retryAfterMs: number | undefined;
  constructor(metadata: ErrorMetadata) {
    super(metadata.message); this.name = 'RemoteError'; this.code = metadata.code;
    this.retryable = metadata.retryable; this.retryAfterMs = metadata.retryAfterMs;
  }
}

/** A connection never retains the password for automatic retries. */
export class SessionClient {
  private wire: WireConnection | null = null;
  private heartbeat: Heartbeat | null = null;
  private controller: AbortController | null = null;
  private generation = 0;
  private value: Omit<SessionSnapshot, 'heartbeat'> = { state: 'disconnected', connectionId: null, user: null, roots: [], code: null };

  constructor(private readonly onState?: (snapshot: SessionSnapshot) => void) {}

  snapshot(): SessionSnapshot {
    return { ...this.value, user: this.value.user ? { ...this.value.user } : null,
      roots: this.value.roots.map(root => ({ ...root })), heartbeat: this.heartbeat?.stats() ?? null };
  }

  private publish(): void { try { this.onState?.(this.snapshot()); } catch { /* UI observation cannot change session state. */ } }

  async connect(options: Omit<VerifiedTlsConnectionOptions, 'signal'>): Promise<SessionSnapshot> {
    if (this.value.state !== 'disconnected') throw Object.assign(new Error('Connection already active'), { code: 'BAD_STATE' });
    const generation = ++this.generation;
    this.controller = new AbortController();
    this.value = { state: 'connecting', connectionId: null, user: null, roots: [], code: null };
    this.publish();
    try {
      // No wire authentication message can exist before this promise verifies TLS.
      const socket = await connectVerifiedTls({ ...options, signal: this.controller.signal });
      if (generation !== this.generation) { socket.destroy(); throw Object.assign(new Error('Connection cancelled'), { code: 'CONNECTION_CLOSED' }); }
      socket.setKeepAlive(true, 30_000); socket.setNoDelay(true);
      const wire: WireConnection = new WireConnection(socket, 'client', {
        onRequest: (frame, connection) => this.incoming(frame, connection),
        onEvent: frame => {
          const response = validateG1Response(frame, 'server');
          if (response.type !== MessageType.ERROR) throw new Error('Unexpected server event');
          wire.close(response.metadata.code);
        },
        onClose: code => {
          if (generation !== this.generation) return;
          this.heartbeat?.stop(); this.heartbeat = null; this.wire = null; this.controller?.abort();
          this.value = { state: 'disconnected', connectionId: null, user: null, roots: [], code };
          this.publish();
        },
      });
      this.wire = wire;
      const frame = await wire.request(MessageType.HELLO, { version: 1, clientName: 'SFT macOS', capabilities: ['password'] });
      const response = validateG1Response(frame, 'server');
      if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
      if (response.type !== MessageType.HELLO || !response.metadata.capabilities.includes('password')) throw Object.assign(new Error('Unsupported server capabilities'), { code: 'BAD_FRAME' });
      if (generation !== this.generation || this.wire !== wire || wire.stats().closed) throw Object.assign(new Error('Connection ended'), { code: 'CONNECTION_CLOSED' });
      this.value = { state: 'awaiting-auth', connectionId: response.metadata.connectionId, user: null, roots: [], code: null };
      this.heartbeat = new Heartbeat(wire, 'server');
      this.publish();
      return this.snapshot();
    } catch (error) {
      if (generation === this.generation) this.disconnect((error as { code?: string }).code ?? 'CONNECTION_FAILED');
      throw error;
    }
  }

  async loginPassword(username: string, password: string): Promise<SessionSnapshot> {
    const wire = this.wire;
    if (!wire || this.value.state !== 'awaiting-auth') throw Object.assign(new Error('Connect before logging in'), { code: 'BAD_STATE' });
    this.value.state = 'authenticating'; this.value.code = null; this.publish();
    const metadata = { username, password };
    try {
      const frame = await wire.request(MessageType.AUTH_PASSWORD, metadata, { timeoutMs: 30_000 });
      const response = validateG1Response(frame, 'server');
      if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
      if (response.type !== MessageType.AUTH_PASSWORD) throw Object.assign(new Error('Unexpected authentication response'), { code: 'BAD_FRAME' });
      if (this.wire !== wire || wire.stats().closed) throw Object.assign(new Error('Connection ended'), { code: 'CONNECTION_CLOSED' });
      this.value.state = 'authenticated'; this.value.user = response.metadata.user; this.value.roots = response.metadata.roots; this.value.code = null;
      this.publish(); return this.snapshot();
    } catch (error) {
      if (this.wire === wire && !wire.stats().closed) {
        if (!(error instanceof RemoteError)) this.disconnect((error as { code?: string }).code ?? 'BAD_FRAME');
        else { this.value.state = 'awaiting-auth'; this.value.code = error.code; this.publish(); }
      }
      throw error;
    } finally { metadata.password = ''; }
  }

  private async incoming(frame: Frame, wire: WireConnection): Promise<void> {
    const request = validateG1Request(frame, 'server');
    if (request.type === MessageType.PING) await wire.respond(frame, { ...createSuccessMetadata(), nonce: request.metadata.nonce });
    else if (request.type === MessageType.GOAWAY) {
      await wire.respond(frame, createSuccessMetadata());
      wire.close(request.metadata.reason);
    } else throw new Error('Unexpected server request');
  }

  async logout(): Promise<void> {
    const wire = this.wire;
    const generation = this.generation;
    if (!wire) { this.disconnect('LOGOUT'); return; }
    this.value.state = 'logging-out'; this.publish();
    try {
      const response = validateG1Response(await wire.request(MessageType.LOGOUT, {}), 'server');
      if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
      if (response.type !== MessageType.LOGOUT) throw new Error('Unexpected logout response');
    } finally { if (generation === this.generation) this.disconnect('LOGOUT'); }
  }

  disconnect(code = 'CONNECTION_CLOSED'): void {
    ++this.generation;
    this.controller?.abort(); this.controller = null;
    this.heartbeat?.stop(); this.heartbeat = null;
    this.wire?.close(code); this.wire = null;
    this.value = { state: 'disconnected', connectionId: null, user: null, roots: [], code };
    this.publish();
  }
}
