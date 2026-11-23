import { createHash } from 'node:crypto';
import { connectVerifiedTls, KEY_AUTH_EXPORTER_LABEL, keyAuthBytes, type VerifiedTlsConnectionOptions } from '../../security/src/index.js';
import { MAX_PAYLOAD_BYTES, MessageType, ProtocolError, createErrorMetadata, createSuccessMetadata, validateG1Request, validateG1Response, validateG2Response, type AuthPasswordResponseMetadata, type ErrorMetadata, type Frame, type JsonObject, type ListRequestMetadata, type ListResponseMetadata } from '../../protocol/src/index.js';
import { WireConnection, type FrameOptions, type RequestOptions } from '../../transport/src/connection.js';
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

export type TransferRequestType = typeof MessageType.UPLOAD_BEGIN | typeof MessageType.DOWNLOAD_BEGIN | typeof MessageType.FINISH
  | typeof MessageType.CANCEL | typeof MessageType.TASK_STATUS | typeof MessageType.TASK_LIST | typeof MessageType.RECEIPT
  | typeof MessageType.PAUSE | typeof MessageType.RESUME;
export type TransferEventType = typeof MessageType.DATA | typeof MessageType.CHECKPOINT | typeof MessageType.WINDOW;
/** A capability bound to exactly one authenticated user and connection generation. */
export interface AuthenticatedTransferChannel {
  readonly connectionId: string;
  readonly userId: string;
  /** Verified TLS leaf and endpoint binding. Required for persistent download receipts. */
  readonly serverIdentity?: string;
  /** HELLO's verified effective DATA ceiling; omitted legacy channels use 64 KiB. */
  readonly maxPayloadBytes?: number;
  /** Both verified endpoints explicitly agreed to resumable task lifetimes. */
  readonly resume?: boolean;
  readonly signal: AbortSignal;
  request(type: TransferRequestType, metadata: JsonObject, options?: RequestOptions): Promise<Frame>;
  event(type: TransferEventType, metadata: JsonObject, options: FrameOptions & { payload?: Uint8Array }): Promise<void>;
  respond?(request: Frame, metadata: JsonObject, error?: boolean): Promise<void>;
  /** Capture parsed task handlers at a control response boundary. */
  receiveBarrier?(transferId: Uint8Array): Promise<void>;
  close(code: string): void;
}
export interface TransferSession {
  acquireTransferChannel(): AuthenticatedTransferChannel;
  attachTransferHandler(handler: (frame: Frame) => void | Promise<void>, onRequest?: (frame: Frame) => void | Promise<void>): () => void;
}
/** Offline enrollment binds the claimed account to this exact signing capability. */
export interface KeyLoginCredential {
  username: string; userId: string; keyId: string; fingerprint: string;
  sign(message: Uint8Array, signal: AbortSignal): Promise<Uint8Array>;
}

export function transferPayloadBytes(channel: AuthenticatedTransferChannel): number {
  const bytes = channel.maxPayloadBytes ?? MAX_PAYLOAD_BYTES;
  if (!Number.isSafeInteger(bytes) || bytes < 1 || bytes > MAX_PAYLOAD_BYTES) {
    throw new ProtocolError('BAD_FRAME', 'Invalid negotiated DATA ceiling');
  }
  return bytes;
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
  private serverIdentity: string | null = null;
  private maxPayloadBytes: number = MAX_PAYLOAD_BYTES;
  private resume = false;
  private keyAuth = false;
  private controls = false;
  fileControls(){return this.controls;}
  async fileControl(input:FileControl):Promise<boolean>{
    const wire=this.wire;if(!wire||!this.controls||this.value.state!=='authenticated')throw Object.assign(new Error(),{code:'UNSUPPORTED_OPERATION'});
    const frame=await wire.request(MessageType.FILE_CONTROL,{...input});
    if(frame.header.type===MessageType.ERROR){const e=validateG1Response(frame,'server');if(e.type===MessageType.ERROR)throw new RemoteError(e.metadata);}
    if(this.wire!==wire||this.value.state!=='authenticated'||frame.header.type!==MessageType.FILE_CONTROL||frame.metadata.ok!==true||typeof frame.metadata.allowed!=='boolean')throw new ProtocolError('BAD_FRAME','Invalid file operation response');
    return frame.metadata.allowed;
  }
  private exporter: Buffer | null = null;
  private transferHandler: ((frame: Frame) => void | Promise<void>) | null = null;
  private transferRequestHandler: ((frame: Frame) => void | Promise<void>) | null = null;
  private value: Omit<SessionSnapshot, 'heartbeat'> = { state: 'disconnected', connectionId: null, user: null, roots: [], code: null };

  constructor(private readonly onState?: (snapshot: SessionSnapshot) => void,
    private readonly options: { readonly enableResume?: boolean; readonly enableKeyAuth?: boolean; readonly onPreviewRevoked?:(token:string)=>void } = {}) {}

  snapshot(): SessionSnapshot {
    return { ...this.value, user: this.value.user ? { ...this.value.user } : null,
      roots: this.value.roots.map(root => ({ ...root })), heartbeat: this.heartbeat?.stats() ?? null };
  }

  private publish(): void { try { this.onState?.(this.snapshot()); } catch { /* UI observation cannot change session state. */ } }

  async connect(options: Omit<VerifiedTlsConnectionOptions, 'signal'>): Promise<SessionSnapshot> {
    if (this.value.state !== 'disconnected') throw Object.assign(new Error('Connection already active'), { code: 'BAD_STATE' });
    const generation = ++this.generation;
    const endpoint = { host: options.host, port: options.port, servername: options.servername ?? options.host };
    this.controller = new AbortController();
    this.value = { state: 'connecting', connectionId: null, user: null, roots: [], code: null };
    this.publish();
    try {
      // No wire authentication message can exist before this promise verifies TLS.
      const socket = await connectVerifiedTls({ ...options, signal: this.controller.signal });
      if (generation !== this.generation) { socket.destroy(); throw Object.assign(new Error('Connection cancelled'), { code: 'CONNECTION_CLOSED' }); }
      const peer = socket.getPeerX509Certificate();
      if (!peer) { socket.destroy(); throw Object.assign(new Error('Verified server identity missing'), { code: 'TLS_AUTH_FAILED' }); }
      // Preserve endpoint spelling except DNS case: aliases and leaf rotation
      // deliberately require explicit receipt migration, never silent reuse.
      this.serverIdentity = createHash('sha256').update(JSON.stringify(['sft-server-identity-v1',
        endpoint.host.toLowerCase(), endpoint.port, endpoint.servername.toLowerCase(),
        createHash('sha256').update(peer.raw).digest('hex')])).digest('hex');
      socket.setKeepAlive(true, 30_000); socket.setNoDelay(true);
      const wire: WireConnection = new WireConnection(socket, 'client', {
        onRequest: (frame, connection) => this.incoming(frame, connection),
        onEvent: frame => {
          if (frame.header.transferId.some(byte => byte !== 0)) {
            if (this.wire !== wire || this.value.state !== 'authenticated' || !this.transferHandler) {
              throw new ProtocolError('BAD_FRAME', 'No authenticated transfer owner');
            }
            return this.transferHandler(frame);
          }
          const response = validateG1Response(frame, 'server');
          if (response.type !== MessageType.ERROR) throw new Error('Unexpected server event');
          wire.close(response.metadata.code);
        },
        onClose: code => {
          if (generation !== this.generation) return;
          this.heartbeat?.stop(); this.heartbeat = null; this.wire = null; this.controller?.abort();
          this.serverIdentity = null;
          this.maxPayloadBytes = MAX_PAYLOAD_BYTES;
          this.resume = false;
          this.keyAuth = false; this.exporter?.fill(0); this.exporter = null;
          this.value = { state: 'disconnected', connectionId: null, user: null, roots: [], code };
          this.publish();
        },
      });
      this.wire = wire;
      this.exporter = this.options.enableKeyAuth === true ? socket.exportKeyingMaterial(32, KEY_AUTH_EXPORTER_LABEL, Buffer.alloc(0)) : null;
      const frame = await wire.request(MessageType.HELLO, { version: 1, clientName: 'SFT macOS',
        capabilities: ['password', FILE_CONTROL_CAP, ...(this.options.enableResume === true ? ['resume'] : []), ...(this.options.enableKeyAuth === true ? ['ed25519'] : [])] });
      const response = validateG1Response(frame, 'server');
      if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
      if (response.type !== MessageType.HELLO || !response.metadata.capabilities.includes('password')) throw Object.assign(new Error('Unsupported server capabilities'), { code: 'BAD_FRAME' });
      if (generation !== this.generation || this.wire !== wire || wire.stats().closed) throw Object.assign(new Error('Connection ended'), { code: 'CONNECTION_CLOSED' });
      this.maxPayloadBytes = response.metadata.limits.payloadBytes;
      this.resume = this.options.enableResume === true && response.metadata.capabilities.includes('resume');
      this.controls=response.metadata.capabilities.includes(FILE_CONTROL_CAP);
      this.keyAuth = this.options.enableKeyAuth === true && response.metadata.capabilities.includes('ed25519');
      this.value = { state: 'awaiting-auth', connectionId: response.metadata.connectionId, user: null, roots: [], code: null };
      this.heartbeat = new Heartbeat(wire, 'server');
      this.publish();
      return this.snapshot();
    } catch (error) {
      if (generation === this.generation) this.disconnect((error as { code?: string }).code ?? 'CONNECTION_FAILED');
      throw error;
    }
  }

  keyAuthenticationAvailable(): boolean { return this.keyAuth; }

  async loginKey(input: KeyLoginCredential): Promise<SessionSnapshot> {
    const wire = this.wire, exporter = this.exporter, connectionId = this.value.connectionId;
    if (!wire || this.value.state !== 'awaiting-auth') throw Object.assign(new Error('Connect before logging in'), { code: 'BAD_STATE' });
    if (!this.keyAuth || !exporter) throw Object.assign(new Error('Public key authentication not negotiated'), { code: 'KEY_AUTH_DISABLED' });
    if (!input || typeof input.sign !== 'function') throw Object.assign(new Error('Invalid signer'), { code: 'KEY_BINDING_INVALID' });
    const credential = { username: input.username, userId: input.userId, keyId: input.keyId, fingerprint: input.fingerprint, sign: input.sign.bind(input) };
    if (typeof credential.username !== 'string' || Buffer.byteLength(credential.username) < 1 || Buffer.byteLength(credential.username) > 64
      || /[\p{C}]/u.test(credential.username) || typeof credential.fingerprint !== 'string'
      || !/^[a-f0-9]{64}$/.test(credential.fingerprint)) throw Object.assign(new Error('Invalid enrollment'), { code: 'KEY_BINDING_INVALID' });
    const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
    if (![credential.userId, credential.keyId].every(value => typeof value === 'string' && uuid.test(value) && value !== '00000000-0000-0000-0000-000000000000')) {
      throw Object.assign(new Error('Invalid enrollment'), { code: 'KEY_BINDING_INVALID' });
    }
    this.value.state = 'authenticating'; this.value.code = null; this.publish();
    const proof = { challengeId: '', signature: '' };
    const current = (): void => {
      if (this.wire !== wire || wire.stats().closed || this.value.connectionId !== connectionId) throw Object.assign(new Error('Connection ended'), { code: 'CONNECTION_CLOSED' });
    };
    try {
      const begin = validateG1Response(await wire.request(MessageType.AUTH_KEY_BEGIN, { username: credential.username, keyId: credential.keyId }), 'server');
      if (begin.type === MessageType.ERROR) throw new RemoteError(begin.metadata);
      if (begin.type !== MessageType.AUTH_KEY_BEGIN) throw new ProtocolError('BAD_FRAME', 'Unexpected key challenge');
      current(); const challenge = begin.metadata, now = BigInt(Math.floor(Date.now() / 1000));
      if (challenge.username !== credential.username || challenge.userId !== credential.userId || challenge.keyId !== credential.keyId
        || challenge.fingerprint !== credential.fingerprint || challenge.connectionId !== connectionId
        || BigInt(challenge.expiryUnixSeconds) <= now || BigInt(challenge.expiryUnixSeconds) > now + 30n) {
        throw Object.assign(new Error('Key challenge binding mismatch'), { code: 'KEY_BINDING_INVALID' });
      }
      const bytes = keyAuthBytes(challenge, exporter); let signature: Uint8Array | null = null;
      try {
        signature = await credential.sign(bytes, wire.signal); current();
        if (!(signature instanceof Uint8Array) || signature.byteLength !== 64) throw Object.assign(new Error('Invalid Ed25519 proof'), { code: 'KEY_INVALID' });
        proof.challengeId = challenge.challengeId; proof.signature = Buffer.from(signature).toString('hex');
      } finally { bytes.fill(0); if (signature instanceof Uint8Array) signature.fill(0); }
      const response = validateG1Response(await wire.request(MessageType.AUTH_KEY_PROOF, proof, { timeoutMs: 30_000 }), 'server');
      if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
      if (response.type !== MessageType.AUTH_KEY_PROOF || response.metadata.user.userId !== credential.userId
        || response.metadata.user.username !== credential.username || response.metadata.session.keyId !== credential.keyId
        || response.metadata.session.fingerprint !== credential.fingerprint) throw new ProtocolError('BAD_FRAME', 'Key session binding mismatch');
      current(); this.value.state = 'authenticated'; this.value.user = response.metadata.user; this.value.roots = response.metadata.roots; this.value.code = null;
      this.publish(); return this.snapshot();
    } catch (error) {
      if (this.wire === wire && !wire.stats().closed) {
        if (!(error instanceof RemoteError)) this.disconnect((error as { code?: string }).code ?? 'BAD_FRAME');
        else { this.value.state = 'awaiting-auth'; this.value.code = error.code; this.publish(); }
      }
      throw error;
    } finally { proof.signature = ''; }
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
    if(frame.header.type===MessageType.FILE_CONTROL && this.controls && wire===this.wire && this.value.state==='authenticated'){
      const {revoked}=frame.metadata;if(Object.keys(frame.metadata).length!==1||typeof revoked!=='string'||!/^[\da-f-]{36}$/.test(revoked))throw new ProtocolError('BAD_FRAME','Invalid preview lease');
      this.options.onPreviewRevoked?.(revoked);await wire.respond(frame,{ok:true,revoked});return;
    }
    if (frame.header.type === MessageType.FINISH) {
      if (wire === this.wire && this.value.state === 'authenticated' && this.transferRequestHandler) {
        await this.transferRequestHandler(frame); return;
      }
      await wire.respond(frame, createErrorMetadata({ code: 'UNSUPPORTED_OPERATION', message: '下载尚未启用。', retryable: false }), { type: MessageType.ERROR });
      return;
    }
    const request = validateG1Request(frame, 'server');
    if (request.type === MessageType.PING) await wire.respond(frame, { ...createSuccessMetadata(), nonce: request.metadata.nonce });
    else if (request.type === MessageType.GOAWAY) {
      await wire.respond(frame, createSuccessMetadata());
      wire.close(request.metadata.reason);
    } else throw new Error('Unexpected server request');
  }

  async listDirectory(input: ListRequestMetadata): Promise<ListResponseMetadata> {
    const wire = this.wire;
    if (!wire || this.value.state !== 'authenticated') throw Object.assign(new Error('Login required'), { code: 'AUTH_REQUIRED' });
    const frame = await wire.request(MessageType.LIST, input);
    try {
      const response = validateG2Response(frame, 'server');
      if (response.type === MessageType.ERROR) throw new RemoteError(response.metadata);
      if (response.type !== MessageType.LIST || response.metadata.dirId !== input.dirId.toLowerCase()) {
        throw new ProtocolError('BAD_FRAME', 'Unexpected directory response');
      }
      if (wire !== this.wire || wire.stats().closed || this.value.state !== 'authenticated') {
        throw Object.assign(new Error('Session ended'), { code: 'CONNECTION_CLOSED' });
      }
      return response.metadata;
    } catch (error) {
      if (error instanceof ProtocolError) wire.close('BAD_FRAME');
      throw error;
    }
  }

  /** One utility-process transfer owner; renderer code never receives this capability. */
  attachTransferHandler(handler: (frame: Frame) => void | Promise<void>, onRequest?: (frame: Frame) => void | Promise<void>): () => void {
    if (typeof handler !== 'function' || this.transferHandler || (onRequest !== undefined && typeof onRequest !== 'function')) {
      throw Object.assign(new Error('Transfer owner already attached'), { code: 'BAD_STATE' });
    }
    this.transferHandler = handler; this.transferRequestHandler = onRequest ?? null;
    return () => { if (this.transferHandler === handler) { this.transferHandler = null; this.transferRequestHandler = null; } };
  }

  acquireTransferChannel(): AuthenticatedTransferChannel {
    const wire = this.wire, generation = this.generation, connectionId = this.value.connectionId, userId = this.value.user?.userId;
    const check = (): void => {
      if (!wire || wire !== this.wire || generation !== this.generation || wire.stats().closed
        || this.value.state !== 'authenticated' || this.value.user?.userId !== userId || this.value.connectionId !== connectionId) {
        throw Object.assign(new Error('Authenticated transfer session ended'), { code: 'CONNECTION_CLOSED' });
      }
    };
    if (!wire || this.value.state !== 'authenticated' || !connectionId || !userId) {
      throw Object.assign(new Error('Login required'), { code: 'AUTH_REQUIRED' });
    }
    check();
    return Object.freeze({ connectionId, userId, signal: wire.signal, maxPayloadBytes: this.maxPayloadBytes, resume: this.resume,
      ...(this.serverIdentity ? { serverIdentity: this.serverIdentity } : {}),
      request: (type: TransferRequestType, metadata: JsonObject, options: RequestOptions = {}) => {
        try {
          check();
          if ((type === MessageType.PAUSE || type === MessageType.RESUME) && !this.resume) {
            throw Object.assign(new Error('Resume was not negotiated'), { code: 'RESUME_DISABLED' });
          }
          if (![MessageType.UPLOAD_BEGIN, MessageType.DOWNLOAD_BEGIN, MessageType.FINISH, MessageType.CANCEL,
            MessageType.TASK_STATUS, MessageType.TASK_LIST, MessageType.RECEIPT, MessageType.PAUSE, MessageType.RESUME]
            .some(value => value === type)) throw new ProtocolError('BAD_FRAME', 'Unsupported transfer request');
          const onResponse = options.onResponse;
          return wire.request(type, metadata, { ...options, onResponse: frame => { check(); return onResponse?.(frame); } });
        } catch (error) { return Promise.reject(error); }
      },
      event: (type: TransferEventType, metadata: JsonObject, options: FrameOptions & { payload?: Uint8Array }) => {
        try {
          check();
          if (![MessageType.DATA, MessageType.WINDOW, MessageType.CHECKPOINT].some(value => value === type)) throw new ProtocolError('BAD_FRAME', 'Unsupported transfer event');
          return wire.event(type, metadata, options);
        } catch (error) { return Promise.reject(error); }
      },
      respond: (request: Frame, metadata: JsonObject, error = false) => {
        try {
          check(); if (request.header.type !== MessageType.FINISH) throw new ProtocolError('BAD_FRAME', 'Unsupported transfer reply');
          return wire.respond(request, metadata, error ? { type: MessageType.ERROR } : {});
        } catch (failure) { return Promise.reject(failure); }
      },
      receiveBarrier: async (transferId: Uint8Array) => { check(); await wire.receiveBarrier(transferId); check(); },
      close: (code: string) => { if (wire === this.wire && generation === this.generation) wire.close(code); },
    });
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
    this.serverIdentity = null;
    this.maxPayloadBytes = MAX_PAYLOAD_BYTES;
    this.resume = false;
    this.controls=false;
    this.keyAuth = false; this.exporter?.fill(0); this.exporter = null;
    this.value = { state: 'disconnected', connectionId: null, user: null, roots: [], code };
    this.publish();
  }
}
import {FILE_CONTROL_CAP,type FileControl} from '../../protocol/src/file-control.js';
