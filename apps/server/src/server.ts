import tls from 'node:tls';
import {FILE_CONTROL_CAP,controlRequest} from '../../../packages/protocol/src/file-control.js';
import type { Socket } from 'node:net';
import { AuthService, AuthError } from './auth/service.js';
import { DatabaseClient } from './db/client.js';
import { DatabaseError } from './db/types.js';
import { AdmissionController, AdmissionError, TokenBucket } from './admission.js';
import { TransferCoordinator } from './transfers/coordinator.js';
import { validateServerListener, type ServerConfig } from '../../../packages/config/src/config.js';
import { createServerTlsOptions, PasswordService, KEY_AUTH_EXPORTER_LABEL, type ServerIdentity } from '../../../packages/security/src/index.js';
import { WireConnection } from '../../../packages/transport/src/connection.js';
import { Heartbeat } from '../../../packages/transport/src/heartbeat.js';
import { MessageType, ProtocolError, G1_DEFAULT_LIMITS, G1_HEARTBEAT, createSuccessMetadata as successMetadata, validateG1Request, validateG2Request, type Frame, type JsonObject } from '../../../packages/protocol/src/index.js';
import type { UserRates } from '../../../packages/domain/src/bandwidth.js';
import type { PublicUser } from './db/types.js';
import type { WriteFence } from './admin/coordinator.js';
import { AccessBarriers } from './access-barriers.js';
import type { AccessRule } from '../../../packages/domain/src/access.js';
import type { CatalogDirectory } from './db/types.js';

interface Peer {
  fileControls?:boolean; preview?: {id:string;token:string;dirId?:string};
  id: string; raw: Socket; wire: WireConnection | null; hello: boolean;
  controller: AbortController; heartbeat: Heartbeat | null; requests: TokenBucket; flowEvents: TokenBucket;
  closed: Promise<void>;
  resume: boolean;
  keyAuth: boolean;
  handshakeTimer: ReturnType<typeof setTimeout>;
}
export interface ServerOptions {
  deleteOwnGrants?:ServerConfig['deleteOwnGrants'];
  identity: ServerIdentity;
  database: DatabaseClient;
  host?: ServerConfig['host'];
  listenScope?: 'container';
  port?: number;
  dataDir?: string;
  hashWorkerUrl?: URL;
  /** Staged rollout: production stays off until the desktop resume gate passes. */
  enableResume?: boolean;
  /** Enabled only once the staged public-key authentication handlers are requested. */
  enableKeyAuth?: boolean;
  /** Staged until the aggregate bandwidth measurement gate passes. */
  enableBandwidth?: boolean;
  log?: (entry: { event: string; code: string; connectionId?: string }) => void;
  /** Trusted startup owner: local maintenance must be available before public admission. */
  beforeListen?: () => Promise<void>;
}

const publicErrors: Record<string, string> = {
  AUTH_FAILED: '账号或凭据无效。', AUTH_REQUIRED: '请先登录。', AUTH_TIMEOUT: '登录已超时，请重新连接。',
  AUTH_IN_PROGRESS: '正在验证身份，请稍候。', ALREADY_AUTHENTICATED: '当前连接已登录。',
  SESSION_LIMIT: '此账号已达到连接数量上限。', RATE_LIMITED: '请求过于频繁，请稍后重试。',
  SERVER_BUSY: '服务繁忙，请稍后重试。', BAD_STATE: '当前连接状态不允许此操作。',
  UNSUPPORTED_OPERATION: '当前阶段尚未提供此操作。', AUTH_UNAVAILABLE: '身份服务暂不可用，请联系维护者。',
  SERVICE_MAINTENANCE: '服务正在维护，请稍后重试。',
  CREDENTIAL_REVOKED: '登录公钥已撤销，请联系维护者。',
  RESOURCE_NOT_FOUND: '目录或文件不存在，或当前账号没有访问权限。',
  CURSOR_INVALID: '列表位置无效，请刷新目录。', CURSOR_EXPIRED: '目录权限或列表位置已变化，请刷新目录。',
  CATALOG_UNAVAILABLE: '目录服务暂不可用，请联系维护者。',
};

/** Listening service advertises only features whose handlers are connected. */
export class SftServer {
  readonly auth: AuthService;
  private readonly passwords = new PasswordService();
  private readonly admission: AdmissionController;
  private readonly peers = new Map<string, Peer>();
  private readonly socketKeys = new Map<string, string>();
  private readonly server: tls.Server;
  private stopPromise: Promise<void> | null = null;
  private startPromise: Promise<{ host: string; port: number }> | null = null;
  private stopping = false;
  private ready = false;
  private transfers: TransferCoordinator | null = null;
  private access: AccessBarriers | null = null;
  private backupWindow = false;
  private backupTransition: Promise<void> | null = null;
  private readonly networkWork = new Set<Promise<unknown>>();
  private readonly deleting = new Set<string>();
  private readonly beginning = new Map<Frame,string>();

  constructor(private readonly options: ServerOptions) {
    validateServerListener(options.host ?? '127.0.0.1', options.listenScope);
    this.admission = new AdmissionController({ resources: options.database.resources });
    this.auth = new AuthService({ database: options.database, passwords: this.passwords,
      onInvalidated: (id, code) => this.peers.get(id)?.wire?.close(code),
      onKeyRevoked: async (userId, keyId) => { await this.transfers?.revokeKey(userId, keyId); } });
    this.server = tls.createServer(createServerTlsOptions(options.identity));
    this.server.on('connection', raw => this.accept(raw));
    this.server.on('secureConnection', socket => this.secure(socket));
    this.server.on('tlsClientError', (_error, socket) => { socket.destroy(); this.log('TLS_REJECTED', 'TLS_REJECTED'); });
    this.server.on('error', () => this.log('LISTENER_ERROR', 'SERVER_UNAVAILABLE'));
  }

  start(): Promise<{ host: string; port: number }> {
    if (this.stopping) return Promise.reject(new Error('Server lifecycle violation'));
    this.startPromise ??= this.startListening();
    return this.startPromise;
  }

  private async startListening(): Promise<{ host: string; port: number }> {
    // Startup health check precedes public admission.
    await this.options.database.call('health', {});
    if (!this.auth.stats().maintenance) this.access = await AccessBarriers.open(this.options.database);
    if (this.options.dataDir && !this.auth.stats().maintenance) this.transfers = await TransferCoordinator.open({ database: this.options.database,
      dataDir: this.options.dataDir, ...(this.options.hashWorkerUrl ? { hashWorkerUrl: this.options.hashWorkerUrl } : {}),
      enableResume: this.options.enableResume === true,
      enableBandwidth: this.options.enableBandwidth === true,
      access: this.access!,
      log: (event, code) => this.log(event, code) });
    if (this.stopping) throw new Error('Server startup cancelled');
    await this.options.beforeListen?.();
    if (this.stopping) throw new Error('Server startup cancelled');
    if (this.auth.stats().maintenance) return { host: this.options.host ?? '127.0.0.1', port: this.options.port ?? 7443 };
    await new Promise<void>((resolve, reject) => {
      const error = (failure: Error): void => { this.server.off('listening', listening); reject(failure); };
      const listening = (): void => { this.server.off('error', error); resolve(); };
      this.server.once('error', error); this.server.once('listening', listening);
      this.server.listen({ host: this.options.host ?? '127.0.0.1', port: this.options.port ?? 7443 });
    });
    if (this.stopping) throw new Error('Server startup cancelled');
    this.ready = true;
    const address = this.server.address();
    if (!address || typeof address === 'string') throw new Error('Missing server address');
    this.log('SERVER_READY', 'OK');
    return { host: address.address, port: address.port };
  }

  private accept(raw: Socket): void {
    if (this.backupWindow || this.stopping || this.auth.stats().maintenance) { raw.destroy(); return; }
    let id: string;
    try { id = this.admission.acquire(raw.remoteAddress ?? ''); }
    catch (error) { raw.destroy(); this.log('ADMISSION_REJECTED', error instanceof AdmissionError ? error.code : 'SERVER_BUSY'); return; }
    raw.setKeepAlive(true, 30_000);
    raw.setNoDelay(true);
    const key = `${raw.remoteAddress}:${raw.remotePort}`;
    let finishClose!: () => void;
    const closed = new Promise<void>(resolve => { finishClose = resolve; });
    // Absolute admission deadline: trickling bytes cannot extend the TLS budget.
    const handshakeTimer = setTimeout(() => raw.destroy(), 10_000);
    handshakeTimer.unref();
    const resources = this.options.database.resources;
    const peer: Peer = { id, raw, wire: null, hello: false, controller: new AbortController(), heartbeat: null,
      requests: new TokenBucket(resources.controlRequestRate, resources.controlRequestBurst),
      flowEvents: new TokenBucket(resources.flowEventRate, resources.flowEventBurst), closed, handshakeTimer, resume: false, keyAuth: false };
    this.peers.set(id, peer); this.socketKeys.set(key, id);
    raw.on('error', () => {});
    raw.once('close', () => {
      clearTimeout(peer.handshakeTimer);
      peer.heartbeat?.stop(); peer.controller.abort(); peer.wire?.close('CONNECTION_CLOSED');
      this.auth.disconnect(id); this.admission.release(id); this.peers.delete(id); this.socketKeys.delete(key);
      finishClose();
    });
  }

  private secure(socket: tls.TLSSocket): void {
    const id = this.socketKeys.get(`${socket.remoteAddress}:${socket.remotePort}`);
    const peer = id ? this.peers.get(id) : undefined;
    if (!peer || this.stopPromise || this.backupWindow || this.auth.stats().maintenance) { socket.destroy(); return; }
    clearTimeout(peer.handshakeTimer);
    socket.setKeepAlive(true, 30_000);
    socket.setNoDelay(true);
    try { this.auth.register({ connectionId: peer.id, remoteAddress: socket.remoteAddress!, deadlineMs: performance.now() + 30_000, signal: peer.controller.signal,
      ...(this.options.enableKeyAuth === true ? { exporter: socket.exportKeyingMaterial(32, KEY_AUTH_EXPORTER_LABEL, Buffer.alloc(0)) } : {}) }); }
    catch { socket.destroy(); return; }
    peer.wire = new WireConnection(socket, 'server', {
      maxInboundMetadataBytes: this.options.database.resources.maxInboundMetadataBytes,
      maxInboundPayloadBytes: this.options.database.resources.maxPayloadBytes,
      onRequest: frame => this.trackNetwork(this.request(peer, frame)),
      onEvent: frame => {
        // Flow-control events have a separate budget: DATA throughput does not
        // consume it, and rejected events never reach database/transfer work.
        if ((frame.header.type === MessageType.CHECKPOINT || frame.header.type === MessageType.WINDOW)
          && !peer.flowEvents.take()) { peer.wire?.close('RATE_LIMITED'); return; }
        if (!peer.hello || !this.transfers || !peer.wire) throw new ProtocolError('BAD_FRAME', 'Unexpected client event');
        return this.trackNetwork(this.transfers.event({ connectionId: peer.id, wire: peer.wire, principal: () => this.auth.principal(peer.id), resume: peer.resume }, frame));
      },
      onClose: code => { peer.heartbeat?.stop(); this.auth.disconnect(peer.id); peer.controller.abort(); peer.raw.destroy(); this.log('CONNECTION_CLOSED', code, peer.id); },
    });
    this.log('TLS_CONNECTED', 'OK', peer.id);
  }

  private async request(peer: Peer, frame: Frame): Promise<void> {
    const wire = peer.wire;
    if (!wire) return;
    if (this.stopping || this.backupWindow) { await wire.respond(frame, this.error('SERVICE_MAINTENANCE'), { type: MessageType.ERROR }); return; }
    if (!peer.requests.take()) { await wire.respond(frame, this.error('RATE_LIMITED'), { type: MessageType.ERROR }); wire.close('RATE_LIMITED'); return; }
    if (frame.header.type === MessageType.LIST) { await this.listDirectory(peer, frame); return; }
    if (frame.header.type === MessageType.FILE_CONTROL) { await this.controlFile(peer,frame);return; }
    if (peer.hello && this.transfers?.handles(frame.header.type)) {
      if(frame.header.type===MessageType.DOWNLOAD_BEGIN && typeof frame.metadata.fileId==='string'){
        const fid=frame.metadata.fileId.toLowerCase();if(this.deleting.has(fid)){await wire.respond(frame,this.error('FILE_IN_USE'),{type:MessageType.ERROR});return;}
        this.beginning.set(frame,fid);
      }
      try{await this.transfers.request({ connectionId: peer.id, wire, principal: () => this.auth.principal(peer.id), resume: peer.resume }, frame);}finally{this.beginning.delete(frame);} return;
    }
    // Known future operations receive an explicit error, not a fabricated success.
    if (![MessageType.HELLO, MessageType.AUTH_PASSWORD, MessageType.PING, MessageType.LOGOUT,
      ...(this.options.enableKeyAuth === true ? [MessageType.AUTH_KEY_BEGIN, MessageType.AUTH_KEY_PROOF] : [])].some(type => type === frame.header.type)) {
      await wire.respond(frame, this.error(this.auth.principal(peer.id) ? 'UNSUPPORTED_OPERATION' : 'AUTH_REQUIRED'), { type: MessageType.ERROR }); return;
    }
    const message = validateG1Request(frame, 'client');
    try {
      if (message.type === MessageType.HELLO) {
        if (peer.hello) throw new AuthError('INVALID_INPUT');
        peer.hello = true;
        peer.fileControls=!!this.transfers && message.metadata.capabilities.includes(FILE_CONTROL_CAP);
        peer.resume = this.options.enableResume === true && !!this.transfers && message.metadata.capabilities.includes('resume');
        peer.keyAuth = this.options.enableKeyAuth === true && message.metadata.capabilities.includes('ed25519');
        await wire.respond(frame, { ...successMetadata('连接已建立。'), version: 1, connectionId: peer.id,
          capabilities: ['password', 'directory_listing', ...(peer.fileControls?[FILE_CONTROL_CAP]:[]), ...(this.transfers ? ['file_transfer'] : []), ...(peer.resume ? ['resume'] : []), ...(peer.keyAuth ? ['ed25519'] : [])],
          limits: { ...G1_DEFAULT_LIMITS, metadataBytes: this.options.database.resources.maxInboundMetadataBytes,
            payloadBytes: this.options.database.resources.maxPayloadBytes }, heartbeat: { ...G1_HEARTBEAT } });
        if (!wire.stats().closed) peer.heartbeat = new Heartbeat(wire, 'client');
      } else {
        if (!peer.hello) { await wire.respond(frame, this.error('BAD_STATE'), { type: MessageType.ERROR }); return; }
        if (message.type === MessageType.PING) await wire.respond(frame, { ...successMetadata(), nonce: message.metadata.nonce });
        else if (message.type === MessageType.AUTH_PASSWORD) {
          const password = Buffer.from(message.metadata.password, 'utf8');
          message.metadata.password = '';
          frame.metadata.password = '';
          try {
            const principal = await this.auth.loginPassword(peer.id, { username: message.metadata.username, password });
            const revision = this.access!.capture();
            const { roots } = await this.options.database.call('catalog.roots', { userId: principal.userId, expectedAuthVersion: principal.authVersion });
            if (!this.auth.principal(peer.id) || wire.stats().closed) throw new AuthError('CONNECTION_CLOSED');
            if (!this.access!.unchanged(principal.userId, revision)) throw new AuthError('SERVICE_MAINTENANCE');
            this.admission.promote(peer.id);
            await wire.respond(frame, { ...successMetadata('登录成功。'), user: { userId: principal.userId, username: principal.username }, roots,
              session: { authMethod: 'password', maxConnections: this.options.database.resources.maxUserConnections } });
            this.log('AUTHENTICATED', 'OK', peer.id);
          } finally { password.fill(0); }
        } else if (message.type === MessageType.AUTH_KEY_BEGIN || message.type === MessageType.AUTH_KEY_PROOF) {
          if (!peer.keyAuth) { await wire.respond(frame, this.error('UNSUPPORTED_OPERATION'), { type: MessageType.ERROR }); return; }
          if (message.type === MessageType.AUTH_KEY_BEGIN) {
            const challenge = await this.auth.beginKey(peer.id, message.metadata);
            await wire.respond(frame, { ...successMetadata(), ...challenge });
          } else {
            const input = { ...message.metadata }; message.metadata.signature = ''; frame.metadata.signature = '';
            try {
              const principal = await this.auth.proveKey(peer.id, input);
              if (principal.authMethod !== 'ed25519') throw new AuthError('AUTH_FAILED');
              const revision = this.access!.capture();
              const { roots } = await this.options.database.call('catalog.roots', { userId: principal.userId, expectedAuthVersion: principal.authVersion });
              if (!this.auth.principal(peer.id) || wire.stats().closed) throw new AuthError('CONNECTION_CLOSED');
              if (!this.access!.unchanged(principal.userId, revision)) throw new AuthError('SERVICE_MAINTENANCE');
              this.admission.promote(peer.id);
              await wire.respond(frame, { ...successMetadata('公钥登录成功。'), user: { userId: principal.userId, username: principal.username }, roots,
                session: { authMethod: 'ed25519', keyId: principal.keyId, fingerprint: principal.fingerprint, maxConnections: this.options.database.resources.maxUserConnections } });
              this.log('AUTHENTICATED', 'OK', peer.id);
            } finally { input.signature = ''; }
          }
        } else if (message.type === MessageType.LOGOUT) {
          this.auth.disconnect(peer.id);
          await wire.respond(frame, successMetadata('已退出。'));
          wire.close('LOGOUT');
        }
      }
    } catch (error) {
      if (error instanceof DatabaseError) {
        await wire.respond(frame, this.error('CATALOG_UNAVAILABLE'), { type: MessageType.ERROR });
        wire.close('CATALOG_UNAVAILABLE'); return;
      }
      if (!(error instanceof AuthError)) throw error;
      this.log('AUTH_REJECTED', error.code, peer.id);
      await wire.respond(frame, this.error(error.code, error.retryAfterMs), { type: MessageType.ERROR });
      if (['SERVICE_MAINTENANCE', 'AUTH_UNAVAILABLE', 'AUTH_TIMEOUT'].includes(error.code)) wire.close(error.code);
    }
  }

  private async controlFile(peer:Peer,frame:Frame){
    const wire=peer.wire!, p=this.auth.principal(peer.id), op=frame.metadata;
    let committed=false;
    try{if(!p||!peer.fileControls||!this.access)throw new DatabaseError('AUTH_REQUIRED');
      if(!controlRequest(op)) throw new DatabaseError('INVALID_INPUT');
      if(op.action==='unwatch'){if(peer.preview?.token===op.operationId)delete peer.preview;}
      else if(op.action==='watch'){
        if(peer.preview||this.deleting.has(op.fileId))throw new DatabaseError('SERVER_BUSY');
        const watch:NonNullable<Peer['preview']>={id:op.fileId,token:op.operationId};peer.preview=watch;
        try{const rev=this.access.capture(); const a=await this.options.database.call('catalog.authorize',{userId:p.userId,expectedAuthVersion:p.authVersion,resourceId:op.fileId,resourceKind:'file',action:'READ'});
        if(peer.preview!==watch||!a.file||a.file.version!==op.version||!this.auth.principal(peer.id)||!this.access.unchanged(p.userId,rev)||!this.access.fileVisible(op.fileId))throw new DatabaseError('RESOURCE_NOT_FOUND');watch.dirId=a.file.dirId;}
        catch(e){if(peer.preview===watch)delete peer.preview;throw e;}
      }else{
        const mode=op.action,dirs=(this.options.deleteOwnGrants??[]).filter(g=>g.userId===p.userId).map(g=>g.dirId);
        const input={userId:p.userId,expectedAuthVersion:p.authVersion,dirs,mode,fileId:op.fileId,version:op.version,operationId:op.operationId};
        const revision=this.access.capture();const check=()=>{if(this.stopping||this.backupWindow||this.auth.stats().maintenance||!this.auth.principal(peer.id)||!this.access!.unchanged(p.userId,revision))throw new DatabaseError('ACCESS_DENIED');};
        check();if(mode!=='delete'){const allowed=await this.options.database.call('files.userControl',input,{beforeDispatch:check});check();await wire.respond(frame,{ok:true,allowed});return;}
        // No admin fence: reject existing owners instead of cancelling their downloads.
        if(await this.options.database.call('files.userControl',{...input,mode:'delete_status'},{beforeDispatch:check})){committed=true;check();await wire.respond(frame,{ok:true,allowed:true});return;}
        if(!await this.options.database.call('files.userControl',{...input,mode:'permissions'},{beforeDispatch:check}))throw new DatabaseError('ACCESS_DENIED');
        check();if(!this.access.fileVisible(op.fileId)||this.transfers!.fileInUse(op.fileId)||[...this.peers.values()].some(s=>s.preview?.id===op.fileId))throw new DatabaseError('FILE_IN_USE');
        if(this.deleting.has(op.fileId)||[...this.beginning.values()].includes(op.fileId))throw new DatabaseError('FILE_IN_USE');this.deleting.add(op.fileId);
        try{await this.options.database.call('files.userControl',input,{beforeDispatch:check});committed=true;
          // Only a committed tombstone is eligible for physical cleanup; a busy refusal never fences an existing reader.
          try{const fence=this.access.fenceFile(op.fileId);await this.transfers!.retireFile(op.fileId);fence.release();}catch{this.enterMaintenance();throw new DatabaseError('SERVICE_MAINTENANCE');}
        }finally{this.deleting.delete(op.fileId);}
      }
      await wire.respond(frame,{ok:true,allowed:true});
    }catch(e){const code=e instanceof DatabaseError?e.code:'SERVICE_MAINTENANCE';this.log(committed?'FILE_DELETE_COMMITTED_FOLLOWUP_FAILED':'FILE_CONTROL_REJECTED',code,peer.id);
      if(!committed&&p&&controlRequest(op)&&op.action==='delete'&&['ACCESS_DENIED','FILE_IN_USE','RESOURCE_NOT_FOUND','OPERATION_CONFLICT'].includes(code)){try{await this.options.database.call('files.deleteDenied',{userId:p.userId,fileId:op.fileId,operationId:op.operationId,code});}catch(err){const reason=err instanceof DatabaseError?err.code:'AUDIT_UNCERTAIN';this.log('DELETE_DENIAL_AUDIT_UNAVAILABLE',reason,peer.id);if(!['DB_QUEUE_FULL','AUDIT_PRESSURE','AUDIT_LIMIT','DB_BAD_REQUEST'].includes(reason))this.enterMaintenance();}}
      await wire.respond(frame,this.error(code),{type:MessageType.ERROR});}
  }
  private async listDirectory(peer: Peer, frame: Frame): Promise<void> {
    const wire = peer.wire!;
    const principal = this.auth.principal(peer.id);
    if (!peer.hello || !principal) { await wire.respond(frame, this.error('AUTH_REQUIRED'), { type: MessageType.ERROR }); return; }
    const request = validateG2Request(frame, 'client');
    if (request.type !== MessageType.LIST) throw new ProtocolError('BAD_FRAME', 'Expected LIST');
    try {
      const revision = this.access!.capture();
      if (!this.access!.unchanged(principal.userId, revision)) throw new DatabaseError('CURSOR_EXPIRED');
      const result = await this.options.database.call('catalog.list', { userId: principal.userId,
        expectedAuthVersion: principal.authVersion, ...request.metadata });
      // A logout/revocation while the Worker is replying cannot publish a protected result.
      if (!this.auth.principal(peer.id) || wire.stats().closed) return;
      if (!this.access!.unchanged(principal.userId, revision)) throw new DatabaseError('CURSOR_EXPIRED');
      await wire.respond(frame, { ...successMetadata(), dirId: result.dirId, actions: result.actions,
        entries: result.entries.filter(entry => entry.kind !== 'file' || this.access!.fileVisible(entry.file.fileId)), nextCursor: result.nextCursor });
    } catch (error) {
      if (!(error instanceof DatabaseError)) throw error;
      const code = ['AUTH_REQUIRED', 'RESOURCE_NOT_FOUND', 'CURSOR_INVALID', 'CURSOR_EXPIRED'].includes(error.code)
        ? error.code : error.code === 'DB_QUEUE_FULL' ? 'SERVER_BUSY' : 'CATALOG_UNAVAILABLE';
      await wire.respond(frame, this.error(code), { type: MessageType.ERROR });
      this.log('LIST_REJECTED', code, peer.id);
      if (code === 'AUTH_REQUIRED' || code === 'CATALOG_UNAVAILABLE') wire.close(code);
    }
  }

  private error(code: string, retryAfterMs?: number): JsonObject {
    return { ok: false, code, message: publicErrors[code] ?? '请求未完成，请重新连接后重试。',
      retryable: ['SERVER_BUSY', 'RATE_LIMITED', 'SERVICE_MAINTENANCE'].includes(code),
      ...(retryAfterMs === undefined ? {} : { retryAfterMs: Math.min(300_000, retryAfterMs) }) };
  }

  private log(event: string, code: string, connectionId?: string): void {
    try { this.options.log?.({ event, code, ...(connectionId === undefined ? {} : { connectionId }) }); } catch { /* Observational callbacks cannot alter protocol state. */ }
  }
  private trackNetwork<T>(job: Promise<T>): Promise<T> {
    this.networkWork.add(job);
    void job.finally(() => { this.networkWork.delete(job); }).catch(() => {}); return job;
  }

  /** Reversible admission barrier, distinct from permanent shutdown/maintenance.
   * Wire close settles transport bookkeeping before its async handlers finish;
   * join our actual handler promises as well as transfer and socket lifetimes.
   */
  quiesceForBackup(): Promise<void> {
    if (this.stopping || this.backupWindow || !this.ready || this.auth.stats().maintenance || !this.transfers) return Promise.reject(new DatabaseError('SERVICE_MAINTENANCE'));
    this.backupWindow = true; this.ready = false;
    this.backupTransition = (async () => {
      const draining = this.transfers!.drain(), peers = [...this.peers.values()];
      for (const peer of peers) { peer.wire?.close('SERVER_SHUTDOWN'); peer.raw.destroy(); }
      await Promise.all([draining, ...peers.map(peer => peer.closed)]);
      await Promise.allSettled([...this.networkWork]);
      await this.transfers!.reconcileForBackup();
      await this.transfers!.close(); this.transfers!.assertQuiescent();
      if (this.stopping || this.auth.stats().maintenance || this.peers.size || this.networkWork.size) throw new DatabaseError('SERVICE_MAINTENANCE');
      this.log('BACKUP_QUIESCENT', 'OK');
    })();
    return this.backupTransition;
  }
  async resumeAfterBackup(): Promise<void> {
    if (!this.backupWindow) throw new DatabaseError('SERVICE_MAINTENANCE');
    await this.backupTransition;
    if (this.stopping || this.auth.stats().maintenance) throw new DatabaseError('SERVICE_MAINTENANCE');
    const job = (async () => {
      const access = await AccessBarriers.open(this.options.database);
      const transfers = await TransferCoordinator.open({ database: this.options.database, dataDir: this.options.dataDir!, access,
        ...(this.options.hashWorkerUrl ? { hashWorkerUrl: this.options.hashWorkerUrl } : {}),
        enableResume: this.options.enableResume === true, enableBandwidth: this.options.enableBandwidth === true,
        log: (event, code) => this.log(event, code) });
      if (this.stopping || this.auth.stats().maintenance) { await transfers.close(); throw new DatabaseError('SERVICE_MAINTENANCE'); }
      this.access = access; this.transfers = transfers;
      this.backupWindow = false; this.ready = true; this.log('BACKUP_RESUMED', 'OK');
    })();
    this.backupTransition = job; return job;
  }

  stats(): { ready: boolean; admission: ReturnType<AdmissionController['stats']>; authentication: ReturnType<AuthService['stats']>; transfers: ReturnType<TransferCoordinator['stats']> | null; peers: { connectionId: string; hello: boolean; heartbeat: ReturnType<Heartbeat['stats']> | null }[] } {
    return { ready: this.ready && !this.stopPromise && !this.backupWindow, admission: this.admission.stats(), authentication: this.auth.stats(),
      transfers: this.transfers?.stats() ?? null,
      peers: [...this.peers.values()].map(peer => ({ connectionId: peer.id, hello: peer.hello, heartbeat: peer.heartbeat?.stats() ?? null })) };
  }
  async setBandwidth(userId: string, rates: UserRates): Promise<void> {
    if (!this.transfers || this.stopping) throw new DatabaseError('SERVICE_MAINTENANCE');
    await this.transfers.setBandwidth(userId, rates);
  }
  bandwidthSnapshot(userId: string) { return this.transfers?.bandwidthSnapshot(userId) ?? null; }
  async createUser(input: { username: string; password: Uint8Array; quotaBytes?: number; uploadBps?: number; downloadBps?: number }): Promise<PublicUser> {
    if (this.stopping || this.auth.stats().maintenance) throw new DatabaseError('SERVICE_MAINTENANCE');
    const { password, ...publicInput } = input, credential = await this.passwords.hash(password);
    try { return await this.options.database.call('users.create', { ...publicInput, credential }); }
    finally { credential.hash.fill(0); credential.salt.fill(0); }
  }
  async resetPassword(userId: string, password: Uint8Array): Promise<PublicUser> {
    const credential = await this.passwords.hash(password);
    try { return await this.auth.setPassword(userId, credential); }
    finally { credential.hash.fill(0); credential.salt.fill(0); }
  }
  fenceUser(userId: string): WriteFence {
    const release = this.auth.fenceUser(userId); return { release, drain: async () => { await this.transfers?.revokeUser(userId); } };
  }
  fenceKey(userId: string, keyId: string): WriteFence {
    const release = this.auth.fenceKey(userId, keyId); return { release, drain: async () => { await this.transfers?.revokeKey(userId, keyId); } };
  }
  fenceAcl(userId: string, rules: readonly AccessRule[]): WriteFence {
    if (!this.access || this.stopping) throw new DatabaseError('SERVICE_MAINTENANCE');
    const policy = this.access.fence(userId, rules), drain = this.transfers?.fenceAccess(userId, policy.denied);
    const revocations=[...this.peers.values()].filter(p=>p.preview&&this.auth.principal(p.id)?.userId===userId&&(!p.preview.dirId||policy.deniedRead(p.preview.id,p.preview.dirId))).map(p=>this.revokeView(p));
    return { release: () => policy.release(), drain: async () => { await Promise.all([drain?.(),...revocations]); } };
  }
  private async revokeView(peer:Peer){const grant=peer.preview;delete peer.preview;if(!grant||!peer.wire)return;try{const reply=await peer.wire.request(MessageType.FILE_CONTROL,{revoked:grant.token});if(reply.metadata.revoked!==grant.token||reply.metadata.ok!==true)throw new Error();}catch{peer.wire.close('ACCESS_DENIED');}}
  fenceFile(fileId: string): WriteFence {
    if (!this.access || !this.transfers || this.stopping || this.auth.stats().maintenance) throw new DatabaseError('SERVICE_MAINTENANCE');
    const barrier = this.access.fenceFile(fileId), drain = this.transfers.fenceFile(fileId);
    const previews=[...this.peers.values()].filter(p=>p.preview?.id===fileId).map(p=>this.revokeView(p));
    return { release: () => barrier.release(), drain:async()=>{await Promise.all([drain(),...previews]);} };
  }
  async retireFile(fileId: string) {
    if (!this.transfers || this.stopping || this.auth.stats().maintenance) throw new DatabaseError('SERVICE_MAINTENANCE');
    return this.transfers.retireFile(fileId);
  }
  cleanupStatus() { return this.transfers?.cleanupStatus() ?? { running: false, last: null }; }
  async collectGarbage() {
    if (!this.transfers || this.stopping || this.auth.stats().maintenance) throw new DatabaseError('SERVICE_MAINTENANCE');
    return this.transfers.collectGarbage();
  }
  async createDirectory(input: { parentId: string | null; name: string }): Promise<CatalogDirectory> {
    if (!this.access || this.stopping || this.auth.stats().maintenance) throw new DatabaseError('SERVICE_MAINTENANCE');
    const value = await this.options.database.call('directories.create', input); this.access.register(value); return value;
  }
  enterMaintenance(): void {
    this.ready = false; this.admission.drain(); this.auth.enterMaintenance();
    for (const peer of this.peers.values()) { peer.wire?.close('SERVICE_MAINTENANCE'); peer.raw.destroy(); }
    this.log('SERVICE_MAINTENANCE', 'RECOVERY_REQUIRED');
  }
  operationalStats() { return { database: this.options.database.stats(), kdf: this.passwords.getStats(), transfers: this.transfers?.operationalStats() ?? null }; }
  backupStats() { return { window: this.backupWindow, pendingNetwork: this.networkWork.size }; }

  stop(): Promise<void> {
    if (this.stopPromise) return this.stopPromise;
    this.stopping = true;
    this.admission.drain();
    this.stopPromise = (async () => {
      // A pending health check must never reopen the listener after stop resolves.
      await this.startPromise?.catch(() => {});
      await this.backupTransition?.catch(() => {});
      const closed = this.server.listening ? new Promise<void>(resolve => this.server.close(() => resolve())) : Promise.resolve();
      const peers = [...this.peers.values()];
      await Promise.allSettled(peers.map(async peer => {
        peer.heartbeat?.stop();
        try { if (peer.hello && peer.wire) await peer.wire.request(MessageType.GOAWAY, { reason: 'SERVER_SHUTDOWN', retryAfterMs: 1000 }, { timeoutMs: 1000 }); }
        catch { /* Drain still proceeds when GOAWAY cannot be acknowledged. */ }
      }));
      await this.transfers?.drain();
      for (const peer of peers) { peer.wire?.close('SERVER_SHUTDOWN'); peer.raw.destroy(); }
      this.auth.close(); this.passwords.close();
      // The listener callback may precede individual socket close handlers.
      await Promise.all([closed, ...peers.map(peer => peer.closed)]);
      await this.transfers?.close();
      this.ready = false;
      this.log('SERVER_STOPPED', 'OK');
    })();
    return this.stopPromise;
  }
}
