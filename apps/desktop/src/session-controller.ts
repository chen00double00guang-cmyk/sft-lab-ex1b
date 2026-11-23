import { SessionClient, type KeyLoginCredential, type SessionSnapshot, type TransferSession } from "../../../packages/client/src/session.js";
import { TransferClient } from "../../../packages/client/src/transfers.js";
import {LocalDownload,type DownloadBinding} from '../../../packages/storage/src/client-files.js';
import { DesktopUploadController } from "./upload-controller.js";
import { DesktopDownloadController } from "./download-controller.js";
import { saveCheckpoints, type CheckpointResult } from "./checkpoint-shutdown.js";
import { HashPool } from "../../../packages/storage/src/hash-pool.js";
import { DesktopKeyController, type KeySignerPort } from "./key-controller.js";
import type { DownloadIdentity, DownloadIndexPort, UploadIndexPort } from "./download-index.js";
import type { ClientProfile } from "../../../packages/config/src/config.js";
import { loadClientTrust, type ClientTrust, type VerifiedTlsConnectionOptions } from "../../../packages/security/src/tls.js";
import type { ListRequestMetadata, ListResponseMetadata } from "../../../packages/protocol/src/index.js";
import { emptyDirectory, emptySession, safeCode, validCredentials, validDirectoryCommand, validDirectoryRequest,
  type AuthorizedUpload, type AuthorizedDownload, type AuthorizedKey, type KeySelectionScope, type DownloadCommand, type DesktopSession, type DirectoryCommand, type SelectionScope, type TaskCommand } from "./shared.js";

export interface SessionPort extends Partial<TransferSession> {
  fileControl?(input:import('../../../packages/protocol/src/file-control.js').FileControl):Promise<boolean>;
  fileControls?():boolean;
  snapshot(): SessionSnapshot;
  connect(options: Omit<VerifiedTlsConnectionOptions, "signal">): Promise<SessionSnapshot>;
  loginPassword(username: string, password: string): Promise<SessionSnapshot>;
  loginKey?(input: KeyLoginCredential): Promise<SessionSnapshot>;
  keyAuthenticationAvailable?(): boolean;
  logout(): Promise<void>;
  disconnect(code?: string): void;
  listDirectory?(input: ListRequestMetadata): Promise<ListResponseMetadata>;
}
export interface ControllerOptions {
  createSession?: (listener: (snapshot: SessionSnapshot) => void) => SessionPort;
  loadTrust?: (profile: ClientProfile) => Promise<ClientTrust>;
  now?: () => number; random?: () => number;
  setTimer?: (callback: () => void, ms: number) => ReturnType<typeof setTimeout>;
  clearTimer?: (timer: ReturnType<typeof setTimeout>) => void;
  downloadIndex?: DownloadIndexPort;
  uploadIndex?: UploadIndexPort;
  enableResume?: boolean;
  enableKeyAuth?: boolean;
  keySigner?: KeySignerPort;
  downloadIndexCode?: string;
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
  private directory = emptyDirectory();
  private directorySessionKey: string | null = null;
  private directorySequence = 0;
  private publicationSequence = 0;
  private dirty: DesktopSession['directory']['publication'];
  private rereading: Promise<void> | null = null;
  private rereadTimer: ReturnType<typeof setTimeout> | null = null;
  private directoryPending: number | null = null;
  private directoryCursor: string | undefined;
  private directoryNextCursor: string | null = null;
  private directoryHistory: (string | undefined)[] = [];
  private uploads: DesktopUploadController | null = null;
  private downloads: DesktopDownloadController | null = null;
  private transfer: TransferClient | null = null;
  private hashPool: HashPool | null = null;
  private transferPublishTimer: ReturnType<typeof setTimeout> | null = null;
  private stoppingTransfers = false;
  private revokedView?:string;
  private viewing: {token:string;file:import('../../../packages/protocol/src/index.js').TransferFile;handle?:ReturnType<TransferClient['download']>} | null=null;
  async preview(input:AuthorizedDownload){
    const {file,operationId:token}=input, session=this.session;
    const valid=()=>!this.closed && session.snapshot().connectionId===input.scope.connectionId && session.snapshot().user?.userId===input.scope.userId && this.directory.entries.some(e=>e.kind==='file' && e.actions.includes('READ') && e.file.fileId===file.fileId && e.file.version===file.version && e.file.sha256===file.sha256);
    if(this.viewing||!this.transfer||!this.hashPool||!session.fileControl||!valid())throw failure('PREVIEW_UNAVAILABLE');
    const v:{token:string;file:typeof file;handle?:ReturnType<TransferClient['download']>} = {token,file};this.viewing=v;
    try{const who=this.downloadIdentity();if(!who)throw failure('AUTH_REQUIRED');await session.fileControl({action:'watch',fileId:file.fileId,version:file.version,operationId:token});
      let binding:DownloadBinding|undefined;
      if(this.viewing!==v||!valid())throw failure('ACCESS_DENIED');v.handle=this.transfer.download(file,input.selection,{...who,hashPool:this.hashPool,clientOperationId:token,onBinding:async b=>{binding={...b};}});
      const result=await v.handle.done;if(!valid()||this.viewing!==v||!result.receiptAcknowledged)throw failure('PREVIEW_UNAVAILABLE');
      if(!binding)throw failure('PREVIEW_UNAVAILABLE');await LocalDownload.cleanupTerminal(input.selection,binding);
    }catch(e){await this.closePreview(token);throw e;}
  }
  async closePreview(token:string){const v=this.viewing;if(!v||v.token!==token)return;this.viewing=null;await v.handle?.cancel().catch(()=>undefined);
    await this.session.fileControl?.({action:'unwatch',operationId:token,fileId:v.file.fileId,version:v.file.version}).catch(()=>undefined);}
  async controlFile(op:import('../../../packages/protocol/src/file-control.js').FileControl){
    const key=this.directorySessionKey,dir=this.directory.dirId;
    if(!key||!this.session.fileControl||!['permissions','delete','delete_status'].includes(op.action))throw failure('ACCESS_DENIED');
    if(op.action!=='delete_status' && (this.directory.state!=='ready'||!this.directory.actions.includes('WRITE')||!this.directory.entries.some(e=>e.kind==='file'&&e.file.fileId===op.fileId&&e.file.version===op.version&&e.actions.includes('READ'))))throw failure('ACCESS_DENIED');
    const ok=await this.session.fileControl(op);if(key!==this.directorySessionKey)throw failure('CONNECTION_CLOSED');if(!ok)throw failure(op.action==='delete_status'?'NO_DELETE_RECEIPT':'ACCESS_DENIED');
    if(op.action==='delete'&&dir===this.directory.dirId){this.directory={...this.directory,entries:this.directory.entries.filter(e=>e.kind!=='file'||e.file.fileId!==op.fileId)};this.publish();
      if(dir)this.publishedFile(dir,'',op.fileId);}
  }
  private savePromise: Promise<CheckpointResult> | null = null;
  private readonly keys: DesktopKeyController | null;
  private closed = false;
  private closePromise: Promise<void> | null = null;

  constructor(private readonly onState: (snapshot: DesktopSession) => void, private readonly options: ControllerOptions = {}) {
    this.now = options.now ?? Date.now; this.random = options.random ?? Math.random;
    this.setTimer = options.setTimer ?? setTimeout; this.clearTimer = options.clearTimer ?? clearTimeout;
    this.trust = options.loadTrust ?? loadClientTrust;
    this.session = (options.createSession ?? (listener => new SessionClient(listener, { enableResume: options.enableResume === true, enableKeyAuth: options.enableKeyAuth === true,onPreviewRevoked:token=>{this.revokedView=token;this.publish();void this.closePreview(token);} })))(snapshot => this.changed(snapshot));
    this.keys = options.enableKeyAuth === true ? new DesktopKeyController(() => this.keyScope(), () => this.publish(), options.keySigner) : null;
    if (this.session.acquireTransferChannel && this.session.attachTransferHandler) {
      const transferSession: TransferSession = { acquireTransferChannel: this.session.acquireTransferChannel.bind(this.session),
        attachTransferHandler: this.session.attachTransferHandler.bind(this.session) };
      const hashPool = new HashPool(); this.hashPool = hashPool;
      this.uploads = new DesktopUploadController({ scope: () => this.uploadScope(), onChange: () => this.publishTransfers(),
        onPublished: (dirId,name,fileId) => this.publishedFile(dirId,name,fileId),
        identity: () => this.downloadIdentity(), resumeEnabled: () => this.resumeEnabled(),
        ...(options.uploadIndex ? { index: options.uploadIndex } : {}),
        hashPool: { hash: hashPool.hash.bind(hashPool), runBounded: hashPool.runBounded.bind(hashPool), close: async () => undefined },
        createEngine: onProgress => {
          const transfer = new TransferClient(transferSession, { onProgress, onDownloadProgress: value => this.downloads?.progress(value) });
          this.transfer = transfer;
          return { upload: transfer.upload.bind(transfer), resumeUpload: transfer.resumeUpload.bind(transfer),
            listTasks: transfer.listTasks.bind(transfer), taskStatus: transfer.taskStatus.bind(transfer),
            cancelStoredTask: transfer.cancelStoredTask.bind(transfer), close: async () => undefined };
        } });
      if (options.downloadIndex) this.downloads = new DesktopDownloadController({ scope: () => this.uploadScope(),
        identity: () => this.downloadIdentity(), engine: this.transfer!, index: options.downloadIndex, hashPool,
        resumeEnabled: () => this.resumeEnabled(),
        onChange: () => this.publishTransfers() });
    }
  }
  snapshot(): DesktopSession {
    const value = this.session.snapshot();
    return { ...value,...(this.revokedView?{revokedView:this.revokedView}:{}), state: this.connecting && value.state === "disconnected" ? "connecting" : value.state,
      code: this.code ?? value.code, retry: { ...this.retry }, requiresLoginAgain: this.requiresLoginAgain,
      ...(value.state==='authenticated' && this.session.fileControls?.()?{fileControls:true,filePrincipal:JSON.stringify(this.downloadIdentity())}:{}),directory: structuredClone(this.directory), uploads: this.uploads?.snapshot() ?? [], uploadAvailable: this.uploads?.available() ?? false,
      downloads: this.downloads?.snapshot() ?? [], downloadAvailable: this.downloads?.available() ?? false,
      downloadRecoveryCode: this.options.downloadIndexCode ?? this.downloads?.code() ?? null,
      uploadRecoveryCode: this.options.downloadIndexCode ?? this.uploads?.code() ?? null, resumeEnabled: this.resumeEnabled(),
      keyAuthentication: this.keys?.snapshot(this.session.keyAuthenticationAvailable?.() === true) ?? emptySession().keyAuthentication };
  }
  private publish(): void { this.onState(this.snapshot()); }
  private publishTransfers(): void {
    if (this.transferPublishTimer) return;
    // Both transfer directions share one five-per-second summary stream.
    this.transferPublishTimer = setTimeout(() => { this.transferPublishTimer = null; this.publish(); }, 200);
  }
  private changed(value: SessionSnapshot): void {
    this.keys?.scopeChanged();
    const key = value.state === "authenticated" && value.user && value.connectionId ? `${value.connectionId}:${value.user.userId}` : null;
    if (key !== this.directorySessionKey) {
      this.resetDirectory(); this.uploads?.reset(this.options.enableResume === true); this.downloads?.reset(this.options.enableResume === true); this.directorySessionKey = key;
      if (key) { void this.uploads?.restore(); void this.downloads?.restore(); }
    }
    if (value.state === "authenticated") { this.loggedInBefore = true; this.requiresLoginAgain = false; }
    if (value.state === "disconnected" && this.profile && !this.connecting && !this.stoppingTransfers) {
      this.code = safeCode(value.code, "CONNECTION_CLOSED");
      if (retryable.has(this.code)) this.schedule();
    }
    this.publish();
  }
  private uploadScope(): SelectionScope | null {
    const session = this.session.snapshot();
    return this.profile && session.state === "authenticated" && session.user && session.connectionId
      ? { profileId: this.profile.id, connectionId: session.connectionId, userId: session.user.userId, agentPid: process.pid } : null;
  }
  private keyScope(): KeySelectionScope | null {
    const value = this.session.snapshot();
    return !this.closed && !this.stoppingTransfers && this.profile && value.connectionId
      && ["awaiting-auth", "authenticating", "authenticated"].includes(value.state)
      ? { profileId: this.profile.id, connectionId: value.connectionId, agentPid: process.pid } : null;
  }
  private resumeEnabled(): boolean {
    try { return this.options.enableResume === true && this.session.acquireTransferChannel?.().resume === true; }
    catch { return false; }
  }
  private downloadIdentity(): DownloadIdentity | null {
    const scope = this.uploadScope();
    if (!scope || !this.session.acquireTransferChannel) return null;
    try {
      const serverIdentity = this.session.acquireTransferChannel().serverIdentity;
      return serverIdentity && /^[a-f0-9]{64}$/.test(serverIdentity)
        ? { profileId: scope.profileId, serverIdentity, userId: scope.userId } : null;
    } catch { return null; }
  }
  private checkTransferQueue(): void {
    const queued = [...(this.uploads?.snapshot() ?? []), ...(this.downloads?.snapshot() ?? [])].filter(task => task.phase === "QUEUED").length;
    if (queued >= 20) throw failure("TRANSFER_QUEUE_FULL");
  }
  acceptUpload(input: AuthorizedUpload): void {
    if (this.stoppingTransfers) throw failure("APP_EXITING");
    if (!this.uploads) throw failure("UPLOAD_UNAVAILABLE");
    if (this.directory.state !== "ready" || this.directory.dirId !== input.dirId || !this.directory.actions.includes("WRITE")) throw failure("INVALID_UPLOAD");
    this.checkTransferQueue();
    this.uploads.accept(input);
  }
  acceptDownload(input: AuthorizedDownload): void {
    if (this.stoppingTransfers) throw failure("APP_EXITING");
    if (!this.downloads) throw failure("DOWNLOAD_UNAVAILABLE");
    const entry = this.directory.entries.find(entry => entry.kind === "file" && entry.file.fileId === input?.file?.fileId);
    if (this.directory.state !== "ready" || entry?.kind !== "file" || !entry.actions.includes("READ")
      || JSON.stringify(entry.file) !== JSON.stringify(input.file)) throw failure("INVALID_DOWNLOAD");
    this.checkTransferQueue(); this.downloads.accept(input);
  }
  resumeUpload(input: AuthorizedUpload): void {
    if (this.stoppingTransfers) throw failure("APP_EXITING");
    if (!this.uploads) throw failure("UPLOAD_UNAVAILABLE");
    this.checkTransferQueue(); this.uploads.resume(input);
  }
  downloadCommand(command: DownloadCommand): void {
    if (!this.downloads) throw failure("DOWNLOAD_UNAVAILABLE");
    if (command.action === "recover") this.checkTransferQueue();
    this.downloads.command(command);
  }
  taskCommand(command: TaskCommand): void {
    if (!this.uploads) throw failure("UPLOAD_UNAVAILABLE");
    this.uploads.command(command);
  }
  close(): Promise<void> {
    if (this.closePromise) return this.closePromise;
    this.closed = true; this.stoppingTransfers = true; this.cancelTimer(); this.cancelRecovery(); this.generation += 1;
    const keysClosed = this.keys?.close();
    if (this.connecting || this.loginPending) this.session.disconnect("APP_QUIT");
    this.closePromise = (async () => {
      try {
        if (this.options.enableResume) {
          this.session.disconnect("CONNECTION_CLOSED");
          await Promise.all([this.uploads?.close(true), this.downloads?.close(true)]); await this.transfer?.close();
        } else { await this.transfer?.close(); await Promise.all([this.uploads?.close(), this.downloads?.close()]); }
      } finally {
        if (this.transferPublishTimer) clearTimeout(this.transferPublishTimer); this.transferPublishTimer = null;
        this.session.disconnect("APP_QUIT");
        try { await keysClosed; }
        finally {
          await this.hashPool?.close(); await this.options.downloadIndex?.close();
          if (!Object.is(this.options.uploadIndex, this.options.downloadIndex)) await this.options.uploadIndex?.close();
        }
      }
    })();
    return this.closePromise;
  }
  private resetDirectory(): void {
    if(this.viewing)void this.closePreview(this.viewing.token);
    if (this.rereadTimer) clearTimeout(this.rereadTimer); this.rereadTimer = null; this.dirty = undefined;
    this.directorySequence += 1; this.directoryPending = null; this.directorySessionKey = null;
    this.directory = emptyDirectory(); this.directoryCursor = undefined; this.directoryNextCursor = null; this.directoryHistory = [];
  }
  private publishedFile(dirId: string, name: string, fileId: string): void {
    if (this.closed || this.directory.dirId !== dirId || !this.directorySessionKey) return;
    const items=(this.dirty?.items??[]).filter(i=>i.fileId!==fileId).slice(-99);items.push({name,fileId});
    this.dirty = {name,fileId,sequence: ++this.publicationSequence,failed:false,items}; this.scheduleReread();
  }
  private scheduleReread(): void {
    if (!this.dirty || this.closed || this.directoryPending!==null || this.rereading || this.rereadTimer || this.directory.state!=='ready') return;
    this.rereadTimer=setTimeout(()=>{this.rereadTimer=null;if (!this.dirty || this.directoryPending!==null || this.closed || this.directory.state!=='ready') return;
      const event=this.dirty; this.dirty=undefined;
      this.rereading=this.rereadPage(event).finally(()=>{this.rereading=null;this.scheduleReread();});
    },60);
  }
  private async rereadPage(event: NonNullable<typeof this.dirty>): Promise<void> {
    const id=this.directory.dirId, seq=this.directorySequence, key=this.directorySessionKey;
    if(!id || !key || !this.session.listDirectory) return;
    const current=()=>!this.closed && this.directorySequence===seq && key===this.directorySessionKey;
    try { const result=await this.session.listDirectory({dirId:id,limit:20,...(this.directoryCursor?{cursor:this.directoryCursor}:{})});
      if(!current())return;
      if(result.dirId!==id || result.entries.length>20)throw failure('BAD_FRAME');
      this.directoryNextCursor=result.nextCursor;
      this.directory={...this.directory,entries:structuredClone(result.entries),actions:[...result.actions],hasNext:result.nextCursor!==null,publication:event,needsRefresh:false};
    } catch(e){if(!current())return;const code=safeCode(e);const stale=['CURSOR_EXPIRED','CURSOR_INVALID','INVALID_CURSOR'].includes(code);
      if(!['BUSY','SERVER_BUSY','RATE_LIMITED','OPERATION_TIMEOUT','REQUEST_TIMEOUT'].includes(code))this.directory={...this.directory,state:'error',entries:[],actions:[],code};
      this.directory={...this.directory,publication:{...event,failed:true},needsRefresh:stale};
    }this.publish();
  }
  /** One LIST per live session. Only already visible directory IDs can become navigation targets. */
  async browseDirectory(command: DirectoryCommand): Promise<void> {
    if (!validDirectoryCommand(command)) throw failure("INVALID_DIRECTORY");
    // Foreground navigation advances directorySequence after validation. A superseded background
    // LIST may finish in parallel but cannot overwrite the new page or consume its IPC deadline.
    const session = this.session.snapshot();
    if (session.state !== "authenticated" || !session.user || !session.connectionId) throw failure("AUTH_REQUIRED");
    if (!this.session.listDirectory) throw failure("DIRECTORY_UNAVAILABLE");
    if (this.directoryPending !== null) throw failure("BUSY");
    let breadcrumbs = this.directory.breadcrumbs.map(item => ({ ...item }));
    let cursor = this.directoryCursor;
    let history = [...this.directoryHistory];
    let page = this.directory.page;
    if (command.action === "open") {
      const dirId = command.dirId.toLowerCase();
      const root = session.roots.find(item => item.dirId === dirId);
      const index = breadcrumbs.findIndex(item => item.dirId === dirId);
      const child = this.directory.entries.find(item => item.kind === "directory" && item.dirId === dirId);
      if (root) breadcrumbs = [{ dirId: root.dirId, name: root.name }];
      else if (index >= 0) breadcrumbs = breadcrumbs.slice(0, index + 1);
      else if (child?.kind === "directory") {
        if (!child.actions.includes("LIST")) throw failure("FORBIDDEN");
        if (breadcrumbs.length >= 32) throw failure("DIRECTORY_DEPTH_LIMIT");
        breadcrumbs.push({ dirId: child.dirId, name: child.name });
      } else throw failure("INVALID_DIRECTORY");
      cursor = undefined; history = []; page = 1;
    } else if (command.action === "back") {
      if (breadcrumbs.length < 2) throw failure("BAD_STATE");
      breadcrumbs = breadcrumbs.slice(0, -1); cursor = undefined; history = []; page = 1;
    } else if (command.action === "refresh") {
      if (!this.directory.dirId) throw failure("BAD_STATE");
      cursor = undefined; history = []; page = 1;
    } else if (command.action === "next") {
      if (this.directory.state !== "ready" || !this.directoryNextCursor) throw failure("BAD_STATE");
      history.push(cursor);
      if (history.length > 64) history.shift();
      cursor = this.directoryNextCursor; page += 1;
    } else {
      if (this.directory.state !== "ready" || history.length === 0) throw failure("BAD_STATE");
      cursor = history.pop(); page -= 1;
    }
    const dirId = breadcrumbs.at(-1)?.dirId;
    if (!dirId) throw failure("BAD_STATE");
    const input: ListRequestMetadata = { dirId, limit: 20, ...(cursor === undefined ? {} : { cursor }) };
    if (!validDirectoryRequest(input)) throw failure("INVALID_DIRECTORY");
    const ticket = ++this.directorySequence;
    if(dirId!==this.directory.dirId)this.dirty=undefined;
    const generation = this.generation;
    const sessionKey = this.directorySessionKey;
    this.directoryPending = ticket;
    this.directory = { ...emptyDirectory(), state: "loading", dirId, breadcrumbs, page };
    this.publish();
    const current = (): boolean => ticket === this.directorySequence && generation === this.generation
      && sessionKey === this.directorySessionKey && this.session.snapshot().state === "authenticated";
    try {
      const result = await this.session.listDirectory(input);
      if (!current()) throw failure("CONNECTION_CLOSED");
      // The real SessionClient validates every wire field; retain explicit local memory bounds as well.
      if (result.dirId !== dirId || result.entries.length > 20 || (result.nextCursor !== null
        && !validDirectoryRequest({ dirId, cursor: result.nextCursor, limit: 20 }))) throw failure("BAD_FRAME");
      this.directoryCursor = cursor; this.directoryNextCursor = result.nextCursor; this.directoryHistory = history;
      this.directory = { state: "ready", dirId, breadcrumbs, entries: structuredClone(result.entries), actions: [...result.actions],
        page, canPrevious: history.length > 0, hasNext: result.nextCursor !== null, code: null, needsRefresh: false };
    } catch (error) {
      if (current()) {
        const code = safeCode(error);
        this.directoryCursor = undefined; this.directoryNextCursor = null; this.directoryHistory = [];
        this.directory = { ...emptyDirectory(), state: "error", dirId, breadcrumbs, code,
          needsRefresh: ["CURSOR_EXPIRED", "CURSOR_INVALID", "INVALID_CURSOR"].includes(code) };
      }
      throw error;
    } finally {
      if (this.directoryPending === ticket) { this.directoryPending = null; this.publish(); this.scheduleReread(); }
    }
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
    if (this.closed) throw failure("APP_EXITING");
    if (this.connecting || this.loginPending || this.session.snapshot().state !== "disconnected") throw failure("BAD_STATE");
    this.cancelTimer(); this.cancelRecovery(); this.resetDirectory(); this.generation += 1; this.profile = profile;
    this.retry = emptySession().retry; this.loggedInBefore = false; this.requiresLoginAgain = false;
    this.stoppingTransfers = false; this.savePromise = null;
    void this.keys?.lock().catch(() => undefined);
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
    void this.keys?.lock().catch(() => undefined);
    this.profile = null; this.generation += 1; this.cancelTimer(); this.cancelRecovery(); this.connecting = false; this.loginPending = false;
    this.retry = { ...this.retry, state: "exhausted", nextRetryAt: null };
    this.code = "RECONNECT_EXHAUSTED"; this.session.disconnect("RECONNECT_EXHAUSTED"); this.publish();
  }
  async login(username: string, password: string): Promise<void> {
    if (!validCredentials(username, password)) throw failure("INVALID_INPUT");
    if (this.closed || this.stoppingTransfers || this.loginPending || this.connecting || this.session.snapshot().state !== "awaiting-auth") throw failure("BAD_STATE");
    this.loginPending = true; this.code = null;
    const generation = this.generation;
    const connectionId = this.session.snapshot().connectionId;
    try {
      await this.keys?.lock();
      if (generation !== this.generation || connectionId !== this.session.snapshot().connectionId || this.closed || this.stoppingTransfers) throw failure("USER_DISCONNECT");
      await this.session.loginPassword(username, password);
    }
    catch (error) { if (generation === this.generation) this.code = safeCode(error); throw error; }
    finally { if (generation === this.generation) { this.loginPending = false; this.publish(); } }
  }
  async unlockKey(input: AuthorizedKey, passphrase: Uint8Array): Promise<void> {
    try {
      if (!this.keys || this.session.keyAuthenticationAvailable?.() !== true) throw failure("KEY_AUTH_DISABLED");
      if (this.closed || this.stoppingTransfers || this.loginPending || this.connecting || this.session.snapshot().state !== "awaiting-auth") throw failure("BAD_STATE");
      await this.keys.unlock(input, passphrase);
    } finally { if (passphrase instanceof Uint8Array && passphrase.byteLength) passphrase.fill(0); }
  }
  async loginKey(): Promise<void> {
    if (!this.keys || !this.session.loginKey || this.session.keyAuthenticationAvailable?.() !== true) throw failure("KEY_AUTH_DISABLED");
    if (this.closed || this.stoppingTransfers || this.loginPending || this.connecting || this.session.snapshot().state !== "awaiting-auth") throw failure("BAD_STATE");
    const credential = this.keys.credential(), generation = this.generation, connectionId = this.session.snapshot().connectionId;
    this.loginPending = true; this.code = null;
    try {
      await this.session.loginKey(credential);
      if (generation !== this.generation || connectionId !== this.session.snapshot().connectionId || this.closed || this.stoppingTransfers) throw failure("CONNECTION_CLOSED");
    }
    catch (error) {
      if (generation === this.generation) { this.code = safeCode(error); await this.keys.lock(); }
      throw error;
    } finally { if (generation === this.generation) { this.loginPending = false; this.publish(); } }
  }
  async lockKey(): Promise<void> {
    if (!this.keys) throw failure("KEY_AUTH_DISABLED");
    if (this.closed || this.stoppingTransfers || this.loginPending || this.session.snapshot().state !== "awaiting-auth") throw failure("BAD_STATE");
    await this.keys.lock();
  }
  disconnect(code = "USER_DISCONNECT"): void {
    void this.keys?.lock().catch(() => undefined);
    this.stoppingTransfers = true;
    this.resetDirectory(); this.uploads?.reset(this.options.enableResume === true); this.downloads?.reset(this.options.enableResume === true);
    this.profile = null; this.generation += 1; this.cancelTimer(); this.cancelRecovery(); this.connecting = false; this.loginPending = false;
    this.retry = emptySession().retry; this.requiresLoginAgain = false; this.loggedInBefore = false; this.code = code;
    this.session.disconnect(this.options.enableResume === true ? "CONNECTION_CLOSED" : code); this.publish();
  }
  async logout(): Promise<void> {
    const keyDrain = this.keys?.lock();
    if (this.connecting || this.loginPending || this.session.snapshot().state !== "authenticated") {
      this.disconnect("LOGOUT"); await keyDrain; return;
    }
    try {
      if (this.options.enableResume) await this.saveForExit();
      this.resetDirectory(); this.uploads?.reset(this.options.enableResume === true); this.downloads?.reset(this.options.enableResume === true); this.publish();
      this.profile = null; this.cancelTimer(); this.cancelRecovery(); this.retry = emptySession().retry;
      if (this.connecting || this.loginPending || this.session.snapshot().state === "disconnected") { this.disconnect("LOGOUT"); return; }
      const generation = this.generation;
      try { await this.session.logout(); }
      finally { if (generation === this.generation) this.disconnect("LOGOUT"); }
    } finally { await keyDrain; }
  }
  saveForExit(): Promise<CheckpointResult> {
    if (this.savePromise) return this.savePromise;
    this.stoppingTransfers = true; this.cancelTimer(); this.cancelRecovery();
    const keyDrain = this.keys?.lock();
    if (this.connecting || this.loginPending || this.session.snapshot().state !== "authenticated") this.disconnect("APP_QUIT");
    const saving = this.options.enableResume === true ? saveCheckpoints(async () => {
      const outcomes = await Promise.allSettled([this.uploads?.quiesce(), this.downloads?.quiesce()]);
      const failed = outcomes.find(result => result.status === "rejected");
      if (failed?.status === "rejected") throw failed.reason;
    }, () => this.session.disconnect("CONNECTION_CLOSED"), { timeoutMs: 8_500 }) : Promise.resolve({ saved: true, code: null });
    this.savePromise = saving.then(async result => { await keyDrain; return result; });
    return this.savePromise;
  }
}
