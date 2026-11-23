import path from "node:path";
import { SourceFile } from "../../../packages/storage/src/client-files.js";
import { HashPool } from "../../../packages/storage/src/hash-pool.js";
import type { TransferClient, UploadHandle, UploadProgress } from "../../../packages/client/src/transfers.js";
import type { UploadTaskSnapshot } from "../../../packages/protocol/src/index.js";
import { sameDownloadIdentity, validIndexedUpload, type IndexedUpload, type TaskIndexIdentity, type UploadIndexPort } from "./download-index.js";
import { sameSelectionScope } from "./selection-grants.js";
import { safeCode, validDirectoryId, validTaskCommand, validUploadName, type AuthorizedUpload,
  type SelectionScope, type TaskCommand, type UploadTaskView } from "./shared.js";

interface UploadRecord {
  input: AuthorizedUpload; view: UploadTaskView; handle: UploadHandle | null; cancelled: boolean; generation: number;
  samples: { at: number; bytes: number }[];
  persistent: boolean; entry: IndexedUpload | null; identity: TaskIndexIdentity | null;
  staged: boolean; settled: boolean; recovery: boolean; remoteTask: UploadTaskSnapshot | null;
  saving: Promise<void> | null;
}
type UploadEngine = Pick<TransferClient, "upload" | "close"> & Partial<Pick<TransferClient, "resumeUpload" | "listTasks" | "taskStatus" | "cancelStoredTask">>;
export interface UploadControllerOptions {
  scope(): SelectionScope | null;
  createEngine(onProgress: (progress: UploadProgress) => void): UploadEngine;
  identity?(): TaskIndexIdentity | null;
  resumeEnabled?(): boolean;
  index?: UploadIndexPort;
  onChange(): void;
  onPublished?(dirId: string, name: string, fileId: string): void;
  openSource?: typeof SourceFile.open;
  hashPool?: Pick<HashPool, "hash" | "close"> & Partial<Pick<HashPool, "runBounded">>;
  now?: () => number;
}
const terminal = (phase: string): boolean => ["COMPLETED", "CANCELLED", "FAILED", "EXPIRED"].includes(phase);
const stopped = (phase: UploadTaskView["phase"]): boolean => terminal(phase) || ["PAUSED", "INTERRUPTED", "RECOVERY_REQUIRED"].includes(phase);
function failure(code: string): Error & { code: string } { return Object.assign(new Error(code), { code }); }

/** Two uploads share the session's four transfer slots; resume requires a fresh native source grant. */
export class DesktopUploadController {
  private readonly records = new Map<string, UploadRecord>();
  private readonly queue: UploadRecord[] = [];
  private readonly engine: UploadEngine;
  private readonly hashPool: NonNullable<UploadControllerOptions["hashPool"]>;
  private readonly background = new Set<Promise<unknown>>();
  private readonly openSource: typeof SourceFile.open;
  private readonly now: () => number;
  private readonly active = new Map<UploadRecord, Promise<void>>();
  private generation = 0;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private closing = false;
  private draining = false;
  private ready = false;
  private recoveryCode: string | null = null;
  private closePromise: Promise<void> | null = null;

  constructor(private readonly options: UploadControllerOptions) {
    this.hashPool = options.hashPool ?? new HashPool(); this.openSource = options.openSource ?? SourceFile.open;
    this.now = options.now ?? performance.now.bind(performance);
    this.engine = options.createEngine(progress => this.progress(progress));
  }
  snapshot(): UploadTaskView[] { return [...this.records.values()].map(record => this.project(record)).reverse(); }
  private project(record: UploadRecord): UploadTaskView {
    const enabled = this.options.resumeEnabled?.() === true && this.current(record) && !this.draining;
    const canResume = enabled && this.ready && record.persistent && record.staged && record.settled && !record.cancelled && !this.active.has(record)
      && !terminal(record.remoteTask?.state ?? record.entry?.serverTask?.state ?? "STAGED");
    return { ...record.view, speedBytesPerSecond: this.speed(record),
      canPause: enabled && !record.settled && !record.cancelled && !!record.handle && record.view.phase === "TRANSFERRING",
      canResume, canCancel: !(record.settled && this.active.has(record)) && (canResume || record.view.canCancel) };
  }
  available(): boolean { return !this.closing && !this.draining && (!this.options.resumeEnabled?.() || this.ready && !!this.options.index); }
  code(): string | null { return this.recoveryCode; }
  async restore(): Promise<void> {
    const identity = this.options.identity?.(), scope = this.options.scope(), generation = this.generation;
    if (!identity || !scope || !this.options.index || this.closing) return;
    this.ready = false; this.recoveryCode = null;
    const current = (): boolean => !this.closing && generation === this.generation && sameSelectionScope(scope, this.options.scope());
    try {
      await Promise.all([...this.active.values()]); await Promise.allSettled([...this.background]); if (!current()) return;
      const entries = await this.options.index.listUploads(identity);
      const tasks = this.options.resumeEnabled?.() && this.engine.listTasks ? await this.engine.listTasks() : [];
      if (!current()) return;
      for (const entry of entries) {
        if (!validIndexedUpload(entry) || !sameDownloadIdentity(entry, identity)) throw failure("TASK_INDEX_UNSAFE");
        let task = tasks.find(task => task.clientOperationId === entry.operationId);
        let commandCode: string | null = null;
        try {
          if (!task && entry.serverTask && this.engine.taskStatus) task = await this.engine.taskStatus(entry.serverTask.transferId);
          if (task) {
            if (task.direction !== "upload") throw failure("TASK_INDEX_CONFLICT");
            await this.options.index.bindUpload(entry.operationId, task);
            if (terminal(task.state)) { await this.options.index.removeUpload(entry.operationId); continue; }
          }
        } catch (error) { commandCode = safeCode(error); task = undefined; }
        if (!current()) return;
        const phase = task ? task.state : entry.serverTask && terminal(entry.serverTask.state) ? entry.serverTask.state : "RECOVERY_REQUIRED";
        const input: AuthorizedUpload = { operationId: entry.operationId, dirId: entry.request.dirId, name: entry.request.name,
          path: "", identity: { dev: "0", ino: "0" }, size: Number(entry.request.size), scope: { ...scope } };
        const record = this.make(input, identity, true); record.entry = entry; record.staged = true; record.settled = true;
        record.remoteTask = task?.direction === "upload" ? task : null;
        record.view = { ...record.view, transferId: task?.transferId ?? entry.serverTask?.transferId ?? null,
          phase: terminal(phase) || ["PAUSED", "INTERRUPTED"].includes(phase) ? phase as UploadTaskView["phase"] : "RECOVERY_REQUIRED",
          durableBytes: task?.durableOffset ?? entry.serverTask?.durableOffset ?? "0", sentBytes: "0",
          code: task?.error?.code ?? entry.code, commandCode, canCancel: !!this.options.resumeEnabled?.() && !terminal(phase), canRefresh: false };
        this.records.set(entry.operationId, record);
      }
      this.ready = true;
    } catch (error) { if (current()) this.recoveryCode = safeCode(error, "TASK_INDEX_UNAVAILABLE"); }
    finally { this.notify(); }
  }
  private speed(record: UploadRecord): number {
    if (record.view.phase !== "TRANSFERRING") return 0;
    const now = this.now(), first = record.samples.find(sample => sample.at >= now - 5000), last = record.samples.at(-1)!;
    return first && now > first.at ? Math.max(0, Math.round((last.bytes - first.bytes) * 1000 / (now - first.at))) : 0;
  }
  private notify(): void {
    if (this.timer || this.closing) return;
    this.timer = setTimeout(() => { this.timer = null; if (!this.closing) this.options.onChange(); }, 200);
  }
  private current(record: UploadRecord): boolean {
    return !this.closing && record.generation === this.generation && this.records.get(record.input.operationId) === record
      && sameSelectionScope(record.input.scope, this.options.scope());
  }
  accept(input: AuthorizedUpload): void {
    if (this.closing || this.draining) throw failure("UPLOAD_UNAVAILABLE");
    if (!input || !validDirectoryId(input.operationId) || !validDirectoryId(input.dirId) || !validUploadName(input.name)
      || typeof input.path !== "string" || input.path.length > 4096 || input.path.includes("\0") || !path.isAbsolute(input.path)
      || !input.identity || ![input.identity.dev, input.identity.ino].every(value => typeof value === "string" && /^[0-9]{1,40}$/.test(value))
      || !Number.isSafeInteger(input.size) || input.size < 0 || input.size > 2 * 1024 ** 3) throw failure("INVALID_UPLOAD");
    const scope = this.options.scope();
    if (!scope || !sameSelectionScope(input.scope, scope)) throw failure("SELECTION_SCOPE");
    if (this.records.has(input.operationId)) throw failure("TRANSFER_DUPLICATE");
    const persistent = this.options.resumeEnabled?.() === true, identity = this.options.identity?.() ?? null;
    if (persistent && (!identity || !this.options.index || !this.ready)) throw failure(this.recoveryCode ?? "TASK_INDEX_UNAVAILABLE");
    if (this.queue.length >= 20) throw failure("TRANSFER_QUEUE_FULL");
    while (this.records.size >= 100) {
      const oldest = [...this.records.values()].find(record => record.settled && !this.active.has(record) && terminal(record.view.phase));
      if (!oldest) throw failure("TRANSFER_QUEUE_FULL");
      this.records.delete(oldest.input.operationId);
    }
    const record = this.make(input, identity, persistent);
    this.records.set(input.operationId, record); this.queue.push(record); this.notify(); this.pump();
  }
  private make(input: AuthorizedUpload, identity: TaskIndexIdentity | null, persistent: boolean): UploadRecord {
    return { input: structuredClone(input), handle: null, cancelled: false, generation: this.generation,
      persistent, identity, entry: null, staged: false, settled: false, recovery: false, remoteTask: null, saving: null,
      samples: [{ at: this.now(), bytes: 0 }], view: {
        operationId: input.operationId, transferId: null, direction: "upload", name: input.name, dirId: input.dirId,
        phase: "QUEUED", sizeBytes: String(input.size), durableBytes: "0", sentBytes: "0", speedBytesPerSecond: 0,
        code: null, commandCode: null, canCancel: true, canRefresh: false, refreshing: false,
        canPause: false, canResume: false,
      } };
  }
  /** The caller supplies a newly consumed native grant; the stored hint never opens a path. */
  resume(input: AuthorizedUpload): void {
    if (this.draining || !this.options.resumeEnabled?.() || !this.engine.resumeUpload || !this.options.index) throw failure("RESUME_DISABLED");
    if (!this.ready) throw failure(this.recoveryCode ?? "TASK_INDEX_UNAVAILABLE");
    const record = this.records.get(input?.operationId), identity = this.options.identity?.();
    if (!record || !this.current(record) || !record.entry || !record.staged || !record.settled || this.active.has(record)
      || terminal(record.remoteTask?.state ?? record.entry.serverTask?.state ?? "STAGED")) throw failure("BAD_STATE");
    if (!identity || !sameDownloadIdentity(record.entry, identity) || !sameSelectionScope(input.scope, this.options.scope())) throw failure("SELECTION_SCOPE");
    if (input.dirId !== record.entry.request.dirId || input.name !== record.entry.request.name || String(input.size) !== record.entry.request.size
      || typeof input.path !== "string" || !path.isAbsolute(input.path) || input.path.includes("\0") || input.path.length > 4096
      || !input.identity || ![input.identity.dev, input.identity.ino].every(value => /^[0-9]{1,40}$/.test(value))) throw failure("INVALID_UPLOAD");
    if (this.queue.length >= 20) throw failure("TRANSFER_QUEUE_FULL");
    record.input = structuredClone(input); record.recovery = true; record.cancelled = false; record.settled = false; record.handle = null;
    record.view = { ...record.view, phase: "QUEUED", canCancel: true, canRefresh: false, code: null, commandCode: null };
    this.queue.push(record); this.notify(); this.pump();
  }
  async pause(operationId: string): Promise<UploadTaskView> {
    const record = this.records.get(operationId), work = record ? this.active.get(record) : undefined;
    if (!record || !this.current(record) || !record.persistent || !record.handle || record.settled || record.cancelled) throw failure("BAD_STATE");
    const progress = await record.handle.pause(); this.applyProgress(record, progress); await work;
    record.view.canCancel = record.persistent && !terminal(record.view.phase); this.notify();
    return this.project(record);
  }
  private pump(): void {
    // No new identity may open a source until every old execution has drained.
    if ([...this.active.keys()].some(record => record.generation !== this.generation)) return;
    while (!this.closing && !this.draining && this.active.size < 2 && this.queue.length) {
      const record = this.queue.shift()!;
      if (!this.current(record) || record.cancelled) continue;
      const work = this.run(record).finally(() => { if (this.active.get(record) === work) this.active.delete(record); this.pump(); });
      this.active.set(record, work);
    }
  }
  private async run(record: UploadRecord): Promise<void> {
    let source: SourceFile | undefined;
    try {
      record.view.phase = "OPENING"; this.notify();
      source = await this.openSource(record.input.path, record.input.identity);
      if (!this.current(record) || record.cancelled) throw failure("TRANSFER_CANCELLED");
      if (source.size !== record.input.size) throw failure("LOCAL_CHANGED");
      if (record.recovery && !record.remoteTask && record.entry?.serverTask && this.engine.taskStatus) {
        const task = await this.engine.taskStatus(record.entry.serverTask.transferId);
        if (task.direction !== "upload") throw failure("TASK_INDEX_CONFLICT"); record.remoteTask = task;
      }
      if (record.recovery && !record.remoteTask && this.engine.listTasks) {
        const task = (await this.engine.listTasks()).find(task => task.clientOperationId === record.input.operationId);
        if (task && task.direction !== "upload") throw failure("TASK_INDEX_CONFLICT"); record.remoteTask = task ?? null;
      }
      if (!this.current(record) || record.cancelled) throw failure("TRANSFER_CANCELLED");
      const sourceIdentity = source.identity;
      const onBinding = record.persistent ? async (task: Readonly<UploadTaskSnapshot>): Promise<void> => {
        await this.options.index!.bindUpload(record.input.operationId, task); record.remoteTask = structuredClone(task);
      } : undefined;
      const handle = record.recovery && record.remoteTask
        ? this.engine.resumeUpload!(source, { task: record.remoteTask, userId: record.identity!.userId,
          serverIdentity: record.identity!.serverIdentity }, { hashPool: this.hashPool, ...(onBinding ? { onBinding } : {}) })
        : this.engine.upload(source, record.input.dirId, record.input.name,
          { hashPool: this.hashPool, clientOperationId: record.input.operationId, ...(onBinding ? { onBinding } : {}),
            ...(record.persistent ? { onPrepared: async request => {
              if (record.entry && Object.entries(record.entry.request).some(([key, value]) => request[key as keyof typeof record.entry.request] !== value)) throw failure("SOURCE_CHANGED");
              if (record.staged) return;
              const timestamp = Date.now();
              record.entry = { ...record.identity!, operationId: request.clientOperationId,
                request: { dirId: request.dirId, name: request.name, size: request.size, sha256: request.sha256 },
                sourceHint: { name: path.basename(record.input.path), identity: sourceIdentity }, serverTask: null,
                state: "STAGED", code: null, createdAtMs: timestamp, updatedAtMs: timestamp };
              await this.options.index!.stageUpload(record.entry); record.staged = true;
            } } : {}) });
      source = undefined; record.handle = handle;
      this.progress(handle.snapshot());
      const completed = await handle.done;
      if (this.current(record) && completed.state === 'COMPLETED' && completed.file) this.options.onPublished?.(completed.dirId, completed.file.name, completed.file.fileId);
      this.progress(handle.snapshot());
    } catch (error) {
      if (this.current(record)) {
        const code = safeCode(error, "TRANSFER_FAILED");
        // TransferClient resolves a completed/cancel race from its authoritative final snapshot.
        if (record.handle) this.progress(record.handle.snapshot());
        if (!stopped(record.view.phase)) {
          record.view.phase = record.cancelled && !record.handle ? "CANCELLED" : "FAILED";
          record.view.code = record.view.phase === "CANCELLED" ? "TRANSFER_CANCELLED" : code;
          record.view.canCancel = false; record.view.speedBytesPerSecond = 0; record.input.path = ""; this.notify();
        }
      }
    } finally {
      await source?.close().catch(() => undefined);
      if (record.handle) this.applyProgress(record, record.handle.snapshot());
      record.settled = true; record.view.canCancel = record.persistent && !terminal(record.view.phase); record.input.path = "";
      if (record.staged) {
        try {
          const task = record.handle?.snapshot().task ?? record.remoteTask;
          if (task) { await this.options.index!.bindUpload(record.input.operationId, task); record.remoteTask = task; }
          if (task && terminal(task.state)) {
            await this.options.index!.removeUpload(record.input.operationId); record.staged = false;
          } else if (!task && record.view.phase === "CANCELLED") {
            await this.options.index!.finishUpload(record.input.operationId, "CANCELLED", "TRANSFER_CANCELLED");
            await this.options.index!.removeUpload(record.input.operationId); record.staged = false;
          } else if (!task || !["PAUSED", "INTERRUPTED"].includes(task.state)) {
            await this.options.index!.finishUpload(record.input.operationId, "RECOVERY_REQUIRED", record.view.code);
          }
        } catch (error) { record.view.commandCode = safeCode(error, "TASK_INDEX_UNAVAILABLE"); }
      }
      this.notify();
    }
  }
  private progress(progress: UploadProgress): void {
    const record = this.records.get(progress.clientOperationId);
    if (!record || !this.current(record)) return;
    this.applyProgress(record, progress); if (this.draining) this.saveActive(record); this.notify();
  }
  private applyProgress(record: UploadRecord, progress: UploadProgress): void {
    const now = this.now();
    if (progress.phase === "TRANSFERRING" && record.view.phase !== "TRANSFERRING") record.samples = [{ at: now, bytes: progress.sentBytes }];
    const last = record.samples.at(-1)!;
    if (now - last.at < 200 && record.samples.length > 1) record.samples[record.samples.length - 1] = { at: now, bytes: progress.sentBytes };
    else record.samples.push({ at: now, bytes: progress.sentBytes });
    while (record.samples.length > 27 || (record.samples.length > 2 && record.samples[1]!.at <= now - 5000)) record.samples.shift();
    // Source validation can fail before the new handle acquires a lease. Keep
    // the original task's last confirmed checkpoint visible in that case.
    const prior = record.recovery && !progress.task ? record.remoteTask ?? record.entry?.serverTask : null;
    record.view = { ...record.view, transferId: progress.transferId ?? prior?.transferId ?? null, phase: progress.phase,
      sizeBytes: String(progress.size), sentBytes: String(progress.sentBytes), durableBytes: prior?.durableOffset ?? String(progress.durableOffset),
      speedBytesPerSecond: 0, code: progress.code,
      canCancel: !stopped(progress.phase) && progress.phase !== "CANCELLING" && !record.cancelled,
      canRefresh: !!progress.transferId && progress.phase !== "CANCELLING" && !record.view.refreshing,
    };
    record.view.speedBytesPerSecond = this.speed(record);
    if (stopped(progress.phase)) {
      record.view.speedBytesPerSecond = 0;
      // Paths are capabilities, not history. Drop them when no further reads can be scheduled.
      record.input.path = "";
    }
  }
  command(command: TaskCommand): void {
    if (!validTaskCommand(command)) throw failure("INVALID_INPUT");
    if (this.draining) throw failure("APP_EXITING");
    const record = this.records.get(command.operationId);
    if (!record || !this.current(record)) throw failure("TASK_NOT_FOUND");
    if (command.action === "pause") {
      if (!this.project(record).canPause) throw failure("BAD_STATE");
      const pending = this.pause(command.operationId).catch(error => {
        if (this.current(record)) { record.view.commandCode = safeCode(error); this.notify(); }
      });
      this.background.add(pending); void pending.finally(() => this.background.delete(pending)).catch(() => undefined); return;
    }
    if (command.action === "cancel") {
      if (record.cancelled) return;
      if (record.settled && this.active.has(record)) throw failure("BUSY");
      if (record.persistent && record.staged && (record.settled || !this.active.has(record))) {
        if (terminal(record.remoteTask?.state ?? record.entry?.serverTask?.state ?? "STAGED")) return;
        if (!this.engine.cancelStoredTask || !this.options.index) throw failure("RESUME_UNAVAILABLE");
        const index = this.queue.indexOf(record); if (index >= 0) this.queue.splice(index, 1);
        record.cancelled = true; record.view.phase = "CANCELLING"; record.view.canCancel = false; record.view.commandCode = null;
        const pending = this.cancelStored(record).finally(() => this.notify());
        this.background.add(pending); void pending.finally(() => this.background.delete(pending)).catch(() => undefined); this.notify(); return;
      }
      if (terminal(record.view.phase)) return;
      record.cancelled = true; record.view.phase = "CANCELLING"; record.view.canCancel = false;
      record.view.canRefresh = false; record.view.commandCode = null; this.notify();
      if (record.handle) {
        void record.handle.cancel().then(value => this.progress(value)).catch(error => {
          if (this.current(record)) { record.view.commandCode = safeCode(error); this.notify(); }
        });
      } else if (!this.active.has(record)) {
        const index = this.queue.indexOf(record); if (index >= 0) this.queue.splice(index, 1);
        record.view.phase = "CANCELLED"; record.view.code = "TRANSFER_CANCELLED"; record.input.path = ""; this.notify();
      }
    } else {
      if (!record.handle || !record.view.transferId) throw failure("TASK_NOT_STARTED");
      if (record.view.refreshing || record.view.phase === "CANCELLING") throw failure("BUSY");
      record.view.refreshing = true; record.view.canRefresh = false; record.view.commandCode = null; this.notify();
      void record.handle.status().then(() => this.progress(record.handle!.snapshot())).catch(error => {
        if (this.current(record)) record.view.commandCode = safeCode(error);
      }).finally(() => {
        if (this.current(record)) { record.view.refreshing = false; record.view.canRefresh = record.view.phase !== "CANCELLING"; this.notify(); }
      });
    }
  }
  private async cancelStored(record: UploadRecord): Promise<void> {
    try {
      let task = record.remoteTask ?? record.entry?.serverTask;
      if (!task && this.engine.listTasks) {
        const discovered = (await this.engine.listTasks()).find(value => value.clientOperationId === record.input.operationId);
        if (discovered?.direction !== undefined && discovered.direction !== "upload") throw failure("TASK_INDEX_CONFLICT");
        if (discovered) { await this.options.index!.bindUpload(record.input.operationId, discovered); task = discovered; }
      }
      if (task) {
        const cancelled = await this.engine.cancelStoredTask!(task.transferId);
        if (cancelled.direction !== "upload") throw failure("TASK_INDEX_CONFLICT");
        await this.options.index!.bindUpload(record.input.operationId, cancelled); record.remoteTask = cancelled;
        if (!terminal(cancelled.state)) throw failure("CANCEL_UNCONFIRMED");
        record.view.phase = cancelled.state as UploadTaskView["phase"]; record.view.code = cancelled.error?.code ?? null;
      } else {
        if (!this.engine.listTasks) throw failure("RESUME_UNAVAILABLE");
        await this.options.index!.finishUpload(record.input.operationId, "CANCELLED", "TRANSFER_CANCELLED");
        record.view.phase = "CANCELLED"; record.view.code = "TRANSFER_CANCELLED";
      }
      await this.options.index!.removeUpload(record.input.operationId); record.staged = false;
    } catch (error) {
      record.cancelled = false; record.view.phase = "RECOVERY_REQUIRED"; record.view.commandCode = safeCode(error);
      record.view.canCancel = true;
    }
  }
  private saveActive(record: UploadRecord): void {
    if (!record.handle || record.saving || record.settled || record.handle.snapshot().phase !== "TRANSFERRING") return;
    record.saving = record.handle.pause().then(value => { this.applyProgress(record, value); }, error => {
      if (safeCode(error) !== "BAD_STATE") record.view.commandCode = safeCode(error);
    });
  }
  async quiesce(): Promise<void> {
    this.draining = true;
    for (const record of this.queue.splice(0)) {
      record.cancelled = true; record.settled = true; record.input.path = "";
      record.view.phase = "CANCELLED"; record.view.code = "TRANSFER_CANCELLED"; record.view.canCancel = false;
    }
    const running = [...this.active], cancellations: Promise<unknown>[] = [];
    for (const [record] of running) {
      if (!record.handle) record.cancelled = true;
      else if (record.handle.snapshot().phase === "HASHING") cancellations.push(record.handle.cancel());
      else this.saveActive(record);
    }
    const outcomes = await Promise.allSettled([...running.map(([, work]) => work), ...cancellations]);
    await Promise.allSettled([...running.map(([record]) => record.saving), ...this.background]);
    for (const outcome of outcomes) if (outcome.status === "rejected") throw outcome.reason;
    for (const [record] of running) {
      if (record.view.commandCode) throw failure(record.view.commandCode);
      if (!["PAUSED", "COMPLETED", "CANCELLED"].includes(record.view.phase)) throw failure(record.view.code ?? "SAVE_UNCONFIRMED");
    }
  }
  reset(preserve = false): void {
    this.generation += 1; this.ready = false; this.recoveryCode = null; this.draining = false;
    for (const record of this.records.values()) {
      if (!preserve) record.cancelled = true;
      if (!preserve && record.handle && !stopped(record.view.phase)) {
        const pending = record.handle.cancel(); this.background.add(pending);
        void pending.finally(() => this.background.delete(pending)).catch(() => undefined);
      }
      if (!this.active.has(record)) record.input.path = "";
    }
    this.queue.length = 0; this.records.clear(); this.notify();
  }
  close(preserve = false): Promise<void> {
    if (this.closePromise) return this.closePromise;
    this.closing = true; this.reset(preserve); if (this.timer) clearTimeout(this.timer); this.timer = null;
    this.closePromise = (async () => {
      try { if (preserve) await Promise.all([...this.active.values()]); await this.engine.close(); }
      finally { try { await Promise.all([...this.active.values()]); await Promise.allSettled([...this.background]); } finally { await this.hashPool.close(); } }
    })();
    return this.closePromise;
  }
}
