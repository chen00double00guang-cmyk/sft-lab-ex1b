import path from "node:path";
import type { TransferClient, DownloadHandle, DownloadProgress } from "../../../packages/client/src/transfers.js";
import { LocalDownload } from "../../../packages/storage/src/client-files.js";
import type { HashPool } from "../../../packages/storage/src/hash-pool.js";
import { sameDownloadIdentity, validIndexedDownload, type DownloadIdentity, type DownloadIndexPort, type IndexedDownload } from "./download-index.js";
import { sameSelectionScope } from "./selection-grants.js";
import { safeCode, validDownloadCommand, type AuthorizedDownload, type DownloadCommand, type DownloadTaskView, type SelectionScope } from "./shared.js";

export interface DownloadControllerOptions {
  scope(): SelectionScope | null;
  identity(): DownloadIdentity | null;
  engine: Pick<TransferClient, "download" | "recoverDownloadReceipt"> & Partial<Pick<TransferClient, "resumeDownload" | "listTasks" | "cancelStoredDownload">>;
  resumeEnabled?(): boolean;
  index: DownloadIndexPort;
  hashPool: Pick<HashPool, "hash"> & Partial<Pick<HashPool, "runBounded">>;
  onChange(): void;
  cleanup?: typeof LocalDownload.cleanupTerminal;
  now?: () => number;
}
interface Record {
  entry: IndexedDownload; view: DownloadTaskView; scope: SelectionScope; generation: number;
  handle: DownloadHandle | null; cancelled: boolean; staged: boolean; recovery: boolean; settled: boolean;
  savedBeforeRecovery: boolean;
  persistent: boolean;
  saving: Promise<void> | null;
  samples: { at: number; bytes: number }[];
}
const terminal = (phase: DownloadTaskView["phase"]): boolean => ["COMPLETED", "LOCAL_COMMITTED", "CANCELLED", "FAILED", "RECOVERY_REQUIRED", "PAUSED", "INTERRUPTED"].includes(phase);
const invalidLocalEvidence = new Set(["LOCAL_CHANGED", "LOCAL_UNSAFE", "LOCAL_HASH_MISMATCH", "LOCAL_SIZE_MISMATCH",
  "LOCAL_RECOVERY_REQUIRED", "LOCAL_NOT_COMMITTED", "LOCAL_BAD_INPUT", "LOCAL_NOT_FOUND", "LOCAL_IO", "LOCAL_CONFLICT", "LOCAL_EXPIRED",
  "HASH_FILE_CHANGED", "HASH_MISMATCH"]);
function failure(code: string): Error & { code: string } { return Object.assign(new Error(code), { code }); }
const remoteStopped = (progress?: DownloadProgress): boolean => !!progress?.task
  && ["FAILED", "CANCELLED", "EXPIRED"].includes(progress.task.state);
// A validated expiry response closes resume immediately. Physical cleanup still
// requires a bound terminal snapshot from status/cancellation and local checks.
const recoveryBlocked = (progress?: DownloadProgress): boolean => remoteStopped(progress) || progress?.code === "TASK_EXPIRED";

/** A bounded UI projection; the private index locates disk manifests but never proves publication. */
export class DesktopDownloadController {
  private readonly records = new Map<string, Record>();
  private readonly queue: Record[] = [];
  private readonly cleanup: typeof LocalDownload.cleanupTerminal;
  private readonly now: () => number;
  private readonly background = new Set<Promise<unknown>>();
  private readonly active = new Map<Record, Promise<void>>();
  private timer: ReturnType<typeof setTimeout> | null = null;
  private generation = 0;
  private ready = false;
  private closing = false;
  private draining = false;
  private recoveryCode: string | null = null;
  constructor(private readonly options: DownloadControllerOptions) {
    this.cleanup = options.cleanup ?? LocalDownload.cleanupTerminal;
    this.now = options.now ?? performance.now.bind(performance);
  }
  available(): boolean { return this.ready && !this.closing && !this.draining && !!this.options.identity(); }
  code(): string | null { return this.recoveryCode; }
  snapshot(): DownloadTaskView[] { return [...this.records.values()].reverse().map(record => ({ ...structuredClone(record.view), speedBytesPerSecond: this.speed(record),
    canRecover: record.view.canRecover && !this.active.has(record), canRetry: record.view.canRetry && !this.active.has(record),
    canCancel: record.view.canCancel && !(record.settled && this.active.has(record)),
    canPause: record.persistent && this.current(record) && !this.draining && !record.settled && !record.cancelled
      && !!record.handle && record.view.phase === "TRANSFERRING" })); }
  private current(record: Record): boolean {
    return !this.closing && record.generation === this.generation && this.records.get(record.entry.operationId) === record
      && sameSelectionScope(record.scope, this.options.scope());
  }
  private notify(): void {
    if (this.closing || this.timer) return;
    this.timer = setTimeout(() => { this.timer = null; if (!this.closing) this.options.onChange(); }, 200);
  }
  private speed(record: Record): number {
    if (record.view.phase !== "TRANSFERRING") return 0;
    const now = this.now(), first = record.samples.find(sample => sample.at >= now - 5000), last = record.samples.at(-1)!;
    return first && now > first.at ? Math.max(0, Math.round((last.bytes - first.bytes) * 1000 / (now - first.at))) : 0;
  }
  private make(entry: IndexedDownload, scope: SelectionScope): Record {
    return { entry: structuredClone(entry), scope: { ...scope }, generation: this.generation, handle: null, cancelled: false,
      staged: false, recovery: false, settled: false, savedBeforeRecovery: false, persistent: this.options.resumeEnabled?.() === true,
      saving: null,
      samples: [{ at: this.now(), bytes: 0 }], view: {
        operationId: entry.operationId, transferId: entry.binding?.transferId ?? null, direction: "download", name: entry.file.name,
        file: structuredClone(entry.file),
        localName: path.basename(entry.selection.destinationPath), phase: "QUEUED", sizeBytes: entry.file.size,
        durableBytes: "0", receivedBytes: "0", speedBytesPerSecond: 0, code: null, commandCode: null,
        canCancel: true, canRefresh: false, refreshing: false, localCommitted: false, receiptAcknowledged: false,
        canRecover: false, cleanupPending: false, canRetry: false,
        canPause: false,
      } };
  }
  async restore(): Promise<void> {
    const generation = this.generation, identity = this.options.identity(), scope = this.options.scope();
    if (!identity || !scope || this.closing) return;
    this.ready = false; this.recoveryCode = null; this.notify();
    try {
      // Old-session finalization must finish before reading locators for a new login.
      await Promise.all([...this.active.values()]); await Promise.allSettled([...this.background]);
      if (generation !== this.generation || this.closing) return;
      const entries = await this.options.index.list(identity);
      if (generation !== this.generation || !sameSelectionScope(scope, this.options.scope())) return;
      const tasks = this.options.resumeEnabled?.() && entries.some(entry => !entry.binding && entry.state === "STAGED") && this.options.engine.listTasks
        ? await this.options.engine.listTasks() : [];
      for (const entry of entries) {
        if (!entry.binding && entry.state === "STAGED") {
          const task = tasks.find(task => task.clientOperationId === entry.operationId);
          if (task) {
            if (task.direction !== "download" || (Object.keys(entry.file) as (keyof typeof entry.file)[]).some(key => entry.file[key] !== task.file[key])) throw failure("TASK_INDEX_CONFLICT");
            const binding = { ...identity, transferId: task.transferId, clientOperationId: entry.operationId,
              objectId: task.file.objectId, version: task.file.version, size: Number(task.size), sha256: task.file.sha256 };
            await this.options.index.bind(entry.operationId, binding, "INITIALIZING"); entry.binding = binding; entry.state = "INITIALIZING";
          }
        }
        const record = this.make(entry, scope); record.staged = true; record.settled = true;
        if (entry.binding && ["ACKNOWLEDGED", "CANCELLED"].includes(entry.state)) {
          try { await this.cleanup(entry.selection, entry.binding); await this.options.index.remove(entry.operationId); continue; }
          catch { record.view.cleanupPending = true; record.view.commandCode = "CLEANUP_REQUIRED"; }
          record.view.phase = entry.state === "ACKNOWLEDGED" ? "COMPLETED" : "CANCELLED";
          // This means a previously verified commit, not a new verification of the destination.
          record.view.localCommitted = entry.state === "ACKNOWLEDGED"; record.view.receiptAcknowledged = entry.state === "ACKNOWLEDGED";
          if (record.view.localCommitted) record.view.durableBytes = record.view.receivedBytes = entry.file.size;
        } else {
          record.view.phase = entry.binding ? entry.state === "PAUSED" || entry.state === "INTERRUPTED" ? entry.state : "RECOVERY_REQUIRED" : "FAILED";
          record.view.code = entry.code ?? (entry.state === "PAUSED" ? null : "RECOVERY_REQUIRED");
          record.view.canRecover = !!entry.binding || record.persistent && entry.state === "STAGED";
          record.view.cleanupPending = !record.view.canRecover || entry.state === "FAILED";
        }
        record.view.canCancel = record.persistent && record.view.canRecover && !record.view.localCommitted && !record.view.cleanupPending;
        if (generation !== this.generation || !sameSelectionScope(scope, this.options.scope())) return;
        this.records.set(entry.operationId, record);
      }
      this.ready = true;
    } catch (error) { if (generation === this.generation) this.recoveryCode = safeCode(error, "TASK_INDEX_UNAVAILABLE"); }
    finally { this.notify(); }
  }
  accept(input: AuthorizedDownload): void {
    if (!this.available()) throw failure(this.recoveryCode ?? "DOWNLOAD_UNAVAILABLE");
    const identity = this.options.identity(), scope = this.options.scope(), timestamp = Date.now();
    if (!identity || !scope || !input || !sameSelectionScope(input.scope, scope)) throw failure("SELECTION_SCOPE");
    const entry: IndexedDownload = { ...identity, operationId: input.operationId, selection: input.selection, file: input.file,
      binding: null, state: "STAGED", code: null, createdAtMs: timestamp, updatedAtMs: timestamp };
    if (!validIndexedDownload(entry)) throw failure("INVALID_DOWNLOAD");
    if (this.records.has(entry.operationId)) throw failure("TRANSFER_DUPLICATE");
    if (this.queue.length >= 20) throw failure("TRANSFER_QUEUE_FULL");
    while (this.records.size >= 100) {
      const oldest = [...this.records.values()].find(record => record.settled && !this.active.has(record) && terminal(record.view.phase)
        && !record.view.canRecover && !record.view.cleanupPending);
      if (!oldest) throw failure("TASK_INDEX_FULL");
      this.records.delete(oldest.entry.operationId);
    }
    const record = this.make(entry, scope); this.records.set(entry.operationId, record); this.queue.push(record);
    this.notify(); this.pump();
  }
  private pump(): void {
    if ([...this.active.keys()].some(record => record.generation !== this.generation)) return;
    while (!this.closing && !this.draining && this.active.size < 2 && this.queue.length) {
      const record = this.queue.shift()!;
      if (!this.current(record) || record.cancelled) continue;
      const work = this.run(record).finally(() => { if (this.active.get(record) === work) this.active.delete(record); this.pump(); });
      this.active.set(record, work);
    }
  }
  private async run(record: Record): Promise<void> {
    try {
      record.view.phase = "PREPARING"; record.settled = false; this.notify();
      if (!record.recovery) { await this.options.index.stage(record.entry); record.staged = true; }
      if (!this.current(record) || record.cancelled) throw failure("TRANSFER_CANCELLED");
      const options = { hashPool: this.options.hashPool, profileId: record.entry.profileId, serverIdentity: record.entry.serverIdentity };
      const onLocalReady = record.persistent ? async (): Promise<void> => {
        await this.options.index.finish(record.entry.operationId, "BOUND", null); record.entry.state = "BOUND";
      } : undefined;
      record.handle = record.recovery && record.entry.binding
        ? record.persistent && this.options.engine.resumeDownload
          ? this.options.engine.resumeDownload(record.entry.selection, record.entry.binding!, { ...options,
            initializeMissing: record.entry.state === "INITIALIZING", ...(onLocalReady ? { onLocalReady } : {}) })
          : this.options.engine.recoverDownloadReceipt(record.entry.selection, record.entry.binding!, options)
        : this.options.engine.download(record.entry.file, record.entry.selection, { ...options, clientOperationId: record.entry.operationId,
          ...(onLocalReady ? { onLocalReady } : {}),
          onBinding: async binding => {
            const state = record.persistent ? "INITIALIZING" : "BOUND";
            await this.options.index.bind(record.entry.operationId, binding, state);
            record.entry.binding = structuredClone(binding); record.entry.state = state;
          } });
      this.progress(record.handle.snapshot());
      await record.handle.done;
    } catch (error) {
      if (!record.handle) {
        record.view.phase = record.view.localCommitted ? "LOCAL_COMMITTED" : record.recovery ? "RECOVERY_REQUIRED" : record.cancelled ? "CANCELLED" : "FAILED";
        record.view.code = safeCode(error, "DOWNLOAD_FAILED");
      }
    } finally {
      // The handle settles only after its LocalDownload descriptor has closed.
      if (record.handle) this.applyProgress(record, record.handle.snapshot());
      record.settled = true; record.view.canCancel = false;
      await this.finalize(record);
      record.view.canRecover = (!!record.entry.binding || record.persistent && record.entry.state === "STAGED") && !record.view.receiptAcknowledged
        && (record.view.localCommitted || record.staged) && !recoveryBlocked(record.handle?.snapshot());
      record.view.canCancel = record.persistent && record.staged && !record.view.localCommitted && !record.view.cleanupPending
        && (record.view.canRecover || recoveryBlocked(record.handle?.snapshot()));
      record.view.canRefresh = !!record.handle && !!record.view.transferId && !record.view.canRecover;
      record.view.canRetry = !record.staged && !record.view.localCommitted && !record.view.cleanupPending
        && ["FAILED", "CANCELLED"].includes(record.view.phase);
      this.notify();
    }
  }
  private async finalize(record: Record): Promise<void> {
    if (!record.staged) return;
    const saved = record.view.localCommitted, acknowledged = record.view.receiptAcknowledged;
    const cleanupStopped = record.cancelled && remoteStopped(record.handle?.snapshot()) && !saved;
    const retain = !!record.entry.binding && record.persistent && record.view.phase !== "CANCELLED" && !cleanupStopped;
    record.entry.state = acknowledged ? "ACKNOWLEDGED" : saved ? "LOCAL_COMMITTED" : cleanupStopped ? "FAILED"
      : record.persistent && ["STAGED", "INITIALIZING"].includes(record.entry.state) && record.view.phase !== "CANCELLED" ? record.entry.state : retain
      ? record.view.phase === "PAUSED" || record.view.phase === "INTERRUPTED" ? record.view.phase : "RECOVERY_REQUIRED"
      : record.view.phase === "CANCELLED" ? "CANCELLED" : record.recovery ? "RECOVERY_REQUIRED" : "FAILED";
    record.entry.code = record.view.code;
    try {
      await this.options.index.finish(record.entry.operationId, record.entry.state, record.entry.code);
      if (saved && !acknowledged || record.recovery && !saved && record.view.phase !== "CANCELLED" && !cleanupStopped || retain && !acknowledged
        || record.persistent && record.entry.state === "STAGED") return;
      if (record.entry.binding) await this.cleanup(record.entry.selection, record.entry.binding);
      await this.options.index.remove(record.entry.operationId); record.staged = false; record.view.cleanupPending = false;
    } catch (error) {
      // A saved file remains successful even if registry fsync or temporary cleanup fails.
      record.view.commandCode = safeCode(error, "CLEANUP_REQUIRED"); record.view.cleanupPending = true;
    }
  }
  progress(progress: DownloadProgress): void {
    const record = this.records.get(progress.clientOperationId);
    if (!record || !this.current(record)) return;
    this.applyProgress(record, progress); if (this.draining) this.saveActive(record); this.notify();
  }
  private applyProgress(record: Record, progress: DownloadProgress): void {
    const now = this.now();
    if (progress.phase === "TRANSFERRING" && record.view.phase !== "TRANSFERRING") record.samples = [{ at: now, bytes: progress.receivedBytes }];
    const last = record.samples.at(-1)!;
    if (now - last.at < 200 && record.samples.length > 1) record.samples[record.samples.length - 1] = { at: now, bytes: progress.receivedBytes };
    else record.samples.push({ at: now, bytes: progress.receivedBytes });
    while (record.samples.length > 27 || (record.samples.length > 2 && record.samples[1]!.at <= now - 5000)) record.samples.shift();
    if (record.recovery && !progress.localCommitted && progress.code && invalidLocalEvidence.has(progress.code)) {
      // A previous successful save is not proof that a later local file is intact.
      record.savedBeforeRecovery = false;
    }
    const saved = progress.localCommitted || record.recovery && record.savedBeforeRecovery;
    // Receipt-only retries must not erase an earlier verified local save merely
    // because TASK_STATUS failed before the new handle could reopen its manifest.
    const phase = record.recovery && !recoveryBlocked(progress) && (progress.phase === "FAILED" || progress.phase === "CANCELLED" && (!record.cancelled || saved))
      ? saved ? "LOCAL_COMMITTED" : "RECOVERY_REQUIRED" : progress.phase;
    const recoverable = record.settled && !!record.entry.binding && !progress.receiptAcknowledged && (saved || record.staged)
      && !recoveryBlocked(progress);
    record.view = { ...record.view, transferId: progress.transferId, phase, sizeBytes: String(progress.size),
      durableBytes: saved ? String(progress.size) : String(progress.durableOffset),
      receivedBytes: saved ? String(progress.size) : String(progress.receivedBytes), code: progress.code,
      localCommitted: saved, receiptAcknowledged: progress.receiptAcknowledged,
      canCancel: !terminal(progress.phase) && progress.phase !== "CANCELLING" && !record.cancelled,
      canRefresh: !!progress.transferId && !record.view.refreshing && progress.phase !== "CANCELLING",
      canRecover: recoverable,
      canRetry: record.settled && !record.staged && !saved && !record.view.cleanupPending && ["FAILED", "CANCELLED"].includes(phase) };
  }
  command(command: DownloadCommand): void {
    if (!validDownloadCommand(command)) throw failure("INVALID_INPUT");
    if (this.draining) throw failure("APP_EXITING");
    const record = this.records.get(command.operationId);
    if (!record || !this.current(record)) throw failure("TASK_NOT_FOUND");
    if (command.action === "pause") {
      if (!record.persistent || record.settled || record.cancelled || !record.handle || record.view.phase !== "TRANSFERRING") throw failure("BAD_STATE");
      this.track(this.pause(command.operationId).catch(error => {
        if (this.current(record)) { record.view.commandCode = safeCode(error); this.notify(); }
      })); return;
    }
    if (command.action === "recover") {
      if (!record.settled || this.active.has(record) || !record.view.canRecover || !record.entry.binding && !(record.persistent && record.entry.state === "STAGED")) throw failure("BAD_STATE");
      if (record.view.refreshing) throw failure("BUSY");
      const identity = this.options.identity();
      if (!identity || !sameDownloadIdentity(record.entry, identity)) throw failure("DOWNLOAD_SCOPE");
      if (this.queue.length >= 20) throw failure("TRANSFER_QUEUE_FULL");
      record.savedBeforeRecovery = record.view.localCommitted;
      record.recovery = true; record.cancelled = false; record.handle = null; record.settled = false;
      record.view = { ...record.view, phase: "QUEUED", canRecover: false, canCancel: true, canRefresh: false,
        commandCode: null, code: null, cleanupPending: false };
      this.queue.push(record); this.notify(); this.pump(); return;
    }
    if (command.action === "cleanup") {
      if (!record.settled || this.active.has(record) || !record.view.cleanupPending || record.view.refreshing) throw failure("BAD_STATE");
      record.view.refreshing = true; this.notify();
      const pending = (async () => {
        try {
          if (record.entry.binding) await this.cleanup(record.entry.selection, record.entry.binding);
          await this.options.index.remove(record.entry.operationId); record.staged = false;
          record.view.cleanupPending = false; record.view.canRecover = false; record.view.commandCode = null;
          record.view.canRetry = !record.view.localCommitted && ["FAILED", "CANCELLED"].includes(record.view.phase);
        } catch (error) { record.view.commandCode = safeCode(error, "CLEANUP_REQUIRED"); }
        finally { record.view.refreshing = false; this.notify(); }
      })();
      this.track(pending); return;
    }
    if (command.action === "cancel") {
      if (record.cancelled || record.view.localCommitted || record.view.phase === "COMPLETED") return;
      if (record.settled && this.active.has(record)) throw failure("BUSY");
      if (record.settled) {
        if (!record.persistent || !record.staged || !this.options.engine.cancelStoredDownload) return;
        record.cancelled = true; record.view.phase = "CANCELLING"; record.view.canCancel = false;
        record.view.canRecover = false; record.view.commandCode = null; record.settled = false;
        this.track(this.cancelStored(record)); this.notify(); return;
      }
      record.cancelled = true; record.view.phase = "CANCELLING"; record.view.canCancel = false; this.notify();
      if (record.handle) this.track(record.handle.cancel().then(value => this.progress(value)).catch(error => {
        if (this.current(record)) { record.view.commandCode = safeCode(error); this.notify(); }
      }));
      else if (!this.active.has(record)) {
        const index = this.queue.indexOf(record); if (index >= 0) this.queue.splice(index, 1);
        if (record.recovery && record.persistent && this.options.engine.cancelStoredDownload) {
          this.track(this.cancelStored(record)); return;
        }
        record.settled = true; record.view.phase = "CANCELLED"; record.view.code = "TRANSFER_CANCELLED";
        // Receipt recovery has no authority to delete or cancel an already saved result.
        if (record.recovery) { record.view.phase = "RECOVERY_REQUIRED"; record.view.canRecover = true; }
        else record.view.canRetry = true;
        this.notify();
      }
      return;
    }
    if (!record.handle || !record.view.transferId) throw failure("TASK_NOT_STARTED");
    if (record.view.refreshing || record.view.phase === "CANCELLING") throw failure("BUSY");
    record.view.refreshing = true; record.view.canRefresh = false; record.view.commandCode = null; this.notify();
    this.track(record.handle.status().then(() => this.progress(record.handle!.snapshot())).catch(error => {
      if (this.current(record)) record.view.commandCode = safeCode(error);
    }).finally(() => {
      if (this.current(record)) { record.view.refreshing = false; record.view.canRefresh = !record.view.canRecover; this.notify(); }
    }));
  }
  private async cancelStored(record: Record): Promise<void> {
    try {
      if (!record.entry.binding) {
        if (!this.options.engine.listTasks) throw failure("RESUME_UNAVAILABLE");
        const task = (await this.options.engine.listTasks()).find(task => task.clientOperationId === record.entry.operationId);
        if (task) {
          if (task.direction !== "download" || (Object.keys(record.entry.file) as (keyof typeof record.entry.file)[])
            .some(key => record.entry.file[key] !== task.file[key])) throw failure("TASK_INDEX_CONFLICT");
          const binding = { profileId: record.entry.profileId, serverIdentity: record.entry.serverIdentity, userId: record.entry.userId,
            transferId: task.transferId, clientOperationId: record.entry.operationId, objectId: task.file.objectId,
            version: task.file.version, size: Number(task.size), sha256: task.file.sha256 };
          await this.options.index.bind(record.entry.operationId, binding, "INITIALIZING"); record.entry.binding = binding;
        }
      }
      if (record.entry.binding) {
        record.recovery = true; record.handle = this.options.engine.cancelStoredDownload!(record.entry.selection, record.entry.binding,
          { profileId: record.entry.profileId, serverIdentity: record.entry.serverIdentity, hashPool: this.options.hashPool });
        await record.handle.done.catch(() => undefined); this.applyProgress(record, record.handle.snapshot());
      } else { record.view.phase = "CANCELLED"; record.view.code = "TRANSFER_CANCELLED"; }
      await this.finalize(record);
    } catch (error) { record.view.phase = "RECOVERY_REQUIRED"; record.view.commandCode = safeCode(error); }
    finally {
      record.settled = true; record.cancelled = false;
      record.view.canRecover = record.staged && !record.view.cleanupPending && !recoveryBlocked(record.handle?.snapshot());
      record.view.canCancel = record.staged && !record.view.localCommitted && !record.view.cleanupPending;
      record.view.canRetry = !record.staged && !record.view.localCommitted && !record.view.cleanupPending && ["FAILED", "CANCELLED"].includes(record.view.phase);
      this.notify();
    }
  }
  async pause(operationId: string): Promise<DownloadTaskView> {
    const record = this.records.get(operationId), work = record ? this.active.get(record) : undefined;
    if (!record || !this.current(record) || !record.persistent || !record.handle || record.settled || record.cancelled) throw failure("BAD_STATE");
    const progress = await record.handle.pause(); this.applyProgress(record, progress); await work;
    record.view.canCancel = record.persistent && record.view.canRecover && !record.view.localCommitted && !record.view.cleanupPending; this.notify();
    return structuredClone(record.view);
  }
  private track(pending: Promise<unknown>): void {
    this.background.add(pending); void pending.finally(() => this.background.delete(pending)).catch(() => undefined);
  }
  private saveActive(record: Record): void {
    if (!record.handle || record.saving || record.settled || record.handle.snapshot().phase !== "TRANSFERRING") return;
    record.saving = record.handle.pause().then(value => { this.applyProgress(record, value); }, error => {
      if (safeCode(error) !== "BAD_STATE") record.view.commandCode = safeCode(error);
    });
  }
  async quiesce(): Promise<void> {
    this.draining = true;
    for (const record of this.queue.splice(0)) {
      record.cancelled = true; record.settled = true; record.view.canCancel = false;
      record.view.phase = record.recovery ? "RECOVERY_REQUIRED" : "CANCELLED";
      record.view.code = "TRANSFER_CANCELLED"; record.view.canRecover = record.recovery;
    }
    const running = [...this.active]; for (const [record] of running) this.saveActive(record);
    const outcomes = await Promise.allSettled(running.map(([, work]) => work));
    await Promise.allSettled([...running.map(([record]) => record.saving), ...this.background]);
    for (const outcome of outcomes) if (outcome.status === "rejected") throw outcome.reason;
    for (const [record] of running) {
      if (record.view.commandCode) throw failure(record.view.commandCode);
      if (!["PAUSED", "COMPLETED", "LOCAL_COMMITTED", "CANCELLED"].includes(record.view.phase)) throw failure(record.view.code ?? "SAVE_UNCONFIRMED");
    }
  }
  reset(preserve = false): void {
    this.generation++; this.ready = false; this.recoveryCode = null; this.draining = false;
    for (const record of this.records.values()) {
      if (!preserve) record.cancelled = true;
      if (!preserve && record.handle && !record.settled) this.track(record.handle.cancel().catch(() => undefined));
    }
    this.records.clear(); this.queue.length = 0; this.notify();
  }
  async close(preserve = false): Promise<void> {
    this.closing = true; this.reset(preserve); if (this.timer) clearTimeout(this.timer); this.timer = null;
    await Promise.all([...this.active.values()]); await Promise.allSettled([...this.background]);
  }
}
