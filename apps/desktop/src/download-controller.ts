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
  engine: Pick<TransferClient, "download" | "recoverDownloadReceipt">;
  index: DownloadIndexPort;
  hashPool: Pick<HashPool, "hash">;
  onChange(): void;
  cleanup?: typeof LocalDownload.cleanupTerminal;
  now?: () => number;
}
interface Record {
  entry: IndexedDownload; view: DownloadTaskView; scope: SelectionScope; generation: number;
  handle: DownloadHandle | null; cancelled: boolean; staged: boolean; recovery: boolean; settled: boolean;
  savedBeforeRecovery: boolean;
  samples: { at: number; bytes: number }[];
}
const terminal = (phase: DownloadTaskView["phase"]): boolean => ["COMPLETED", "LOCAL_COMMITTED", "CANCELLED", "FAILED", "RECOVERY_REQUIRED"].includes(phase);
const invalidLocalEvidence = new Set(["LOCAL_CHANGED", "LOCAL_UNSAFE", "LOCAL_HASH_MISMATCH", "LOCAL_SIZE_MISMATCH",
  "LOCAL_RECOVERY_REQUIRED", "LOCAL_NOT_COMMITTED", "LOCAL_BAD_INPUT", "LOCAL_NOT_FOUND", "LOCAL_IO", "LOCAL_CONFLICT", "LOCAL_EXPIRED",
  "HASH_FILE_CHANGED", "HASH_MISMATCH"]);
function failure(code: string): Error & { code: string } { return Object.assign(new Error(code), { code }); }

/** A bounded UI projection; the private index locates disk manifests but never proves publication. */
export class DesktopDownloadController {
  private readonly records = new Map<string, Record>();
  private readonly queue: Record[] = [];
  private readonly cleanup: typeof LocalDownload.cleanupTerminal;
  private readonly now: () => number;
  private readonly background = new Set<Promise<unknown>>();
  private active: Record | null = null;
  private work: Promise<void> | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private generation = 0;
  private ready = false;
  private closing = false;
  private recoveryCode: string | null = null;
  constructor(private readonly options: DownloadControllerOptions) {
    this.cleanup = options.cleanup ?? LocalDownload.cleanupTerminal;
    this.now = options.now ?? performance.now.bind(performance);
  }
  available(): boolean { return this.ready && !this.closing && !!this.options.identity(); }
  code(): string | null { return this.recoveryCode; }
  snapshot(): DownloadTaskView[] { return [...this.records.values()].reverse().map(record => ({ ...structuredClone(record.view), speedBytesPerSecond: this.speed(record) })); }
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
      staged: false, recovery: false, settled: false, savedBeforeRecovery: false, samples: [{ at: this.now(), bytes: 0 }], view: {
        operationId: entry.operationId, transferId: entry.binding?.transferId ?? null, direction: "download", name: entry.file.name,
        file: structuredClone(entry.file),
        localName: path.basename(entry.selection.destinationPath), phase: "QUEUED", sizeBytes: entry.file.size,
        durableBytes: "0", receivedBytes: "0", speedBytesPerSecond: 0, code: null, commandCode: null,
        canCancel: true, canRefresh: false, refreshing: false, localCommitted: false, receiptAcknowledged: false,
        canRecover: false, cleanupPending: false, canRetry: false,
      } };
  }
  async restore(): Promise<void> {
    const generation = this.generation, identity = this.options.identity(), scope = this.options.scope();
    if (!identity || !scope || this.closing) return;
    this.ready = false; this.recoveryCode = null; this.notify();
    try {
      // Old-session finalization must finish before reading locators for a new login.
      await this.work; await Promise.allSettled([...this.background]);
      if (generation !== this.generation || this.closing) return;
      const entries = await this.options.index.list(identity);
      if (generation !== this.generation || !sameSelectionScope(scope, this.options.scope())) return;
      for (const entry of entries) {
        const record = this.make(entry, scope); record.staged = true; record.settled = true;
        if (entry.binding && ["ACKNOWLEDGED", "CANCELLED"].includes(entry.state)) {
          try { await this.cleanup(entry.selection, entry.binding); await this.options.index.remove(entry.operationId); continue; }
          catch { record.view.cleanupPending = true; record.view.commandCode = "CLEANUP_REQUIRED"; }
          record.view.phase = entry.state === "ACKNOWLEDGED" ? "COMPLETED" : "CANCELLED";
          // This means a previously verified commit, not a new verification of the destination.
          record.view.localCommitted = entry.state === "ACKNOWLEDGED"; record.view.receiptAcknowledged = entry.state === "ACKNOWLEDGED";
          if (record.view.localCommitted) record.view.durableBytes = record.view.receivedBytes = entry.file.size;
        } else {
          record.view.phase = entry.binding ? "RECOVERY_REQUIRED" : "FAILED";
          record.view.code = entry.code ?? "RECOVERY_REQUIRED";
          record.view.canRecover = !!entry.binding; record.view.cleanupPending = !entry.binding || entry.state === "FAILED";
        }
        record.view.canCancel = false;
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
      const oldest = [...this.records.values()].find(record => record.settled && terminal(record.view.phase)
        && !record.view.canRecover && !record.view.cleanupPending);
      if (!oldest) throw failure("TASK_INDEX_FULL");
      this.records.delete(oldest.entry.operationId);
    }
    const record = this.make(entry, scope); this.records.set(entry.operationId, record); this.queue.push(record);
    this.notify(); this.pump();
  }
  private pump(): void {
    if (this.closing || this.active || !this.queue.length) return;
    const record = this.queue.shift()!;
    if (!this.current(record) || record.cancelled) { this.pump(); return; }
    this.active = record;
    this.work = this.run(record).finally(() => { if (this.active === record) { this.active = null; this.work = null; this.pump(); } });
  }
  private async run(record: Record): Promise<void> {
    try {
      record.view.phase = "PREPARING"; record.settled = false; this.notify();
      if (!record.recovery) { await this.options.index.stage(record.entry); record.staged = true; }
      if (!this.current(record) || record.cancelled) throw failure("TRANSFER_CANCELLED");
      const options = { hashPool: this.options.hashPool, profileId: record.entry.profileId, serverIdentity: record.entry.serverIdentity };
      record.handle = record.recovery
        ? this.options.engine.recoverDownloadReceipt(record.entry.selection, record.entry.binding!, options)
        : this.options.engine.download(record.entry.file, record.entry.selection, { ...options, clientOperationId: record.entry.operationId,
          onBinding: async binding => {
            await this.options.index.bind(record.entry.operationId, binding);
            record.entry.binding = structuredClone(binding); record.entry.state = "BOUND";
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
      record.view.canRecover = !!record.entry.binding && !record.view.receiptAcknowledged
        && (record.view.localCommitted || record.staged);
      record.view.canRefresh = !!record.handle && !!record.view.transferId && !record.view.canRecover;
      record.view.canRetry = !record.staged && !record.view.localCommitted && !record.view.cleanupPending
        && ["FAILED", "CANCELLED"].includes(record.view.phase);
      this.notify();
    }
  }
  private async finalize(record: Record): Promise<void> {
    if (!record.staged) return;
    const saved = record.view.localCommitted, acknowledged = record.view.receiptAcknowledged;
    record.entry.state = acknowledged ? "ACKNOWLEDGED" : saved ? "LOCAL_COMMITTED" : record.recovery ? "RECOVERY_REQUIRED"
      : record.view.phase === "CANCELLED" ? "CANCELLED" : "FAILED";
    record.entry.code = record.view.code;
    try {
      await this.options.index.finish(record.entry.operationId, record.entry.state, record.entry.code);
      if (saved && !acknowledged || record.recovery && !saved) return;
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
    this.applyProgress(record, progress); this.notify();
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
    const phase = record.recovery && ["FAILED", "CANCELLED"].includes(progress.phase)
      ? saved ? "LOCAL_COMMITTED" : "RECOVERY_REQUIRED" : progress.phase;
    const recoverable = record.settled && !!record.entry.binding && !progress.receiptAcknowledged && (saved || record.staged);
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
    const record = this.records.get(command.operationId);
    if (!record || !this.current(record)) throw failure("TASK_NOT_FOUND");
    if (command.action === "recover") {
      if (!record.settled || !record.view.canRecover || !record.entry.binding) throw failure("BAD_STATE");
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
      if (!record.settled || !record.view.cleanupPending || record.view.refreshing) throw failure("BAD_STATE");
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
      if (record.settled || record.cancelled) return;
      record.cancelled = true; record.view.phase = "CANCELLING"; record.view.canCancel = false; this.notify();
      if (record.handle) this.track(record.handle.cancel().then(value => this.progress(value)).catch(error => {
        if (this.current(record)) { record.view.commandCode = safeCode(error); this.notify(); }
      }));
      else if (this.active !== record) {
        const index = this.queue.indexOf(record); if (index >= 0) this.queue.splice(index, 1);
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
  private track(pending: Promise<unknown>): void {
    this.background.add(pending); void pending.finally(() => this.background.delete(pending)).catch(() => undefined);
  }
  reset(): void {
    this.generation++; this.ready = false; this.recoveryCode = null;
    for (const record of this.records.values()) {
      record.cancelled = true;
      if (record.handle && !record.settled) this.track(record.handle.cancel().catch(() => undefined));
    }
    this.records.clear(); this.queue.length = 0; this.notify();
  }
  async close(): Promise<void> {
    this.closing = true; this.reset(); if (this.timer) clearTimeout(this.timer); this.timer = null;
    await this.work; await Promise.allSettled([...this.background]);
  }
}
