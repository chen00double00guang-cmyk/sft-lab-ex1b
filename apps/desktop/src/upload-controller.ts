import path from "node:path";
import { SourceFile } from "../../../packages/storage/src/client-files.js";
import { HashPool } from "../../../packages/storage/src/hash-pool.js";
import type { TransferClient, UploadHandle, UploadProgress } from "../../../packages/client/src/transfers.js";
import { sameSelectionScope } from "./selection-grants.js";
import { safeCode, validDirectoryId, validTaskCommand, validUploadName, type AuthorizedUpload,
  type SelectionScope, type TaskCommand, type UploadTaskView } from "./shared.js";

interface UploadRecord {
  input: AuthorizedUpload; view: UploadTaskView; handle: UploadHandle | null; cancelled: boolean; generation: number;
  samples: { at: number; bytes: number }[];
}
export interface UploadControllerOptions {
  scope(): SelectionScope | null;
  createEngine(onProgress: (progress: UploadProgress) => void): Pick<TransferClient, "upload" | "close">;
  onChange(): void;
  openSource?: typeof SourceFile.open;
  hashPool?: Pick<HashPool, "hash" | "close">;
  now?: () => number;
}
const terminal = (phase: UploadTaskView["phase"]): boolean => ["COMPLETED", "CANCELLED", "FAILED"].includes(phase);
function failure(code: string): Error & { code: string } { return Object.assign(new Error(code), { code }); }

/** P0 desktop admission: one active upload, twenty waiting, one hundred bounded visible rows. */
export class DesktopUploadController {
  private readonly records = new Map<string, UploadRecord>();
  private readonly queue: UploadRecord[] = [];
  private readonly engine: Pick<TransferClient, "upload" | "close">;
  private readonly hashPool: Pick<HashPool, "hash" | "close">;
  private readonly openSource: typeof SourceFile.open;
  private readonly now: () => number;
  private active: UploadRecord | null = null;
  private work: Promise<void> | null = null;
  private generation = 0;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private closing = false;
  private closePromise: Promise<void> | null = null;

  constructor(private readonly options: UploadControllerOptions) {
    this.hashPool = options.hashPool ?? new HashPool(); this.openSource = options.openSource ?? SourceFile.open;
    this.now = options.now ?? performance.now.bind(performance);
    this.engine = options.createEngine(progress => this.progress(progress));
  }
  snapshot(): UploadTaskView[] { return [...this.records.values()].map(record => ({ ...record.view, speedBytesPerSecond: this.speed(record) })).reverse(); }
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
    if (this.closing) throw failure("UPLOAD_UNAVAILABLE");
    if (!input || !validDirectoryId(input.operationId) || !validDirectoryId(input.dirId) || !validUploadName(input.name)
      || typeof input.path !== "string" || input.path.length > 4096 || input.path.includes("\0") || !path.isAbsolute(input.path)
      || !input.identity || ![input.identity.dev, input.identity.ino].every(value => typeof value === "string" && /^[0-9]{1,40}$/.test(value))
      || !Number.isSafeInteger(input.size) || input.size < 0 || input.size > 2 * 1024 ** 3) throw failure("INVALID_UPLOAD");
    const scope = this.options.scope();
    if (!scope || !sameSelectionScope(input.scope, scope)) throw failure("SELECTION_SCOPE");
    if (this.records.has(input.operationId)) throw failure("TRANSFER_DUPLICATE");
    if (this.queue.length >= 20) throw failure("TRANSFER_QUEUE_FULL");
    while (this.records.size >= 100) {
      const oldest = [...this.records.values()].find(record => terminal(record.view.phase));
      if (!oldest) throw failure("TRANSFER_QUEUE_FULL");
      this.records.delete(oldest.input.operationId);
    }
    const record: UploadRecord = { input: structuredClone(input), handle: null, cancelled: false, generation: this.generation,
      samples: [{ at: this.now(), bytes: 0 }], view: {
        operationId: input.operationId, transferId: null, direction: "upload", name: input.name, dirId: input.dirId,
        phase: "QUEUED", sizeBytes: String(input.size), durableBytes: "0", sentBytes: "0", speedBytesPerSecond: 0,
        code: null, commandCode: null, canCancel: true, canRefresh: false, refreshing: false,
      } };
    this.records.set(input.operationId, record); this.queue.push(record); this.notify(); this.pump();
  }
  private pump(): void {
    if (this.closing || this.active || !this.queue.length) return;
    const record = this.queue.shift()!;
    if (!this.current(record) || record.cancelled) { this.pump(); return; }
    this.active = record;
    this.work = this.run(record).finally(() => {
      if (this.active === record) { this.active = null; this.work = null; this.pump(); }
    });
  }
  private async run(record: UploadRecord): Promise<void> {
    let source: SourceFile | undefined;
    try {
      record.view.phase = "OPENING"; this.notify();
      source = await this.openSource(record.input.path, record.input.identity);
      if (!this.current(record) || record.cancelled) throw failure("TRANSFER_CANCELLED");
      if (source.size !== record.input.size) throw failure("LOCAL_CHANGED");
      const handle = this.engine.upload(source, record.input.dirId, record.input.name,
        { hashPool: this.hashPool, clientOperationId: record.input.operationId });
      source = undefined; record.handle = handle;
      this.progress(handle.snapshot());
      await handle.done;
      this.progress(handle.snapshot());
    } catch (error) {
      if (this.current(record)) {
        const code = safeCode(error, "TRANSFER_FAILED");
        // TransferClient resolves a completed/cancel race from its authoritative final snapshot.
        if (record.handle) this.progress(record.handle.snapshot());
        if (!terminal(record.view.phase)) {
          record.view.phase = record.cancelled && !record.handle ? "CANCELLED" : "FAILED";
          record.view.code = record.view.phase === "CANCELLED" ? "TRANSFER_CANCELLED" : code;
          record.view.canCancel = false; record.view.speedBytesPerSecond = 0; record.input.path = ""; this.notify();
        }
      }
    } finally { await source?.close().catch(() => undefined); }
  }
  private progress(progress: UploadProgress): void {
    const record = this.records.get(progress.clientOperationId);
    if (!record || !this.current(record)) return;
    const now = this.now();
    if (progress.phase === "TRANSFERRING" && record.view.phase !== "TRANSFERRING") record.samples = [{ at: now, bytes: progress.sentBytes }];
    const last = record.samples.at(-1)!;
    if (now - last.at < 200 && record.samples.length > 1) record.samples[record.samples.length - 1] = { at: now, bytes: progress.sentBytes };
    else record.samples.push({ at: now, bytes: progress.sentBytes });
    while (record.samples.length > 27 || (record.samples.length > 2 && record.samples[1]!.at <= now - 5000)) record.samples.shift();
    record.view = { ...record.view, transferId: progress.transferId, phase: progress.phase,
      sizeBytes: String(progress.size), sentBytes: String(progress.sentBytes), durableBytes: String(progress.durableOffset),
      speedBytesPerSecond: 0, code: progress.code,
      canCancel: !terminal(progress.phase) && progress.phase !== "CANCELLING" && !record.cancelled,
      canRefresh: !!progress.transferId && progress.phase !== "CANCELLING" && !record.view.refreshing,
    };
    record.view.speedBytesPerSecond = this.speed(record);
    if (terminal(progress.phase)) {
      record.view.speedBytesPerSecond = 0;
      // Paths are capabilities, not history. Drop them when no further reads can be scheduled.
      record.input.path = "";
    }
    this.notify();
  }
  command(command: TaskCommand): void {
    if (!validTaskCommand(command)) throw failure("INVALID_INPUT");
    const record = this.records.get(command.operationId);
    if (!record || !this.current(record)) throw failure("TASK_NOT_FOUND");
    if (command.action === "cancel") {
      if (terminal(record.view.phase) || record.cancelled) return;
      record.cancelled = true; record.view.phase = "CANCELLING"; record.view.canCancel = false;
      record.view.canRefresh = false; record.view.commandCode = null; this.notify();
      if (record.handle) {
        void record.handle.cancel().then(value => this.progress(value)).catch(error => {
          if (this.current(record)) { record.view.commandCode = safeCode(error); this.notify(); }
        });
      } else if (this.active !== record) {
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
  reset(): void {
    this.generation += 1;
    for (const record of this.records.values()) {
      record.cancelled = true;
      if (record.handle && !terminal(record.view.phase)) void record.handle.cancel().catch(() => undefined);
      if (record !== this.active) record.input.path = "";
    }
    this.queue.length = 0; this.records.clear(); this.notify();
  }
  close(): Promise<void> {
    if (this.closePromise) return this.closePromise;
    this.closing = true; this.reset(); if (this.timer) clearTimeout(this.timer); this.timer = null;
    this.closePromise = (async () => {
      try { await this.engine.close(); }
      finally { try { await this.work; } finally { await this.hashPool.close(); } }
    })();
    return this.closePromise;
  }
}
