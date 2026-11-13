import { randomUUID } from "node:crypto";
import { constants, type BigIntStats } from "node:fs";
import fs, { type FileHandle } from "node:fs/promises";
import path from "node:path";
import { EMPTY_SHA256, FrameFlag, MessageType, createSuccessMetadata, encodeStrictJson, validateG2Response,
  type TaskState, type TransferFile, type UploadTaskSnapshot } from "../../../packages/protocol/src/index.js";
import type { DownloadBinding, DownloadSelection } from "../../../packages/storage/src/client-files.js";
import type { FileIdentity } from "../../../packages/storage/src/server-files.js";
import { validDirectoryId, validUploadName } from "./shared.js";

export interface DownloadIdentity { profileId: string; serverIdentity: string; userId: string }
export type IndexedDownloadState = "STAGED" | "INITIALIZING" | "BOUND" | "PAUSED" | "INTERRUPTED" | "LOCAL_COMMITTED" | "ACKNOWLEDGED" | "FAILED" | "CANCELLED" | "RECOVERY_REQUIRED";
export interface IndexedDownload extends DownloadIdentity {
  operationId: string; selection: DownloadSelection; file: TransferFile; binding: DownloadBinding | null;
  state: IndexedDownloadState; code: string | null; createdAtMs: number; updatedAtMs: number;
}
export interface DownloadIndexPort {
  list(identity: DownloadIdentity): Promise<IndexedDownload[]>;
  stage(entry: IndexedDownload): Promise<void>;
  bind(operationId: string, binding: DownloadBinding, state?: "BOUND" | "INITIALIZING"): Promise<void>;
  finish(operationId: string, state: IndexedDownloadState, code: string | null): Promise<void>;
  remove(operationId: string): Promise<void>;
  close(): Promise<void>;
}
export type TaskIndexIdentity = DownloadIdentity;
export type IndexedUploadState = "STAGED" | "BOUND" | "RECOVERY_REQUIRED" | "PAUSED" | "INTERRUPTED"
  | "COMPLETED" | "FAILED" | "CANCELLED" | "EXPIRED";
export interface IndexedUploadTask {
  transferId: string; taskRevision: string; leaseEpoch: string; state: Exclude<TaskState, "AWAITING_RECEIPT">;
  durableOffset: string; durablePrefixSha256: string; createdAtMs: number; updatedAtMs: number;
  expiresAtMs: number; errorCode: string | null;
}
export interface IndexedUpload extends TaskIndexIdentity {
  operationId: string; request: { dirId: string; name: string; size: string; sha256: string };
  /** Display/matching hints only. Reopening always requires a new native selection grant. */
  sourceHint: { name: string; identity: FileIdentity } | null;
  serverTask: IndexedUploadTask | null; state: IndexedUploadState; code: string | null;
  createdAtMs: number; updatedAtMs: number;
}
export interface UploadIndexPort {
  listUploads(identity: TaskIndexIdentity): Promise<IndexedUpload[]>;
  stageUpload(entry: IndexedUpload): Promise<void>;
  bindUpload(operationId: string, task: UploadTaskSnapshot): Promise<void>;
  observeUpload(operationId: string, task: UploadTaskSnapshot): Promise<void>;
  finishUpload(operationId: string, state: IndexedUploadState, code: string | null): Promise<void>;
  removeUpload(operationId: string): Promise<void>;
  close(): Promise<void>;
}
export type TaskIndexPort = DownloadIndexPort & UploadIndexPort;
type StoredDownload = IndexedDownload & { direction: "download" };
type StoredUpload = IndexedUpload & { direction: "upload" };
type IndexedTask = StoredDownload | StoredUpload;
const maxBytes = 8 * 1024 * 1024;
const digest = (value: unknown): value is string => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const uuid = (value: unknown): value is string => validDirectoryId(value) && value === value.toLowerCase();
const integer = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const uint64 = (value: unknown, positive = false): value is string => typeof value === "string" && /^(0|[1-9][0-9]{0,19})$/.test(value)
  && BigInt(value) <= 0xffffffffffffffffn && (!positive || value !== "0");
const size = (value: unknown): value is string => uint64(value) && BigInt(value) <= 2147483648n;
const code = (value: unknown): value is string | null => value === null || typeof value === "string" && /^[A-Z][A-Z0-9_]{0,63}$/.test(value);
const terminal = (state: string): boolean => ["COMPLETED", "FAILED", "CANCELLED", "EXPIRED"].includes(state);
const sameInode = (left: BigIntStats, right: BigIntStats): boolean => left.dev === right.dev && left.ino === right.ino;
function fail(code = "TASK_INDEX_UNSAFE"): never { throw Object.assign(new Error(code), { code }); }
function object(value: unknown, keys: string[]): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value) && Object.keys(value).sort().join() === keys.sort().join();
}
export function sameDownloadIdentity(left: DownloadIdentity, right: DownloadIdentity): boolean {
  return left.profileId === right.profileId && left.serverIdentity === right.serverIdentity && left.userId === right.userId;
}
export function validIndexedDownload(value: unknown): value is IndexedDownload {
  if (!object(value, ["operationId", "profileId", "serverIdentity", "userId", "selection", "file", "binding", "state", "code", "createdAtMs", "updatedAtMs"])) return false;
  const entry = value as unknown as IndexedDownload, file = entry.file, selected = entry.selection;
  if (![entry.operationId, entry.profileId, entry.userId].every(uuid) || !digest(entry.serverIdentity)
    || !integer(entry.createdAtMs) || !integer(entry.updatedAtMs) || entry.updatedAtMs < entry.createdAtMs
    || !["STAGED", "INITIALIZING", "BOUND", "PAUSED", "INTERRUPTED", "LOCAL_COMMITTED", "ACKNOWLEDGED", "FAILED", "CANCELLED", "RECOVERY_REQUIRED"].includes(entry.state)
    || entry.code !== null && !(typeof entry.code === "string" && /^[A-Z][A-Z0-9_]{0,63}$/.test(entry.code))) return false;
  if (!object(selected, ["destinationPath", "parentIdentity"]) || typeof selected.destinationPath !== "string"
    || selected.destinationPath.length > 4096 || selected.destinationPath.includes("\0") || !path.isAbsolute(selected.destinationPath)
    || path.resolve(selected.destinationPath) !== selected.destinationPath || !validUploadName(path.basename(selected.destinationPath).normalize("NFC"))
    || Buffer.byteLength(path.basename(selected.destinationPath)) > 255
    || !object(selected.parentIdentity, ["dev", "ino"])
    || ![selected.parentIdentity.dev, selected.parentIdentity.ino].every(part => typeof part === "string" && /^[0-9]{1,30}$/.test(part))) return false;
  if (!object(file, ["fileId", "dirId", "objectId", "version", "name", "size", "sha256", "committedAtMs"])
    || ![file.fileId, file.dirId, file.objectId].every(uuid) || !validUploadName(file.name) || !digest(file.sha256)
    || typeof file.size !== "string" || !/^(0|[1-9][0-9]{0,9})$/.test(file.size) || BigInt(file.size) > 2147483648n
    || typeof file.version !== "string" || !/^[1-9][0-9]{0,19}$/.test(file.version) || BigInt(file.version) > 0xffffffffffffffffn
    || !integer(file.committedAtMs)) return false;
  if (entry.binding === null) return ["STAGED", "FAILED", "CANCELLED"].includes(entry.state);
  const binding = entry.binding;
  return object(binding, ["profileId", "serverIdentity", "userId", "transferId", "clientOperationId", "objectId", "version", "size", "sha256"])
    && sameDownloadIdentity(binding, entry) && uuid(binding.transferId) && binding.clientOperationId === entry.operationId
    && binding.objectId === file.objectId && binding.version === file.version && binding.size === Number(file.size) && binding.sha256 === file.sha256;
}

const uploadTaskKeys = ["transferId", "taskRevision", "leaseEpoch", "state", "durableOffset", "durablePrefixSha256",
  "createdAtMs", "updatedAtMs", "expiresAtMs", "errorCode"] as const;
function validUploadTask(value: unknown, request: IndexedUpload["request"]): value is IndexedUploadTask {
  if (!object(value, [...uploadTaskKeys])) return false;
  const task = value as unknown as IndexedUploadTask;
  if (!uuid(task.transferId) || !uint64(task.taskRevision, true) || !uint64(task.leaseEpoch)
    || !["PREPARING", "READY", "TRANSFERRING", "VERIFYING", "COMMITTING", "PAUSING", "PAUSED", "INTERRUPTED",
      "COMPLETED", "FAILED", "CANCELLED", "EXPIRED"].includes(task.state)
    || !size(task.durableOffset) || BigInt(task.durableOffset) > BigInt(request.size) || !digest(task.durablePrefixSha256)
    || task.durableOffset === "0" && task.durablePrefixSha256 !== EMPTY_SHA256
    || !integer(task.createdAtMs) || !integer(task.updatedAtMs) || !integer(task.expiresAtMs)
    || task.updatedAtMs < task.createdAtMs || task.expiresAtMs < task.createdAtMs || !code(task.errorCode)) return false;
  return task.state !== "COMPLETED" || task.durableOffset === request.size && task.durablePrefixSha256 === request.sha256 && task.errorCode === null;
}
export function validIndexedUpload(value: unknown): value is IndexedUpload {
  if (!object(value, ["operationId", "profileId", "serverIdentity", "userId", "request", "sourceHint", "serverTask", "state", "code", "createdAtMs", "updatedAtMs"])) return false;
  const entry = value as unknown as IndexedUpload, request = entry.request;
  if (![entry.operationId, entry.profileId, entry.userId].every(uuid) || !digest(entry.serverIdentity)
    || !integer(entry.createdAtMs) || !integer(entry.updatedAtMs) || entry.updatedAtMs < entry.createdAtMs || !code(entry.code)
    || !["STAGED", "BOUND", "RECOVERY_REQUIRED", "PAUSED", "INTERRUPTED", "COMPLETED", "FAILED", "CANCELLED", "EXPIRED"].includes(entry.state)
    || !object(request, ["dirId", "name", "size", "sha256"]) || !uuid(request.dirId) || !validUploadName(request.name)
    || !size(request.size) || !digest(request.sha256) || request.size === "0" && request.sha256 !== EMPTY_SHA256) return false;
  if (entry.sourceHint !== null) {
    const hint = entry.sourceHint;
    if (!object(hint, ["name", "identity"]) || typeof hint.name !== "string" || !validUploadName(hint.name.normalize("NFC"))
      || Buffer.byteLength(hint.name) > 255 || !object(hint.identity, ["dev", "ino", "size", "mtimeNs", "ctimeNs"])
      || ![hint.identity.dev, hint.identity.ino].every(part => typeof part === "string" && /^(0|[1-9][0-9]{0,39})$/.test(part))
      || !integer(hint.identity.size) || hint.identity.size !== Number(request.size)
      || ![hint.identity.mtimeNs, hint.identity.ctimeNs].every(part => typeof part === "string" && /^(0|-?[1-9][0-9]{0,39})$/.test(part))) return false;
  }
  if (entry.serverTask === null) return ["STAGED", "RECOVERY_REQUIRED", "FAILED", "CANCELLED"].includes(entry.state);
  if (!validUploadTask(entry.serverTask, request) || entry.state === "STAGED") return false;
  if (terminal(entry.serverTask.state) || terminal(entry.state)) return entry.state === entry.serverTask.state && entry.code === entry.serverTask.errorCode;
  if (["PAUSED", "INTERRUPTED"].includes(entry.state)) return entry.state === entry.serverTask.state;
  return entry.state === "RECOVERY_REQUIRED" || entry.state === "BOUND" && !["PAUSED", "INTERRUPTED"].includes(entry.serverTask.state);
}
function plainDownload(entry: StoredDownload): IndexedDownload { const { direction: _direction, ...plain } = entry; return plain; }
function plainUpload(entry: StoredUpload): IndexedUpload { const { direction: _direction, ...plain } = entry; return plain; }
function validStored(value: unknown): value is IndexedTask {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const entry = value as IndexedTask;
  if (entry.direction === "download") return validIndexedDownload(plainDownload(entry));
  if (entry.direction === "upload") return validIndexedUpload(plainUpload(entry));
  return false;
}
function uploadState(task: IndexedUploadTask): IndexedUploadState {
  return terminal(task.state) || task.state === "PAUSED" || task.state === "INTERRUPTED" ? task.state as IndexedUploadState : "BOUND";
}
/** Reuse the wire schema, then retain only reconciliation data; no lease is granted by this index. */
function uploadProjection(value: UploadTaskSnapshot, entry: IndexedUpload): IndexedUploadTask {
  try {
    if (!value || !uuid(value.transferId)) fail("TASK_INDEX_CONFLICT");
    const metadata = { ...createSuccessMetadata(), task: value }, metadataLength = encodeStrictJson(metadata).byteLength;
    const response = validateG2Response({ header: { type: MessageType.TASK_STATUS, flags: FrameFlag.RESPONSE, requestId: 1n,
      transferId: Buffer.from(value.transferId.replaceAll("-", ""), "hex"), offset: 0n, metadataLength, payloadLength: 0 }, metadata, payload: new Uint8Array() }, "server");
    if (response.type !== MessageType.TASK_STATUS || response.metadata.task.direction !== "upload") fail("TASK_INDEX_CONFLICT");
    const task = response.metadata.task;
    if (task.clientOperationId !== entry.operationId || task.dirId !== entry.request.dirId || task.name !== entry.request.name
      || task.size !== entry.request.size || task.sha256 !== entry.request.sha256 || task.expiresAtMs === null) fail("TASK_INDEX_CONFLICT");
    const result: IndexedUploadTask = { transferId: task.transferId, taskRevision: task.taskRevision, leaseEpoch: task.leaseEpoch,
      state: task.state as IndexedUploadTask["state"], durableOffset: task.durableOffset, durablePrefixSha256: task.durablePrefixSha256,
      createdAtMs: task.createdAtMs, updatedAtMs: task.updatedAtMs, expiresAtMs: task.expiresAtMs, errorCode: task.error?.code ?? null };
    if (!validUploadTask(result, entry.request)) fail("TASK_INDEX_CONFLICT");
    return result;
  } catch { fail("TASK_INDEX_CONFLICT"); }
}

/** Utility-only, private, bounded locator index. Disk manifests and server state remain authoritative. */
export class DownloadTaskIndex implements TaskIndexPort {
  private entries = new Map<string, IndexedTask>();
  private fileIdentity: BigIntStats | null = null;
  private tail: Promise<unknown> = Promise.resolve();
  private closing = false;
  private faulted = false;
  private closePromise: Promise<void> | null = null;
  private constructor(private readonly root: string, private readonly directory: FileHandle, private readonly identity: BigIntStats) {}
  static async open(root: string): Promise<DownloadTaskIndex> {
    if (!path.isAbsolute(root) || path.resolve(root) !== root || root.includes("\0")) fail();
    let directory: FileHandle | undefined;
    try {
      await fs.mkdir(root, { mode: 0o700 }).catch(error => { if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error; });
      directory = await fs.open(root, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
      const stat = await directory.stat({ bigint: true });
      const index = new DownloadTaskIndex(root, directory, stat); await index.checkDirectory(); await index.load(); return index;
    } catch (error) { await directory?.close().catch(() => undefined); throw error; }
  }
  private async checkDirectory(): Promise<void> {
    const [opened, named] = await Promise.all([this.directory.stat({ bigint: true }), fs.lstat(this.root, { bigint: true })]);
    if ([opened, named].some(stat => !stat.isDirectory() || stat.uid !== BigInt(process.geteuid!()) || (stat.mode & 0o7777n) !== 0o700n
      || !sameInode(stat, this.identity)) || await fs.realpath(this.root) !== this.root) fail();
  }
  private checkFile(stat: BigIntStats): void {
    if (!stat.isFile() || stat.nlink !== 1n || stat.uid !== BigInt(process.geteuid!()) || (stat.mode & 0o7777n) !== 0o600n
      || stat.size < 0n || stat.size > BigInt(maxBytes)) fail();
  }
  private async load(): Promise<void> {
    const filename = path.join(this.root, "tasks-index.json");
    let file: FileHandle;
    try { file = await fs.open(filename, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
    catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return; throw error; }
    try {
      const before = await file.stat({ bigint: true }); this.checkFile(before);
      const bytes = Buffer.alloc(Number(before.size)); let offset = 0;
      while (offset < bytes.length) { const read = await file.read(bytes, offset, bytes.length - offset, offset); if (!read.bytesRead) fail(); offset += read.bytesRead; }
      const after = await file.stat({ bigint: true }), named = await fs.lstat(filename, { bigint: true });
      this.checkFile(after); this.checkFile(named);
      if (!sameInode(before, after) || !sameInode(before, named) || before.size !== after.size || before.mtimeNs !== after.mtimeNs || before.ctimeNs !== after.ctimeNs) fail();
      // The private index accepts only this writer's compact JSON form. The
      // round trip also rejects duplicate keys, noncanonical numbers and escapes.
      const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      const parsed: unknown = JSON.parse(text);
      if (JSON.stringify(parsed) !== text) fail();
      if (!object(parsed, ["schemaVersion", "entries"]) || ![1, 2].includes(parsed.schemaVersion as number) || !Array.isArray(parsed.entries) || parsed.entries.length > 1000) fail();
      for (const value of parsed.entries) {
        // v1 remains unchanged on disk until the next successful mutation.
        if (parsed.schemaVersion === 1 && !validIndexedDownload(value)) fail();
        const entry: unknown = parsed.schemaVersion === 1 ? { ...value, direction: "download" } : value;
        if (!validStored(entry) || this.entries.has(entry.operationId)) fail();
        this.entries.set(entry.operationId, structuredClone(entry));
      }
      this.checkLimits(this.entries); this.fileIdentity = after;
    } finally { await file.close(); }
  }
  private checkLimits(entries: Map<string, IndexedTask>): void {
    if (entries.size > 1000) fail("TASK_INDEX_FULL");
    const counts = new Map<string, number>();
    for (const entry of entries.values()) {
      const key = `${entry.profileId}:${entry.serverIdentity}:${entry.userId}`, count = (counts.get(key) ?? 0) + 1;
      if (count > 100) fail("TASK_INDEX_FULL"); counts.set(key, count);
    }
  }
  private run<T>(action: () => Promise<T>): Promise<T> {
    if (this.closing || this.faulted) return Promise.reject(Object.assign(new Error("TASK_INDEX_UNAVAILABLE"), { code: "TASK_INDEX_UNAVAILABLE" }));
    const result = this.tail.then(() => {
      // A preceding queued write may have renamed successfully but failed fsync.
      // Never let already queued work overwrite that uncertain durable outcome.
      if (this.faulted) fail("TASK_INDEX_UNAVAILABLE");
      return action();
    });
    this.tail = result.catch(() => undefined); return result;
  }
  async list(identity: DownloadIdentity): Promise<IndexedDownload[]> {
    const selectedIdentity = structuredClone(identity);
    return this.run(async () => { await this.checkDirectory(); return [...this.entries.values()]
      .filter((entry): entry is StoredDownload => entry.direction === "download" && sameDownloadIdentity(entry, selectedIdentity))
      .map(entry => structuredClone(plainDownload(entry))); });
  }
  async listUploads(identity: TaskIndexIdentity): Promise<IndexedUpload[]> {
    const selectedIdentity = structuredClone(identity);
    return this.run(async () => { await this.checkDirectory(); return [...this.entries.values()]
      .filter((entry): entry is StoredUpload => entry.direction === "upload" && sameDownloadIdentity(entry, selectedIdentity))
      .map(entry => structuredClone(plainUpload(entry))); });
  }
  private async persist(entries: Map<string, IndexedTask>): Promise<void> {
    this.checkLimits(entries); await this.checkDirectory();
    for (const entry of entries.values()) if (!validStored(entry)) fail();
    const bytes = Buffer.from(JSON.stringify({ schemaVersion: 2, entries: [...entries.values()] }));
    if (bytes.length > maxBytes) fail("TASK_INDEX_FULL");
    const filename = path.join(this.root, "tasks-index.json"), temporary = path.join(this.root, `.tasks-index-${randomUUID()}.tmp`);
    const file = await fs.open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    let renamed = false;
    try {
      await file.writeFile(bytes); await file.sync(); await this.checkDirectory();
      let current: BigIntStats | null = null;
      try { current = await fs.lstat(filename, { bigint: true }); } catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
      if (current) this.checkFile(current);
      if (this.fileIdentity ? !current || !sameInode(current, this.fileIdentity) || current.ctimeNs !== this.fileIdentity.ctimeNs : current !== null) fail();
      await fs.rename(temporary, filename); renamed = true; await this.directory.sync();
      this.fileIdentity = await file.stat({ bigint: true }); this.entries = entries;
    } catch (error) { if (renamed) this.faulted = true; throw error; }
    finally { bytes.fill(0); await file.close(); if (!renamed) await fs.unlink(temporary).catch(() => undefined); }
  }
  async stage(entry: IndexedDownload): Promise<void> {
    if (!validIndexedDownload(entry) || entry.state !== "STAGED" || entry.binding !== null) fail("TASK_INDEX_CONFLICT");
    const staged = structuredClone(entry);
    return this.run(async () => {
      if (this.entries.has(staged.operationId)) fail("TASK_INDEX_CONFLICT");
      const next = new Map(this.entries); next.set(staged.operationId, { ...staged, direction: "download" }); await this.persist(next);
    });
  }
  async bind(operationId: string, binding: DownloadBinding, state: "BOUND" | "INITIALIZING" = "BOUND"): Promise<void> {
    const selectedBinding = structuredClone(binding);
    return this.run(async () => {
      const existing = this.entries.get(operationId); if (!existing || existing.direction !== "download" || existing.binding !== null) fail("TASK_INDEX_CONFLICT");
      if (!["BOUND", "INITIALIZING"].includes(state)) fail("TASK_INDEX_CONFLICT");
      const entry = { ...existing, binding: selectedBinding, state, updatedAtMs: Math.max(Date.now(), existing.updatedAtMs) };
      if (!validStored(entry)) fail("TASK_INDEX_CONFLICT");
      const next = new Map(this.entries); next.set(operationId, entry); await this.persist(next);
    });
  }
  finish(operationId: string, state: IndexedDownloadState, code: string | null): Promise<void> {
    return this.run(async () => {
      const existing = this.entries.get(operationId); if (!existing || existing.direction !== "download") fail("TASK_INDEX_CONFLICT");
      const next = new Map(this.entries); next.set(operationId, { ...existing, state, code, updatedAtMs: Math.max(Date.now(), existing.updatedAtMs) }); await this.persist(next);
    });
  }
  remove(operationId: string): Promise<void> {
    return this.removeDirection(operationId, "download");
  }
  private removeDirection(operationId: string, direction: IndexedTask["direction"]): Promise<void> {
    return this.run(async () => {
      const existing = this.entries.get(operationId); if (!existing) return;
      if (existing.direction !== direction) fail("TASK_INDEX_CONFLICT");
      const next = new Map(this.entries); next.delete(operationId); await this.persist(next);
    });
  }
  async stageUpload(entry: IndexedUpload): Promise<void> {
    if (!validIndexedUpload(entry) || entry.state !== "STAGED" || entry.serverTask !== null) fail("TASK_INDEX_CONFLICT");
    const staged = structuredClone(entry);
    return this.run(async () => {
      if (this.entries.has(staged.operationId)) fail("TASK_INDEX_CONFLICT");
      const next = new Map(this.entries); next.set(staged.operationId, { ...staged, direction: "upload" }); await this.persist(next);
    });
  }
  bindUpload(operationId: string, task: UploadTaskSnapshot): Promise<void> { return this.observe(operationId, task, true); }
  observeUpload(operationId: string, task: UploadTaskSnapshot): Promise<void> { return this.observe(operationId, task, false); }
  private async observe(operationId: string, task: UploadTaskSnapshot, binding: boolean): Promise<void> {
    let snapshot: UploadTaskSnapshot;
    try { snapshot = structuredClone(task); } catch { fail("TASK_INDEX_CONFLICT"); }
    return this.run(async () => {
      const existing = this.entries.get(operationId);
      if (!existing || existing.direction !== "upload" || (!binding && existing.serverTask === null)) fail("TASK_INDEX_CONFLICT");
      const incoming = uploadProjection(snapshot, existing), previous = existing.serverTask;
      if (previous) {
        if (incoming.transferId !== previous.transferId || incoming.createdAtMs !== previous.createdAtMs) fail("TASK_INDEX_CONFLICT");
        if (BigInt(incoming.taskRevision) < BigInt(previous.taskRevision)) return;
        if (incoming.taskRevision === previous.taskRevision) {
          if (!uploadTaskKeys.every(key => incoming[key] === previous[key])) fail("TASK_INDEX_CONFLICT");
          return;
        }
        if (terminal(previous.state) || BigInt(incoming.leaseEpoch) < BigInt(previous.leaseEpoch)
          || incoming.updatedAtMs < previous.updatedAtMs) fail("TASK_INDEX_CONFLICT");
        if (incoming.leaseEpoch === previous.leaseEpoch && (BigInt(incoming.durableOffset) < BigInt(previous.durableOffset)
          || incoming.durableOffset === previous.durableOffset && incoming.durablePrefixSha256 !== previous.durablePrefixSha256)) fail("TASK_INDEX_CONFLICT");
      } else if (terminal(existing.state)) fail("TASK_INDEX_CONFLICT");
      const entry: StoredUpload = { ...existing, serverTask: incoming, state: uploadState(incoming), code: incoming.errorCode,
        updatedAtMs: Math.max(Date.now(), existing.updatedAtMs) };
      if (!validStored(entry)) fail("TASK_INDEX_CONFLICT");
      const next = new Map(this.entries); next.set(operationId, entry); await this.persist(next);
    });
  }
  finishUpload(operationId: string, state: IndexedUploadState, resultCode: string | null): Promise<void> {
    return this.run(async () => {
      const existing = this.entries.get(operationId); if (!existing || existing.direction !== "upload") fail("TASK_INDEX_CONFLICT");
      if (state === "STAGED" && existing.state !== "STAGED") fail("TASK_INDEX_CONFLICT");
      if (terminal(existing.state) && (state !== existing.state || resultCode !== existing.code)) fail("TASK_INDEX_CONFLICT");
      const entry: StoredUpload = { ...existing, state, code: resultCode, updatedAtMs: Math.max(Date.now(), existing.updatedAtMs) };
      if (!validStored(entry)) fail("TASK_INDEX_CONFLICT");
      if (state === existing.state && resultCode === existing.code) return;
      const next = new Map(this.entries); next.set(operationId, entry); await this.persist(next);
    });
  }
  removeUpload(operationId: string): Promise<void> {
    return this.removeDirection(operationId, "upload");
  }
  close(): Promise<void> {
    if (this.closePromise) return this.closePromise;
    this.closing = true; this.closePromise = this.tail.then(() => this.directory.close()); return this.closePromise;
  }
}

/** Both names construct the same single-writer class; open it once per utility process. */
export { DownloadTaskIndex as TaskIndex };
