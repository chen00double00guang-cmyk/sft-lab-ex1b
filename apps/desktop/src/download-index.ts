import { randomUUID } from "node:crypto";
import { constants, type BigIntStats } from "node:fs";
import fs, { type FileHandle } from "node:fs/promises";
import path from "node:path";
import type { TransferFile } from "../../../packages/protocol/src/index.js";
import type { DownloadBinding, DownloadSelection } from "../../../packages/storage/src/client-files.js";
import { validDirectoryId, validUploadName } from "./shared.js";

export interface DownloadIdentity { profileId: string; serverIdentity: string; userId: string }
export type IndexedDownloadState = "STAGED" | "BOUND" | "LOCAL_COMMITTED" | "ACKNOWLEDGED" | "FAILED" | "CANCELLED" | "RECOVERY_REQUIRED";
export interface IndexedDownload extends DownloadIdentity {
  operationId: string; selection: DownloadSelection; file: TransferFile; binding: DownloadBinding | null;
  state: IndexedDownloadState; code: string | null; createdAtMs: number; updatedAtMs: number;
}
export interface DownloadIndexPort {
  list(identity: DownloadIdentity): Promise<IndexedDownload[]>;
  stage(entry: IndexedDownload): Promise<void>;
  bind(operationId: string, binding: DownloadBinding): Promise<void>;
  finish(operationId: string, state: IndexedDownloadState, code: string | null): Promise<void>;
  remove(operationId: string): Promise<void>;
  close(): Promise<void>;
}
const maxBytes = 8 * 1024 * 1024;
const digest = (value: unknown): value is string => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const uuid = (value: unknown): value is string => validDirectoryId(value) && value === value.toLowerCase();
const integer = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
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
    || !["STAGED", "BOUND", "LOCAL_COMMITTED", "ACKNOWLEDGED", "FAILED", "CANCELLED", "RECOVERY_REQUIRED"].includes(entry.state)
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

/** Utility-only, private, bounded locator index. Disk manifests and server state remain authoritative. */
export class DownloadTaskIndex implements DownloadIndexPort {
  private entries = new Map<string, IndexedDownload>();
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
      if (!object(parsed, ["schemaVersion", "entries"]) || parsed.schemaVersion !== 1 || !Array.isArray(parsed.entries) || parsed.entries.length > 1000) fail();
      for (const entry of parsed.entries) {
        if (!validIndexedDownload(entry) || this.entries.has(entry.operationId)) fail();
        this.entries.set(entry.operationId, structuredClone(entry));
      }
      this.checkLimits(this.entries); this.fileIdentity = after;
    } finally { await file.close(); }
  }
  private checkLimits(entries: Map<string, IndexedDownload>): void {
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
  list(identity: DownloadIdentity): Promise<IndexedDownload[]> {
    return this.run(async () => { await this.checkDirectory(); return [...this.entries.values()].filter(entry => sameDownloadIdentity(entry, identity)).map(entry => structuredClone(entry)); });
  }
  private async persist(entries: Map<string, IndexedDownload>): Promise<void> {
    this.checkLimits(entries); await this.checkDirectory();
    for (const entry of entries.values()) if (!validIndexedDownload(entry)) fail();
    const bytes = Buffer.from(JSON.stringify({ schemaVersion: 1, entries: [...entries.values()] }));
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
  stage(entry: IndexedDownload): Promise<void> {
    return this.run(async () => {
      if (!validIndexedDownload(entry) || entry.state !== "STAGED" || entry.binding !== null || this.entries.has(entry.operationId)) fail("TASK_INDEX_CONFLICT");
      const next = new Map(this.entries); next.set(entry.operationId, structuredClone(entry)); await this.persist(next);
    });
  }
  bind(operationId: string, binding: DownloadBinding): Promise<void> {
    return this.run(async () => {
      const existing = this.entries.get(operationId); if (!existing || existing.binding !== null) fail("TASK_INDEX_CONFLICT");
      const entry = { ...existing, binding: structuredClone(binding), state: "BOUND" as const, updatedAtMs: Math.max(Date.now(), existing.updatedAtMs) };
      if (!validIndexedDownload(entry)) fail("TASK_INDEX_CONFLICT");
      const next = new Map(this.entries); next.set(operationId, entry); await this.persist(next);
    });
  }
  finish(operationId: string, state: IndexedDownloadState, code: string | null): Promise<void> {
    return this.run(async () => {
      const existing = this.entries.get(operationId); if (!existing) fail("TASK_INDEX_CONFLICT");
      const next = new Map(this.entries); next.set(operationId, { ...existing, state, code, updatedAtMs: Math.max(Date.now(), existing.updatedAtMs) }); await this.persist(next);
    });
  }
  remove(operationId: string): Promise<void> {
    return this.run(async () => { if (!this.entries.has(operationId)) return; const next = new Map(this.entries); next.delete(operationId); await this.persist(next); });
  }
  close(): Promise<void> {
    if (this.closePromise) return this.closePromise;
    this.closing = true; this.closePromise = this.tail.then(() => this.directory.close()); return this.closePromise;
  }
}
