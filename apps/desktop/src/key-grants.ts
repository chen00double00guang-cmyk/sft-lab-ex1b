import { randomUUID } from "node:crypto";
import { lstat, realpath } from "node:fs/promises";
import { isAbsolute } from "node:path";
import { KeyMaterialError, MAX_ENCRYPTED_KEY_BYTES, parseKeyEnrollment, snapshotKeySelection, type KeyEnrollment, type KeyFileSelection } from "../../../packages/security/src/key-material.js";
import { sameKeyScope } from "./key-controller.js";
import { validDirectoryId, type AuthorizedKey, type KeySelectionScope, type KeySelectionSummary } from "./shared.js";

const failure = (code: string): Error & { code: string } => Object.assign(new Error(code), { code });
/** Capture only metadata after a native dialog. The Worker opens and validates the private key again. */
export async function captureKeyFile(path: string, privateKey: boolean): Promise<KeyFileSelection> {
  try {
    if (typeof path !== "string" || !isAbsolute(path) || Buffer.byteLength(path) > 4096 || /[\p{C}]/u.test(path)) throw new KeyMaterialError("KEY_BAD_INPUT");
    const before = await lstat(path, { bigint: true });
    if (!before.isFile() || before.uid !== BigInt(process.geteuid!()) || before.nlink !== 1n
      || (privateKey ? (before.mode & 0o7777n) !== 0o600n : (before.mode & 0o7022n) !== 0n)) throw new KeyMaterialError("KEY_FILE_UNSAFE");
    if (before.size > BigInt(privateKey ? MAX_ENCRYPTED_KEY_BYTES : 4096)) throw new KeyMaterialError("KEY_TOO_LARGE");
    if (before.size < 1n) throw new KeyMaterialError("KEY_FORMAT_INVALID");
    const canonical = await realpath(path), after = await lstat(canonical, { bigint: true });
    if (!after.isFile() || ["dev", "ino", "uid", "nlink", "mode", "size", "mtimeNs", "ctimeNs"].some(field => {
      const key = field as "dev" | "ino" | "uid" | "nlink" | "mode" | "size" | "mtimeNs" | "ctimeNs";
      return before[key] !== after[key];
    })) throw new KeyMaterialError("KEY_FILE_UNSAFE");
    return snapshotKeySelection({ path: canonical, identity: { dev: String(after.dev), ino: String(after.ino) } });
  } catch (error) {
    if (error instanceof KeyMaterialError) throw error;
    throw new KeyMaterialError("KEY_FILE_UNREADABLE");
  }
}

interface Grant {
  selection: KeyFileSelection; enrollment: Readonly<KeyEnrollment>; scope: KeySelectionScope;
  privateKeyName: string; receiptName: string; id: string; expiresAt: number;
}
/** One expiring, single-use native capability. Paths never enter a public summary. */
export class KeySelectionGrants {
  private grant: Grant | null = null;
  constructor(private readonly now = Date.now) {}
  add(input: Omit<Grant, "id" | "expiresAt">): KeySelectionSummary {
    if (!input.scope || Object.keys(input.scope).length !== 3 || !validDirectoryId(input.scope.profileId) || !validDirectoryId(input.scope.connectionId)
      || !Number.isSafeInteger(input.scope.agentPid) || input.scope.agentPid < 1
      || [input.privateKeyName, input.receiptName].some(name => typeof name !== "string" || Buffer.byteLength(name) < 1 || Buffer.byteLength(name) > 255 || /[/\\\p{C}]/u.test(name))) throw failure("KEY_BAD_INPUT");
    const grant: Grant = { id: randomUUID(), expiresAt: this.now() + 600_000, selection: snapshotKeySelection(input.selection),
      enrollment: parseKeyEnrollment(input.enrollment), scope: { ...input.scope }, privateKeyName: input.privateKeyName, receiptName: input.receiptName };
    this.grant = grant; return this.publicSummary(grant);
  }
  summary(scope: KeySelectionScope | null): KeySelectionSummary | null {
    const grant = this.grant;
    if (!grant) return null;
    if (grant.expiresAt <= this.now() || !sameKeyScope(grant.scope, scope)) { this.grant = null; return null; }
    return this.publicSummary(grant);
  }
  consume(id: string, scope: KeySelectionScope): AuthorizedKey {
    const grant = this.grant; this.grant = null;
    if (!grant || !validDirectoryId(id) || id !== grant.id) throw failure("KEY_SELECTION_REQUIRED");
    if (grant.expiresAt <= this.now()) throw failure("KEY_SELECTION_EXPIRED");
    if (!sameKeyScope(grant.scope, scope)) throw failure("SELECTION_SCOPE");
    return { selection: snapshotKeySelection(grant.selection), enrollment: { ...grant.enrollment }, scope: { ...grant.scope } };
  }
  clear(): void { this.grant = null; }
  private publicSummary(grant: Grant): KeySelectionSummary {
    return { selectionId: grant.id, enrollment: { ...grant.enrollment }, privateKeyName: grant.privateKeyName,
      receiptName: grant.receiptName, expiresAt: new Date(grant.expiresAt).toISOString() };
  }
}
