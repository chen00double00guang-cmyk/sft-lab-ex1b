import { randomUUID } from "node:crypto";
import { validDirectoryId, type FileSelection, type SelectionScope } from "./shared.js";
import type { TransferFile } from "../../../packages/protocol/src/index.js";

export interface SelectionGrant {
  selection: FileSelection; selectedPath: string; identity: { dev: string; ino: string };
  expiresAt: number; scope: SelectionScope | null;
  file?: TransferFile;
  uploadOperationId?: string;
}
function failure(code: string): Error & { code: string } { return Object.assign(new Error(code), { code }); }
export function sameSelectionScope(left: SelectionScope | null | undefined, right: SelectionScope | null | undefined): boolean {
  return !left || !right ? left === right : left.profileId === right.profileId && left.connectionId === right.connectionId
    && left.userId === right.userId && left.agentPid === right.agentPid;
}
/** Main-process-only capabilities: never serialize a grant, only its public selection. */
export class SelectionGrants {
  private readonly grants = new Map<string, SelectionGrant>();
  constructor(private readonly now = Date.now) {}
  prune(): void { for (const [id, grant] of this.grants) if (grant.expiresAt <= this.now()) this.grants.delete(id); }
  get size(): number { this.prune(); return this.grants.size; }
  add(input: Omit<SelectionGrant, "selection" | "expiresAt"> & { kind: FileSelection["kind"]; name: string; sizeBytes: string | null }): FileSelection {
    this.prune(); if (this.grants.size >= 20) throw failure("BUSY");
    if (input.uploadOperationId !== undefined && (input.kind !== "source" || !validDirectoryId(input.uploadOperationId))) throw failure("SELECTION_SCOPE");
    const expiresAt = this.now() + 600_000;
    const selection: FileSelection = { selectionId: randomUUID(), kind: input.kind, name: input.name,
      sizeBytes: input.sizeBytes, expiresAt: new Date(expiresAt).toISOString() };
    this.grants.set(selection.selectionId, { selection, selectedPath: input.selectedPath, identity: { ...input.identity },
      scope: input.scope ? { ...input.scope } : null, expiresAt, ...(input.file ? { file: structuredClone(input.file) } : {}),
      ...(input.uploadOperationId ? { uploadOperationId: input.uploadOperationId } : {}) });
    return { ...selection };
  }
  consumeSource(id: string, scope: SelectionScope, operationId?: string): SelectionGrant {
    this.prune(); const grant = validDirectoryId(id) ? this.grants.get(id) : undefined;
    if (!grant) throw failure("SELECTION_EXPIRED");
    // A mismatching or already-used capability cannot become usable later.
    this.grants.delete(id);
    if (grant.selection.kind !== "source" || !grant.scope || !sameSelectionScope(grant.scope, scope)
      || grant.uploadOperationId !== operationId) throw failure("SELECTION_SCOPE");
    return grant;
  }
  consumeDestination(id: string, fileId: string, scope: SelectionScope): SelectionGrant & { file: TransferFile } {
    this.prune(); const grant = validDirectoryId(id) ? this.grants.get(id) : undefined;
    if (!grant) throw failure("SELECTION_EXPIRED");
    this.grants.delete(id);
    if (grant.selection.kind !== "destination" || !grant.scope || !sameSelectionScope(grant.scope, scope)
      || !grant.file || grant.file.fileId !== fileId) throw failure("SELECTION_SCOPE");
    return grant as SelectionGrant & { file: TransferFile };
  }
  release(id: string): boolean { return this.grants.delete(id); }
  clear(): void { this.grants.clear(); }
}
