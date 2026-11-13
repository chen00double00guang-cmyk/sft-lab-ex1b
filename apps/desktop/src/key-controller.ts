import { KeySigner, type SigningCredential } from "../../../packages/security/src/key-signer.js";
import { parseKeyEnrollment, snapshotKeySelection, type KeyEnrollment } from "../../../packages/security/src/key-material.js";
import { safeCode, validDirectoryId, type AuthorizedKey, type DesktopKeyAuthentication, type KeySelectionScope } from "./shared.js";

export type KeySignerPort = Pick<KeySigner, "unlock" | "credential" | "lock" | "close" | "stats">;
const failure = (code: string): Error & { code: string } => Object.assign(new Error(code), { code });
export function sameKeyScope(left: KeySelectionScope | null, right: KeySelectionScope | null): boolean {
  return !!left && !!right && left.profileId === right.profileId && left.connectionId === right.connectionId && left.agentPid === right.agentPid;
}
function validScope(value: KeySelectionScope): boolean {
  return !!value && typeof value === "object" && Object.keys(value).length === 3 && validDirectoryId(value.profileId)
    && validDirectoryId(value.connectionId) && Number.isSafeInteger(value.agentPid) && value.agentPid > 0;
}

/** Utility-process owner of one signing capability for one verified TLS connection. */
export class DesktopKeyController {
  private readonly signer: KeySignerPort;
  private generation: object = {};
  private scope: KeySelectionScope | null = null;
  private enrollment: Readonly<KeyEnrollment> | null = null;
  private abort: AbortController | null = null;
  private closed = false;
  private code: string | null = null;

  constructor(private readonly currentScope: () => KeySelectionScope | null, private readonly onChange: () => void, signer?: KeySignerPort) {
    this.signer = signer ?? new KeySigner();
  }
  snapshot(available: boolean): DesktopKeyAuthentication {
    const state = this.signer.stats().state;
    return { available: !this.closed && available, state: this.closed ? "closed" : state, code: this.code,
      enrollment: state === "unlocked" && sameKeyScope(this.scope, this.currentScope()) && this.enrollment ? { ...this.enrollment } : null };
  }
  scopeChanged(): void {
    if (this.scope && !sameKeyScope(this.scope, this.currentScope())) void this.lock().catch(() => undefined);
  }
  async unlock(input: AuthorizedKey, passphrase: Uint8Array): Promise<void> {
    let generation: object | undefined;
    try {
      if (this.closed) throw failure("KEY_CLOSED");
      if (!input || !validScope(input.scope) || !sameKeyScope(input.scope, this.currentScope())) throw failure("SELECTION_SCOPE");
      if (this.signer.stats().workers !== 0) throw failure("KEY_BUSY");
      if (!(passphrase instanceof Uint8Array) || !(passphrase.buffer instanceof ArrayBuffer)
        || passphrase.byteLength < 1 || passphrase.byteLength > 1024) throw failure("KEY_BAD_INPUT");
      const selection = snapshotKeySelection(input.selection), enrollment = parseKeyEnrollment(input.enrollment), scope = { ...input.scope };
      generation = {}; this.generation = generation; this.scope = scope; this.enrollment = null; this.code = null;
      const abort = new AbortController(); this.abort = abort;
      const unlocking = this.signer.unlock(selection, enrollment, passphrase, { signal: abort.signal }); this.onChange();
      const result = await unlocking;
      if (generation !== this.generation || !sameKeyScope(scope, this.currentScope()) || this.closed) throw failure("KEY_ABORTED");
      this.enrollment = result;
    } catch (error) {
      if (generation === this.generation) {
        this.code = safeCode(error, "KEY_WORKER_FAILED"); this.scope = null; this.enrollment = null; await this.signer.lock();
      }
      throw error;
    } finally {
      if (passphrase instanceof Uint8Array && passphrase.byteLength) passphrase.fill(0);
      if (generation === this.generation) { this.abort = null; this.onChange(); }
    }
  }
  credential(): Readonly<SigningCredential> {
    if (this.closed) throw failure("KEY_CLOSED");
    const scope = this.scope, generation = this.generation;
    if (!this.enrollment || !sameKeyScope(scope, this.currentScope())) throw failure("KEY_LOCKED");
    const credential = this.signer.credential();
    return Object.freeze({ username: credential.username, userId: credential.userId, keyId: credential.keyId, fingerprint: credential.fingerprint,
      sign: async (message: Uint8Array, signal: AbortSignal) => {
        if (this.closed) throw failure("KEY_CLOSED");
        if (generation !== this.generation || !sameKeyScope(scope, this.currentScope())) throw failure("KEY_LOCKED");
        const result = await credential.sign(message, signal);
        if (this.closed || generation !== this.generation || !sameKeyScope(scope, this.currentScope())) {
          result.fill(0); throw failure(this.closed ? "KEY_CLOSED" : "KEY_LOCKED");
        }
        return result;
      } });
  }
  lock(): Promise<void> {
    this.generation = {}; this.scope = null; this.enrollment = null;
    const abort = this.abort; this.abort = null; abort?.abort();
    const draining = this.signer.lock(); this.onChange();
    return draining.finally(() => this.onChange());
  }
  close(): Promise<void> {
    this.closed = true; this.generation = {}; this.scope = null; this.enrollment = null;
    const abort = this.abort; this.abort = null; abort?.abort();
    const draining = this.signer.close(); this.onChange();
    return draining.finally(() => this.onChange());
  }
}
