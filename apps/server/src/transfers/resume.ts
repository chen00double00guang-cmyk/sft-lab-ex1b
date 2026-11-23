import { isDeepStrictEqual } from 'node:util';
import type { DatabaseClient } from '../db/client.js';
import { DatabaseError, type ResumeEvidence, type TaskActor, type TaskResetCommitResult } from '../db/types.js';
import { createSuccessMetadata, parseResumeRequestMetadata, type Frame,
  type ResumeRequestMetadata, type TaskSnapshot } from '../../../../packages/protocol/src/index.js';
import type { HashPool } from '../../../../packages/storage/src/hash-pool.js';
import { type FileIdentity, type ServerFiles, type StagingResetResult } from '../../../../packages/storage/src/server-files.js';
import { codeOf, idOf, type TransferPeer } from './common.js';
import { StartupRecovery } from './recovery.js';

export interface ResumeHooks {
  check(actor: TaskActor, task: TaskSnapshot): void;
  handoff(actor: TaskActor, task: TaskSnapshot): Promise<void>;
  reserve(actor: TaskActor): string;
  release(creditId: string): void;
  install(peer: TransferPeer, actor: TaskActor, result: TaskResetCommitResult, state: StagingResetResult, creditId: string): Promise<void>;
  installed(peer: TransferPeer, result: TaskResetCommitResult): boolean;
  announce(peer: TransferPeer, result: TaskResetCommitResult, response: Promise<void>): Promise<void>;
}
interface Preparation {
  peer: TransferPeer; actor: TaskActor; transferId: string; request: ResumeRequestMetadata;
  task: TaskSnapshot;
  controller: AbortController; signal: AbortSignal; done: Promise<void>; start(): void; discard(): void;
}
interface Failure { userId: string; connectionId: string; request: ResumeRequestMetadata; code: string; expiresAt: number }

/** Short request handlers own no hashes or frame buffers. A bounded background
 * owner drains the old lease and persists the reset before installing exactly once.
 * Completed operation results always come from SQLite, including after progress.
 */
export class ResumeCoordinator {
  private readonly jobs = new Map<string, Preparation>();
  private readonly failures = new Map<string, Failure>();
  private readonly queue: Preparation[] = [];
  private running = 0;
  private closing = false;
  constructor(private readonly db: DatabaseClient, private readonly files: ServerFiles, private readonly hashes: HashPool,
    private readonly hooks: ResumeHooks, private readonly log: (event: string, code: string) => void) {}

  private actor(peer: TransferPeer): TaskActor {
    const principal = peer.principal();
    if (this.closing || peer.wire.signal.aborted || !principal) throw new DatabaseError('AUTH_REQUIRED');
    return { userId: principal.userId, expectedAuthVersion: principal.authVersion, connectionId: peer.connectionId,
      ...(principal.authMethod === 'ed25519' ? { authKeyId: principal.keyId } : {}) };
  }
  private live(job: Preparation): void {
    this.hooks.check(job.actor, job.task);
    if (job.signal.aborted) throw new DatabaseError('CONNECTION_CLOSED');
    const actor = this.actor(job.peer);
    if (!isDeepStrictEqual(actor, job.actor)) throw new DatabaseError('AUTH_REQUIRED');
  }
  owns(transferId: string): boolean { return this.jobs.has(transferId); }
  ownedIds(): string[] { return [...this.jobs.keys()]; }
  stats() { return { active: this.running, queued: this.queue.length, pending: this.jobs.size, failures: this.failures.size }; }

  async request(peer: TransferPeer, frame: Frame, metadata: ResumeRequestMetadata): Promise<void> {
    const actor = this.actor(peer), transferId = idOf(frame), request = parseResumeRequestMetadata(metadata);
    const lookup = await this.db.call('tasks.resumeLookup', { ...actor, transferId, request });
    if (!isDeepStrictEqual(this.actor(peer), actor)) throw new DatabaseError('AUTH_REQUIRED');
    if (lookup.kind !== 'terminal') this.hooks.check(actor, lookup.kind === 'completed' ? lookup.result.task : lookup.task);
    let result: TaskResetCommitResult;
    if (lookup.kind === 'terminal') result = { task: lookup.task, lease: null };
    else {
      const existing = this.jobs.get(transferId);
      if (existing) {
        if (existing.actor.connectionId !== actor.connectionId || existing.actor.userId !== actor.userId) throw new DatabaseError('RESUME_IN_PROGRESS');
        if (!isDeepStrictEqual(existing.request, request)) throw new DatabaseError(existing.request.resumeOperationId === request.resumeOperationId
          ? 'IDEMPOTENCY_CONFLICT' : 'RESUME_IN_PROGRESS');
        result = { task: lookup.kind === 'completed' ? lookup.result.task : lookup.task, lease: null };
      } else {
        for (const [id, failure] of this.failures) if (failure.expiresAt <= performance.now()) this.failures.delete(id);
        const failure = this.failures.get(transferId);
        if (failure && failure.userId === actor.userId && failure.connectionId === actor.connectionId
          && isDeepStrictEqual(failure.request, request)) {
          this.failures.delete(transferId); throw new DatabaseError(failure.code);
        }
        if (lookup.kind === 'completed') {
          result = lookup.result;
          if (result.lease && !this.hooks.installed(peer, result)) throw new DatabaseError('STALE_LEASE');
        } else if (['VERIFYING', 'COMMITTING', 'AWAITING_RECEIPT'].includes(lookup.task.state)) {
          result = { task: lookup.task, lease: null };
        } else {
          if (lookup.kind === 'absent' && lookup.task.state === 'PREPARING') throw new DatabaseError('RESUME_IN_PROGRESS');
          this.admit(peer, actor, transferId, request, lookup.task);
          result = { task: lookup.task, lease: null };
        }
      }
    }
    const response = peer.wire.respond(frame, { ...createSuccessMetadata(), resumeOperationId: request.resumeOperationId, ...result });
    if (result.lease) await this.hooks.announce(peer, result, response); else await response;
  }
  private admit(peer: TransferPeer, actor: TaskActor, transferId: string, request: ResumeRequestMetadata, task: TaskSnapshot): void {
    const capacity = Math.min(10, this.db.resources.maxActiveTasks);
    if (this.jobs.size >= capacity || [...this.jobs.values()].filter(value => value.actor.userId === actor.userId).length
      >= this.db.resources.maxUserActiveTasks) throw new DatabaseError('SERVER_BUSY');
    const controller = new AbortController(), signal = AbortSignal.any([controller.signal, peer.wire.signal, AbortSignal.timeout(300_000)]);
    let finish!: () => void;
    const done = new Promise<void>(resolve => { finish = resolve; });
    const job: Preparation = { peer, actor, transferId, request, task, controller, signal, done,
      discard: () => { if (this.jobs.get(transferId) === job) this.jobs.delete(transferId); finish(); }, start: () => {
      this.running++;
      void this.prepare(job).catch(error => {
        if (this.failures.size >= this.db.resources.maxActiveTasks) this.failures.delete(this.failures.keys().next().value!);
        this.failures.set(transferId, { userId: actor.userId, connectionId: actor.connectionId, request,
          code: codeOf(error), expiresAt: performance.now() + 60_000 });
        this.log('TRANSFER_RESUME_FAILED', codeOf(error));
      }).finally(() => {
        if (this.jobs.get(transferId) === job) this.jobs.delete(transferId);
        this.running--; finish(); this.pump();
      });
    } };
    this.jobs.set(transferId, job); this.queue.push(job); this.pump();
  }
  private pump(): void { while (!this.closing && this.running < 2 && this.queue.length) this.queue.shift()!.start(); }

  private async evidence(job: Preparation, task: TaskSnapshot, fixed?: ResumeEvidence): Promise<{ evidence: ResumeEvidence; identity?: FileIdentity }> {
    const { request, signal } = job;
    const target = fixed ? Number(fixed.targetOffset) : request.direction === 'upload'
      ? Number(task.durableOffset) : Math.min(Number(task.durableOffset), Number(request.durableOffset));
    if (task.direction === 'upload') {
      if (task.leaseEpoch === '0' && target === 0 && await this.files.stagingPresence(task.transferId) === 'absent') {
        const empty = await this.files.createStaging(task.transferId); await this.files.closeOwned(empty);
      }
      const prefix = await this.hashes.hash(await this.files.openStaging(task.transferId, { readOnly: true }),
        { mode: 'prefix', prefixBytes: target }, { signal });
      if (prefix.fileSize > Number(task.size)) throw new DatabaseError('SIZE_MISMATCH');
      if (prefix.sha256 !== (fixed?.targetPrefixSha256 ?? task.durablePrefixSha256)) throw new DatabaseError('HASH_MISMATCH');
      return { evidence: { targetOffset: String(target), targetPrefixSha256: prefix.sha256, verifiedSize: task.size, verifiedSha256: task.sha256 } };
    }
    if (request.direction !== 'download') throw new DatabaseError('RESUME_MISMATCH');
    const full = await this.hashes.hash(await this.files.openObject(task.file.objectId), { mode: 'full', expectedSize: Number(task.size) }, { signal });
    if (full.sha256 !== task.sha256) throw new DatabaseError('HASH_MISMATCH');
    const local = await this.hashes.hash(await this.files.openObject(task.file.objectId),
      { mode: 'prefix', prefixBytes: Number(request.durableOffset), expectedFileSize: Number(task.size) }, { signal, expectedIdentity: full.identity });
    if (local.sha256 !== request.durablePrefixSha256) throw new DatabaseError('HASH_MISMATCH');
    const point = target === Number(request.durableOffset) ? local : await this.hashes.hash(await this.files.openObject(task.file.objectId),
      { mode: 'prefix', prefixBytes: target, expectedFileSize: Number(task.size) }, { signal, expectedIdentity: full.identity });
    if ((target === Number(task.durableOffset) && point.sha256 !== task.durablePrefixSha256)
      || (fixed && point.sha256 !== fixed.targetPrefixSha256)) throw new DatabaseError('HASH_MISMATCH');
    return { evidence: { targetOffset: String(target), targetPrefixSha256: point.sha256, verifiedSize: task.size, verifiedSha256: full.sha256 }, identity: full.identity };
  }

  private async prepare(job: Preparation): Promise<void> {
    let state: StagingResetResult | undefined, committed: TaskResetCommitResult | undefined, creditId: string | undefined;
    try {
      this.live(job);
      const input = { ...job.actor, transferId: job.transferId, request: job.request };
      let lookup = await this.db.call('tasks.resumeLookup', input);
      if (lookup.kind === 'terminal' || lookup.kind === 'completed') return;
      if (lookup.kind === 'absent') {
        await this.hooks.handoff(job.actor, lookup.task); this.live(job);
        lookup = await this.db.call('tasks.resumeLookup', input);
        if (lookup.kind === 'terminal' || lookup.kind === 'completed') return;
      }
      if (lookup.kind === 'absent' && !['PAUSED', 'INTERRUPTED'].includes(lookup.task.state)) throw new DatabaseError('BAD_STATE');
      creditId = this.hooks.reserve(job.actor);
      const checked = await this.evidence(job, lookup.task, lookup.kind === 'prepared' ? lookup.evidence : undefined);
      this.live(job);
      const prepared = lookup.kind === 'prepared' ? { intent: lookup.intent } : await this.db.call('tasks.resumePrepare', { ...input, ...checked.evidence },
        { beforeDispatch: () => this.live(job) });
      const intent = prepared.intent;
      if (!intent) throw new DatabaseError('STALE_LEASE');
      const objectId = lookup.task.file?.objectId;
      this.live(job);
      state = await this.hashes.runBounded(signal => intent.direction === 'upload'
        ? this.files.resetStaging(job.transferId, { offset: Number(intent.targetOffset), expectedPrefixSha256: intent.targetPrefixSha256,
          expectedSize: Number(job.request.size), signal })
        : this.files.openObjectResumeState(objectId!, { offset: Number(intent.targetOffset),
          expectedPrefixSha256: intent.targetPrefixSha256, expectedSize: Number(job.request.size), expectedIdentity: checked.identity!, signal }), { signal: job.signal });
      this.live(job);
      committed = await this.db.call('tasks.resetCommit', { ...job.actor, transferId: job.transferId,
        expectedLeaseEpoch: intent.oldLeaseEpoch, resumeOperationId: intent.resumeOperationId, taskRevision: intent.taskRevision,
        verifiedOffset: String(state.offset), verifiedPrefixSha256: state.sha256, mode: 'online' }, { beforeDispatch: () => this.live(job) });
      this.live(job);
      await this.hooks.install(job.peer, job.actor, committed, state, creditId); state = undefined; creditId = undefined;
    } catch (error) {
      let closed = true;
      if (state) await this.files.closeOwned(state.file).catch(failure => { closed = false; this.log('TRANSFER_RESUME_CLOSE_FAILED', codeOf(failure)); });
      // A committed lease without an installed owner must never be replayed as
      // usable. Preserve its checkpoint and require a fresh operation/connection.
      if (committed?.lease) await this.db.call('tasks.suspend', { ...job.actor, transferId: job.transferId,
        leaseEpoch: committed.lease.leaseEpoch, state: 'INTERRUPTED' }).catch(failure => this.log('TRANSFER_SUSPEND_FAILED', codeOf(failure)));
      else if (closed && !this.closing) {
        // An interrupted preparation can leave an intent or even a committed
        // epoch when a DB reply was lost. Read the durable fact before deciding
        // whether any exclusive recovery is necessary. Finish with no lease so a new
        // authenticated connection can use a new operation without a restart.
        try {
          const lookup = await this.db.call('tasks.resumeLookup', { ...job.actor, transferId: job.transferId, request: job.request });
          if (lookup.kind === 'prepared') await new StartupRecovery(this.db, this.files, this.hashes, () => this.hooks.check(job.actor, job.task)).retain({ task: lookup.task,
            userId: job.actor.userId, expectedAuthVersion: job.actor.expectedAuthVersion, connectionId: lookup.intent.connectionId,
            resumable: true, commitIntent: null, resetIntent: lookup.intent });
          else if (lookup.kind === 'completed' && lookup.result.lease && !this.hooks.installed(job.peer, lookup.result)) {
            await this.db.call('tasks.suspend', { ...job.actor, transferId: job.transferId, leaseEpoch: lookup.result.lease.leaseEpoch, state: 'INTERRUPTED' });
          }
        } catch (failure) { this.log('TRANSFER_RESET_RECOVERY_FAILED', codeOf(failure)); }
      }
      throw error;
    } finally {
      if (creditId) this.hooks.release(creditId);
    }
  }
  async revokeKey(userId: string, keyId: string): Promise<void> {
    await this.revoke(job => job.actor.userId === userId && job.actor.authKeyId === keyId);
  }
  async revokeUser(userId: string): Promise<void> { await this.revoke(job => job.actor.userId === userId); }
  fenceAccess(userId: string, denied: (task: TaskSnapshot) => boolean): () => Promise<void> {
    return this.fence(job => job.actor.userId === userId && denied(job.task));
  }
  usesFile(fileId:string){return [...this.jobs.values()].some(job=>job.task.direction==='download'&&job.task.file.fileId===fileId);}
  fenceFile(fileId: string): () => Promise<void> {
    const drain = this.fence(job => job.task.direction === 'download' && job.task.file.fileId === fileId);
    return async () => { await drain(); this.files.assertCloseSafe(); this.hashes.assertCloseSafe(); };
  }
  private fence(matches: (job: Preparation) => boolean): () => Promise<void> {
    const jobs = [...this.jobs.values()].filter(matches);
    for (const job of jobs) {
      job.controller.abort(); const at = this.queue.indexOf(job);
      if (at >= 0) { this.queue.splice(at, 1); job.discard(); }
    }
    return async () => { await Promise.all(jobs.map(job => job.done)); };
  }
  private async revoke(matches: (value: Preparation) => boolean): Promise<void> {
    const jobs = [...this.jobs.values()].filter(matches);
    for (const job of jobs) {
      job.controller.abort(); const at = this.queue.indexOf(job);
      if (at >= 0) { this.queue.splice(at, 1); job.discard(); }
    }
    await Promise.all(jobs.map(job => job.done));
  }
  close(): Promise<void> {
    this.closing = true;
    const jobs = [...this.jobs.values()]; for (const job of jobs) job.controller.abort();
    for (const job of this.queue.splice(0)) { this.jobs.delete(job.transferId); job.start(); }
    return Promise.all(jobs.map(job => job.done)).then(() => { this.failures.clear(); });
  }
}
