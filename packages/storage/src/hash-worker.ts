import { createHash } from 'node:crypto';
import type { BigIntStats } from 'node:fs';
import type { FileHandle } from 'node:fs/promises';
import { parentPort } from 'node:worker_threads';
import { LIMITS } from '../../domain/src/limits.js';
import type { HashErrorCode, HashResult, HashWorkerRequest } from './hash-pool.js';
import type { FileIdentity } from './server-files.js';

if (!parentPort) throw new Error('Hash worker requires a parent port');
const port = parentPort;
const chunkBytes = 64 * 1024;
let busy = false;
function failure(code: HashErrorCode): Error & { code: HashErrorCode } { return Object.assign(new Error(code), { code }); }
function fileIdentity(stat: BigIntStats): FileIdentity {
  return { dev: stat.dev.toString(), ino: stat.ino.toString(), size: Number(stat.size), mtimeNs: stat.mtimeNs.toString(), ctimeNs: stat.ctimeNs.toString() };
}
function regular(stat: BigIntStats): void {
  if (!stat.isFile()) throw failure('HASH_FILE_UNSAFE');
  if (stat.size < 0n || stat.size > BigInt(LIMITS.maxFileBytes)) throw failure('HASH_SIZE_MISMATCH');
}
function unchanged(before: BigIntStats, after: BigIntStats): void {
  regular(after);
  if (before.dev !== after.dev || before.ino !== after.ino || before.size !== after.size || before.mtimeNs !== after.mtimeNs
    || before.ctimeNs !== after.ctimeNs || before.mode !== after.mode || before.uid !== after.uid || before.gid !== after.gid || before.nlink !== after.nlink) throw failure('HASH_FILE_CHANGED');
}
function abort(cancel: Int32Array<SharedArrayBuffer>): void {
  if (Atomics.load(cancel, 0) !== 0) throw failure('HASH_ABORTED');
}
function codeOf(error: unknown): HashErrorCode {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === 'string' && ['HASH_BAD_INPUT', 'HASH_ABORTED', 'HASH_FILE_UNSAFE', 'HASH_FILE_CHANGED', 'HASH_SIZE_MISMATCH'].includes(code)
    ? code as HashErrorCode : 'HASH_IO';
}
async function scan(file: FileHandle, job: HashWorkerRequest): Promise<HashResult> {
  if (!(job.cancel instanceof SharedArrayBuffer) || job.cancel.byteLength !== 4 || !job.request
    || !['full', 'prefix'].includes(job.request.mode)) throw failure('HASH_BAD_INPUT');
  const cancel = new Int32Array(job.cancel);
  abort(cancel);
  const before = await file.stat({ bigint: true });
  regular(before);
  const identity = fileIdentity(before);
  if (job.expectedIdentity && Object.entries(identity).some(([key, value]) => job.expectedIdentity?.[key as keyof FileIdentity] !== value)) throw failure('HASH_FILE_CHANGED');
  const fileSize = Number(before.size);
  const bytesHashed = job.request.mode === 'full' ? fileSize : job.request.prefixBytes;
  const expectedSize = job.request.mode === 'full' ? job.request.expectedSize : job.request.expectedFileSize;
  if (!Number.isSafeInteger(bytesHashed) || bytesHashed < 0 || bytesHashed > LIMITS.maxFileBytes) throw failure('HASH_BAD_INPUT');
  if (bytesHashed > fileSize || (expectedSize !== undefined && expectedSize !== fileSize)) throw failure('HASH_SIZE_MISMATCH');
  const hash = createHash('sha256');
  const buffer = Buffer.allocUnsafe(chunkBytes);
  try {
    let offset = 0;
    while (offset < bytesHashed) {
      abort(cancel);
      const length = Math.min(chunkBytes, bytesHashed - offset);
      const read = await file.read(buffer, 0, length, offset);
      if (!Number.isInteger(read.bytesRead) || read.bytesRead <= 0 || read.bytesRead > length) throw failure('HASH_FILE_CHANGED');
      abort(cancel);
      hash.update(buffer.subarray(0, read.bytesRead)); offset += read.bytesRead;
    }
    abort(cancel);
    unchanged(before, await file.stat({ bigint: true }));
    abort(cancel);
    return { mode: job.request.mode, bytesHashed, fileSize, sha256: hash.digest('hex'), identity };
  } finally { buffer.fill(0); }
}
port.on('message', (value: unknown) => {
  if (!value || typeof value !== 'object') return;
  const job = value as HashWorkerRequest;
  if (job.version !== 1 || job.type !== 'hash' || !Number.isSafeInteger(job.id) || job.id < 1 || !job.file || typeof job.file.close !== 'function') return;
  void (async () => {
    let result: HashResult | undefined;
    let code: HashErrorCode | undefined;
    const admitted = !busy;
    if (admitted) busy = true;
    try {
      if (!admitted) throw failure('HASH_BAD_INPUT');
      result = await scan(job.file, job);
    } catch (error) { code = codeOf(error); }
    finally {
      try { await job.file.close(); } catch { code = 'HASH_CLOSE_FAILED'; }
      if (admitted) busy = false;
    }
    if (code || !result) port.postMessage({ version: 1, type: 'result', id: job.id, ok: false, code: code ?? 'HASH_IO' });
    else port.postMessage({ version: 1, type: 'result', id: job.id, ok: true, result });
  })();
});
port.postMessage({ version: 1, type: 'ready' });
