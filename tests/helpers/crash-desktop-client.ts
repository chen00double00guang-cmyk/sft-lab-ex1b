import fs from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { DesktopUploadController } from '../../apps/desktop/src/upload-controller.js';
import { DesktopDownloadController } from '../../apps/desktop/src/download-controller.js';
import { TaskIndex } from '../../apps/desktop/src/download-index.js';
import { SessionClient } from '../../packages/client/src/session.js';
import { TransferClient } from '../../packages/client/src/transfers.js';
import { MessageType, validateG2Response, type TransferFile } from '../../packages/protocol/src/index.js';
import { createClientTrust } from '../../packages/security/src/index.js';
import { LocalDownload, type DownloadSelection } from '../../packages/storage/src/client-files.js';
import { HashPool } from '../../packages/storage/src/hash-pool.js';

export interface DesktopCrashConfig {
  host: string; port: number; servername: string; ca: string; crl: string; username: string; password: string;
  profileId: string; userId: string; operationId: string; dirId: string; name: string; sourcePath: string;
  indexRoot: string; hashWorkerUrl: string; file?: TransferFile; selection?: DownloadSelection;
}
const send = (value: object): void => { process.send?.({ ...value, pid: process.pid }); };
const hold = (): Promise<never> => new Promise(() => undefined);
const digest = (value: Uint8Array): string => createHash('sha256').update(value).digest('hex');
async function until(predicate: () => boolean | Promise<boolean>): Promise<void> {
  const deadline = performance.now() + 14000;
  while (performance.now() < deadline) { if (await predicate()) return; await new Promise(resolve => setTimeout(resolve, 10)); }
  throw Object.assign(new Error('deadline'), { code: 'CHILD_DEADLINE' });
}
try {
  const config = JSON.parse(await fs.readFile(process.argv[2]!, 'utf8')) as DesktopCrashConfig, mode = process.argv[3]!;
  const session = new SessionClient(undefined, { enableResume: true });
  await session.connect({ host: config.host, port: config.port, servername: config.servername,
    trust: createClientTrust({ ca: Buffer.from(config.ca, 'base64'), crl: Buffer.from(config.crl, 'base64') }) });
  await session.loginPassword(config.username, config.password); config.password = '';
  const connectionId = session.snapshot().connectionId!, userId = session.snapshot().user!.userId;
  if (userId !== config.userId) throw new Error('fixture identity mismatch');
  const index = await TaskIndex.open(config.indexRoot), hashes = new HashPool({ workerUrl: new URL(config.hashWorkerUrl) });
  const identity = () => ({ profileId: config.profileId, userId, serverIdentity: session.acquireTransferChannel().serverIdentity! });
  const scope = () => ({ profileId: config.profileId, userId, connectionId, agentPid: process.pid });
  const boundary = async (name: string): Promise<never> => { send({ kind: 'boundary', name, connectionId }); return hold(); };
  if (mode === 'upload-stage') {
    const stage = index.stageUpload.bind(index); index.stageUpload = async entry => { await stage(entry); await boundary(mode); };
  }
  if (mode === 'upload-bound') {
    const bind = index.bindUpload.bind(index); index.bindUpload = async (...args) => { await bind(...args); await boundary(mode); };
  }
  if (mode === 'download-stage') {
    const stage = index.stage.bind(index); index.stage = async entry => { await stage(entry); await boundary(mode); };
  }
  if (mode === 'download-bound') {
    const bind = index.bind.bind(index); index.bind = async (...args) => { await bind(...args); await boundary(mode); };
  }
  const acquire = session.acquireTransferChannel.bind(session); let dataBytes = 0, firstDataOffset: number | null = null, blocked = false;
  session.acquireTransferChannel = () => {
    const channel = acquire(); return { ...channel, event: async (type, metadata, options) => {
      if (type === MessageType.DATA) { dataBytes += options.payload!.byteLength; firstDataOffset ??= Number(options.offset); }
      await channel.event(type, metadata, options);
      if (type === MessageType.DATA && mode === 'upload-data' && !blocked) { blocked = true; await boundary(mode); }
    } };
  };
  const attach = session.attachTransferHandler.bind(session);
  session.attachTransferHandler = (handler, request) => attach(frame => {
    if (frame.header.type === MessageType.DATA) { dataBytes += frame.payload.byteLength; firstDataOffset ??= Number(frame.header.offset); }
    return handler(frame);
  }, request);
  if (mode === 'download-checkpoint') {
    const checkpoint = LocalDownload.prototype.checkpoint;
    LocalDownload.prototype.checkpoint = async function () { const value = await checkpoint.call(this); await boundary(mode); return value; };
  }
  const isDownload = mode.startsWith('download') || mode === 'recover-download';
  let download: DesktopDownloadController | undefined;
  const engine = new TransferClient(session, { onDownloadProgress: progress => download?.progress(progress) });
  if (isDownload) {
    download = new DesktopDownloadController({ scope, identity, engine, index, hashPool: hashes, resumeEnabled: () => true, onChange: () => undefined });
    await download.restore();
    if (mode === 'recover-download') download.command({ action: 'recover', operationId: config.operationId });
    else download.accept({ operationId: config.operationId, selection: config.selection!, file: config.file!, scope: scope() });
    await until(() => download!.snapshot().find(row => row.operationId === config.operationId)?.phase === 'COMPLETED');
    await until(async () => (await index.list(identity())).length === 0);
    const row = download.snapshot().find(row => row.operationId === config.operationId)!;
    const task = await engine.taskStatus(row.transferId!);
    send({ kind: 'result', ok: true, connectionId, transferId: task.transferId, epoch: task.leaseEpoch,
      state: task.state, dataBytes, firstDataOffset, independentSha256: digest(await fs.readFile(config.selection!.destinationPath)) });
    await download.close();
  } else {
    // Use the same sole wire owner, with its upload callback installed before any admission.
    await engine.close();
    const source = await fs.stat(config.sourcePath, { bigint: true });
    const upload = new DesktopUploadController({ scope, identity, index, resumeEnabled: () => true, onChange: () => undefined,
      hashPool: { hash: hashes.hash.bind(hashes), runBounded: hashes.runBounded.bind(hashes), close: async () => undefined },
      createEngine: onProgress => new TransferClient(session, { onProgress }) });
    await upload.restore();
    const input = { operationId: config.operationId, dirId: config.dirId, name: config.name,
      path: config.sourcePath, identity: { dev: String(source.dev), ino: String(source.ino) }, size: Number(source.size), scope: scope() };
    if (mode === 'recover-upload') upload.resume(input); else upload.accept(input);
    await until(() => upload.snapshot().find(row => row.operationId === config.operationId)?.phase === 'COMPLETED');
    await until(async () => (await index.listUploads(identity())).length === 0);
    const row = upload.snapshot().find(row => row.operationId === config.operationId)!;
    // Discovery has no competing DATA handler and reads current authoritative completion.
    const channel = acquire(), bytes = Buffer.from(row.transferId!.replaceAll('-', ''), 'hex');
    const frame = await channel.request(MessageType.TASK_STATUS, {}, { transferId: bytes });
    const response = validateG2Response(frame, 'server');
    if (response.type !== MessageType.TASK_STATUS) throw new Error('missing final status');
    send({ kind: 'result', ok: true, connectionId, transferId: row.transferId, epoch: response.metadata.task.leaseEpoch,
      state: response.metadata.task.state, dataBytes, firstDataOffset });
    await upload.close();
  }
  await engine.close(); await session.logout(); await index.close(); await hashes.close(); process.disconnect?.();
} catch (error) {
  const code = (error as { code?: unknown })?.code;
  send({ kind: 'result', ok: false, code: typeof code === 'string' && /^[A-Z][A-Z0-9_]{0,63}$/.test(code) ? code : 'CHILD_FAILED' });
  process.exit(1);
}
