/** Test-only executable: real TLS client with externally killed persistence boundaries. */
import fs from 'node:fs/promises';
import { dirname } from 'node:path';
import { SessionClient, type TransferSession } from '../../packages/client/src/session.js';
import { TransferClient } from '../../packages/client/src/transfers.js';
import { createClientTrust } from '../../packages/security/src/index.js';
import { LocalDownload, type DownloadBinding, type DownloadSelection } from '../../packages/storage/src/client-files.js';
import { HashPool } from '../../packages/storage/src/hash-pool.js';
import { MessageType, type TransferFile } from '../../packages/protocol/src/index.js';

interface Configuration {
  host: string; port: number; username: string; password: string; caFile: string; crlFile: string;
  profileId: string; file: TransferFile; selection: DownloadSelection; locatorFile: string;
}
interface Locator { selection: DownloadSelection; binding: DownloadBinding }
const config = JSON.parse(await fs.readFile(process.argv[2]!, 'utf8')) as Configuration;
const mode = process.argv[3], point = process.argv[4];
if (!process.send || !['download', 'recover', 'recover-cleanup'].includes(mode!)) throw new Error('Explicit test IPC mode required');
let held = false;
const counts = { dataFrames: 0, dataBytes: 0, begins: 0, receipts: 0 };
async function hold(boundary: string): Promise<void> {
  if (point !== boundary || held) return;
  held = true;
  process.send!({ kind: 'boundary', boundary, pid: process.pid, counts });
  await new Promise<void>(() => {});
}
const checkpoint = LocalDownload.prototype.checkpoint;
LocalDownload.prototype.checkpoint = async function() {
  const result = await checkpoint.call(this);
  if (result.durableOffset > 0 && result.durableOffset < Number(config.file.size)) await hold('checkpoint');
  return result;
};
const link = fs.link;
fs.link = async (source, destination) => {
  if (destination === config.selection.destinationPath) await hold('before-link');
  await link(source, destination);
  if (destination === config.selection.destinationPath) await hold('after-link');
};
const publish = LocalDownload.prototype.publish;
LocalDownload.prototype.publish = async function(...args) {
  const result = await publish.apply(this, args);
  await hold('after-local-commit'); return result;
};
const markReceiptAcknowledged = LocalDownload.prototype.markReceiptAcknowledged;
LocalDownload.prototype.markReceiptAcknowledged = async function(receiptId) {
  const result = await markReceiptAcknowledged.call(this, receiptId);
  await hold('after-receipt-ack'); return result;
};

const session = new SessionClient(), hashes = new HashPool();
const transport: TransferSession = {
  acquireTransferChannel: () => {
    const channel = session.acquireTransferChannel();
    return { ...channel, request: async (type, metadata, options) => {
      if (type === MessageType.DOWNLOAD_BEGIN) counts.begins++;
      if (type === MessageType.RECEIPT) counts.receipts++;
      const result = await channel.request(type, metadata, options);
      if (type === MessageType.RECEIPT) await hold('receipt-confirmed');
      return result;
    } };
  },
  attachTransferHandler: (onEvent, onRequest) => session.attachTransferHandler(frame => {
    if (frame.header.type === MessageType.DATA) { counts.dataFrames++; counts.dataBytes += frame.payload.length; }
    return onEvent(frame);
  }, onRequest),
};
const transfers = new TransferClient(transport);
let result: unknown;
try {
  await session.connect({ host: config.host, port: config.port, servername: 'localhost', trust: createClientTrust({
    ca: await fs.readFile(config.caFile), crl: await fs.readFile(config.crlFile) }) });
  await session.loginPassword(config.username, config.password); config.password = '';
  const serverIdentity = session.acquireTransferChannel().serverIdentity;
  if (!serverIdentity) throw new Error('Missing trusted server identity');
  const options = { hashPool: hashes, profileId: config.profileId, serverIdentity };
  let locator: Locator | undefined;
  if (mode !== 'download') locator = JSON.parse(await fs.readFile(config.locatorFile, 'utf8')) as Locator;
  const handle = mode === 'download'
    ? transfers.download(config.file, config.selection, { ...options, onBinding: async binding => {
      locator = { selection: config.selection, binding };
      const file = await fs.open(config.locatorFile, 'wx', 0o600);
      try { await file.writeFile(JSON.stringify(locator)); await file.sync(); } finally { await file.close(); }
      const parent = await fs.open(dirname(config.locatorFile), 'r');
      try { await parent.sync(); } finally { await parent.close(); }
    } })
    : transfers.recoverDownloadReceipt(locator!.selection, locator!.binding, options);
  const value = await handle.done;
  if (mode === 'recover-cleanup') await LocalDownload.cleanupTerminal(locator!.selection, locator!.binding);
  result = { kind: 'result', ok: true, task: value.task, receipt: value.receipt,
    receiptAcknowledged: value.receiptAcknowledged, progress: handle.snapshot(), counts, cleaned: mode === 'recover-cleanup' };
} catch (error) {
  const code = (error as { code?: unknown })?.code;
  result = { kind: 'result', ok: false, code: typeof code === 'string' ? code : 'TEST_CLIENT_FAILED', counts };
} finally {
  session.disconnect(); await transfers.close(); await hashes.close();
}
process.send(result);
process.disconnect();
