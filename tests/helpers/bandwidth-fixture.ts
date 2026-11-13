import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { createReadStream } from 'node:fs';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { DatabaseClient } from '../../apps/server/src/db/client.js';
import type { PublicUser } from '../../apps/server/src/db/types.js';
import { SftServer } from '../../apps/server/src/server.js';
import { TransferCoordinator } from '../../apps/server/src/transfers/coordinator.js';
import { SessionClient } from '../../packages/client/src/session.js';
import { TransferClient, type UploadProgress } from '../../packages/client/src/transfers.js';
import { MessageType, type TransferFile } from '../../packages/protocol/src/index.js';
import { createClientTrust, PasswordService } from '../../packages/security/src/index.js';
import { SourceFile } from '../../packages/storage/src/client-files.js';
import { HashPool } from '../../packages/storage/src/hash-pool.js';
import { ServerFiles, writeAll } from '../../packages/storage/src/server-files.js';
import { WireConnection } from '../../packages/transport/src/connection.js';
import { createTlsFixture } from './tls-fixture.js';

export async function fileSha256(path: string): Promise<string> {
  const hash = createHash('sha256'); for await (const bytes of createReadStream(path)) hash.update(bytes); return hash.digest('hex');
}
export async function createBandwidthFixture(options: { bytes?: number; rates?: number[]; maxPayloadBytes?: number; retain?: boolean } = {}) {
  const tls = await createTlsFixture(), directory = await fs.mkdtemp(resolve('.runtime/e04-tls-')), dataDir = join(directory, 'data');
  await build({ entryPoints: { db: 'apps/server/src/db/worker.ts', hash: 'packages/storage/src/hash-worker.ts' }, outdir: directory,
    outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  const db = new DatabaseClient(join(dataDir, 'metadata/metadata.db'), { workerUrl: pathToFileURL(join(directory, 'db.mjs')),
    resources: { maxPayloadBytes: options.maxPayloadBytes ?? 65536 } });
  const passwords = new PasswordService(), password = randomBytes(24).toString('base64url');
  const credential = await passwords.hash(Buffer.from(password)); passwords.close();
  const users: PublicUser[] = [];
  for (const [index, rate] of (options.rates ?? [4 * 1024 ** 2]).entries()) users.push(await db.call('users.create',
    { username: `bandwidth-${index}`, credential, uploadBps: rate, downloadBps: rate }));
  const root = await db.call('directories.create', { parentId: null, name: '带宽验收' });
  for (const user of users) await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory',
    resourceId: root.dirId, actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  const size = options.bytes ?? 524411, files = await ServerFiles.open(dataDir), actor = { userId: users[0]!.userId, expectedAuthVersion: 1, connectionId: randomUUID() };
  const sourcePath = join(directory, 'source.bin'), source = await fs.open(sourcePath, 'wx', 0o600), hash = createHash('sha256');
  try {
    const block = Buffer.alloc(1024 * 1024, 0x6d);
    for (let offset = 0; offset < size;) { const bytes = block.subarray(0, Math.min(block.length, size - offset));
      await writeAll(source, bytes, offset); hash.update(bytes); offset += bytes.length; }
    await source.sync();
  } finally { await source.close(); }
  const digest = hash.digest('hex');
  // Trusted fixture setup uses the real durable publication primitives, outside measurement.
  const begun = await db.call('tasks.beginUpload', { ...actor, clientOperationId: randomUUID(), dirId: root.dirId,
    name: '固定下载源.bin', size: String(size), sha256: digest });
  const staging = await files.createStaging(begun.task.transferId);
  try { let offset = 0; for await (const value of createReadStream(sourcePath)) { const bytes = value as Buffer; await writeAll(staging, bytes, offset); offset += bytes.length; } await staging.sync(); }
  finally { await staging.close(); }
  const ready = await db.call('tasks.ready', { ...actor, transferId: begun.task.transferId }), lease = { ...actor, transferId: begun.task.transferId, leaseEpoch: ready.lease.leaseEpoch };
  await db.call('tasks.start', lease); await db.call('tasks.checkpoint', { ...lease, durableOffset: String(size), durablePrefixSha256: digest }); await db.call('tasks.verifying', lease);
  const proof = { verifiedSize: String(size), verifiedSha256: digest }, committing = await db.call('tasks.committing', { ...lease, ...proof });
  await files.publish(begun.task.transferId, committing.intent.objectId);
  const seed = await db.call('tasks.commitUpload', { ...lease, ...proof, objectId: committing.intent.objectId }); assert(seed.file);
  await files.removeStaging(seed.transferId); await db.call('tasks.cleanupComplete', { transferId: seed.transferId });
  const hashWorkerUrl = pathToFileURL(join(directory, 'hash.mjs')), hashes = new HashPool({ workerUrl: hashWorkerUrl });
  const server = new SftServer({ identity: tls, database: db, dataDir, hashWorkerUrl, port: 0, enableResume: true, enableKeyAuth: true, enableBandwidth: true });
  const address = await server.start(), sessions: SessionClient[] = [], engines: TransferClient[] = [];
  const traffic = new Map<string, { transferId: string; userId: string; connectionId: string; direction: 'upload' | 'download'; bytes: number }>();
  const serverWires = new WeakMap<WireConnection, { userId: string; connectionId: string }>();
  const idOf = (id: Uint8Array) => { const text = Buffer.from(id).toString('hex'); return `${text.slice(0, 8)}-${text.slice(8, 12)}-${text.slice(12, 16)}-${text.slice(16, 20)}-${text.slice(20)}`; };
  function count(id: Uint8Array, owner: { userId: string; connectionId: string }, direction: 'upload' | 'download', bytes: number): void {
    const transferId = idOf(id), value = traffic.get(transferId) ?? { transferId, ...owner, direction, bytes: 0 }; value.bytes += bytes; traffic.set(transferId, value);
  }
  const request = TransferCoordinator.prototype.request, incoming = TransferCoordinator.prototype.event, outgoing = WireConnection.prototype.event;
  TransferCoordinator.prototype.request = function(peer, frame) {
    const principal = peer.principal(); if (principal) serverWires.set(peer.wire, { userId: principal.userId, connectionId: peer.connectionId });
    return request.call(this, peer, frame);
  };
  TransferCoordinator.prototype.event = function(peer, frame) {
    const result = incoming.call(this, peer, frame), owner = serverWires.get(peer.wire);
    if (owner && frame.header.type === MessageType.DATA) count(frame.header.transferId, owner, 'upload', frame.payload.byteLength);
    return result;
  };
  WireConnection.prototype.event = async function(type, metadata, frame = {}) {
    await outgoing.call(this, type, metadata, frame); const owner = serverWires.get(this);
    if (owner && type === MessageType.DATA) count(frame.transferId!, owner, 'download', frame.payload!.byteLength);
  };
  async function connect(index = 0, onProgress?: (progress: UploadProgress) => void) {
    const session = new SessionClient(undefined, { enableResume: true, enableKeyAuth: true }); sessions.push(session);
    await session.connect({ ...address, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) });
    await session.loginPassword(users[index]!.username, password);
    const engine = new TransferClient(session, onProgress ? { onProgress } : {}); engines.push(engine);
    return { session, engine, user: users[index]!, connectionId: session.snapshot().connectionId! };
  }
  const identity = await fs.stat(sourcePath, { bigint: true }), parent = await fs.stat(directory, { bigint: true });
  const openSource = () => SourceFile.open(sourcePath, { dev: String(identity.dev), ino: String(identity.ino) });
  const upload = async (client: Awaited<ReturnType<typeof connect>>, name = `upload-${randomUUID()}.bin`) => client.engine.upload(await openSource(), root.dirId, name, { hashPool: hashes });
  const download = (client: Awaited<ReturnType<typeof connect>>, name = `download-${randomUUID()}.bin`) => {
    const destinationPath = join(directory, name), handle = client.engine.download(seed.file as TransferFile,
      { destinationPath, parentIdentity: { dev: String(parent.dev), ino: String(parent.ino) } },
      { profileId: randomUUID(), serverIdentity: client.session.acquireTransferChannel().serverIdentity!, hashPool: hashes });
    return { handle, destinationPath };
  };
  const snapshot = () => ({ at: performance.now(), atIso: new Date().toISOString(), traffic: [...traffic.values()].map(value => ({ ...value })) });
  async function close() {
    for (const session of sessions) session.disconnect();
    try { await Promise.allSettled(engines.map(engine => engine.close())); await server.stop(); await hashes.close(); await db.close(); }
    finally { TransferCoordinator.prototype.request = request; TransferCoordinator.prototype.event = incoming; WireConnection.prototype.event = outgoing;
      await tls.cleanup(); if (!options.retain) await fs.rm(directory, { recursive: true, force: true }); }
  }
  const serverConfig = { schemaVersion: 1, host: '127.0.0.1', port: address.port, dataDir,
    certFile: join(tls.directory, 'server.pem'), keyFile: join(tls.directory, 'server.key') };
  const stopLocalService = async () => { await server.stop(); await db.close(); };
  return { directory, dataDir, db, server, users, root, seed, size, digest, sourcePath, hashes, connect, upload, download,
    openSource, snapshot, close, serverConfig, stopLocalService };
}
