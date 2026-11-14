// Transparent TCP capture: no TLS termination and no key export.
import { createServer, connect } from 'node:net';
import { Transform } from 'node:stream';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { context, assert, fs, join, SessionClient, TransferClient, fileSha, until } from './common.mjs';
import { connectVerifiedTls } from '../../packages/security/src/index.js';

const pointer = process.env.SFT_ACCEPTANCE_CONTEXT_FILE ?? '.runtime/g5e-current-context.txt';
const c = await context((await fs.readFile(pointer, 'utf8')).trim());
const startedAt = new Date().toISOString(), flows = [], live = new Set();
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const capture = chunks => new Transform({ transform(bytes, _encoding, callback) { chunks.push(Buffer.from(bytes)); callback(null, bytes); } });
const proxy = createServer(client => {
  const upstream = connect({ host: c.profile.host, port: c.profile.port });
  const flow = { id: flows.length + 1, clientToServer: [], serverToClient: [] };
  flows.push(flow); live.add(client); live.add(upstream);
  client.on('error', () => upstream.destroy()); upstream.on('error', () => client.destroy());
  client.on('close', () => { live.delete(client); upstream.destroy(); });
  upstream.on('close', () => { live.delete(upstream); client.destroy(); });
  client.pipe(capture(flow.clientToServer)).pipe(upstream);
  upstream.pipe(capture(flow.serverToClient)).pipe(client);
});
const canary = Buffer.from(`SFT-S01-PLAINTEXT-CANARY-${randomBytes(32).toString('hex')}`);
const content = randomBytes(1024 ** 2 + 123);
for (let offset = 4096; offset + canary.length < content.length; offset += 65536) canary.copy(content, offset);
const password = Buffer.from(c.accounts[0].password), sourcePath = join(c.directory, `network-${randomUUID()}.bin`);
let stop, outcome;
try {
  await c.start();
  proxy.listen(0, '127.0.0.1'); await once(proxy, 'listening');
  const port = proxy.address().port;
  const options = { host: '127.0.0.1', port, servername: c.profile.servername, trust: c.trust };
  const probe = await connectVerifiedTls(options);
  const negotiatedProtocol = probe.getProtocol(); assert.equal(negotiatedProtocol, 'TLSv1.3');
  probe.destroy();
  const session = new SessionClient(undefined, { enableResume: true, enableKeyAuth: true });
  const peer = { session, engine: new TransferClient(session) }; c.peers.add(peer);
  await session.connect(options); await session.loginPassword(c.accounts[0].username, c.accounts[0].password);
  const connectionId = session.snapshot().connectionId;
  await fs.writeFile(sourcePath, content, { flag: 'wx', mode: 0o600 });
  const expectedSha256 = sha(content), dirId = session.snapshot().roots[0].dirId;
  const uploaded = await peer.engine.upload(await c.openSource(sourcePath), dirId, `网络观察-${randomUUID()}.bin`, { hashPool: c.hashes }).done;
  assert.equal(uploaded.state, 'COMPLETED'); assert.equal(uploaded.file.sha256, expectedSha256);
  assert.equal(await c.objectDigest(uploaded.file.objectId), expectedSha256);
  const selection = await c.selection('network-observation');
  const downloaded = await peer.engine.download(uploaded.file, selection, { hashPool: c.hashes, profileId: c.profile.id, serverIdentity: session.acquireTransferChannel().serverIdentity }).done;
  assert.equal(downloaded.task.state, 'COMPLETED'); assert.equal(downloaded.receiptAcknowledged, true);
  assert.equal(await fileSha(selection.destinationPath), expectedSha256);
  await c.disconnect(peer); await until(() => live.size === 0);
  await new Promise(resolve => proxy.close(resolve));
  const observations = []; assert.equal(flows.length, 2);
  for (const flow of flows) for (const direction of ['clientToServer', 'serverToClient']) {
    const bytes = Buffer.concat(flow[direction]), records = {};
    let offset = 0;
    while (offset < bytes.length) {
      assert(offset + 5 <= bytes.length, 'TLS_RECORD_HEADER_TRUNCATED');
      const length = bytes.readUInt16BE(offset + 3), type = bytes[offset];
      assert([20, 21, 22, 23].includes(type)); assert.equal(bytes[offset + 1], 3);
      assert(offset + 5 + length <= bytes.length, 'TLS_RECORD_BODY_TRUNCATED');
      records[type] = (records[type] ?? 0) + 1; offset += 5 + length;
    }
    if (flow.id === 2) assert(records[23] > 0);
    const absent = { password: !bytes.includes(password), fileCanary: !bytes.includes(canary), applicationMagic: !bytes.includes(Buffer.from('SFT1')), controlUsernameField: !bytes.includes(Buffer.from('"username":')) };
    assert(Object.values(absent).every(Boolean));
    await fs.writeFile(join(c.directory, `tls-flow-${flow.id}-${direction}.bin`), bytes, { mode: 0o600 });
    observations.push({ flow: flow.id, purpose: flow.id === 1 ? 'verified-protocol-probe' : 'authenticated-upload-and-download', direction, bytes: bytes.length, sha256: sha(bytes), tlsRecordsByOuterContentType: records, absent });
  }
  stop = await c.stop();
  outcome = { schemaVersion: 1, stage: 'G5-E-S01', status: 'passed', startedAt, finishedAt: new Date().toISOString(), imageId: c.imageId,
    method: 'Transparent loopback TCP relay forwards unchanged TLS bytes in both directions; no TLS termination, session-key export or application plaintext hook. Separate verified TLS probe observes negotiated protocol; authenticated transfer uses the same relay and server profile.',
    negotiatedProtocol, connectionId, flows: observations,
    transfer: { bytes: content.length, sha256: expectedSha256, uploadedObjectIndependentlyHashed: true, downloadedFileIndependentlyHashed: true, downloadReceiptAcknowledged: true },
    canary: { length: canary.length, sha256: sha(canary), repetitionsInSource: 16 },
    scope: 'This controlled session only: complete password, repeated random file canary, SFT1 magic and username control field were absent from captured raw TCP payloads. This substring observation is not a general proof of secrecy. TLS record lengths, timing and ClientHello metadata remain observable. Raw bytes, passwords and fixtures remain private and are excluded from deliverables.', stop };
  await c.record('tls-observation-evidence', outcome);
  console.log(JSON.stringify({ status: outcome.status, bytes: content.length, protocol: negotiatedProtocol, captureBytes: observations.reduce((n, v) => n + v.bytes, 0) }));
} finally {
  for (const socket of live) socket.destroy(); proxy.close();
  await c.close(); password.fill(0); canary.fill(0); content.fill(0);
}
