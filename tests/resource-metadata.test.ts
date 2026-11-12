import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { test } from 'node:test';
import { build } from 'esbuild';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { SftServer, type ServerOptions } from '../apps/server/src/server.js';
import { SessionClient } from '../packages/client/src/session.js';
import { TransferClient } from '../packages/client/src/transfers.js';
import { encodeStrictJson } from '../packages/protocol/src/index.js';
import { PasswordService, createClientTrust } from '../packages/security/src/index.js';
import { SourceFile } from '../packages/storage/src/client-files.js';
import { HashPool } from '../packages/storage/src/hash-pool.js';
import { createTlsFixture } from './helpers/tls-fixture.js';

test('minimum 8KiB metadata preserves worst-case escaped credentials and long-name cursor pagination over real TLS', { timeout: 20_000 }, async t => {
  const tls = await createTlsFixture();
  const cleanup: Array<() => void | Promise<void>> = [];
  t.after(async () => {
    try {
      const failures: unknown[] = [];
      for (const close of cleanup.reverse()) {
        try { await close(); } catch (error) { failures.push(error); }
      }
      if (failures.length) throw new AggregateError(failures, 'Metadata fixture cleanup failed');
    } finally { await tls.cleanup(); }
  });
  await build({ entryPoints: { database: 'apps/server/src/db/worker.ts', hash: 'packages/storage/src/hash-worker.ts' },
    outdir: tls.directory, outExtension: { '.js': '.mjs' }, bundle: true, platform: 'node', format: 'esm', target: 'node24', packages: 'external' });
  const workerUrl = pathToFileURL(join(tls.directory, 'database.mjs'));
  const hashWorkerUrl = pathToFileURL(join(tls.directory, 'hash.mjs'));
  const dataDir = join(tls.directory, 'data');
  const db = new DatabaseClient(join(dataDir, 'metadata', 'metadata.db'), { workerUrl, resources: { maxInboundMetadataBytes: 8192 } });
  cleanup.push(() => db.close());

  // Disposable fixture only. Every NUL is one legal password byte but becomes
  // six JSON bytes; quotes also maximize the 64-byte username's JSON escaping.
  const username = '"'.repeat(64), password = '\u0000'.repeat(1024);
  assert.equal(Buffer.byteLength(username), 64); assert.equal(Buffer.byteLength(password), 1024);
  const authMetadataBytes = encodeStrictJson({ username, password }).byteLength;
  assert(authMetadataBytes > 6 * 1024 && authMetadataBytes < 8192);
  const passwords = new PasswordService(), passwordBytes = Buffer.from(password);
  let credential: Awaited<ReturnType<PasswordService['hash']>>;
  try { credential = await passwords.hash(passwordBytes); }
  finally { passwordBytes.fill(0); passwords.close(); }
  const user = await db.call('users.create', { username, credential });
  const root = await db.call('directories.create', { parentId: null, name: 'metadata-boundary' });
  await db.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId, resourceKind: 'directory', resourceId: root.dirId,
    actions: ['LIST', 'READ', 'WRITE'], effect: 'ALLOW', inherit: true }] });
  const logs: Array<Parameters<NonNullable<ServerOptions['log']>>[0]> = [];
  const server = new SftServer({ database: db, identity: tls, dataDir, hashWorkerUrl, port: 0, log: entry => logs.push(entry) });
  cleanup.push(() => server.stop());
  const address = await server.start(), session = new SessionClient();
  cleanup.push(() => session.disconnect());
  await session.connect({ ...address, servername: 'localhost', trust: createClientTrust({ ca: tls.ca, crl: tls.validCrl }) });
  const authenticated = await session.loginPassword(username, password);
  assert.equal(authenticated.state, 'authenticated'); assert.equal(authenticated.user?.userId, user.userId);
  assert.equal(authenticated.user?.username, username);
  const connectionId = authenticated.connectionId; assert(connectionId);
  assert.equal(server.stats().authentication.authenticated, 1);

  const hashes = new HashPool({ workerUrl: hashWorkerUrl }), transfers = new TransferClient(session);
  cleanup.push(() => hashes.close()); cleanup.push(() => transfers.close());
  const sourcePath = join(tls.directory, 'empty-source');
  await fs.writeFile(sourcePath, new Uint8Array(), { mode: 0o600 });
  const sourceStat = await fs.lstat(sourcePath, { bigint: true });
  const names = ['"'.repeat(255), 'z-after-long-name'];
  const fileIds: string[] = [];
  for (const name of names) {
    const source = await SourceFile.open(sourcePath, { dev: String(sourceStat.dev), ino: String(sourceStat.ino) });
    const task = await transfers.upload(source, root.dirId, name, { hashPool: hashes }).done;
    assert.equal(task.state, 'COMPLETED'); assert(task.file); assert.equal(task.file.name, name);
    fileIds.push(task.file.fileId);
  }
  const first = await session.listDirectory({ dirId: root.dirId, limit: 1 });
  assert.equal(first.entries.length, 1);
  const firstEntry = first.entries[0]; assert(firstEntry?.kind === 'file');
  assert.equal(firstEntry.file.fileId, fileIds[0]); assert.equal(firstEntry.file.name, names[0]);
  assert(first.nextCursor);
  const nextRequest = { dirId: root.dirId, cursor: first.nextCursor, limit: 1 };
  const nextMetadataBytes = encodeStrictJson(nextRequest).byteLength;
  // This exact server-issued cursor previously exceeded a permitted 1KiB limit.
  assert(nextMetadataBytes > 1024 && nextMetadataBytes < 8192);
  const second = await session.listDirectory(nextRequest);
  assert.equal(second.entries.length, 1); assert.equal(second.nextCursor, null);
  const secondEntry = second.entries[0]; assert(secondEntry?.kind === 'file');
  assert.equal(secondEntry.file.fileId, fileIds[1]); assert.equal(secondEntry.file.name, names[1]);
  assert.equal(session.snapshot().connectionId, connectionId); assert.equal(session.snapshot().state, 'authenticated');
  assert.equal(server.stats().authentication.authenticated, 1);
  assert(!logs.some(entry => entry.event === 'CONNECTION_CLOSED'));
  assert(!JSON.stringify(logs).includes(JSON.stringify(password).slice(1, -1)));
  t.diagnostic(JSON.stringify({ transport: 'real verified TLS', metadataBudgetBytes: db.resources.maxInboundMetadataBytes,
    passwordUtf8Bytes: Buffer.byteLength(password), authMetadataBytes, leafNameUtf8Bytes: Buffer.byteLength(names[0]!),
    cursorBytes: Buffer.byteLength(first.nextCursor), nextMetadataBytes, pagesRead: 2, filesPublished: fileIds.length,
    sameAuthenticatedConnection: true }));
});
