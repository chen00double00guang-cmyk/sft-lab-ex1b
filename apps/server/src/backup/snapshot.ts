import { randomUUID } from 'node:crypto';
import { MUTEX_FILE, PrivateFileMutex } from '../file-mutex.js';
import { lstatSync, renameSync, rmdirSync, type Stats } from 'node:fs';
import { isAbsolute, join, relative, sep } from 'node:path';
import { parseStrictJson } from '../../../../packages/protocol/src/strict-json.js';
import { loadServerConfig } from '../../../../packages/config/src/config.js';
import { identifier, integer, object } from '../db/validation.js';
import { auditArchiveProof } from '../db/audit-archive.js';
import type { ReceiptCheckpoint } from '../admin/receipts.js';
import { PrivateTree, same, sha256, unsafe } from './files.js';
import { backupMetadata, inspectMetadata } from './metadata.js';
import { BackupError, SNAPSHOT_KEEP, SNAPSHOT_MANIFEST_BYTES, SNAPSHOT_MAX_BYTES, SNAPSHOT_MAX_FILES,
  type SnapshotRequest, type BackupResult, type SnapshotEntry, type SnapshotManifest, type SnapshotSummary } from './types.js';

const uuid = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', names = new RegExp(`^(?:${uuid}|\\.partial-${uuid})$`);
const leaf = new RegExp(`^(?:data/metadata/metadata\\.db|data/metadata/(?:audit|wal)-pressure\\.json|data/security-reference\\.json|config/server\\.json|data/metadata/audit-archives/${uuid}\\.jsonl|data/objects/[0-9a-f]{2}/${uuid}|data/staging/${uuid}\\.part)$`);
const json = (value: unknown) => Buffer.from(JSON.stringify(value) + '\n');
const missing = (error: unknown) => (error as NodeJS.ErrnoException | null)?.code === 'ENOENT';
function invalid(): never { throw new BackupError('BACKUP_INVALID_SNAPSHOT'); }
function checkpoint(input: unknown): ReceiptCheckpoint {
  const value = object(input, ['ledgerId', 'sequence', 'hash']), sequence = integer(value.sequence, 0, 4096);
  if (typeof value.hash !== 'string' || !/^[0-9a-f]{64}$/.test(value.hash) || sequence === 0 && value.hash !== '0'.repeat(64)) invalid();
  return { ledgerId: identifier(value.ledgerId), sequence, hash: value.hash };
}
function manifest(input: unknown): SnapshotManifest {
  const value = object(input, ['version', 'snapshotId', 'createdAtMs', 'databaseSchema', 'securityCheckpoint', 'objectCount', 'uploadCount', 'totalBytes', 'entries']);
  if (value.version !== 1 || value.databaseSchema !== 8 || !Array.isArray(value.entries) || value.entries.length < 3 || value.entries.length > SNAPSHOT_MAX_FILES) invalid();
  const entries: SnapshotEntry[] = value.entries.map(raw => {
    const entry = object(raw, ['path', 'bytes', 'sha256']);
    if (typeof entry.path !== 'string' || !leaf.test(entry.path) || typeof entry.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(entry.sha256)) invalid();
    return { path: entry.path, bytes: integer(entry.bytes, 0, SNAPSHOT_MAX_BYTES), sha256: entry.sha256 };
  });
  if (entries.some((entry, index) => index > 0 && entries[index - 1]!.path >= entry.path)) invalid();
  if (['data/metadata/metadata.db', 'data/security-reference.json', 'config/server.json'].some(path => !entries.some(entry => entry.path === path))) invalid();
  const totalBytes = integer(value.totalBytes, 0, SNAPSHOT_MAX_BYTES);
  if (entries.reduce((sum, entry) => sum + entry.bytes, 0) !== totalBytes) invalid();
  return { version: 1, snapshotId: identifier(value.snapshotId), createdAtMs: integer(value.createdAtMs, 0, Number.MAX_SAFE_INTEGER), databaseSchema: 8,
    securityCheckpoint: checkpoint(value.securityCheckpoint), objectCount: integer(value.objectCount, 0, SNAPSHOT_MAX_FILES),
    uploadCount: integer(value.uploadCount, 0, 200), totalBytes, entries };
}
function encodeManifest(value: SnapshotManifest): Buffer {
  const { entries, ...header } = value;
  return Buffer.concat([json({ kind: 'snapshot', ...header }), ...entries.map(entry => json({ kind: 'file', ...entry }))]);
}
function decodeManifest(bytes: Buffer): SnapshotManifest {
  try {
    if (!bytes.length || bytes.at(-1) !== 10) invalid(); const lines = bytes.toString('utf8').split('\n'); lines.pop();
    if (lines.length < 4 || lines.length > SNAPSHOT_MAX_FILES + 1 || lines.some(line => Buffer.byteLength(line) > 1024)) invalid();
    const header = object(parseStrictJson(Buffer.from(lines.shift()!), { maxBytes: 1024, maxDepth: 4, maxNodes: 32 }),
      ['kind', 'version', 'snapshotId', 'createdAtMs', 'databaseSchema', 'securityCheckpoint', 'objectCount', 'uploadCount', 'totalBytes']);
    if (header.kind !== 'snapshot') invalid(); const { kind: _kind, ...fields } = header;
    const entries = lines.map(line => {
      const entry = object(parseStrictJson(Buffer.from(line), { maxBytes: 1024, maxDepth: 2, maxNodes: 8 }), ['kind', 'path', 'bytes', 'sha256']);
      if (entry.kind !== 'file') invalid(); const { kind: _kind, ...fields } = entry; return fields;
    });
    const value = manifest({ ...fields, entries }); if (!encodeManifest(value).equals(bytes)) invalid(); return value;
  } catch { return invalid(); }
}
function reference(bytes: Buffer, expected: ReceiptCheckpoint): void {
  const value = object(parseStrictJson(bytes), ['version', 'ledgerId']); if (value.version !== 1 || value.ledgerId !== expected.ledgerId) invalid();
}
function summary(value: SnapshotManifest, manifestSha256: string): SnapshotSummary {
  return { snapshotId: value.snapshotId, createdAtMs: value.createdAtMs, files: value.entries.length, bytes: value.totalBytes,
    objects: value.objectCount, uploads: value.uploadCount, manifestSha256 };
}
function marker(tree: PrivateTree, path: string): void {
  const kind = path.endsWith('audit-pressure.json') ? 'AUDIT_BLOCKED' : 'WAL_LIMIT';
  if (!tree.read(path, 128).equals(json({ version: 1, reason: kind }))) invalid();
}
interface Verified { manifest: SnapshotManifest; summary: SnapshotSummary; identities: Map<string, Stats>; directories: string[] }
/** Independent rereads include every payload leaf, metadata recipe and archive
 * completion digest. Extra leaves/directories are not silently ignored.
 */
export function verifySnapshot(tree: PrivateTree, snapshotId: string): Verified {
  identifier(snapshotId); const bytes = tree.read('manifest.jsonl', SNAPSHOT_MANIFEST_BYTES);
  const value = decodeManifest(bytes); if (value.snapshotId !== snapshotId) invalid();
  const digest = sha256(bytes), complete = json({ version: 1, snapshotId, manifestSha256: digest });
  if (!complete.equals(tree.read('COMPLETE.json', 256))) invalid();
  const expected = new Set(['manifest.jsonl', 'COMPLETE.json', ...value.entries.map(entry => entry.path)]), directories = new Set<string>();
  for (const path of expected) { const parts = path.split('/'); parts.pop(); while (parts.length) { directories.add(parts.join('/')); parts.pop(); } }
  const found = new Set<string>(), identities = new Map<string, Stats>();
  function walk(path = ''): void {
    for (const name of tree.names(path)) {
      const entry = path ? `${path}/${name}` : name; if (found.size > SNAPSHOT_MAX_FILES + 2) invalid();
      const info = lstatSync(join(tree.path, entry));
      if (info.isDirectory()) { if (!directories.has(entry)) invalid(); walk(entry); }
      else { if (!expected.has(entry)) invalid(); identities.set(entry, tree.identity(entry)); found.add(entry); }
    }
  }
  walk(); if (found.size !== expected.size) invalid();
  for (const entry of value.entries) {
    const actual = tree.digest(entry.path); if (actual.bytes !== entry.bytes || actual.sha256 !== entry.sha256) invalid();
    if (entry.path.includes('/audit-archives/')) auditArchiveProof(tree.read(entry.path, 1024 ** 2), entry.path.split('/').at(-1)!.slice(0, -6));
    if (entry.path.endsWith('-pressure.json')) marker(tree, entry.path);
  }
  reference(tree.read('data/security-reference.json', 256), value.securityCheckpoint);
  const recipe = inspectMetadata(tree), lookup = new Map(value.entries.map(entry => [entry.path, entry]));
  if (recipe.objects.length !== value.objectCount || recipe.uploads.length !== value.uploadCount) invalid();
  const referenced = [...recipe.objects, ...recipe.uploads];
  for (const file of referenced) { const entry = lookup.get(`data/${file.path}`); if (!entry || entry.bytes !== file.bytes || entry.sha256 !== file.sha256) invalid(); }
  if (value.entries.filter(entry => entry.path.startsWith('data/objects/') || entry.path.startsWith('data/staging/')).length !== referenced.length) invalid();
  for (const path of expected) { const before = identities.get(path)!, after = tree.identity(path);
    if (!same(before, after) || before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs) unsafe(); }
  tree.check(); return { manifest: value, summary: summary(value, digest), identities, directories: [...directories].sort((a, b) => b.length - a.length) };
}
function openRepository(path: string): PrivateTree {
  try { return new PrivateTree(path, true); }
  catch (error) { if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error; return new PrivateTree(path); }
}
function mutexFor(root: PrivateTree): PrivateFileMutex {
  root.check();
  try { return PrivateFileMutex.acquire(join(root.path, MUTEX_FILE)); }
  catch (error) {
    if ((error as { code?: string }).code === 'MUTEX_IN_USE') throw new BackupError('BACKUP_IN_USE');
    return unsafe();
  }
}
function closeMutex(mutex: PrivateFileMutex | undefined): void {
  try { mutex?.close(); } catch { throw new BackupError('BACKUP_CLOSE_UNCERTAIN'); }
}
function acquire(root: PrivateTree): Stats {
  for (let attempt = 0; attempt < 2; attempt++) {
    try { root.write('owner.lock', json({ pid: process.pid, token: randomUUID(), version: 2 })); return root.identity('owner.lock'); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
      const before = root.identity('owner.lock'), value = object(parseStrictJson(root.read('owner.lock', 256)), ['pid', 'token'], ['version']); identifier(value.token);
      const pid = integer(value.pid, 1, 0x7fffffff);
      if (value.version !== undefined && value.version !== 2) unsafe();
      if (value.version === undefined) {
        try { process.kill(pid, 0); throw new BackupError('BACKUP_IN_USE'); }
        catch (probe) { if ((probe as NodeJS.ErrnoException).code !== 'ESRCH') throw probe; }
      }
      root.remove('owner.lock', before);
    }
  }
  throw new BackupError('BACKUP_IN_USE');
}
function snapshotNames(root: PrivateTree): string[] {
  const all = root.names().filter(name => name !== MUTEX_FILE); if (all.length > 65 || all.some(name => name !== 'owner.lock' && !names.test(name))) unsafe();
  const ids = all.filter(name => name !== 'owner.lock').map(name => name.replace(/^\.partial-/, ''));
  if (new Set(ids).size !== ids.length) unsafe();
  for (const name of all.filter(name => name !== 'owner.lock')) { const tree = new PrivateTree(join(root.path, name)); tree.close(); }
  return all.filter(name => name !== 'owner.lock' && !name.startsWith('.partial-'));
}
function prune(root: PrivateTree): { pruned: number; blocked: boolean } {
  const valid: { name: string; created: number }[] = []; let blocked = false, pruned = 0;
  for (const name of snapshotNames(root)) {
    const tree = new PrivateTree(join(root.path, name));
    try { valid.push({ name, created: verifySnapshot(tree, name).manifest.createdAtMs }); }
    catch (error) { if (error instanceof BackupError && error.code === 'BACKUP_CLOSE_UNCERTAIN') throw error; blocked = true; } finally { tree.close(); }
  }
  valid.sort((a, b) => b.created - a.created || b.name.localeCompare(a.name));
  for (const { name } of valid.slice(SNAPSHOT_KEEP)) {
    let tree = new PrivateTree(join(root.path, name));
    try {
      verifySnapshot(tree, name); const before = lstatSync(tree.path); tree.close(); root.check();
      const partial = join(root.path, `.partial-${name}`);
      try { lstatSync(partial); unsafe(); } catch (error) { if (!missing(error)) throw error; }
      renameSync(join(root.path, name), partial); root.sync(); tree = new PrivateTree(partial);
      if (!same(before, lstatSync(partial))) unsafe(); const verified = verifySnapshot(tree, name);
      for (const [path, identity] of verified.identities) tree.remove(path, identity);
      tree.check();
      // Close directory descriptors before removing the now-empty directories.
      tree.close(); root.check();
      for (const path of verified.directories) rmdirSync(join(partial, path));
      rmdirSync(partial); root.sync(); pruned++;
    } catch (error) { if (error instanceof BackupError && error.code === 'BACKUP_CLOSE_UNCERTAIN') throw error; blocked = true; }
    finally { tree.close(); }
  }
  return { pruned, blocked };
}
function disjoint(parent: string, child: string): boolean {
  const path = relative(parent, child); return path !== '' && (path === '..' || path.startsWith(`..${sep}`) || isAbsolute(path));
}
async function create(root: PrivateTree, request: Extract<SnapshotRequest, { command: 'create' }>): Promise<BackupResult> {
  if (!disjoint(request.dataDir, root.path) || !disjoint(root.path, request.dataDir)
    || request.config.securityStateDir && (!disjoint(request.config.securityStateDir, root.path) || !disjoint(root.path, request.config.securityStateDir))) unsafe();
  if (root.names().filter(name => name !== MUTEX_FILE).length >= 65) throw new BackupError('BACKUP_LIMIT'); snapshotNames(root);
  const source = new PrivateTree(request.dataDir), snapshotId = randomUUID(), partial = `.partial-${snapshotId}`;
  let tree: PrivateTree | undefined;
  try {
    const cp = checkpoint(request.checkpoint); reference(source.read('security-reference.json', 256), cp);
    if (source.names('quarantine').length) throw new BackupError('BACKUP_SOURCE_UNHEALTHY');
    tree = new PrivateTree(join(root.path, partial), true); root.sync();
    let totalBytes = 0;
    const entries: SnapshotEntry[] = [], add = (entry: SnapshotEntry) => {
      entries.push(entry); totalBytes += entry.bytes; if (entries.length > SNAPSHOT_MAX_FILES || totalBytes > SNAPSHOT_MAX_BYTES) throw new BackupError('BACKUP_LIMIT');
    };
    const selected = await backupMetadata(source, tree); add(tree.digest('data/metadata/metadata.db'));
    const configBytes = json(request.config); if (configBytes.length > 16384) throw new BackupError('BACKUP_LIMIT'); tree.write('config/server.json', configBytes);
    const config = await loadServerConfig(join(tree.path, 'config/server.json')); if (config.dataDir !== request.dataDir) throw new BackupError('BACKUP_CONFIG_MISMATCH');
    add(tree.digest('config/server.json')); add(source.copy('security-reference.json', tree, 'data/security-reference.json'));
    for (const file of [...selected.objects, ...selected.uploads]) add(source.copy(file.path, tree, `data/${file.path}`, file));
    const archives = source.names('metadata/audit-archives'); if (archives.length > 4096) throw new BackupError('BACKUP_LIMIT');
    for (const name of archives.sort()) {
      if (!new RegExp(`^${uuid}\\.jsonl$`).test(name)) throw new BackupError('BACKUP_SOURCE_UNHEALTHY');
      const path = `metadata/audit-archives/${name}`; auditArchiveProof(source.read(path, 1024 ** 2), name.slice(0, -6)); add(source.copy(path, tree, `data/${path}`));
    }
    for (const name of ['audit', 'wal']) {
      const path = `metadata/${name}-pressure.json`;
      try { source.identity(path); } catch (error) { if (missing(error)) continue; throw error; }
      marker(source, path); add(source.copy(path, tree, `data/${path}`));
    }
    entries.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
    const value: SnapshotManifest = { version: 1, snapshotId, createdAtMs: Date.now(), databaseSchema: 8, securityCheckpoint: cp,
      objectCount: selected.objects.length, uploadCount: selected.uploads.length, totalBytes: entries.reduce((sum, entry) => sum + entry.bytes, 0), entries };
    const bytes = encodeManifest(value); if (bytes.length > SNAPSHOT_MANIFEST_BYTES) throw new BackupError('BACKUP_LIMIT');
    tree.write('manifest.jsonl', bytes); tree.write('COMPLETE.json', json({ version: 1, snapshotId, manifestSha256: sha256(bytes) }));
    const verified = verifySnapshot(tree, snapshotId); tree.sync(); source.check(); tree.close(); tree = undefined;
    source.close();
    root.check(); try { lstatSync(join(root.path, snapshotId)); unsafe(); } catch (error) { if (!missing(error)) throw error; }
    renameSync(join(root.path, partial), join(root.path, snapshotId)); root.sync();
    return { snapshot: verified.summary, retention: prune(root) };
  } finally { try { tree?.close(); } finally { source.close(); } }
}

/** Hold the existing repository lock and source identities throughout an
 * offline reader. A partial directory can never be selected by UUID here. */
export async function withVerifiedSnapshot<T>(path: string, snapshotId: string, read: (tree: PrivateTree, verified: Verified) => Promise<T>): Promise<T> {
  identifier(snapshotId); const root = new PrivateTree(path); let lock: Stats | undefined, tree: PrivateTree | undefined, mutex: PrivateFileMutex | undefined;
  try {
    mutex = mutexFor(root); lock = acquire(root); snapshotNames(root); tree = new PrivateTree(join(path, snapshotId));
    const verified = verifySnapshot(tree, snapshotId), result = await read(tree, verified);
    for (const [path, before] of verified.identities) { const after = tree.identity(path);
      if (!same(before, after) || before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs) unsafe(); }
    tree.check(); return result;
  } finally { try { tree?.close(); } finally { try { if (lock) root.remove('owner.lock', lock); } finally { try { root.close(); } finally { closeMutex(mutex); } } } }
}

export async function executeBackup(request: SnapshotRequest): Promise<BackupResult> {
  const root = openRepository(request.root); let lock: Stats | undefined, mutex: PrivateFileMutex | undefined;
  try {
    mutex = mutexFor(root); lock = acquire(root);
    switch (request.command) {
      case 'create': return await create(root, request);
      case 'verify': {
        identifier(request.snapshotId); snapshotNames(root); const tree = new PrivateTree(join(root.path, request.snapshotId));
        try { return verifySnapshot(tree, request.snapshotId).summary; } finally { tree.close(); }
      }
      case 'prune': return prune(root);
      default: throw new BackupError('BACKUP_BAD_INPUT');
    }
  } finally { try { if (lock) root.remove('owner.lock', lock); } finally { try { root.close(); } finally { closeMutex(mutex); } } }
}
