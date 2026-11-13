import type Database from 'better-sqlite3';
import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto';
import { ACTIONS, directoryPath, effectiveActions, validateRule, type AccessRule, type Action, type ResourcePath } from '../../../../packages/domain/src/access.js';
import { MAX_METADATA_BYTES } from '../../../../packages/protocol/src/constants.js';
import { createSuccessMetadata } from '../../../../packages/protocol/src/messages.js';
import { EMPTY_SHA256, normalizeName, type DirectoryEntry, type TransferFile } from '../../../../packages/protocol/src/transfer-messages.js';
import { DatabaseError, type CatalogAuthorization, type CatalogDirectory, type CatalogPage, type CatalogRoots } from './types.js';
import { identifier, integer, object } from './validation.js';

const MAX_DIRECTORIES = 10_000;
const MAX_RULES_PER_USER = 256;
const MAX_ROOTS = 20;
const SCAN_LIMIT = 200;
const CURSOR_TTL_MS = 5 * 60_000;
// Reserve the worst JSON escaping expansion of the protocol's 512-byte message.
const ENVELOPE_RESERVE = 6 * 512;
type DirectoryRow = { id: string; parent_id: string | null; name: string; name_key: string };
type FileRow = { id: string; dir_id: string; name: string; name_key: string; object_id: string; version: string; size: string; sha256: string; committed_at_ms: number };
type Candidate = DirectoryRow & FileRow & { kind: 0 | 1 };
type Position = { kind: number; name: string; id: string };
type Actor = { id: string; username: string; enabled: number; auth_version: number; acl_version: number };
type Context = { actor: Actor; rules: AccessRule[]; directories: Map<string, DirectoryRow | undefined> };

function name(value: unknown): string {
  try { return normalizeName(value); } catch { throw new DatabaseError('DB_BAD_REQUEST'); }
}
function directory(row: DirectoryRow): CatalogDirectory { return { dirId: row.id, parentId: row.parent_id, name: row.name }; }
export function asFile(row: FileRow): TransferFile {
  try {
    identifier(row.id); identifier(row.dir_id); identifier(row.object_id);
    if (name(row.name) !== row.name || row.name !== row.name_key
      || !/^[1-9][0-9]*$/.test(row.version) || BigInt(row.version) > 0xffffffffffffffffn
      || !/^(0|[1-9][0-9]*)$/.test(row.size) || BigInt(row.size) > 0xffffffffffffffffn
      || !/^[a-f0-9]{64}$/.test(row.sha256) || (row.size === '0' && row.sha256 !== EMPTY_SHA256)) throw new Error('Invalid file');
    integer(row.committed_at_ms, 0, Number.MAX_SAFE_INTEGER);
  } catch { throw new DatabaseError('DB_CORRUPT'); }
  return { fileId: row.id, dirId: row.dir_id, objectId: row.object_id, version: row.version,
    name: row.name, size: row.size, sha256: row.sha256, committedAtMs: row.committed_at_ms };
}

/** Private catalog; all resource paths are assembled from trusted persistent rows. */
export class CatalogStore {
  // Restart deliberately expires cursors. No unbounded cursor registry is needed.
  private readonly cursorKey = randomBytes(32);
  constructor(private readonly db: Database.Database, private readonly audit: (event: string, userId: string | null, code: string) => void,
    private readonly onAclChanged: (userId: string) => void = () => undefined,
    private readonly admitAcl: (previous: readonly AccessRule[], next: readonly AccessRule[]) => void = () => {}) {}

  private context(userId: string): Context {
    const actor = this.db.prepare('SELECT id,username,enabled,auth_version,acl_version FROM users WHERE id=?').get(userId) as Actor | undefined;
    if (!actor) throw new DatabaseError('DB_NOT_FOUND');
    const rows = this.db.prepare('SELECT * FROM acl_rules WHERE user_id=? LIMIT ?').all(userId, MAX_RULES_PER_USER + 1) as Array<{
      user_id: string; resource_kind: 'directory' | 'file'; resource_id: string; actions: string; effect: 'ALLOW' | 'DENY'; inherit: number;
    }>;
    if (rows.length > MAX_RULES_PER_USER) throw new DatabaseError('DB_CORRUPT');
    const rules = rows.map(row => {
      try {
        const rule: AccessRule = { userId: row.user_id, resourceKind: row.resource_kind, resourceId: row.resource_id,
          actions: JSON.parse(row.actions) as Action[], effect: row.effect, inherit: row.inherit === 1 };
        validateRule(rule); return rule;
      } catch { throw new DatabaseError('DB_CORRUPT'); }
    });
    return { actor, rules, directories: new Map() };
  }

  private authenticated(data: Record<string, unknown>): Context {
    const userId = identifier(data.userId), version = integer(data.expectedAuthVersion, 1, Number.MAX_SAFE_INTEGER);
    let context: Context;
    try { context = this.context(userId); }
    catch (error) { if (error instanceof DatabaseError && error.code === 'DB_NOT_FOUND') throw new DatabaseError('AUTH_REQUIRED'); throw error; }
    if (context.actor.enabled !== 1 || context.actor.auth_version !== version) throw new DatabaseError('AUTH_REQUIRED');
    return context;
  }

  private getDirectory(context: Context, id: string): DirectoryRow | undefined {
    if (!context.directories.has(id)) context.directories.set(id, this.db.prepare('SELECT id,parent_id,name,name_key FROM directories WHERE id=?').get(id) as DirectoryRow | undefined);
    return context.directories.get(id);
  }

  private path(context: Context, id: string): ResourcePath {
    try {
      const path = directoryPath(id, key => {
        const row = this.getDirectory(context, key);
        if (!row) return undefined;
        if (name(row.name) !== row.name || row.name_key !== row.name) throw new Error('Invalid directory');
        return row.parent_id;
      });
      // Depth counts the root itself: at most 32 directory nodes on any path.
      if (path.ancestorDirectoryIds.length >= 32) throw new Error('Deep directory');
      return path;
    } catch { throw new DatabaseError('DB_CORRUPT'); }
  }

  private actions(context: Context, path: ResourcePath): Action[] {
    try { return effectiveActions(context.actor.id, path, context.rules); }
    catch { throw new DatabaseError('DB_CORRUPT'); }
  }

  private rootsFor(context: Context): Array<{ dirId: string; name: string }> {
    const rows = this.db.prepare('SELECT id,parent_id,name,name_key FROM directories ORDER BY name_key COLLATE BINARY,id LIMIT ?').all(MAX_DIRECTORIES + 1) as DirectoryRow[];
    if (rows.length > MAX_DIRECTORIES) throw new DatabaseError('DB_CORRUPT');
    for (const row of rows) context.directories.set(row.id, row);
    const visible = new Set(rows.filter(row => this.actions(context, this.path(context, row.id)).includes('LIST')).map(row => row.id));
    const roots = rows.filter(row => visible.has(row.id) && (row.parent_id === null || !visible.has(row.parent_id)))
      .map(row => ({ dirId: row.id, name: row.name }));
    if (roots.length > MAX_ROOTS) throw new DatabaseError('ROOT_LIMIT');
    const auth = { ...createSuccessMetadata(), user: { userId: context.actor.id, username: context.actor.username }, roots,
      session: { authMethod: 'password', maxConnections: 2 } };
    if (Buffer.byteLength(JSON.stringify(auth)) + ENVELOPE_RESERVE > MAX_METADATA_BYTES) throw new DatabaseError('ROOT_LIMIT');
    return roots;
  }

  create(input: unknown): CatalogDirectory {
    const data = object(input, ['parentId', 'name']);
    const parentId = data.parentId === null ? null : identifier(data.parentId), normalized = name(data.name);
    return this.db.transaction(() => {
      const count = this.db.prepare('SELECT COUNT(*) AS count FROM directories').get() as { count: number };
      if (count.count >= MAX_DIRECTORIES) throw new DatabaseError('CATALOG_LIMIT');
      let ancestors: readonly string[] = [];
      if (parentId !== null) {
        const context = { actor: {} as Actor, rules: [], directories: new Map<string, DirectoryRow | undefined>() };
        if (!this.getDirectory(context, parentId)) throw new DatabaseError('DB_NOT_FOUND');
        const path = this.path(context, parentId);
        if (path.ancestorDirectoryIds.length >= 31) throw new DatabaseError('DIRECTORY_DEPTH_LIMIT');
        ancestors = [parentId, ...path.ancestorDirectoryIds];
      }
      const conflict = this.db.prepare(`SELECT 1 FROM directories WHERE parent_id IS ? AND name_key=?
        UNION ALL SELECT 1 FROM files WHERE dir_id=? AND name_key=? AND status='AVAILABLE'
        UNION ALL SELECT 1 FROM name_reservations WHERE dir_id=? AND name_key=? LIMIT 1`).get(parentId, normalized, parentId, normalized, parentId, normalized);
      if (conflict) throw new DatabaseError('DB_CONFLICT');
      const id = randomUUID();
      this.db.prepare('INSERT INTO directories(id,parent_id,name,name_key,created_at_ms) VALUES(?,?,?,?,?)').run(id, parentId, normalized, normalized, Date.now());
      // A child below a hidden parent may itself become an authorized root.
      const affected = new Set<string>();
      for (const ancestor of ancestors) {
        for (const row of this.db.prepare("SELECT DISTINCT user_id FROM acl_rules WHERE resource_kind='directory' AND resource_id=?").all(ancestor) as Array<{ user_id: string }>) affected.add(row.user_id);
      }
      for (const userId of affected) this.rootsFor(this.context(userId));
      this.audit('DIRECTORY_CREATED', null, 'OK');
      return { dirId: id, parentId, name: normalized };
    }).immediate();
  }

  private replacement(input: unknown) {
    const data = object(input, ['userId', 'rules'], ['expectedAclVersion']);
    const userId = identifier(data.userId);
    if (!Array.isArray(data.rules) || data.rules.length > MAX_RULES_PER_USER) throw new DatabaseError('DB_BAD_REQUEST');
    if (data.expectedAclVersion !== undefined) integer(data.expectedAclVersion, 1, Number.MAX_SAFE_INTEGER);
    const rules = data.rules as AccessRule[];
    for (const rule of rules) {
      try { validateRule(rule); } catch { throw new DatabaseError('DB_BAD_REQUEST'); }
      if (rule.userId !== userId) throw new DatabaseError('DB_BAD_REQUEST');
    }
    return { userId, rules, expectedAclVersion: data.expectedAclVersion };
  }
  checkReplacement(input: unknown): null {
    const { userId, rules, expectedAclVersion } = this.replacement(input);
    return this.db.transaction(() => {
      const context = this.context(userId);
      if (expectedAclVersion !== undefined && context.actor.acl_version !== expectedAclVersion) throw new DatabaseError('ACL_VERSION_CONFLICT');
      this.admitAcl(context.rules, rules); return null;
    })();
  }
  replace(input: unknown): string {
    const { userId, rules, expectedAclVersion } = this.replacement(input);
    return this.db.transaction(() => {
      const context = this.context(userId);
      if (expectedAclVersion !== undefined && context.actor.acl_version !== expectedAclVersion) throw new DatabaseError('ACL_VERSION_CONFLICT');
      this.admitAcl(context.rules, rules);
      if (context.actor.acl_version >= Number.MAX_SAFE_INTEGER) throw new DatabaseError('DB_VERSION_EXHAUSTED');
      for (const rule of rules) {
        const exists = rule.resourceKind === 'directory'
          ? this.db.prepare('SELECT 1 FROM directories WHERE id=?').get(rule.resourceId)
          : this.db.prepare('SELECT 1 FROM files WHERE id=?').get(rule.resourceId);
        if (!exists) throw new DatabaseError('DB_NOT_FOUND');
      }
      this.db.prepare('DELETE FROM acl_rules WHERE user_id=?').run(userId);
      const insert = this.db.prepare('INSERT INTO acl_rules(user_id,resource_kind,resource_id,actions,effect,inherit) VALUES(?,?,?,?,?,?)');
      for (const rule of rules) insert.run(userId, rule.resourceKind, rule.resourceId, JSON.stringify(rule.actions), rule.effect, rule.inherit ? 1 : 0);
      context.rules = rules;
      this.rootsFor(context);
      this.db.prepare('UPDATE users SET acl_version=acl_version+1 WHERE id=?').run(userId);
      this.onAclChanged(userId);
      this.audit('ACL_REPLACED', userId, 'OK');
      return userId;
    }).immediate();
  }

  roots(input: unknown): CatalogRoots {
    const data = object(input, ['userId', 'expectedAuthVersion']);
    return this.db.transaction(() => {
      const context = this.authenticated(data);
      return { aclVersion: context.actor.acl_version, roots: this.rootsFor(context) };
    })();
  }

  authorize(input: unknown): CatalogAuthorization {
    const data = object(input, ['userId', 'expectedAuthVersion', 'resourceKind', 'resourceId', 'action']);
    const id = identifier(data.resourceId);
    if (!['directory', 'file'].includes(data.resourceKind as string) || !ACTIONS.includes(data.action as Action)) throw new DatabaseError('DB_BAD_REQUEST');
    return this.db.transaction(() => {
      const context = this.authenticated(data);
      let resource: ResourcePath, file: TransferFile | undefined, entry: CatalogDirectory | undefined;
      if (data.resourceKind === 'directory') {
        const row = this.getDirectory(context, id);
        if (!row) throw new DatabaseError('RESOURCE_NOT_FOUND');
        resource = this.path(context, id); entry = directory(row);
      } else {
        const row = this.db.prepare("SELECT * FROM files WHERE id=? AND status='AVAILABLE'").get(id) as FileRow | undefined;
        if (!row) throw new DatabaseError('RESOURCE_NOT_FOUND');
        const parent = this.path(context, row.dir_id);
        resource = { kind: 'file', id, ancestorDirectoryIds: [row.dir_id, ...parent.ancestorDirectoryIds] };
        file = asFile(row);
      }
      const actions = this.actions(context, resource);
      if (!actions.includes(data.action as Action)) throw new DatabaseError('RESOURCE_NOT_FOUND');
      return { aclVersion: context.actor.acl_version, resource, actions, ...(file ? { file } : {}), ...(entry ? { directory: entry } : {}) };
    })();
  }

  private cursor(context: Context, dirId: string, position: Position): string {
    const nonce = randomBytes(12), cipher = createCipheriv('aes-256-gcm', this.cursorKey, nonce);
    cipher.setAAD(Buffer.from('SFT1-CATALOG-CURSOR'));
    const value = JSON.stringify({ userId: context.actor.id, authVersion: context.actor.auth_version,
      aclVersion: context.actor.acl_version, dirId, expiresAt: Date.now() + CURSOR_TTL_MS, position });
    const ciphertext = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
    return Buffer.concat([nonce, cipher.getAuthTag(), ciphertext]).toString('base64url');
  }

  private readCursor(value: unknown, context: Context, dirId: string): Position {
    if (typeof value !== 'string' || value.length > 2048 || !/^[A-Za-z0-9_-]+$/.test(value)) throw new DatabaseError('CURSOR_INVALID');
    let decoded: unknown;
    try {
      const bytes = Buffer.from(value, 'base64url');
      if (bytes.length < 29 || bytes.toString('base64url') !== value) throw new Error('Invalid cursor');
      const decipher = createDecipheriv('aes-256-gcm', this.cursorKey, bytes.subarray(0, 12));
      decipher.setAAD(Buffer.from('SFT1-CATALOG-CURSOR')); decipher.setAuthTag(bytes.subarray(12, 28));
      decoded = JSON.parse(Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]).toString('utf8'));
    } catch { throw new DatabaseError('CURSOR_INVALID'); }
    const data = object(decoded, ['userId', 'authVersion', 'aclVersion', 'dirId', 'expiresAt', 'position']);
    if (data.userId !== context.actor.id || data.dirId !== dirId) throw new DatabaseError('CURSOR_INVALID');
    if (data.authVersion !== context.actor.auth_version || data.aclVersion !== context.actor.acl_version
      || typeof data.expiresAt !== 'number' || data.expiresAt <= Date.now()) throw new DatabaseError('CURSOR_EXPIRED');
    const position = object(data.position, ['kind', 'name', 'id']);
    return { kind: integer(position.kind, 0, 1), name: name(position.name), id: identifier(position.id) };
  }

  list(input: unknown): CatalogPage {
    const data = object(input, ['userId', 'expectedAuthVersion', 'dirId'], ['cursor', 'limit']);
    const dirId = identifier(data.dirId), limit = integer(data.limit === undefined ? 20 : data.limit, 1, 20);
    return this.db.transaction(() => {
      const context = this.authenticated(data);
      if (!this.getDirectory(context, dirId)) throw new DatabaseError('RESOURCE_NOT_FOUND');
      const parentPath = this.path(context, dirId), actions = this.actions(context, parentPath);
      if (!actions.includes('LIST')) throw new DatabaseError('RESOURCE_NOT_FOUND');
      let position: Position = data.cursor === undefined ? { kind: -1, name: '', id: '' } : this.readCursor(data.cursor, context, dirId);
      // Separate indexed seeks preserve directories-first ordering without sorting the whole catalog.
      const rows = position.kind <= 0 ? this.db.prepare(`
        SELECT 0 AS kind,id,parent_id,name,name_key FROM directories
        WHERE parent_id=? AND (name_key COLLATE BINARY,id)>(?,?)
        ORDER BY name_key COLLATE BINARY,id LIMIT ?`)
        .all(dirId, position.name, position.id, SCAN_LIMIT + 1) as Candidate[] : [];
      if (rows.length < SCAN_LIMIT + 1) rows.push(...this.db.prepare(`
        SELECT 1 AS kind,* FROM files WHERE dir_id=? AND status='AVAILABLE' AND (name_key COLLATE BINARY,id)>(?,?)
        ORDER BY name_key COLLATE BINARY,id LIMIT ?`)
        .all(dirId, position.kind === 1 ? position.name : '', position.kind === 1 ? position.id : '', SCAN_LIMIT + 1 - rows.length) as Candidate[]);
      const entries: DirectoryEntry[] = [];
      let nextCursor: string | null = null;
      for (let index = 0; index < Math.min(rows.length, SCAN_LIMIT); index++) {
        const row = rows[index]!;
        if (row.kind === 0 && parentPath.ancestorDirectoryIds.length >= 31) throw new DatabaseError('DB_CORRUPT');
        const path: ResourcePath = { kind: row.kind === 0 ? 'directory' : 'file', id: row.id,
          ancestorDirectoryIds: [dirId, ...parentPath.ancestorDirectoryIds] };
        const available = this.actions(context, path);
        const visible = available.includes(row.kind === 0 ? 'LIST' : 'READ');
        const candidatePosition = { kind: row.kind, name: row.name_key, id: row.id };
        const candidateCursor = index + 1 < rows.length ? this.cursor(context, dirId, candidatePosition) : null;
        if (visible) {
          if (row.kind === 0 && (name(row.name) !== row.name || row.name_key !== row.name)) throw new DatabaseError('DB_CORRUPT');
          const entry: DirectoryEntry = row.kind === 0
            ? { kind: 'directory', dirId: row.id, name: row.name, actions: available }
            : { kind: 'file', file: asFile(row), actions: available };
          // Later filtered rows can lengthen the cursor; reserve its protocol maximum now.
          const wire = { ...createSuccessMetadata(), dirId, actions, entries: [...entries, entry], nextCursor: 'A'.repeat(2048) };
          if (Buffer.byteLength(JSON.stringify(wire)) + ENVELOPE_RESERVE > MAX_METADATA_BYTES) {
            if (!entries.length) throw new DatabaseError('METADATA_TOO_LARGE');
            nextCursor = this.cursor(context, dirId, position); break;
          }
          entries.push(entry);
        }
        position = candidatePosition; nextCursor = candidateCursor;
        if (entries.length === limit) break;
      }
      return { aclVersion: context.actor.acl_version, dirId, actions, entries, nextCursor };
    })();
  }
}
