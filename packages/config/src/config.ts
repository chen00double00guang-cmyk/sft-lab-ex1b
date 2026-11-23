import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { parseStrictJson } from '../../protocol/src/strict-json.js';
import type { JsonObject } from '../../protocol/src/types.js';
import { resolveResources, type ResourceLimits } from '../../domain/src/resources.js';

export interface ServerConfig {
  /** Explicit administrator grants; a grant applies to this directory only, never to other owners. */
  readonly deleteOwnGrants?: readonly {userId:string;dirId:string}[];
  readonly schemaVersion: 1;
  readonly host: '127.0.0.1' | '::1' | '0.0.0.0';
  readonly listenScope?: 'container';
  readonly port: number;
  readonly dataDir: string;
  readonly certFile: string;
  readonly keyFile: string;
  readonly adminSocketFile?: string;
  readonly securityStateDir?: string;
  readonly backupDir?: string;
  readonly resources?: Readonly<ResourceLimits>;
}

export interface ClientProfile {
  readonly schemaVersion: 1;
  readonly id: string;
  readonly displayName: string;
  readonly host: '127.0.0.1' | '::1' | 'localhost';
  readonly port: number;
  readonly servername: 'localhost';
  readonly caFile: string;
  readonly crlFile: string;
}

export class ConfigError extends Error {
  constructor(readonly code: 'CONFIG_UNREADABLE' | 'CONFIG_FILE_UNSAFE' | 'CONFIG_TOO_LARGE' | 'CONFIG_INVALID') {
    super(code);
    this.name = 'ConfigError';
  }
}

const maximumBytes = 16 * 1024;
const identifier = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

async function readConfig(filename: string, server=false): Promise<JsonObject> {
  let file;
  try { file = await open(filename, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
  catch { throw new ConfigError('CONFIG_UNREADABLE'); }
  try {
    const before = await file.stat();
    if (!before.isFile() || (before.mode & 0o022) !== 0) throw new ConfigError('CONFIG_FILE_UNSAFE');
    if (before.size > maximumBytes) throw new ConfigError('CONFIG_TOO_LARGE');
    if (before.size < 1) throw new ConfigError('CONFIG_INVALID');
    const bytes = Buffer.alloc(before.size + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const result = await file.read(bytes, offset, bytes.length - offset, offset);
      if (result.bytesRead === 0) break;
      offset += result.bytesRead;
    }
    const after = await file.stat();
    if (offset !== before.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs
      || after.ctimeMs !== before.ctimeMs || (after.mode & 0o022) !== 0) throw new ConfigError('CONFIG_FILE_UNSAFE');
    try { return parseStrictJson(bytes.subarray(0, offset), { maxBytes: maximumBytes, maxDepth: server?4:3, maxNodes: server?1024:128 }); }
    catch { throw new ConfigError('CONFIG_INVALID'); }
  } finally { await file.close(); }
}

function fields(input: JsonObject, required: readonly string[], optional: readonly string[] = []): void {
  if (input.schemaVersion !== 1
    || required.some(key => !Object.hasOwn(input, key)) || Object.keys(input).some(key => !required.includes(key) && !optional.includes(key))) {
    throw new ConfigError('CONFIG_INVALID');
  }
}

/** Explicit operator intent only; actual isolation is enforced by deployment. */
export function validateServerListener(host: unknown, listenScope: unknown): void {
  if (host === '0.0.0.0' && listenScope === 'container') return;
  if ((host === '127.0.0.1' || host === '::1') && listenScope === undefined) return;
  throw new ConfigError('CONFIG_INVALID');
}

function port(value: unknown): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1 || value > 65535) throw new ConfigError('CONFIG_INVALID');
  return value;
}

function absolutePath(configFile: string, value: unknown): string {
  if (typeof value !== 'string' || value.trim().length === 0 || Buffer.byteLength(value) > 4096 || /[\p{C}]/u.test(value)) {
    throw new ConfigError('CONFIG_INVALID');
  }
  return resolve(dirname(resolve(configFile)), value);
}

/** Trusted process input only: do not expose filesystem paths to a renderer. */
export async function loadServerConfig(filename: string): Promise<ServerConfig> {
  const input = await readConfig(filename,true);
  fields(input, ['schemaVersion', 'host', 'port', 'dataDir', 'certFile', 'keyFile'], ['listenScope', 'resources', 'adminSocketFile', 'securityStateDir', 'backupDir','deleteOwnGrants']);
  let deleteOwnGrants:ServerConfig['deleteOwnGrants'];
  if(input.deleteOwnGrants!==undefined){const grants=input.deleteOwnGrants;if(!Array.isArray(grants)||grants.length>256)throw new ConfigError('CONFIG_INVALID');
    const uuid=(v:unknown):v is string=>typeof v==='string'&&/^[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}$/.test(v);
    deleteOwnGrants=Object.freeze(grants.map(g=>{if(!g||typeof g!=='object'||Array.isArray(g)||Object.keys(g).length!==2||!uuid(g.userId)||!uuid(g.dirId))throw new ConfigError('CONFIG_INVALID');return Object.freeze({userId:g.userId,dirId:g.dirId});}));}
  validateServerListener(input.host, input.listenScope);
  const adminSocketFile = input.adminSocketFile === undefined ? undefined : absolutePath(filename, input.adminSocketFile);
  if (adminSocketFile !== undefined && (Buffer.byteLength(adminSocketFile) > 100
    || input.listenScope === 'container' && adminSocketFile !== '/run/app/admin.sock')) throw new ConfigError('CONFIG_INVALID');
  let resources: Readonly<ResourceLimits> | undefined;
  if (Object.hasOwn(input, 'resources')) {
    try { resources = resolveResources(input.resources); } catch { throw new ConfigError('CONFIG_INVALID'); }
  }
  return Object.freeze({ schemaVersion: 1, host: input.host as ServerConfig['host'], port: port(input.port),
    ...(deleteOwnGrants?.length?{deleteOwnGrants}:{}),
    ...(input.listenScope === 'container' ? { listenScope: 'container' as const } : {}),
    ...(resources ? { resources } : {}),
    ...(adminSocketFile ? { adminSocketFile } : {}),
    ...(input.securityStateDir === undefined ? {} : { securityStateDir: absolutePath(filename, input.securityStateDir) }),
    ...(input.backupDir === undefined ? {} : { backupDir: absolutePath(filename, input.backupDir) }),
    dataDir: absolutePath(filename, input.dataDir), certFile: absolutePath(filename, input.certFile), keyFile: absolutePath(filename, input.keyFile) });
}

/** Material loading and TLS validation remain in the trusted TLS security module. */
export async function loadClientProfile(filename: string): Promise<ClientProfile> {
  const input = await readConfig(filename);
  fields(input, ['schemaVersion', 'id', 'displayName', 'host', 'port', 'servername', 'caFile', 'crlFile']);
  if (typeof input.id !== 'string' || !identifier.test(input.id) || typeof input.displayName !== 'string'
    || input.displayName.trim().length === 0 || [...input.displayName].length > 64 || /[\p{C}]/u.test(input.displayName)
    || !['127.0.0.1', '::1', 'localhost'].includes(input.host as string) || input.servername !== 'localhost') {
    throw new ConfigError('CONFIG_INVALID');
  }
  return Object.freeze({ schemaVersion: 1, id: input.id.toLowerCase(), displayName: input.displayName,
    host: input.host as ClientProfile['host'], port: port(input.port), servername: 'localhost',
    caFile: absolutePath(filename, input.caFile), crlFile: absolutePath(filename, input.crlFile) });
}
