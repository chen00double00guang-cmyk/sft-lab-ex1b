import { X509Certificate } from 'node:crypto';
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { isIP } from 'node:net';
import tls from 'node:tls';
import type { ConnectionOptions, TlsOptions, TLSSocket } from 'node:tls';

export interface ClientTrust { readonly ca: Buffer; readonly crl: Buffer }
export interface ServerIdentity { readonly cert: Buffer; readonly key: Buffer }

export class TlsConfigurationError extends Error {
  constructor(public readonly code: 'TLS_TRUST_MISSING' | 'TLS_CONFIG_INVALID' | 'TLS_FILE_UNSAFE') {
    super(code);
    this.name = 'TlsConfigurationError';
  }
}

const maximumMaterialBytes = 1024 * 1024;

function material(value: Uint8Array, label: string): Buffer {
  if (!(value instanceof Uint8Array) || value.byteLength === 0) throw new TlsConfigurationError('TLS_TRUST_MISSING');
  if (value.byteLength > maximumMaterialBytes) throw new TlsConfigurationError('TLS_CONFIG_INVALID');
  const copy = Buffer.from(value);
  if (!copy.toString('ascii').includes(`-----BEGIN ${label}-----`)) throw new TlsConfigurationError('TLS_CONFIG_INVALID');
  return copy;
}

async function readMaterial(filename: string, secret = false): Promise<Buffer> {
  const file = await open(filename, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  let bytes: Buffer | undefined;
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.size < 1 || stat.size > maximumMaterialBytes
      || (secret && (stat.mode & 0o077) !== 0)) throw new TlsConfigurationError('TLS_FILE_UNSAFE');
    // Read at most the initial length plus one; a concurrently growing file cannot
    // turn a small, prechecked trust file into an unbounded allocation/read.
    bytes = Buffer.alloc(stat.size + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const result = await file.read(bytes, offset, bytes.length - offset, offset);
      if (result.bytesRead === 0) break;
      offset += result.bytesRead;
    }
    const after = await file.stat();
    if (offset !== stat.size || after.size !== stat.size || after.mtimeMs !== stat.mtimeMs
      || after.ctimeMs !== stat.ctimeMs || (secret && (after.mode & 0o077) !== 0)) {
      throw new TlsConfigurationError('TLS_FILE_UNSAFE');
    }
    return Buffer.from(bytes.subarray(0, offset));
  } finally {
    if (secret) bytes?.fill(0);
    await file.close();
  }
}

export function createClientTrust(input: { ca: Uint8Array; crl: Uint8Array }): ClientTrust {
  const ca = material(input.ca, 'CERTIFICATE');
  const crl = material(input.crl, 'X509 CRL');
  try {
    // Node's CA loader can silently ignore malformed PEM certificates. Validate
    // every explicitly supplied trust anchor instead of relying on that loader.
    const certificatePattern = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;
    const pem = ca.toString('ascii');
    const certificates = pem.match(certificatePattern);
    if (!certificates?.length || pem.replace(certificatePattern, '').trim().length > 0
      || certificates.some(certificate => !new X509Certificate(certificate).ca)) {
      throw new TlsConfigurationError('TLS_CONFIG_INVALID');
    }
    tls.createSecureContext({ ca, crl, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' });
  }
  catch { throw new TlsConfigurationError('TLS_CONFIG_INVALID'); }
  // CRL signatures/validity/revocation are verified against the actual peer during TLS.
  return Object.freeze({ ca, crl });
}

export async function loadClientTrust(input: { caFile: string; crlFile: string }): Promise<ClientTrust> {
  const [ca, crl] = await Promise.all([readMaterial(input.caFile), readMaterial(input.crlFile)]);
  return createClientTrust({ ca, crl });
}

export async function loadServerIdentity(input: { certFile: string; keyFile: string }): Promise<ServerIdentity> {
  const [cert, key] = await Promise.all([readMaterial(input.certFile), readMaterial(input.keyFile, true)]);
  createServerTlsOptions({ cert, key });
  return { cert, key };
}

export function createServerTlsOptions(identity: ServerIdentity): TlsOptions {
  const cert = material(identity.cert, 'CERTIFICATE');
  if (!identity.key || identity.key.byteLength === 0 || identity.key.byteLength > maximumMaterialBytes) {
    throw new TlsConfigurationError('TLS_CONFIG_INVALID');
  }
  const key = Buffer.from(identity.key);
  try { tls.createSecureContext({ key, cert, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' }); }
  catch { throw new TlsConfigurationError('TLS_CONFIG_INVALID'); }
  return { key, cert, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', handshakeTimeout: 10_000, requestCert: false };
}

export interface VerifiedTlsConnectionOptions {
  host: string;
  port: number;
  servername?: string;
  trust: ClientTrust;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export async function connectVerifiedTls(input: VerifiedTlsConnectionOptions): Promise<TLSSocket> {
  if (!input.host || !Number.isInteger(input.port) || input.port < 1 || input.port > 65535
    || (input.servername !== undefined && (!input.servername || isIP(input.servername) !== 0))) {
    throw new TlsConfigurationError('TLS_CONFIG_INVALID');
  }
  const timeoutMs = input.timeoutMs ?? 10_000;
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 30_000) {
    throw new TlsConfigurationError('TLS_CONFIG_INVALID');
  }
  const trust = createClientTrust(input.trust);
  if (input.signal?.aborted) throw Object.assign(new Error('TLS connection aborted'), { code: 'ABORT_ERR' });
  return new Promise<TLSSocket>((resolve, reject) => {
    const options: ConnectionOptions = { host: input.host, port: input.port,
      ca: trust.ca, crl: trust.crl, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', rejectUnauthorized: true };
    if (input.servername !== undefined) options.servername = input.servername;
    else if (isIP(input.host) === 0) options.servername = input.host;
    // Do not override checkServerIdentity or accept caller-supplied session state.
    const socket = tls.connect(options);
    let settled = false;
    const timer = setTimeout(() => socket.destroy(Object.assign(new Error('TLS handshake timeout'), { code: 'TLS_TIMEOUT' })), timeoutMs);
    const abort = (): void => { socket.destroy(Object.assign(new Error('TLS connection aborted'), { code: 'ABORT_ERR' })); };
    input.signal?.addEventListener('abort', abort, { once: true });
    const cleanup = (): void => {
      clearTimeout(timer);
      input.signal?.removeEventListener('abort', abort);
      socket.removeListener('error', onError);
      socket.removeListener('close', onClose);
      socket.removeListener('secureConnect', onSecure);
    };
    const onError = (error: Error): void => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(error);
    };
    const onClose = (): void => {
      onError(Object.assign(new Error('TLS connection closed before verification'), { code: 'TLS_CLOSED' }));
    };
    const onSecure = (): void => {
      if (!socket.authorized || socket.getProtocol() !== 'TLSv1.3') {
        socket.destroy(Object.assign(new Error('TLS authorization failed'), { code: 'TLS_AUTH_FAILED' }));
        return;
      }
      settled = true;
      cleanup();
      resolve(socket);
    };
    socket.once('error', onError);
    socket.once('close', onClose);
    socket.once('secureConnect', onSecure);
  });
}
