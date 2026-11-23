import { execFile } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { chmod, copyFile, lstat, mkdir, open, readdir, realpath, rm } from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { DatabaseClient } from '../apps/server/src/db/client.js';
import { PasswordService, loadClientTrust, loadServerIdentity } from '../packages/security/src/index.js';
import { loadClientProfile, loadServerConfig } from '../packages/config/src/config.js';

const execute = promisify(execFile);
const openssl = '/opt/homebrew/opt/openssl@3/bin/openssl';

export class InitLocalError extends Error {
  constructor(readonly code: 'INIT_BAD_OPTIONS' | 'INIT_DIRECTORY_EXISTS' | 'INIT_UNSAFE_DIRECTORY'
    | 'INIT_WORKER_MISSING' | 'INIT_OPENSSL_VERSION' | 'INIT_OPENSSL_FAILED' | 'INIT_FAILED') {
    super(code);
    this.name = 'InitLocalError';
  }
}

export interface LocalEnvironment {
  readonly directory: string;
  readonly serverConfigFile: string;
  readonly clientProfileFile: string;
  readonly accountsFile: string;
}

async function runOpenSsl(args: string[], cwd?: string): Promise<string> {
  try {
    const { stdout } = await execute(openssl, args, { timeout: 15_000, maxBuffer: 1024 * 1024,
      ...(cwd === undefined ? {} : { cwd }) });
    return stdout;
  } catch { throw new InitLocalError('INIT_OPENSSL_FAILED'); }
}

async function writeExclusive(filename: string, content: string): Promise<void> {
  const file = await open(filename, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try { await file.writeFile(content, 'utf8'); await file.sync(); } finally { await file.close(); }
}

async function restrictTree(directory: string): Promise<void> {
  await chmod(directory, 0o700);
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    const stat = await lstat(path);
    if (stat.isSymbolicLink() || (!stat.isFile() && !stat.isDirectory())) throw new InitLocalError('INIT_UNSAFE_DIRECTORY');
    if (stat.isDirectory()) await restrictTree(path); else await chmod(path, 0o600);
  }
}

/** Creates an isolated local fixture. No listeners or desktop processes are started. */
export async function initLocal(options: { directory?: string; workerUrl?: URL; port?: number; demoDeleteOwn?: 'alice' } = {}): Promise<LocalEnvironment> {
  const requested = options.directory ?? '.runtime/local';
  const port = options.port ?? 7443;
  if (typeof requested !== 'string' || requested.trim().length === 0 || /[\p{C}]/u.test(requested)
    || !Number.isSafeInteger(port) || port < 1 || port > 65535) throw new InitLocalError('INIT_BAD_OPTIONS');
  const workerUrl = options.workerUrl ?? new URL('../server/database-worker.js', import.meta.url);
  try {
    if (workerUrl.protocol !== 'file:') throw new Error('Expected local Worker');
    const stat = await lstat(fileURLToPath(workerUrl));
    if (!stat.isFile() || stat.isSymbolicLink()) throw new Error('Expected regular Worker');
  } catch { throw new InitLocalError('INIT_WORKER_MISSING'); }
  if (!/^OpenSSL 3\.6\.2(?:\s|$)/.test(await runOpenSsl(['version']))) throw new InitLocalError('INIT_OPENSSL_VERSION');
  const destination = resolve(requested);
  if (options.directory === undefined) {
    try { await mkdir(dirname(destination), { mode: 0o700 }); }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw new InitLocalError('INIT_UNSAFE_DIRECTORY'); }
  }
  let directory: string;
  try {
    const parent = await realpath(dirname(destination));
    const stat = await lstat(parent);
    if (!stat.isDirectory()) throw new Error('Expected parent directory');
    directory = join(parent, basename(destination));
  } catch { throw new InitLocalError('INIT_UNSAFE_DIRECTORY'); }
  try { await mkdir(directory, { mode: 0o700 }); }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'EEXIST') throw new InitLocalError('INIT_DIRECTORY_EXISTS');
    throw new InitLocalError('INIT_UNSAFE_DIRECTORY');
  }
  const owned = await lstat(directory);
  const authority = join(directory, 'authority');
  const serverSecrets = join(directory, 'server-secrets');
  const clientTrust = join(directory, 'client-trust');
  const configs = join(directory, 'configs');
  const data = join(directory, 'data');
  const result = { directory, serverConfigFile: join(configs, 'server.json'),
    clientProfileFile: join(configs, 'client.json'), accountsFile: join(directory, 'accounts.local.json') };
  const passwords = new PasswordService();
  let database: DatabaseClient | undefined;
  try {
    for (const child of [authority, serverSecrets, clientTrust, configs]) await mkdir(child, { mode: 0o700 });
    await writeExclusive(join(directory, '.gitignore'), '*\n');
    await mkdir(join(authority, 'newcerts'), { mode: 0o700 });
    for (const [name, contents] of [['index.txt', ''], ['serial', '1000\n'], ['crlnumber', '1000\n']] as const) {
      await writeExclusive(join(authority, name), contents);
    }
    await writeExclusive(join(authority, 'ca.cnf'), '[ca]\ndefault_ca=CA_default\n[CA_default]\ndir=.\n'
      + 'database=$dir/index.txt\nnew_certs_dir=$dir/newcerts\ncertificate=$dir/ca.pem\n'
      + 'private_key=$dir/ca.key\nserial=$dir/serial\ncrlnumber=$dir/crlnumber\n'
      + 'default_days=30\ndefault_crl_days=30\ndefault_md=sha256\npolicy=policy_any\n'
      + 'unique_subject=no\nx509_extensions=server_cert\ncrl_extensions=crl_ext\n'
      + '[policy_any]\ncommonName=supplied\n[server_cert]\nbasicConstraints=critical,CA:FALSE\n'
      + 'keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=@alt\n'
      + 'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n'
      + '[alt]\nDNS.1=localhost\nIP.1=127.0.0.1\nIP.2=::1\n[crl_ext]\nauthorityKeyIdentifier=keyid:always\n');
    const caKey = join(authority, 'ca.key');
    const caCert = join(authority, 'ca.pem');
    const serverKey = join(serverSecrets, 'server.key');
    const serverCert = join(serverSecrets, 'server.pem');
    const csr = join(authority, 'server.csr');
    const crl = join(clientTrust, 'crl.pem');
    // Precreate all secret/output destinations privately before OpenSSL writes them.
    for (const filename of [caKey, caCert, serverKey, serverCert, csr, crl]) await writeExclusive(filename, '');
    await runOpenSsl(['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', caKey]);
    await runOpenSsl(['req', '-new', '-x509', '-key', caKey, '-out', caCert, '-days', '365', '-sha256',
      '-subj', '/CN=SFT Local Experiment CA', '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
      '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-addext', 'subjectKeyIdentifier=hash']);
    await runOpenSsl(['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', serverKey]);
    await runOpenSsl(['req', '-new', '-key', serverKey, '-out', csr, '-subj', '/CN=localhost']);
    await runOpenSsl(['ca', '-batch', '-config', 'ca.cnf', '-in', csr, '-out', serverCert, '-notext'], authority);
    await runOpenSsl(['ca', '-gencrl', '-config', 'ca.cnf', '-out', crl], authority);
    await copyFile(caCert, join(clientTrust, 'ca.pem'), constants.COPYFILE_EXCL);
    await chmod(join(clientTrust, 'ca.pem'), 0o600);
    await runOpenSsl(['verify', '-CAfile', caCert, '-CRLfile', crl, '-crl_check', '-verify_hostname', 'localhost', serverCert]);

    database = new DatabaseClient(join(data, 'metadata', 'metadata.db'), { workerUrl });
    const accounts: { username: string; password: string }[] = [];
    const deleteOwnGrants:{userId:string;dirId:string}[]=[];
    for (const username of ['alice', 'bob', 'carol', 'dave', 'eve']) {
      const password = randomBytes(24).toString('base64url');
      const bytes = Buffer.from(password, 'utf8');
      try {
        const credential = await passwords.hash(bytes);
        try {
          const user = await database.call('users.create', { username, credential });
          const root = await database.call('directories.create', { parentId: null, name: `${username} 的文件` });
          const child=await database.call('directories.create', { parentId: root.dirId, name: '实验资料' });
          if(options.demoDeleteOwn==='alice'&&username==='alice')deleteOwnGrants.push({userId:user.userId,dirId:child.dirId});
          await database.call('acl.replace', { userId: user.userId, rules: [{ userId: user.userId,
            resourceKind: 'directory', resourceId: root.dirId, actions: username === 'eve' ? ['LIST', 'READ'] : ['LIST', 'READ', 'WRITE'],
            effect: 'ALLOW', inherit: true }] });
        }
        finally { credential.hash.fill(0); credential.salt.fill(0); }
      } finally { bytes.fill(0); }
      accounts.push({ username, password });
    }
    await database.close();
    database = undefined;
    await writeExclusive(result.accountsFile, `${JSON.stringify({ schemaVersion: 1, accounts }, null, 2)}\n`);
    await writeExclusive(result.serverConfigFile, `${JSON.stringify({ schemaVersion: 1, host: '127.0.0.1', port,
      ...(deleteOwnGrants.length?{deleteOwnGrants}:{}),
      dataDir: '../data', securityStateDir: '../security', certFile: '../server-secrets/server.pem', keyFile: '../server-secrets/server.key' }, null, 2)}\n`);
    await writeExclusive(result.clientProfileFile, `${JSON.stringify({ schemaVersion: 1, id: randomUUID(),
      displayName: '本机实验服务器', host: '127.0.0.1', port, servername: 'localhost',
      caFile: '../client-trust/ca.pem', crlFile: '../client-trust/crl.pem' }, null, 2)}\n`);
    await restrictTree(directory);
    const server = await loadServerConfig(result.serverConfigFile);
    const profile = await loadClientProfile(result.clientProfileFile);
    await loadClientTrust(profile);
    const identity = await loadServerIdentity(server);
    identity.key.fill(0);
    await writeExclusive(join(directory, 'initialized.json'), `${JSON.stringify({ schemaVersion: 1, initializedAt: new Date().toISOString() })}\n`);
    return Object.freeze(result);
  } catch (error) {
    await database?.terminate().catch(() => undefined);
    // Delete only the newly created directory if its identity is still ours.
    const current = await lstat(directory).catch(() => null);
    if (current?.isDirectory() && !current.isSymbolicLink() && current.dev === owned.dev && current.ino === owned.ino) {
      await rm(directory, { recursive: true, force: true });
    }
    throw error instanceof InitLocalError ? error : new InitLocalError('INIT_FAILED');
  } finally { passwords.close(); }
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const options: { directory?: string; port?: number; demoDeleteOwn?: 'alice' } = {};
  for (let index = 0; index < args.length; index += 2) {
    const key = args[index], value = args[index + 1];
    if (key === '--directory' && value && options.directory === undefined) options.directory = value;
    else if(key==='--demo-delete-own' && value==='alice' && !options.demoDeleteOwn)options.demoDeleteOwn='alice';
    else if (key === '--port' && value && /^\d+$/.test(value) && options.port === undefined) options.port = Number(value);
    else throw new InitLocalError('INIT_BAD_OPTIONS');
  }
  const environment = await initLocal(options);
  console.log(`Local experiment initialized: ${environment.directory}`);
  console.log(`Account passwords are stored only in ${environment.accountsFile}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  void main().catch(error => {
    console.error(error instanceof InitLocalError ? error.code : 'INIT_FAILED');
    process.exitCode = 1;
  });
}
