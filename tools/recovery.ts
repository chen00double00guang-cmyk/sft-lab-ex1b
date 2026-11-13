import { basename, dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { loadServerConfig } from '../packages/config/src/config.js';
import { SnapshotRepository } from '../apps/server/src/backup/repository.js';
import { BackupError } from '../apps/server/src/backup/types.js';

export async function recoveryCli(args: string[]): Promise<void> {
  if (args[0] !== '--config' || !args[1] || !['restore', 'verify', 'activate'].includes(args[2] ?? '')
    || (args[2] === 'restore' ? args.length !== 5 || args[3] !== '--snapshot' || !args[4] : args.length !== 3)) throw new BackupError('RESTORE_USAGE');
  const config = await loadServerConfig(resolve(args[1]));
  const repository = new SnapshotRepository(config.backupDir ?? join(dirname(config.dataDir), `${basename(config.dataDir)}-backups`),
    { workerUrl: new URL('../server/snapshot-worker.js', import.meta.url) });
  try {
    const result = args[2] === 'restore' ? await repository.restore(args[4]!, config)
      : args[2] === 'verify' ? await repository.checkRestored(config) : await repository.activateRestored(config);
    process.stdout.write(`${JSON.stringify(result)}\n`);
  } finally { await repository.close(); }
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  void recoveryCli(process.argv.slice(2)).catch(error => {
    const code: unknown = (error as { code?: unknown })?.code;
    process.stderr.write(`${JSON.stringify({ ok: false, code: typeof code === 'string' && /^[A-Z][A-Z0-9_]{0,63}$/.test(code) ? code : 'RESTORE_FAILED' })}\n`); process.exitCode = 1;
  });
}
