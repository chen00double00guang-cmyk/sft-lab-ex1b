import { build } from 'esbuild';

const common = { bundle: true, platform: 'node', target: 'node24', sourcemap: true,
  format: 'esm', packages: 'external', logLevel: 'info' };
await build({ ...common, entryPoints: {
  main: 'apps/server/src/main.ts', 'db-worker': 'apps/server/src/db-worker.ts',
  'database-worker': 'apps/server/src/db/worker.ts', 'hash-worker': 'packages/storage/src/hash-worker.ts',
  'snapshot-worker': 'apps/server/src/backup/worker.ts',
}, outdir: 'dist/server' });
await build({ ...common, entryPoints: ['tools/container-health.ts', 'tools/admin.ts', 'tools/recovery.ts'], outdir: 'dist/tools' });
