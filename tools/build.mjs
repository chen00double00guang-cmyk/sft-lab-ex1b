import { build } from 'esbuild';
import { build as buildRenderer } from 'vite';
import { mkdir,copyFile } from 'node:fs/promises';
import {createRequire} from 'node:module';

await mkdir('dist', { recursive: true });
const common = { bundle: true, platform: 'node', target: 'node24', sourcemap: true, logLevel: 'info' };
await build({ ...common, entryPoints: { main: 'apps/server/src/main.ts', 'db-worker': 'apps/server/src/db-worker.ts', 'database-worker': 'apps/server/src/db/worker.ts', 'hash-worker': 'packages/storage/src/hash-worker.ts', 'snapshot-worker': 'apps/server/src/backup/worker.ts' }, outdir: 'dist/server', format: 'esm', packages: 'external' });
await build({ ...common, entryPoints: ['tools/init-local.ts', 'tools/admin.ts', 'tools/recovery.ts'], outdir: 'dist/tools', format: 'esm', packages: 'external' });
await build({ ...common, entryPoints: { main: 'apps/desktop/src/main.ts', agent: 'apps/desktop/src/agent.ts', 'hash-worker': 'packages/storage/src/hash-worker.ts', 'key-worker': 'packages/security/src/key-worker.ts' }, outdir: 'dist/desktop', format: 'esm', external: ['electron'] });
await build({ ...common, entryPoints: ['apps/desktop/src/preload.ts'], outfile: 'dist/desktop/preload.cjs', format: 'cjs', external: ['electron'] });
await buildRenderer();
await build({...common,entryPoints:['apps/desktop/src/pdf-raster-worker.mjs'],format:'cjs',outfile:'dist/desktop/pdf-raster-worker.cjs',sourcemap:false,banner:{js:"const PDF_MODULE_URL=require('node:url').pathToFileURL(__filename).href;"},define:{'import.meta.url':'PDF_MODULE_URL'}});
await copyFile(createRequire(import.meta.url).resolve('@hyzyla/pdfium/pdfium.wasm'),'dist/desktop/pdfium.wasm');
