// Read-only candidate scan. Pattern findings still require contextual review.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import { imageId, execute } from './common.mjs';

const startedAt = new Date().toISOString();
const prefix = `.runtime/g5e-scan-${startedAt.replaceAll(':', '-')}`;
const sha = value => createHash('sha256').update(value).digest('hex');
const patterns = [
  '-'.repeat(5) + 'BEGIN (?:[A-Z]+ )?PRIVATE KEY' + '-'.repeat(5),
  '(?:gh[pousr]_[A-Za-z0-9]{32,}|AKIA[A-Z0-9]{16}|sk-[A-Za-z0-9_-]{32,})'
];
const secretPath = path => !/(?:^|\/)\.env\.example$/.test(path) && /(?:^|\/)(?:\.runtime|\.env(?:\.[^/]+)?)(?:\/|$)|\.(?:pem|key|p12|pfx|db(?:-wal|-shm)?)$/i.test(path);
const forbiddenSource = path => secretPath(path) || /(?:^|\/)node_modules(?:\/|$)/.test(path);
// Runtime dependencies belong in /app/node_modules; private runtime state does not.
const forbiddenImage = path => secretPath(path);
function findings(bytes, path) {
  const text = bytes.toString('utf8'), result = [];
  for (const pattern of patterns) for (const match of text.matchAll(new RegExp(pattern, 'g'))) {
    result.push({ path, line: text.slice(0, match.index).split('\n').length, matchSha256: sha(match[0]) });
  }
  return result;
}
async function run(command, args, input) {
  return await new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: ['pipe', 'pipe', 'pipe'] }), out = [], err = [];
    child.stdout.on('data', bytes => out.push(bytes)); child.stderr.on('data', bytes => err.push(bytes));
    child.stdin.on('error', () => {}); child.once('error', reject);
    child.once('exit', (code, signal) => resolve({ code, signal, stdout: Buffer.concat(out), stderr: Buffer.concat(err) }));
    child.stdin.end(input);
  });
}
const treeNames = await run('git', ['ls-files', '--cached', '--others', '--exclude-standard', '-z']);
if (treeNames.code !== 0) throw new Error('SCAN_GIT_FAILED');
const files = [...new Set(treeNames.stdout.toString().split('\0').filter(Boolean))].sort();
const treeFindings = [], treeManifest = [];
for (const path of files) {
  const info = await fs.lstat(path); if (!info.isFile() || info.isSymbolicLink()) throw new Error('SCAN_UNEXPECTED_ENTRY');
  const bytes = await fs.readFile(path); treeManifest.push({ path, bytes: bytes.length, sha256: sha(bytes) }); treeFindings.push(...findings(bytes, path));
}
const listed = await run('git', ['rev-list', '--objects', '--all']);
if (listed.code !== 0) throw new Error('SCAN_HISTORY_FAILED');
const ids = [...new Set(listed.stdout.toString().trim().split('\n').map(line => line.split(' ')[0]))];
const batches = await run('git', ['cat-file', '--batch'], ids.join('\n') + '\n');
if (batches.code !== 0) throw new Error('SCAN_BLOBS_FAILED');
let position = 0, blobs = 0; const historyFindings = [];
while (position < batches.stdout.length) {
  const end = batches.stdout.indexOf(10, position), [objectId, type, length] = batches.stdout.subarray(position, end).toString().split(' ');
  const size = Number(length); if (!Number.isSafeInteger(size) || size < 0) throw new Error('SCAN_BAD_GIT_BATCH');
  position = end + 1; const bytes = batches.stdout.subarray(position, position + size); position += size + 1;
  if (type === 'blob') { blobs++; historyFindings.push(...findings(bytes, objectId)); }
}
const imageScript = `import fs from 'node:fs/promises';import{createHash}from'node:crypto';const patterns=${JSON.stringify(patterns)},files=[],findings=[];async function walk(p){for(const e of await fs.readdir(p,{withFileTypes:true})){const n=p+'/'+e.name;if(e.isDirectory())await walk(n);else if(e.isFile()){const b=await fs.readFile(n),s=b.toString('utf8');files.push({path:n,bytes:b.length,sha256:createHash('sha256').update(b).digest('hex')});for(const q of patterns)for(const m of s.matchAll(new RegExp(q,'g')))findings.push({path:n,line:s.slice(0,m.index).split(String.fromCharCode(10)).length,matchSha256:createHash('sha256').update(m[0]).digest('hex')});}}}await walk('/app');files.sort((a,b)=>a.path.localeCompare(b.path));process.stdout.write(JSON.stringify({uid:process.getuid(),files,findings,volumeLeaves:await Promise.all(['/data','/security','/backups','/run/secrets/sft'].map(async p=>({path:p,names:await fs.readdir(p)})))}));`;
const image = JSON.parse(await execute(['run', '--rm', '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', imageId, 'node', '--input-type=module', '-e', imageScript]));
const audits = [];
for (const scope of ['all', 'production']) {
  const command = ['audit', '--json', '--registry', 'https://registry.npmjs.org', ...(scope === 'production' ? ['--omit=dev'] : [])];
  const result = await run('npm', command), path = `${prefix}-audit-${scope}.json`;
  await fs.writeFile(path, result.stdout, { mode: 0o600 });
  const value = JSON.parse(result.stdout.toString());
  audits.push({ scope, command: ['npm', ...command], code: result.code, signal: result.signal, path, sha256: sha(result.stdout), vulnerabilities: value.metadata?.vulnerabilities ?? null, installationMetadata: value.metadata?.dependencies ?? null });
}
const result = { schemaVersion: 1, startedAt, finishedAt: new Date().toISOString(), imageId,
  scope: 'Working files including untracked deliverables, every reachable local Git blob, actual runtime /app and npm official advisory API. Candidate pattern matches are not a complete secret detector. OS packages are not scanned.',
  tree: { files: files.length, manifestSha256: sha(JSON.stringify(treeManifest)), prohibitedPaths: files.filter(forbiddenSource), findings: treeFindings },
  history: { blobs, findings: historyFindings },
  image: { uid: image.uid, files: image.files.length, bytes: image.files.reduce((n, v) => n + v.bytes, 0), manifestSha256: sha(JSON.stringify(image.files)), prohibitedPaths: image.files.filter(v => forbiddenImage(v.path)).map(v => v.path), findings: image.findings, volumeLeaves: image.volumeLeaves }, audits };
await fs.writeFile(`${prefix}-inputs.json`, JSON.stringify({ tree: treeManifest, image: image.files }, null, 2), { mode: 0o600 });
await fs.writeFile(`${prefix}.json`, JSON.stringify(result, null, 2) + '\n', { mode: 0o600 });
console.log(JSON.stringify({ path: `${prefix}.json`, treeFindings: treeFindings.length, historyFindings: historyFindings.length, imageFindings: image.findings.length, audits: audits.map(a => ({ scope: a.scope, code: a.code, vulnerabilities: a.vulnerabilities })) }));
if (audits.some(a => a.code !== 0) || files.some(forbiddenSource) || image.files.some(v => forbiddenImage(v.path))) process.exitCode = 1;
