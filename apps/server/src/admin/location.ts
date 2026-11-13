import { createHash } from 'node:crypto';
import { realpath } from 'node:fs/promises';
import { join } from 'node:path';
import type { ServerConfig } from '../../../../packages/config/src/config.js';

export async function adminSocketPath(config: Pick<ServerConfig, 'dataDir' | 'listenScope' | 'adminSocketFile'>): Promise<string> {
  if (config.listenScope === 'container') return '/run/app/admin.sock';
  if (config.adminSocketFile) return config.adminSocketFile;
  // Darwin's sockaddr_un path is short; long Unicode workspace paths stay out.
  return join(await realpath('/tmp'), `sft-${process.getuid?.()}-${createHash('sha256').update(config.dataDir).digest('hex').slice(0, 20)}`, 'admin.sock');
}
