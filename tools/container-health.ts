/** Temporary readiness probe: verified TLS + HELLO; not admin/DB/storage health. */
import { SessionClient } from '../packages/client/src/session.js';
import { loadClientTrust } from '../packages/security/src/index.js';

const session = new SessionClient();
const deadline = setTimeout(() => { session.disconnect('HEALTH_TIMEOUT'); process.exitCode = 1; }, 5_000);
try {
  const trust = await loadClientTrust({ caFile: '/run/secrets/sft/ca.pem', crlFile: '/run/secrets/sft/crl.pem' });
  const result = await session.connect({ host: '127.0.0.1', port: 7443, servername: 'localhost', trust });
  if (result.state !== 'awaiting-auth') throw new Error('HELLO failed');
} catch { process.exitCode = 1; }
finally { clearTimeout(deadline); session.disconnect(); }
