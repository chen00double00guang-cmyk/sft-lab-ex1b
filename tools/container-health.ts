import { callAdmin } from '../apps/server/src/admin/client.js';
try {
  const result = await callAdmin('/run/app/admin.sock', 'health');
  if (result.healthy !== true) process.exitCode = 1;
} catch { process.exitCode = 1; }
