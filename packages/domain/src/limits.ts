/** Design defaults. Runtime configuration must remain within validated bounds. */
export const LIMITS = Object.freeze({
  maxFileBytes: 2 * 1024 ** 3,
  userQuotaBytes: 8 * 1024 ** 3,
  dataBudgetBytes: 32 * 1024 ** 3,
  diskReserveBytes: 2 * 1024 ** 3,
  maxConnections: 64,
  maxUserConnections: 2,
  maxActiveTasks: 32,
  maxUserActiveTasks: 4,
  taskWindowBytes: 1024 ** 2,
  connectionWindowBytes: 4 * 1024 ** 2,
  globalWindowBytes: 32 * 1024 ** 2,
  checkpointBytes: 256 * 1024,
  checkpointMs: 250,
  heartbeatMs: 15_000,
  heartbeatTimeoutMs: 45_000,
  tcpKeepaliveMs: 30_000
});
