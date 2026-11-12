/** Operator settings may tighten the reviewed ceilings; raising them needs a new resource review. */
export const DEFAULT_RESOURCES = Object.freeze({
  maxConnections: 64,
  maxUnauthenticatedConnections: 16,
  maxAddressConnections: 32,
  maxAddressUnauthenticatedConnections: 8,
  connectionRate: 20,
  connectionBurst: 40,
  addressConnectionRate: 5,
  addressConnectionBurst: 10,
  controlRequestRate: 20,
  controlRequestBurst: 40,
  flowEventRate: 2048,
  flowEventBurst: 4096,
  maxUserConnections: 2,
  maxActiveTasks: 32,
  maxUserActiveTasks: 4,
  maxUnfinishedTasks: 200,
  maxUserUnfinishedTasks: 20,
  maxFileBytes: 2 * 1024 ** 3,
  dataBudgetBytes: 32 * 1024 ** 3,
  diskReserveBytes: 2 * 1024 ** 3,
  maxInboundMetadataBytes: 16 * 1024,
  maxPayloadBytes: 64 * 1024,
});
export type ResourceLimits = { readonly [K in keyof typeof DEFAULT_RESOURCES]: number };
export type ResourceOverrides = Partial<ResourceLimits>;
export class ResourceConfigError extends Error {
  constructor() { super('RESOURCE_CONFIG_INVALID'); this.name = 'ResourceConfigError'; }
}

/** Pure validation is repeated at trust boundaries, including database Worker startup. */
export function resolveResources(input: unknown = {}): Readonly<ResourceLimits> {
  if (!input || typeof input !== 'object' || Array.isArray(input)
    || ![Object.prototype, null].includes(Object.getPrototypeOf(input))) throw new ResourceConfigError();
  const values: ResourceOverrides = {};
  for (const [key, value] of Object.entries(input)) {
    if (!Object.hasOwn(DEFAULT_RESOURCES, key)) throw new ResourceConfigError();
    const name = key as keyof ResourceLimits;
    // Keep room for the complete JSON of every core request: a 1024-byte
    // password may require 6144 escaped bytes, and cursors may be 2048 bytes.
    const minimum = name === 'maxInboundMetadataBytes' ? 8192 : name === 'maxPayloadBytes' ? 4096
      : name === 'diskReserveBytes' ? 1024 * 1024 : 1;
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < minimum || value > DEFAULT_RESOURCES[name]) {
      throw new ResourceConfigError();
    }
    Object.assign(values, { [name]: value });
  }
  // Independent ceilings compose by the strictest applicable limit. For example,
  // a global connection cap may safely be lower than an unchanged per-IP cap.
  return Object.freeze({ ...DEFAULT_RESOURCES, ...values });
}
