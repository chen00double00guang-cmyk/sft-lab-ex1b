import type { JsonObject } from "./types.js";
export const FILE_CONTROL_CAP = "file_controls_v1";
export type FileControl = {
  action: "watch" | "unwatch" | "permissions" | "delete" | "delete_status";
  fileId: string;
  version: string;
  operationId: string;
};
export function controlRequest(v: unknown): v is FileControl {
  if (!v || typeof v !== "object" || Array.isArray(v)) return false;
  const o = v as JsonObject;
  const id = (s: unknown) =>
    typeof s === "string" && /^[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}$/.test(s);
  return (
    Object.keys(o).length === 4 &&
    typeof o.action === "string" &&
    ["watch", "unwatch", "permissions", "delete", "delete_status"].includes(o.action) &&
    id(o.fileId) &&
    id(o.operationId) &&
    typeof o.version === "string" &&
    /^[1-9]\d{0,19}$/.test(o.version) &&
    BigInt(o.version) <= 0xffffffffffffffffn
  );
}
