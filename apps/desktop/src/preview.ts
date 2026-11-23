import { constants } from "node:fs";
import { lstat, mkdir, mkdtemp, open, readdir, realpath, rm } from "node:fs/promises";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { crc32, deflateSync } from "node:zlib";
import type { TransferFile } from "../../../packages/protocol/src/index.js";
export type PreviewPage = { status: "ok"; kind: "text" | "pdf"; content: string; pages: number; page: number };
const reject = (): never => {
  throw Object.assign(new Error("Unsupported preview"), { code: "PREVIEW_UNAVAILABLE" });
};
export function previewKind(name: string, bytes: string): "text" | "pdf" | null {
  const n = Number(bytes);
  if (!Number.isSafeInteger(n) || n < 0) return null;
  if (/\.pdf$/i.test(name) && n > 0 && n <= 32 * 1024 ** 2) return "pdf";
  return /\.(txt|md|csv|log|json)$/i.test(name) && n <= 1024 ** 2 ? "text" : null;
}
export async function previewRoot(userData: string) {
  const root = join(await realpath(userData), "sft-preview-v1");
  await mkdir(root, { recursive: true, mode: 0o700 });
  const s = await lstat(root);
  if (!s.isDirectory() || s.uid !== process.getuid?.() || (s.mode & 0o777) !== 0o700) reject();
  for (const e of await readdir(root, { withFileTypes: true }))
    if (e.isDirectory() && /^item-[A-Za-z0-9]{6}$/.test(e.name))
      await rm(join(root, e.name), { recursive: true, force: true });
  return root;
}
export async function previewDestination(root: string) {
  const folder = await mkdtemp(join(root, "item-"));
  const st = await lstat(folder, { bigint: true });
  return {
    folder,
    selection: {
      destinationPath: join(folder, "content"),
      parentIdentity: { dev: String(st.dev), ino: String(st.ino) },
    },
  };
}
// The fixed helper receives only verified stdin. The untrusted parser lives in a capped WebAssembly memory.
async function raster(data: Buffer, page: number, signal: AbortSignal): Promise<Buffer> {
  if (process.platform !== "darwin") return reject();
  const executable = await realpath("/usr/local/bin/node").catch(() => realpath("/opt/homebrew/bin/node"));
  const worker = await realpath(fileURLToPath(new URL("./pdf-raster-worker.cjs", import.meta.url))),
    wasm = await realpath(fileURLToPath(new URL("./pdfium.wasm", import.meta.url)));
  const profile =
    '(version 1)(deny default)(import "dyld-support.sb")(allow process-exec (literal (param "TOOL")))(allow signal (target self))(allow sysctl-read)(allow file-read-metadata)(allow file-read* (literal (param "SCRIPT")) (literal (param "WASM")) (literal (param "TOOL")) (subpath "/System") (subpath "/usr/lib") (subpath "/opt/homebrew/Cellar") (subpath "/opt/homebrew/opt") (literal "/dev/null") (literal "/dev/urandom"))(allow file-map-executable (literal (param "TOOL")) (subpath "/System") (subpath "/usr/lib") (subpath "/opt/homebrew/Cellar"))(allow mach-lookup (global-name "com.apple.system.logger") (global-name "com.apple.logd") (global-name "com.apple.system.notification_center"))';
  const args = [
    "-D",
    "TOOL=" + executable,
    "-D",
    "SCRIPT=" + worker,
    "-D",
    "WASM=" + wasm,
    "-p",
    profile,
    executable,
    "--no-warnings",
    "--no-addons",
    "--permission",
    "--allow-fs-read=" + worker,
    "--allow-fs-read=" + wasm,
    "--wasm-max-mem-pages=2048",
    "--max-old-space-size=96",
    "--max-semi-space-size=4",
    worker,
    String(page),
  ];
  return new Promise((resolve, no) => {
    const child = execFile(
      "/usr/bin/sandbox-exec",
      args,
      {
        cwd: "/",
        encoding: "buffer",
        timeout: 10000,
        killSignal: "SIGKILL",
        maxBuffer: 12 + 1280 * 1280 * 4,
        signal,
        env: { LANG: "C", PATH: "/usr/bin:/bin", HOME: "/var/empty" },
      },
      (err, out) => (err ? no(err) : resolve(out)),
    );
    child.stdin?.on("error", () => {});
    child.stdin?.end(data);
  });
}
function png(w: number, h: number, rgba: Buffer) {
  const chunk = (name: string, bytes: Buffer) => {
    const tag = Buffer.from(name);
    const n = Buffer.alloc(4),
      crc = Buffer.alloc(4);
    n.writeUInt32BE(bytes.length);
    crc.writeUInt32BE(crc32(bytes, crc32(tag)));
    return Buffer.concat([n, tag, bytes, crc]);
  };
  const header = Buffer.alloc(13);
  header.writeUInt32BE(w, 0);
  header.writeUInt32BE(h, 4);
  header[8] = 8;
  header[9] = 6;
  const rows = Buffer.alloc((4 * w + 1) * h);
  for (let i = 0; i < h; i++) rgba.copy(rows, i * (4 * w + 1) + 1, i * 4 * w, (i + 1) * 4 * w);
  return Buffer.concat([
    Buffer.from("89504e470d0a1a0a", "hex"),
    chunk("IHDR", header),
    chunk("IDAT", deflateSync(rows, { level: 1 })),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}
export async function renderPreview(
  path: string,
  file: TransferFile,
  page: number,
  signal: AbortSignal,
): Promise<PreviewPage> {
  const kind = previewKind(file.name, file.size);
  if (!kind || !Number.isSafeInteger(page) || page < 1 || page > 2000) return reject();
  const fd = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  let data: Buffer;
  try {
    const st = await fd.stat();
    if (
      !st.isFile() ||
      st.nlink !== 1 ||
      st.size !== Number(file.size) ||
      st.uid !== process.getuid?.() ||
      (st.mode & 0o077) !== 0
    )
      return reject();
    data = await fd.readFile();
  } finally {
    await fd.close();
  }
  try {
    if (data.length !== Number(file.size) || createHash("sha256").update(data).digest("hex") !== file.sha256)
      return reject();
    if (kind === "text") {
      const content = new TextDecoder("utf-8", { fatal: true }).decode(data);
      if (page !== 1 || data.some((b) => (b < 32 && b !== 9 && b !== 10 && b !== 13) || b === 127))
        return reject();
      return { status: "ok", kind, content, page, pages: 1 };
    }
    if (!data.subarray(0, 5).equals(Buffer.from("%PDF-"))) return reject();
    const img = await raster(data, page, signal);
    if (img.length < 12) return reject();
    const w = img.readUInt32BE(0),
      h = img.readUInt32BE(4),
      pages = img.readUInt32BE(8);
    if (!w || w > 1280 || !h || h > 1280 || page > pages || pages > 2000 || img.length !== 12 + w * h * 4)
      return reject();
    return { status: "ok", kind: "pdf", content: png(w, h, img.subarray(12)).toString("base64"), pages, page };
  } finally {
    data.fill(0);
  }
}
