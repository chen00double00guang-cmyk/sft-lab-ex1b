import { constants } from "node:fs";
import { open, mkdir, link, unlink, lstat, opendir } from "node:fs/promises";
import { join } from "node:path";
import { createHash, randomUUID } from "node:crypto";
import { controlRequest, type FileControl } from "../../../packages/protocol/src/file-control.js";
const fail = () =>
  Object.assign(new Error("Deletion receipt unavailable"), { code: "DELETE_RECEIPT_UNAVAILABLE" });
/** One durable intent per file per identity. Unresolved receipts never lock unrelated files. */
export class DeleteJournal {
  private lane = Promise.resolve();
  constructor(private root: string) {}
  private serial<T>(fn: () => Promise<T>) {
    const p = this.lane.then(fn);
    this.lane = p.then(
      () => {},
      () => {},
    );
    return p;
  }
  private async directory(scope: string) {
    const dir = join(this.root, createHash("sha256").update(scope).digest("hex"));
    for (const p of [this.root, dir]) {
      await mkdir(p, { recursive: true, mode: 0o700 });
      const s = await lstat(p);
      if (!s.isDirectory() || s.uid !== process.getuid?.() || (s.mode & 0o777) !== 0o700) throw fail();
    }
    return dir;
  }
  private async filename(scope: string, id: string) {
    if (!/^[a-f0-9-]{36}$/.test(id)) throw fail();
    return join(await this.directory(scope), id + ".json");
  }
  private async sync(path: string) {
    const h = await open(path, constants.O_DIRECTORY | constants.O_NOFOLLOW);
    try {
      await h.sync();
    } finally {
      await h.close();
    }
  }
  private async read(name: string) {
    const f = await open(name, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK).catch((e) => {
      if (e.code === "ENOENT") return null;
      throw e;
    });
    if (!f) return null;
    try {
      const st = await f.stat();
      if (!st.isFile() || st.uid !== process.getuid?.() || (st.mode & 0o777) !== 0o600 || st.size > 1024)
        throw fail();
      const v = JSON.parse(await f.readFile("utf8"));
      if (!controlRequest(v) || v.action !== "delete") throw fail();
      return v;
    } finally {
      await f.close();
    }
  }
  list(scope: string) {
    return this.serial(async () => {
      const dir = await this.directory(scope),
        out: FileControl[] = [];
      for await (const e of await opendir(dir)) {
        if (e.isFile() && /^[a-f0-9-]{36}\.json$/.test(e.name)) {
          const op = await this.read(join(dir, e.name));
          if (op) out.push(op);
          if (out.length >= 128) break;
        }
      }
      return out;
    });
  }
  get(scope: string, id: string) {
    return this.serial(async () => this.read(await this.filename(scope, id)));
  }
  put(scope: string, op: FileControl) {
    return this.serial(async () => {
      const dir = await this.directory(scope),
        name = await this.filename(scope, op.fileId),
        prev = await this.read(name);
      if (prev) {
        if (prev.operationId !== op.operationId || prev.fileId !== op.fileId || prev.version !== op.version)
          throw fail();
        return;
      }
      const tmp = join(dir, randomUUID() + ".tmp");
      const f = await open(tmp, "wx", 0o600);
      try {
        try {
          await f.writeFile(JSON.stringify(op));
          await f.sync();
        } finally {
          await f.close();
        }
        await link(tmp, name);
        await this.sync(dir);
        await this.sync(this.root);
      } finally {
        await unlink(tmp).catch(() => {});
      }
    });
  }
  clear(scope: string, fileId: string, id: string) {
    return this.serial(async () => {
      const name = await this.filename(scope, fileId);
      if ((await this.read(name))?.operationId === id) {
        await unlink(name);
        await this.sync(await this.directory(scope));
      }
    });
  }
}
