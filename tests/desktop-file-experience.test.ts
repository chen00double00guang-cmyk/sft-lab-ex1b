import test from "node:test";
import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { mkdtemp, rm, writeFile, readdir, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { previewKind, renderPreview, previewRoot, previewDestination } from "../apps/desktop/src/preview.js";
import { DeleteJournal } from "../apps/desktop/src/delete-journal.js";
import { validUploadName, validUploadInput } from "../apps/desktop/src/shared.js";
import { controlRequest } from "../packages/protocol/src/file-control.js";
test("native names retain suffixes, compounds, case, hidden and extensionless names; aliases never enter IPC", () => {
  const ids = { selectionId: randomUUID(), dirId: randomUUID() };
  assert(validUploadInput(ids));
  for (const name of [
    "3 - Chapter 1 Basic Concepts.pdf",
    ".env",
    "archive.tar.gz",
    "Notes.PDF",
    "README",
    "e\u0301.txt",
  ]) {
    assert(validUploadName(name.normalize("NFC")));
    assert(!validUploadInput({ ...ids, name }));
  }
});
test("preview is bounded and strict UTF-8; markup is plain text, not a document", async (t) => {
  const base = await mkdtemp(join(tmpdir(), "sft-preview-unit-"));
  t.after(() => rm(base, { recursive: true, force: true }));
  const root = await previewRoot(base),
    dest = await previewDestination(root),
    p = dest.selection.destinationPath;
  assert.equal(previewKind("file.html", "10"), null);
  assert.equal(previewKind("file.pdf", String(32 * 1024 ** 2 + 1)), null);
  assert.equal(previewKind("file.TXT", String(1024 ** 2 + 1)), null);
  const decode = async (bytes: Buffer, hash = createHash("sha256").update(bytes).digest("hex")) => {
    await writeFile(p, bytes, { mode: 0o600 });
    return renderPreview(
      p,
      {
        fileId: randomUUID(),
        objectId: randomUUID(),
        dirId: randomUUID(),
        version: "1",
        name: "file.txt",
        size: String(bytes.length),
        sha256: hash,
        committedAtMs: 1,
      },
      1,
      new AbortController().signal,
    );
  };
  const text = "<p>文字不是 HTML</p>";
  assert.equal((await decode(Buffer.from(text))).content, text);
  await assert.rejects(decode(Buffer.from([0xff])));
  await assert.rejects(decode(Buffer.from([0])));
  await assert.rejects(decode(Buffer.from("A"), "0".repeat(64)));
  await writeFile(join(base, "user.txt"), "keep");
  await symlink(base, join(root, "item-999999"));
  await previewRoot(base);
  assert.deepEqual(await readdir(root), ["item-999999"]);
  assert((await readdir(base)).includes("user.txt"));
});
test("deletion journal persists identity-scoped original ID, refuses conflicts and cannot clear a newer intent", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "sft-delete-proof-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const s = "profile/server/owner",
    first = { action: "delete" as const, fileId: randomUUID(), version: "1", operationId: randomUUID() };
  const j = new DeleteJournal(dir);
  assert(controlRequest(first));
  await j.put(s, first);
  const reopened = new DeleteJournal(dir);
  assert.deepEqual(await reopened.get(s, first.fileId), first);
  assert.equal(await reopened.get("other", first.fileId), null);
  await reopened.put(s, first);
  await assert.rejects(reopened.put(s, { ...first, operationId: randomUUID() }));
  const second = { ...first, fileId: randomUUID(), operationId: randomUUID() };
  await reopened.put(s, second);
  assert.equal((await reopened.list(s)).length, 2);
  await reopened.clear(s, first.fileId, randomUUID());
  assert.deepEqual(await reopened.get(s, first.fileId), first);
  await reopened.clear(s, first.fileId, first.operationId);
  assert.equal(await reopened.get(s, first.fileId), null);
  assert.deepEqual(await reopened.get(s, second.fileId), second);
});
