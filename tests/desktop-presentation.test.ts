import assert from "node:assert/strict";
import test from "node:test";
import { emptySession, type UploadTaskView, type DownloadTaskView } from "../apps/desktop/src/shared.js";
import { commands, group, phaseLabel, taskKey, taskName } from "../apps/desktop/renderer/presentation.js";
const common = {
  operationId: "one",
  transferId: null,
  name: "source.zip",
  sizeBytes: "100",
  durableBytes: "100",
  speedBytesPerSecond: 0,
  code: null,
  commandCode: null,
  canCancel: false,
  canRefresh: false,
  refreshing: false,
  canPause: false,
};
const upload: UploadTaskView = {
  ...common,
  dirId: "root",
  direction: "upload",
  sentBytes: "100",
  phase: "VERIFYING",
  canResume: false,
};
const download: DownloadTaskView = {
  ...common,
  direction: "download",
  localName: "copy-A.zip",
  file: {
    fileId: "file",
    dirId: "root",
    objectId: "obj",
    version: "1",
    name: common.name,
    size: "100",
    sha256: "0".repeat(64),
    committedAtMs: 0,
  },
  receivedBytes: "100",
  phase: "VERIFYING",
  localCommitted: false,
  receiptAcknowledged: false,
  canRecover: false,
  cleanupPending: false,
  canRetry: false,
};
test("reaching 100 percent never substitutes for publication or a confirmed receipt", () => {
  assert.equal(group(upload), "进行中");
  assert.equal(group(download), "进行中");
  assert.equal(group({ ...upload, phase: "COMPLETED" }), "已结束");
  assert.equal(group({ ...download, phase: "COMPLETED" }), "待处理");
  const saved = { ...download, localCommitted: true };
  assert.equal(group(saved), "进行中");
  assert.equal(group({ ...saved, canRecover: true }), "待处理");
  assert.equal(phaseLabel(saved), "已保存 · 回执待确认");
  assert.equal(group({ ...saved, receiptAcknowledged: true }), "已结束");
});
test("cleanup and uncertain cancellation stay actionable; retry does not reopen an ended job", () => {
  assert.equal(group({ ...download, phase: "CANCELLED", canRetry: true }), "已结束");
  assert.equal(group({ ...download, phase: "FAILED", cleanupPending: true }), "待处理");
  assert.equal(group({ ...upload, phase: "FAILED", code: "CANCEL_UNCONFIRMED" }), "待处理");
  assert.equal(group({ ...upload, phase: "PAUSED" }), "待处理");
  assert.equal(phaseLabel({ ...upload, phase: "FAILED" }), "失败");
});
test("action names and identity distinguish direction, saved name, recovery and restart", () => {
  const s = emptySession();
  s.resumeEnabled = true;
  assert.notEqual(taskKey(upload), taskKey(download));
  assert.equal(taskName(download), "copy-A.zip");
  assert.equal(commands({ ...upload, canResume: true }, s).resume, "选源并恢复");
  const c = commands({ ...download, localCommitted: true, canRecover: true }, s);
  assert.equal(c.recover, "补发回执");
  assert(!c.retry);
  assert.equal(commands({ ...download, phase: "FAILED", canRetry: true }, s).retry, "从头重试");
  assert.equal(commands({ ...download, canPause: true }, s).cancel, undefined);
});
