import { canRetryDownload } from "../src/download-retry.js";
import type { DesktopSession, UploadTaskView, DownloadTaskView, RuntimeSnapshot } from "../src/shared.js";
export type Task = UploadTaskView | DownloadTaskView;
export type Group = "进行中" | "待处理" | "已结束";
export const taskKey = (t: Task) => `${t.direction}:${t.operationId}`;
export const taskName = (t: Task) => (t.direction === "download" ? t.localName || t.name : t.name);
export function identity(r: RuntimeSnapshot) {
  return JSON.stringify([r.profile?.selectionId, r.session.connectionId, r.session.user?.userId, r.agent.pid]);
}
export function group(t: Task): Group {
  if (t.direction === "download") {
    if (t.cleanupPending) return "待处理";
    if (t.localCommitted)
      return t.receiptAcknowledged ? "已结束" : t.canRecover || t.code ? "待处理" : "进行中";
  }
  if (
    t.code === "CANCEL_UNCONFIRMED" ||
    t.commandCode === "CANCEL_UNCONFIRMED" ||
    ["PAUSED", "INTERRUPTED", "RECOVERY_REQUIRED"].includes(t.phase)
  )
    return "待处理";
  if ((t.direction === "download" && t.canRecover) || (t.direction === "upload" && t.canResume))
    return "待处理";
  if (t.direction === "download" && t.phase === "COMPLETED") return "待处理"; // No local proof of a saved file.
  return ["COMPLETED", "CANCELLED", "FAILED", "EXPIRED"].includes(t.phase) ? "已结束" : "进行中";
}
export function phaseLabel(t: Task) {
  if (t.direction === "download" && t.localCommitted)
    return t.receiptAcknowledged ? "已保存 · 回执已确认" : "已保存 · 回执待确认";
  if (t.code === "CANCEL_UNCONFIRMED" || t.commandCode === "CANCEL_UNCONFIRMED") return "取消待核实";
  return {
    QUEUED: "排队中",
    OPENING: "检查源文件",
    HASHING: "计算摘要",
    PREPARING: "准备中",
    TRANSFERRING: t.direction === "upload" ? "上传中" : "下载中",
    VERIFYING: "校验中",
    COMMITTING: t.direction === "upload" ? "发布中" : "保存中",
    PAUSING: "保存断点中",
    PAUSED: "已暂停",
    INTERRUPTED: "已中断",
    RECOVERY_REQUIRED: "等待核实",
    CANCELLING: "取消中",
    LOCAL_COMMITTED: "核实本地结果",
    COMPLETED: t.direction === "upload" ? "已发布" : "核实本地结果",
    CANCELLED: "已取消",
    FAILED: "失败",
    EXPIRED: "已过期",
  }[t.phase];
}
export function formatSize(value: string) {
  const n = Number(value);
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
  let v = n / 1024,
    i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toLocaleString("zh-CN", { maximumFractionDigits: 1 })} ${units[i]}`;
}
export type Intent = "pause" | "resume" | "recover" | "retry" | "refresh" | "cancel" | "cleanup";
export function commands(t: Task, session: DesktopSession): Partial<Record<Intent, string>> {
  const c: Partial<Record<Intent, string>> = {};
  if (t.canPause) c.pause = "暂停";
  if (t.direction === "upload") {
    if (t.canResume) c.resume = "选源并恢复";
    else if (["FAILED", "CANCELLED"].includes(t.phase)) c.retry = "从头重试";
  } else {
    if (t.canRecover)
      c.recover = t.localCommitted ? "补发回执" : session.resumeEnabled ? "核验并恢复" : "核实本地结果";
    if (t.cleanupPending) c.cleanup = "重试清理记录";
    if (canRetryDownload(t)) c.retry = "从头重试";
  }
  if (t.canRefresh) c.refresh = "刷新状态";
  if (t.canCancel)
    c.cancel =
      t.direction === "download" && t.phase === "FAILED" && !t.canRecover ? "清理任务残片" : "取消任务";
  return c;
}
