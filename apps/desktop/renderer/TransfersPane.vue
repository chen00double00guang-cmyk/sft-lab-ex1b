<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from "vue";
import { describeCode, type RuntimeSnapshot, type ActionResult, type UploadTaskView } from "../src/shared.js";
import {
  commands,
  formatSize,
  group,
  phaseLabel,
  taskKey,
  taskName,
  type Group,
  type Task,
  type Intent,
} from "./presentation.js";
import Icon from "./Icon.vue";
import Overlay from "./Overlay.vue";
const props = defineProps<{ runtime: RuntimeSnapshot; refresh: () => Promise<void> }>();
const emit = defineEmits<{ retryUpload: [task: UploadTaskView]; accepted: [key: string] }>();
const filter = ref<Group | "全部">("全部"),
  direction = ref<Task["direction"] | "all">("all");
const rows = computed<Task[]>(() => [...props.runtime.session.uploads, ...props.runtime.session.downloads]);
const scoped = computed(() =>
  rows.value.filter((t) => direction.value === "all" || t.direction === direction.value),
);
const groups = ["全部", "进行中", "待处理", "已结束"] as const;
const visible = computed(() =>
  scoped.value.filter((t) => filter.value === "全部" || group(t) === filter.value),
);
const count = (g: (typeof groups)[number]) => scoped.value.filter((t) => g === "全部" || g === group(t)).length;
const menu = ref(""),
  confirmKey = ref(""),
  touched = ref<Record<string, boolean>>({}),
  errors = ref<Record<string, string>>({});
const pending = computed(() => rows.value.find((t) => taskKey(t) === confirmKey.value));
const heading = ref<HTMLElement>();
const api = window.sftDesktop!;
let alive = true;
const allowed = (t: Task) => commands(t, props.runtime.session);
function primary(t: Task) {
  return (["pause", "resume", "recover", "cleanup", "retry"] as Intent[]).find((k) => allowed(t)[k]);
}
function more(t: Task) {
  return (Object.keys(allowed(t)) as Intent[]).filter((k) => k !== primary(t));
}
function percent(t: Task) {
  return Math.min(
    100,
    t.sizeBytes === "0"
      ? t.phase === "COMPLETED" || (t.direction === "download" && t.localCommitted)
        ? 100
        : 0
      : Math.floor((100 * Number(t.durableBytes)) / Number(t.sizeBytes)),
  );
}
function run(t: Task, intent: Intent) {
  if (menu.value)
    document
      .getElementById("task-" + taskKey(t))
      ?.querySelector<HTMLButtonElement>("button[aria-expanded]")
      ?.focus();
  menu.value = "";
  if (!allowed(t)[intent]) return;
  if (intent === "cancel" || intent === "cleanup") {
    destructive.value = intent;
    confirmKey.value = taskKey(t);
    return;
  }
  void perform(taskKey(t), intent);
}
const destructive = ref<"cancel" | "cleanup">("cancel");
watch(
  () => pending.value && allowed(pending.value)[destructive.value],
  (v) => {
    if (!v) confirmKey.value = "";
  },
);
async function perform(key: string, intent: Intent) {
  if (touched.value[key]) return;
  touched.value[key] = true;
  confirmKey.value = "";
  errors.value[key] = "";
  let selection: string | null = null;
  try {
    await props.refresh();
    const t = rows.value.find((t) => taskKey(t) === key);
    if (!alive || !t || !allowed(t)[intent]) return;
    const operationId = t.operationId;
    let result: ActionResult;
    if (intent === "retry" && t.direction === "upload") {
      if (
        props.runtime.session.directory.dirId !== t.dirId ||
        !props.runtime.session.directory.actions.includes("WRITE")
      ) {
        errors.value[key] = "请先在文件页打开原可写目录，再从头重试。";
        return;
      }
      emit("retryUpload", t);
      return;
    } else if (intent === "retry" && t.direction === "download") {
      const r = await api.selectDownloadRetry(operationId);
      if (r.status === "selected") selection = r.selection.selectionId;
      if (!alive || r.status === "cancelled") return;
      if (r.status === "error") {
        errors.value[key] = r.message;
        return;
      }
      const out = await api.startDownload({ selectionId: r.selection.selectionId, fileId: t.file.fileId });
      if (out.status === "accepted") {
        selection = null;
        await props.refresh();
        if (alive) emit("accepted", `download:${out.operationId}`);
        return;
      }
      result = out;
    } else if (intent === "resume" && t.direction === "upload") {
      const r = await api.selectUploadResume(operationId);
      if (r.status === "selected") selection = r.selection.selectionId;
      if (!alive || r.status === "cancelled") return;
      if (r.status === "error") {
        errors.value[key] = r.message;
        return;
      }
      result = await api.resumeUpload({ operationId, selectionId: r.selection.selectionId });
      if (result.status === "ok") selection = null;
    } else if (
      t.direction === "download" &&
      ["pause", "cancel", "refresh", "recover", "cleanup"].includes(intent)
    )
      result = await api.downloadCommand({
        operationId,
        action: intent as "pause" | "cancel" | "refresh" | "recover" | "cleanup",
      });
    else if (t.direction === "upload" && (intent === "pause" || intent === "cancel" || intent === "refresh"))
      result = await api.taskCommand({ operationId, action: intent });
    else return;
    await props.refresh();
    if (alive && result.status === "error") errors.value[key] = result.message;
  } catch {
    if (alive) errors.value[key] = "操作未确认，请核实这项任务的状态。";
  } finally {
    if (selection) await api.releaseSelection(selection).catch(() => undefined);
    delete touched.value[key];
  }
}
onBeforeUnmount(() => {
  alive = false;
});
function focus(key?: string) {
  if (key) {
    filter.value = "全部";
    direction.value = "all";
  }
  void nextTick(() => {
    const el = key ? document.getElementById("task-" + key) : null;
    (el ?? heading.value)?.focus();
  });
}
defineExpose({ focus });
</script>
<template>
  <section class="page" aria-label="传输任务">
    <div class="page-heading"><h1 ref="heading" tabindex="-1">传输任务</h1></div>
    <div class="toolbar">
      <div class="segments" aria-label="任务状态">
        <button
          v-for="g in groups"
          :key="g"
          :aria-pressed="filter === g"
          @click="
            filter = g;
            menu = '';
          "
        >
          {{ g }} <span>{{ count(g) }}</span>
        </button>
      </div>
      <select v-model="direction" aria-label="传输方向" @change="menu = ''">
        <option value="all">全部方向</option>
        <option value="upload">上传</option>
        <option value="download">下载</option>
      </select>
    </div>
    <p
      v-for="code in new Set(
        [runtime.session.uploadRecoveryCode, runtime.session.downloadRecoveryCode].filter(Boolean),
      )"
      :key="String(code)"
      class="notice error"
      role="status"
    >
      {{ describeCode(code) }}
    </p>
    <div class="task-head"><span>任务</span><span>传输进度</span><span>操作</span></div>
    <article v-for="t in visible" :id="'task-' + taskKey(t)" :key="taskKey(t)" tabindex="-1" class="task-row">
      <div class="file-cell">
        <span class="doc-icon"><Icon name="FileText" :size="25" /></span>
        <div class="task-name">
          <strong :title="taskName(t)">{{ taskName(t) }}</strong
          ><small
            >{{ t.direction === "upload" ? "上传" : "下载"
            }}<template v-if="t.direction === 'download' && t.name !== taskName(t)">
              · 来源：{{ t.name }}</template
            ><template v-else-if="t.direction === 'upload' && t.dirId === runtime.session.directory.dirId">
              · 目标：{{ runtime.session.directory.breadcrumbs.map((c) => c.name).join(" / ") }}</template
            ></small
          >
        </div>
      </div>
      <div class="meter" :data-state="group(t)">
        <div>
          <strong>{{ phaseLabel(t) }}</strong
          ><span>{{ percent(t) }}%</span>
        </div>
        <progress max="100" :value="percent(t)" :aria-label="taskName(t) + ' 持久化进度'" />
        <div>
          <small>{{ formatSize(t.durableBytes) }} / {{ formatSize(t.sizeBytes) }}</small
          ><small v-if="t.phase === 'TRANSFERRING'">{{ formatSize(String(t.speedBytesPerSecond)) }}/s</small>
        </div>
      </div>
      <div class="task-actions">
        <button
          v-if="primary(t)"
          :aria-label="allowed(t)[primary(t)!] + ' ' + taskName(t)"
          :disabled="touched[taskKey(t)] || t.refreshing"
          @click="run(t, primary(t)!)"
        >
          {{ allowed(t)[primary(t)!] }}</button
        ><button
          class="icon"
          :aria-label="'更多操作 ' + taskName(t)"
          :aria-expanded="menu === taskKey(t)"
          title="更多操作"
          @click="menu = menu === taskKey(t) ? '' : taskKey(t)"
        >
          <Icon name="Ellipsis" />
        </button>
        <div
          v-if="menu === taskKey(t)"
          class="action-menu"
          @keyup.esc="menu = ''"
          @focusout="
            (e) => {
              if (!(e.currentTarget as HTMLElement).parentElement?.contains(e.relatedTarget as Node)) menu = '';
            }
          "
        >
          <button
            v-for="a in more(t)"
            :key="a"
            :class="{ dangerText: a === 'cancel' }"
            :disabled="touched[taskKey(t)] || t.refreshing"
            :aria-label="allowed(t)[a] + ' ' + taskName(t)"
            @click="run(t, a)"
          >
            {{ allowed(t)[a] }}
          </button>
          <details>
            <summary>任务标识</summary>
            <code>{{ t.operationId }}</code
            ><code v-if="t.transferId">{{ t.transferId }}</code>
          </details>
        </div>
      </div>
      <p v-if="errors[taskKey(t)] || t.commandCode || t.code" class="row-error" role="status">
        {{ errors[taskKey(t)] || describeCode(t.commandCode ?? t.code) }}
      </p>
    </article>
    <div v-if="!visible.length" class="empty">
      <Icon name="ArrowDownUp" :size="30" />
      <p>{{ rows.length ? "当前筛选下没有任务" : "暂无传输任务" }}</p>
    </div>
    <Overlay v-if="pending" :title="allowed(pending)[destructive] ?? '确认操作'" @dismiss="confirmKey = ''"
      ><div class="modal-body">
        <Icon name="CircleStop" class="dangerText" :size="28" />
        <h2 class="wrap">{{ allowed(pending)[destructive] }}「{{ taskName(pending) }}」？</h2>
        <p>
          {{
            destructive === "cleanup" || allowed(pending).cancel === "清理任务残片"
              ? "将清理此任务遗留的记录或残片。"
              : `已持久化 ${formatSize(pending.durableBytes)}。取消后不能沿用此任务的断点，重试将从 0 开始。`
          }}其他任务不受影响。
        </p>
      </div>
      <div class="modal-actions">
        <button data-initial @click="confirmKey = ''">
          {{
            pending.phase === "TRANSFERRING"
              ? pending.direction === "download"
                ? "继续下载"
                : "继续上传"
              : "保留任务"
          }}</button
        ><button class="danger" @click="perform(taskKey(pending), destructive)">
          {{
            destructive === "cleanup" || allowed(pending).cancel === "清理任务残片" ? "确认清理" : "确认取消"
          }}
        </button>
      </div></Overlay
    >
  </section>
</template>
