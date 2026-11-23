<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from "vue";
import {
  describeCode,
  validUploadName,
  type RuntimeSnapshot,
  type DirectoryCommand,
  type FileSelection,
  type UploadTaskView,
} from "../src/shared.js";
import Icon from "./Icon.vue";
import Overlay from "./Overlay.vue";
import { formatSize } from "./presentation.js";
import type { DirectoryEntry } from "../../../packages/protocol/src/index.js";
import type { PreviewPage } from "../src/preview.js";
import type { FileControl } from "../../../packages/protocol/src/file-control.js";
const props = defineProps<{ runtime: RuntimeSnapshot; refresh: () => Promise<void> }>();
const emit = defineEmits<{ accepted: [key: string] }>();
const api = window.sftDesktop!;
const dir = computed(() => props.runtime.session.directory),
  roots = computed(() => props.runtime.session.roots);
const write = computed(
  () =>
    dir.value.state === "ready" &&
    !!dir.value.dirId &&
    dir.value.actions.includes("WRITE") &&
    props.runtime.session.uploadAvailable &&
    props.runtime.capabilities.upload,
);
const busy = ref(false),
  notice = ref(""),
  query = ref(""),
  rootPopup = ref(false),
  draftError = ref("");
const draft = ref<{ source: FileSelection; dirId: string; path: string } | null>(null);
const heading = ref<HTMLElement>();
let alive = true,
  epoch = 0,
  expiry: ReturnType<typeof setTimeout> | undefined;
const entries = computed(() =>
  dir.value.entries
    .filter((e) =>
      (e.kind === "file" ? e.file.name : e.name)
        .toLocaleLowerCase()
        .includes(query.value.trim().toLocaleLowerCase()),
    )
    .sort((a, b) => Number(b.kind === "directory") - Number(a.kind === "directory")),
);
const title = computed(() => dir.value.breadcrumbs.at(-1)?.name ?? "授权目录");
const entryKey = (e: DirectoryEntry) =>
  e.kind === "file" ? `f:${e.file.fileId}:${e.file.version}` : `d:${e.dirId}`;
const selected = ref(""),
  picked = computed(() => entries.value.find((e) => entryKey(e) === selected.value));
const mayDelete = ref(false),
  deleteConfirm = ref(""),
  deleting = ref(false);
const pendingRecords = ref<FileControl[]>([]),
  journalReady = ref(false);
const receipt = computed(() => {
  const e = picked.value;
  return e?.kind === "file" ? (pendingRecords.value.find((r) => r.fileId === e.file.fileId) ?? null) : null;
});
async function loadReceipts() {
  try {
    const ops = await api.pendingDelete();
    if (alive) {
      pendingRecords.value = ops;
      journalReady.value = true;
    }
  } catch {
    journalReady.value = false;
    if (alive) notice.value = "删除记录无法读取，已停用删除。";
  }
}
void loadReceipts();
const canRequestDelete = computed(
  () =>
    journalReady.value &&
    mayDelete.value &&
    picked.value?.kind === "file" &&
    (!receipt.value ||
      (picked.value.file.fileId === receipt.value.fileId &&
        picked.value.file.version === receipt.value.version)),
);
async function checkReceipt(r: FileControl) {
  if (deleting.value) return;
  deleting.value = true;
  try {
    const result = await api.fileControl({ ...r, action: "delete_status" });
    if (!alive) return;
    if (result.status === "ok") {
      await loadReceipts();
      notice.value = "服务器已确认移除文件。";
      if (dir.value.dirId) await browse({ action: "refresh" });
    } else
      notice.value =
        result.code === "NO_DELETE_RECEIPT"
          ? "服务器尚无成功回执；已保留原编号，不影响其他文件。"
          : "暂时无法核实删除结果。";
  } catch {
    if (alive) notice.value = "未能核实，请稍后重试。";
  } finally {
    deleting.value = false;
  }
}
let permissionEpoch = 0;
watch([() => (picked.value ? entryKey(picked.value) : ""), write], async () => {
  const seq = ++permissionEpoch;
  mayDelete.value = false;
  deleteConfirm.value = "";
  const e = picked.value;
  if (!props.runtime.session.fileControls || !write.value || e?.kind !== "file" || !e.actions.includes("READ"))
    return;
  try {
    const [r, local] = await Promise.all([
      api.fileControl({
        action: "permissions",
        fileId: e.file.fileId,
        version: e.file.version,
        operationId: crypto.randomUUID(),
      }),
      api.pendingDelete(e.file.fileId),
    ]);
    if (alive && seq === permissionEpoch) {
      pendingRecords.value = [...pendingRecords.value.filter((p) => p.fileId !== e.file.fileId), ...local];
      mayDelete.value = r.status === "ok";
    }
  } catch {
    /* fail closed */
  }
});
async function removeFile() {
  const e = picked.value;
  if (
    deleting.value ||
    !canRequestDelete.value ||
    !e ||
    e.kind !== "file" ||
    deleteConfirm.value !== entryKey(e)
  )
    return;
  const r: FileControl = receipt.value ?? {
    fileId: e.file.fileId,
    version: e.file.version,
    operationId: crypto.randomUUID(),
    action: "delete",
  };
  deleting.value = true;
  deleteConfirm.value = "";
  try {
    const out = await api.fileControl(r);
    if (!alive) return;
    await loadReceipts();
    if (!alive) return;
    notice.value =
      out.status === "ok"
        ? "已从服务器移除文件。"
        : out.code === "FILE_IN_USE"
          ? "文件仍有下载、断点、回执或预览占用，未删除。"
          : receipt.value
            ? "删除结果待核实。"
            : "权限或版本已变化，未删除。";
  } catch {
    if (alive) notice.value = "未收到删除确认，请先核实。";
  } finally {
    deleting.value = false;
  }
}
const viewToken = ref(""),
  viewPage = ref<PreviewPage | null>(null),
  viewError = ref(""),
  viewBusy = ref(false);
const supported = (e: DirectoryEntry) =>
  e.kind === "file" &&
  e.actions.includes("READ") &&
  props.runtime.session.fileControls &&
  (/\.pdf$/i.test(e.file.name)
    ? Number(e.file.size) > 0 && Number(e.file.size) <= 32 * 1024 ** 2
    : /\.(txt|md|csv|log|json)$/i.test(e.file.name) && Number(e.file.size) <= 1024 ** 2);
function closeView() {
  const t = viewToken.value;
  viewToken.value = "";
  viewPage.value = null;
  viewError.value = "";
  viewBusy.value = false;
  if (t) void api.closeView(t).catch(() => undefined);
}
watch(
  () => props.runtime.session.revokedView,
  (t) => {
    if (t && t === viewToken.value) {
      closeView();
      notice.value = "读取权限已变化，预览已关闭。";
    }
  },
);
function clearPick() {
  selected.value = "";
  closeView();
}
watch([() => dir.value.dirId, () => dir.value.page], clearPick);
watch(picked, (e) => {
  if (!e) {
    clearPick();
    return;
  }
  if (!supported(e)) closeView();
});
onBeforeUnmount(closeView);
async function showPage(n: number) {
  const e = picked.value;
  if (e?.kind !== "file" || viewBusy.value || !supported(e)) return;
  const token = viewToken.value || crypto.randomUUID();
  viewToken.value = token;
  viewBusy.value = true;
  viewError.value = "";
  try {
    const r = await api.fileView(e.file.fileId, e.file.version, token, n);
    if (viewToken.value !== token) return;
    if (r.status === "ok") viewPage.value = r;
    else {
      closeView();
      notice.value = `无法安全预览此文件，可以下载到本机。（${r.code}）`;
    }
  } catch {
    if (viewToken.value === token) {
      closeView();
      notice.value = "预览未完成，可以下载到本机。";
    }
  } finally {
    if (viewToken.value === token) viewBusy.value = false;
  }
}
function openEntry(e: DirectoryEntry) {
  selected.value = entryKey(e);
  if (e.kind === "directory") {
    if (e.actions.includes("LIST")) void browse({ action: "open", dirId: e.dirId });
  } else if (supported(e)) void showPage(1);
  else notice.value = "此格式或大小暂不支持预览，请使用下载。";
}
function rowKey(ev: KeyboardEvent, e: DirectoryEntry, i: number) {
  if (ev.target !== ev.currentTarget) return;
  if (ev.key === "Enter") {
    ev.preventDefault();
    openEntry(e);
  } else if (ev.key === "Escape") {
    clearPick();
  } else if (["ArrowDown", "ArrowUp", " "].includes(ev.key)) {
    ev.preventDefault();
    const j = Math.max(
      0,
      Math.min(entries.value.length - 1, i + (ev.key === "ArrowDown" ? 1 : ev.key === "ArrowUp" ? -1 : 0)),
    );
    selected.value = entryKey(entries.value[j]!);
    document.getElementById("entry-" + j)?.focus();
  }
}
const highlighted = ref<string[]>([]);
let flash: ReturnType<typeof setTimeout> | undefined;
watch(
  () => dir.value.publication?.sequence,
  () => {
    clearTimeout(flash);
    highlighted.value = [];
    const ev = dir.value.publication;
    if (!ev) return;
    const visible = new Set(entries.value.flatMap((e) => (e.kind === "file" ? [e.file.fileId] : [])));
    const uploaded = ev.items.filter((i) => i.name),
      hidden = uploaded.filter((i) => !visible.has(i.fileId));
    notice.value = [
      uploaded.length ? `已发布：${uploaded.map((i) => i.name).join("、")}` : "",
      ev.items.some((i) => !i.name) ? "已从服务器移除文件。" : "",
      ev.failed
        ? "目录更新失败，请刷新。"
        : hidden.length
          ? `本页未显示：${hidden.map((i) => i.name).join("、")}`
          : "",
    ]
      .filter(Boolean)
      .join("；");
    if (!ev.failed) {
      highlighted.value = uploaded.filter((i) => visible.has(i.fileId)).map((i) => i.fileId);
      flash = setTimeout(() => {
        highlighted.value = [];
      }, 2400);
    }
  },
);
function closeDraft() {
  clearTimeout(expiry);
  const s = draft.value?.source;
  draft.value = null;
  draftError.value = "";
  if (s) void api.releaseSelection(s.selectionId).catch(() => undefined);
}
watch(
  [() => dir.value.dirId, write],
  () => {
    epoch++;
    if (draft.value) {
      closeDraft();
      notice.value = "目标目录或权限已变化，请重新选择文件。";
    }
  },
  { flush: "sync" },
);
watch([() => dir.value.dirId, () => dir.value.page], () => {
  query.value = "";
});
onBeforeUnmount(() => {
  clearTimeout(flash);
  alive = false;
  epoch++;
  closeDraft();
});
async function browse(cmd: DirectoryCommand) {
  if (busy.value || dir.value.state === "loading") return;
  rootPopup.value = false;
  busy.value = true;
  notice.value = "";
  try {
    const r = await api.directory(cmd);
    await props.refresh();
    if (alive && r.status === "error") notice.value = r.message;
  } catch {
    if (alive) notice.value = "无法读取目录，请重试。";
  } finally {
    busy.value = false;
  }
}
watch(
  () => roots.value[0]?.dirId,
  (id) => {
    if (id && dir.value.state === "idle" && !api.smoke) void browse({ action: "open", dirId: id });
  },
  { immediate: true },
);
async function chooseUpload(retry?: UploadTaskView) {
  const target = dir.value.dirId,
    generation = epoch;
  if (busy.value || !write.value || !target || (retry && retry.dirId !== target)) return;
  busy.value = true;
  notice.value = "";
  let selected: FileSelection | null = null;
  try {
    const r = await api.selectSource();
    if (r.status === "selected") selected = r.selection;
    await props.refresh();
    if (!alive) return;
    if (epoch !== generation || target !== dir.value.dirId || !write.value) {
      notice.value = "目标目录或权限已变化，请重新选择。";
      return;
    }
    if (r.status === "error") {
      notice.value = r.message;
      return;
    }
    if (!selected) return;
    const ms = Date.parse(selected.expiresAt) - Date.now();
    if (!(ms > 0)) {
      notice.value = "文件选择已过期，请重新选择。";
      return;
    }
    closeDraft();
    draft.value = {
      source: selected,
      dirId: target,
      path: dir.value.breadcrumbs.map((c) => c.name).join(" / "),
    };
    selected = null;
    expiry = setTimeout(() => {
      closeDraft();
      notice.value = "文件选择已过期，请重新选择。";
    }, ms);
  } catch {
    if (alive) notice.value = "文件选择未完成，请重试。";
  } finally {
    if (selected) await api.releaseSelection(selected.selectionId).catch(() => undefined);
    busy.value = false;
  }
}
async function submit() {
  const d = draft.value;
  if (!d || busy.value) return;
  const name = d.source.name.normalize("NFC");
  if (!validUploadName(name)) {
    draftError.value = "请输入有效文件名，不可含路径符号，最多 255 个 UTF-8 字节。";
    return;
  }
  busy.value = true;
  try {
    await props.refresh();
    if (
      !alive ||
      draft.value?.source.selectionId !== d.source.selectionId ||
      !write.value ||
      d.dirId !== dir.value.dirId ||
      Date.parse(d.source.expiresAt) <= Date.now()
    )
      return;
    const r = await api.startUpload({ selectionId: d.source.selectionId, dirId: d.dirId });
    if (!alive) return;
    closeDraft();
    await props.refresh();
    if (!alive) return;
    if (r.status === "accepted") emit("accepted", `upload:${r.operationId}`);
    else notice.value = r.message;
  } catch {
    if (alive) {
      closeDraft();
      notice.value = "上传请求未确认，请先查看传输任务。";
    }
  } finally {
    busy.value = false;
  }
}
async function download(id: string) {
  if (busy.value) return;
  const target = dir.value.dirId;
  busy.value = true;
  notice.value = "";
  let sel: string | null = null;
  try {
    const r = await api.selectDestination(id);
    if (r.status === "selected") sel = r.selection.selectionId;
    await props.refresh();
    if (!alive) return;
    if (r.status === "error") {
      notice.value = r.message;
      return;
    }
    if (!sel) return;
    if (
      dir.value.dirId !== target ||
      dir.value.state !== "ready" ||
      !dir.value.entries.some((e) => e.kind === "file" && e.file.fileId === id && e.actions.includes("READ"))
    ) {
      notice.value = "文件不再可读，请刷新目录。";
      return;
    }
    const res = await api.startDownload({ selectionId: sel, fileId: id });
    if (res.status === "accepted") sel = null;
    await props.refresh();
    if (!alive) return;
    if (res.status === "accepted") emit("accepted", `download:${res.operationId}`);
    else notice.value = res.message;
  } catch {
    if (alive) notice.value = "下载请求未确认，请查看传输任务。";
  } finally {
    if (sel) await api.releaseSelection(sel).catch(() => undefined);
    busy.value = false;
  }
}
function date(n: number) {
  return new Date(n).toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}
function ext(n: string) {
  return n.includes(".") ? n.split(".").at(-1)!.slice(0, 4).toUpperCase() : "FILE";
}
defineExpose({ chooseUpload, focus: () => nextTick(() => heading.value?.focus()) });
</script>
<template>
  <section class="page" aria-label="文件目录">
    <nav v-if="dir.breadcrumbs.length > 1" class="crumb" aria-label="上级目录">
      <template v-for="c in dir.breadcrumbs.slice(0, -1)" :key="c.dirId"
        ><button :disabled="busy" @click="browse({ action: 'open', dirId: c.dirId })">{{ c.name }}</button
        ><Icon name="ChevronRight" :size="14"
      /></template>
    </nav>
    <div class="page-heading">
      <div class="title-line">
        <h1 ref="heading" tabindex="-1">
          <button
            class="dir-title"
            aria-label="切换授权目录"
            :title="title"
            :disabled="!roots.length || busy"
            @click="rootPopup = true"
          >
            {{ title }} <Icon name="ChevronDown" />
          </button>
        </h1>
        <span v-if="dir.state === 'ready' && !dir.actions.includes('WRITE')" class="tag"
          ><Icon name="LockKeyhole" :size="14" />只读</span
        >
      </div>
      <button v-if="write" class="primary" :disabled="busy" @click="chooseUpload()">
        <Icon name="Upload" />上传文件
      </button>
    </div>
    <div class="toolbar">
      <label class="search"
        ><Icon name="Search" /><input
          v-model="query"
          type="search"
          aria-label="筛选本页名称"
          placeholder="筛选本页名称" /></label
      ><button
        class="icon"
        aria-label="刷新目录"
        title="刷新目录"
        :disabled="busy || !dir.dirId || dir.state === 'loading'"
        @click="browse({ action: 'refresh' })"
      >
        <Icon name="RefreshCw" />
      </button>
    </div>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>
    <details v-if="pendingRecords.length" class="diag">
      <summary>待核实的删除 · {{ pendingRecords.length }}</summary>
      <button v-for="r in pendingRecords" :key="r.operationId" :disabled="deleting" @click="checkReceipt(r)">
        核实操作 {{ r.operationId.slice(0, 8) }}
      </button>
    </details>
    <div v-if="picked?.kind === 'file'" class="selection-bar">
      <strong class="wrap">{{ picked.file.name }}</strong
      ><button v-if="supported(picked)" @click="openEntry(picked)">预览</button
      ><button
        v-if="picked.actions.includes('READ') && runtime.session.downloadAvailable"
        :disabled="busy"
        @click="download(picked.file.fileId)"
      >
        <Icon name="Download" />下载所选文件</button
      ><button
        v-if="mayDelete"
        class="dangerText"
        :disabled="deleting || !canRequestDelete"
        @click="deleteConfirm = entryKey(picked)"
      >
        {{ receipt && canRequestDelete ? "重新确认上次删除" : "删除文件" }}
      </button>
    </div>
    <div v-else class="selection-bar">
      <strong>{{ picked?.kind === "directory" ? picked.name : "目录内容" }}</strong>
    </div>
    <Overlay v-if="deleteConfirm && picked?.kind === 'file'" title="删除远端文件" @dismiss="deleteConfirm = ''"
      ><div class="modal-body">
        <h2>删除远端文件？</h2>
        <strong class="wrap">{{ picked.file.name }}</strong>
        <p class="bound-path">{{ dir.breadcrumbs.map((c) => c.name).join(" / ") }}</p>
        <p>不提供撤销，不影响已经下载的本地副本。</p>
      </div>
      <div class="modal-actions">
        <button data-initial @click="deleteConfirm = ''">保留文件</button
        ><button class="danger" @click="removeFile">确认删除</button>
      </div></Overlay
    >
    <table class="files">
      <caption class="sr">
        当前页文件和目录
      </caption>
      <colgroup>
        <col />
        <col />
        <col />
        <col />
      </colgroup>
      <thead>
        <tr>
          <th>名称</th>
          <th>大小</th>
          <th>提交时间</th>
          <th>操作</th>
        </tr>
      </thead>
      <tbody v-if="dir.state === 'ready'">
        <tr
          v-for="(e, i) in entries"
          :key="entryKey(e)"
          :id="'entry-' + i"
          :tabindex="selected === entryKey(e) || (!selected && i === 0) ? 0 : -1"
          :aria-label="
            (e.kind === 'file' ? e.file.name : e.name) + (selected === entryKey(e) ? '，已选中' : '')
          "
          :class="{
            selected: selected === entryKey(e),
            published: e.kind === 'file' && highlighted.includes(e.file.fileId),
          }"
          @click="selected = entryKey(e)"
          @dblclick="openEntry(e)"
          @keydown="rowKey($event, e, i)"
        >
          <td>
            <div class="file-cell">
              <template v-if="e.kind === 'directory'"
                ><span class="folder-shape" /><span class="file-name" :title="e.name">{{
                  e.name
                }}</span></template
              ><template v-else
                ><span class="file-glyph" :data-ext="ext(e.file.name)">{{ ext(e.file.name) }}</span
                ><span class="file-name" :title="e.file.name">{{ e.file.name }}</span></template
              >
            </div>
          </td>
          <td>{{ e.kind === "file" ? formatSize(e.file.size) : "—" }}</td>
          <td>{{ e.kind === "file" ? date(e.file.committedAtMs) : "—" }}</td>
          <td>
            <button
              v-if="
                e.kind === 'file' &&
                e.actions.includes('READ') &&
                runtime.session.downloadAvailable &&
                runtime.capabilities.download
              "
              class="icon bare"
              :aria-label="'下载 ' + e.file.name"
              :title="'下载 ' + e.file.name"
              :disabled="busy"
              @click.stop="download(e.file.fileId)"
              @dblclick.stop
            >
              <Icon name="Download" /></button
            ><button
              v-else-if="e.kind === 'directory' && e.actions.includes('LIST')"
              class="icon bare"
              :aria-label="'进入 ' + e.name"
              :disabled="busy"
              @dblclick.stop
              @click.stop="browse({ action: 'open', dirId: e.dirId })"
            >
              <Icon name="ChevronRight" :size="16" /></button
            ><span v-else>—</span>
          </td>
        </tr>
      </tbody>
    </table>
    <div v-if="dir.state !== 'ready' || !entries.length" class="empty" role="status">
      <Icon name="Inbox" :size="32" />
      <p>
        {{
          dir.state === "loading"
            ? "正在读取目录…"
            : dir.state === "error"
              ? describeCode(dir.code)
              : !roots.length
                ? "暂无授权目录"
                : dir.state !== "ready"
                  ? "请选择授权目录"
                  : query
                    ? "本页无匹配项"
                    : "本页没有可见条目"
        }}
      </p>
      <button v-if="query" @click="query = ''">清除筛选</button>
    </div>
    <div v-if="dir.state === 'ready'" class="pager">
      <span>{{ query ? "匹配 " + entries.length + " / " : "" }}本页 {{ dir.entries.length }} 项</span>
      <div>
        <button
          v-if="dir.canPrevious"
          :disabled="busy"
          aria-label="上一页"
          @click="browse({ action: 'previous' })"
        >
          <Icon name="ChevronLeft" /></button
        >第 {{ dir.page }} 页<button
          v-if="dir.hasNext"
          :disabled="busy"
          aria-label="下一页"
          @click="browse({ action: 'next' })"
        >
          <Icon name="ChevronRight" />
        </button>
      </div>
    </div>
    <Overlay v-if="rootPopup" title="授权目录" @dismiss="rootPopup = false"
      ><div class="modal-head">
        <h2>授权目录</h2>
        <button class="icon" aria-label="关闭" @click="rootPopup = false"><Icon name="X" /></button>
      </div>
      <div class="root-list">
        <button v-for="r in roots" :key="r.dirId" @click="browse({ action: 'open', dirId: r.dirId })">
          <Icon name="FolderClosed" />{{ r.name
          }}<Icon v-if="r.dirId === dir.breadcrumbs[0]?.dirId" name="Check" />
        </button></div
    ></Overlay>
    <Overlay v-if="viewToken" title="文件预览" @dismiss="closeView"
      ><div class="modal-head">
        <h2 class="wrap">{{ picked?.kind === "file" ? picked.file.name : "文件预览" }}</h2>
        <button data-initial class="icon" aria-label="关闭预览" @click="closeView"><Icon name="X" /></button>
      </div>
      <div class="preview-body">
        <p v-if="viewError" role="alert">{{ viewError }}</p>
        <p v-else-if="viewBusy" role="status">正在校验并读取…</p>
        <pre v-if="viewPage?.kind === 'text'">{{ viewPage.content }}</pre>
        <img
          v-if="viewPage?.kind === 'pdf'"
          :src="'data:image/png;base64,' + viewPage.content"
          :alt="'第 ' + viewPage.page + ' 页'"
        />
      </div>
      <div v-if="viewPage?.kind === 'pdf'" class="modal-actions">
        <button :disabled="viewBusy || viewPage.page <= 1" @click="showPage(viewPage.page - 1)">上一页</button
        >{{ viewPage.page }} / {{ viewPage.pages
        }}<button :disabled="viewBusy || viewPage.page >= viewPage.pages" @click="showPage(viewPage.page + 1)">
          下一页
        </button>
      </div></Overlay
    >
    <Overlay v-if="draft" title="确认上传" @dismiss="!busy && closeDraft()"
      ><div class="modal-head">
        <h2>确认上传</h2>
        <button class="icon" aria-label="关闭" :disabled="busy" @click="closeDraft"><Icon name="X" /></button>
      </div>
      <form @submit.prevent="submit">
        <div class="modal-body">
          <strong class="wrap">{{ draft.source.name }}</strong>
          <p>{{ formatSize(draft.source.sizeBytes ?? "0") }}</p>
          <label>上传到</label>
          <div class="bound-path"><Icon name="FolderClosed" />{{ draft.path }}</div>
          <p>按所选文件的完整原名上传。同名文件不会被覆盖。</p>
          <p v-if="draftError" class="error" role="alert">{{ draftError }}</p>
        </div>
        <div class="modal-actions">
          <button type="button" :disabled="busy" @click="closeDraft">返回</button
          ><button class="primary" :disabled="busy">开始上传</button>
        </div>
      </form></Overlay
    >
  </section>
</template>
