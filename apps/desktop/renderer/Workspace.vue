<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from "vue";
import type { RuntimeSnapshot, UploadTaskView } from "../src/shared.js";
import FilesPane from "./FilesPane.vue";
import TransfersPane from "./TransfersPane.vue";
import Icon from "./Icon.vue";
import Overlay from "./Overlay.vue";
import { group, taskKey, type Task } from "./presentation.js";
const props = defineProps<{
  runtime: RuntimeSnapshot;
  refresh: () => Promise<void>;
  busy: boolean;
  error: string;
}>();
const emit = defineEmits<{ exit: [mode: "logout" | "disconnect"] }>();
const page = ref<"files" | "tasks">("files"),
  panel = ref(false),
  exit = ref<"logout" | "disconnect" | null>(null);
const files = ref<InstanceType<typeof FilesPane>>(),
  tasks = ref<InstanceType<typeof TransfersPane>>();
const list = computed<Task[]>(() => [...props.runtime.session.uploads, ...props.runtime.session.downloads]);
const active = computed(() => list.value.filter((t) => group(t) === "进行中").length);
const toast = ref("");
let timer: ReturnType<typeof setTimeout> | undefined;
function accepted(key: string) {
  clearTimeout(timer);
  const task = list.value.find((t) => taskKey(t) === key);
  toast.value = task && group(task) === "已结束" ? "" : key;
  if (toast.value)
    timer = setTimeout(() => {
      toast.value = "";
    }, 4000);
}
watch(list, (ts) => {
  const t = ts.find((t) => taskKey(t) === toast.value);
  if (t && group(t) === "已结束") toast.value = "";
});
onBeforeUnmount(() => clearTimeout(timer));
async function go(p: typeof page.value, key?: string) {
  page.value = p;
  toast.value = "";
  await nextTick();
  if (p === "files") files.value?.focus();
  else tasks.value?.focus(key);
}
async function retry(t: UploadTaskView) {
  await go("files");
  await files.value?.chooseUpload(t);
}
function exitNow() {
  const mode = exit.value;
  if (!mode || props.busy) return;
  exit.value = null;
  emit("exit", mode);
}
</script>
<template>
  <div class="shell">
    <header class="topbar">
      <div class="brand">
        <span><Icon name="Layers2" :size="21" /></span><b>SFT</b> 文件空间
      </div>
      <button class="session-button" :aria-expanded="panel" aria-label="当前会话" @click="panel = true">
        <Icon name="ShieldCheck" class="secure" /><span>{{ runtime.profile?.displayName }}</span
        ><i></i><b class="avatar">{{ runtime.session.user?.username.slice(0, 1) }}</b
        >{{ runtime.session.user?.username }}<Icon name="ChevronDown" :size="15" />
      </button>
    </header>
    <div class="shell-body">
      <nav class="rail" aria-label="工作区">
        <button :aria-current="page === 'files' ? 'page' : undefined" @click="go('files')">
          <Icon name="FolderClosed" :size="22" />文件</button
        ><button :aria-current="page === 'tasks' ? 'page' : undefined" @click="go('tasks')">
          <Icon name="ArrowDownUp" :size="22" />传输<span
            v-if="page !== 'tasks' && active"
            class="badge"
            :aria-label="active + ' 项进行中'"
            >{{ active }}</span
          >
        </button>
      </nav>
      <main class="content">
        <FilesPane
          ref="files"
          v-show="page === 'files'"
          :runtime="runtime"
          :refresh="refresh"
          @accepted="accepted"
        /><TransfersPane
          ref="tasks"
          v-show="page === 'tasks'"
          :runtime="runtime"
          :refresh="refresh"
          @retry-upload="retry"
          @accepted="accepted"
        />
      </main>
    </div>
    <div v-if="toast" class="toast" role="status">
      已加入传输 <button @click="go('tasks', toast)">查看任务</button>
    </div>
    <Overlay v-if="panel && !exit" panel title="当前会话" @dismiss="panel = false"
      ><div class="modal-head">
        <h2>当前会话</h2>
        <button data-initial class="icon" aria-label="关闭会话面板" @click="panel = false">
          <Icon name="X" />
        </button>
      </div>
      <div class="modal-body">
        <dl>
          <dt>账户</dt>
          <dd>{{ runtime.session.user?.username }}</dd>
          <dt>服务器</dt>
          <dd>
            {{ runtime.profile?.displayName
            }}<small>{{ runtime.profile?.host }} : {{ runtime.profile?.port }}</small>
          </dd>
          <dt>连接</dt>
          <dd>TLS 1.3 · 身份已验证</dd>
        </dl>
        <details class="diag">
          <summary>运行诊断</summary>
          <dl>
            <dt>Agent PID</dt>
            <dd>{{ runtime.agent.pid ?? "—" }}</dd>
            <dt>连接标识</dt>
            <dd>{{ runtime.session.connectionId }}</dd>
            <dt>心跳收／发</dt>
            <dd>{{ runtime.session.heartbeat?.received ?? 0 }} / {{ runtime.session.heartbeat?.sent ?? 0 }}</dd>
            <dt>Electron / Node</dt>
            <dd>{{ runtime.main.electronVersion }} / {{ runtime.main.nodeVersion }}</dd>
          </dl>
        </details>
        <p v-if="error" class="error" role="alert">{{ error }}</p>
        <div class="session-actions">
          <button :disabled="busy" @click="exit = 'logout'"><Icon name="LogOut" />退出登录</button
          ><button :disabled="busy" @click="exit = 'disconnect'"><Icon name="Unplug" />断开连接…</button>
        </div>
      </div></Overlay
    >
    <Overlay v-if="exit" :title="exit === 'logout' ? '退出登录' : '断开连接'" @dismiss="exit = null"
      ><div class="modal-body">
        <h2>{{ exit === "logout" ? "退出当前账户？" : "立即断开连接？" }}</h2>
        <p>
          {{
            exit === "logout"
              ? runtime.session.resumeEnabled
                ? "将尝试保存可恢复任务的断点，然后退出账户。"
                : "当前会话将结束。"
              : "连接会立即停止，正在进行的任务可能中断。"
          }}<template v-if="active"> 当前有 {{ active }} 项任务进行中。</template>
        </p>
      </div>
      <div class="modal-actions">
        <button data-initial @click="exit = null">返回</button
        ><button :disabled="busy" class="danger" @click="exitNow">
          {{ exit === "logout" ? "退出登录" : "断开连接" }}
        </button>
      </div></Overlay
    >
  </div>
</template>
