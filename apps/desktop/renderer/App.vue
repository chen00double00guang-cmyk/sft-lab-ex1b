<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import type { FileSelection, RuntimeSnapshot } from "../src/shared.js";

const runtime = ref<RuntimeSnapshot | null>(null);
const source = ref<FileSelection | null>(null);
const destination = ref<FileSelection | null>(null);
const busy = ref<"source" | "destination" | null>(null);
const message = ref("");
const hasError = ref(false);
let unsubscribe: (() => void) | undefined;

const agentLabel = computed(() => ({
  starting: "正在启动",
  ready: "进程就绪",
  restarting: "正在重启",
  failed: "需要重启应用",
  stopped: "进程已停止",
}[runtime.value?.agent.state ?? "starting"]));

const headline = computed(() => runtime.value?.agent.state === "ready"
  ? "桌面运行环境已就绪"
  : runtime.value?.agent.state === "failed" ? "独立进程需要重新启动" : "正在确认桌面运行环境");

function acceptSnapshot(next: RuntimeSnapshot): void {
  if (!runtime.value || next.revision >= runtime.value.revision) runtime.value = next;
}

function formatSize(value: string | null): string {
  if (value === null) return "未创建文件";
  const bytes = Number(value);
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let size = bytes / 1024;
  let index = 0;
  while (size >= 1024 && index < units.length - 1) { size /= 1024; index += 1; }
  return `${size.toFixed(size < 10 ? 1 : 0)} ${units[index]}`;
}

async function select(kind: "source" | "destination"): Promise<void> {
  const api = window.sftDesktop;
  if (!api || busy.value) return;
  busy.value = kind;
  message.value = "";
  hasError.value = false;
  try {
    const result = await (kind === "source" ? api.selectSource() : api.selectDestination());
    if (result.status === "error") {
      message.value = result.message;
      hasError.value = true;
    } else if (result.status === "selected") {
      const previous = kind === "source" ? source.value : destination.value;
      if (previous) await api.releaseSelection(previous.selectionId);
      if (kind === "source") source.value = result.selection;
      else destination.value = result.selection;
      message.value = kind === "source" ? "已记录本次文件选择，未读取内容或发起上传。" : "已记录本次保存位置，尚未创建或下载文件。";
    } else {
      message.value = "已取消选择，未创建任务。";
    }
  } catch {
    message.value = "当前选择未完成，请重试；若窗口状态异常，请重新打开应用。";
    hasError.value = true;
  } finally {
    busy.value = null;
  }
}

async function clear(kind: "source" | "destination"): Promise<void> {
  const selection = kind === "source" ? source.value : destination.value;
  if (!selection || !window.sftDesktop) return;
  try {
    await window.sftDesktop.releaseSelection(selection.selectionId);
    if (kind === "source") source.value = null;
    else destination.value = null;
    message.value = "本次选择已清除，文件未被修改。";
    hasError.value = false;
  } catch {
    message.value = "暂时无法清除选择，退出应用后本次授权会自动释放。";
    hasError.value = true;
  }
}

onMounted(async () => {
  const api = window.sftDesktop;
  if (!api) {
    message.value = "桌面桥接未加载，请通过 Electron 启动已构建的应用。";
    hasError.value = true;
    return;
  }
  try {
    unsubscribe = api.onStatusChanged(acceptSnapshot);
    acceptSnapshot(await api.getSnapshot());
    await api.rendererReady();
  } catch {
    message.value = "无法取得运行状态，请重新加载界面或重启应用。";
    hasError.value = true;
  }
});

onBeforeUnmount(() => unsubscribe?.());
</script>

<template>
  <div class="desktop-shell">
    <aside class="sidebar" aria-label="应用信息">
      <div class="brand">
        <span class="brand-mark" aria-hidden="true">
          <svg viewBox="0 0 24 24"><path d="M12 3 4.5 6v5.5c0 4.2 2.7 7.7 7.5 9.5 4.8-1.8 7.5-5.3 7.5-9.5V6L12 3Z"/><path d="m8.5 11.7 2.4 2.4 4.7-4.7"/></svg>
        </span>
        <div><strong>SFT</strong><span>安全文件传输</span></div>
      </div>
      <div class="workspace-label">实验 1B 工作台</div>
      <div class="nav-item active" aria-current="page">
        <svg viewBox="0 0 20 20" aria-hidden="true"><rect x="3" y="3" width="5" height="5" rx="1"/><rect x="12" y="3" width="5" height="5" rx="1"/><rect x="3" y="12" width="5" height="5" rx="1"/><rect x="12" y="12" width="5" height="5" rx="1"/></svg>
        <span>运行概览</span>
      </div>
      <div class="phase-card">
        <span class="eyebrow">当前实施阶段</span>
        <strong>G0 · 平台验证</strong>
        <p>确认桌面进程、原生交互与运行边界。</p>
        <div class="phase-line"><span></span><i></i><i></i><i></i><i></i><i></i></div>
      </div>
      <div class="sidebar-bottom">
        <span class="small-label">下一关</span>
        <p>G1 · 身份与长连接</p>
        <span>当前尚未连接服务器</span>
      </div>
    </aside>

    <main class="workspace">
      <header class="topbar">
        <div class="breadcrumb">实验 1B <span>/</span> 运行概览</div>
        <div class="connection-pill"><span class="status-dot"></span>未连接服务器</div>
      </header>

      <section class="hero" aria-labelledby="page-title">
        <div class="eyebrow accent">基础能力 · 本地验证</div>
        <h1 id="page-title">{{ headline }}</h1>
        <p>查看真实进程状态，验证本地文件选择。<br />登录、安全连接与文件传输将在后续关卡实现。</p>
        <div class="stage-badge"><span>G0</span>没有上传或下载任务</div>
      </section>

      <section class="runtime-grid" aria-label="运行状态">
        <article class="status-card">
          <div class="card-label"><span>桌面主进程</span><span :class="['dot', { green: runtime }]"></span></div>
          <strong>{{ runtime ? '运行中' : '正在读取' }}</strong>
          <p>Electron {{ runtime?.main.electronVersion ?? '—' }}</p>
          <div class="card-foot">PID <span>{{ runtime?.main.pid ?? '—' }}</span></div>
        </article>
        <article class="status-card">
          <div class="card-label"><span>独立传输进程</span><span :class="['dot', { green: runtime?.agent.state === 'ready', amber: runtime?.agent.state === 'failed' }]"></span></div>
          <strong>{{ agentLabel }}</strong>
          <p>当前仅提供运行状态，未建立网络连接</p>
          <div class="card-foot">PID <span>{{ runtime?.agent.pid ?? '—' }}</span></div>
        </article>
        <article class="status-card">
          <div class="card-label"><span>界面运行边界</span><span :class="['dot', { green: runtime }]"></span></div>
          <strong>{{ runtime ? '隔离已启用' : '正在确认' }}</strong>
          <p>渲染沙箱 · 上下文隔离 · 受限 IPC</p>
          <div class="card-foot">内容来源 <span>应用本地资源</span></div>
        </article>
      </section>

      <section class="selection-section" aria-labelledby="selection-title">
        <div class="section-heading">
          <div><h2 id="selection-title">本地文件选择</h2><p>验证原生对话框。选择结果只在本次应用运行期间保留。</p></div>
          <span class="subtle-tag">不读写文件内容</span>
        </div>
        <div class="selection-grid">
          <article class="selection-card">
            <div class="file-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M14 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8l-5-5Z"/><path d="M14 3v5h5M8 13h8M8 17h5"/></svg></div>
            <div class="selection-copy"><h3>选择本地文件</h3><p>确认普通文件可被安全选择。</p></div>
            <div v-if="source" class="selected-file"><strong :title="source.name">{{ source.name }}</strong><span>{{ formatSize(source.sizeBytes) }} · 仅已选择</span></div>
            <div v-else class="selection-empty">尚未选择文件</div>
            <div class="selection-actions"><button class="primary-button" :disabled="busy !== null || !runtime" @click="select('source')">{{ busy === 'source' ? '正在选择…' : source ? '重新选择' : '选择文件' }}</button><button v-if="source" class="text-button" :disabled="busy !== null" @click="clear('source')">清除</button></div>
          </article>
          <article class="selection-card">
            <div class="file-icon neutral" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M3 7a1 1 0 0 1 1-1h5l2 2h9a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V7Z"/><path d="M3 10h18"/></svg></div>
            <div class="selection-copy"><h3>选择保存位置</h3><p>确认目标位置，不创建或覆盖文件。</p></div>
            <div v-if="destination" class="selected-file"><strong :title="destination.name">{{ destination.name }}</strong><span>位置已选择 · 未创建文件</span></div>
            <div v-else class="selection-empty">尚未选择保存位置</div>
            <div class="selection-actions"><button class="secondary-button" :disabled="busy !== null || !runtime" @click="select('destination')">{{ busy === 'destination' ? '正在选择…' : destination ? '重新选择' : '选择位置' }}</button><button v-if="destination" class="text-button" :disabled="busy !== null" @click="clear('destination')">清除</button></div>
          </article>
        </div>
        <div v-if="message" :class="['notice', { error: hasError }]" role="status" aria-live="polite">{{ message }}</div>
        <p class="selection-note">选择授权 10 分钟后失效；退出应用立即释放。当前不会启动传输或修改所选文件。</p>
      </section>

      <section class="runtime-details" aria-labelledby="runtime-title">
        <div><h2 id="runtime-title">运行时信息</h2><p>来自实际进程，便于核对环境。</p></div>
        <dl><div><dt>平台</dt><dd>{{ runtime?.main.platform === 'darwin' ? 'macOS' : runtime?.main.platform ?? '—' }} / {{ runtime?.main.arch ?? '—' }}</dd></div><div><dt>主进程 Node</dt><dd>{{ runtime?.main.nodeVersion ?? '—' }}</dd></div><div><dt>Agent Node</dt><dd>{{ runtime?.agent.nodeVersion ?? '—' }}</dd></div><div><dt>Agent 运行时长</dt><dd>{{ runtime ? `${runtime.agent.uptimeSeconds} 秒` : '—' }}</dd></div></dl>
      </section>
      <footer class="page-footer"><span>SFT · 软件与系统安全实验</span><span>本地运行 · G0 验证中</span></footer>
    </main>
  </div>
</template>
