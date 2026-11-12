<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { describeCode, validCredentials, type ActionResult, type FileSelection, type RuntimeSnapshot } from "../src/shared.js";

const runtime = ref<RuntimeSnapshot | null>(null);
const username = ref("");
const password = ref("");
const busy = ref<string | null>(null);
const message = ref("");
const hasError = ref(false);
const source = ref<FileSelection | null>(null);
const destination = ref<FileSelection | null>(null);
const now = ref(Date.now());
let unsubscribe: (() => void) | undefined;
let clock: ReturnType<typeof setInterval> | undefined;
const session = computed(() => runtime.value?.session);
const state = computed(() => session.value?.state ?? "disconnected");
const secure = computed(() => ["awaiting-auth", "authenticating", "authenticated", "logging-out"].includes(state.value));
const retrying = computed(() => ["scheduled", "connecting"].includes(session.value?.retry.state ?? ""));
const canImport = computed(() => state.value === "disconnected" && !retrying.value && !busy.value);
const agentLabel = computed(() => ({ starting: "正在启动", ready: "运行中", restarting: "正在恢复", failed: "需要重启应用", stopped: "已停止" }[runtime.value?.agent.state ?? "starting"]));
const stateLabel = computed(() => retrying.value ? "正在重新连接" : session.value?.requiresLoginAgain && state.value === "awaiting-auth" ? "请重新登录"
  : ({ disconnected: "尚未连接", connecting: "正在验证连接", "awaiting-auth": "安全连接已建立", authenticating: "正在登录", authenticated: "已登录", "logging-out": "正在退出" }[state.value]));
const headline = computed(() => state.value === "authenticated" ? `欢迎，${session.value?.user?.username ?? ""}` : state.value === "awaiting-auth" ? "安全连接已就绪，请登录" : retrying.value ? "连接中断，正在自动恢复" : "连接你的安全文件空间");
const statusText = computed(() => message.value || describeCode(session.value?.code ?? null));
const retrySeconds = computed(() => Math.max(0, Math.ceil(((session.value?.retry.nextRetryAt ?? now.value) - now.value) / 1000)));

function acceptSnapshot(next: RuntimeSnapshot): void {
  if (runtime.value && next.revision < runtime.value.revision) return;
  if (next.session.state !== "awaiting-auth") password.value = "";
  if (next.session.state === "disconnected" && runtime.value?.session.state !== "disconnected") { message.value = ""; hasError.value = false; }
  if (["disconnected", "connecting"].includes(runtime.value?.session.state ?? "") && next.session.state === "awaiting-auth") { message.value = ""; hasError.value = false; }
  runtime.value = next;
}
async function action(label: string, operation: () => Promise<ActionResult>): Promise<boolean> {
  if (busy.value) return false;
  busy.value = label; message.value = ""; hasError.value = false;
  try {
    const result = await operation();
    if (result.status === "error") { message.value = result.message; hasError.value = true; return false; }
    if (window.sftDesktop) acceptSnapshot(await window.sftDesktop.getSnapshot());
    return true;
  } catch { message.value = "操作未完成，请检查连接进程的状态后重试。"; hasError.value = true; return false; }
  finally { busy.value = null; }
}
async function importProfile(): Promise<void> {
  const api = window.sftDesktop;
  if (!api || !canImport.value) return;
  busy.value = "import"; message.value = ""; hasError.value = false;
  try {
    const result = await api.importProfile();
    if (result.status === "error") { message.value = result.message; hasError.value = true; }
    else if (result.status === "selected") { acceptSnapshot(await api.getSnapshot()); message.value = "配置已导入。连接时将验证服务器证书与吊销列表。"; }
  } catch { message.value = "配置导入未完成，请重新选择文件。"; hasError.value = true; }
  finally { busy.value = null; }
}
async function connectProfile(): Promise<boolean> {
  const api = window.sftDesktop;
  const profile = runtime.value?.profile;
  if (!api || !profile) return false;
  return action("connect", () => api.connect(profile.selectionId));
}
async function login(): Promise<boolean> {
  const api = window.sftDesktop;
  if (!api || state.value !== "awaiting-auth") return false;
  if (!validCredentials(username.value, password.value)) { message.value = "请输入有效的用户名和密码。"; hasError.value = true; return false; }
  let secret = password.value;
  password.value = "";
  const pending = action("login", () => api.loginPassword(username.value, secret));
  secret = "";
  return pending;
}
async function logout(): Promise<boolean> {
  const api = window.sftDesktop;
  if (!api) return false;
  password.value = "";
  return action("logout", () => api.logout());
}
async function disconnect(): Promise<void> {
  const api = window.sftDesktop;
  if (!api) return;
  password.value = "";
  // Cancellation must remain available while connect/login is pending.
  try {
    const result = await api.disconnect();
    message.value = result.status === "error" ? result.message : "已断开连接，自动重连已停止。";
    hasError.value = result.status === "error";
  } catch { message.value = "暂时无法断开连接，请重启应用。"; hasError.value = true; }
}
async function select(kind: "source" | "destination"): Promise<void> {
  const api = window.sftDesktop;
  if (!api || busy.value) return;
  busy.value = kind;
  try {
    const result = await (kind === "source" ? api.selectSource() : api.selectDestination());
    if (result.status === "error") { message.value = result.message; hasError.value = true; }
    if (result.status === "selected") {
      const previous = kind === "source" ? source.value : destination.value;
      if (previous) await api.releaseSelection(previous.selectionId);
      if (kind === "source") source.value = result.selection; else destination.value = result.selection;
    }
  } catch { message.value = "文件选择未完成，请重试。"; hasError.value = true; }
  finally { busy.value = null; }
}
async function runSmoke(): Promise<void> {
  const api = window.sftDesktop;
  if (!api?.smoke) return;
  try {
    for (let count = 0; runtime.value?.agent.state !== "ready" && count < 100; count += 1) {
      await new Promise(resolve => setTimeout(resolve, 100));
      acceptSnapshot(await api.getSnapshot());
    }
    const bootstrap = await api.smoke.bootstrap();
    acceptSnapshot(await api.getSnapshot());
    if (bootstrap.phase === "authenticate") {
      if (!await connectProfile()) throw new Error("Connection failed");
      username.value = bootstrap.username; password.value = bootstrap.password; bootstrap.password = "";
      if (!await login()) throw new Error("Login failed");
      await api.smoke.step("authenticated");
    } else {
      const current = await api.getSnapshot();
      if (current.agent.pid !== bootstrap.agentPid || current.session.connectionId !== bootstrap.connectionId
        || current.session.user?.userId !== bootstrap.userId || current.session.state !== "authenticated") throw new Error("Reload failed");
      if (!await logout()) throw new Error("Logout failed");
      await api.smoke.step("finished");
    }
  } catch { password.value = ""; await api.smoke.step("failed").catch(() => undefined); }
}
onMounted(async () => {
  const api = window.sftDesktop;
  if (!api) { message.value = "桌面桥接未加载，请通过桌面应用打开。"; hasError.value = true; return; }
  clock = setInterval(() => { now.value = Date.now(); }, 1_000);
  try {
    unsubscribe = api.onStatusChanged(acceptSnapshot);
    acceptSnapshot(await api.getSnapshot());
    await api.rendererReady();
    void runSmoke();
  } catch { message.value = "无法读取运行状态，请重新加载界面或重启应用。"; hasError.value = true; }
});
onBeforeUnmount(() => { password.value = ""; unsubscribe?.(); if (clock) clearInterval(clock); });
</script>

<template>
  <div class="desktop-shell">
    <aside class="sidebar" aria-label="应用信息">
      <div class="brand"><span class="brand-mark" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 3 4.5 6v5.5c0 4.2 2.7 7.7 7.5 9.5 4.8-1.8 7.5-5.3 7.5-9.5V6L12 3Z"/><path d="m8.5 11.7 2.4 2.4 4.7-4.7"/></svg></span><div><strong>SFT</strong><span>安全文件传输</span></div></div>
      <div class="workspace-label">实验 1B 工作台</div>
      <div class="nav-item active" aria-current="page"><svg viewBox="0 0 20 20" aria-hidden="true"><rect x="3" y="3" width="5" height="5" rx="1"/><rect x="12" y="3" width="5" height="5" rx="1"/><rect x="3" y="12" width="5" height="5" rx="1"/><rect x="12" y="12" width="5" height="5" rx="1"/></svg><span>连接与账户</span></div>
      <div class="phase-card"><span class="eyebrow">当前实施阶段</span><strong>G1 · 身份与长连接</strong><p>验证服务器身份后登录，建立持续、安全的会话。</p><div class="phase-line"><span></span><span></span><i></i><i></i><i></i><i></i></div></div>
      <div class="sidebar-bottom"><span class="small-label">下一阶段</span><p>文件上传与下载</p><span>当前尚未开放文件传输</span></div>
    </aside>
    <main class="workspace">
      <header class="topbar"><div class="breadcrumb">实验 1B <span>/</span> 连接与账户</div><div :class="['connection-pill', { connected: secure }]"><span :class="['dot', { green: secure }]"></span>{{ stateLabel }}</div></header>
      <section class="hero" aria-labelledby="page-title"><div class="eyebrow accent">安全连接 · 身份认证</div><h1 id="page-title">{{ headline }}</h1><p>{{ state === 'authenticated' ? '你的会话由独立进程保持。重新加载界面或最小化窗口后，可继续查看当前登录状态。' : '导入实验服务器配置，建立经过验证的加密连接，再使用实验账户登录。' }}</p></section>
      <section class="runtime-grid" aria-label="会话状态">
        <article class="status-card"><div class="card-label"><span>服务器连接</span><span :class="['dot', { green: secure, amber: retrying }]"></span></div><strong>{{ secure ? '安全连接' : retrying ? '恢复连接中' : state === 'connecting' ? '验证中' : '未连接' }}</strong><p>{{ secure ? 'TLS 1.3 · 已验证服务器身份' : '连接成功后启用账户登录' }}</p><div class="card-foot">目标 <span>{{ runtime?.profile ? `${runtime.profile.host}:${runtime.profile.port}` : '尚未选择' }}</span></div></article>
        <article class="status-card"><div class="card-label"><span>账户状态</span><span :class="['dot', { green: state === 'authenticated' }]"></span></div><strong>{{ session?.user?.username ?? (state === 'authenticating' ? '认证中' : '尚未登录') }}</strong><p>{{ state === 'authenticated' ? '已通过服务器密码认证' : session?.requiresLoginAgain ? '连接已恢复，请重新输入密码' : '密码仅用于本次登录' }}</p><div class="card-foot">授权目录 <span>{{ session?.roots.length ?? 0 }} 个</span></div></article>
        <article class="status-card"><div class="card-label"><span>连接进程</span><span :class="['dot', { green: runtime?.agent.state === 'ready', amber: runtime?.agent.state === 'failed' }]"></span></div><strong>{{ agentLabel }}</strong><p>{{ secure ? `心跳：已发送 ${session?.heartbeat?.sent ?? 0} · 已确认 ${session?.heartbeat?.received ?? 0}` : '独立进程维护连接与心跳' }}</p><div class="card-foot">运行时长 <span>{{ runtime?.agent.uptimeSeconds ?? 0 }} 秒</span></div></article>
      </section>
      <section class="connection-section" aria-labelledby="connection-title">
        <div class="section-heading"><div><h2 id="connection-title">连接与登录</h2><p>按顺序完成配置导入、安全连接和账户认证。</p></div><span class="subtle-tag">本机实验环境</span></div>
        <div class="connection-grid">
          <article class="connection-card">
            <div class="step-heading"><span>01</span><h3>选择服务器</h3></div>
            <div v-if="runtime?.profile" class="profile-summary"><strong>{{ runtime.profile.displayName }}</strong><span>{{ runtime.profile.host }} : {{ runtime.profile.port }}</span><small>已导入连接配置 · 连接时校验证书</small></div>
            <div v-else class="profile-summary empty"><strong>尚未导入配置</strong><span>选择实验环境生成的 client.json</span><small>配置包含服务器地址与信任材料引用</small></div>
            <div class="button-row"><button class="secondary-button" :disabled="!canImport || !runtime" @click="importProfile">{{ busy === 'import' ? '正在导入…' : runtime?.profile ? '更换配置' : '导入配置' }}</button><button v-if="state === 'disconnected' && !retrying" class="primary-button" :disabled="!runtime?.profile || !!busy || runtime?.agent.state !== 'ready'" @click="connectProfile">建立连接</button><button v-else class="secondary-button" :disabled="state === 'logging-out'" @click="disconnect">{{ retrying || state === 'connecting' ? '停止连接' : '断开连接' }}</button></div>
            <p v-if="retrying" class="helper-text">第 {{ session?.retry.attempt }} 次重连{{ session?.retry.state === 'scheduled' ? `，约 ${retrySeconds} 秒后重试` : '正在进行' }}。恢复后需要重新登录。</p>
            <p v-else class="helper-text">{{ secure ? '连接已通过证书、主机名与吊销状态校验。' : '连接配置保留到本次应用退出，断开后可更换。' }}</p>
          </article>
          <article class="connection-card">
            <div class="step-heading"><span>02</span><h3>{{ state === 'authenticated' ? '当前账户' : '账户登录' }}</h3></div>
            <form v-if="state === 'awaiting-auth' || state === 'authenticating'" class="login-form" @submit.prevent="login">
              <label for="username">用户名</label><input id="username" v-model="username" type="text" autocomplete="username" autocapitalize="none" :spellcheck="false" :disabled="!!busy" maxlength="64" placeholder="输入实验账户" />
              <label for="password">密码</label><input id="password" v-model="password" type="password" autocomplete="off" :disabled="!!busy" maxlength="1024" placeholder="输入账户密码" />
              <div class="button-row"><button type="submit" class="primary-button" :disabled="!!busy || !username || !password">{{ state === 'authenticating' ? '正在登录…' : '安全登录' }}</button><span class="form-note">密码不会保留</span></div>
            </form>
            <div v-else-if="state === 'authenticated'" class="account-summary"><div class="account-avatar" aria-hidden="true">{{ session?.user?.username.slice(0, 1).toUpperCase() }}</div><div><strong>{{ session?.user?.username }}</strong><span>服务器认证已通过</span></div><p>可访问的授权根目录</p><div class="root-list"><span v-for="root in session?.roots" :key="root.dirId">{{ root.name }}</span><span v-if="!session?.roots.length">暂无授权目录</span></div><div class="button-row"><button class="secondary-button" :disabled="!!busy" @click="logout">退出登录</button></div></div>
            <div v-else class="login-placeholder"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3"/></svg><strong>{{ state === 'logging-out' ? '正在安全退出' : '先建立安全连接' }}</strong><p>{{ state === 'logging-out' ? '正在通知服务器并释放当前会话。' : '服务器身份验证成功后，这里将显示登录表单。' }}</p></div>
          </article>
        </div>
        <div v-if="statusText" :class="['notice', { error: hasError || (session?.code && !['LOGOUT', 'USER_DISCONNECT'].includes(session.code)) }]" role="status" aria-live="polite">{{ statusText }}<span v-if="hasError && session?.code" class="diagnostic-code">{{ session.code }}</span></div>
      </section>
      <details class="diagnostics"><summary>运行信息与本地选择验证</summary><dl><div><dt>Electron / Node</dt><dd>{{ runtime?.main.electronVersion ?? '—' }} / {{ runtime?.main.nodeVersion ?? '—' }}</dd></div><div><dt>Agent PID</dt><dd>{{ runtime?.agent.pid ?? '—' }}</dd></div><div><dt>连接标识</dt><dd>{{ session?.connectionId ?? '尚无连接' }}</dd></div></dl><div class="local-tools"><button class="text-button" :disabled="!!busy" @click="select('source')">选择本地文件</button><span>{{ source?.name ?? '尚未选择' }}</span><button class="text-button" :disabled="!!busy" @click="select('destination')">选择保存位置</button><span>{{ destination?.name ?? '尚未选择' }}</span></div><p>原生选择验证仅记录本次授权，不读取文件内容或创建传输任务；授权 10 分钟后失效。</p></details>
      <footer class="page-footer"><span>SFT · 软件与系统安全实验</span><span>G1 · 密码认证与持久连接</span></footer>
    </main>
  </div>
</template>
