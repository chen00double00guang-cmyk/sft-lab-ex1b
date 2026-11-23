<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import Workspace from "./Workspace.vue";
import Icon from "./Icon.vue";
import { identity } from "./presentation.js";
import {
  describeCode,
  validCredentials,
  validKeyPassphrase,
  type ActionResult,
  type DirectoryCommand,
  type RuntimeSnapshot,
} from "../src/shared.js";

const runtime = ref<RuntimeSnapshot | null>(null);
const username = ref("");
const password = ref("");
const keyPassphrase = ref("");
const authMode = ref<"password" | "key">("password");
const busy = ref<string | null>(null);
const message = ref("");
const hasError = ref(false);
const now = ref(Date.now());
let unsubscribe: (() => void) | undefined;
let clock: ReturnType<typeof setInterval> | undefined;
const session = computed(() => runtime.value?.session);
const keyAuthentication = computed(() => session.value?.keyAuthentication);
const keyEnrollment = computed(
  () => runtime.value?.keySelection?.enrollment ?? keyAuthentication.value?.enrollment,
);
const directory = computed(() => session.value?.directory);
const state = computed(() => session.value?.state ?? "disconnected");
const secure = computed(() =>
  ["awaiting-auth", "authenticating", "authenticated", "logging-out"].includes(state.value),
);
const retrying = computed(() => ["scheduled", "connecting"].includes(session.value?.retry.state ?? ""));
const canImport = computed(() => state.value === "disconnected" && !retrying.value && !busy.value);
const stateLabel = computed(() =>
  retrying.value
    ? "正在重新连接"
    : session.value?.requiresLoginAgain && state.value === "awaiting-auth"
      ? "请重新登录"
      : {
          disconnected: "尚未连接",
          connecting: "正在验证连接",
          "awaiting-auth": "安全连接已建立",
          authenticating: "正在登录",
          authenticated: "已登录",
          "logging-out": "正在退出",
        }[state.value],
);
const statusText = computed(() => message.value || describeCode(session.value?.code ?? null));
const retrySeconds = computed(() =>
  Math.max(0, Math.ceil(((session.value?.retry.nextRetryAt ?? now.value) - now.value) / 1000)),
);

function acceptSnapshot(next: RuntimeSnapshot): void {
  if (runtime.value && next.revision < runtime.value.revision) return;
  if (next.session.user?.userId !== runtime.value?.session.user?.userId) {
    username.value = "";
    message.value = "";
    hasError.value = false;
  }
  if (!runtime.value && (next.keySelection || next.session.keyAuthentication.enrollment))
    authMode.value = "key";
  if (next.session.state !== "awaiting-auth") {
    password.value = "";
    keyPassphrase.value = "";
  }
  if (
    next.session.connectionId !== runtime.value?.session.connectionId ||
    next.agent.pid !== runtime.value?.agent.pid
  )
    keyPassphrase.value = "";
  if (next.session.state === "disconnected" && runtime.value?.session.state !== "disconnected") {
    message.value = "";
    hasError.value = false;
  }
  if (
    ["disconnected", "connecting"].includes(runtime.value?.session.state ?? "") &&
    next.session.state === "awaiting-auth"
  ) {
    message.value = "";
    hasError.value = false;
  }
  runtime.value = next;
}
async function refresh() {
  if (window.sftDesktop) acceptSnapshot(await window.sftDesktop.getSnapshot());
}
async function action(label: string, operation: () => Promise<ActionResult>): Promise<boolean> {
  if (busy.value) return false;
  busy.value = label;
  message.value = "";
  hasError.value = false;
  try {
    const result = await operation();
    if (result.status === "error") {
      message.value = result.message;
      hasError.value = true;
      return false;
    }
    if (window.sftDesktop) acceptSnapshot(await window.sftDesktop.getSnapshot());
    return true;
  } catch {
    message.value = "操作未完成，请检查连接进程的状态后重试。";
    hasError.value = true;
    return false;
  } finally {
    busy.value = null;
  }
}
async function importProfile(): Promise<void> {
  const api = window.sftDesktop;
  if (!api || !canImport.value) return;
  busy.value = "import";
  message.value = "";
  hasError.value = false;
  try {
    const result = await api.importProfile();
    if (result.status === "error") {
      message.value = result.message;
      hasError.value = true;
    } else if (result.status === "selected") {
      acceptSnapshot(await api.getSnapshot());
      message.value = "配置已导入。连接时将验证服务器证书与吊销列表。";
    }
  } catch {
    message.value = "配置导入未完成，请重新选择文件。";
    hasError.value = true;
  } finally {
    busy.value = null;
  }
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
  if (!validCredentials(username.value, password.value)) {
    message.value = "请输入有效的用户名和密码。";
    hasError.value = true;
    return false;
  }
  let secret = password.value;
  password.value = "";
  const pending = action("login", () => api.loginPassword(username.value, secret));
  secret = "";
  return pending;
}
async function setAuthMode(mode: "password" | "key"): Promise<void> {
  if (busy.value || authMode.value === mode) return;
  password.value = "";
  keyPassphrase.value = "";
  const previous = authMode.value;
  authMode.value = mode;
  if (previous === "key" && mode === "password" && keyAuthentication.value?.available && window.sftDesktop) {
    await action("key-lock", () => window.sftDesktop!.lockKey());
  }
}
async function selectKey(): Promise<void> {
  const api = window.sftDesktop;
  if (!api || busy.value || state.value !== "awaiting-auth" || !keyAuthentication.value?.available) return;
  keyPassphrase.value = "";
  busy.value = "key-select";
  message.value = "";
  hasError.value = false;
  try {
    const result = await api.selectKey();
    acceptSnapshot(await api.getSnapshot());
    if (result.status === "error") {
      message.value = result.message;
      hasError.value = true;
    }
  } catch {
    message.value = "密钥选择未完成，请在当前连接重新选择。";
    hasError.value = true;
  } finally {
    busy.value = null;
  }
}
async function unlockKey(): Promise<void> {
  const api = window.sftDesktop,
    selected = runtime.value?.keySelection;
  if (!api || !selected || busy.value || state.value !== "awaiting-auth") return;
  if (!validKeyPassphrase(keyPassphrase.value)) {
    message.value = describeCode("KEY_BAD_INPUT");
    hasError.value = true;
    return;
  }
  let secret = keyPassphrase.value;
  keyPassphrase.value = "";
  const pending = action("key-unlock", () => api.unlockKey(selected.selectionId, secret));
  secret = "";
  await pending;
}
async function loginKey(): Promise<void> {
  const api = window.sftDesktop;
  if (!api || busy.value || state.value !== "awaiting-auth" || !keyAuthentication.value?.enrollment) return;
  keyPassphrase.value = "";
  await action("key-login", () => api.loginKey());
}
async function logout(): Promise<boolean> {
  const api = window.sftDesktop;
  if (!api) return false;
  password.value = "";
  keyPassphrase.value = "";
  return action("logout", () => api.logout());
}
async function disconnect(): Promise<void> {
  const api = window.sftDesktop;
  if (!api) return;
  password.value = "";
  keyPassphrase.value = "";
  hasError.value = false;
  // Cancellation must remain available while connect/login is pending.
  try {
    const result = await api.disconnect();
    message.value = result.status === "error" ? result.message : "已断开连接，自动重连已停止。";
    hasError.value = result.status === "error";
  } catch {
    message.value = "暂时无法断开连接，请重启应用。";
    hasError.value = true;
  }
}
async function runSmoke(): Promise<void> {
  const api = window.sftDesktop;
  if (!api?.smoke) return;
  const list = async (command: DirectoryCommand) => {
    const result = await api.directory(command);
    if (result.status !== "ok") throw new Error("Directory request failed");
    const current = await api.getSnapshot();
    acceptSnapshot(current);
    if (current.session.state !== "authenticated" || current.session.directory.state !== "ready")
      throw new Error("Directory unavailable");
    return current.session.directory;
  };
  const findUploadedFile = async (name: string, size: string) => {
    let page = await list({ action: "refresh" });
    for (let count = 0; count < 64; count += 1) {
      if (
        page.entries.some(
          (entry) => entry.kind === "file" && entry.file.name === name && entry.file.size === size,
        )
      )
        return;
      if (!page.hasNext) break;
      page = await list({ action: "next" });
    }
    throw new Error("Uploaded file missing from normal LIST");
  };
  try {
    for (let count = 0; runtime.value?.agent.state !== "ready" && count < 100; count += 1) {
      await new Promise((resolve) => setTimeout(resolve, 100));
      acceptSnapshot(await api.getSnapshot());
    }
    const bootstrap = await api.smoke.bootstrap();
    acceptSnapshot(await api.getSnapshot());
    if (bootstrap.phase === "authenticate") {
      if (!(await connectProfile())) throw new Error("Connection failed");
      username.value = bootstrap.username;
      password.value = bootstrap.password;
      bootstrap.password = "";
      if (!(await login())) throw new Error("Login failed");
      if (bootstrap.flow === "g2-directory") {
        const root = runtime.value?.session.roots[0];
        if (!root) throw new Error("Directory root missing");
        const first = await list({ action: "open", dirId: root.dirId });
        const child = first.entries.find(
          (entry) => entry.kind === "directory" && entry.actions.includes("LIST"),
        );
        if (!child || child.kind !== "directory") throw new Error("Directory child missing");
        await list({ action: "open", dirId: child.dirId });
        await list({ action: "back" });
        const refreshed = await list({ action: "refresh" });
        if (refreshed.dirId !== root.dirId || refreshed.breadcrumbs.length !== 1)
          throw new Error("Directory navigation failed");
      }
      if (bootstrap.flow === "g2-upload") {
        if (!api.smoke.prepareUploadSource) throw new Error("Upload fixture unavailable");
        let writable = false;
        for (const root of runtime.value?.session.roots ?? []) {
          const page = await list({ action: "open", dirId: root.dirId });
          if (page.actions.includes("WRITE")) {
            writable = true;
            break;
          }
        }
        const dirId = directory.value?.dirId;
        if (!writable || !dirId) throw new Error("Writable upload directory missing");
        const selection = await api.smoke.prepareUploadSource();
        const accepted = await api.startUpload({
          selectionId: selection.selectionId,
          dirId,
        });
        if (accepted.status !== "accepted") throw new Error("Upload admission failed");
        let completed = false;
        for (let count = 0; count < 1800; count += 1) {
          acceptSnapshot(await api.getSnapshot());
          const task = session.value?.uploads.find((row) => row.operationId === accepted.operationId);
          if (task?.phase === "COMPLETED") {
            completed = true;
            break;
          }
          if (state.value !== "authenticated" || (task && ["FAILED", "CANCELLED"].includes(task.phase)))
            throw new Error("Upload failed");
          await new Promise((resolve) => setTimeout(resolve, 50));
        }
        if (!completed) throw new Error("Upload did not finish");
        await findUploadedFile(selection.name, selection.sizeBytes!);
      }
      if (bootstrap.flow === "g2-download") {
        if (!api.smoke.prepareDownloadDestination) throw new Error("Download fixture unavailable");
        let found = false;
        for (const root of runtime.value?.session.roots ?? []) {
          let page = await list({ action: "open", dirId: root.dirId });
          for (let count = 0; count < 64; count++) {
            if (
              page.entries.some(
                (entry) =>
                  entry.kind === "file" &&
                  entry.actions.includes("READ") &&
                  /^00-上传验收-[0-9a-f-]+\.bin$/.test(entry.file.name) &&
                  entry.file.size === "8388608",
              )
            ) {
              found = true;
              break;
            }
            if (!page.hasNext) break;
            page = await list({ action: "next" });
          }
          if (found) break;
        }
        if (!found) throw new Error("Controlled download fixture not listed");
        for (let count = 0; !session.value?.downloadAvailable && count < 100; count++) {
          await new Promise((resolve) => setTimeout(resolve, 50));
          acceptSnapshot(await api.getSnapshot());
        }
        const prepared = await api.smoke.prepareDownloadDestination();
        const accepted = await api.startDownload({
          selectionId: prepared.selection.selectionId,
          fileId: prepared.fileId,
        });
        if (accepted.status !== "accepted") throw new Error("Download admission failed");
        let completed = false;
        for (let count = 0; count < 1800; count++) {
          acceptSnapshot(await api.getSnapshot());
          const task = session.value?.downloads.find((row) => row.operationId === accepted.operationId);
          if (task?.phase === "COMPLETED" && task.localCommitted && task.receiptAcknowledged) {
            completed = true;
            break;
          }
          if (state.value !== "authenticated" || (task && ["FAILED", "CANCELLED"].includes(task.phase)))
            throw new Error("Download failed");
          await new Promise((resolve) => setTimeout(resolve, 50));
        }
        if (!completed) throw new Error("Download receipt not confirmed");
      }
      await api.smoke.step("authenticated");
    } else {
      const current = await api.getSnapshot();
      if (
        current.agent.pid !== bootstrap.agentPid ||
        current.session.connectionId !== bootstrap.connectionId ||
        current.session.user?.userId !== bootstrap.userId ||
        current.session.state !== "authenticated"
      )
        throw new Error("Reload failed");
      if (bootstrap.flow === "g2-directory") {
        if (current.session.directory.state !== "ready" || !current.session.directory.dirId)
          throw new Error("Directory reload failed");
        const refreshed = await list({ action: "refresh" });
        if (refreshed.dirId !== current.session.directory.dirId)
          throw new Error("Directory changed after reload");
      }
      if (bootstrap.flow === "g2-upload") {
        const task = current.session.uploads.find((row) => row.operationId === bootstrap.uploadOperationId);
        if (!task || task.phase !== "COMPLETED" || task.durableBytes !== task.sizeBytes)
          throw new Error("Upload task lost on reload");
        await findUploadedFile(task.name, task.sizeBytes);
      }
      if (bootstrap.flow === "g2-download") {
        const task = current.session.downloads.find((row) => row.operationId === bootstrap.downloadOperationId);
        if (!task || task.phase !== "COMPLETED" || !task.localCommitted || !task.receiptAcknowledged)
          throw new Error("Download task lost on reload");
        await findUploadedFile(task.name, task.sizeBytes);
      }
      if (!(await logout())) throw new Error("Logout failed");
      await api.smoke.step("finished");
    }
  } catch {
    password.value = "";
    await api.smoke.step("failed").catch(() => undefined);
  }
}
onMounted(async () => {
  const api = window.sftDesktop;
  if (!api) {
    message.value = "桌面桥接未加载，请通过桌面应用打开。";
    hasError.value = true;
    return;
  }
  clock = setInterval(() => {
    now.value = Date.now();
  }, 1_000);
  try {
    unsubscribe = api.onStatusChanged(acceptSnapshot);
    acceptSnapshot(await api.getSnapshot());
    await api.rendererReady();
    void runSmoke();
  } catch {
    message.value = "无法读取运行状态，请重新加载界面或重启应用。";
    hasError.value = true;
  }
});
onBeforeUnmount(() => {
  password.value = "";
  keyPassphrase.value = "";
  unsubscribe?.();
  if (clock) clearInterval(clock);
});

async function changeServer() {
  if (!window.sftDesktop || busy.value) return;
  await disconnect();
  await refresh();
  if (canImport.value && !hasError.value) await importProfile();
}
</script>
<template>
  <Workspace
    v-if="runtime && state === 'authenticated'"
    :key="identity(runtime)"
    :runtime="runtime"
    :refresh="refresh"
    :busy="!!busy"
    :error="hasError ? message : ''"
    @exit="(mode) => (mode === 'logout' ? logout() : disconnect())"
  />
  <div v-else class="shell">
    <header class="topbar">
      <div class="brand">
        <span><Icon name="Layers2" :size="21" /></span><b>SFT</b> 文件空间
      </div>
    </header>
    <main class="gate">
      <section class="signin">
        <div class="gate-icon"><Icon :name="secure ? 'KeyRound' : 'Server'" :size="24" /></div>
        <h1>{{ secure ? "登录文件空间" : retrying ? "正在恢复连接" : "连接文件空间" }}</h1>
        <div v-if="runtime?.profile" class="profile">
          <Icon :name="secure ? 'ShieldCheck' : 'Server'" :class="{ secure }" />
          <div>
            <strong>{{ runtime.profile.displayName }}</strong
            ><small
              >{{ runtime.profile.host }} : {{ runtime.profile.port }} ·
              {{ secure ? "身份已验证" : stateLabel }}</small
            >
          </div>
          <button
            v-if="canImport || state === 'awaiting-auth'"
            class="text-button"
            :disabled="!!busy"
            @click="secure ? changeServer() : importProfile()"
          >
            更换服务器
          </button>
        </div>
        <template v-if="state === 'awaiting-auth' || state === 'authenticating'"
          ><div class="auth-tabs">
            <button :aria-pressed="authMode === 'password'" :disabled="!!busy" @click="setAuthMode('password')">
              账号密码</button
            ><button
              :aria-pressed="authMode === 'key'"
              :disabled="!!busy || !keyAuthentication?.available"
              @click="setAuthMode('key')"
            >
              公钥认证
            </button>
          </div>
          <form v-if="authMode === 'password'" @submit.prevent="login">
            <label for="username">用户名</label
            ><input
              id="username"
              v-model="username"
              autocomplete="username"
              maxlength="64"
              :spellcheck="false"
              :disabled="!!busy"
            /><label for="password">密码</label
            ><input
              id="password"
              v-model="password"
              type="password"
              autocomplete="off"
              maxlength="1024"
              :disabled="!!busy"
            /><button class="primary full" :disabled="!!busy || !username || !password">
              {{ state === "authenticating" ? "正在登录…" : "登录" }}
            </button>
          </form>
          <div v-else class="key-form">
            <button :disabled="!!busy" @click="selectKey">
              <Icon name="FileInput" />选择登记回执与加密私钥
            </button>
            <div v-if="keyEnrollment" class="bound-path">
              <strong>{{ keyEnrollment.username }}</strong
              ><small>{{ runtime?.keySelection?.privateKeyName ?? "私钥已解锁" }}</small
              ><code>{{ keyEnrollment.fingerprint }}</code>
            </div>
            <form v-if="runtime?.keySelection && !keyAuthentication?.enrollment" @submit.prevent="unlockKey">
              <label for="phrase">私钥口令</label
              ><input
                id="phrase"
                v-model="keyPassphrase"
                type="password"
                autocomplete="off"
                maxlength="1024"
              /><button class="primary full" :disabled="!!busy || !keyPassphrase">解锁私钥</button>
            </form>
            <button
              v-if="keyAuthentication?.enrollment"
              class="primary full"
              :disabled="!!busy"
              @click="loginKey"
            >
              使用公钥登录
            </button>
          </div>
        </template>
        <button
          v-else-if="!runtime?.profile"
          class="primary full"
          :disabled="!runtime || !canImport"
          @click="importProfile"
        >
          <Icon name="FileInput" />导入服务器配置
        </button>
        <button
          v-else-if="state === 'disconnected' && !retrying"
          class="primary full"
          :disabled="!!busy || runtime.agent.state !== 'ready'"
          @click="connectProfile"
        >
          建立安全连接
        </button>
        <button v-else-if="state === 'connecting' || retrying" class="full" @click="disconnect">
          停止连接
        </button>
        <p v-if="retrying">第 {{ session?.retry.attempt }} 次重连 · {{ retrySeconds }} 秒</p>
        <p
          v-if="statusText"
          class="notice"
          :class="{
            error: hasError || (session?.code && !['LOGOUT', 'USER_DISCONNECT'].includes(session.code)),
          }"
          role="status"
        >
          {{ statusText }}
        </p>
      </section>
    </main>
  </div>
</template>
