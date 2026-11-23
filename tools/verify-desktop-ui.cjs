// Local acceptance driver, using only this run's synthetic fixture.
/* global document, innerWidth */
const process = require("node:process");
const console = require("node:console");
const { setTimeout, clearTimeout } = require("node:timers");
const fs = require("node:fs/promises"),
  path = require("node:path"),
  assert = require("node:assert/strict"),
  Buffer = require("node:buffer").Buffer;
const { execFileSync, spawn } = require("node:child_process"),
  { createServer } = require("node:net"),
  { once } = require("node:events");
const { _electron } = require(process.env.SFT_UI_PLAYWRIGHT || "playwright");
const electron = require("electron");
let base, app, page, server;
const captured = [],
  problems = [];
(async () => {
  base = await fs.mkdtemp(path.join(await fs.realpath(require("node:os").tmpdir()), "sft-v2-"));
  const env = path.join(base, "environment"),
    profile = path.join(env, "configs/client.json"),
    config = path.join(env, "configs/server.json");
  const probe = createServer();
  probe.listen(0, "127.0.0.1");
  await once(probe, "listening");
  const port = probe.address().port;
  const closed = once(probe, "close");
  probe.close();
  await closed;
  execFileSync(process.execPath, ["dist/tools/init-local.js", "--directory", env, "--port", String(port)]);
  // Explicit grant in this disposable fixture only; existing server configs remain default-deny.
  const Db = require("better-sqlite3"),
    cfg = JSON.parse(await fs.readFile(config, "utf8")),
    dbPath = path.join(env, "data", "metadata", "metadata.db");
  const db = new Db(dbPath, { readonly: true });
  try {
    cfg.deleteOwnGrants = [
      db
        .prepare(
          "SELECT u.id userId,c.id dirId FROM users u JOIN directories p ON p.name='alice 的文件' JOIN directories c ON c.parent_id=p.id AND c.name='实验资料' WHERE u.username='alice'",
        )
        .get(),
    ];
  } finally {
    db.close();
  }
  await fs.writeFile(config, JSON.stringify(cfg));
  server = spawn(process.execPath, ["dist/server/main.js", "--config", config], {
    stdio: ["ignore", "pipe", "inherit"],
  });
  await new Promise((resolve, reject) => {
    const tm = setTimeout(() => reject(new Error("Server readiness timed out")), 15000);
    server.stdout.on("data", (v) => {
      if (v.toString().includes("SERVER_LISTENING")) {
        clearTimeout(tm);
        resolve();
      }
    });
    server.once("exit", (code) => {
      clearTimeout(tm);
      reject(new Error("Server exited " + code));
    });
  });
  const area = await fs.mkdtemp(path.join(base, "journey-"));
  const paths = {
    profile,
    source: path.join(area, "3 - Chapter 1 Basic Concepts.pdf"),
    saves: ["样本 A.zip", "样本 B.zip"].map((n) => path.join(area, n)),
  };
  // A two-page inert PDF with enough padding to allow concurrent pause/recovery assertions.
  let pdf = "%PDF-1.4\n%" + "x".repeat(4 * 1024 * 1024) + "\n";
  const offsets = [0];
  for (const [i, obj] of [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Count 2 /Kids [3 0 R 4 0 R] >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 240 160] /Contents 5 0 R >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 160 240] /Contents 5 0 R >>",
    "<< /Length 23 >>\nstream\n0 0 1 rg 5 5 50 50 re f\nendstream",
  ].entries()) {
    offsets.push(pdf.length);
    pdf += `${i + 1} 0 obj\n${obj}\nendobj\n`;
  }
  const pos = pdf.length;
  pdf += `xref\n0 6\n0000000000 65535 f \n${offsets
    .slice(1)
    .map((n) => String(n).padStart(10, "0") + " 00000 n \n")
    .join("")}trailer\n<< /Root 1 0 R /Size 6 >>\nstartxref\n${pos}\n%%EOF\n`;
  const file = Buffer.from(pdf, "ascii");
  await fs.writeFile(paths.source, file, { mode: 0o600 });
  const { accounts } = JSON.parse(await fs.readFile(path.join(env, "accounts.local.json"), "utf8"));
  const admin = (op, f) =>
    JSON.parse(
      execFileSync(
        process.execPath,
        ["dist/tools/admin.js", "--config", config, op, ...(f ? ["--input-file", f] : [])],
        { encoding: "utf8" },
      ),
    );
  const users = admin("users.list");
  const array = Object.values(users).find(Array.isArray);
  assert(array);
  const uid = array.find((x) => x.username === "alice");
  assert(uid);
  const bw = path.join(area, "bandwidth.json");
  await fs.writeFile(
    bw,
    JSON.stringify({ userId: uid.userId ?? uid.id, uploadBps: 4194304, downloadBps: 524288 }),
    { mode: 0o600 },
  );
  admin("users.setBandwidth", bw);
  app = await _electron.launch({
    executablePath: electron,
    args: [path.resolve("dist/desktop/main.js"), "--user-data-dir=" + path.join(area, "user")],
    timeout: 30000,
  });
  page = await app.firstWindow();
  page.setDefaultTimeout(14000);
  page.on("pageerror", (e) => problems.push(e.message));
  await app.evaluate(({ dialog }, p) => {
    dialog.showOpenDialog = async (_win, opts) => ({
      canceled: false,
      filePaths: [opts.title.includes("配置") ? p.profile : p.source],
    });
    dialog.showSaveDialog = async () => ({ canceled: false, filePath: p.saves.shift() });
  }, paths);
  const b = (name, root = page) => root.getByRole("button", { name, exact: true });
  const click = (name, root) => b(name, root).click();
  const dlg = () => page.getByRole("dialog");
  const shot = async (name) => {
    await page.screenshot({ path: path.join(base, name + ".png") });
    captured.push(name);
  };
  const sign = async (user) => {
    await click("建立安全连接");
    await page.getByLabel("用户名", { exact: true }).fill(user);
    if (user === "alice") await shot("03-login");
    await page.getByLabel("密码", { exact: true }).fill(accounts.find((a) => a.username === user).password);
    await click("登录");
    await b("切换授权目录").waitFor();
  };
  await click("导入服务器配置");
  await sign("alice");
  await b("进入 实验资料").waitFor();
  await click("进入 实验资料");
  await b("上传文件").waitFor();
  await click("上传文件");
  await dlg().waitFor();
  assert((await dlg().innerText()).includes("alice 的文件 / 实验资料"));
  await page.keyboard.press("Escape");
  await dlg().waitFor({ state: "hidden" });
  const remote = path.basename(paths.source);
  await click("上传文件");
  assert.equal(await dlg().locator("input").count(), 0);
  await shot("04-upload");
  await click("开始上传");
  await b("下载 " + remote).waitFor(); // No refresh, tab switch, or reopening the directory.
  const row = page.locator("tbody tr").filter({ hasText: remote });
  await row.click();
  await b("预览").waitFor();
  await row.press("Enter");
  await dlg().locator("img").waitFor({ timeout: 45000 });
  await click("下一页", dlg());
  await dlg().getByAltText("第 2 页").waitFor();
  await shot("08-pdf-preview");
  const pathsToIds = new Db(dbPath, { readonly: true });
  let target, fileId, otherDir;
  try {
    target = pathsToIds.prepare("SELECT id FROM directories WHERE name='alice 的文件'").get().id;
    fileId = pathsToIds.prepare("SELECT id FROM files WHERE name=?").get(remote).id;
    otherDir = pathsToIds.prepare("SELECT id FROM directories WHERE name='bob 的文件'").get().id;
  } finally {
    pathsToIds.close();
  }
  const userId = uid.userId ?? uid.id,
    grant = {
      userId,
      resourceKind: "directory",
      resourceId: target,
      actions: ["LIST", "READ", "WRITE"],
      effect: "ALLOW",
      inherit: true,
    };
  const changeAcl = async (rules) => {
    const p = path.join(area, "acl.json");
    await fs.writeFile(p, JSON.stringify({ userId, rules }), { mode: 0o600 });
    admin("acl.replace", p);
  };
  await changeAcl([grant, { ...grant, resourceId: otherDir, actions: ["LIST"] }]);
  await dlg().getByAltText("第 2 页").waitFor();
  await changeAcl([
    grant,
    { ...grant, resourceKind: "file", resourceId: fileId, actions: ["READ"], effect: "DENY", inherit: false },
  ]);
  await dlg().waitFor({ state: "hidden" });
  await b("当前会话").waitFor();
  await changeAcl([grant]);
  await click("刷新目录");
  await row.waitFor();
  const privateCache = path.join(area, "user", "sft-preview-v1");
  const emptyCache = async () => {
    for (let i = 0; i < 100; i++) {
      if (!(await fs.readdir(privateCache)).length) return;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    throw Error("Unreleased preview data");
  };
  await emptyCache();
  // Reload a live viewer; the old token must be revoked even if Vue cannot run its unmount hooks.
  await row.dblclick();
  await dlg().waitFor({ timeout: 3000 });
  await Promise.race([
    dlg().locator("img").waitFor({ timeout: 45000 }),
    page
      .getByText(/无法安全预览此文件/)
      .waitFor()
      .then(async () => {
        throw Error(await page.getByText(/无法安全预览此文件/).innerText());
      }),
  ]);
  await page.reload();
  await b("当前会话").waitFor();
  await emptyCache();
  await row.waitFor();
  await page.getByRole("navigation", { name: "工作区" }).getByRole("button", { name: /传输/ }).click();
  await page.getByText("已发布", { exact: true }).waitFor();
  await click("文件");
  await b("下载 " + remote).waitFor();
  const search = page.getByRole("searchbox");
  await search.fill("没有这个名称");
  await page.getByText("本页无匹配项").waitFor();
  await click("清除筛选");
  await shot("01-files");
  await click("下载 " + remote);
  await click("下载 " + remote);
  await click("查看任务");
  await click("暂停 样本 A.zip");
  await page.getByText("已暂停", { exact: true }).waitFor();
  await shot("02-transfers");
  await click("更多操作 样本 A.zip");
  await click("取消任务 样本 A.zip");
  await dlg().waitFor();
  await shot("05-cancel");
  await page.keyboard.press("Escape");
  await dlg().waitFor({ state: "hidden" });
  assert(await b("更多操作 样本 A.zip").evaluate((el) => el === document.activeElement));
  await click("更多操作 样本 B.zip");
  await click("取消任务 样本 B.zip");
  await click("确认取消", dlg());
  await page.getByText("已取消", { exact: true }).waitFor();
  await b("核验并恢复 样本 A.zip").click();
  await page.getByText("已保存 · 回执已确认", { exact: true }).waitFor({ timeout: 35000 });
  assert((await fs.readFile(paths.saves[0])).equals(file));
  await assert.rejects(fs.access(paths.saves[1]), { code: "ENOENT" });
  await click("文件");
  await row.click();
  await click("删除文件");
  assert(await b("保留文件", dlg()).evaluate((el) => el === document.activeElement));
  await page.keyboard.press("Escape");
  await b("下载 " + remote).waitFor();
  await click("删除文件");
  await click("确认删除", dlg());
  await b("下载 " + remote).waitFor({ state: "hidden" });
  assert((await fs.readFile(paths.saves[0])).equals(file));
  await click("当前会话");
  await shot("07-session");
  await dlg().getByText("运行诊断").click();
  await dlg().getByText("Agent PID").waitFor();
  await click("退出登录", dlg());
  await click("退出登录", dlg());
  await sign("eve");
  await b("进入 实验资料").waitFor();
  assert.equal(await b("上传文件").count(), 0);
  assert.equal(await page.getByText(remote, { exact: true }).count(), 0);
  await app.evaluate(({ BrowserWindow }) => BrowserWindow.getAllWindows()[0].setSize(920, 680));
  await page.waitForFunction(() => innerWidth <= 920);
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await shot("06-readonly");
  await click("当前会话");
  await click("退出登录", dlg());
  await click("退出登录", dlg());
  await sign("alice");
  await click("进入 实验资料");
  await page.getByText("本页没有可见条目").waitFor();
  assert.equal(await b("下载 " + remote).count(), 0);
  assert.deepEqual(problems, []);
  console.log(
    JSON.stringify({
      status: "passed",
      screenshots: base,
      captured,
      identitySwitch: true,
      pauseResume: true,
      independentCancel: true,
      downloadBytes: file.length,
      contentsMatch: true,
    }),
  );
})()
  .catch((e) => {
    console.error(String(e));
    process.exitCode = 1;
  })
  .finally(async () => {
    try {
      if (app) await app.close();
    } finally {
      if (server && server.exitCode === null && server.signalCode === null) {
        const stopped = once(server, "exit");
        server.kill("SIGTERM");
        await stopped;
      }
    }
  });
