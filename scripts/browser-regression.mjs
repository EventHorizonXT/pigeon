import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { devNull } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import { build, preview } from "vite";

const pass = randomBytes(18).toString("hex");
const size = 300_000;
const timeout = process.env.CI ? 75_000 : 40_000;
const step = (label) => console.log("·", label);
const outDir = resolve(process.argv.slice(2).find((arg) => !arg.startsWith("--")) ||
  fileURLToPath(new URL("../dist", import.meta.url)));
process.chdir(fileURLToPath(new URL("../", import.meta.url)));

async function launchBrowser() {
  const hostedLinux = process.platform === "linux" && process.env.GITHUB_ACTIONS === "true";
  // Playwright 已默认设置 --disable-dev-shm-usage。只在隔离的 Linux CI 上关闭 Chromium 沙箱。
  const options = { headless: true, chromiumSandbox: !hostedLinux, timeout };
  try {
    return await chromium.launch({ ...options, channel: "chrome" });
  } catch {
    step("系统 Chrome 不可用，切换到项目锁定的 Playwright Chromium");
    if (hostedLinux) {
      // 使用 npm ci 的本地 CLI，避免通过 npx 隐式安装不同版本的 Playwright。
      execFileSync(process.execPath, ["node_modules/playwright-core/cli.js", "install", "--only-shell", "chromium"],
        { stdio: "inherit", timeout: 180_000 });
    }
    try {
      return await chromium.launch(options);
    } catch (error) {
      if (!hostedLinux) step("请检查 Chrome 或运行 npx --no-install playwright-core install --only-shell chromium");
      throw error;
    }
  }
}

async function checkTouchTargets(locator, minimum) {
  const targets = await locator.evaluateAll((controls) => controls.map((control) => {
    const { width, height } = control.getBoundingClientRect();
    return { width, height, name: control.dataset.testid || control.className };
  }));
  assert(targets.length >= minimum, "未找到预期的触控控件");
  for (const { width, height, name } of targets) {
    assert(width >= 44 && height >= 44, `${name} 触控区不足 44 × 44 (${width} × ${height})`);
  }
}

async function offlineBoot(newContext, url) {
  step("生产页面首次缓存与断网冷启动");
  const ctx = await newContext({ hasTouch: true });
  const page = await ctx.newPage();
  await page.goto(url);
  await page.getByPlaceholder("你的名字").fill("Offline");
  const loadedWebPgp = () => page.evaluate(() => performance.getEntriesByType("resource")
    .some(({ name }) => /\/webPgp-[^/]+\.js$/.test(name)));
  assert.equal(await loadedWebPgp(), false, "引导页不应预加载 Web OpenPGP 实现");
  await page.getByPlaceholder("设置解锁口令").fill(pass);
  await page.getByPlaceholder("再次输入口令", { exact: true }).fill(pass);
  await page.getByRole("button", { name: "创建身份", exact: true }).click();
  await page.getByText(/应用资源已缓存，可以离线启动/).first().waitFor();
  assert(await loadedWebPgp(), "创建 Web 身份应按需载入 Web OpenPGP");
  step("窄屏下的三个首次连接入口");
  await page.setViewportSize({ width: 360, height: 640 });
  const entries = page.getByTestId("sidebar-first-entry-paths").getByRole("button");
  await entries.first().waitFor();
  assert.equal(await entries.count(), 3);
  await checkTouchTargets(entries, 3);
  for (const entry of await entries.all()) {
    await entry.scrollIntoViewIfNeeded();
    assert(await entry.evaluate((el) => {
      const rect = el.getBoundingClientRect();
      return rect.left >= 0 && rect.right <= innerWidth &&
        el.contains(document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2));
    }), "窄屏入口越界或被遮挡");
  }
  await page.close();
  await ctx.setOffline(true);
  const cold = await ctx.newPage();
  const navigation = await cold.goto(url);
  assert(navigation.fromServiceWorker());
  await cold.getByPlaceholder("输入访问口令").fill(pass);
  await cold.getByPlaceholder("输入访问口令").press("Enter");
  await cold.getByRole("button", { name: "设置", exact: true }).click();
  await cold.getByRole("tab", { name: "身份与备份" }).waitFor();
  step("离线设置页的触控筛选与导入面板");
  await cold.getByRole("tab", { name: "设备与多端同步" }).click();
  await cold.getByTestId("tc-toggle-import-btn").click();
  await checkTouchTargets(cold.locator(".tc-filter-btn"), 5);
  await checkTouchTargets(cold.locator(".tc-import-panel select, .tc-import-panel button"), 4);
  await ctx.close();
}

async function makeClient(newContext, url, js, name) {
  const ctx = await newContext({ serviceWorkers: "block", hasTouch: name === "Alice" });
  const page = await ctx.newPage();
  await page.addInitScript(() => Object.defineProperty(window, "showSaveFilePicker", { value: undefined }));
  await page.goto(new URL("/browser-fixture", url).href);
  await page.addScriptTag({ content: js });
  await page.waitForFunction(() => window.client?.initState === "ready");
  if (name) {
    await page.evaluate(([name, passphrase]) => client.createIdentity({
      name, email: name + "@example.com", curve: "curve25519", passphrase,
    }), [name, pass]);
    await page.waitForFunction(() => client.unlocked && client.identity);
  }
  return page;
}

const online = (page) => page.waitForFunction(() => client.relayStatus === "online");
async function send(from, to, text) {
  await from.evaluate((message) => client.sendMessage(client.contacts[0], message), text);
  if (to) await received(to, text);
}
const received = (page, text) => page.waitForFunction(
  (message) => rows().filter((m) => m.body === message && m.direction === "in").length === 1, text,
);

async function verifyFile(page) {
  const [download] = await Promise.all([page.waitForEvent("download"), page.evaluate(async () => {
    const att = file();
    await client.saveAttachmentFile(att.storageId || att.fileId, att.name, att.mime,
      { expectedSize: att.size, expectedSha256: att.sha256 });
  })]);
  const bytes = await readFile(await download.path());
  assert.equal(bytes.length, size);
  assert(bytes.every((byte, i) => byte === (i * 13) % 256));
}

async function checkLongChat(page) {
  step("500 条消息双向翻页、滚动锚点、窄屏搜索与回到最新");
  await page.evaluate(() => client.setView(null));
  await page.evaluate(() => window.seedHistory(496));
  await page.waitForFunction(() => rows().length === 500);
  await page.evaluate(() => client.setView({ type: "chat", contactId: client.contacts[0].id }));
  const mounted = page.locator(".message-scroll [data-msg-id]");
  await mounted.first().waitFor();
  assert.equal(await mounted.count(), 80);
  const scroll = page.locator(".message-scroll");
  for (let i = 0; i < 2; i++) {
    const anchor = await mounted.first().evaluate((el) => {
      el.closest(".message-scroll").scrollTop = 0;
      return { id: el.dataset.msgId, top: el.getBoundingClientRect().top };
    });
    await page.waitForFunction((id) => document.querySelector(".message-scroll [data-msg-id]")?.dataset.msgId !== id, anchor.id);
    assert.equal(await mounted.count(), 160);
    const top = await page.locator(`[data-msg-id="${anchor.id}"]`).evaluate((el) => el.getBoundingClientRect().top);
    assert(Math.abs(top - anchor.top) <= 2, "向前翻页后阅读位置漂移");
  }
  const previousTail = await mounted.last().getAttribute("data-msg-id");
  await scroll.evaluate((el) => { el.scrollTop = el.scrollHeight; });
  await page.waitForFunction((id) => [...document.querySelectorAll(".message-scroll [data-msg-id]")].at(-1)?.dataset.msgId !== id, previousTail);
  assert.equal(await mounted.count(), 160);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByTestId("chat-search-toggle").click();
  await page.getByTestId("chat-search-input").fill("history-row-002");
  await checkTouchTargets(page.locator(".chat-search-panel button, .chat-search-panel input"), 10);
  const scope = page.getByRole("group", { name: "搜索范围" });
  await scope.getByRole("button", { name: "全部会话", pressed: false }).click();
  await scope.getByRole("button", { name: "当前会话", pressed: false }).click();
  await page.getByRole("group", { name: "搜索结果" }).getByRole("button").click();
  await page.locator("[data-search-highlight]").filter({ hasText: "history-row-002" }).waitFor();
  await page.getByTestId("chat-search-close").click();
  await page.getByTestId("jump-to-latest-pill").click();
  await page.locator(".message-scroll .attachment-name").filter({ hasText: "sample.bin" }).waitFor();
  assert(await mounted.count() <= 160);
  step("短窗口双栏与大字号搜索保留消息区和输入栏");
  await page.getByTestId("chat-search-toggle").click();
  await page.getByTestId("chat-search-input").fill("history-row");
  await page.locator(".chat-search-result").nth(10).waitFor({ state: "attached" });
  for (const [width, height] of [[768, 540], [1024, 600]]) {
    await page.setViewportSize({ width, height });
    for (const scale of ["", "200%"]) {
      await page.evaluate((value) => { document.documentElement.style.fontSize = value; }, scale);
      await page.waitForFunction(() => {
        const panel = document.querySelector(".chat-search-panel");
        const messages = document.querySelector(".message-scroll").getBoundingClientRect();
        const composer = document.querySelector(".composer").getBoundingClientRect();
        return parseInt(document.documentElement.style.getPropertyValue("--vvh")) === innerHeight &&
          panel.clientHeight >= 44 && panel.scrollWidth <= panel.clientWidth + 1 &&
          messages.height >= 44 && messages.bottom <= composer.top + 1 && composer.bottom <= innerHeight + 1;
      }, null, { timeout: 5_000 });
    }
  }
  await page.evaluate(() => document.documentElement.style.removeProperty("font-size"));
  step("窄屏搜索、多行提示与输入栏同时显示");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByTestId("chat-toast-dock").waitFor({ state: "attached" });
  await page.evaluate(() => client.toast("RC narrow screen " + "x".repeat(900), "error"));
  const dock = page.getByTestId("chat-toast-dock");
  const toast = dock.locator(".toast-item").filter({ hasText: "RC narrow screen" });
  await toast.waitFor();
  for (const [width, height] of [[390, 844], [390, 720], [360, 480]]) {
    await page.setViewportSize({ width, height });
    await page.waitForFunction(() => {
      const dock = document.querySelector(".chat-toast-dock");
      const messages = document.querySelector(".message-scroll").getBoundingClientRect();
      const composer = document.querySelector(".composer").getBoundingClientRect();
      return dock.getBoundingClientRect().bottom <= messages.top + 1 &&
        dock.scrollWidth <= dock.clientWidth + 1 && messages.height >= 44 &&
        composer.height > 0 && messages.bottom <= composer.top + 1 && composer.bottom <= innerHeight + 1;
    }, null, { timeout: 5_000 });
    await page.getByTestId("chat-search-close").click({ trial: true, timeout: 4_000 });
    await toast.locator(".toast-close").click({ trial: true, timeout: 4_000 });
  }
  await toast.locator(".toast-close").click();
  await toast.waitFor({ state: "detached" });
  await page.getByTestId("chat-search-close").click();
}

async function exchange(newContext, url, relayUrl, secret) {
  // 独立编译真实 StoreProvider 和 UI。三个隔离的浏览器上下文分别拥有本地数据库。
  const result = await build({
    configFile: false, logLevel: "error",
    define: { __APP_VERSION__: JSON.stringify("0.0.0"), "process.env.NODE_ENV": '"production"' },
    build: {
      write: false, lib: { entry: "scripts/browser-fixture.jsx", formats: ["iife"], name: "Fixture" },
      rollupOptions: { output: { inlineDynamicImports: true } },
    },
  });
  const js = (Array.isArray(result) ? result[0] : result).output.find((o) => o.type === "chunk").code;
  const open = (name) => makeClient(newContext, url, js, name);
  step("邀请链接与双向消息");
  const [alice, bob] = await Promise.all([open("Alice"), open("Bob")]);
  const connect = (page) => page.evaluate(([url, credential]) => client.connectRelay(url, credential), [relayUrl, secret]);
  await connect(alice);
  await online(alice);
  const invite = await alice.evaluate((credential) => window.invite(credential), secret);
  assert(invite.includes("bh="));
  await bob.evaluate((link) => window.join(link), invite);
  await online(bob);
  await bob.waitForFunction(() => client.contacts.length === 1);
  const peer = await bob.evaluate(() => client.identity.fingerprint);
  await alice.evaluate(async (fpr) => { await client.addContactByFingerprint(fpr); }, peer);
  await alice.waitForFunction(() => client.contacts.length === 1);
  await send(alice, bob, "hello");
  await send(bob, alice, "reply");

  step("断开、离线排队、重连补收");
  await bob.evaluate(() => client.disconnectRelay());
  await bob.waitForFunction(() => client.relayStatus === "disconnected" && !client.onlineFprs.length);
  await send(alice, null, "while offline");
  await alice.waitForFunction(() => rows().some((m) => m.body === "while offline" && m.status === "queued"));
  await connect(bob);
  await online(bob);
  await received(bob, "while offline");

  step("双端重连后双方在线标记自动恢复");
  const peers = [alice, bob];
  await Promise.all(peers.map((p) => p.evaluate(() => client.disconnectRelay())));
  await Promise.all(peers.map((p) => p.waitForFunction(() =>
    client.relayStatus === "disconnected" && client.onlineFprs.length === 0)));
  // 先让一端完成握手，覆盖首个在线快照查不到另一端的情况。
  for (const p of peers) {
    await connect(p);
    await online(p);
  }
  const startedAt = Date.now();
  await Promise.all(peers.map((p) => p.waitForFunction(() =>
    client.onlineFprs.includes(client.contacts[0].fingerprint), null, { timeout: 12_000 })));
  step(`双方在线标记恢复用时 ${Date.now() - startedAt} ms`);

  step("跨端附件逐字节比对");
  const uploaded = secret && alice.waitForResponse((r) => r.request().method() === "POST" &&
    new URL(r.url()).pathname === "/blobs" && r.ok());
  const downloaded = secret && bob.waitForResponse((r) => r.request().method() === "GET" &&
    new URL(r.url()).pathname.startsWith("/blobs/") && r.ok());
  // 后续操作提前失败时，关闭浏览器会取消尚在等待的响应。
  const blobTransfers = Promise.all([uploaded, downloaded]);
  blobTransfers.catch(() => {});
  await alice.evaluate(async (size) => {
    const data = Uint8Array.from({ length: size }, (_, i) => (i * 13) % 256);
    await client.sendFile({ contact: client.contacts[0] }, { name: "sample.bin", type: "application/octet-stream", data });
  }, size);
  await bob.waitForFunction(() => file() && Object.values(client.fileTransfers).some((t) => t.status === "ready"));
  assert(await bob.evaluate(() => hasOriginal()));
  await verifyFile(bob);
  await blobTransfers;

  step("新设备导入身份、双方核对确认与历史迁移");
  const next = await open();
  const backup = await bob.evaluate((p) => client.exportFullBackup(p), pass);
  await next.evaluate(([data, p]) => client.importFullBackup(data, p), [backup, pass]);
  await next.waitForFunction(() => client.unlocked);
  await connect(next);
  await online(next);
  const target = await bob.evaluate(() => client.deviceId);
  await next.waitForFunction(() => client.relayDeviceSyncEnabled && client.relayDeviceCount > 1);
  assert(await next.evaluate((id) => client.requestHistorySync(id), target));
  await bob.waitForFunction(() => client.incomingHistorySync?.phase === "awaiting_approval");
  const code = await bob.evaluate(() => client.incomingHistorySync.pairCode);
  assert(await next.evaluate((code) => client.outgoingHistorySync?.pairCode === code, code));
  await bob.evaluate(() => client.approveHistorySync());
  await next.waitForFunction(() => client.outgoingHistorySync?.phase === "done");
  await next.waitForFunction(() => rows().length === 4 && client.contacts.length === 1 && file()?.syncedFromOtherDevice);
  assert.equal(await next.evaluate(() => hasOriginal()), false);
  assert.equal(await next.evaluate(() => client.outgoingHistorySync.importedMessages), 4);
  await received(next, "while offline");
  await next.getByTestId("history-sync-stats-line").filter({
    hasText: /4 记录 · 0 已保存 · 1 待补 · 0 失败 · 0 跳过/,
  }).waitFor();
  step("按需取回单个原件，拒绝后重试并核验落盘内容");
  await bob.waitForFunction(() => client.incomingHistorySync?.phase === "done");
  await bob.evaluate(() => client.dismissHistorySyncModal("responder", client.incomingHistorySync.sessionId));
  await next.evaluate(() => {
    client.dismissHistorySyncModal("requester", client.outgoingHistorySync.sessionId);
    client.setView({ type: "chat", contactId: client.contacts[0].id });
  });
  await next.getByTestId("att-fetch-request-btn").click();
  await bob.getByTestId("att-fetch-scope-responder").filter({ hasText: "sample.bin" }).waitFor();
  await bob.getByRole("button", { name: "拒绝", exact: true }).click();
  await next.waitForFunction(() => client.outgoingAttachmentFetch?.phase === "rejected");
  assert.equal(await next.evaluate(() => hasOriginal()), false);
  await next.getByRole("dialog").getByRole("button", { name: "重试取回" }).click();
  await bob.waitForFunction(() => client.incomingAttachmentFetch?.phase === "awaiting_approval");
  const pair = await next.getByTestId("att-fetch-pair-code-requester").textContent();
  assert(pair && pair === await bob.getByTestId("att-fetch-pair-code-responder").textContent());
  await bob.getByRole("button", { name: "允许发送" }).click();
  await next.getByTestId("att-fetch-done-requester").waitFor();
  await bob.getByTestId("att-fetch-done-responder").waitFor();
  assert(await next.evaluate(async () => (await hasOriginal()) && rows().length === 4));
  await next.evaluate(() => client.lock());
  await next.waitForFunction(() => !client.unlocked && rows().length === 0);
  await next.evaluate((p) => client.unlock(p), pass);
  await next.waitForFunction(() => client.unlocked && rows().length === 4);
  assert(await next.evaluate(() => hasOriginal()));
  await verifyFile(next);
  await checkLongChat(alice);
}

async function startRelay() {
  if (process.argv.includes("--workers")) {
    step("独立 Workers 预发布配置，本机 workerd + SQLite Durable Object + R2 模拟存储");
    const require = createRequire(new URL("../pigeon-relay/cloudflare/package.json", import.meta.url));
    const { unstable_dev } = require("wrangler");
    const secret = randomBytes(32).toString("hex");
    const worker = await unstable_dev("pigeon-relay/cloudflare/src/index.ts", {
      config: "pigeon-relay/cloudflare/wrangler.rc.jsonc",
      // 显式指定空环境文件，避免继承本机 .dev.vars / .env 中的正式配置。
      envFiles: [devNull],
      ip: "127.0.0.1", port: 0, local: true, persist: false, logLevel: "none",
      vars: { RELAY_SECRET: secret },
      experimental: { disableExperimentalWarning: true, disableDevRegistry: true, watch: false },
    });
    try {
      const health = await (await worker.fetch("/health", { signal: AbortSignal.timeout(timeout) })).json();
      assert(health.ok && health.requires_secret && health.blob_bypass_enabled &&
        health.device_sync_enabled && health.server_name === "Pigeon RC", "预发布中继配置不完整");
      return { url: "ws://127.0.0.1:" + worker.port, secret, stop: () => worker.stop() };
    } catch (err) {
      await worker.stop();
      throw err;
    }
  }
  const manifest = "pigeon-relay/Cargo.toml";
  const args = ["--locked", "--manifest-path", manifest, "--example", "browser_fixture"];
  execFileSync("cargo", ["build", ...args], { stdio: "inherit", timeout: 480_000 });
  const relay = spawn("cargo", ["run", "--quiet", ...args], { stdio: ["pipe", "pipe", "inherit"] });
  const stopped = once(relay, "exit");
  const stop = async () => {
    relay.stdin.end();
    const kill = setTimeout(() => relay.kill("SIGKILL"), 5_000);
    try {
      await stopped;
    } finally {
      clearTimeout(kill);
    }
  };
  const lines = createInterface({ input: relay.stdout });
  try {
    const [port] = await Promise.race([
      once(lines, "line", { signal: AbortSignal.timeout(timeout) }),
      stopped.then(() => { throw new Error("本机中继未能启动"); }),
    ]);
    assert(/^\d+$/.test(port) && Number(port) > 0 && Number(port) <= 65535, "中继未返回有效端口");
    return { url: "ws://127.0.0.1:" + port, stop };
  } catch (error) {
    await stop();
    throw error;
  } finally {
    lines.close();
  }
}

async function run() {
  const html = await readFile(join(outDir, "index.html"), "utf8");
  const styles = html.match(/<link\b[^>]*rel="stylesheet"[^>]*>/g);
  assert(styles?.length, "未找到生产页面样式，请先运行 npm run build");
  let browser, server, relay;
  const errors = [];
  try {
    browser = await launchBrowser();
    server = await preview({
      configFile: false, build: { outDir },
      plugins: [{
        name: "loopback-fixture",
        configurePreviewServer(server) {
          server.middlewares.use("/browser-fixture", (_request, response) => {
            response.setHeader("Content-Type", "text/html");
            response.end('<!doctype html>' + styles.join("") + '<div id="root"></div>');
          });
        },
      }],
      preview: { host: "127.0.0.1", port: 0, open: false },
    });
    const url = server.resolvedUrls.local[0];
    const newContext = async (options) => {
      const context = await browser.newContext(options);
      context.setDefaultTimeout(timeout);
      context.on("weberror", (event) => errors.push(event.error()?.name || "Error"));
      return context;
    };
    await offlineBoot(newContext, url);
    relay = await startRelay();
    await exchange(newContext, url, relay.url, relay.secret);
    assert.deepEqual(errors, []);
  } finally {
    await Promise.all([browser?.close(), server?.close(), relay?.stop()]);
  }
  step("浏览器回归通过");
}

run().catch((error) => {
  // 避免打印浏览器参数、备份或生成的身份材料。
  console.error(error.name, error.message.split("\n")[0].replace(/[A-Za-z0-9+/_=-]{25,}/g, "[redacted]").slice(0, 180));
  console.error(error.stack?.split("\n").filter((line) => line.includes("browser-regression.mjs")).join("\n"));
  process.exitCode = 1;
});
