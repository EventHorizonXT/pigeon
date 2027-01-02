// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createMockTauriDb } from "./mockTauriDb";
import { StoreProvider, useStore } from "../lib/store";
import * as pgp from "../lib/pgp";
import { APP_VERSION } from "../lib/updater";
import { copyText, openExternalUrl } from "../lib/platform";
import SettingsView from "../components/SettingsView";
import Sidebar from "../components/Sidebar";

let mock = createMockTauriDb();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => mock.invoke(cmd, args),
}));
vi.mock("../lib/platform", async (original) => ({
  ...await original<typeof import("../lib/platform")>(),
  openExternalUrl: vi.fn().mockResolvedValue(undefined),
  copyText: vi.fn().mockResolvedValue(undefined),
}));

const nextVersion = `${Number(APP_VERSION.split(".")[0]) + 1}.1.1`;
const nextTag = `v${nextVersion}`;
const request = vi.fn();
const base = "https://github.com/EventHorizonXT/pigeon/releases/";
const hash = "a".repeat(64);
const pass = "sample-pass";
let store: ReturnType<typeof useStore>;
function Probe() {
  store = useStore();
  if (!store.unlocked) return null;
  return <>
    <Sidebar onAddContact={vi.fn()} onCreateRoom={vi.fn()} onJoin={vi.fn()} onServerSettings={vi.fn()} />
    <SettingsView />
  </>;
}
function response(tag: string) {
  return Response.json({
    tag_name: tag, html_url: base + "tag/" + tag, published_at: "2026-12-21T00:00:00Z",
    body: "<img src=x onerror=alert(1)>" + "版本说明".repeat(90),
    assets: ["android_arm64.apk", "web_pwa.zip", "linux_x64.AppImage", "linux_x64.deb"].map((suffix) => {
      const name = `Pigeon_${tag}_${suffix}`;
      return { name, size: 2048, browser_download_url: base + "download/" + tag + "/" + name, digest: "sha256:" + hash };
    }),
  });
}
async function mount() {
  const view = render(<StoreProvider><Probe /></StoreProvider>);
  await waitFor(() => expect(store.ready).toBe(true));
  return view;
}
async function create() {
  await mount();
  expect(request).not.toHaveBeenCalled();
  await act(async () => {
    await store.createIdentity({ name: "Alice", email: "a@example.org", passphrase: pass, curve: "curve25519" });
  });
  expect(store.unlocked).toBe(true);
  expect(request).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("tab", { name: "版本与危险操作" }));
}
function click(label: string) {
  fireEvent.click(screen.getByRole("button", { name: label }));
}
const badge = () => screen.queryByLabelText("有新版本");

beforeEach(() => {
  mock = createMockTauriDb();
  localStorage.clear();
  sessionStorage.clear();
  request.mockReset();
  vi.stubGlobal("fetch", request);
});
afterEach(async () => {
  cleanup();
  await pgp.lockIdentityAsync().catch(() => {});
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  vi.clearAllMocks();
});

it("checks on demand, shows safe notes, downloads via the system opener and dismisses just one version", async () => {
  vi.stubGlobal("__TAURI_INTERNALS__", { invoke: mock.invoke });
  await pgp.initNativeSession(true);
  await create();
  expect(screen.getByText(/Android · aarch64/)).toBeTruthy();
  expect((screen.getByLabelText("解锁后自动检查更新") as HTMLInputElement).checked).toBe(false);
  request.mockResolvedValueOnce(response("v" + APP_VERSION));
  click("检查更新");
  expect(await screen.findByText("已是最新版本")).toBeTruthy();
  expect(badge()).toBeNull();
  const tag = nextTag;
  request.mockResolvedValueOnce(response(tag));
  click("检查更新");
  expect(await screen.findByText(`v${APP_VERSION} → ${tag}`)).toBeTruthy();
  expect(badge()).toBeTruthy();
  expect(screen.queryByText("安全紧急修复")).toBeNull();
  expect(screen.getByText(/<img src=x/)).toBeTruthy();
  expect(document.querySelector(".update-panel img")).toBeNull();
  expect(screen.getByText("展开其余更新说明")).toBeTruthy();
  expect(screen.getByText("2026-12-21")).toBeTruthy();
  expect(screen.getByText(/2.0 KB/)).toBeTruthy();
  click("复制 SHA-256");
  expect(copyText).toHaveBeenCalledWith(hash);
  click("下载并校验安装包");
  expect(await screen.findByText("SHA-256 本地校验通过（未被篡改）")).toBeTruthy();
  expect(screen.getByRole("button", { name: "立即安装" })).toBeTruthy();
  click("浏览器下载");
  expect(openExternalUrl).toHaveBeenCalledWith(base + "download/" + tag + "/Pigeon_" + tag + "_android_arm64.apk");
  click("打开发布页");
  expect(openExternalUrl).toHaveBeenCalledWith(base + "tag/" + tag);
  click("忽略此版本");
  await waitFor(() => expect(badge()).toBeNull());
  expect(mock.db.settings.get("ignoredUpdateVersion")).toBe(nextVersion);
  request.mockResolvedValueOnce(response(tag + "-fix1"));
  click("检查更新");
  expect(await screen.findByText("安全紧急修复")).toBeTruthy();
  expect(badge()).toBeTruthy();
  act(() => store.lock());
  expect(badge()).toBeNull();
  expect(store.updates.release).toBeUndefined();
}, 30000);

it("shows offline and rate limit feedback and allows a waiting browser version to activate", async () => {
  const worker = { postMessage: vi.fn(), state: "installed" };
  const registration = { waiting: null as typeof worker | null, update: vi.fn(async () => { registration.waiting = worker; }) };
  const serviceWorker = { getRegistration: vi.fn(async () => registration), addEventListener: vi.fn() };
  vi.stubGlobal("navigator", { userAgent: "Linux x86_64", serviceWorker });
  await create();
  expect(registration.update).not.toHaveBeenCalled();
  request.mockRejectedValueOnce(new TypeError("offline"));
  click("检查更新");
  expect(await screen.findByText(/无法连接 GitHub/)).toBeTruthy();
  expect(registration.update).toHaveBeenCalledTimes(1);
  click("立即刷新应用新版");
  expect(worker.postMessage).toHaveBeenCalledWith({ type: "SKIP_WAITING" });
  expect(serviceWorker.addEventListener).toHaveBeenCalledWith("controllerchange", expect.any(Function), expect.objectContaining({ once: true }));
  request.mockResolvedValueOnce(new Response(null, { status: 429 }));
  click("检查更新");
  expect(await screen.findByText(/GitHub 请求次数/)).toBeTruthy();
  request.mockResolvedValueOnce(response(nextTag));
  click("检查更新");
  expect(await screen.findByText(/其他安装包/)).toBeTruthy();
  expect(screen.getByText(/_web_pwa.zip/)).toBeTruthy();
  expect(screen.getByText(/_linux_x64.deb/)).toBeTruthy();
}, 30000);

it("never fetches on cold locked startup with saved opt-in, checks once after unlock, cancels on lock and resets preferences", async () => {
  await create();
  request.mockResolvedValueOnce(response("v" + APP_VERSION));
  click("检查更新");
  await screen.findByText("已是最新版本");
  fireEvent.click(screen.getByLabelText("解锁后自动检查更新"));
  await waitFor(() => expect(store.settings.autoCheckUpdates).toBe(true));
  expect(mock.db.settings.get("autoCheckUpdates")).toBe("true");
  expect(request).toHaveBeenCalledTimes(1);
  act(() => store.lock());
  cleanup();
  request.mockClear();
  const sw = { getRegistration: vi.fn(async () => undefined), register: vi.fn() };
  vi.stubGlobal("navigator", { userAgent: "browser", serviceWorker: sw });
  await mount();
  expect(store.hasIdentity).toBe(true);
  expect(store.unlocked).toBe(false);
  expect(request).not.toHaveBeenCalled();
  expect(sw.getRegistration).not.toHaveBeenCalled();
  expect(sw.register).not.toHaveBeenCalled();
  let finish!: (response: Response) => void;
  request.mockImplementationOnce(() => new Promise((resolve) => { finish = resolve; }));
  await act(async () => store.unlock(pass));
  expect(request).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByRole("tab", { name: "版本与危险操作" }));
  expect(screen.getByText("正在检查…")).toBeTruthy();
  const signal = request.mock.calls[0][1].signal as AbortSignal;
  expect(signal.aborted).toBe(false);
  act(() => store.lock());
  expect(signal.aborted).toBe(true);
  await act(async () => finish(response(nextTag)));
  expect(store.updates.release).toBeUndefined();
  expect(request).toHaveBeenCalledTimes(1);
  request.mockResolvedValueOnce(response(nextTag));
  await act(async () => store.unlock(pass));
  expect(request).toHaveBeenCalledTimes(2);
  expect(badge()).toBeTruthy();
  await act(async () => store.wipeData());
  expect(store.settings.autoCheckUpdates).toBe(false);
  expect(mock.db.settings.has("autoCheckUpdates")).toBe(false);
  expect(store.updates.release).toBeUndefined();
}, 30000);

it("makes no request in a startup error state", async () => {
  mock.db.settings.set("autoCheckUpdates", "true");
  mock.db.failNextIdentityGate = new Error("storage");
  await mount();
  expect(store.initState).toBe("error");
  expect(request).not.toHaveBeenCalled();
});
