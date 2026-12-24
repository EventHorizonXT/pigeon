import { invoke } from "@tauri-apps/api/core";
import { hasNativeCoreBridge } from "./pgp";

export const APP_VERSION = __APP_VERSION__;
const LATEST = "https://api.github.com/repos/EventHorizonXT/pigeon/releases/latest";
const RELEASES = "https://github.com/EventHorizonXT/pigeon/releases/";
const INVALID = "发布信息格式或来源异常，已停止更新。";

type CalVer = [number, number, number, number];

export function parseCalVer(version: string): CalVer {
  const parts = /^v?(\d{2})\.([1-9]\d?)\.([1-9]\d?)(?:-fix([1-9]\d?))?$/.exec(version);
  if (!parts) throw new Error(INVALID);
  const [, y, m, d, fix] = parts;
  const date = new Date(Date.UTC(2000 + Number(y), Number(m) - 1, Number(d)));
  if (date.getUTCFullYear() !== 2000 + Number(y) || date.getUTCMonth() + 1 !== Number(m) || date.getUTCDate() !== Number(d)) {
    throw new Error(INVALID);
  }
  return [Number(y), Number(m), Number(d), Number(fix ?? 0)];
}

export function compareCalVer(a: string, b: string): number {
  const left = parseCalVer(a);
  const right = parseCalVer(b);
  for (let i = 0; i < left.length; i++) {
    if (left[i] !== right[i]) return Math.sign(left[i] - right[i]);
  }
  return 0;
}

export function isSecurityRelease(version: string): boolean {
  return parseCalVer(version)[3] > 0;
}

const systems = ["android", "ios", "macos", "windows", "linux", "harmony", "web"] as const;
type OS = typeof systems[number];
export interface Platform {
  os: OS;
  arch: string;
  browser: boolean;
}

export interface ReleaseAsset {
  name: string;
  size: number;
  url: string;
  sha256?: string;
}

export interface Release {
  version: string;
  tag: string;
  url: string;
  date: string;
  notes: string;
  assets: ReleaseAsset[];
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error(INVALID);
  return value as Record<string, unknown>;
}

export async function getPlatformInfo(): Promise<Platform> {
  if (hasNativeCoreBridge()) {
    const data = record(await invoke<unknown>("core_get_platform_info"));
    const os = systems.find((name) => name === data.os);
    if (Object.keys(data).length !== 2 || !os || os === "web" ||
        typeof data.arch !== "string" || !/^[a-z0-9_]{1,24}$/.test(data.arch)) {
      throw new Error("无法识别原生系统信息");
    }
    return { os, arch: data.arch, browser: false };
  }
  const ua = navigator.userAgent;
  const os = /HarmonyOS|OpenHarmony|\bOHOS\b/i.test(ua) ? "harmony"
    : /android/i.test(ua) ? "android"
    : /iPhone|iPad|iPod/i.test(ua) || (/Macintosh/i.test(ua) && navigator.maxTouchPoints > 1) ? "ios"
    : /Macintosh|Mac OS X/i.test(ua) ? "macos"
    : /Windows/i.test(ua) ? "windows" : /Linux/i.test(ua) ? "linux" : "web";
  const arch = /arm64|aarch64/i.test(ua) ? "aarch64" : /x86_64|x64|Win64/i.test(ua) ? "x86_64" : "";
  return { os, arch, browser: true };
}

export function selectPlatformAssets(release: Release, platform: Platform): ReleaseAsset[] {
  const mac = ["macos_universal.dmg", "macos_arm64.dmg"];
  const suffixes: Record<OS, string[]> = {
    android: ["android_arm64.apk"],
    macos: platform.arch === "aarch64" ? mac.reverse() : mac,
    windows: ["windows_x64_setup.exe", "windows_x64.msi"],
    linux: ["linux_x64.AppImage", "linux_x64.deb", "linux_x64.rpm"],
    ios: ["ios_arm64_unsigned.ipa", "ios_arm64_unsigned.xcarchive.tar.gz"],
    harmony: ["harmony_project.zip", "harmony_unsigned.hap"],
    web: ["web_pwa.zip"],
  };
  const names = suffixes[platform.os];
  if (platform.browser && platform.os !== "web") names.push(...suffixes.web);
  return names.flatMap((suffix) => release.assets.filter((a) => a.name === `Pigeon_${release.tag}_${suffix}`));
}

function validatedUrl(value: unknown, path: string) {
  if (value !== RELEASES + path || typeof value !== "string") throw new Error(INVALID);
  const url = new URL(value);
  if (url.protocol !== "https:" || url.hostname !== "github.com" || url.href !== value ||
      !url.pathname.startsWith("/EventHorizonXT/pigeon/releases/")) throw new Error(INVALID);
  return value;
}

export function parseRelease(payload: unknown): Release {
  const { tag_name: tag, html_url, body, published_at, assets, draft, prerelease } = record(payload);
  if (typeof tag !== "string" || !Array.isArray(assets) || assets.length > 500 ||
      (body != null && typeof body !== "string") || (draft !== undefined && draft !== false) ||
      (prerelease !== undefined && prerelease !== false) ||
      typeof published_at !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(published_at) ||
      !Number.isFinite(Date.parse(published_at)) || new Date(published_at).toISOString() !== published_at.replace("Z", ".000Z")) {
    throw new Error(INVALID);
  }
  parseCalVer(tag);
  const seen = new Set<string>();
  return {
    tag, version: tag.replace(/^v/, ""), date: published_at.slice(0, 10), notes: body?.trim() ?? "",
    url: validatedUrl(html_url, "tag/" + tag),
    assets: assets.map((raw) => {
      const { name, size, browser_download_url, digest } = record(raw);
      if (typeof name !== "string" || !/^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,254}$/.test(name) || seen.has(name) ||
          typeof size !== "number" || !Number.isSafeInteger(size) || size < 0 ||
          (digest !== undefined && (typeof digest !== "string" || !/^sha256:[0-9a-f]{64}$/.test(digest)))) {
        throw new Error(INVALID);
      }
      seen.add(name);
      return { name, size, url: validatedUrl(browser_download_url, `download/${tag}/${name}`), sha256: digest?.slice(7) };
    }),
  };
}

export async function checkForUpdates(signal?: AbortSignal): Promise<Release> {
  const controller = new AbortController();
  const abort = () => controller.abort();
  if (signal?.aborted) throw new Error("检查已取消");
  signal?.addEventListener("abort", abort, { once: true });
  const timer = setTimeout(abort, 10_000);
  try {
    const response = await fetch(LATEST, {
      headers: { Accept: "application/vnd.github+json" }, credentials: "omit", referrerPolicy: "no-referrer",
      redirect: "error", cache: "no-store", signal: controller.signal,
    });
    if (response.status === 403 || response.status === 429) throw new Error("GitHub 请求次数已达上限，请稍后再试。");
    if (!response.ok) throw new Error(`GitHub 暂时无法提供版本信息（${response.status}），请稍后再试。`);
    return parseRelease(await response.json());
  } catch (error) {
    if (signal?.aborted) throw new Error("检查已取消");
    if (controller.signal.aborted) throw new Error("检查更新超时，请检查网络后重试。");
    if (error instanceof SyntaxError) throw new Error(INVALID);
    if (error instanceof Error && (error.message === INVALID || error.message.startsWith("GitHub "))) throw error;
    throw new Error("无法连接 GitHub，请检查网络或代理设置。");
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", abort);
  }
}

export async function checkPwaServiceWorkerUpdate(signal: AbortSignal): Promise<ServiceWorker | null> {
  if (hasNativeCoreBridge() || signal.aborted) return null;
  const registration = await navigator.serviceWorker?.getRegistration();
  if (!registration || signal.aborted) return null;
  if (registration.waiting) return registration.waiting;
  await registration.update();
  if (signal.aborted) return null;
  const worker = registration.installing;
  if (worker && worker.state === "installing") {
    await new Promise<void>((resolve) => {
      const done = () => {
        clearTimeout(timer);
        signal.removeEventListener("abort", done);
        worker.removeEventListener("statechange", done);
        resolve();
      };
      const timer = setTimeout(done, 10_000);
      worker.addEventListener("statechange", done);
      signal.addEventListener("abort", done, { once: true });
    });
  }
  return signal.aborted ? null : registration.waiting;
}

export function isInAppInstallSupported(platform?: Platform): boolean {
  if (!platform || platform.browser) return false;
  return (
    platform.os === "macos" ||
    platform.os === "windows" ||
    platform.os === "linux" ||
    platform.os === "android"
  );
}

export function routeDisplayLabel(route?: string): string {
  if (route === "gh-proxy.com") return "gh-proxy.com 加速";
  if (route === "ghproxy.net") return "ghproxy.net 加速";
  if (route === "github") return "GitHub 直连";
  return route || "";
}

export function applyPwaServiceWorkerUpdate(worker: ServiceWorker, signal: AbortSignal) {
  if (signal.aborted) return;
  const reload = () => window.location.reload();
  if (worker.state === "activated") return reload();
  navigator.serviceWorker.addEventListener("controllerchange", reload, { once: true, signal });
  worker.postMessage({ type: "SKIP_WAITING" });
}
