import { afterEach, expect, it, vi } from "vitest";
import {
  checkForUpdates, checkPwaServiceWorkerUpdate, compareCalVer, getPlatformInfo, isSecurityRelease,
  parseCalVer, parseRelease, selectPlatformAssets, type Platform,
} from "../lib/updater";

const base = "https://github.com/EventHorizonXT/pigeon/releases/";
const tag = "v26.12.20-fix2";
const asset = (suffix: string) => {
  const name = `Pigeon_${tag}_${suffix}`;
  return { name, size: 2000, digest: "sha256:" + "a".repeat(64), browser_download_url: base + "download/" + tag + "/" + name };
};
const payload = {
  tag_name: tag, html_url: base + "tag/" + tag, published_at: "2026-12-20T12:00:00Z",
  body: "<script>untrusted</script>", assets: [asset("android_arm64.apk")],
};

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it("orders numeric days and fixes and validates real calendar dates", () => {
  const list = ["26.12.9", "v26.12.20", "26.12.20-fix1", tag, "26.12.20-fix10", "26.12.21", "27.1.1"];
  expect([...list].reverse().sort(compareCalVer)).toEqual(list);
  expect(compareCalVer("26.12.20", "v26.12.20")).toBe(0);
  expect(parseCalVer("v28.2.29-fix99")).toEqual([28, 2, 29, 99]);
  expect(isSecurityRelease(tag)).toBe(true);
  expect(isSecurityRelease(list[1])).toBe(false);
  for (const invalid of ["2026.1.2", "26.01.1", "26.1.02", "26.0.1", "26.13.1", "26.2.29", "26.4.31", "26.1.1-fix0",
    "26.1.1-fix01", "26.1.1-fix100", "26.2.2-rc1", "v26.2.2 ", "26.2.2\n", "26.2.2/abc"]) {
    expect(() => parseCalVer(invalid), invalid).toThrow();
  }
});

const cases: [Platform["os"], string, string[]][] = [
  ["android", "aarch64", ["android_arm64.apk"]],
  ["macos", "aarch64", ["macos_arm64.dmg", "macos_universal.dmg"]],
  ["macos", "x86_64", ["macos_universal.dmg", "macos_arm64.dmg"]],
  ["windows", "x86_64", ["windows_x64_setup.exe", "windows_x64.msi"]],
  ["linux", "x86_64", ["linux_x64.AppImage", "linux_x64.deb", "linux_x64.rpm"]],
  ["ios", "aarch64", ["ios_arm64_unsigned.ipa", "ios_arm64_unsigned.xcarchive.tar.gz"]],
  ["harmony", "", ["harmony_project.zip", "harmony_unsigned.hap"]],
  ["web", "", ["web_pwa.zip"]],
];
it.each(cases)("orders only matching %s / %s installers", (os, arch, expected) => {
  const suffixes = new Set(cases.flatMap((c) => c[2]).reverse());
  const assets = [...suffixes, "android_arm64_test_signed.apk", "android_arm64.apk.exe"].map(asset);
  const release = parseRelease({ ...payload, assets });
  const platform = { os, arch, browser: os === "web" };
  expect(selectPlatformAssets(release, platform).map((item) => item.name)).toEqual(expected.map((s) => asset(s).name));
  release.assets = release.assets.filter((a) => a.name !== asset(expected[0]).name);
  expect(selectPlatformAssets(release, platform).map((item) => item.name)).toEqual(expected.slice(1).map((s) => asset(s).name));
});

it.each([
  ["Android HarmonyOS", "harmony"], ["OpenHarmony", "harmony"], ["Android", "android"], ["iPad", "ios"],
  ["Macintosh", "macos"], ["Windows NT; Win64", "windows"], ["Linux x86_64", "linux"], ["Mozilla", "web"],
])("identifies %s without a native bridge", async (userAgent, os) => {
  vi.stubGlobal("navigator", { userAgent });
  expect(await getPlatformInfo()).toMatchObject({ os, browser: true });
});

it("rejects URL confusion, mismatched tags and filenames, invalid asset data and digests across the entire release", () => {
  const first = payload.assets[0];
  for (const url of ["http://github.com", "https://github.com.invalid", "https://github.com@bad.test",
    "https://user@github.com", "https://github.com:8443", "https://github.com/other", "https://github.com/%2e%2e"]) {
    expect(() => parseRelease({ ...payload, html_url: payload.html_url.replace("https://github.com", url) })).toThrow();
    expect(() => parseRelease({ ...payload, assets: [{ ...first, browser_download_url: first.browser_download_url.replace("https://github.com", url) }] })).toThrow();
  }
  for (const change of [{ name: "other.apk" }, { size: -1 }, { size: 1.1 }, { digest: "sha256:" + "A".repeat(64) },
    { digest: "sha256:" + "a".repeat(63) }, { digest: "sha1:" + "a".repeat(64) }, { digest: 1 },
    { browser_download_url: first.browser_download_url + "?next=bad" }, { browser_download_url: first.browser_download_url.replace(tag, "v26.1.1") }]) {
    expect(() => parseRelease({ ...payload, assets: [asset("other.zip"), { ...first, ...change }] })).toThrow();
  }
  for (const bad of [{ tag_name: "v26.12.9" }, { body: {} }, { assets: [first, first] }, { assets: {} },
    { draft: true }, { prerelease: true }, { published_at: "2026-02-31T12:00:00Z" }]) {
    expect(() => parseRelease({ ...payload, ...bad })).toThrow();
  }
  expect(parseRelease(payload).assets[0].sha256).toBe("a".repeat(64));
  expect(parseRelease({ ...payload, assets: [{ ...first, digest: undefined }] }).assets[0].sha256).toBeUndefined();
});

it("uses only public GitHub release data with no credentials, redirects, or referrer", async () => {
  const fetch = vi.fn().mockResolvedValue(Response.json(payload));
  vi.stubGlobal("fetch", fetch);
  expect((await checkForUpdates()).notes).toBe(payload.body);
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(fetch).toHaveBeenCalledWith("https://api.github.com/repos/EventHorizonXT/pigeon/releases/latest", {
    headers: { Accept: "application/vnd.github+json" }, credentials: "omit", redirect: "error", referrerPolicy: "no-referrer",
    cache: "no-store", signal: expect.any(AbortSignal),
  });
});

it.each([403, 429])("explains rate limits (%i)", async (status) => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status })));
  await expect(checkForUpdates()).rejects.toThrow(/上限/);
});

it("distinguishes offline, invalid JSON, cancellation, and the 10 second deadline", async () => {
  const fetch = vi.fn().mockRejectedValueOnce(new TypeError("offline")).mockResolvedValueOnce(new Response("{"));
  vi.stubGlobal("fetch", fetch);
  await expect(checkForUpdates()).rejects.toThrow(/网络/);
  await expect(checkForUpdates()).rejects.toThrow(/格式/);
  vi.useFakeTimers();
  fetch.mockImplementation((_, { signal }) => new Promise((_, reject) => signal.addEventListener("abort", reject)));
  const timedOut = expect(checkForUpdates()).rejects.toThrow(/超时/);
  await vi.advanceTimersByTimeAsync(10000);
  await timedOut;
  const session = new AbortController();
  const cancelled = expect(checkForUpdates(session.signal)).rejects.toThrow(/取消/);
  session.abort();
  await cancelled;
  await expect(checkForUpdates(session.signal)).rejects.toThrow(/取消/);
  expect(fetch).toHaveBeenCalledTimes(4);
});

it("does not start a SW update if locking interrupts registration lookup", async () => {
  const update = vi.fn();
  const controller = new AbortController();
  vi.stubGlobal("navigator", { serviceWorker: { getRegistration: async () => ({ update }) } });
  const result = checkPwaServiceWorkerUpdate(controller.signal);
  controller.abort();
  expect(await result).toBeNull();
  expect(update).not.toHaveBeenCalled();
});
