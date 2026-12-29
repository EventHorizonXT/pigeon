import { useCallback, useEffect, useRef, useState } from "react";
import { tauri } from "./db";
import { hasNativeCoreBridge } from "./pgp";
import {
  APP_VERSION, applyPwaServiceWorkerUpdate, checkForUpdates, checkPwaServiceWorkerUpdate,
  compareCalVer, getPlatformInfo, isInAppInstallSupported, type Platform, type Release, type ReleaseAsset,
} from "./updater";
import {
  normalizeUpdateDownloadMode,
  type AppSettings,
  type UpdateDownloadMode,
  type UpdateDownloadResult,
  type UpdateProgressEvent,
} from "./types";

export interface UpdateDownloadState {
  status: "idle" | "downloading" | "verifying" | "verified" | "cancelled" | "error";
  downloadId?: string;
  assetName?: string;
  route?: string;
  downloaded: number;
  total: number;
  note?: string;
  error?: string;
  result?: UpdateDownloadResult;
}

type UpdateState = {
  offlineReady?: boolean;
  platform?: Platform;
  loading?: boolean;
  release?: Release;
  error?: string;
  waiting?: ServiceWorker;
  download: UpdateDownloadState;
};

const IDLE_DOWNLOAD: UpdateDownloadState = { status: "idle", downloaded: 0, total: 0 };

export function useUpdater(enabled: boolean, demo: boolean, settings: AppSettings) {
  const [state, setState] = useState<UpdateState>({ download: IDLE_DOWNLOAD });
  const session = useRef<AbortController>();
  const checking = useRef(false);
  const checked = useRef(false);
  const activeDownloadIdRef = useRef<string | null>(null);
  const downloadSeqRef = useRef(0);

  const reset = useCallback(() => {
    const activeId = activeDownloadIdRef.current;
    activeDownloadIdRef.current = null;
    if (activeId && hasNativeCoreBridge()) {
      void tauri.updateCancelDownload(activeId).catch(() => {});
    }
    session.current?.abort();
    session.current = undefined;
    checking.current = checked.current = false;
    setState({ download: IDLE_DOWNLOAD });
  }, []);

  useEffect(() => {
    if (!enabled) return;
    const controller = new AbortController();
    session.current = controller;
    const { signal } = controller;
    void getPlatformInfo().then((platform) => {
      if (!signal.aborted) setState((s) => ({ ...s, platform }));
    }).catch(() => {}); // 识别失败时仍可手动前往发布页
    if (!demo && !hasNativeCoreBridge() && navigator.serviceWorker?.register) {
      void navigator.serviceWorker.getRegistration().then(async (registration) => {
        if (signal.aborted || registration?.active) return;
        const installed = registration ?? await navigator.serviceWorker.register("./sw.js");
        const entry = document.querySelector<HTMLScriptElement>('script[type="module"][src]')?.src;
        if (!entry || !installed || signal.aborted) return;
        const current = await navigator.serviceWorker.ready;
        if (!current.active || current.scope !== installed.scope || signal.aborted) return;
        const { port1, port2 } = new MessageChannel();
        const close = () => {
          clearTimeout(timer);
          port1.close();
          signal.removeEventListener("abort", close);
        };
        const timer = setTimeout(close, 10_000);
        signal.addEventListener("abort", close);
        port1.onmessage = ({ data }) => {
          close();
          if (data?.ready === true && !signal.aborted) setState((s) => ({ ...s, offlineReady: true }));
        };
        current.active.postMessage({ type: "CHECK_OFFLINE", entry }, [port2]);
      }).catch(() => {});
    }
    let unlisten: (() => void) | null = null;
    if (hasNativeCoreBridge()) {
      void import("@tauri-apps/api/event")
        .then(({ listen }) =>
          listen<UpdateProgressEvent>("pigeon:update-download-progress", (ev) => {
            const p = ev.payload;
            if (!p || signal.aborted || p.downloadId !== activeDownloadIdRef.current) return;
            setState((s) => ({
              ...s,
              download: {
                ...s.download,
                downloadId: p.downloadId,
                route: p.route,
                downloaded: p.downloaded,
                total: p.total,
                status:
                  p.stage === "verifying" || p.stage === "verified"
                    ? "verifying"
                    : p.stage === "cancelled"
                      ? "cancelled"
                      : p.stage === "error"
                        ? "error"
                        : "downloading",
                note: p.note || s.download.note,
              },
            }));
          }),
        )
        .then((fn) => {
          if (signal.aborted) fn();
          else unlisten = fn;
        })
        .catch(() => {});
    }
    return () => {
      if (unlisten) unlisten();
      reset();
    };
  }, [enabled, demo, reset]);

  const check = useCallback(async () => {
    const signal = session.current?.signal;
    if (!signal || signal.aborted || checking.current) return;
    checking.current = checked.current = true;
    setState((s) => ({ ...s, loading: true, error: undefined }));
    void checkPwaServiceWorkerUpdate(signal).then((waiting) => {
      if (waiting && !signal.aborted) setState((s) => ({ ...s, waiting }));
    }).catch(() => {}); // 离线缓存不可用时仍可独立检查发布页
    try {
      const release = await checkForUpdates(signal);
      if (!signal.aborted) setState((s) => ({ ...s, loading: false, release }));
    } catch (err) {
      if (!signal.aborted) setState((s) => ({ ...s, loading: false, release: undefined, error: (err as Error).message }));
    } finally {
      if (!signal.aborted) checking.current = false;
    }
  }, []);

  const downloadAsset = useCallback(
    async (asset: ReleaseAsset) => {
      const signal = session.current?.signal;
      if (!signal || signal.aborted) return;
      if (!hasNativeCoreBridge() || !isInAppInstallSupported(state.platform)) return;
      if (activeDownloadIdRef.current) return;
      const downloadId = `upd_${Date.now().toString(36)}_${++downloadSeqRef.current}`;
      activeDownloadIdRef.current = downloadId;
      const selectedRoute = normalizeUpdateDownloadMode(settings.updateDownloadMode);
      const effectiveRoute: UpdateDownloadMode = asset.sha256 ? selectedRoute : "github";
      setState((s) => ({
        ...s,
        download: {
          status: "downloading",
          downloadId,
          assetName: asset.name,
          route: effectiveRoute,
          downloaded: 0,
          total: asset.size,
          note: !asset.sha256
            ? "发布方未提供 SHA-256，已禁用第三方镜像并仅走 GitHub 直连"
            : effectiveRoute === "github"
              ? "正在通过 GitHub 直连下载并校验 SHA-256…"
              : `正在通过 ${effectiveRoute} 加速下载并实时校验 SHA-256（异常时自动回退备用线路）…`,
        },
      }));
      try {
        const result = await tauri.updateDownloadAsset({
          downloadId,
          assetUrl: asset.url,
          expectedSha256: asset.sha256 ?? null,
          expectedSize: asset.size,
          preferredRoute: effectiveRoute,
        });
        if (signal.aborted || activeDownloadIdRef.current !== downloadId) return;
        activeDownloadIdRef.current = null;
        setState((s) => ({
          ...s,
          download: {
            status: "verified",
            downloadId,
            assetName: asset.name,
            route: result.route,
            downloaded: result.size,
            total: result.size,
            note: result.verified
              ? "SHA-256 本地校验通过（未被篡改）"
              : "已通过 GitHub 直连下载完成（发布方未提供 SHA-256）",
            result,
          },
        }));
      } catch (err) {
        if (signal.aborted || activeDownloadIdRef.current !== downloadId) return;
        activeDownloadIdRef.current = null;
        const msg = err instanceof Error ? err.message : String(err);
        const cancelled = msg.includes("取消");
        setState((s) => ({
          ...s,
          download: {
            status: cancelled ? "cancelled" : "error",
            assetName: asset.name,
            downloaded: 0,
            total: asset.size,
            note: cancelled ? "下载已取消并清理临时文件" : undefined,
            error: cancelled ? undefined : msg,
          },
        }));
      }
    },
    [settings.updateDownloadMode, state.platform],
  );

  const cancelDownload = useCallback(() => {
    const id = activeDownloadIdRef.current;
    if (!id) return;
    void tauri.updateCancelDownload(id).catch(() => {});
  }, []);

  const installDownloaded = useCallback(async () => {
    const res = state.download.result;
    if (!res) return;
    if (!res.verified) {
      throw new Error("安装包缺少预期 SHA-256 校验，请从发布页核对后手动安装");
    }
    await tauri.updateInstallFile(res.path, res.sha256);
  }, [state.download.result]);

  useEffect(() => {
    if (enabled && !demo && settings.autoCheckUpdates && !checked.current) void check();
  }, [enabled, demo, settings.autoCheckUpdates, check]);

  const newer = state.release && compareCalVer(state.release.version, APP_VERSION) > 0 ? state.release : undefined;
  return {
    ...state,
    newer,
    reset,
    check,
    downloadAsset,
    cancelDownload,
    installDownloaded,
    badge: enabled && !!newer && settings.ignoredUpdateVersion !== newer.version,
    apply() {
      if (state.waiting && session.current) applyPwaServiceWorkerUpdate(state.waiting, session.current.signal);
    },
  };
}
