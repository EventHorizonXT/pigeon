import { useCallback, useEffect, useRef, useState } from "react";
import { hasNativeCoreBridge } from "./pgp";
import {
  APP_VERSION, applyPwaServiceWorkerUpdate, checkForUpdates, checkPwaServiceWorkerUpdate,
  compareCalVer, getPlatformInfo, type Platform, type Release,
} from "./updater";
import type { AppSettings } from "./types";

type UpdateState = {
  platform?: Platform;
  loading?: boolean;
  release?: Release;
  error?: string;
  waiting?: ServiceWorker;
};

export function useUpdater(enabled: boolean, demo: boolean, settings: AppSettings) {
  const [state, setState] = useState<UpdateState>({});
  const session = useRef<AbortController>();
  const checking = useRef(false);
  const checked = useRef(false);

  const reset = useCallback(() => {
    session.current?.abort();
    session.current = undefined;
    checking.current = checked.current = false;
    setState({});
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
      void navigator.serviceWorker.getRegistration().then((registration) => {
        if (!registration && !signal.aborted) return navigator.serviceWorker.register("./sw.js");
      }).catch(() => {});
    }
    return reset;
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

  useEffect(() => {
    if (enabled && !demo && settings.autoCheckUpdates && !checked.current) void check();
  }, [enabled, demo, settings.autoCheckUpdates, check]);

  const newer = state.release && compareCalVer(state.release.version, APP_VERSION) > 0 ? state.release : undefined;
  return {
    ...state, newer, reset, check,
    badge: enabled && !!newer && settings.ignoredUpdateVersion !== newer.version,
    apply() {
      if (state.waiting && session.current) applyPwaServiceWorkerUpdate(state.waiting, session.current.signal);
    },
  };
}
