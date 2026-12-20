// 全局返回键与手势导航栈（Android Tauri 原生 back-button + Web/PWA popstate 统一调度）
// 根因：Tauri 2 Android 的 AppPlugin 在未监听 back-button 时仅检查 webView.canGoBack()；
//       纯 React 状态切换的 SPA 历史栈为空，导致任意页面按系统返回都会直接退出到桌面。
// 方案：
//   1. Android 原生 Tauri：通过 @tauri-apps/api/app 的 onBackButtonPress 在原生层拦截系统返回，
//      按层级优先级逐层关闭（弹窗/确认框/图片灯箱 → 侧抽屉 → 聊天/设置/等待页 → 侧栏搜索），
//      在根页面首次返回提示「再按一次返回桌面」并临时释放监听 2 秒，让第二次返回交由系统原生退回桌面。
//   2. Web / PWA / 非安卓浏览器（或原生监听不可用时）：通过单哨兵 history.pushState + popstate
//      实现同款逐层返回，并在通过页面按钮回到根页时自动清理哨兵记录。
import { useEffect, useRef } from "react";
import { onBackButtonPress } from "@tauri-apps/api/app";

export const BACK_PRIORITY = {
  SEARCH: 10,
  ONBOARDING: 20,
  VIEW: 30,
  DRAWER: 40,
  MODAL: 50,
  LIGHTBOX: 60,
} as const;

export type BackPriority = (typeof BACK_PRIORITY)[keyof typeof BACK_PRIORITY] | number;

export interface BackHandlerOptions {
  priority?: BackPriority;
  /** 为 false 时（如正在执行不可中断的保存/创建操作）消费返回事件但不关闭当前层 */
  dismissible?: boolean;
}

interface BackEntry {
  id: number;
  seq: number;
  priority: number;
  dismissible: boolean;
  onBack: () => void;
}

export interface NativeBackListenerHandle {
  unregister: () => Promise<void>;
}

export type NativeBackRegistrar = (
  handler: (payload: { canGoBack: boolean }) => void,
) => Promise<NativeBackListenerHandle>;

interface BackBridgeRuntime {
  isAndroidNative: () => boolean;
  registerNativeBack: NativeBackRegistrar;
  exitConfirmMs: number;
}

const DEFAULT_EXIT_CONFIRM_MS = 2000;
const HISTORY_GUARD_KEY = "__pigeonBackGuard";

function detectTauriAndroid(): boolean {
  if (typeof window === "undefined" || typeof navigator === "undefined") return false;
  const internals = (window as unknown as { __TAURI_INTERNALS__?: { invoke?: unknown } }).__TAURI_INTERNALS__;
  if (typeof internals?.invoke !== "function") return false;
  return /android/i.test(navigator.userAgent);
}

const defaultRuntime: BackBridgeRuntime = {
  isAndroidNative: detectTauriAndroid,
  registerNativeBack: (handler) => onBackButtonPress(handler),
  exitConfirmMs: DEFAULT_EXIT_CONFIRM_MS,
};

let runtime: BackBridgeRuntime = defaultRuntime;

// 模块级受控状态
let nextEntryId = 1;
let nextSeq = 1;
let nextGuardToken = 1;
const entries = new Map<number, BackEntry>();

let bridgeMounted = false;
let mode: "none" | "android-native" | "history" = "none";
let onRootExitPrompt: (() => void) | null = null;

// Android 原生监听器状态机
let desiredNativeAttached = false;
let nativeListener: NativeBackListenerHandle | null = null;
let nativeSyncing = false;
let exitWindowTimer: ReturnType<typeof setTimeout> | null = null;

// History 哨兵状态机（Web/PWA/桌面浏览器）
let historyGuardPushed = false;
let suppressPopCount = 0;
let microtaskScheduled = false;

function getTopEntry(): BackEntry | null {
  let top: BackEntry | null = null;
  for (const entry of entries.values()) {
    if (!top || entry.priority > top.priority || (entry.priority === top.priority && entry.seq > top.seq)) {
      top = entry;
    }
  }
  return top;
}

function clearExitWindowTimer(): void {
  if (exitWindowTimer !== null) {
    clearTimeout(exitWindowTimer);
    exitWindowTimer = null;
  }
}

async function syncNativeListener(): Promise<void> {
  if (nativeSyncing) return;
  nativeSyncing = true;
  try {
    while (true) {
      const want = desiredNativeAttached && bridgeMounted && mode === "android-native";
      if (want && !nativeListener) {
        try {
          const handle = await runtime.registerNativeBack(handleNativeBackEvent);
          if (!desiredNativeAttached || !bridgeMounted || mode !== "android-native") {
            await handle.unregister().catch(() => {});
            continue;
          }
          nativeListener = handle;
        } catch {
          // 监听注册不可用时优雅回退到 history/popstate 模式，保证返回键始终可用
          if (bridgeMounted && mode === "android-native") {
            mode = "history";
            desiredNativeAttached = false;
            attachHistoryMode();
          }
          break;
        }
      } else if (!want && nativeListener) {
        const toRemove = nativeListener;
        nativeListener = null;
        await toRemove.unregister().catch(() => {});
      } else {
        break;
      }
    }
  } finally {
    nativeSyncing = false;
  }
}

function handleNativeBackEvent(): void {
  if (!bridgeMounted || mode !== "android-native") return;
  const top = getTopEntry();
  if (top) {
    clearExitWindowTimer();
    if (top.dismissible) {
      top.onBack();
    }
    return;
  }
  // 已处于 2 秒退出窗口（等待原生注销生效）时不重复弹提示
  if (!desiredNativeAttached) return;
  // 根页面：提示“再按一次返回桌面”，并释放原生监听 2 秒让系统原生处理二次返回
  clearExitWindowTimer();
  onRootExitPrompt?.();
  desiredNativeAttached = false;
  void syncNativeListener();
  exitWindowTimer = setTimeout(() => {
    exitWindowTimer = null;
    if (bridgeMounted && mode === "android-native") {
      desiredNativeAttached = true;
      void syncNativeListener();
    }
  }, runtime.exitConfirmMs);
}

function pushHistoryGuard(): void {
  if (typeof window === "undefined" || !window.history?.pushState) return;
  if (historyGuardPushed) return;
  try {
    const token = nextGuardToken++;
    window.history.pushState({ [HISTORY_GUARD_KEY]: true, token }, "");
    historyGuardPushed = true;
  } catch {
    // 某些受限沙箱环境禁止 pushState，忽略即可
  }
}

function syncHistoryGuard(): void {
  if (!bridgeMounted || mode !== "history") return;
  if (entries.size > 0) {
    if (!historyGuardPushed && suppressPopCount === 0) {
      pushHistoryGuard();
    }
  } else if (historyGuardPushed) {
    historyGuardPushed = false;
    suppressPopCount += 1;
    try {
      window.history.back();
    } catch {
      suppressPopCount = Math.max(0, suppressPopCount - 1);
    }
  }
}

function scheduleHistoryResync(): void {
  if (microtaskScheduled) return;
  microtaskScheduled = true;
  queueMicrotask(() => {
    microtaskScheduled = false;
    syncHistoryGuard();
  });
}

function handlePopState(): void {
  if (!bridgeMounted || mode !== "history") return;
  if (suppressPopCount > 0) {
    suppressPopCount -= 1;
    if (suppressPopCount === 0 && entries.size > 0 && !historyGuardPushed) {
      pushHistoryGuard();
    }
    return;
  }
  if (!historyGuardPushed) return;
  historyGuardPushed = false;

  const top = getTopEntry();
  if (!top) return;

  // 若关闭顶层后仍有更低层存在，或顶层禁止关闭，立即同步补齐哨兵，避免连续快按穿透退出
  const willRemain = !top.dismissible || entries.size > 1;
  if (willRemain) {
    pushHistoryGuard();
  }
  if (top.dismissible) {
    top.onBack();
  }
  // 防止回调因条件守卫未卸载当前层而导致哨兵丢失
  scheduleHistoryResync();
}

function attachHistoryMode(): void {
  if (typeof window === "undefined") return;
  window.addEventListener("popstate", handlePopState);
  syncHistoryGuard();
}

function onStackChanged(): void {
  if (!bridgeMounted) return;
  if (mode === "android-native") {
    // 只要打开了新的子页面/弹窗，立即取消根页 2 秒退出窗口并确保监听生效
    if (entries.size > 0) {
      clearExitWindowTimer();
      if (!desiredNativeAttached) {
        desiredNativeAttached = true;
        void syncNativeListener();
      }
    }
  } else if (mode === "history") {
    syncHistoryGuard();
  }
}

function handleVisibilityChange(): void {
  if (!bridgeMounted || mode !== "android-native") return;
  if (typeof document !== "undefined" && document.visibilityState === "visible") {
    // 从后台返回前台时立即重新接管返回键，避免旧退出窗口残留
    clearExitWindowTimer();
    desiredNativeAttached = true;
    void syncNativeListener();
  }
}

/** 启动全局返回键桥接（由根组件 AppInner 挂载一次） */
export function useBackNavigationBridge(opts: { onRootBackPrompt: () => void }): void {
  const promptRef = useRef(opts.onRootBackPrompt);
  promptRef.current = opts.onRootBackPrompt;

  useEffect(() => {
    bridgeMounted = true;
    onRootExitPrompt = () => promptRef.current();

    if (runtime.isAndroidNative()) {
      mode = "android-native";
      desiredNativeAttached = true;
      if (typeof document !== "undefined") {
        document.addEventListener("visibilitychange", handleVisibilityChange);
      }
      void syncNativeListener();
    } else {
      mode = "history";
      attachHistoryMode();
    }

    return () => {
      const prevMode = mode;
      bridgeMounted = false;
      onRootExitPrompt = null;
      clearExitWindowTimer();
      if (prevMode === "android-native") {
        desiredNativeAttached = false;
        if (typeof document !== "undefined") {
          document.removeEventListener("visibilitychange", handleVisibilityChange);
        }
        void syncNativeListener();
      } else if (prevMode === "history" && typeof window !== "undefined") {
        window.removeEventListener("popstate", handlePopState);
      }
      mode = "none";
      historyGuardPushed = false;
      suppressPopCount = 0;
    };
  }, []);
}

/** 注册一层可返回状态（按 priority + 挂载顺序 LIFO 响应系统返回键/手势） */
export function useBackHandler(
  active: boolean,
  onBack: () => void,
  opts?: BackHandlerOptions,
): void {
  const priority = opts?.priority ?? BACK_PRIORITY.VIEW;
  const dismissible = opts?.dismissible ?? true;
  const onBackRef = useRef(onBack);
  onBackRef.current = onBack;
  const entryIdRef = useRef<number | null>(null);

  useEffect(() => {
    if (!active) return;
    const id = nextEntryId++;
    entryIdRef.current = id;
    entries.set(id, {
      id,
      seq: nextSeq++,
      priority,
      dismissible,
      onBack: () => onBackRef.current(),
    });
    onStackChanged();
    return () => {
      entries.delete(id);
      if (entryIdRef.current === id) entryIdRef.current = null;
      onStackChanged();
    };
  }, [active, priority]);

  // 动态同步 dismissible（例如弹窗进入 busy 状态），不改变其在栈中的原有顺序
  useEffect(() => {
    const id = entryIdRef.current;
    if (id === null) return;
    const existing = entries.get(id);
    if (existing) {
      existing.dismissible = dismissible;
    }
  }, [dismissible]);
}

/** 仅供单元测试注入/重置返回键运行时 */
export function __configureBackNavigationForTests(override?: Partial<BackBridgeRuntime> | null): void {
  runtime = override ? { ...defaultRuntime, ...override } : defaultRuntime;
}

export function __resetBackNavigationForTests(): void {
  clearExitWindowTimer();
  entries.clear();
  bridgeMounted = false;
  mode = "none";
  onRootExitPrompt = null;
  desiredNativeAttached = false;
  nativeListener = null;
  nativeSyncing = false;
  historyGuardPushed = false;
  suppressPopCount = 0;
  microtaskScheduled = false;
  runtime = defaultRuntime;
}
