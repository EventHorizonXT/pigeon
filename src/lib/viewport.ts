// 移动端软键盘 / VisualViewport 同步：动态维护 --vvh、--kb-inset 与 data-keyboard-open，
// 防止 iOS WKWebView / Safari 与 Android WebView 在软键盘弹出时遮挡底部输入框。

export interface ViewportMetrics {
  height: number;
  kbInset: number;
  keyboardOpen: boolean;
}

const KEYBOARD_OPEN_THRESHOLD_PX = 80;

export function syncVisualViewportOnce(): ViewportMetrics | null {
  if (typeof window === "undefined" || typeof document === "undefined") return null;
  const vv = window.visualViewport;
  const innerH = window.innerHeight || document.documentElement.clientHeight || 0;
  const height = Math.max(0, Math.round(vv ? vv.height : innerH));
  const offsetTop = vv ? vv.offsetTop : 0;
  const kbInset = vv ? Math.max(0, Math.round(innerH - vv.height - offsetTop)) : 0;
  const keyboardOpen = kbInset > KEYBOARD_OPEN_THRESHOLD_PX;

  const root = document.documentElement;
  if (height > 0) {
    root.style.setProperty("--vvh", `${height}px`);
  }
  root.style.setProperty("--kb-inset", `${kbInset}px`);
  root.dataset.keyboardOpen = keyboardOpen ? "true" : "false";

  if (keyboardOpen && offsetTop > 0) {
    try {
      window.scrollTo(0, 0);
    } catch {
      // jsdom 等环境可能未实现 window.scrollTo
    }
  }

  const detail: ViewportMetrics = { height, kbInset, keyboardOpen };
  try {
    window.dispatchEvent(new CustomEvent<ViewportMetrics>("pigeon:viewport-resize", { detail }));
  } catch {
    // 忽略异常环境
  }
  return detail;
}

export function installVisualViewportSync(): () => void {
  if (typeof window === "undefined" || typeof document === "undefined") {
    return () => {};
  }
  const onUpdate = () => {
    syncVisualViewportOnce();
  };
  onUpdate();
  const vv = window.visualViewport;
  vv?.addEventListener("resize", onUpdate);
  vv?.addEventListener("scroll", onUpdate);
  window.addEventListener("resize", onUpdate);
  return () => {
    vv?.removeEventListener("resize", onUpdate);
    vv?.removeEventListener("scroll", onUpdate);
    window.removeEventListener("resize", onUpdate);
  };
}
