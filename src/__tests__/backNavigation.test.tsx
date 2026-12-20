// @vitest-environment jsdom
// Android 原生返回键（Tauri AppPlugin back-button）与 Web/PWA 历史栈逐层返回回归测试
import React, { useState } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import {
  BACK_PRIORITY,
  __configureBackNavigationForTests,
  __resetBackNavigationForTests,
  useBackHandler,
  useBackNavigationBridge,
} from "../lib/backNavigation";
import App from "../App";
import { createMockTauriDb } from "./mockTauriDb";
import * as pgp from "../lib/pgp";

let activeMock = createMockTauriDb();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => activeMock.invoke(cmd, args),
}));

interface FakeAndroidBridge {
  activeCount: () => number;
  registerCalls: () => number;
  unregisterCalls: () => number;
  pressBack: () => "handled" | "exit-to-launcher";
  register: (handler: (payload: { canGoBack: boolean }) => void) => Promise<{ unregister: () => Promise<void> }>;
}

function createFakeAndroidBridge(): FakeAndroidBridge {
  let activeHandler: ((payload: { canGoBack: boolean }) => void) | null = null;
  let regCount = 0;
  let unregCount = 0;
  return {
    activeCount: () => (activeHandler ? 1 : 0),
    registerCalls: () => regCount,
    unregisterCalls: () => unregCount,
    pressBack() {
      if (!activeHandler) return "exit-to-launcher";
      activeHandler({ canGoBack: false });
      return "handled";
    },
    async register(handler) {
      regCount += 1;
      activeHandler = handler;
      let removed = false;
      return {
        async unregister() {
          if (removed) return;
          removed = true;
          unregCount += 1;
          if (activeHandler === handler) {
            activeHandler = null;
          }
        },
      };
    },
  };
}

describe("Android & PWA 分层返回键导航", () => {
  afterEach(() => {
    vi.useRealTimers();
    cleanup();
    pgp.lockIdentity();
    __resetBackNavigationForTests();
    delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
  });

  it("Android 原生模式：按优先级逐层关闭，不可关闭弹窗拦截退出，根页双击 2 秒窗口退回桌面且超时/回前台自动重新接管", async () => {
    vi.useFakeTimers();
    const android = createFakeAndroidBridge();
    const prompts: string[] = [];
    __configureBackNavigationForTests({
      isAndroidNative: () => true,
      registerNativeBack: android.register,
      exitConfirmMs: 2000,
    });

    function Harness() {
      const [search, setSearch] = useState("alice");
      const [viewOpen, setViewOpen] = useState(true);
      const [drawerOpen, setDrawerOpen] = useState(true);
      const [confirmOpen, setConfirmOpen] = useState(true);
      const [confirmBusy, setConfirmBusy] = useState(true);
      const [lightboxOpen, setLightboxOpen] = useState(true);

      useBackNavigationBridge({
        onRootBackPrompt: () => prompts.push("再按一次返回桌面"),
      });

      // 故意打乱 hook 声明顺序，验证显式 priority 严格控制退栈顺序
      useBackHandler(viewOpen, () => setViewOpen(false), { priority: BACK_PRIORITY.VIEW });
      useBackHandler(search.length > 0, () => setSearch(""), { priority: BACK_PRIORITY.SEARCH });
      useBackHandler(drawerOpen, () => setDrawerOpen(false), { priority: BACK_PRIORITY.DRAWER });
      useBackHandler(confirmOpen, () => setConfirmOpen(false), {
        priority: BACK_PRIORITY.MODAL,
        dismissible: !confirmBusy,
      });
      useBackHandler(lightboxOpen, () => setLightboxOpen(false), { priority: BACK_PRIORITY.LIGHTBOX });

      return (
        <div>
          <span data-testid="state">
            {[
              lightboxOpen ? "lightbox" : "",
              confirmOpen ? (confirmBusy ? "confirm-busy" : "confirm") : "",
              drawerOpen ? "drawer" : "",
              viewOpen ? "view" : "",
              search ? `search:${search}` : "",
            ]
              .filter(Boolean)
              .join("|") || "root"}
          </span>
          <button type="button" onClick={() => setConfirmBusy(false)}>unlock-confirm</button>
          <button type="button" onClick={() => setViewOpen(true)}>open-view</button>
        </div>
      );
    }

    render(<Harness />);
    await act(async () => {
      await Promise.resolve();
    });
    expect(android.activeCount()).toBe(1);
    expect(screen.getByTestId("state").textContent).toBe("lightbox|confirm-busy|drawer|view|search:alice");

    // 1. 最高优先级灯箱先关闭
    act(() => {
      expect(android.pressBack()).toBe("handled");
    });
    expect(screen.getByTestId("state").textContent).toBe("confirm-busy|drawer|view|search:alice");

    // 2. 忙碌中不可关闭弹窗消费返回事件，既不关闭也不退出
    act(() => {
      expect(android.pressBack()).toBe("handled");
    });
    expect(screen.getByTestId("state").textContent).toBe("confirm-busy|drawer|view|search:alice");
    expect(prompts).toHaveLength(0);
    expect(android.activeCount()).toBe(1);

    // 3. 解除忙碌后，按 弹窗 → 抽屉 → 视图 → 搜索 逐层退回根页
    fireEvent.click(screen.getByText("unlock-confirm"));
    act(() => {
      expect(android.pressBack()).toBe("handled");
    });
    expect(screen.getByTestId("state").textContent).toBe("drawer|view|search:alice");

    act(() => {
      expect(android.pressBack()).toBe("handled");
    });
    expect(screen.getByTestId("state").textContent).toBe("view|search:alice");

    act(() => {
      expect(android.pressBack()).toBe("handled");
    });
    expect(screen.getByTestId("state").textContent).toBe("search:alice");

    act(() => {
      expect(android.pressBack()).toBe("handled");
    });
    expect(screen.getByTestId("state").textContent).toBe("root");
    expect(prompts).toHaveLength(0);
    expect(android.activeCount()).toBe(1);

    // 4. 根页首次返回：提示“再按一次返回桌面”并释放原生监听（2 秒退出窗口）
    await act(async () => {
      expect(android.pressBack()).toBe("handled");
      await Promise.resolve();
    });
    expect(prompts).toEqual(["再按一次返回桌面"]);
    expect(android.activeCount()).toBe(0);

    // 5. 若 2 秒内未再次返回，超时后自动重新接管监听
    await act(async () => {
      vi.advanceTimersByTime(2000);
      await Promise.resolve();
    });
    expect(android.activeCount()).toBe(1);

    // 6. 再次在根页返回进入 2 秒窗口，此时若打开新页面会立刻取消退出窗口并重新接管
    await act(async () => {
      expect(android.pressBack()).toBe("handled");
      await Promise.resolve();
    });
    expect(android.activeCount()).toBe(0);
    fireEvent.click(screen.getByText("open-view"));
    await act(async () => {
      await Promise.resolve();
    });
    expect(android.activeCount()).toBe(1);

    // 退回根页后再按两次返回：第二次直接交由系统原生退回桌面
    act(() => {
      expect(android.pressBack()).toBe("handled");
    });
    expect(screen.getByTestId("state").textContent).toBe("root");
    await act(async () => {
      expect(android.pressBack()).toBe("handled");
      await Promise.resolve();
    });
    expect(android.activeCount()).toBe(0);
    expect(android.pressBack()).toBe("exit-to-launcher");

    // 7. 从后台切回前台（visibilitychange）立即恢复拦截
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
    await act(async () => {
      document.dispatchEvent(new Event("visibilitychange"));
      await Promise.resolve();
    });
    expect(android.activeCount()).toBe(1);
  });

  it("Web / PWA 历史哨兵模式：浏览器返回逐层退栈，页面按钮回到根页时自动清理哨兵且不误触发回调", async () => {
    __configureBackNavigationForTests({
      isAndroidNative: () => false,
    });

    const pushSpy = vi.spyOn(window.history, "pushState");
    const backSpy = vi.spyOn(window.history, "back").mockImplementation(() => {
      // 模拟浏览器异步派发 popstate
      queueMicrotask(() => window.dispatchEvent(new PopStateEvent("popstate")));
    });

    try {
      function WebHarness() {
        const [viewOpen, setViewOpen] = useState(false);
        const [modalOpen, setModalOpen] = useState(false);

        useBackNavigationBridge({ onRootBackPrompt: () => {} });
        useBackHandler(viewOpen, () => setViewOpen(false), { priority: BACK_PRIORITY.VIEW });
        useBackHandler(modalOpen, () => setModalOpen(false), { priority: BACK_PRIORITY.MODAL });

        return (
          <div>
            <span data-testid="web-state">{modalOpen ? "modal" : viewOpen ? "view" : "root"}</span>
            <button type="button" onClick={() => setViewOpen(true)}>enter-view</button>
            <button type="button" onClick={() => setModalOpen(true)}>open-modal</button>
            <button type="button" onClick={() => setViewOpen(false)}>ui-back</button>
          </div>
        );
      }

      render(<WebHarness />);
      expect(pushSpy).toHaveBeenCalledTimes(0);

      // 进入会话页 → 压入 1 个哨兵
      fireEvent.click(screen.getByText("enter-view"));
      expect(pushSpy).toHaveBeenCalledTimes(1);

      // 再打开弹窗 → 复用哨兵
      fireEvent.click(screen.getByText("open-modal"));
      expect(screen.getByTestId("web-state").textContent).toBe("modal");
      expect(pushSpy).toHaveBeenCalledTimes(1);

      // 第 1 次 popstate：关闭弹窗并同步补齐哨兵供会话页使用
      act(() => {
        window.dispatchEvent(new PopStateEvent("popstate"));
      });
      expect(screen.getByTestId("web-state").textContent).toBe("view");
      expect(pushSpy).toHaveBeenCalledTimes(2);

      // 第 2 次 popstate：退回根页，不再压入哨兵
      act(() => {
        window.dispatchEvent(new PopStateEvent("popstate"));
      });
      expect(screen.getByTestId("web-state").textContent).toBe("root");
      expect(pushSpy).toHaveBeenCalledTimes(2);
      expect(backSpy).toHaveBeenCalledTimes(0);

      // 再次进入会话页并通过页面按钮返回：自动调用 history.back() 清理哨兵，且被抑制的 popstate 不误伤新状态
      fireEvent.click(screen.getByText("enter-view"));
      expect(pushSpy).toHaveBeenCalledTimes(3);
      fireEvent.click(screen.getByText("ui-back"));
      expect(backSpy).toHaveBeenCalledTimes(1);
      await act(async () => {
        await Promise.resolve();
      });
      expect(screen.getByTestId("web-state").textContent).toBe("root");
    } finally {
      pushSpy.mockRestore();
      backSpy.mockRestore();
    }
  });

  it("完整 App 集成（Android 模拟）：引导页切回、设置页弹窗逐层返回、根页二次返回才退出", async () => {
    const android = createFakeAndroidBridge();
    activeMock = createMockTauriDb();
    (window as unknown as { __TAURI_INTERNALS__: { invoke: typeof activeMock.invoke } }).__TAURI_INTERNALS__ = {
      invoke: activeMock.invoke,
    };
    __configureBackNavigationForTests({
      isAndroidNative: () => true,
      registerNativeBack: android.register,
      exitConfirmMs: 2000,
    });

    render(<App />);
    await waitFor(() => expect(screen.getByText("创建新身份")).toBeTruthy());
    await waitFor(() => expect(android.activeCount()).toBe(1));

    // 引导页切到“导入已有身份”，按 Android 返回应回到“创建新身份”而不是退出
    fireEvent.click(screen.getByRole("button", { name: "导入已有身份" }));
    expect(screen.getByRole("button", { name: "导入已有身份" }).getAttribute("aria-pressed")).toBe("true");
    act(() => {
      expect(android.pressBack()).toBe("handled");
    });
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "创建新身份" }).getAttribute("aria-pressed")).toBe("true"),
    );
    expect(android.activeCount()).toBe(1);

    // 创建身份进入主工作区
    fireEvent.change(screen.getByPlaceholderText("你的名字"), { target: { value: "安安" } });
    fireEvent.change(screen.getByPlaceholderText("设置解锁口令"), { target: { value: "pass123456" } });
    fireEvent.change(screen.getByPlaceholderText("再次输入口令"), { target: { value: "pass123456" } });
    fireEvent.click(screen.getByRole("button", { name: "创建身份" }));
    await waitFor(() => expect(screen.getByLabelText("设置")).toBeTruthy(), { timeout: 15000 });

    // 打开设置页 → 再打开「新建房间」弹窗
    fireEvent.click(screen.getByLabelText("设置"));
    await waitFor(() => expect(screen.getByLabelText("返回会话列表")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: /新建房间/ }));
    await waitFor(() => expect(screen.getByRole("heading", { name: "新建房间" })).toBeTruthy());

    // 第 1 次 Android 返回：只关闭「新建房间」弹窗，仍留在设置页
    act(() => {
      expect(android.pressBack()).toBe("handled");
    });
    await waitFor(() => expect(screen.queryByRole("heading", { name: "新建房间" })).toBeNull());
    expect(screen.getByLabelText("返回会话列表")).toBeTruthy();

    // 第 2 次 Android 返回：从设置页返回会话列表根页
    act(() => {
      expect(android.pressBack()).toBe("handled");
    });
    await waitFor(() => expect(screen.queryByLabelText("返回会话列表")).toBeNull());
    expect(android.activeCount()).toBe(1);

    // 第 3 次 Android 返回（已在根页）：弹出“再按一次返回桌面”并进入退出窗口
    await act(async () => {
      expect(android.pressBack()).toBe("handled");
      await Promise.resolve();
    });
    await waitFor(() => expect(screen.getByText("再按一次返回桌面")).toBeTruthy());
    expect(android.activeCount()).toBe(0);

    // 第 4 次 Android 返回（2 秒内）：原生交还系统退回桌面
    expect(android.pressBack()).toBe("exit-to-launcher");
  });

  it("F-05: Android 初始化错误页（initState === error）按返回键完整渲染「再按一次返回桌面」Toast 并开启 2 秒退出窗口", async () => {
    const android = createFakeAndroidBridge();
    activeMock = createMockTauriDb();
    activeMock.db.failNextIdentityGate = new Error("SQLite storage unavailable");
    (window as unknown as { __TAURI_INTERNALS__: { invoke: typeof activeMock.invoke } }).__TAURI_INTERNALS__ = {
      invoke: activeMock.invoke,
    };
    __configureBackNavigationForTests({
      isAndroidNative: () => true,
      registerNativeBack: android.register,
      exitConfirmMs: 2000,
    });

    render(<App />);
    await waitFor(() => expect(screen.getByText("无法读取本机身份存储")).toBeTruthy());
    await waitFor(() => expect(android.activeCount()).toBe(1));

    // 第 1 次 Android 返回：错误页同样渲染“再按一次返回桌面” Toast 并释放原生监听进入 2 秒退出窗口
    await act(async () => {
      expect(android.pressBack()).toBe("handled");
      await Promise.resolve();
    });
    await waitFor(() => expect(screen.getByText("再按一次返回桌面")).toBeTruthy());
    expect(android.activeCount()).toBe(0);

    // 第 2 次 Android 返回（2 秒窗口内）：原生交还系统退回桌面
    expect(android.pressBack()).toBe("exit-to-launcher");
  });
});
