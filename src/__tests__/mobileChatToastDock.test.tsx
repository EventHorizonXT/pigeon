// @vitest-environment jsdom
import React from "react";
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import ChatView from "../components/ChatView";
import { Modal, ToastQueueProvider, Toasts } from "../components/common";
import { useStore } from "../lib/store";
import type { Contact, Message } from "../lib/types";

vi.mock("../lib/store", () => ({
  StoreProvider: ({ children }: React.PropsWithChildren) => children,
  useStore: vi.fn(),
}));

interface MockMql {
  matches: boolean;
  media: string;
  onchange: ((e: MediaQueryListEvent) => void) | null;
  listeners: Set<(e: MediaQueryListEvent) => void>;
}

function createResponsiveMatchMedia(initialCompact: boolean) {
  let compact = initialCompact;
  const queries = new Map<string, MockMql>();
  const getOrCreate = (query: string): MockMql => {
    let entry = queries.get(query);
    if (!entry) {
      entry = {
        matches: query.includes("767.98px") ? compact : false,
        media: query,
        onchange: null,
        listeners: new Set(),
      };
      queries.set(query, entry);
    }
    return entry;
  };
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    configurable: true,
    value: vi.fn((query: string) => {
      const entry = getOrCreate(query);
      return {
        get matches() {
          return entry.matches;
        },
        media: entry.media,
        get onchange() {
          return entry.onchange;
        },
        set onchange(fn: ((e: MediaQueryListEvent) => void) | null) {
          entry.onchange = fn;
        },
        addEventListener: (_type: string, cb: (e: MediaQueryListEvent) => void) => entry.listeners.add(cb),
        removeEventListener: (_type: string, cb: (e: MediaQueryListEvent) => void) => entry.listeners.delete(cb),
        addListener: (cb: (e: MediaQueryListEvent) => void) => entry.listeners.add(cb),
        removeListener: (cb: (e: MediaQueryListEvent) => void) => entry.listeners.delete(cb),
        dispatchEvent: vi.fn(),
      };
    }),
  });
  return {
    setCompact(next: boolean) {
      compact = next;
      const compactMql = queries.get("(max-width: 767.98px)");
      if (compactMql) {
        compactMql.matches = next;
        const event = { matches: next, media: compactMql.media } as MediaQueryListEvent;
        compactMql.onchange?.(event);
        for (const cb of compactMql.listeners) cb(event);
      }
    },
  };
}

const sampleContact: Contact = {
  id: 1,
  name: "Alice-Desktop",
  fingerprint: "b".repeat(40),
  publicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----",
  verified: false,
  createdAt: 1000,
};

const sampleMessages: Message[] = [
  {
    id: 1,
    msgId: "msg-1",
    contactId: 1,
    groupId: null,
    direction: "in",
    body: "lan-hello-from-desktop",
    blocks: [],
    signatureOk: true,
    status: "sent",
    senderFpr: "b".repeat(40),
    createdAt: 1_700_000_000_000,
  },
  {
    id: 2,
    msgId: "msg-2",
    contactId: 1,
    groupId: null,
    direction: "out",
    body: "lan-reply-from-mobile",
    blocks: [],
    signatureOk: true,
    status: "read",
    senderFpr: "a".repeat(40),
    createdAt: 1_700_000_005_000,
  },
];

function makeStore(overrides: Record<string, unknown> = {}) {
  return {
    unlocked: true,
    relayStatus: "online",
    identity: {
      name: "Bob-Mobile",
      email: "bob@example.org",
      fingerprint: "a".repeat(40),
      publicKey: "PUB",
      privateKey: "",
    },
    pqFpr: "p".repeat(40),
    onlineFprs: ["b".repeat(40)],
    contacts: [sampleContact],
    groups: [],
    roomEndpoints: [],
    roomRuntimes: {},
    partials: [],
    messages: { "1": sampleMessages },
    fileTransfers: {},
    contactSecurity: () => null,
    settings: {},
    toasts: [],
    toast: vi.fn(),
    sendMessage: vi.fn(),
    sendGroupMessage: vi.fn(),
    sendFile: vi.fn(),
    cancelFileTransfer: vi.fn(),
    importOfflineEncryptedFile: vi.fn(),
    receivePaste: vi.fn(),
    clearPartial: vi.fn(),
    endpointForGroup: () => undefined,
    endpointForContact: () => undefined,
    endpointsForContact: () => [],
    reconnectRoomEndpoint: vi.fn(),
    setView: vi.fn(),
    ...overrides,
  };
}

describe("窄屏聊天 Toast 停靠与滚动稳定性", () => {
  const originalResizeObserver = globalThis.ResizeObserver;

  beforeEach(() => {
    vi.clearAllMocks();
    vi.useRealTimers();
    if (typeof HTMLDialogElement !== "undefined") {
      HTMLDialogElement.prototype.showModal = function () {
        this.setAttribute("open", "");
      };
      HTMLDialogElement.prototype.close = function () {
        this.removeAttribute("open");
      };
    }
  });

  afterEach(() => {
    cleanup();
    globalThis.ResizeObserver = originalResizeObserver;
    vi.useRealTimers();
  });

  it("窄屏聊天内将全局 Toast 与折叠胶囊停靠在消息视口之前的文档流槽位，且不重复渲染", () => {
    createResponsiveMatchMedia(true);
    vi.mocked(useStore).mockReturnValue(
      makeStore({
        toasts: [
          { id: 1, kind: "info", text: "提示一" },
          { id: 2, kind: "info", text: "提示二" },
          { id: 3, kind: "info", text: "提示三" },
          { id: 4, kind: "success", text: "已通过邀请密钥束防篡改摘要核验并添加邀请人" },
          { id: 5, kind: "info", text: "收到来自「Alice-Desktop」的消息" },
        ],
      }) as unknown as ReturnType<typeof useStore>,
    );

    const { container } = render(
      <ToastQueueProvider>
        <ChatView contact={sampleContact} input="" setInput={vi.fn()} />
        <Toasts />
      </ToastQueueProvider>,
    );

    const dock = screen.getByTestId("chat-toast-dock");
    const viewport = container.querySelector(".message-viewport") as HTMLElement;
    const allGlobalToasts = container.querySelectorAll('.toasts[data-toast-scope="global"]');
    expect(allGlobalToasts).toHaveLength(1);
    const toastList = allGlobalToasts[0] as HTMLElement;
    expect(dock.contains(toastList)).toBe(true);
    expect(toastList.getAttribute("data-toast-placement")).toBe("chat-dock");
    expect(dock.compareDocumentPosition(viewport) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();

    expect(within(dock).getAllByRole("status")).toHaveLength(2);
    const overflowBtn = within(dock).getByRole("button", { name: "还有 3 条较早提示" });
    expect(overflowBtn.getAttribute("aria-expanded")).toBe("false");
    expect(overflowBtn.getAttribute("aria-controls")).toBe(toastList.id);

    fireEvent.click(overflowBtn);
    expect(within(dock).getAllByRole("status")).toHaveLength(5);
    expect(overflowBtn.getAttribute("aria-expanded")).toBe("true");
    expect(overflowBtn.textContent).toBe("收起较早提示");

    fireEvent.click(overflowBtn);
    expect(within(dock).getAllByRole("status")).toHaveLength(2);
  });

  it("窄屏停靠区全队列先按错误优先、同类保留最新再取两条，并按实际顺序切换折叠文案；桌面保持原顺序", () => {
    const media = createResponsiveMatchMedia(true);
    vi.mocked(useStore).mockReturnValue(
      makeStore({
        toasts: [
          { id: 1, kind: "error", text: "关键错误一" },
          { id: 2, kind: "info", text: "普通提示二" },
          { id: 3, kind: "success", text: "成功提示三" },
        ],
      }) as unknown as ReturnType<typeof useStore>,
    );

    render(
      <ToastQueueProvider>
        <ChatView contact={sampleContact} input="" setInput={vi.fn()} />
        <Toasts />
      </ToastQueueProvider>,
    );

    const dock = screen.getByTestId("chat-toast-dock");
    let items = dock.querySelectorAll(".toast-item");
    expect(items).toHaveLength(2);
    expect(items[0].getAttribute("data-kind")).toBe("error");
    expect(items[0].textContent).toContain("关键错误一");
    expect(within(items[0] as HTMLElement).getByRole("button", { name: "关闭提示" })).toBeTruthy();
    expect(items[1].getAttribute("data-kind")).toBe("success");
    expect(items[1].textContent).toContain("成功提示三");
    // 隐藏的普通提示二（id=2）晚于展示中的错误一（id=1），文案不得误写为“较早”
    const otherBtn = within(dock).getByRole("button", { name: "还有 1 条其他提示" });
    fireEvent.click(otherBtn);
    expect(otherBtn.textContent).toBe("收起其他提示");
    expect(within(dock).getByText("普通提示二")).toBeTruthy();
    fireEvent.click(otherBtn);
    cleanup();

    // 多条错误 + 更新的普通提示：同类保留最新两条错误
    vi.mocked(useStore).mockReturnValue(
      makeStore({
        toasts: [
          { id: 10, kind: "error", text: "旧错误10" },
          { id: 11, kind: "error", text: "错误11" },
          { id: 12, kind: "error", text: "错误12" },
          { id: 13, kind: "info", text: "新普通13" },
        ],
      }) as unknown as ReturnType<typeof useStore>,
    );
    render(
      <ToastQueueProvider>
        <ChatView contact={sampleContact} input="" setInput={vi.fn()} />
        <Toasts />
      </ToastQueueProvider>,
    );
    const dock2 = screen.getByTestId("chat-toast-dock");
    items = dock2.querySelectorAll(".toast-item");
    expect(items[0].textContent).toContain("错误12");
    expect(items[1].textContent).toContain("错误11");
    expect(within(dock2).getByRole("button", { name: /还有 2 条/ })).toBeTruthy();
    cleanup();

    // 若隐藏项严格早于所有展示项，文案保持“较早”
    vi.mocked(useStore).mockReturnValue(
      makeStore({
        toasts: [
          { id: 20, kind: "info", text: "旧普通20" },
          { id: 21, kind: "error", text: "错误21" },
          { id: 22, kind: "error", text: "错误22" },
        ],
      }) as unknown as ReturnType<typeof useStore>,
    );
    render(
      <ToastQueueProvider>
        <ChatView contact={sampleContact} input="" setInput={vi.fn()} />
        <Toasts />
      </ToastQueueProvider>,
    );
    expect(within(screen.getByTestId("chat-toast-dock")).getByRole("button", { name: "还有 1 条较早提示" })).toBeTruthy();
    cleanup();

    // 桌面端保持原有按时间取末两条（不提前旧错误）
    media.setCompact(false);
    vi.mocked(useStore).mockReturnValue(
      makeStore({
        toasts: [
          { id: 30, kind: "error", text: "旧错误30" },
          { id: 31, kind: "info", text: "普通31" },
          { id: 32, kind: "success", text: "成功32" },
        ],
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { container: desktopContainer } = render(
      <ToastQueueProvider>
        <ChatView contact={sampleContact} input="" setInput={vi.fn()} />
        <Toasts />
      </ToastQueueProvider>,
    );
    const fixedScope = desktopContainer.querySelector('.toasts[data-toast-scope="global"]') as HTMLElement;
    expect(fixedScope.getAttribute("data-toast-placement")).toBe("fixed");
    const fixedItems = fixedScope.querySelectorAll(".toast-item");
    expect(fixedItems[0].textContent).toContain("普通31");
    expect(fixedItems[1].textContent).toContain("成功32");
    expect(within(fixedScope).getByRole("button", { name: "还有 1 条较早提示" })).toBeTruthy();
  });

  it("桌面端保持 fixed 浮层；跨 767.98px 断点缩放时无重复、无错误丢失", () => {
    const media = createResponsiveMatchMedia(false);
    vi.mocked(useStore).mockReturnValue(
      makeStore({
        toasts: [
          { id: 10, kind: "error", text: "发送失败：中继暂不可达" },
          { id: 11, kind: "info", text: "正在重试" },
        ],
      }) as unknown as ReturnType<typeof useStore>,
    );

    const { container } = render(
      <ToastQueueProvider>
        <ChatView contact={sampleContact} input="" setInput={vi.fn()} />
        <Toasts />
      </ToastQueueProvider>,
    );

    expect(screen.queryByTestId("chat-toast-dock")).toBeNull();
    let globalToast = container.querySelector('.toasts[data-toast-scope="global"]') as HTMLElement;
    expect(globalToast.getAttribute("data-toast-placement")).toBe("fixed");
    expect(within(globalToast).getByRole("alert").textContent).toContain("发送失败：中继暂不可达");

    act(() => media.setCompact(true));
    const dock = screen.getByTestId("chat-toast-dock");
    expect(container.querySelectorAll('.toasts[data-toast-scope="global"]')).toHaveLength(1);
    globalToast = within(dock).getByRole("alert").closest(".toasts") as HTMLElement;
    expect(globalToast.getAttribute("data-toast-placement")).toBe("chat-dock");

    act(() => media.setCompact(false));
    expect(screen.queryByTestId("chat-toast-dock")).toBeNull();
    globalToast = container.querySelector('.toasts[data-toast-scope="global"]') as HTMLElement;
    expect(globalToast.getAttribute("data-toast-placement")).toBe("fixed");
    expect(within(globalToast).getByRole("alert").textContent).toContain("发送失败：中继暂不可达");
  });

  it("错误 Toast 聚焦暂停自动消失、失焦恢复、手动关闭与弹窗双域同步，且锁屏清零", () => {
    vi.useFakeTimers();
    createResponsiveMatchMedia(true);
    vi.mocked(useStore).mockReturnValue(
      makeStore({
        toasts: [{ id: 21, kind: "error", text: "长错误文案".repeat(12) }],
      }) as unknown as ReturnType<typeof useStore>,
    );

    const { rerender } = render(
      <ToastQueueProvider>
        <ChatView contact={sampleContact} input="" setInput={vi.fn()} />
        <Toasts />
      </ToastQueueProvider>,
    );

    const closeBtn = within(screen.getByRole("alert")).getByRole("button", { name: "关闭提示" });

    // 聚焦到错误关闭按钮后，即使 store.toasts 自身 3.6s 到期清空，仍停留在 retainedErrors 中超过 6s 可见
    fireEvent.focus(closeBtn);
    act(() => {
      vi.advanceTimersByTime(3600);
    });
    vi.mocked(useStore).mockReturnValue(makeStore({ toasts: [] }) as unknown as ReturnType<typeof useStore>);
    rerender(
      <ToastQueueProvider>
        <ChatView contact={sampleContact} input="" setInput={vi.fn()} />
        <Toasts />
      </ToastQueueProvider>,
    );
    act(() => {
      vi.advanceTimersByTime(3400);
    });
    expect(screen.getByRole("alert")).toBeTruthy();

    // 同容器内 focus -> blur 到同节点不提前恢复
    fireEvent.blur(screen.getByRole("alert"), { relatedTarget: screen.getByRole("button", { name: "关闭提示" }) });
    act(() => {
      vi.advanceTimersByTime(3000);
    });
    expect(screen.getByRole("alert")).toBeTruthy();

    // 失焦到容器外后恢复倒计时并在 2.2s 后移除
    fireEvent.blur(screen.getByRole("alert"), { relatedTarget: null });
    act(() => {
      vi.advanceTimersByTime(2300);
    });
    expect(screen.queryByRole("alert")).toBeNull();

    // 重新触发未读错误并打开弹窗：dialog 域同步接收未读错误，关闭时双域同步移除
    vi.mocked(useStore).mockReturnValue(
      makeStore({
        toasts: [{ id: 210, kind: "error", text: "弹窗同步错误" }],
      }) as unknown as ReturnType<typeof useStore>,
    );
    rerender(
      <ToastQueueProvider>
        <ChatView contact={sampleContact} input="" setInput={vi.fn()} />
        <Modal title="联系人详情" onClose={vi.fn()}>
          <p>详情内容</p>
        </Modal>
        <Toasts />
      </ToastQueueProvider>,
    );
    const dialogScope = document.querySelector('.toasts[data-toast-scope="dialog"]') as HTMLElement;
    const globalScope = document.querySelector('.toasts[data-toast-scope="global"]') as HTMLElement;
    expect(globalScope.getAttribute("data-toast-placement")).toBe("chat-dock");
    expect(dialogScope.getAttribute("data-toast-placement")).toBe("fixed");
    expect(within(dialogScope).getByRole("alert")).toBeTruthy();
    fireEvent.click(within(dialogScope).getByRole("button", { name: "关闭提示" }));
    expect(within(dialogScope).queryByRole("alert")).toBeNull();
    expect(within(globalScope).queryByRole("alert")).toBeNull();

    // 新错误在锁屏时立即清空，且独立渲染 ChatView 无 Provider 不崩溃
    vi.mocked(useStore).mockReturnValue(
      makeStore({ toasts: [{ id: 22, kind: "error", text: "锁屏前错误" }] }) as unknown as ReturnType<typeof useStore>,
    );
    rerender(
      <ToastQueueProvider>
        <ChatView contact={sampleContact} input="" setInput={vi.fn()} />
        <Toasts />
      </ToastQueueProvider>,
    );
    expect(screen.getByText("锁屏前错误")).toBeTruthy();
    vi.mocked(useStore).mockReturnValue(
      makeStore({ unlocked: false, toasts: [] }) as unknown as ReturnType<typeof useStore>,
    );
    rerender(
      <ToastQueueProvider>
        <ChatView contact={sampleContact} input="" setInput={vi.fn()} />
        <Toasts />
      </ToastQueueProvider>,
    );
    expect(screen.queryByText("锁屏前错误")).toBeNull();

    cleanup();
    vi.mocked(useStore).mockReturnValue(makeStore() as unknown as ReturnType<typeof useStore>);
    const { container } = render(<ChatView contact={sampleContact} input="" setInput={vi.fn()} />);
    expect(container.querySelector('[data-testid="chat-toast-dock"]')).toBeNull();
  });

  it("ResizeObserver 监听消息滚动容器：跟底时缩高贴底，非跟底时保持阅读位置，隐藏时忽略 0 高度", () => {
    createResponsiveMatchMedia(true);
    let roCallback: ResizeObserverCallback | null = null;
    const observed: Element[] = [];
    class FakeResizeObserver {
      constructor(cb: ResizeObserverCallback) {
        roCallback = cb;
      }
      observe(el: Element) {
        observed.push(el);
      }
      unobserve() {}
      disconnect() {}
    }
    globalThis.ResizeObserver = FakeResizeObserver as unknown as typeof ResizeObserver;

    vi.mocked(useStore).mockReturnValue(makeStore() as unknown as ReturnType<typeof useStore>);
    const { container } = render(
      <ToastQueueProvider>
        <ChatView contact={sampleContact} input="" setInput={vi.fn()} />
        <Toasts />
      </ToastQueueProvider>,
    );

    const scrollEl = container.querySelector(".message-scroll") as HTMLElement;
    const streamEl = container.querySelector(".message-stream") as HTMLElement;
    expect(observed).toContain(scrollEl);
    expect(observed).toContain(streamEl);

    let mockClientHeight = 600;
    const mockScrollHeight = 1200;
    Object.defineProperty(scrollEl, "clientHeight", { configurable: true, get: () => mockClientHeight });
    Object.defineProperty(scrollEl, "scrollHeight", { configurable: true, get: () => mockScrollHeight });

    // 跟底态：Toast 停靠区出现使视口从 600 缩到 460 -> scrollTop 自动贴底至 740
    scrollEl.scrollTop = 600;
    mockClientHeight = 460;
    act(() => {
      roCallback?.([], {} as ResizeObserver);
    });
    expect(scrollEl.scrollTop).toBe(740);

    // 隐藏态 clientHeight=0 时不改写 scrollTop
    mockClientHeight = 0;
    act(() => {
      roCallback?.([], {} as ResizeObserver);
    });
    expect(scrollEl.scrollTop).toBe(740);

    // 非跟底态（上翻阅读首条消息）：视口缩高不跳动 scrollTop
    mockClientHeight = 600;
    scrollEl.scrollTop = 100;
    fireEvent.scroll(scrollEl);
    mockClientHeight = 460;
    act(() => {
      roCallback?.([], {} as ResizeObserver);
    });
    expect(scrollEl.scrollTop).toBe(100);
  });

  it("CSS 规则覆盖窄屏停靠、软键盘、短屏、安全区、长文本换行、44px 热区与弹窗隐藏", async () => {
    const fsMod = (await import(/* @vite-ignore */ `${"node:"}fs`)) as {
      readFileSync: (p: string, enc: string) => string;
    };
    const pathMod = (await import(/* @vite-ignore */ `${"node:"}path`)) as {
      resolve: (...segments: string[]) => string;
    };
    const css = fsMod.readFileSync(pathMod.resolve("src/styles.css"), "utf8");
    expect(css).toContain('body:has(dialog[open]) .toasts[data-toast-scope="global"]');
    expect(css).toContain("body:has(dialog[open]) .chat-toast-dock { display: none; }");
    expect(css).toContain('.toasts[data-toast-placement="chat-dock"]');
    expect(css).toContain("overscroll-behavior: contain;");
    expect(css).toContain("overflow-wrap: anywhere;");
    expect(css).toContain('html[data-keyboard-open="true"] .toasts[data-toast-placement="chat-dock"]');
    expect(css).toContain("env(safe-area-inset-left, 0px)");
    expect(css).toContain("env(safe-area-inset-right, 0px)");
    expect(css).toContain("env(safe-area-inset-top, 0px)");
    expect(css).toContain('.toasts[data-toast-placement="chat-dock"] .toast-close');
    expect(css).not.toContain(".toast-close::after");

    const extrasCss = fsMod.readFileSync(pathMod.resolve("src/components/chatViewExtras.css"), "utf8");
    expect(extrasCss).toContain("overflow-y: auto;");
    expect(extrasCss).toContain("overscroll-behavior: contain;");
    expect(extrasCss).toContain(".chat:has(.chat-toast-dock .toast-item, .chat-toast-dock .toast-overflow-btn) .chat-search-panel");
    expect(extrasCss).toContain("flex: none;");
    expect(css).toContain('.chat:has(.chat-search-panel) .toasts[data-toast-placement="chat-dock"]');
  });
});
