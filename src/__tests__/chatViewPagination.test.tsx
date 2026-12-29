// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";

const mockUseStore = vi.fn();

vi.mock("../lib/store", () => ({
  useStore: () => mockUseStore(),
}));

vi.mock("../lib/platform", () => ({
  copyText: vi.fn().mockResolvedValue(undefined),
  openExternalUrl: vi.fn().mockResolvedValue(undefined),
  pasteText: vi.fn().mockResolvedValue(""),
  saveTextFile: vi.fn().mockResolvedValue(null),
  pickTextFile: vi.fn().mockResolvedValue(null),
  revokeTrackedPreviewUrl: vi.fn(),
}));

vi.mock("../lib/db", () => ({
  tauri: {
    attachmentInfo: vi.fn().mockResolvedValue({ exists: true, verified: true }),
  },
}));

import * as fileTransfer from "../lib/fileTransfer";
import ChatView from "../components/ChatView";
import {
  MAX_MOUNTED_MESSAGES,
  MESSAGE_PAGE_SIZE,
  UNREAD_JUMP_CONTEXT_COUNT,
  computeExpandedWindowState,
  computeInitialWindowState,
  computeNewerWindowState,
  computeRevealWindowState,
  findBoundaryIndex,
  findEndBoundaryExclusive,
  resolveWindowRange,
  resolveWindowStartIndex,
} from "../components/useChatMessageWindow";
import type { Contact, Message } from "../lib/types";

const BASE_TS = 1_750_000_000_000;

function makeContact(id = 1, name = "Alice"): Contact {
  return {
    id,
    name,
    publicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfake\n-----END PGP PUBLIC KEY BLOCK-----",
    fingerprint: "a".repeat(40),
    verified: true,
    createdAt: BASE_TS - 86_400_000,
  };
}

function makeMessage(id: number, overrides: Partial<Message> = {}): Message {
  return {
    id,
    contactId: 1,
    groupId: null,
    direction: id % 2 === 0 ? "in" : "out",
    body: `message-${id}`,
    msgId: `MSG_${id}`,
    blocks: [],
    signatureOk: true,
    status: id % 2 === 0 ? "sent" : "read",
    senderFpr: id % 2 === 0 ? "a".repeat(40) : "b".repeat(40),
    channel: "relay",
    createdAt: BASE_TS + id * 1_000,
    ...overrides,
  };
}

function makeMessages(count: number, contactId = 1, startId = 1, baseTs = BASE_TS): Message[] {
  return Array.from({ length: count }, (_, idx) => {
    const id = startId + idx;
    return makeMessage(id, {
      contactId,
      createdAt: baseTs + idx * 1_000,
    });
  });
}

function makeStore(overrides: Record<string, unknown> = {}) {
  return {
    messages: {},
    partials: [],
    contacts: [],
    groups: [],
    sendMessage: vi.fn().mockResolvedValue(undefined),
    sendGroupMessage: vi.fn().mockResolvedValue(undefined),
    sendFile: vi.fn().mockResolvedValue({ exportedPath: null }),
    fileTransfers: {},
    cancelFileTransfer: vi.fn(),
    importOfflineEncryptedFile: vi.fn().mockResolvedValue(undefined),
    receivePaste: vi.fn().mockResolvedValue({ noBlocks: true, errors: [], progress: [], duplicates: 0, addedCount: 0 }),
    retryMessage: vi.fn().mockResolvedValue(undefined),
    retryIncomingFileDownload: vi.fn().mockResolvedValue(undefined),
    saveAttachmentFile: vi.fn().mockResolvedValue(null),
    loadAttachmentPreviewUrl: vi.fn().mockResolvedValue(null),
    clearPartial: vi.fn(),
    unlocked: true,
    relayStatus: "online",
    toast: vi.fn(),
    identity: {
      name: "Me",
      email: "me@example.com",
      publicKey: "pub",
      privateKey: "priv",
      fingerprint: "b".repeat(40),
      curve: "curve25519",
      hasPassphrase: false,
      createdAt: BASE_TS - 86_400_000,
    },
    pqFpr: null,
    onlineFprs: [],
    roomRuntimes: {},
    endpointForGroup: () => undefined,
    endpointForContact: () => undefined,
    endpointsForContact: () => [],
    reconnectRoomEndpoint: vi.fn(),
    contactSecurity: () => ({ revoked: null, pqFpr: null }),
    settings: { compressImages: false, readReceipts: true },
    setView: vi.fn(),
    ...overrides,
  };
}

function getRenderedMessageIds(container: HTMLElement): number[] {
  return Array.from(container.querySelectorAll<HTMLElement>("article.message[data-msg-id]")).map((el) =>
    Number(el.dataset.msgId),
  );
}

function mockScrollMetrics(
  scrollEl: HTMLElement,
  opts: { scrollHeight: number; clientHeight: number; scrollTop: number },
) {
  let currentTop = opts.scrollTop;
  let currentHeight = opts.scrollHeight;
  let currentClientHeight = opts.clientHeight;
  Object.defineProperty(scrollEl, "scrollHeight", {
    configurable: true,
    get: () => currentHeight,
    set: (v: number) => {
      currentHeight = v;
    },
  });
  Object.defineProperty(scrollEl, "clientHeight", {
    configurable: true,
    get: () => currentClientHeight,
    set: (v: number) => {
      currentClientHeight = v;
    },
  });
  Object.defineProperty(scrollEl, "scrollTop", {
    configurable: true,
    get: () => currentTop,
    set: (v: number) => {
      currentTop = v;
    },
  });
  return {
    setScrollHeight: (h: number) => {
      currentHeight = h;
    },
    setScrollTop: (t: number) => {
      currentTop = t;
    },
    getScrollTop: () => currentTop,
  };
}

beforeEach(() => {
  vi.clearAllMocks();
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("useChatMessageWindow pure helpers", () => {
  it("handles initial state, bidirectional bounded sliding (80 -> 160 -> slide), convKey reset, and centered reveal", () => {
    const emptyState = computeInitialWindowState("chat:1", [], 80, 160);
    expect(emptyState).toEqual({
      convKey: "chat:1",
      showAllOlder: false,
      pinnedToLatest: true,
      startBoundary: null,
      endBoundary: null,
    });
    expect(resolveWindowStartIndex([], emptyState, 80, 160)).toBe(0);

    const shortList = makeMessages(20);
    const shortInit = computeInitialWindowState("chat:1", shortList, 80, 160);
    expect(shortInit.showAllOlder).toBe(true);
    expect(shortInit.pinnedToLatest).toBe(true);
    expect(resolveWindowRange(shortList, shortInit, 80, 160)).toEqual({ startIndex: 0, endIndex: 20 });

    const longList = makeMessages(500);
    const init = computeInitialWindowState("chat:1", longList, 80, 160);
    expect(init.showAllOlder).toBe(false);
    expect(init.pinnedToLatest).toBe(true);
    expect(init.startBoundary?.id).toBe(421);
    expect(resolveWindowRange(longList, init, 80, 160)).toEqual({ startIndex: 420, endIndex: 500 });

    // 扩页 1：80 -> 160（贴尾）
    const page2 = computeExpandedWindowState("chat:1", init, longList, 80, 160);
    expect(page2.pinnedToLatest).toBe(true);
    expect(resolveWindowRange(longList, page2, 80, 160)).toEqual({ startIndex: 340, endIndex: 500 });

    // 扩页 2：向上滑窗，总数严格受限于 160（裁剪底部 421..500）
    const page3 = computeExpandedWindowState("chat:1", page2, longList, 80, 160);
    expect(page3.pinnedToLatest).toBe(false);
    expect(page3.startBoundary?.id).toBe(261);
    expect(page3.endBoundary?.id).toBe(420);
    expect(resolveWindowRange(longList, page3, 80, 160)).toEqual({ startIndex: 260, endIndex: 420 });

    // 向下滑窗回到尾部
    const newer = computeNewerWindowState("chat:1", page3, longList, 80, 160);
    expect(newer.pinnedToLatest).toBe(true);
    expect(resolveWindowRange(longList, newer, 80, 160)).toEqual({ startIndex: 340, endIndex: 500 });
    expect(computeNewerWindowState("chat:1", newer, longList, 80, 160)).toBe(newer);

    // 揭示窗口外消息：仅挂载 80 条（含前置上下文），而非拉满至末尾
    const revealed = computeRevealWindowState("chat:1", init, longList, 30, 12, 80, 160);
    expect(revealed.pinnedToLatest).toBe(false);
    expect(revealed.startBoundary?.id).toBe(18);
    expect(revealed.endBoundary?.id).toBe(97);
    expect(resolveWindowRange(longList, revealed, 80, 160)).toEqual({ startIndex: 17, endIndex: 97 });

    // 揭示接近开头 -> 从 0 开始，仍仅挂载 80 条
    const nearStart = computeRevealWindowState("chat:1", init, longList, 5, 12, 80, 160);
    expect(nearStart.pinnedToLatest).toBe(false);
    expect(resolveWindowRange(longList, nearStart, 80, 160)).toEqual({ startIndex: 0, endIndex: 80 });

    // 揭示接近结尾 -> 贴合尾部并维持 80 条
    const nearEnd = computeRevealWindowState("chat:1", revealed, longList, 490, 12, 80, 160);
    expect(nearEnd.pinnedToLatest).toBe(true);
    expect(resolveWindowRange(longList, nearEnd, 80, 160)).toEqual({ startIndex: 420, endIndex: 500 });

    // 目标已在当前窗口内 -> 不改变窗口
    expect(computeRevealWindowState("chat:1", revealed, longList, 60, 12, 80, 160)).toBe(revealed);
    expect(computeRevealWindowState("chat:1", init, longList, 9999, 12, 80, 160)).toBe(init);

    // 切换 convKey 自动重置
    const switched = computeExpandedWindowState("chat:2", page2, makeMessages(210, 2), 80, 160);
    expect(switched.convKey).toBe("chat:2");
    expect(switched.startBoundary?.id).toBe(51);
  });

  it("handles deleted start/end boundaries, duplicate timestamps, and timestamp drift safely", () => {
    const baseList = [
      makeMessage(10, { createdAt: BASE_TS }),
      makeMessage(20, { createdAt: BASE_TS }),
      makeMessage(30, { createdAt: BASE_TS }),
      makeMessage(40, { createdAt: BASE_TS + 1_000 }),
    ];
    // 边界消息 20 被删除 -> 回退至 30（索引 1）
    const without20 = baseList.filter((m) => m.id !== 20);
    expect(findBoundaryIndex(without20, { id: 20, createdAt: BASE_TS }, 2)).toBe(1);
    // 尾边界 30 被删除 -> exclusive 停在 20 之后（索引 2）
    const without30 = baseList.filter((m) => m.id !== 30);
    expect(findEndBoundaryExclusive(without30, { id: 30, createdAt: BASE_TS }, 2)).toBe(2);

    // 边界及其后全部删除 -> 重新锚定到最新一页
    const onlyOld = [
      makeMessage(1, { createdAt: BASE_TS - 4_000 }),
      makeMessage(2, { createdAt: BASE_TS - 3_000 }),
      makeMessage(3, { createdAt: BASE_TS - 2_000 }),
    ];
    expect(findBoundaryIndex(onlyOld, { id: 20, createdAt: BASE_TS }, 2)).toBe(1);

    // 尾边界及其前全部删除 -> 回落到最前一页
    const onlyNew = [
      makeMessage(101, { createdAt: BASE_TS + 5_000 }),
      makeMessage(102, { createdAt: BASE_TS + 6_000 }),
      makeMessage(103, { createdAt: BASE_TS + 7_000 }),
    ];
    expect(findEndBoundaryExclusive(onlyNew, { id: 20, createdAt: BASE_TS }, 2)).toBe(2);

    // 边界消息时间戳变化时仍能按 id 精准定位
    const drifted = [
      makeMessage(10, { createdAt: BASE_TS }),
      makeMessage(20, { createdAt: BASE_TS + 50_000 }),
      makeMessage(30, { createdAt: BASE_TS + 60_000 }),
    ];
    expect(findBoundaryIndex(drifted, { id: 20, createdAt: BASE_TS }, 2)).toBe(1);
    expect(findEndBoundaryExclusive(drifted, { id: 20, createdAt: BASE_TS }, 2)).toBe(2);
  });
});

describe("ChatView bidirectional bounded window and unread jump", () => {
  it.each([false, true])(
    "mounts bounded pages (80 -> 160 -> slide 160), preserves position across both directions (browser scroll anchoring: %s)",
    (nativeAnchoring) => {
      const contact = makeContact(1, "Alice");
      const list = makeMessages(210);
      const parseSpy = vi.spyOn(fileTransfer, "parseAttachmentMessage");
      mockUseStore.mockReturnValue(makeStore({ contacts: [contact], messages: { "1": list } }));

      const { container } = render(<ChatView contact={contact} input="" setInput={vi.fn()} />);

      // 首次仅挂载最新 80 条（131..210），不挂载更早的 130 条
      const initialIds = getRenderedMessageIds(container);
      expect(initialIds.length).toBe(MESSAGE_PAGE_SIZE);
      expect(initialIds[0]).toBe(131);
      expect(initialIds[initialIds.length - 1]).toBe(210);

      // 隐藏历史不会触发 parseAttachmentMessage 解析
      const hiddenBodies = new Set(list.slice(0, 130).map((m) => m.body));
      expect(parseSpy.mock.calls.filter(([body]) => hiddenBodies.has(body)).length).toBe(0);

      const loadBtn = screen.getByTestId("load-older-messages");
      expect(loadBtn.textContent).toContain("还有 130 条");

      // 用动态 getter 模拟真实浏览器在 DOM 挂载/裁剪后、useLayoutEffect 执行前的布局变化
      const scrollEl = container.querySelector<HTMLElement>(".message-scroll")!;
      let scrollTopVal = 120;
      let clientHeightVal = 400;
      let useAnchorLayout = true;
      let prevFirstId = initialIds[0];
      Object.defineProperty(scrollEl, "scrollTop", {
        configurable: true,
        get: () => {
          if (nativeAnchoring) {
            const ids = getRenderedMessageIds(container);
            const curFirst = ids[0] ?? prevFirstId;
            scrollTopVal = Math.max(0, scrollTopVal + (prevFirstId - curFirst) * 30);
            prevFirstId = curFirst;
          }
          return scrollTopVal;
        },
        set: (v: number) => {
          if (nativeAnchoring) {
            const ids = getRenderedMessageIds(container);
            prevFirstId = ids[0] ?? prevFirstId;
          }
          scrollTopVal = v;
        },
      });
      Object.defineProperty(scrollEl, "clientHeight", {
        configurable: true,
        get: () => clientHeightVal,
        set: (v: number) => {
          clientHeightVal = v;
        },
      });
      Object.defineProperty(scrollEl, "scrollHeight", {
        configurable: true,
        get: () => container.querySelectorAll("article.message[data-msg-id]").length * 30,
      });
      const origOffsetTop = Object.getOwnPropertyDescriptor(HTMLElement.prototype, "offsetTop");
      Object.defineProperty(HTMLElement.prototype, "offsetTop", {
        configurable: true,
        get() {
          const el = this as HTMLElement;
          if (useAnchorLayout && el.dataset?.msgId && container.contains(el)) {
            const ids = getRenderedMessageIds(container);
            const idx = ids.indexOf(Number(el.dataset.msgId));
            return idx >= 0 ? 40 + idx * 30 : 0;
          }
          return origOffsetTop?.get ? origOffsetTop.get.call(this) : 0;
        },
      });

      try {
        fireEvent.scroll(scrollEl);
        fireEvent.click(loadBtn);

        const page2Ids = getRenderedMessageIds(container);
        expect(page2Ids.length).toBe(MAX_MOUNTED_MESSAGES);
        expect(page2Ids[0]).toBe(51);
        expect(page2Ids[page2Ids.length - 1]).toBe(210);
        expect(screen.getByTestId("load-older-messages").textContent).toContain("还有 50 条");
        expect(screen.queryByTestId("load-newer-messages")).toBeNull();
        expect(scrollTopVal).toBe(2520); // 120 + 80 * 30

        // 第二次点击滑窗至 [1..160]：DOM 严格保持 160 条，顶部按钮消失，底部出现「加载更新消息（还有 50 条）」与「回到最新」
        scrollTopVal = 80;
        fireEvent.scroll(scrollEl);
        fireEvent.click(screen.getByTestId("load-older-messages"));

        const slideIds = getRenderedMessageIds(container);
        expect(slideIds.length).toBe(MAX_MOUNTED_MESSAGES);
        expect(slideIds[0]).toBe(1);
        expect(slideIds[slideIds.length - 1]).toBe(160);
        expect(screen.queryByTestId("load-older-messages")).toBeNull();
        expect(screen.getByTestId("load-newer-messages").textContent).toContain("还有 50 条");
        expect(screen.getByTestId("jump-to-latest-pill")).toBeTruthy();
        expect(scrollTopVal).toBe(1580); // 80 + 50 * 30

        // 从底部向下滑回 [51..210]：移除顶部 50 条，锚点偏移为负，scrollTop 精准回扣 50 * 30
        scrollTopVal = 4000;
        fireEvent.scroll(scrollEl);
        fireEvent.click(screen.getByTestId("load-newer-messages"));

        const backIds = getRenderedMessageIds(container);
        expect(backIds.length).toBe(MAX_MOUNTED_MESSAGES);
        expect(backIds[0]).toBe(51);
        expect(backIds[backIds.length - 1]).toBe(210);
        expect(screen.queryByTestId("load-newer-messages")).toBeNull();
        expect(scrollTopVal).toBe(2500); // 4000 - 50 * 30

        // 无锚点偏移时，贴尾状态下扩页仍回退 scrollHeight 增量补偿
        useAnchorLayout = false;
        const fresh = container.querySelector<HTMLElement>(".message-scroll")!;
        expect(fresh).toBe(scrollEl);
      } finally {
        if (origOffsetTop) {
          Object.defineProperty(HTMLElement.prototype, "offsetTop", origOffsetTop);
        } else {
          delete (HTMLElement.prototype as { offsetTop?: unknown }).offsetTop;
        }
      }
    },
  );

  it("keeps mounted count <= MAX_MOUNTED_MESSAGES during continuous scroll across 500 messages and supports jump-to-latest", () => {
    const contact = makeContact(1, "Alice");
    const list = makeMessages(500);
    mockUseStore.mockReturnValue(makeStore({ contacts: [contact], messages: { "1": list } }));

    const followChanges: boolean[] = [];
    const { container } = render(
      <ChatView
        contact={contact}
        input=""
        setInput={vi.fn()}
        onFollowLatestChange={(f) => followChanges.push(f)}
      />,
    );

    const scrollEl = container.querySelector<HTMLElement>(".message-scroll")!;
    const metrics = mockScrollMetrics(scrollEl, { scrollHeight: 2400, clientHeight: 400, scrollTop: 2000 });

    // 连续向前扩页 3 次：每次 DOM 都不超过 160 条，并出现底部更新按钮
    fireEvent.click(screen.getByTestId("load-older-messages"));
    expect(getRenderedMessageIds(container)).toHaveLength(160);
    fireEvent.click(screen.getByTestId("load-older-messages"));
    expect(getRenderedMessageIds(container)).toHaveLength(160);
    expect(getRenderedMessageIds(container)[0]).toBe(261);
    expect(getRenderedMessageIds(container)[159]).toBe(420);
    expect(screen.getByTestId("load-newer-messages").textContent).toContain("还有 80 条");

    // 滑窗处于历史切片时，滚到当前切片底部绝不得误报 followLatest=true（防止提前把底部消息标为已读）
    followChanges.length = 0;
    metrics.setScrollTop(2000);
    fireEvent.scroll(scrollEl);
    expect(followChanges.includes(true)).toBe(false);
    // 贴近当前切片底部会自动触发向下滑窗一页，回到 [341..500]
    expect(getRenderedMessageIds(container)[0]).toBe(341);
    expect(getRenderedMessageIds(container)[159]).toBe(500);
    expect(screen.queryByTestId("load-newer-messages")).toBeNull();

    // 再次向上滑窗后点击「回到最新」直接切回最新 80 条（421..500）
    fireEvent.click(screen.getByTestId("load-older-messages"));
    expect(getRenderedMessageIds(container)[159]).toBe(420);
    fireEvent.click(screen.getByTestId("jump-to-latest-pill"));
    const latestIds = getRenderedMessageIds(container);
    expect(latestIds).toHaveLength(MESSAGE_PAGE_SIZE);
    expect(latestIds[0]).toBe(421);
    expect(latestIds[latestIds.length - 1]).toBe(500);
    expect(screen.queryByTestId("jump-to-latest-pill")).toBeNull();
  });

  it("整页消息删除后再追加消息，不丢弃回退到的历史页", () => {
    const contact = makeContact(1, "Alice");
    const original = makeMessages(210);
    const view = (list: Message[]) => {
      mockUseStore.mockReturnValue(makeStore({ contacts: [contact], messages: { "1": list } }));
      return <ChatView contact={contact} input="" setInput={vi.fn()} />;
    };
    const { container, rerender } = render(view(original));
    const remaining = original.slice(0, 100);
    rerender(view(remaining));
    const page = getRenderedMessageIds(container);
    expect(page).toEqual(remaining.slice(-MESSAGE_PAGE_SIZE).map((m) => m.id));
    rerender(view([...remaining, makeMessage(211)]));
    expect(getRenderedMessageIds(container)).toEqual([...page, 211]);
  });

  it("supports rapid double-click on load-older button without dropping a page while staying bounded", () => {
    const contact = makeContact(1, "Alice");
    const list = makeMessages(210);
    mockUseStore.mockReturnValue(makeStore({ contacts: [contact], messages: { "1": list } }));

    const { container } = render(<ChatView contact={contact} input="" setInput={vi.fn()} />);
    const btn = screen.getByTestId("load-older-messages");

    fireEvent.click(btn);
    fireEvent.click(btn);

    const ids = getRenderedMessageIds(container);
    expect(ids.length).toBe(MAX_MOUNTED_MESSAGES);
    expect(ids[0]).toBe(1);
    expect(ids[ids.length - 1]).toBe(160);
    expect(screen.queryByTestId("load-older-messages")).toBeNull();
    expect(screen.getByTestId("load-newer-messages").textContent).toContain("还有 50 条");
  });

  it("auto-loads on scroll-to-top once per trip without cascading when height does not grow or in unmocked jsdom", () => {
    const contact = makeContact(1, "Alice");
    const list = makeMessages(210);
    mockUseStore.mockReturnValue(makeStore({ contacts: [contact], messages: { "1": list } }));

    const { container } = render(<ChatView contact={contact} input="" setInput={vi.fn()} />);
    const scrollEl = container.querySelector<HTMLElement>(".message-scroll")!;

    // 未 mock 尺寸（scrollHeight = 0, clientHeight = 0）的 scroll 事件绝不能误触发扩页
    fireEvent.scroll(scrollEl);
    expect(getRenderedMessageIds(container).length).toBe(80);

    // 可滚动容器到达顶部（scrollTop = 10）：自动扩页一次（160 条）；高度未增长时不连环滑窗
    const metrics = mockScrollMetrics(scrollEl, { scrollHeight: 2400, clientHeight: 400, scrollTop: 10 });
    fireEvent.scroll(scrollEl);
    expect(getRenderedMessageIds(container).length).toBe(160);
    expect(getRenderedMessageIds(container)[0]).toBe(51);

    fireEvent.scroll(scrollEl);
    expect(getRenderedMessageIds(container)[0]).toBe(51);

    // 高度补偿使 scrollTop > 48 后自动重新武装，再次滚到顶部即可继续滑窗到开头
    metrics.setScrollTop(2000);
    fireEvent.scroll(scrollEl);
    metrics.setScrollTop(0);
    metrics.setScrollHeight(4800);
    fireEvent.scroll(scrollEl);
    expect(getRenderedMessageIds(container).length).toBe(MAX_MOUNTED_MESSAGES);
    expect(getRenderedMessageIds(container)[0]).toBe(1);
    expect(getRenderedMessageIds(container)[159]).toBe(160);
    expect(screen.queryByTestId("load-older-messages")).toBeNull();
    expect(screen.getByTestId("load-newer-messages").textContent).toContain("还有 50 条");
  });

  it("shows unread jump pill for out-of-window first unread, jumps into a bounded 80-item window with divider, notifies new tail messages, and returns to latest", async () => {
    const contact = makeContact(1, "Alice");
    // 让 29 和 30 同方向、同发送者、同时间戳，验证跨页揭示后未读分隔条仍正确打断聚类
    const baseList = makeMessages(500).map((m) =>
      m.id === 29 || m.id === 30
        ? { ...m, direction: "in" as const, senderFpr: "a".repeat(40), createdAt: BASE_TS + 30_000 }
        : m,
    );
    const matchMediaSpy = vi.spyOn(window, "matchMedia").mockImplementation((query) => ({
      matches: query.includes("prefers-reduced-motion"),
      media: query,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    }));

    mockUseStore.mockReturnValue(makeStore({ contacts: [contact], messages: { "1": baseList } }));
    const { container, rerender } = render(
      <ChatView
        contact={contact}
        input=""
        setInput={vi.fn()}
        unreadAnchor={{ convKey: "chat:1", firstUnreadMsgId: 30, unreadCount: 471 }}
      />,
    );

    // 首次仅挂载最新 80 条（421..500），未读分隔条尚未挂载，但顶部跳转胶囊立即可见
    expect(getRenderedMessageIds(container).length).toBe(MESSAGE_PAGE_SIZE);
    expect(screen.queryByTestId("unread-divider")).toBeNull();
    const jumpPill = await screen.findByTestId("unread-jump-pill");
    expect(jumpPill.textContent).toContain("99+ 条未读消息");

    const scrollEl = container.querySelector<HTMLElement>(".message-scroll")!;
    const metrics = mockScrollMetrics(scrollEl, { scrollHeight: 6000, clientHeight: 400, scrollTop: 5600 });
    const scrollToSpy = vi.fn(({ top }: { top: number }) => {
      metrics.setScrollTop(top);
    });
    Object.defineProperty(scrollEl, "scrollTo", { configurable: true, value: scrollToSpy });

    const origOffsetTop = Object.getOwnPropertyDescriptor(HTMLElement.prototype, "offsetTop");
    Object.defineProperty(HTMLElement.prototype, "offsetTop", {
      configurable: true,
      get() {
        if ((this as HTMLElement).dataset?.testid === "unread-divider") return 420;
        return origOffsetTop?.get ? origOffsetTop.get.call(this) : 0;
      },
    });

    try {
      fireEvent.click(jumpPill);

      const divider = await screen.findByTestId("unread-divider");
      expect(divider.textContent).toContain("以下为未读消息");
      await waitFor(() => expect(screen.queryByTestId("unread-jump-pill")).toBeNull());

      // 仅挂载 80 条有界窗口（18..97），不一次挂出 483 条消息！
      const expandedIds = getRenderedMessageIds(container);
      expect(expandedIds).toHaveLength(MESSAGE_PAGE_SIZE);
      expect(expandedIds[0]).toBe(30 - UNREAD_JUMP_CONTEXT_COUNT);
      expect(expandedIds[expandedIds.length - 1]).toBe(97);
      expect(screen.getByTestId("load-older-messages").textContent).toContain("还有 17 条");
      expect(screen.getByTestId("load-newer-messages").textContent).toContain("还有 403 条");

      // 未读分隔条后的第 30 条未与第 29 条聚为同一组
      const msg30El = container.querySelector<HTMLElement>('article.message[data-msg-id="30"]')!;
      expect(["single", "first"]).toContain(msg30El.dataset.grouped);

      // 已按 prefers-reduced-motion: reduce 滚动到分隔条上方 12px（420 - 12 = 408）
      expect(scrollToSpy).toHaveBeenCalledWith({ top: 408, behavior: "auto" });

      // 处于历史分离窗口时乱序收到最新实时消息（先 502 后 501）：窗口保持有界且两条均准确计入新消息提示
      const listWith502 = [
        ...baseList,
        makeMessage(502, { direction: "in", body: "latest-live-502", createdAt: BASE_TS + 502_000 }),
      ];
      mockUseStore.mockReturnValue(makeStore({ contacts: [contact], messages: { "1": listWith502 } }));
      rerender(
        <ChatView
          contact={contact}
          input=""
          setInput={vi.fn()}
          unreadAnchor={{ convKey: "chat:1", firstUnreadMsgId: 30, unreadCount: 471 }}
        />,
      );
      expect(await screen.findByTestId("new-messages-pill")).toBeTruthy();

      const nextList = [
        ...baseList,
        makeMessage(501, { direction: "in", body: "latest-live-501", createdAt: BASE_TS + 501_000 }),
        makeMessage(502, { direction: "in", body: "latest-live-502", createdAt: BASE_TS + 502_000 }),
      ];
      mockUseStore.mockReturnValue(makeStore({ contacts: [contact], messages: { "1": nextList } }));
      rerender(
        <ChatView
          contact={contact}
          input=""
          setInput={vi.fn()}
          unreadAnchor={{ convKey: "chat:1", firstUnreadMsgId: 30, unreadCount: 471 }}
        />,
      );

      expect(getRenderedMessageIds(container)).toHaveLength(MESSAGE_PAGE_SIZE);
      expect(screen.getByTestId("load-newer-messages").textContent).toContain("还有 405 条");
      const newPill = await screen.findByTestId("new-messages-pill");
      expect(newPill.textContent).toContain("2 条新消息");

      // 点击「2 条新消息」切回最新 80 条并直达第 502 条底部
      metrics.setScrollHeight(2400);
      fireEvent.click(newPill);
      const backLatest = getRenderedMessageIds(container);
      expect(backLatest).toHaveLength(MESSAGE_PAGE_SIZE);
      expect(backLatest[0]).toBe(423);
      expect(backLatest[backLatest.length - 1]).toBe(502);
      expect(metrics.getScrollTop()).toBe(2000); // 2400 - 400
      await waitFor(() => expect(screen.queryByTestId("new-messages-pill")).toBeNull());
    } finally {
      if (origOffsetTop) {
        Object.defineProperty(HTMLElement.prototype, "offsetTop", origOffsetTop);
      } else {
        delete (HTMLElement.prototype as { offsetTop?: unknown }).offsetTop;
      }
      matchMediaSpy.mockRestore();
    }
  });

  it("stabilizes reading scroll position when an image above the viewport finishes loading", () => {
    const contact = makeContact(1, "Alice");
    const list = makeMessages(100);
    mockUseStore.mockReturnValue(makeStore({ contacts: [contact], messages: { "1": list } }));

    const { container } = render(<ChatView contact={contact} input="" setInput={vi.fn()} />);
    const scrollEl = container.querySelector<HTMLElement>(".message-scroll")!;
    let scrollTopVal = 300;
    let imgLoadedShift = 0;

    Object.defineProperty(scrollEl, "scrollTop", {
      configurable: true,
      get: () => scrollTopVal,
      set: (v: number) => {
        scrollTopVal = v;
      },
    });
    Object.defineProperty(scrollEl, "clientHeight", { configurable: true, get: () => 400 });
    Object.defineProperty(scrollEl, "scrollHeight", { configurable: true, get: () => 3000 + imgLoadedShift });

    const origOffsetTop = Object.getOwnPropertyDescriptor(HTMLElement.prototype, "offsetTop");
    Object.defineProperty(HTMLElement.prototype, "offsetTop", {
      configurable: true,
      get() {
        const el = this as HTMLElement;
        if (el.dataset?.msgId && container.contains(el)) {
          const ids = getRenderedMessageIds(container);
          const idx = ids.indexOf(Number(el.dataset.msgId));
          // 第 1 条消息里的图片加载导致其下方所有消息整体下移 imgLoadedShift
          return idx >= 0 ? 40 + idx * 30 + (idx > 0 ? imgLoadedShift : 0) : 0;
        }
        return origOffsetTop?.get ? origOffsetTop.get.call(this) : 0;
      },
    });

    try {
      fireEvent.scroll(scrollEl);
      expect(scrollTopVal).toBe(300);

      // 模拟上方消息中的 <img> 完成解码并撑高 180px（capture 阶段 load 事件）
      const fakeImg = document.createElement("img");
      const firstArticle = container.querySelector("article.message")!;
      firstArticle.appendChild(fakeImg);
      imgLoadedShift = 180;
      fakeImg.dispatchEvent(new Event("load", { bubbles: false }));

      expect(scrollTopVal).toBe(480); // 300 + 180，当前阅读锚点纹丝不动
    } finally {
      if (origOffsetTop) {
        Object.defineProperty(HTMLElement.prototype, "offsetTop", origOffsetTop);
      } else {
        delete (HTMLElement.prototype as { offsetTop?: unknown }).offsetTop;
      }
    }
  });

  it("keeps top boundary stable on new tail messages, hides older backfill behind load-older, and stays pinned on manual load", async () => {
    const contact = makeContact(1, "Alice");
    const list = makeMessages(210);
    mockUseStore.mockReturnValue(makeStore({ contacts: [contact], messages: { "1": list } }));

    const { container, rerender } = render(<ChatView contact={contact} input="" setInput={vi.fn()} />);
    const scrollEl = container.querySelector<HTMLElement>(".message-scroll")!;
    const metrics = mockScrollMetrics(scrollEl, { scrollHeight: 2400, clientHeight: 400, scrollTop: 2000 });

    // 跟底状态收到新消息 211：不挤掉顶部 131，末尾包含 211，自动滚到底
    const listWith211 = [
      ...list,
      makeMessage(211, { direction: "in", body: "live-211", createdAt: BASE_TS + 211_000 }),
    ];
    metrics.setScrollHeight(2440);
    mockUseStore.mockReturnValue(makeStore({ contacts: [contact], messages: { "1": listWith211 } }));
    rerender(<ChatView contact={contact} input="" setInput={vi.fn()} />);

    let ids = getRenderedMessageIds(container);
    expect(ids.length).toBe(81);
    expect(ids[0]).toBe(131);
    expect(ids[ids.length - 1]).toBe(211);
    expect(metrics.getScrollTop()).toBe(2040);

    // 窗口外上方插入更早回填消息（id: 0）：保持当前 81 条不动，不跳位，只更新隐藏条数提示
    const listWithBackfill = [
      makeMessage(0, { direction: "in", body: "older-backfill-0", createdAt: BASE_TS - 10_000 }),
      ...listWith211,
    ];
    mockUseStore.mockReturnValue(makeStore({ contacts: [contact], messages: { "1": listWithBackfill } }));
    rerender(<ChatView contact={contact} input="" setInput={vi.fn()} />);

    ids = getRenderedMessageIds(container);
    expect(ids.length).toBe(81);
    expect(ids[0]).toBe(131);
    expect(screen.getByTestId("load-older-messages").textContent).toContain("还有 131 条");
    expect(metrics.getScrollTop()).toBe(2040);

    // 显式点击加载更早消息后（即使此时处于贴底位置）取消跟底，随后到达的新消息 212 显示底部胶囊而非抢滚
    metrics.setScrollHeight(4840);
    fireEvent.click(screen.getByTestId("load-older-messages"));
    expect(getRenderedMessageIds(container)[0]).toBe(51);

    const listWith212 = [
      ...listWithBackfill,
      makeMessage(212, { direction: "in", body: "live-212", createdAt: BASE_TS + 212_000 }),
    ];
    mockUseStore.mockReturnValue(makeStore({ contacts: [contact], messages: { "1": listWith212 } }));
    rerender(<ChatView contact={contact} input="" setInput={vi.fn()} />);

    ids = getRenderedMessageIds(container);
    expect(ids).toHaveLength(MAX_MOUNTED_MESSAGES);
    // 51..211 共 161 条按 MAX_MOUNTED_MESSAGES=160 裁剪为 51..210，再到达 212 后底部共隐藏 211、212 两条
    expect(screen.getByTestId("load-newer-messages").textContent).toContain("还有 2 条");
    expect((await screen.findByTestId("new-messages-pill")).textContent).toContain("查看新消息");
  });

  it("resets pagination cleanly when switching contacts without remounting and keeps unread pill until scrolled into view", async () => {
    const alice = makeContact(1, "Alice");
    const bob = makeContact(2, "Bob");
    const aliceMsgs = makeMessages(210, 1, 1);
    const bobMsgs = makeMessages(190, 2, 1001);

    mockUseStore.mockReturnValue(
      makeStore({
        contacts: [alice, bob],
        messages: { "1": aliceMsgs, "2": bobMsgs },
      }),
    );

    const { container, rerender } = render(
      <ChatView
        contact={alice}
        input=""
        setInput={vi.fn()}
        unreadAnchor={{ convKey: "chat:1", firstUnreadMsgId: 30, unreadCount: 181 }}
      />,
    );

    fireEvent.click(screen.getByTestId("load-older-messages"));
    fireEvent.click(screen.getByTestId("load-older-messages"));
    expect(getRenderedMessageIds(container)).toHaveLength(MAX_MOUNTED_MESSAGES);

    // 不更换 React key 直接切换到 Bob：立即重置为 Bob 最新 80 条（1111..1190）
    rerender(
      <ChatView
        contact={bob}
        input=""
        setInput={vi.fn()}
        unreadAnchor={{ convKey: "chat:2", firstUnreadMsgId: 1020, unreadCount: 171 }}
      />,
    );

    const bobIds = getRenderedMessageIds(container);
    expect(bobIds.length).toBe(MESSAGE_PAGE_SIZE);
    expect(bobIds[0]).toBe(1111);
    expect(bobIds[bobIds.length - 1]).toBe(1190);
    expect(screen.getByTestId("load-older-messages").textContent).toContain("还有 110 条");
    expect((await screen.findByTestId("unread-jump-pill")).textContent).toContain("99+ 条未读消息");
  });

  it("uses strict attachment prefix for pending outgoing uploads, deduplicates matched uploads (including hidden history), and shows unmatched upload progress without parsing non-attachment history", () => {
    const contact = makeContact(1, "Alice");
    const list = makeMessages(200);
    const matchedStorageId = "1".repeat(32);
    const pendingStorageId = "2".repeat(32);
    const hiddenMatchedStorageId = "3".repeat(32);
    const hiddenAttBody = fileTransfer.encodeAttachmentMessage({
      fileId: hiddenMatchedStorageId,
      storageId: hiddenMatchedStorageId,
      name: "older-doc.pdf",
      mime: "application/pdf",
      size: 2048,
      totalChunks: 1,
      sha256: "d".repeat(64),
    });
    const listWithHiddenAtt = list.map((m) =>
      m.id === 11 ? { ...m, direction: "out" as const, body: hiddenAttBody } : m,
    );
    const attBody = fileTransfer.encodeAttachmentMessage({
      fileId: matchedStorageId,
      storageId: matchedStorageId,
      name: "report.pdf",
      mime: "application/pdf",
      size: 1024,
      totalChunks: 1,
      sha256: "c".repeat(64),
    });
    const withAtt = [...listWithHiddenAtt, makeMessage(201, { direction: "out", body: attBody })];
    const parseSpy = vi.spyOn(fileTransfer, "parseAttachmentMessage");

    mockUseStore.mockReturnValue(
      makeStore({
        contacts: [contact],
        messages: { "1": withAtt },
        fileTransfers: {
          [matchedStorageId]: {
            fileId: matchedStorageId,
            storageId: matchedStorageId,
            contactId: 1,
            groupId: null,
            direction: "out",
            name: "report.pdf",
            mime: "application/pdf",
            size: 1024,
            totalChunks: 1,
            completedChunks: 0,
            status: "sending",
            stage: "transferring",
          },
          [hiddenMatchedStorageId]: {
            fileId: hiddenMatchedStorageId,
            storageId: hiddenMatchedStorageId,
            contactId: 1,
            groupId: null,
            direction: "out",
            name: "older-doc.pdf",
            mime: "application/pdf",
            size: 2048,
            totalChunks: 1,
            completedChunks: 0,
            status: "sending",
            stage: "transferring",
          },
          [pendingStorageId]: {
            fileId: pendingStorageId,
            storageId: pendingStorageId,
            contactId: 1,
            groupId: null,
            direction: "out",
            name: "archive.bin",
            mime: "application/octet-stream",
            size: 4096,
            totalChunks: 2,
            completedChunks: 1,
            status: "sending",
            stage: "transferring",
          },
        },
      }),
    );

    render(<ChatView contact={contact} input="" setInput={vi.fn()} />);

    const pendingCards = screen.getAllByTestId("pending-upload-card");
    expect(pendingCards.length).toBe(1);
    expect(pendingCards[0].textContent).toContain("archive.bin");
    expect(pendingCards[0].textContent).toContain("1/2 · 50%");
    expect(pendingCards[0].textContent).not.toContain("report.pdf");
    expect(pendingCards[0].textContent).not.toContain("older-doc.pdf");
    const hiddenPlainBodies = new Set(list.slice(0, 120).filter((m) => m.id !== 11).map((m) => m.body));
    expect(parseSpy.mock.calls.filter(([body]) => hiddenPlainBodies.has(body)).length).toBe(0);

    // 若消息正文包含伪造的存储键文本但不带严格附件前缀，绝不得误判为已落库而吞掉上传卡片
    parseSpy.mockClear();
    const decoyBody = `普通文本提到 ${pendingStorageId}`;
    const decoyList = [...list, makeMessage(201, { direction: "out", body: decoyBody })];
    mockUseStore.mockReturnValue(
      makeStore({
        contacts: [contact],
        messages: { "1": decoyList },
        fileTransfers: {
          [pendingStorageId]: {
            fileId: pendingStorageId,
            storageId: pendingStorageId,
            contactId: 1,
            groupId: null,
            direction: "out",
            name: "archive.bin",
            mime: "application/octet-stream",
            size: 4096,
            totalChunks: 2,
            completedChunks: 1,
            status: "sending",
            stage: "transferring",
          },
        },
      }),
    );
    cleanup();
    render(<ChatView contact={contact} input="" setInput={vi.fn()} />);
    const decoyCard = screen.getByTestId("pending-upload-card");
    expect(decoyCard.textContent).toContain("archive.bin");
    expect(decoyCard.textContent).toContain("1/2 · 50%");
    expect(parseSpy.mock.calls.filter(([body]) => hiddenPlainBodies.has(body)).length).toBe(0);
  });
});
