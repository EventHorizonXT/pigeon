// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";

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

import { tauri } from "../lib/db";
import { addedInboundMessages, countUnreadMessages, computeUnreadForConversation } from "../lib/messageOrdering";
import { encodeAttachmentMessage } from "../lib/fileTransfer";
import ChatView from "../components/ChatView";
import { MESSAGE_PAGE_SIZE } from "../components/useChatMessageWindow";
import {
  clearPendingSearchJump,
  consumePendingSearchJump,
  parseLocalDateBounds,
  peekPendingSearchJump,
  searchMessagesInMemory,
  setPendingSearchJump,
} from "../components/chatLocalSearch";
import type { Contact, Group, Message } from "../lib/types";

function localTs(year: number, month: number, day: number, hour = 12, minute = 0): number {
  return new Date(year, month - 1, day, hour, minute, 0, 0).getTime();
}

function makeContact(id: number, name: string, fprChar = String(id)): Contact {
  return {
    id,
    name,
    publicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfake\n-----END PGP PUBLIC KEY BLOCK-----",
    fingerprint: fprChar.repeat(40).slice(0, 40),
    verified: true,
    createdAt: localTs(2026, 1, 1),
  };
}

function makeGroup(id: string, name: string, members: string[]): Group {
  return {
    id,
    name,
    creator: members[0],
    members,
    createdAt: localTs(2026, 1, 2),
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
    senderFpr: id % 2 === 0 ? "1".repeat(40) : "f".repeat(40),
    channel: "relay",
    createdAt: localTs(2026, 12, 10, 10, id % 60),
    ...overrides,
  };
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
      fingerprint: "f".repeat(40),
      curve: "curve25519",
      hasPassphrase: false,
      createdAt: localTs(2026, 1, 1),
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

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(tauri.attachmentInfo).mockResolvedValue({ exists: true, size: 512, sha256: "d".repeat(64), verified: true });
  clearPendingSearchJump();
  localStorage.clear();
  sessionStorage.clear();
});

afterEach(() => {
  cleanup();
  clearPendingSearchJump();
  vi.restoreAllMocks();
});

describe("chatLocalSearch pure helpers", () => {
  it("keeps the newest matches across unsorted conversations without reading older bodies after overflow", () => {
    const alice = makeContact(1, "Alice");
    const bob = makeContact(2, "Bob");
    const run = (one: Message[], two: Message[] = []) => searchMessagesInMemory({
      messages: { "1": one, "2": two },
      contacts: [alice, bob], groups: [], maxResults: 2,
      criteria: { scope: "all", query: "match", dateFrom: "", dateTo: "", currentConvKey: null },
    });
    const msg = (id: number, createdAt = id) => makeMessage(id, { body: "match", createdAt });
    const unreadable = Object.defineProperty(msg(1), "body", { get() { throw new Error("outside top K"); } });
    expect(run([makeMessage(1, { createdAt: 1 }), msg(2), msg(3)]).truncated).toBe(false);
    const result = run([unreadable, msg(2), msg(4), msg(3)], [msg(7, 4), msg(5), msg(6, 4)]);
    expect(result.results.map((r) => r.messageId)).toEqual([5, 7]);
    expect(result.truncated).toBe(true);
  });

  it("caps the search window even for invalid or oversized limits", () => {
    const messages = { "1": Array.from({ length: 210 }, (_, i) => makeMessage(i + 1, { body: "match", createdAt: i })) };
    for (const maxResults of [NaN, Infinity, 201, 500_000]) {
      const outcome = searchMessagesInMemory({
        messages, contacts: [makeContact(1, "Alice")], groups: [], maxResults,
        criteria: { scope: "all", query: "match", dateFrom: "", dateTo: "", currentConvKey: null },
      });
      expect(outcome.truncated).toBe(true);
      expect(outcome.results).toHaveLength(200);
      expect(outcome.results[199].messageId).toBe(11);
    }
  });

  it("counts unread without collecting every id and detects inserts despite reordering and removal", () => {
    const inbound = (id: number) => makeMessage(id, { direction: "in", createdAt: id });
    const previous = [2, 4, 6, 8].map(inbound);
    const wm = { lastReadCreatedAt: 6, lastReadMsgId: 6, backfilledUnreadIds: [4] };
    expect(countUnreadMessages(previous, wm)).toBe(2);
    expect(computeUnreadForConversation(previous, wm).unreadIds).toEqual([4, 8]);
    for (const ids of [[2, 4, 6, 8, 10], [10, 2, 4, 6, 8], [2, 4, 10, 6, 8], [2, 6, 10, 4, 8], [10, 12, 8]]) {
      const next = ids.map(inbound);
      expect(addedInboundMessages(previous, next, (id) => id === 12).map((m) => m.id)).toEqual([10]);
      next.push(makeMessage(15, { direction: "out" }));
      expect(addedInboundMessages(previous, next, (id) => id === 12).map((m) => m.id)).toEqual([10]);
    }
    expect(addedInboundMessages(previous, previous.slice(1))).toEqual([]);
    expect(addedInboundMessages(previous, [...previous].reverse())).toEqual([]);
  });

  it("matches body text, attachment names/captions, skips malformed attachment prefixes, and enforces local date bounds", () => {
    const alice = makeContact(1, "Alice", "a");
    const bob = makeContact(2, "Bob", "b");
    const grp = makeGroup("g_team", "设计组", ["f".repeat(40), alice.fingerprint!]);
    const validAttBody = encodeAttachmentMessage({
      fileId: "a".repeat(32),
      storageId: "a".repeat(32),
      name: "Quarterly-Budget-2026.pdf",
      mime: "application/pdf",
      size: 2048,
      totalChunks: 1,
      sha256: "b".repeat(64),
      caption: "请查收年度预算",
    });

    const messages: Record<string, Message[]> = {
      "1": [
        makeMessage(1, { body: "普通消息 budget 讨论", createdAt: localTs(2026, 12, 1, 9, 0) }),
        makeMessage(2, { body: validAttBody, createdAt: localTs(2026, 12, 5, 14, 30) }),
        makeMessage(3, { body: "__PIGEON_ATTACHMENT_V1__:corrupted-budget", createdAt: localTs(2026, 12, 6, 8, 0) }),
      ],
      "2": [
        makeMessage(10, { contactId: 2, body: "Bob 的预算确认 budget", createdAt: localTs(2026, 12, 8, 16, 0) }),
      ],
      g_team: [
        makeMessage(20, {
          contactId: null,
          groupId: "g_team",
          direction: "in",
          senderFpr: alice.fingerprint,
          body: "群内同步 Budget 进度",
          createdAt: localTs(2026, 12, 12, 11, 0),
        }),
      ],
    };

    // 当前会话仅命中 Alice 的正文与附件（跳过损坏前缀），且按时间倒序排列
    const current = searchMessagesInMemory({
      messages,
      contacts: [alice, bob],
      groups: [grp],
      criteria: { scope: "current", query: "budget", dateFrom: "", dateTo: "", currentConvKey: "chat:1" },
    });
    expect(current.invalidDateRange).toBe(false);
    expect(current.results.map((r) => r.messageId)).toEqual([2, 1]);
    expect(current.results[0].isAttachment).toBe(true);
    expect(current.results[0].snippet).toBe("Quarterly-Budget-2026.pdf");
    expect(current.results[0].snippet).not.toContain("__PIGEON_ATTACHMENT_V1__");

    // 全部会话跨私聊和群聊命中 4 条
    const all = searchMessagesInMemory({
      messages,
      contacts: [alice, bob],
      groups: [grp],
      criteria: { scope: "all", query: "budget", dateFrom: "", dateTo: "", currentConvKey: "chat:1" },
    });
    expect(all.results.map((r) => `${r.convKey}:${r.messageId}`)).toEqual([
      "group:g_team:20",
      "chat:2:10",
      "chat:1:2",
      "chat:1:1",
    ]);

    // 仅日期范围筛选（无关键词）
    const byDate = searchMessagesInMemory({
      messages,
      contacts: [alice, bob],
      groups: [grp],
      criteria: { scope: "all", query: "", dateFrom: "2026-12-05", dateTo: "2026-12-08", currentConvKey: "chat:1" },
    });
    expect(byDate.results.map((r) => r.messageId)).toEqual([10, 2]);

    // 起止日期倒置提示错误
    expect(parseLocalDateBounds("2026-12-20", "2026-12-10").invalid).toBe(true);
    const badRange = searchMessagesInMemory({
      messages,
      contacts: [alice, bob],
      groups: [grp],
      criteria: { scope: "all", query: "budget", dateFrom: "2026-12-20", dateTo: "2026-12-10", currentConvKey: "chat:1" },
    });
    expect(badRange.invalidDateRange).toBe(true);
    expect(badRange.results).toEqual([]);
  });

  it("fences pending cross-conversation jump by identity fingerprint and TTL", () => {
    setPendingSearchJump({ identityFpr: "AA:BB", convKey: "group:g1", msgId: 42 });
    expect(peekPendingSearchJump("group:g1", "cccc")).toBeNull();
    // 上一次跨身份读取应立即清空
    expect(peekPendingSearchJump("group:g1", "aabb")).toBeNull();

    setPendingSearchJump({ identityFpr: "aabb", convKey: "group:g1", msgId: 42 });
    expect(peekPendingSearchJump("group:g1", "aabb")).toBe(42);
    expect(consumePendingSearchJump("group:g1", "aabb")).toBe(42);
    expect(consumePendingSearchJump("group:g1", "aabb")).toBeNull();
  });
});

describe("ChatView local search UI and cross-conversation jump", () => {
  it("searches current conversation out-of-window message, highlights match, jumps within bounded window, and never persists plaintext index", async () => {
    const alice = makeContact(1, "Alice", "a");
    const list = Array.from({ length: 240 }, (_, i) => {
      const id = i + 1;
      return makeMessage(id, {
        body: id === 25 ? "秘密项目关键词 nebula 资料" : `常规消息 ${id}`,
        createdAt: localTs(2026, 12, 1, 9, 0) + id * 60_000,
      });
    });

    mockUseStore.mockReturnValue(makeStore({ contacts: [alice], messages: { "1": list } }));
    const { container } = render(<ChatView contact={alice} input="" setInput={vi.fn()} />);

    // 初始仅挂载最新 80 条，第 25 条不在 DOM 中
    expect(getRenderedMessageIds(container)).toHaveLength(MESSAGE_PAGE_SIZE);
    expect(container.querySelector('[data-msg-id="25"]')).toBeNull();

    // 支持 ⌘F 打开本机搜索
    fireEvent.keyDown(window, { key: "f", metaKey: true });
    const input = await screen.findByTestId("chat-search-input");
    fireEvent.change(input, { target: { value: "nebula" } });

    expect(screen.getByTestId("chat-search-count").textContent).toContain("共 1 条匹配");
    const result = within(screen.getByRole("group", { name: "搜索结果" })).getByRole("button", { name: /nebula/ });
    fireEvent.click(result);
    expect(result.getAttribute("aria-current")).toBe("true");

    // 跳转后以第 25 条为中心挂载有界 80 条窗口，并高亮命中消息
    const mounted = getRenderedMessageIds(container);
    expect(mounted).toHaveLength(MESSAGE_PAGE_SIZE);
    expect(mounted).toContain(25);
    expect(container.querySelector('[data-search-highlight="true"] [data-msg-id="25"]')).toBeTruthy();
    expect(screen.getByTestId("jump-to-latest-pill")).toBeTruthy();

    // 不得在 localStorage / sessionStorage 中留下任何明文索引或搜索词
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("jumps across DM and group conversations on remount directly into target bounded window, and clears on lock or identity switch", async () => {
    const alice = makeContact(1, "Alice", "a");
    const grp = makeGroup("g_ops", "运维群", ["f".repeat(40), alice.fingerprint!]);
    const aliceMsgs = [makeMessage(1, { body: "Alice chat msg", createdAt: localTs(2026, 12, 10, 8, 0) })];
    const attBody = encodeAttachmentMessage({
      fileId: "c".repeat(32),
      storageId: "c".repeat(32),
      name: "Runbook-Alpha.txt",
      mime: "text/plain",
      size: 512,
      totalChunks: 1,
      sha256: "d".repeat(64),
    });
    const groupMsgs = Array.from({ length: 220 }, (_, idx) => {
      const id = 500 + idx;
      return makeMessage(id, {
        contactId: null,
        groupId: "g_ops",
        direction: "in",
        senderFpr: alice.fingerprint,
        body: id === 535 ? attBody : `群消息 ${id}`,
        createdAt: localTs(2026, 12, 10, 9, 0) + idx * 60_000,
      });
    });

    const setView = vi.fn();
    mockUseStore.mockReturnValue(
      makeStore({
        contacts: [alice],
        groups: [grp],
        messages: { "1": aliceMsgs, g_ops: groupMsgs },
        setView,
      }),
    );

    const { unmount } = render(<ChatView key="c:1" contact={alice} input="" setInput={vi.fn()} />);

    fireEvent.click(screen.getByTestId("chat-search-toggle"));
    const scopes = within(screen.getByRole("group", { name: "搜索范围" }));
    expect(scopes.queryByRole("tab")).toBeNull();
    expect(scopes.getByRole("button", { name: "当前会话", pressed: true })).toBeTruthy();
    fireEvent.click(scopes.getByRole("button", { name: "全部会话", pressed: false }));
    expect(scopes.getByRole("button", { name: "全部会话", pressed: true })).toBeTruthy();
    expect(scopes.getByRole("button", { name: "当前会话", pressed: false })).toBeTruthy();
    fireEvent.change(screen.getByTestId("chat-search-input"), { target: { value: "runbook-alpha" } });

    const groupResult = await screen.findByTestId("chat-search-result-group:g_ops-535");
    expect(groupResult.textContent).toContain("运维群");
    expect(groupResult.textContent).toContain("群聊");
    expect(groupResult.textContent).toContain("附件");
    expect(groupResult.textContent).toContain("Runbook-Alpha.txt");

    // 点击跨会话群聊附件结果：触发 setView 并写入零明文内存跳转槽
    fireEvent.click(groupResult);
    expect(setView).toHaveBeenCalledWith({ type: "group", groupId: "g_ops" });
    expect(peekPendingSearchJump("group:g_ops", "f".repeat(40))).toBe(535);

    // 模拟 App.tsx 通过不同 React key 卸载私聊并挂载目标群聊
    unmount();
    const mountedGroup = render(<ChatView key="g:g_ops" group={grp} input="" setInput={vi.fn()} />);
    const grpIds = getRenderedMessageIds(mountedGroup.container);
    expect(grpIds).toHaveLength(MESSAGE_PAGE_SIZE);
    expect(grpIds).toContain(535);
    expect(mountedGroup.container.querySelector('[data-search-highlight="true"] [data-msg-id="535"]')).toBeTruthy();
    expect(consumePendingSearchJump("group:g_ops", "f".repeat(40))).toBeNull();
    expect(screen.getByTestId("load-newer-messages")).toBeTruthy();

    // 重新打开搜索输入关键词，再模拟锁屏 -> 立即关闭面板、清空输入与高亮
    fireEvent.click(screen.getByTestId("chat-search-toggle"));
    fireEvent.change(screen.getByTestId("chat-search-input"), { target: { value: "runbook" } });
    expect(screen.getByTestId("chat-search-panel")).toBeTruthy();

    mockUseStore.mockReturnValue(
      makeStore({
        unlocked: false,
        contacts: [alice],
        groups: [grp],
        messages: { "1": aliceMsgs, g_ops: groupMsgs },
        setView,
      }),
    );
    mountedGroup.rerender(<ChatView key="g:g_ops" group={grp} input="" setInput={vi.fn()} />);
    expect(screen.queryByTestId("chat-search-panel")).toBeNull();
    expect(mountedGroup.container.querySelector('[data-search-highlight="true"]')).toBeNull();

    // 解锁后重新打开搜索：搜索词已被清空
    mockUseStore.mockReturnValue(
      makeStore({
        unlocked: true,
        contacts: [alice],
        groups: [grp],
        messages: { "1": aliceMsgs, g_ops: groupMsgs },
        setView,
      }),
    );
    mountedGroup.rerender(<ChatView key="g:g_ops" group={grp} input="" setInput={vi.fn()} />);
    fireEvent.click(screen.getByTestId("chat-search-toggle"));
    expect((screen.getByTestId("chat-search-input") as HTMLInputElement).value).toBe("");

    // 切换身份指纹 -> 立即关闭搜索并清空搜索词
    fireEvent.change(screen.getByTestId("chat-search-input"), { target: { value: "secret" } });
    mockUseStore.mockReturnValue(
      makeStore({
        unlocked: true,
        identity: {
          name: "Other",
          email: "other@example.com",
          publicKey: "pub2",
          privateKey: "priv2",
          fingerprint: "e".repeat(40),
          curve: "curve25519",
          hasPassphrase: false,
          createdAt: localTs(2026, 2, 1),
        },
        contacts: [alice],
        groups: [grp],
        messages: { "1": aliceMsgs, g_ops: groupMsgs },
        setView,
      }),
    );
    mountedGroup.rerender(<ChatView key="g:g_ops" group={grp} input="" setInput={vi.fn()} />);
    expect(screen.queryByTestId("chat-search-panel")).toBeNull();
    fireEvent.click(screen.getByTestId("chat-search-toggle"));
    expect((screen.getByTestId("chat-search-input") as HTMLInputElement).value).toBe("");
    await waitFor(() => expect(screen.queryByTestId("chat-search-results")).toBeNull());
  });

  it("supports date range filter, prev/next stepping, invalid range error, and Escape close", async () => {
    const alice = makeContact(1, "Alice", "a");
    const grp = makeGroup("g_ops", "运维群", ["f".repeat(40), alice.fingerprint!]);
    const aliceMsgs = [
      makeMessage(1, { body: "目标 alpha 第一条", createdAt: localTs(2026, 12, 1, 10, 0) }),
      makeMessage(2, { body: "目标 alpha 第二条", createdAt: localTs(2026, 12, 5, 10, 0) }),
      makeMessage(3, { body: "目标 alpha 第三条", createdAt: localTs(2026, 12, 10, 10, 0) }),
    ];
    mockUseStore.mockReturnValue(
      makeStore({ contacts: [alice], groups: [grp], messages: { "1": aliceMsgs, g_ops: [] } }),
    );
    const { container } = render(<ChatView contact={alice} input="" setInput={vi.fn()} />);

    fireEvent.click(screen.getByTestId("chat-search-toggle"));
    fireEvent.change(screen.getByTestId("chat-search-input"), { target: { value: "alpha" } });
    fireEvent.change(screen.getByTestId("chat-search-date-from"), { target: { value: "2026-12-04" } });
    fireEvent.change(screen.getByTestId("chat-search-date-to"), { target: { value: "2026-12-10" } });
    expect(screen.getByTestId("chat-search-count").textContent).toContain("共 2 条匹配");

    // 下一条依次选中 3 -> 2；上一条回到 3
    fireEvent.click(screen.getByTestId("chat-search-next"));
    expect(container.querySelector('[data-search-highlight="true"] [data-msg-id="3"]')).toBeTruthy();
    fireEvent.click(screen.getByTestId("chat-search-next"));
    expect(container.querySelector('[data-search-highlight="true"] [data-msg-id="2"]')).toBeTruthy();
    fireEvent.click(screen.getByTestId("chat-search-prev"));
    expect(container.querySelector('[data-search-highlight="true"] [data-msg-id="3"]')).toBeTruthy();

    // 倒置日期提示错误
    fireEvent.change(screen.getByTestId("chat-search-date-from"), { target: { value: "2026-12-15" } });
    expect(screen.getByTestId("chat-search-error").textContent).toContain("开始日期不能晚于结束日期");

    // Escape 关闭搜索面板
    fireEvent.keyDown(screen.getByTestId("chat-search-panel"), { key: "Escape" });
    expect(screen.queryByTestId("chat-search-panel")).toBeNull();
    expect(document.activeElement).toBe(screen.getByTestId("chat-search-toggle"));
    fireEvent.click(screen.getByTestId("chat-search-toggle"));
    fireEvent.click(screen.getByRole("button", { name: "清空搜索词" }));
    const input = screen.getByRole("searchbox");
    expect(document.activeElement).toBe(input);
    fireEvent.keyDown(input, { key: "Escape", isComposing: true });
    expect(screen.getByTestId("chat-search-panel")).toBeTruthy();
    fireEvent.keyDown(input, { key: ".", metaKey: true });
    expect(screen.queryByTestId("chat-search-panel")).toBeNull();
    expect(document.activeElement).toBe(screen.getByTestId("chat-search-toggle"));
  });
});
