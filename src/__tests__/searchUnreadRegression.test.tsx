// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";

const mockUseStore = vi.fn();

vi.mock("../lib/store", () => ({
  useStore: () => mockUseStore(),
  StoreProvider: ({ children }: { children: React.ReactNode }) => <>{children}</>,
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

import { AppInner } from "../App";
import { FirstEntryPaths } from "../components/ConnectionGuide";
import {
  clearPendingSearchJump,
  peekPendingSearchJump,
  setPendingSearchJump,
} from "../components/chatLocalSearch";
import { MESSAGE_PAGE_SIZE } from "../components/useChatMessageWindow";
import {
  clearMigrationHandoff,
  getMigrationHandoff,
  setMigrationHandoff,
} from "../lib/migrationChecklist";
import { mergeBackfilledUnreadWatermark, upsertSortedMessage, type ReadWatermarkMap } from "../lib/messageOrdering";
import type { Contact, Message } from "../lib/types";

const BASE_TS = 1_750_000_000_000;
const MY_FPR = "f".repeat(40);

function makeContact(id: number, name: string, fprChar: string): Contact {
  return {
    id,
    name,
    publicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfake\n-----END PGP PUBLIC KEY BLOCK-----",
    fingerprint: fprChar.repeat(40),
    verified: true,
    createdAt: BASE_TS - 86_400_000,
  };
}

function makeMessage(id: number, contactId: number, overrides: Partial<Message> = {}): Message {
  return {
    id,
    contactId,
    groupId: null,
    direction: id % 2 === 0 ? "in" : "out",
    body: `msg-${contactId}-${id}`,
    msgId: `M_${contactId}_${id}`,
    blocks: [],
    signatureOk: true,
    status: "sent",
    senderFpr: id % 2 === 0 ? "b".repeat(40) : MY_FPR,
    channel: "relay",
    createdAt: BASE_TS + id * 1_000,
    ...overrides,
  };
}

function createHarness(initialWatermarks: ReadWatermarkMap) {
  const alice = makeContact(1, "Alice", "a");
  const bob = makeContact(2, "Bob", "b");
  const aliceMsgs = [
    makeMessage(1001, 1, { body: "alice hello", direction: "in", senderFpr: alice.fingerprint }),
    makeMessage(1002, 1, { body: "alice reply", direction: "out", senderFpr: MY_FPR }),
  ];
  const bobMsgs = Array.from({ length: 300 }, (_, idx) => {
    const id = idx + 1;
    return makeMessage(id, 2, {
      direction: "in",
      senderFpr: bob.fingerprint,
      body: id === 1 ? "origin-needle 历史首条" : `bob-message-${id}`,
    });
  });

  const watermarks: ReadWatermarkMap = { ...initialWatermarks };
  let currentView: unknown = { type: "chat", contactId: 1 };
  let unlocked = true;
  let identityFpr = MY_FPR;
  let currentBobMsgs = bobMsgs;

  const historySyncedIds = new Set<number>();

  const markConversationRead = vi.fn((convKey: string, wm: ReadWatermarkMap[string]) => {
    const prev = watermarks[convKey];
    if (
      !prev ||
      wm.lastReadCreatedAt > prev.lastReadCreatedAt ||
      (wm.lastReadCreatedAt === prev.lastReadCreatedAt && wm.lastReadMsgId > prev.lastReadMsgId) ||
      Boolean(prev.backfilledUnreadIds?.length)
    ) {
      const nextTs = prev ? Math.max(prev.lastReadCreatedAt, wm.lastReadCreatedAt) : wm.lastReadCreatedAt;
      const nextId =
        !prev || wm.lastReadCreatedAt > prev.lastReadCreatedAt
          ? wm.lastReadMsgId
          : wm.lastReadCreatedAt === prev.lastReadCreatedAt
            ? Math.max(prev.lastReadMsgId, wm.lastReadMsgId)
            : prev.lastReadMsgId;
      watermarks[convKey] = { lastReadCreatedAt: nextTs, lastReadMsgId: nextId };
    }
  });

  const recordBackfilledUnread = vi.fn((convKey: string, msgIds: number[]) => {
    watermarks[convKey] = mergeBackfilledUnreadWatermark(watermarks[convKey], msgIds);
  });

  const setView = vi.fn((next: unknown) => {
    currentView = next;
  });

  const buildStore = () => ({
    ready: true,
    initState: "ready",
    initError: null,
    retryInit: vi.fn(),
    pendingWipeUnbound: false,
    dismissStalePendingWipe: vi.fn(),
    hasIdentity: true,
    unlocked,
    demoMode: false,
    view: currentView,
    setView,
    toast: vi.fn(),
    lock: vi.fn(),
    updates: null,
    identity: {
      name: "Me",
      email: "me@example.com",
      publicKey: "pub",
      privateKey: "priv",
      fingerprint: identityFpr,
      curve: "curve25519",
      hasPassphrase: false,
      createdAt: BASE_TS - 86_400_000,
    },
    contacts: [alice, bob],
    groups: [],
    messages: { "1": aliceMsgs, "2": currentBobMsgs },
    partials: [],
    roomEndpoints: [],
    roomRuntimes: {},
    onlineFprs: [],
    incomingHistorySync: null,
    outgoingHistorySync: null,
    endpointForContact: () => undefined,
    endpointsForContact: () => [],
    endpointForGroup: () => undefined,
    reconnectRoomEndpoint: vi.fn(),
    contactSecurity: () => ({ revoked: null, pqFpr: null }),
    settings: { compressImages: false, readReceipts: true },
    relayStatus: "online",
    relayUrl: "wss://relay.example.test",
    relaySecret: "",
    relayServerName: "TestRelay",
    relayError: null,
    sendMessage: vi.fn(),
    sendGroupMessage: vi.fn(),
    sendFile: vi.fn(),
    fileTransfers: {},
    cancelFileTransfer: vi.fn(),
    importOfflineEncryptedFile: vi.fn(),
    receivePaste: vi.fn(),
    retryMessage: vi.fn(),
    retryIncomingFileDownload: vi.fn(),
    saveAttachmentFile: vi.fn(),
    loadAttachmentPreviewUrl: vi.fn(),
    clearPartial: vi.fn(),
    readWatermarks: { ...watermarks },
    readWatermarksReady: true,
    markConversationRead,
    recordBackfilledUnread,
    isHistorySyncedMessageId: (id: number) => historySyncedIds.has(id),
  });

  return {
    bobMsgs,
    watermarks,
    markConversationRead,
    recordBackfilledUnread,
    markHistorySynced: (id: number) => {
      historySyncedIds.add(id);
    },
    setView,
    buildStore,
    setCurrentView: (v: unknown) => {
      currentView = v;
    },
    setUnlocked: (u: boolean) => {
      unlocked = u;
    },
    setIdentityFpr: (f: string) => {
      identityFpr = f;
    },
    appendBobMessage: (m: Message) => {
      currentBobMsgs = [...currentBobMsgs, m];
    },
    insertBobMessageSorted: (m: Message) => {
      currentBobMsgs = upsertSortedMessage(currentBobMsgs, m);
    },
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  clearPendingSearchJump();
  clearMigrationHandoff();
});

afterEach(() => {
  cleanup();
  clearPendingSearchJump();
  clearMigrationHandoff();
  vi.restoreAllMocks();
});

describe("跨会话搜索跳转未读水位回归（AppInner + ChatView）", () => {
  it("从 A 搜索跳到 B 第 1 条（B 有 300 条）：跳过强制跟底与整段标读，收到尾部新消息锁屏重开仍未读，实际滚到尾部后才推进水位", async () => {
    const bob300Ts = BASE_TS + 300 * 1_000;
    const h = createHarness({
      "chat:1": { lastReadCreatedAt: BASE_TS + 1002 * 1_000, lastReadMsgId: 1002 },
      // B 此前已读到 280（281..300 共 20 条未读）
      "chat:2": { lastReadCreatedAt: BASE_TS + 280 * 1_000, lastReadMsgId: 280 },
    });

    mockUseStore.mockImplementation(() => h.buildStore());
    const { container, rerender } = render(<AppInner />);

    // 在 A 中打开本机搜索并切至「全部会话」搜索 Bob 第 1 条
    fireEvent.click(screen.getByTestId("chat-search-toggle"));
    fireEvent.click(screen.getByRole("button", { name: "全部会话", pressed: false }));
    fireEvent.change(screen.getByTestId("chat-search-input"), { target: { value: "origin-needle" } });
    fireEvent.click(await screen.findByTestId("chat-search-result-chat:2-1"));

    expect(h.setView).toHaveBeenCalledWith({ type: "chat", contactId: 2 });
    rerender(<AppInner />);

    // Bob 直接挂载包含第 1 条的有界 80 条窗口，且未把 281..300 整段标为已读
    const mountedIds = Array.from(container.querySelectorAll<HTMLElement>("article.message[data-msg-id]")).map((el) =>
      Number(el.dataset.msgId),
    );
    expect(mountedIds).toHaveLength(MESSAGE_PAGE_SIZE);
    expect(mountedIds[0]).toBe(1);
    expect(mountedIds[mountedIds.length - 1]).toBe(80);
    expect(container.querySelector('[data-search-highlight="true"] [data-msg-id="1"]')).toBeTruthy();
    expect(h.watermarks["chat:2"].lastReadMsgId).toBe(280);
    expect(h.markConversationRead).not.toHaveBeenCalledWith(
      "chat:2",
      expect.objectContaining({ lastReadMsgId: 300 }),
    );

    // 停留在 B 第 1 条期间收到尾部新消息 301：不得被标为已读，且显示「查看新消息」
    h.appendBobMessage(
      makeMessage(301, 2, {
        direction: "in",
        senderFpr: "b".repeat(40),
        body: "tail-live-301",
        createdAt: bob300Ts + 5_000,
      }),
    );
    rerender(<AppInner />);

    expect(h.watermarks["chat:2"].lastReadMsgId).toBe(280);
    expect((await screen.findByTestId("new-messages-pill")).textContent).toContain("查看新消息");

    // 锁屏重开后（回到视图 null），B 的 21 条未读（281..301）完整保留
    h.setUnlocked(false);
    h.setCurrentView(null);
    rerender(<AppInner />);

    h.setUnlocked(true);
    rerender(<AppInner />);
    const sidebar = within(screen.getByLabelText("会话列表"));
    expect(sidebar.getByLabelText("21 条未读消息")).toBeTruthy();

    // 再次从 A 搜到 B 第 1 条并点击「查看新消息」实际回到尾部 -> 此时才推进水位至 301
    h.setCurrentView({ type: "chat", contactId: 1 });
    rerender(<AppInner />);
    fireEvent.click(screen.getByTestId("chat-search-toggle"));
    fireEvent.click(screen.getByRole("button", { name: "全部会话", pressed: false }));
    fireEvent.change(screen.getByTestId("chat-search-input"), { target: { value: "origin-needle" } });
    fireEvent.click(await screen.findByTestId("chat-search-result-chat:2-1"));
    rerender(<AppInner />);
    expect(h.watermarks["chat:2"].lastReadMsgId).toBe(280);

    fireEvent.click(screen.getByTestId("jump-to-latest-pill"));
    await waitFor(() => expect(h.watermarks["chat:2"].lastReadMsgId).toBe(301));
  });

  it("Astra P2：搜索跳到 B 第 1 条（窗口 1-80，水位 280）期间收到 createdAt 介于 250-251 的入站消息 301，持久计入未读、排除历史同步、回尾部后清除", async () => {
    const h = createHarness({
      "chat:1": { lastReadCreatedAt: BASE_TS + 1002 * 1_000, lastReadMsgId: 1002 },
      "chat:2": { lastReadCreatedAt: BASE_TS + 280 * 1_000, lastReadMsgId: 280 },
    });

    mockUseStore.mockImplementation(() => h.buildStore());
    const { container, rerender } = render(<AppInner />);

    fireEvent.click(screen.getByTestId("chat-search-toggle"));
    fireEvent.click(screen.getByRole("button", { name: "全部会话", pressed: false }));
    fireEvent.change(screen.getByTestId("chat-search-input"), { target: { value: "origin-needle" } });
    fireEvent.click(await screen.findByTestId("chat-search-result-chat:2-1"));
    rerender(<AppInner />);

    const mountedIds = Array.from(container.querySelectorAll<HTMLElement>("article.message[data-msg-id]")).map((el) =>
      Number(el.dataset.msgId),
    );
    expect(mountedIds).toHaveLength(MESSAGE_PAGE_SIZE);
    expect(mountedIds[0]).toBe(1);
    expect(mountedIds[mountedIds.length - 1]).toBe(80);
    expect(h.watermarks["chat:2"].lastReadMsgId).toBe(280);

    // 收到 1 条普通入站回填 301（时间介于 250 和 251 之间）与 1 条多端历史同步导入 302（同样介于 250 和 251 之间）
    const tsBetween250And251 = BASE_TS + 250 * 1_000 + 500;
    h.insertBobMessageSorted(
      makeMessage(301, 2, {
        direction: "in",
        senderFpr: "b".repeat(40),
        body: "backfill-301-between-250-251",
        createdAt: tsBetween250And251,
      }),
    );
    h.markHistorySynced(302);
    h.insertBobMessageSorted(
      makeMessage(302, 2, {
        direction: "in",
        senderFpr: "b".repeat(40),
        body: "history-sync-302-between-250-251",
        createdAt: tsBetween250And251 + 100,
      }),
    );
    rerender(<AppInner />);

    // 仅 301 被持久记录进 backfilledUnreadIds，302（历史同步）被严格排除，水位仍停在 280
    expect(h.recordBackfilledUnread).toHaveBeenCalledWith("chat:2", [301]);
    expect(h.watermarks["chat:2"].lastReadMsgId).toBe(280);
    expect(h.watermarks["chat:2"].backfilledUnreadIds).toEqual([301]);

    // 切走会话 -> B 侧栏显示 21 条未读（281..300 + 回填 301）
    h.setCurrentView({ type: "chat", contactId: 1 });
    rerender(<AppInner />);
    expect(within(screen.getByLabelText("会话列表")).getByLabelText("21 条未读消息")).toBeTruthy();

    // 锁屏重开 -> 21 条未读及持久化回填 301 依然完整保留
    h.setUnlocked(false);
    h.setCurrentView(null);
    rerender(<AppInner />);
    h.setUnlocked(true);
    rerender(<AppInner />);
    expect(within(screen.getByLabelText("会话列表")).getByLabelText("21 条未读消息")).toBeTruthy();
    expect(h.watermarks["chat:2"].backfilledUnreadIds).toEqual([301]);

    // 再次从 A 搜索跳到 B 第 1 条并实际回到尾部 -> 推进水位至 300 并清除 backfilledUnreadIds
    h.setCurrentView({ type: "chat", contactId: 1 });
    rerender(<AppInner />);
    fireEvent.click(screen.getByTestId("chat-search-toggle"));
    fireEvent.click(screen.getByRole("button", { name: "全部会话", pressed: false }));
    fireEvent.change(screen.getByTestId("chat-search-input"), { target: { value: "origin-needle" } });
    fireEvent.click(await screen.findByTestId("chat-search-result-chat:2-1"));
    rerender(<AppInner />);
    expect(h.watermarks["chat:2"].backfilledUnreadIds).toEqual([301]);

    fireEvent.click(screen.getByTestId("jump-to-latest-pill"));
    await waitFor(() => {
      expect(h.watermarks["chat:2"].lastReadMsgId).toBe(300);
      expect(h.watermarks["chat:2"].backfilledUnreadIds).toBeUndefined();
    });
  });

  it("锁定时清理跨会话搜索跳转槽与 migration handoff，切换身份不残留旧提示", () => {
    const h = createHarness({});
    h.setCurrentView(null);
    mockUseStore.mockImplementation(() => h.buildStore());
    const { rerender } = render(<AppInner />);

    setPendingSearchJump({ identityFpr: MY_FPR, convKey: "chat:2", msgId: 1 });
    setMigrationHandoff("full_backup");
    expect(peekPendingSearchJump("chat:2", MY_FPR)).toBe(1);
    expect(getMigrationHandoff()?.kind).toBe("full_backup");

    // 锁定后立即清空两者
    h.setUnlocked(false);
    rerender(<AppInner />);
    expect(peekPendingSearchJump("chat:2", MY_FPR)).toBeNull();
    expect(getMigrationHandoff()).toBeNull();

    // 切换到身份 B 重新解锁，依然无旧提示与旧跳转
    h.setIdentityFpr("c".repeat(40));
    h.setUnlocked(true);
    rerender(<AppInner />);
    expect(peekPendingSearchJump("chat:2", "c".repeat(40))).toBeNull();
    expect(getMigrationHandoff()).toBeNull();
  });

  it("桌面和窄屏首次引导说明私人中继部署方式，不承诺用时或免费", () => {
    const { unmount } = render(
      <FirstEntryPaths onReceivedInvite={vi.fn()} onDeployRelay={vi.fn()} onOfflineExchange={vi.fn()} />,
    );
    expect(screen.getByTestId("landing-first-entry-paths").textContent).not.toMatch(/分钟|免费/);
    expect(screen.getByTestId("landing-entry-deploy-relay").textContent).toContain("我来建私人中继建立长期联系人网络，支持私聊、多群、离线暂存与换机同步");
    unmount();

    render(
      <FirstEntryPaths compact onReceivedInvite={vi.fn()} onDeployRelay={vi.fn()} onOfflineExchange={vi.fn()} />,
    );
    expect(screen.getByTestId("sidebar-first-entry-paths").textContent).not.toMatch(/分钟|免费/);
    expect(screen.getByTestId("sidebar-entry-deploy-relay").textContent).toContain("我来建私人中继建立长期联系人网络，支持私聊、多群、离线暂存与换机同步");
  });
});
