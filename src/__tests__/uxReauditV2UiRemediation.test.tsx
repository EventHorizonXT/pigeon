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
  saveBinaryAttachment: vi.fn().mockResolvedValue(null),
  loadAttachmentBlobUrl: vi.fn().mockResolvedValue(null),
}));

import { AppInner } from "../App";
import ChatView from "../components/ChatView";
import MessageBubble from "../components/MessageBubble";
import JoinRoomModal from "../components/JoinRoomModal";
import Sidebar from "../components/Sidebar";
import SettingsView from "../components/SettingsView";
import Onboarding from "../components/Onboarding";
import { FirstEntryPaths } from "../components/ConnectionGuide";
import { buildRelayInvite, parseRelayInvite } from "../lib/roomInvite";
import { emptyPreferences } from "../lib/conversationPreferences";
import { LOCAL_ENC_PREFIX } from "../lib/localCrypto";
import { searchMessagesInMemory } from "../components/chatLocalSearch";
import type { Contact, Message, RelayDeviceInfo } from "../lib/types";

const MY_FPR = "a".repeat(40);
const BOB_FPR = "b".repeat(40);

function makeBaseStore(overrides: Record<string, unknown> = {}) {
  const bob: Contact = {
    id: 1,
    name: "Bob",
    publicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nbob\n-----END PGP PUBLIC KEY BLOCK-----",
    fingerprint: BOB_FPR,
    verified: true,
    createdAt: 1000,
  };
  return {
    ready: true,
    initState: "ready",
    initError: null,
    retryInit: vi.fn(),
    pendingWipeUnbound: false,
    dismissStalePendingWipe: vi.fn(),
    hasIdentity: true,
    unlocked: true,
    demoMode: false,
    identity: {
      name: "Alice",
      email: "alice@example.test",
      publicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nalice\n-----END PGP PUBLIC KEY BLOCK-----",
      privateKey: "",
      fingerprint: MY_FPR,
      curve: "curve25519",
      hasPassphrase: true,
      createdAt: 1000,
    },
    contacts: [bob],
    groups: [],
    messages: {},
    conversationPreferences: emptyPreferences(),
    hiddenPrefsCorrupted: false,
    sortPrefsCorrupted: false,
    setConversationPreference: vi.fn().mockResolvedValue(undefined),
    retryLoadConversationPreferences: vi.fn().mockResolvedValue({ hiddenOk: true, sortOk: true }),
    resetCorruptedPreferences: vi.fn().mockResolvedValue(undefined),
    hideLocalMessage: vi.fn().mockResolvedValue(undefined),
    replaceUndeliveredMessage: vi.fn().mockResolvedValue({ outcome: "replaced_sent", newId: 999 }),
    retryAction: vi.fn().mockResolvedValue(undefined),
    retryMessage: vi.fn().mockResolvedValue(undefined),
    partials: [],
    settings: {
      blockSize: 1200,
      autoLockMins: 0,
      lockOnBlur: false,
      readReceipts: true,
      desktopNotifications: true,
      updateDownloadMode: "gh-proxy.com",
      autoCheckUpdates: false,
      ignoredUpdateVersion: "",
      syncSmallImages: true,
    },
    updates: {
      platform: { os: "macos", arch: "aarch64", browser: false },
      loading: false,
      release: undefined,
      error: null,
      newer: undefined,
      waiting: false,
      badge: false,
      check: vi.fn(),
      apply: vi.fn(),
    },
    view: null,
    setView: vi.fn(),
    toasts: [],
    toast: vi.fn(),
    lock: vi.fn(),
    relayUrl: "",
    relaySecret: "",
    relayError: null,
    relayStatus: "disconnected",
    relayServerName: "",
    relayConnGen: 1,
    relaySocketGen: 1,
    relayHidden: false,
    relayServerHidden: null,
    relayDirectoryEnabled: null,
    relayVisibilityBusy: false,
    onlineFprs: [],
    deviceId: "dev_new_0001",
    deviceName: "新设备",
    relayDeviceSyncEnabled: true,
    relayDeviceCount: 1,
    relayDevices: [],
    refreshRelayDevices: vi.fn().mockResolvedValue([]),
    renameRelayDevice: vi.fn().mockResolvedValue(true),
    revokeRelayDevice: vi.fn().mockResolvedValue(true),
    requestHistorySync: vi.fn().mockResolvedValue(true),
    incomingHistorySync: null,
    outgoingHistorySync: null,
    approveHistorySync: vi.fn(),
    rejectHistorySync: vi.fn(),
    cancelHistorySync: vi.fn(),
    dismissHistorySyncModal: vi.fn(),
    incomingAttachmentFetch: null,
    outgoingAttachmentFetch: null,
    requestAttachmentFetch: vi.fn(),
    approveAttachmentFetch: vi.fn(),
    rejectAttachmentFetch: vi.fn(),
    cancelAttachmentFetch: vi.fn(),
    dismissAttachmentFetchModal: vi.fn(),
    roomEndpoints: [],
    roomRuntimes: {},
    probeRelay: vi.fn(),
    probeRoom: vi.fn(),
    joinRoomEndpoint: vi.fn(),
    reconnectRoomEndpoint: vi.fn(),
    endpointForContact: () => undefined,
    endpointsForContact: () => [],
    endpointForGroup: () => undefined,
    pqFpr: null,
    pqAnchor: null,
    myBundleHash: "e".repeat(64),
    contactSecurity: () => ({ pqFpr: null, pqAnchor: null, revoked: null, orgCert: null }),
    setContactVerified: vi.fn().mockResolvedValue({ saved: true, contact: bob }),
    createIdentity: vi.fn().mockResolvedValue(undefined),
    importIdentityFlow: vi.fn().mockResolvedValue(undefined),
    importFullBackup: vi.fn().mockResolvedValue(undefined),
    sendMessage: vi.fn().mockResolvedValue(undefined),
    sendGroupMessage: vi.fn().mockResolvedValue(undefined),
    sendFile: vi.fn().mockResolvedValue(undefined),
    fileTransfers: {},
    cancelFileTransfer: vi.fn(),
    retryIncomingFileDownload: vi.fn(),
    importOfflineEncryptedFile: vi.fn(),
    saveAttachmentFile: vi.fn(),
    loadAttachmentPreviewUrl: vi.fn(),
    connectRelay: vi.fn(),
    disconnectRelay: vi.fn(),
    cancelInviteVerification: vi.fn(),
    verifyRelayInviter: vi.fn().mockReturnValue(null),
    getRelayHiddenForUrl: () => false,
    setRelayHidden: vi.fn().mockResolvedValue(true),
    listRelayDirectory: vi.fn().mockResolvedValue({ enabled: true, total: 0, hasMore: false, members: [] }),
    readWatermarks: {},
    readWatermarksReady: true,
    markConversationRead: vi.fn(),
    recordBackfilledUnread: vi.fn(),
    isHistorySyncedMessageId: () => false,
    profiles: [],
    activeProfileId: "default",
    wipeProtection: { hasWipePassphrase: false, failedWipeLimit: 0, failedUnlockCount: 0 },
    setWipePassphrase: vi.fn(),
    clearWipePassphrase: vi.fn(),
    setFailedWipeLimit: vi.fn(),
    setSetting: vi.fn(),
    changePass: vi.fn(),
    wipeData: vi.fn(),
    rotateKeys: vi.fn(),
    selfRevoke: vi.fn(),
    revokeContact: vi.fn(),
    createOrg: vi.fn(),
    issueCertTo: vi.fn(),
    exportFullBackup: vi.fn(),
    refreshSecurityPosture: vi.fn(),
    ...overrides,
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  sessionStorage.clear();
  localStorage.clear();
});

afterEach(() => {
  cleanup();
});

describe("Reaudit v2 UI, Accessibility & Copy Remediation (I-1, I-2, I-8, I-9, M-1..M-6, D3/D6)", () => {
  it("I-1 & I-2 UI: failed/local replaces instead of remote edit, edited hides old blocks, offline button says 重新生成密文, action retry locks & shows real error", async () => {
    const toast = vi.fn();
    let resolveRetry!: () => void;
    const retryAction = vi
      .fn()
      .mockImplementationOnce(() => new Promise<void>((_, reject) => {
        resolveRetry = () => reject(new Error("目标群成员已变更，请刷新后重试"));
      }));
    const failedMsg: Message = {
      id: 1,
      contactId: 1,
      groupId: null,
      direction: "out",
      body: "失败消息A",
      msgId: "m-fail",
      blocks: ["OLD_BLOCK_A"],
      signatureOk: true,
      status: "failed",
      senderFpr: MY_FPR,
      channel: "relay",
      createdAt: 1000,
    };
    const localOfflineMsg: Message = {
      id: 3,
      contactId: 1,
      groupId: null,
      direction: "out",
      body: "离线消息A",
      msgId: "m-local",
      blocks: ["OFFLINE_BLOCK_A"],
      signatureOk: true,
      status: "local",
      senderFpr: MY_FPR,
      channel: "offline",
      createdAt: 1500,
    };
    const editedMsg: Message = {
      id: 2,
      contactId: 1,
      groupId: null,
      direction: "out",
      body: "编辑后B",
      msgId: "m-edited",
      blocks: ["LEAKED_OLD_BLOCK_A"],
      signatureOk: true,
      status: "sent",
      senderFpr: MY_FPR,
      channel: "relay",
      createdAt: 2000,
      actions: {
        edited: true,
        pendingActions: [{ id: 99, status: "failed", blocks: ["BLK_ACT"], actionType: "recall" }],
      },
    };
    const store = makeBaseStore({
      toast,
      retryAction,
      relayStatus: "disconnected",
      messages: { "1": [failedMsg, localOfflineMsg, editedMsg] },
    });
    mockUseStore.mockReturnValue(store);

    const { container } = render(
      <ChatView
        contact={store.contacts[0]}
        input=""
        setInput={vi.fn()}
        historySyncOpen={false}
      />,
    );

    // Failed relay message menu: offers "修改并重发", NOT remote "编辑"; while relay disconnected it refuses channel drift
    const moreBtns = screen.getAllByRole("button", { name: "更多消息操作" });
    fireEvent.click(moreBtns[0]);
    expect(screen.getByRole("menuitem", { name: "修改并重发" })).toBeTruthy();
    expect(screen.queryByRole("menuitem", { name: "编辑" })).toBeNull();
    fireEvent.click(screen.getByRole("menuitem", { name: "修改并重发" }));
    expect(toast).toHaveBeenCalledWith(expect.stringContaining("私人中继未连接"), "error");

    // Offline local message: offers "修改并重新生成", compose button says "重新生成密文" (NOT "保存编辑") + honest notice
    fireEvent.click(moreBtns[1]);
    fireEvent.click(screen.getByRole("menuitem", { name: "修改并重新生成" }));
    expect(screen.getByRole("button", { name: "重新生成密文" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "保存编辑" })).toBeNull();
    expect(screen.getByTestId("replace-honest-notice").textContent).toContain("无法撤回旧副本");

    // Edited message: NEVER exposes "复制密文块" or CiphertextPanel for old A
    fireEvent.click(moreBtns[2]);
    expect(screen.queryByRole("menuitem", { name: "复制密文块" })).toBeNull();
    const editedArticle = container.querySelector('[data-msg-id="2"]')!;
    expect(within(editedArticle as HTMLElement).queryByText(/密文块/)).toBeNull();

    // I-2: Failed action retry button has independent lock & reports actual error message
    const actionRetryBtn = screen.getByRole("button", { name: "撤回未送达，重试" });
    fireEvent.click(actionRetryBtn);
    fireEvent.click(actionRetryBtn); // double-click blocked while retrying!
    expect(retryAction).toHaveBeenCalledTimes(1);
    expect(actionRetryBtn.hasAttribute("disabled")).toBe(true);
    resolveRetry();
    await waitFor(() => expect(toast).toHaveBeenCalledWith("目标群成员已变更，请刷新后重试", "error"));
    expect(toast).not.toHaveBeenCalledWith("请重新连接后重试", "error");
  });

  it("I-8 UI: migration checklist driven by real outgoingHistorySync, unlocks on false/error/reject/cancel/device switch, supports multi-device selection and accurate copy", async () => {
    const devA: RelayDeviceInfo = { deviceId: "dev_old_aaaa", deviceName: "旧手机A", online: true, createdAt: 1, lastSeenAt: 10, isCurrent: false };
    const devB: RelayDeviceInfo = { deviceId: "dev_old_bbbb", deviceName: "旧电脑B", online: true, createdAt: 2, lastSeenAt: 20, isCurrent: false };
    const devMe: RelayDeviceInfo = { deviceId: "dev_new_0001", deviceName: "新设备", online: true, createdAt: 3, lastSeenAt: 30, isCurrent: true };

    // 1) Online relay with NO other same-identity devices + local messages without migration
    const reqSync = vi.fn().mockResolvedValue(false);
    mockUseStore.mockReturnValue(
      makeBaseStore({
        relayStatus: "online",
        relayDeviceSyncEnabled: true,
        relayDevices: [devMe],
        messages: { "1": [{ id: 1, contactId: 1, groupId: null, direction: "out", body: "hi", msgId: "m1", blocks: [], signatureOk: true, status: "sent", senderFpr: MY_FPR, createdAt: 100 }] },
        requestHistorySync: reqSync,
      }),
    );
    const { rerender } = render(<SettingsView initialTab="devices" />);
    const card = screen.getByTestId("migration-post-import-checklist");
    expect(within(card).getByTestId("migration-relay-ready").textContent).toContain("已连接中继，待确认旧设备在线");
    expect(card.textContent).toContain("本机当前可见记录：1 条");
    expect(card.textContent).not.toContain("已恢复记录");

    // 2) Two online old devices: selector rendered, false return unlocks retry immediately
    mockUseStore.mockReturnValue(
      makeBaseStore({
        relayStatus: "online",
        relayDeviceSyncEnabled: true,
        relayDevices: [devMe, devA, devB],
        requestHistorySync: reqSync,
      }),
    );
    rerender(<SettingsView initialTab="devices" />);
    const select = screen.getByLabelText<HTMLSelectElement>("目标旧设备：");
    expect(select.options).toHaveLength(2);
    fireEvent.change(select, { target: { value: devB.deviceId } });

    const pullBtn = screen.getByRole("button", { name: "立即拉取历史记录" });
    fireEvent.click(pullBtn);
    await waitFor(() => expect(reqSync).toHaveBeenCalledWith(devB.deviceId, "旧电脑B"));
    await waitFor(() => expect(screen.getByRole("button", { name: "重试拉取历史记录" }).hasAttribute("disabled")).toBe(false));
    expect(card.textContent).not.toContain("已发起历史记录拉取，请等待同步完成");

    // 3) Rejected exception also unlocks retry
    reqSync.mockRejectedValueOnce(new Error("网络波动"));
    fireEvent.click(screen.getByRole("button", { name: "重试拉取历史记录" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "重试拉取历史记录" }).hasAttribute("disabled")).toBe(false));

    // 4) Real active outgoingHistorySync locks button; rejected unlocks; done shows "本次已恢复：3 条记录"
    mockUseStore.mockReturnValue(
      makeBaseStore({
        relayStatus: "online",
        relayDeviceSyncEnabled: true,
        relayDevices: [devMe, devA, devB],
        outgoingHistorySync: {
          sessionId: "1".repeat(32),
          targetDeviceId: devB.deviceId,
          targetDeviceName: "旧电脑B",
          pairCode: "123 456",
          expiresAt: Date.now() + 60_000,
          phase: "awaiting_approval",
          totalBatches: 0,
          receivedBatches: 0,
          importedContacts: 0,
          skippedContacts: 0,
          importedGroups: 0,
          importedMessages: 0,
          skippedMessages: 0,
          totalContacts: 0,
          totalGroups: 0,
          totalMessages: 0,
        },
        requestHistorySync: reqSync,
      }),
    );
    rerender(<SettingsView initialTab="devices" />);
    expect(screen.getByRole("button", { name: "等待旧设备确认…" }).hasAttribute("disabled")).toBe(true);

    mockUseStore.mockReturnValue(
      makeBaseStore({
        relayStatus: "online",
        relayDeviceSyncEnabled: true,
        relayDevices: [devMe, devA, devB],
        outgoingHistorySync: {
          sessionId: "1".repeat(32),
          targetDeviceId: devB.deviceId,
          targetDeviceName: "旧电脑B",
          pairCode: "123 456",
          expiresAt: Date.now() + 60_000,
          phase: "rejected",
          totalBatches: 0,
          receivedBatches: 0,
          importedContacts: 0,
          skippedContacts: 0,
          importedGroups: 0,
          importedMessages: 0,
          skippedMessages: 0,
          totalContacts: 0,
          totalGroups: 0,
          totalMessages: 0,
        },
        requestHistorySync: reqSync,
      }),
    );
    rerender(<SettingsView initialTab="devices" />);
    expect(screen.getByRole("button", { name: "重试拉取历史记录" }).hasAttribute("disabled")).toBe(false);

    mockUseStore.mockReturnValue(
      makeBaseStore({
        relayStatus: "online",
        relayDeviceSyncEnabled: true,
        relayDevices: [devMe, devA, devB],
        outgoingHistorySync: {
          sessionId: "1".repeat(32),
          targetDeviceId: devB.deviceId,
          targetDeviceName: "旧电脑B",
          pairCode: "123 456",
          expiresAt: Date.now() + 60_000,
          phase: "done",
          totalBatches: 1,
          receivedBatches: 1,
          importedContacts: 1,
          skippedContacts: 0,
          importedGroups: 0,
          importedMessages: 3,
          skippedMessages: 0,
          totalContacts: 1,
          totalGroups: 0,
          totalMessages: 3,
        },
        requestHistorySync: reqSync,
      }),
    );
    rerender(<SettingsView initialTab="devices" />);
    expect(card.textContent).toContain("本次已恢复：3 条记录");
  });

  it("I-9, M-4, M-5 & M-6: narrow keyboard menu & Escape focus, persistent disabled reactions, sidebar archive arrow nav, and CSS coarse/reduced-motion rules", async () => {
    const store = makeBaseStore();
    mockUseStore.mockReturnValue(store);

    const msgWithReaction: Message = {
      id: 7,
      contactId: 1,
      groupId: null,
      direction: "in",
      body: "普通文本消息",
      msgId: "m-plain",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: BOB_FPR,
      createdAt: 1000,
      actions: { reactions: [{ emoji: "👍", count: 2, mine: false }] },
    };

    // M-4: Even when onCompose is undefined (sending/group offline), existing reaction counts stay visible (disabled)
    const { rerender, unmount } = render(<MessageBubble message={msgWithReaction} onCompose={undefined} />);
    const disabledReactionBtn = screen.getByRole("button", { name: /👍 2/ });
    expect(disabledReactionBtn.hasAttribute("disabled")).toBe(true);

    // I-9 & M-4: Shift+F10 opens context menu and Escape restores focus to visible .message-more-btn; reaction Escape restores to ☺
    rerender(
      <MessageBubble
        message={msgWithReaction}
        onCompose={vi.fn()}
        onReaction={vi.fn().mockResolvedValue(undefined)}
        onRemove={vi.fn()}
      />,
    );
    const moreBtn = screen.getByRole("button", { name: "更多消息操作" });
    expect(moreBtn.className).toContain("message-more-btn");
    const article = moreBtn.closest("article")!;
    fireEvent.keyDown(article, { key: "F10", shiftKey: true });
    expect(screen.getByRole("menu", { name: "消息操作" })).toBeTruthy();
    fireEvent.keyDown(window, { key: "Escape" });
    expect(document.activeElement).toBe(moreBtn);

    const reactionTrigger = screen.getByRole("button", { name: "表情反应" });
    fireEvent.click(reactionTrigger);
    const reactionStrip = screen.getByRole("group", { name: "表情反应" });
    fireEvent.keyDown(reactionStrip, { key: "Escape" });
    expect(document.activeElement).toBe(reactionTrigger);
    unmount();

    // M-5: Sidebar search ArrowDown reaches archive toggle when all convs archived & collapsed
    mockUseStore.mockReturnValue(
      makeBaseStore({
        conversationPreferences: {
          pinned: new Set(),
          archived: new Set(["chat:1"]),
          hidden: new Set(),
        },
      }),
    );
    render(
      <Sidebar
        onAddContact={vi.fn()}
        onCreateRoom={vi.fn()}
        onServerSettings={vi.fn()}
        onJoin={vi.fn()}
      />,
    );
    const searchInput = screen.getByLabelText("搜索会话或房间");
    fireEvent.keyDown(searchInput, { key: "ArrowDown" });
    const archiveToggle = screen.getByRole("button", { name: /已归档会话（1）/ });
    expect(document.activeElement).toBe(archiveToggle);

    // I-9 & M-6 CSS verification
    const fsMod = (await import(/* @vite-ignore */ `${"node:"}fs`)) as {
      readFileSync: (p: string, enc: string) => string;
    };
    const pathMod = (await import(/* @vite-ignore */ `${"node:"}path`)) as {
      resolve: (...segments: string[]) => string;
    };
    const css = fsMod.readFileSync(pathMod.resolve("src/styles.css"), "utf8");
    expect(css).toMatch(/\.message-hover-actions\s*>\s*:not\(\.message-more-btn\)\s*\{\s*display:\s*none;/);
    expect(css).toMatch(/\.message-quote\s*\{\s*min-width:\s*44px;\s*min-height:\s*44px;/);
    expect(css).toMatch(/\.tech-details\s*>\s*summary\s*\{[^}]*min-width:\s*44px;\s*min-height:\s*44px;/);
    expect(css).toMatch(/\.message-micro-btn:active[\s\S]*transform:\s*none\s*!important;/);
  });

  it("M-1, M-2, M-3 & D3/D6: JoinRoom secret details & corrupted identity confirm, child ServerModal exits full stack, compact Guide & Onboarding wipe confirm", async () => {
    // M-2: buildRelayInvite never emits orphan bh; parseRelayInvite flags corruptedIdentity cleanly
    const orphanBuild = buildRelayInvite({ url: "https://relay.example.test", bundleHash: "f".repeat(64) });
    expect(orphanBuild).not.toContain("bh=");
    const orphanParsed = parseRelayInvite(`pigeon://relay?url=https%3A%2F%2Frelay.example.test&bh=${"f".repeat(64)}`);
    expect(orphanParsed.inviterFpr).toBeUndefined();
    expect(orphanParsed.bundleHash).toBeUndefined();
    expect(orphanParsed.corruptedIdentity).toContain("缺少邀请人指纹");

    // M-1 & M-2 in JoinRoomModal
    mockUseStore.mockReturnValue(makeBaseStore());
    const { unmount } = render(<JoinRoomModal onClose={vi.fn()} />);
    const addrInput = screen.getByPlaceholderText(/pigeon:\/\/relay/);
    fireEvent.change(addrInput, { target: { value: "https://relay.example.test" } });
    fireEvent.click(screen.getByRole("button", { name: "私人中继" }));
    const details = addrInput.closest("form")!.querySelector("details")!;
    expect(details.open).toBe(true);
    const secretInput = screen.getByLabelText(/中继口令/);
    fireEvent.change(secretInput, { target: { value: "a" } });
    // M-1: typing first character MUST NOT collapse details, and MUST say manually filled
    expect(details.open).toBe(true);
    expect(addrInput.closest("form")!.textContent).toContain("已手动填写注册口令");
    expect(addrInput.closest("form")!.textContent).not.toContain("已自动填入注册口令");

    // M-2: corrupted identity link requires explicit confirmation checkbox
    fireEvent.change(addrInput, {
      target: { value: `pigeon://relay?url=https%3A%2F%2Frelay.example.test&f=bad&bh=short` },
    });
    const submitBtn = screen.getByRole("button", { name: "连接私人中继" });
    expect(submitBtn.hasAttribute("disabled")).toBe(true);
    fireEvent.click(screen.getByLabelText(/我已知晓邀请人信息损坏，仅连接该中继地址/));
    expect(submitBtn.hasAttribute("disabled")).toBe(false);
    unmount();

    // M-3: pigeon:open-server-modal MUST NOT overwrite an open modal draft; child ServerModal -> InvitationStep -> Start Chat exits full stack
    const setView = vi.fn();
    let capturedInviteCb: ((res: unknown) => void) | undefined;
    const bob: Contact = { id: 1, name: "Bob", publicKey: "pub", fingerprint: BOB_FPR, verified: false, createdAt: 1000 };
    const appStore = makeBaseStore({
      contacts: [bob],
      setView,
      relayStatus: "disconnected",
      connectRelay: vi.fn((_u, _s, opts?: { onInviteResult?: (r: unknown) => void; taskId?: string }) => {
        capturedInviteCb = opts?.onInviteResult;
      }),
      setContactVerified: vi.fn().mockResolvedValue({ saved: true, contact: { ...bob, verified: true } }),
    });
    mockUseStore.mockReturnValue(appStore);
    const { rerender, unmount: unmountApp } = render(<AppInner />);

    // Open CreateRoomModal and enter draft
    fireEvent.click(within(screen.getByRole("complementary")).getByRole("button", { name: "新建房间" }));
    expect(screen.getByRole("dialog", { name: "新建房间" })).toBeTruthy();
    // External event while CreateRoomModal is open must be ignored!
    window.dispatchEvent(new CustomEvent("pigeon:open-server-modal", { detail: { tab: "connect" } }));
    expect(screen.getByRole("dialog", { name: "新建房间" })).toBeTruthy();

    // Open child ServerModal from CreateRoomModal, trigger invite verification, then Start Chat -> exits ENTIRE stack!
    fireEvent.click(screen.getByRole("button", { name: /部署 \/ 连接私人中继/ }));
    const serverDialog = screen.getByRole("dialog", { name: /私人中继/ });
    expect(serverDialog).toBeTruthy();
    fireEvent.change(within(serverDialog).getByPlaceholderText(/pigeon:\/\/relay/), {
      target: { value: `pigeon://relay?url=https%3A%2F%2Frelay.example.test&f=${BOB_FPR}` },
    });
    fireEvent.click(screen.getByRole("button", { name: "连接私人中继" }));
    expect(capturedInviteCb).toBeTruthy();
    const callArgs = (appStore.connectRelay as ReturnType<typeof vi.fn>).mock.calls[0];
    const taskId = callArgs[2].taskId as string;

    // Simulate relay coming online and verification completing
    mockUseStore.mockReturnValue({ ...appStore, relayStatus: "online", relayConnGen: 2, relaySocketGen: 3 });
    rerender(<AppInner />);
    capturedInviteCb!({
      taskId,
      contact: bob,
      generation: 2,
      socketGen: 3,
      verifiedPqBundle: false,
    });
    await waitFor(() => expect(screen.getByLabelText(/已与好友核对安全码/)).toBeTruthy());
    fireEvent.click(screen.getByLabelText(/已与好友核对安全码/));
    fireEvent.click(screen.getByRole("button", { name: "开始聊天" }));
    await waitFor(() => expect(setView).toHaveBeenCalledWith({ type: "chat", contactId: bob.id }));
    // ENTIRE parent stack exited: 0 open dialogs!
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(0);
    unmountApp();

    // D3/D6: FirstEntryPaths compact omits dense .conn-path-facts; invite copy avoids claiming unconditional sync
    const { container: guideContainer, unmount: unmountGuide } = render(
      <FirstEntryPaths compact onReceivedInvite={vi.fn()} onDeployRelay={vi.fn()} onOfflineExchange={vi.fn()} />,
    );
    expect(guideContainer.querySelector(".conn-path-facts")).toBeNull();
    expect(guideContainer.textContent).not.toContain("你和好友共同管理");
    unmountGuide();

    // D5/D6: Onboarding requires explicit wipe-passphrase risk checkbox before submitting
    const createIdentity = vi.fn().mockResolvedValue(undefined);
    mockUseStore.mockReturnValue(makeBaseStore({ hasIdentity: false, unlocked: false, createIdentity }));
    render(<Onboarding />);
    fireEvent.change(screen.getByLabelText("昵称"), { target: { value: "林岚" } });
    fireEvent.change(screen.getByLabelText("访问口令（至少 6 位）"), { target: { value: "MainPass#2026" } });
    fireEvent.change(screen.getByLabelText("确认访问口令"), { target: { value: "MainPass#2026" } });
    fireEvent.change(screen.getByLabelText("备用抹除口令（可选）"), { target: { value: "WipePass#9999" } });
    fireEvent.change(screen.getByLabelText("确认备用抹除口令"), { target: { value: "WipePass#9999" } });
    fireEvent.click(screen.getByRole("button", { name: "创建身份" }));
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("永久销毁风险"));
    expect(createIdentity).not.toHaveBeenCalled();
    fireEvent.click(screen.getByLabelText(/我已了解，输入备用抹除口令会永久销毁本机数据/));
    fireEvent.click(screen.getByRole("button", { name: "创建身份" }));
    await waitFor(() => expect(createIdentity).toHaveBeenCalledTimes(1));
  });

  it("Round-4 UI regressions: R3-1 rejected draft preservation, R3-3 undecrypted & failed reply replace, Minor I-8/I-9/M-2", async () => {
    // 1) R3-1 + R3-3 UI: rejected replace keeps draft & compose open; undecrypted row exposes NO edit/replace/retry/copy; failed reply pre-fills user text and displays preserved quote
    const toast = vi.fn();
    const replaceUndeliveredMessage = vi
      .fn()
      .mockResolvedValueOnce({ outcome: "rejected", reason: "原消息状态已变化（可能已送达），已拒绝替换" })
      .mockResolvedValueOnce({ outcome: "replaced_failed", newId: 501, reason: "已替换为新版本但网络发送失败" });

    const undecryptedMsg: Message = {
      id: 10,
      contactId: 1,
      groupId: null,
      direction: "out",
      body: "pgloc2:encrypted-local-blob",
      msgId: "m-undec",
      blocks: [],
      signatureOk: true,
      status: "failed",
      senderFpr: MY_FPR,
      channel: "relay",
      createdAt: 1000,
      actions: { undecrypted: true },
    };
    const failedReplyMsg: Message = {
      id: 11,
      contactId: 1,
      groupId: null,
      direction: "out",
      body: "失败回复正文",
      msgId: "m-fail-reply",
      blocks: ["BLK_R"],
      signatureOk: true,
      status: "failed",
      senderFpr: MY_FPR,
      channel: "relay",
      createdAt: 2000,
      actions: { reply: { id: 9, preview: "被引用原文" } },
    };
    const chatStore = makeBaseStore({
      toast,
      relayStatus: "online",
      replaceUndeliveredMessage,
      messages: { "1": [undecryptedMsg, failedReplyMsg] },
    });
    mockUseStore.mockReturnValue(chatStore);
    const { unmount: unmountChat } = render(
      <ChatView contact={chatStore.contacts[0]} input="" setInput={vi.fn()} historySyncOpen={false} />,
    );

    // Undecrypted row must NOT expose edit / replace / retry / copy-body / copy-blocks
    const moreButtons = screen.getAllByRole("button", { name: "更多消息操作" });
    fireEvent.click(moreButtons[0]);
    expect(screen.queryByRole("menuitem", { name: "编辑" })).toBeNull();
    expect(screen.queryByRole("menuitem", { name: "修改并重发" })).toBeNull();
    expect(screen.queryByRole("menuitem", { name: "修改并重新生成" })).toBeNull();
    expect(screen.queryByRole("menuitem", { name: "重试发送" })).toBeNull();
    expect(screen.queryByRole("menuitem", { name: "复制正文" })).toBeNull();
    expect(screen.queryByRole("menuitem", { name: "复制密文块" })).toBeNull();
    fireEvent.keyDown(window, { key: "Escape" });

    // Failed reply replace: pre-fills unwrapped text, shows honest notice + preserved quote hint
    fireEvent.click(moreButtons[1]);
    fireEvent.click(screen.getByRole("menuitem", { name: "修改并重发" }));
    const composer = screen.getByLabelText<HTMLTextAreaElement>("消息");
    expect(composer.value).toBe("失败回复正文");
    expect(composer.value).not.toContain("PIGEON_ACTION_");
    expect(screen.getByTestId("replace-honest-notice").textContent).toContain("将保留原回复引用：被引用原文");

    // Rejected outcome keeps compose open and preserves edited draft!
    fireEvent.change(composer, { target: { value: "用户辛辛苦苦改好的草稿" } });
    fireEvent.click(screen.getByRole("button", { name: "修改并重发" }));
    await waitFor(() => expect(replaceUndeliveredMessage).toHaveBeenCalledTimes(1));
    expect(composer.value).toBe("用户辛辛苦苦改好的草稿");
    expect(screen.getByTestId("replace-honest-notice")).toBeTruthy();
    expect(toast).toHaveBeenCalledWith(expect.stringContaining("已拒绝替换"), "error");

    // replaced_failed closes compose and shows clear failure toast
    fireEvent.click(screen.getByRole("button", { name: "修改并重发" }));
    await waitFor(() => expect(replaceUndeliveredMessage).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByTestId("replace-honest-notice")).toBeNull());
    expect(toast).toHaveBeenCalledWith(expect.stringContaining("网络发送失败"), "error");
    unmountChat();

    // 2) Minor I-9: hiding the last message in a disabled-composer offline group moves focus to header control
    const hideLocalMessage = vi.fn().mockResolvedValue(undefined);
    const offlineGroup = {
      id: "grp-offline-focus",
      name: "离线群",
      creator: MY_FPR,
      members: [MY_FPR, BOB_FPR],
      createdAt: 1000,
    };
    const lastGroupMsg: Message = {
      id: 77,
      contactId: null,
      groupId: offlineGroup.id,
      direction: "in",
      body: "最后一条群消息",
      msgId: "gm-last",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: BOB_FPR,
      channel: "relay",
      createdAt: 3000,
    };
    mockUseStore.mockReturnValue(
      makeBaseStore({
        relayStatus: "disconnected",
        groups: [offlineGroup],
        messages: { [offlineGroup.id]: [lastGroupMsg] },
        hideLocalMessage,
      }),
    );
    const origRaf = window.requestAnimationFrame;
    window.requestAnimationFrame = (cb: FrameRequestCallback) => {
      cb(0);
      return 1;
    };
    const { unmount: unmountGrp } = render(
      <ChatView group={offlineGroup} input="" setInput={vi.fn()} historySyncOpen={false} />,
    );
    expect(screen.getByLabelText<HTMLTextAreaElement>("消息").disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "更多消息操作" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "仅本机删除" }));
    fireEvent.click(screen.getByRole("button", { name: "仅本机删除" }));
    await waitFor(() => expect(hideLocalMessage).toHaveBeenCalledTimes(1));
    await waitFor(() => {
      expect(document.activeElement).toBe(screen.getByTestId("chat-search-toggle"));
    });
    window.requestAnimationFrame = origRaf;
    unmountGrp();

    // 3) Minor I-8: switching device / entering awaiting or rejected stops attributing old device count as 本次已恢复; hiddenPrefsCorrupted does NOT show "0 条"
    const devA: RelayDeviceInfo = { deviceId: "dev_a", deviceName: "旧机A", online: true, createdAt: 1, lastSeenAt: 10, isCurrent: false };
    const devB: RelayDeviceInfo = { deviceId: "dev_b", deviceName: "旧机B", online: true, createdAt: 2, lastSeenAt: 20, isCurrent: false };
    const devMe: RelayDeviceInfo = { deviceId: "dev_me", deviceName: "本机", online: true, createdAt: 3, lastSeenAt: 30, isCurrent: true };
    mockUseStore.mockReturnValue(
      makeBaseStore({
        relayStatus: "online",
        relayDeviceSyncEnabled: true,
        relayDevices: [devMe, devA, devB],
        hiddenPrefsCorrupted: true,
        messages: {},
        outgoingHistorySync: {
          sessionId: "hs-a-1",
          targetDeviceId: devA.deviceId,
          targetDeviceName: devA.deviceName,
          phase: "done",
          totalBatches: 1,
          receivedBatches: 1,
          importedMessages: 12,
        },
      }),
    );
    const { rerender: rerenderSettings, unmount: unmountSettings } = render(<SettingsView initialTab="devices" />);
    const checklist = screen.getByTestId("migration-post-import-checklist");
    // hiddenPrefsCorrupted must NOT display "0 条"
    expect(checklist.textContent).toContain("隐藏保护生效中，暂不统计");
    expect(checklist.textContent).not.toContain("本机当前可见记录：0 条");
    expect(checklist.textContent).toContain("本次已恢复：12 条记录");

    // Switching selected device to devB must NOT show devA's 12 as "本次已恢复"
    const devSelect = screen.getByLabelText<HTMLSelectElement>("目标旧设备：");
    fireEvent.change(devSelect, { target: { value: devB.deviceId } });
    expect(checklist.textContent).not.toContain("本次已恢复：12 条记录");
    expect(checklist.textContent).toContain("上次从「旧机A」恢复了 12 条记录");

    // Entering rejected phase for devA clears old "本次已恢复"
    fireEvent.change(devSelect, { target: { value: devA.deviceId } });
    mockUseStore.mockReturnValue(
      makeBaseStore({
        relayStatus: "online",
        relayDeviceSyncEnabled: true,
        relayDevices: [devMe, devA, devB],
        hiddenPrefsCorrupted: false,
        messages: {},
        outgoingHistorySync: {
          sessionId: "hs-a-2",
          targetDeviceId: devA.deviceId,
          targetDeviceName: devA.deviceName,
          phase: "rejected",
          totalBatches: 0,
          receivedBatches: 0,
        },
      }),
    );
    rerenderSettings(<SettingsView initialTab="devices" />);
    expect(checklist.textContent).not.toContain("本次已恢复");
    unmountSettings();

    // 4) Minor M-2: JoinRoomModal without inviter fingerprint or with corrupted identity must NOT promise auto-verifying inviter
    mockUseStore.mockReturnValue(makeBaseStore());
    const { unmount: unmountJoin } = render(<JoinRoomModal onClose={vi.fn()} />);
    const joinAddr = screen.getByPlaceholderText(/pigeon:\/\/relay/);
    fireEvent.change(joinAddr, { target: { value: "https://relay.example.test" } });
    fireEvent.click(screen.getByRole("button", { name: "私人中继" }));
    expect(joinAddr.closest("form")!.textContent).not.toContain("自动核验邀请人");
    expect(joinAddr.closest("form")!.textContent).toContain("仅接入该私人中继，不会自动添加好友");

    fireEvent.change(joinAddr, {
      target: { value: "pigeon://relay?url=https%3A%2F%2Frelay.example.test&f=bad" },
    });
    expect(joinAddr.closest("form")!.textContent).not.toContain("自动核验邀请人");
    expect(joinAddr.closest("form")!.textContent).toContain("缺少完整邀请人核验信息");

    fireEvent.change(joinAddr, {
      target: { value: `pigeon://relay?url=https%3A%2F%2Frelay.example.test&f=${BOB_FPR}` },
    });
    expect(joinAddr.closest("form")!.textContent).toContain("连接后会自动核验邀请人的公钥与签名");
    unmountJoin();
  });

  it("Round-5 UI regressions: Sidebar/search undecrypted ciphertext protection, partial recall retry UI, busyMessageIds disables hide, deliveryIntent & committed_interrupted/replaced_status_pending", async () => {
    // 1) Polish #1: Undecrypted row MUST display placeholder in Sidebar preview and NEVER leak LOCAL_ENC_PREFIX ciphertext in Sidebar or local search!
    const undecryptedMsg: Message = {
      id: 401,
      contactId: 1,
      groupId: null,
      direction: "in",
      body: `${LOCAL_ENC_PREFIX}super-secret-cipher-blob-xyz`,
      msgId: "m-undec-401",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: BOB_FPR,
      channel: "relay",
      createdAt: 5000,
      actions: { undecrypted: true },
    };
    const baseStore = makeBaseStore({
      messages: { "1": [undecryptedMsg] },
    });
    mockUseStore.mockReturnValue(baseStore);
    const { unmount: unmountSb } = render(
      <Sidebar
        onAddContact={vi.fn()}
        onCreateRoom={vi.fn()}
        onServerSettings={vi.fn()}
        onJoin={vi.fn()}
      />,
    );
    expect(document.body.textContent).toContain("加密消息（暂无法解密）");
    expect(document.body.textContent).not.toContain(LOCAL_ENC_PREFIX);
    expect(document.body.textContent).not.toContain("super-secret-cipher-blob-xyz");
    const searchHits = searchMessagesInMemory({
      contacts: baseStore.contacts,
      groups: [],
      messages: { "1": [undecryptedMsg] },
      criteria: {
        scope: "all",
        query: "super-secret-cipher",
        dateFrom: "",
        dateTo: "",
        currentConvKey: null,
      },
    });
    expect(searchHits.results).toHaveLength(0);
    unmountSb();

    // 2) R4-6 & R4-8 UI: partial pending recall renders retry button; busyMessageIds disables 仅本机删除 / 修改并重发 / 重试发送
    const retryAction = vi.fn().mockResolvedValue(undefined);
    const partialRecallTarget: Message = {
      id: 402,
      contactId: 1,
      groupId: null,
      direction: "out",
      body: "群原文402",
      msgId: "m-402",
      blocks: ["B402"],
      signatureOk: true,
      status: "failed",
      senderFpr: MY_FPR,
      channel: "relay",
      createdAt: 6000,
      actions: {
        pendingActions: [{ id: 403, status: "partial", blocks: ["BR403"], actionType: "recall" }],
      },
    };
    mockUseStore.mockReturnValue(
      makeBaseStore({
        retryAction,
        busyMessageIds: new Set([402]),
      }),
    );
    const { unmount: unmountBubble } = render(
      <MessageBubble
        message={partialRecallTarget}
        onCompose={vi.fn()}
        onRemove={vi.fn()}
      />,
    );
    const partialBtn = screen.getByRole("button", { name: "撤回部分成员未送达，重试" });
    fireEvent.click(partialBtn);
    await waitFor(() => expect(retryAction).toHaveBeenCalledWith(partialRecallTarget, 403));

    // When busyMessageIds holds 402, menu items 仅本机删除 / 修改并重发 / 重试发送 MUST be disabled!
    fireEvent.click(screen.getByRole("button", { name: "更多消息操作" }));
    expect(screen.getByRole("menuitem", { name: "仅本机删除" }).hasAttribute("disabled")).toBe(true);
    expect(screen.getByRole("menuitem", { name: "修改并重发" }).hasAttribute("disabled")).toBe(true);
    expect(screen.getByRole("menuitem", { name: "重试发送" }).hasAttribute("disabled")).toBe(true);
    unmountBubble();

    // 3) R4-1 & R4-4 UI: ChatView passes deliveryIntent: "offline_only" for local+channel=null and handles committed_interrupted / replaced_status_pending cleanly
    const toast = vi.fn();
    const replaceUndeliveredMessage = vi
      .fn()
      .mockResolvedValueOnce({ outcome: "committed_interrupted", reason: "替换提交期间会话中断，请解锁确认" })
      .mockResolvedValueOnce({ outcome: "replaced_status_pending", newId: 888, reason: "状态同步重试中，请稍候" });
    const importedLocalMsg: Message = {
      id: 410,
      contactId: 1,
      groupId: null,
      direction: "out",
      body: "历史导入本地草稿",
      msgId: "m-imp-410",
      blocks: ["B410"],
      signatureOk: true,
      status: "local",
      senderFpr: MY_FPR,
      channel: null,
      createdAt: 7000,
    };
    const chatStore = makeBaseStore({
      toast,
      relayStatus: "online",
      replaceUndeliveredMessage,
      messages: { "1": [importedLocalMsg] },
    });
    mockUseStore.mockReturnValue(chatStore);
    render(<ChatView contact={chatStore.contacts[0]} input="" setInput={vi.fn()} historySyncOpen={false} />);

    fireEvent.click(screen.getByRole("button", { name: "更多消息操作" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "修改并重新生成" }));
    fireEvent.click(screen.getByRole("button", { name: "重新生成密文" }));
    await waitFor(() => expect(replaceUndeliveredMessage).toHaveBeenCalledTimes(1));
    expect(replaceUndeliveredMessage).toHaveBeenNthCalledWith(
      1,
      importedLocalMsg,
      "历史导入本地草稿",
      undefined,
      { deliveryIntent: "offline_only" },
    );
    // committed_interrupted closes compose (NOT treated as rejected!) and surfaces warning toast
    await waitFor(() => expect(screen.queryByTestId("replace-honest-notice")).toBeNull());
    expect(toast).toHaveBeenCalledWith(expect.stringContaining("会话中断"), "error");

    // Second invocation returning replaced_status_pending also closes compose cleanly
    fireEvent.click(screen.getByRole("button", { name: "更多消息操作" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "修改并重新生成" }));
    fireEvent.click(screen.getByRole("button", { name: "重新生成密文" }));
    await waitFor(() => expect(replaceUndeliveredMessage).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByTestId("replace-honest-notice")).toBeNull());
    expect(toast).toHaveBeenCalledWith(expect.stringContaining("状态同步重试中"), "error");
  });
});
