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

import { AppInner } from "../App";
import AddContactModal from "../components/AddContactModal";
import ServerModal from "../components/ServerModal";
import Sidebar from "../components/Sidebar";

const MY_FPR = "a".repeat(40);
const RELAY_URL = "wss://relay.example.test";

function makeStore(overrides: Record<string, unknown> = {}) {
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
    view: null,
    setView: vi.fn(),
    toast: vi.fn(),
    lock: vi.fn(),
    updates: null,
    identity: {
      name: "Alice",
      email: "alice@example.com",
      publicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfake\n-----END PGP PUBLIC KEY BLOCK-----",
      privateKey: "priv",
      fingerprint: MY_FPR,
      curve: "curve25519",
      hasPassphrase: false,
      createdAt: 1_750_000_000_000,
    },
    myBundleHash: "b".repeat(64),
    pqAnchor: null,
    pqFpr: null,
    contacts: [],
    groups: [],
    messages: {},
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
    relayStatus: "disconnected",
    relayUrl: "",
    relaySecret: "",
    relayServerName: "",
    relayError: null,
    relayConnGen: 0,
    relayHidden: false,
    relayServerHidden: null,
    relayDirectoryEnabled: null,
    relayVisibilityBusy: false,
    relayBlobBypass: null,
    relayQueueStats: null,
    relayQueueStatsUpdatedAt: null,
    refreshRelayQueueStats: undefined,
    getRelayHiddenForUrl: () => false,
    setRelayHidden: vi.fn().mockResolvedValue(true),
    probeRelay: vi.fn(),
    connectRelay: vi.fn(),
    disconnectRelay: vi.fn(),
    addContactFromKey: vi.fn(),
    addContactByFingerprint: vi.fn(),
    addContactFromRelayDirectory: vi.fn(),
    listRelayDirectory: vi.fn().mockResolvedValue({ enabled: true, total: 0, hasMore: false, members: [] }),
    readWatermarks: {},
    readWatermarksReady: true,
    markConversationRead: vi.fn(),
    recordBackfilledUnread: vi.fn(),
    isHistorySyncedMessageId: () => false,
    ...overrides,
  };
}

function openDialogCount(): number {
  return document.querySelectorAll("dialog[open]").length;
}

beforeEach(() => {
  vi.clearAllMocks();
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("连接引导：首次进入三入口与单模态衔接", () => {
  it("首次无会话时在桌面 Landing 与窄屏侧栏均展示收到邀请、我来建中继、离线交换三个入口，并直达对应 Tab 且维持单模态", () => {
    mockUseStore.mockReturnValue(makeStore());
    render(<AppInner />);

    // 桌面主区和侧栏（窄屏下主区隐藏）均提供清晰可操作的三个入口
    const landingPaths = within(screen.getByTestId("landing-first-entry-paths"));
    const sidebarPaths = within(screen.getByTestId("sidebar-first-entry-paths"));
    for (const scope of [landingPaths, sidebarPaths]) {
      expect(scope.getByRole("button", { name: /我有朋友发来的邀请/ })).toBeTruthy();
      expect(scope.getByRole("button", { name: /我来建私人中继/ })).toBeTruthy();
      expect(scope.getByRole("button", { name: /先离线发密文/ })).toBeTruthy();
    }

    // 1) 收到邀请 -> 打开加入加密房间
    fireEvent.click(screen.getByTestId("sidebar-entry-invite"));
    expect(openDialogCount()).toBe(1);
    expect(screen.getByRole("dialog", { name: "接受邀请" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "关闭" }));
    expect(openDialogCount()).toBe(0);

    // 2) 我来建中继 -> 直接打开 ServerModal 的「部署 Workers 中继」Tab（两个入口均不再承诺部署用时或免费）
    expect(screen.getByTestId("landing-entry-deploy-relay").textContent).not.toMatch(/分钟|免费/);
    expect(screen.getByTestId("sidebar-entry-deploy-relay").textContent).not.toMatch(/分钟|免费/);
    fireEvent.click(screen.getByTestId("landing-entry-deploy-relay"));
    expect(openDialogCount()).toBe(1);
    const deployTab = screen.getByRole("tab", { name: /部署 Workers 中继/ });
    expect(deployTab.getAttribute("aria-selected")).toBe("true");
    expect(deployTab.textContent).not.toMatch(/1 分钟|分钟|免费/);
    fireEvent.click(screen.getByRole("tab", { name: /连接私人中继/ }));
    const goDeployBtn = screen.getByRole("button", { name: /前往部署 Workers 中继/ });
    expect(goDeployBtn.textContent).not.toMatch(/1 分钟|分钟|免费/);
    fireEvent.click(screen.getByRole("button", { name: "关闭" }));
    expect(openDialogCount()).toBe(0);

    // 3) 离线交换 -> 直接打开 AddContactModal 的「粘贴公钥」Tab
    fireEvent.click(screen.getByTestId("sidebar-entry-offline"));
    expect(openDialogCount()).toBe(1);
    expect(screen.getByRole("tab", { name: "粘贴公钥" }).getAttribute("aria-selected")).toBe("true");
  });

  it("已有会话时 Landing 恢复原有加入加密房间与添加联系人按钮", () => {
    mockUseStore.mockReturnValue(
      makeStore({
        contacts: [
          {
            id: 1,
            name: "Bob",
            publicKey: "pub",
            fingerprint: "c".repeat(40),
            verified: true,
            createdAt: 1_750_000_000_000,
          },
        ],
      }),
    );
    render(<AppInner />);
    const mainPane = within(screen.getByRole("main"));
    expect(screen.queryByTestId("landing-first-entry-paths")).toBeNull();
    expect(screen.queryByTestId("sidebar-first-entry-paths")).toBeNull();
    expect(mainPane.getByRole("button", { name: "接受邀请" })).toBeTruthy();
    expect(mainPane.getByRole("button", { name: "添加联系人" })).toBeTruthy();
  });

  it("连接前展示元数据说明；连接后按目录开关分别引导同中继成员或指纹查找并保持单模态", async () => {
    // 目录开启 -> 引导「浏览同中继成员」直达 directory tab
    mockUseStore.mockReturnValue(
      makeStore({
        relayStatus: "online",
        relayUrl: RELAY_URL,
        relaySecret: "sec-1",
        relayServerName: "MyRelay",
        relayDirectoryEnabled: true,
      }),
    );
    const { rerender, unmount } = render(<AppInner />);
    fireEvent.click(document.querySelector<HTMLButtonElement>(".relay-action")!);
    expect(openDialogCount()).toBe(1);
    expect(screen.queryByTestId("relay-metadata-notice")).toBeNull();
    expect(screen.getByTestId("relay-guide-directory-btn")).toBeTruthy();
    fireEvent.click(screen.getByTestId("relay-guide-invite-btn"));
    expect(screen.getByTestId("relay-qr-card")).toBeTruthy();

    fireEvent.click(screen.getByTestId("relay-guide-directory-btn"));
    expect(openDialogCount()).toBe(1);
    expect(screen.getByRole("dialog", { name: "添加联系人" })).toBeTruthy();
    expect(screen.getByRole("tab", { name: "同中继成员" }).getAttribute("aria-selected")).toBe("true");
    fireEvent.click(screen.getByRole("button", { name: "关闭" }));

    // 目录关闭 -> 引导「按指纹查找」与「复制我的指纹」直达 lookup tab
    mockUseStore.mockReturnValue(
      makeStore({
        relayStatus: "online",
        relayUrl: RELAY_URL,
        relaySecret: "sec-1",
        relayServerName: "PrivateRelay",
        relayDirectoryEnabled: false,
      }),
    );
    rerender(<AppInner />);
    fireEvent.click(document.querySelector<HTMLButtonElement>(".relay-action")!);
    expect(openDialogCount()).toBe(1);
    expect(screen.getByTestId("relay-connected-guide").textContent).toContain("此中继已关闭成员目录");
    expect(screen.getByRole("button", { name: "复制我的指纹" })).toBeTruthy();
    fireEvent.click(screen.getByTestId("relay-guide-lookup-btn"));
    expect(openDialogCount()).toBe(1);
    expect(screen.getByRole("dialog", { name: "添加联系人" })).toBeTruthy();
    expect(screen.getByRole("tab", { name: "按指纹查找" }).getAttribute("aria-selected")).toBe("true");
    unmount();

    // AddContactModal 内目录返回关闭时提供一键「去按指纹查找」按钮
    const listRelayDirectory = vi.fn().mockResolvedValue({
      enabled: false,
      total: 0,
      hasMore: false,
      members: [],
    });
    mockUseStore.mockReturnValue(
      makeStore({
        relayStatus: "online",
        relayUrl: RELAY_URL,
        relayConnGen: 2,
        listRelayDirectory,
      }),
    );
    render(<AddContactModal onClose={vi.fn()} onAdded={vi.fn()} initialMode="directory" />);
    const goLookup = await screen.findByTestId("directory-disabled-lookup-btn");
    expect(screen.getByTestId("directory-closed-guide").textContent).toContain("此中继已关闭成员目录");
    fireEvent.click(goLookup);
    await waitFor(() =>
      expect(screen.getByRole("tab", { name: "按指纹查找" }).getAttribute("aria-selected")).toBe("true"),
    );
  });
});

describe("断网重连四态 UI 测试（Sidebar + ServerModal）", () => {
  it("准确切换 disconnected -> connecting -> online -> error -> connecting -> online 四态并同步按钮、元数据与错误反馈", () => {
    const connectRelay = vi.fn();
    const disconnectRelay = vi.fn();
    const base = {
      relayUrl: RELAY_URL,
      relaySecret: "sec-1",
      relayServerName: "HomeRelay",
      connectRelay,
      disconnectRelay,
    };

    const renderBoth = (stateOverrides: Record<string, unknown>) => {
      mockUseStore.mockReturnValue(makeStore({ ...base, ...stateOverrides }));
      return (
        <>
          <Sidebar onAddContact={vi.fn()} onCreateRoom={vi.fn()} onServerSettings={vi.fn()} onJoin={vi.fn()} />
          <ServerModal onClose={vi.fn()} />
        </>
      );
    };

    // 1) disconnected（未连接）
    const { rerender } = render(renderBoth({ relayStatus: "disconnected", relayError: null }));
    const relayFooter = () => document.querySelector<HTMLButtonElement>(".relay-action")!;
    expect(relayFooter().dataset.relayStatus).toBe("disconnected");
    expect(relayFooter().textContent).toContain("未连接");
    expect(screen.getByTestId("relay-status-banner").dataset.status).toBe("disconnected");
    expect(screen.getByTestId("relay-status-banner").textContent).toContain("未连接私人中继");
    expect(screen.getByTestId("relay-metadata-notice").textContent).toContain("中继可见");
    expect(screen.getByTestId("relay-metadata-notice").textContent).toContain("包括从独立房间加入通讯录的联系人");
    expect(screen.getByTestId("relay-metadata-notice").textContent).toContain("中继不可见");
    expect(screen.queryByTestId("relay-connected-guide")).toBeNull();
    expect(screen.getByRole("button", { name: "连接私人中继" }).hasAttribute("disabled")).toBe(false);

    // 2) connecting（连接中）
    rerender(renderBoth({ relayStatus: "connecting", relayError: null }));
    expect(relayFooter().dataset.relayStatus).toBe("connecting");
    expect(relayFooter().textContent).toContain("连接中");
    expect(screen.getByTestId("relay-status-banner").dataset.status).toBe("connecting");
    expect(screen.getByTestId("relay-status-banner").textContent).toContain("正在连接");
    expect(screen.getByRole("button", { name: "取消连接" })).toBeTruthy();
    expect(screen.getByTestId("relay-metadata-notice")).toBeTruthy();
    expect(screen.queryByTestId("relay-connected-guide")).toBeNull();

    // 3) online（已连接）并展开二维码
    rerender(
      renderBoth({
        relayStatus: "online",
        relayError: null,
        relayDirectoryEnabled: true,
      }),
    );
    expect(relayFooter().dataset.relayStatus).toBe("online");
    expect(relayFooter().textContent).toContain("HomeRelay");
    expect(screen.getByTestId("relay-status-banner").dataset.status).toBe("online");
    expect(screen.getByTestId("relay-status-banner").textContent).toContain("已连接：HomeRelay");
    expect(screen.queryByTestId("relay-metadata-notice")).toBeNull();
    expect(screen.getByTestId("relay-connected-guide")).toBeTruthy();
    expect(screen.getByRole("button", { name: "断开连接" })).toBeTruthy();
    fireEvent.click(screen.getByTestId("relay-guide-invite-btn"));
    expect(screen.getByTestId("relay-qr-card")).toBeTruthy();

    // 4) error（真实 store 契约：relayStatus="disconnected" + relayError 非空）：错误横幅、警告文字、收起旧二维码、重新开放重连按钮
    rerender(
      renderBoth({
        relayStatus: "disconnected",
        relayError: "WebSocket 握手失败，请检查网络",
      }),
    );
    expect(relayFooter().dataset.relayStatus).toBe("error");
    expect(relayFooter().textContent).toContain("连接失败");
    expect(relayFooter().title).toContain("WebSocket 握手失败");
    expect(screen.getByTestId("relay-status-banner").dataset.status).toBe("error");
    expect(screen.getByTestId("relay-status-banner").textContent).toContain("连接失败");
    expect(screen.getByRole("alert").textContent).toContain("WebSocket 握手失败");
    expect(screen.queryByTestId("relay-qr-card")).toBeNull();
    expect(screen.queryByTestId("relay-connected-guide")).toBeNull();
    expect(screen.getByTestId("relay-metadata-notice")).toBeTruthy();
    const retryBtn = screen.getByRole("button", { name: "连接私人中继" });
    expect(retryBtn.hasAttribute("disabled")).toBe(false);
    fireEvent.click(retryBtn);
    expect(connectRelay).toHaveBeenCalledTimes(1);

    // 5) 重连中保留上次错误细节提示 -> 连接成功后自动清除残留错误
    rerender(renderBoth({ relayStatus: "connecting", relayError: "上次连接超时，正在重连" }));
    expect(relayFooter().dataset.relayStatus).toBe("connecting");
    expect(screen.getByTestId("relay-status-banner").dataset.status).toBe("connecting");
    expect(screen.getByRole("alert").textContent).toContain("上次连接超时");

    rerender(renderBoth({ relayStatus: "connecting", relayError: null }));
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByTestId("relay-status-banner").dataset.status).toBe("connecting");

    rerender(
      renderBoth({
        relayStatus: "online",
        relayError: "陈旧错误不应在在线态展示",
        relayDirectoryEnabled: false,
      }),
    );
    expect(relayFooter().dataset.relayStatus).toBe("online");
    expect(screen.getByTestId("relay-status-banner").dataset.status).toBe("online");
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByTestId("relay-qr-card")).toBeNull();
    expect(screen.getByTestId("relay-connected-guide").textContent).toContain("此中继已关闭成员目录");
  });
});
