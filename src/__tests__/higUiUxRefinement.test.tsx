// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import App from "../App";
import SettingsView from "../components/SettingsView";
import ContactDetail from "../components/ContactDetail";
import ChatView from "../components/ChatView";
import MessageBubble from "../components/MessageBubble";
import Sidebar from "../components/Sidebar";
import ImageLightbox from "../components/ImageLightbox";
import UnlockModal from "../components/UnlockModal";
import Onboarding from "../components/Onboarding";
import UpdatePanel from "../components/UpdatePanel";
import AddContactModal from "../components/AddContactModal";
import CreateRoomModal from "../components/CreateRoomModal";
import GroupDetail from "../components/GroupDetail";
import RoomWaitingView, { RoomInfo } from "../components/RoomWaitingView";
import ServerModal from "../components/ServerModal";
import { ContextMenu, Modal, ModalSuspendProvider, Switch, ToastQueueProvider, Toasts } from "../components/common";
import { copyText, openExternalUrl } from "../lib/platform";
import * as imageCompress from "../lib/imageCompress";
import { encodeAttachmentMessage } from "../lib/fileTransfer";
import { PIGEON_GITHUB_REPO } from "../lib/roomInvite";
import { useStore } from "../lib/store";
import type { Contact, Message } from "../lib/types";

vi.mock("../lib/store", () => ({
  StoreProvider: ({ children }: React.PropsWithChildren) => children,
  useStore: vi.fn(),
}));

vi.mock("../lib/platform", async (original) => ({
  ...(await original<typeof import("../lib/platform")>()),
  copyText: vi.fn().mockResolvedValue(undefined),
  openExternalUrl: vi.fn().mockResolvedValue(undefined),
  saveTextFile: vi.fn().mockResolvedValue(null),
  pickTextFile: vi.fn().mockResolvedValue(null),
}));

function mockMatchMedia(matchesDesktop: boolean) {
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    configurable: true,
    value: vi.fn((query: string) => ({
      matches: query.includes("1200px") ? matchesDesktop : false,
      media: query,
      onchange: null,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      addListener: vi.fn(),
      removeListener: vi.fn(),
      dispatchEvent: vi.fn(),
    })),
  });
}

function makeBaseStore(overrides: Record<string, unknown> = {}) {
  return {
    ready: true,
    initState: "ready",
    initError: null,
    retryInit: vi.fn(),
    pendingWipeUnbound: false,
    dismissStalePendingWipe: vi.fn(),
    hasIdentity: true,
    unlocked: true,
    gateHasPassphrase: true,
    identity: {
      name: "林岚",
      email: "lin@example.org",
      fingerprint: "a".repeat(40),
      publicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----",
      privateKey: "",
    },
    view: null,
    setView: vi.fn(),
    lock: vi.fn(),
    toast: vi.fn(),
    toasts: [],
    contacts: [
      {
        id: 1,
        name: "秘密联系人",
        fingerprint: "b".repeat(40),
        publicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nbob\n-----END PGP PUBLIC KEY BLOCK-----",
        verified: true,
        createdAt: 1000,
      },
      {
        id: 2,
        name: "周明",
        fingerprint: "c".repeat(40),
        publicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nzhou\n-----END PGP PUBLIC KEY BLOCK-----",
        verified: false,
        createdAt: 900,
      },
    ] as Contact[],
    groups: [],
    roomEndpoints: [],
    roomRuntimes: {},
    partials: [],
    messages: {},
    onlineFprs: [],
    fileTransfers: {},
    relayStatus: "disconnected",
    relayUrl: "",
    relaySecret: "",
    relayError: null,
    relayServerName: "",
    relayDiscoverable: true,
    relayDirectoryEnabled: false,
    relayDeviceSyncEnabled: false,
    relayDeviceCount: 1,
    relayDevices: [],
    deviceId: "dev_test_01",
    deviceName: "测试本机",
    settings: {
      blockSize: 1200,
      autoLockMinutes: 15,
      autoCheckUpdates: false,
      ignoredUpdateVersion: "",
      syncSmallImages: true,
    },
    wipeProtection: { hasWipePassphrase: false, failedWipeLimit: 0, failedUnlockCount: 0 },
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
    pqFpr: "p".repeat(64),
    pqAnchor: "q".repeat(64),
    myOrg: null,
    endpointsForContact: () => [],
    endpointForContact: () => undefined,
    endpointForGroup: () => undefined,
    contactSecurity: () => ({ pqActive: true, pqAnchor: "r".repeat(64), revoked: null, orgCert: null }),
    setContactVerified: vi.fn(),
    renameContact: vi.fn(),
    deleteContact: vi.fn(),
    setSetting: vi.fn().mockResolvedValue(undefined),
    changePass: vi.fn(),
    wipeData: vi.fn(),
    rotateKeys: vi.fn(),
    selfRevoke: vi.fn(),
    revokeContact: vi.fn().mockResolvedValue(undefined),
    createOrg: vi.fn(),
    issueCertTo: vi.fn(),
    exportFullBackup: vi.fn(),
    setWipePassphrase: vi.fn(),
    clearWipePassphrase: vi.fn(),
    setFailedWipeLimit: vi.fn(),
    refreshRelayDevices: vi.fn().mockResolvedValue(undefined),
    renameRelayDevice: vi.fn(),
    revokeRelayDevice: vi.fn(),
    requestHistorySync: vi.fn(),
    connectRelay: vi.fn(),
    disconnectRelay: vi.fn(),
    createGroup: vi.fn(),
    joinRoomEndpoint: vi.fn(),
    reconnectRoomEndpoint: vi.fn(),
    sendMessage: vi.fn().mockResolvedValue(undefined),
    sendGroupMessage: vi.fn().mockResolvedValue(undefined),
    sendAttachment: vi.fn().mockResolvedValue(undefined),
    retryMessage: vi.fn(),
    receiveCiphertext: vi.fn().mockResolvedValue(undefined),
    importEncryptedFile: vi.fn().mockResolvedValue(undefined),
    cancelFileTransfer: vi.fn(),
    saveAttachmentFile: vi.fn(),
    loadAttachmentPreviewUrl: vi.fn(),
    ...overrides,
  };
}

beforeEach(() => {
  sessionStorage.clear();
  localStorage.clear();
  document.title = "密鸽";
  mockMatchMedia(false);
  vi.clearAllMocks();
});

afterEach(() => {
  cleanup();
});

describe("Apple HIG UI/UX 升级回归测试", () => {
  it("单栈 Sheet 调度：CreateRoomModal 内打开 ServerModal 时全场仅存在 1 个打开的 dialog，且关闭后保留原草稿", () => {
    const state = makeBaseStore();
    vi.mocked(useStore).mockReturnValue(state as unknown as ReturnType<typeof useStore>);

    const { rerender } = render(<App />);
    const sidebar = within(screen.getByRole("complementary", { name: "会话列表" }));
    fireEvent.click(sidebar.getByRole("button", { name: "新建房间" }));

    const groupInput = screen.getByLabelText<HTMLInputElement>("群名称");
    fireEvent.change(groupInput, { target: { value: "周末露营" } });
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);

    fireEvent.click(screen.getByRole("button", { name: /部署 \/ 连接私人中继/ }));
    const openDialogs = document.querySelectorAll("dialog[open]");
    expect(openDialogs).toHaveLength(1);
    const serverDialog = screen.getByRole("dialog", { name: /私人中继/ });
    expect(serverDialog).toBeTruthy();

    vi.mocked(useStore).mockReturnValue({
      ...state, relayStatus: "online", relayUrl: "wss://relay.example.test", relayDirectoryEnabled: true,
    } as unknown as ReturnType<typeof useStore>);
    rerender(<App />);
    expect(screen.getByText(/返回「新建房间」/)).toBeTruthy();
    expect(screen.queryByTestId("relay-guide-directory-btn")).toBeNull();
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);
    fireEvent.click(within(serverDialog).getByRole("button", { name: "关闭" }));
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);
    expect(screen.getByRole("dialog", { name: "新建房间" })).toBeTruthy();
    expect(screen.getByLabelText<HTMLInputElement>("群名称").value).toBe("周末露营");
  });

  it("Modal 脏表单关闭保护与 ⌘. 取消快捷键", () => {
    const onClose = vi.fn();
    const state = makeBaseStore();
    vi.mocked(useStore).mockReturnValue(state as unknown as ReturnType<typeof useStore>);

    const { rerender } = render(
      <Modal title="编辑资料" onClose={onClose} dirty>
        <p>有未保存修改</p>
      </Modal>,
    );

    const dialog = screen.getByRole("dialog", { name: "编辑资料" });
    fireEvent.keyDown(dialog, { key: ".", metaKey: true });
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.getByText("有未保存的输入，确定放弃并关闭吗？")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "继续编辑" }));
    expect(screen.queryByText("有未保存的输入，确定放弃并关闭吗？")).toBeNull();
    expect(onClose).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "关闭" }));
    fireEvent.click(screen.getByRole("button", { name: "放弃并关闭" }));
    expect(onClose).toHaveBeenCalledTimes(1);

    onClose.mockClear();
    rerender(
      <Modal title="编辑资料" onClose={onClose} dirty={false}>
        <p>已保存</p>
      </Modal>,
    );
    fireEvent.keyDown(screen.getByRole("dialog", { name: "编辑资料" }), { key: ".", metaKey: true });
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("SettingsView 五分组键盘切换、吊销联系人二次确认、UpdatePanel GitHub 入口与锁屏清理标签记忆", async () => {
    const revokeContact = vi.fn().mockResolvedValue(undefined);
    const state = makeBaseStore({ revokeContact });
    vi.mocked(useStore).mockReturnValue(state as unknown as ReturnType<typeof useStore>);

    const { rerender } = render(<SettingsView />);
    const identityTab = screen.getByRole("tab", { name: "身份与备份" });
    expect(identityTab.getAttribute("aria-selected")).toBe("true");

    // 键盘导航至第 4 组「高级密码学与传输」
    fireEvent.keyDown(identityTab, { key: "ArrowDown" });
    expect(screen.getByRole("tab", { name: "锁定与数据保护" }).getAttribute("aria-selected")).toBe("true");
    fireEvent.click(screen.getByRole("tab", { name: "高级密码学与传输" }));
    expect(sessionStorage.getItem("pigeon.settings.lastTab")).toBe("advanced");

    // 吊销联系人必须弹出二次确认，确认前不得调用 revokeContact
    const select = screen.getByLabelText("联系人");
    fireEvent.change(select, { target: { value: "1" } });
    fireEvent.change(screen.getByLabelText("原因"), { target: { value: "离职" } });
    fireEvent.click(screen.getByRole("button", { name: "吊销" }));
    expect(revokeContact).not.toHaveBeenCalled();
    expect(screen.getByText("吊销联系人「秘密联系人」？")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "吊销联系人" }));
    await waitFor(() => expect(revokeContact).toHaveBeenCalledWith(1, "离职"));

    // 切至「版本与危险操作」验证 GitHub 仓库入口
    fireEvent.click(screen.getByRole("tab", { name: "版本与危险操作" }));
    fireEvent.click(screen.getByRole("button", { name: "GitHub 仓库" }));
    expect(openExternalUrl).toHaveBeenCalledWith(PIGEON_GITHUB_REPO);

    // 锁定后立即清理 sessionStorage 标签记忆
    vi.mocked(useStore).mockReturnValue(makeBaseStore({ unlocked: false }) as unknown as ReturnType<typeof useStore>);
    rerender(<SettingsView />);
    expect(sessionStorage.getItem("pigeon.settings.lastTab")).toBeNull();
  });

  it("ContactDetail 在宽屏（>=1200px）渲染非模态 Inspector 检查器且无冗余底部「完成」按钮，窄屏回退为抽屉弹窗", () => {
    const state = makeBaseStore();
    vi.mocked(useStore).mockReturnValue(state as unknown as ReturnType<typeof useStore>);
    const contact = state.contacts[0];

    mockMatchMedia(true);
    const { unmount } = render(<ContactDetail contact={contact} onClose={vi.fn()} />);
    expect(screen.getByRole("complementary", { name: "联系人详情" })).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByRole("button", { name: "完成" })).toBeNull();
    unmount();

    mockMatchMedia(false);
    render(<ContactDetail contact={contact} onClose={vi.fn()} />);
    expect(screen.getByRole("dialog", { name: "联系人详情" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "完成" })).toBeNull();
  });

  it("ChatView 3 分钟消息聚类、在线/离线自适应工具栏，且统一使用「私人中继」文案", () => {
    const contact = makeBaseStore().contacts[0];
    const baseTime = 1_700_000_000_000;
    const msgs: Message[] = [
      { id: 1, contactId: 1, groupId: null, direction: "in", body: "第一条", blocks: ["B1"], signatureOk: true, status: "sent", senderFpr: contact.fingerprint, createdAt: baseTime, msgId: "m1" },
      { id: 2, contactId: 1, groupId: null, direction: "in", body: "第二条", blocks: ["B2"], signatureOk: true, status: "sent", senderFpr: contact.fingerprint, createdAt: baseTime + 30_000, msgId: "m2" },
      { id: 3, contactId: 1, groupId: null, direction: "in", body: "第三条", blocks: ["B3"], signatureOk: true, status: "sent", senderFpr: contact.fingerprint, createdAt: baseTime + 60_000, msgId: "m3" },
      { id: 4, contactId: 1, groupId: null, direction: "in", body: "五分钟后", blocks: ["B4"], signatureOk: true, status: "sent", senderFpr: contact.fingerprint, createdAt: baseTime + 360_000, msgId: "m4" },
    ];

    // 在线状态：工具栏收拢「密文工具」，文案为「私人中继」
    const onlineState = makeBaseStore({
      relayStatus: "online",
      messages: { "1": msgs },
    });
    vi.mocked(useStore).mockReturnValue(onlineState as unknown as ReturnType<typeof useStore>);
    const { container, rerender } = render(<ChatView contact={contact} input="" setInput={vi.fn()} />);

    const grouped = Array.from(container.querySelectorAll("article.message")).map((el) => el.getAttribute("data-grouped"));
    expect(grouped).toEqual(["first", "middle", "last", "single"]);
    expect(container.textContent).toContain("私人中继");
    expect(container.textContent).not.toContain("经典中继");
    expect(screen.getByRole("button", { name: "更多密文工具" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "粘贴密文" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "更多密文工具" }));
    expect(screen.getByRole("menuitem", { name: "粘贴密文块" })).toBeTruthy();
    expect(screen.getByRole("menuitem", { name: /导入 .pigeon-file 密文文件/ })).toBeTruthy();

    // 离线状态：直接展开「粘贴密文」「导入密文文件」
    const offlineState = makeBaseStore({
      relayStatus: "disconnected",
      messages: { "1": msgs },
    });
    vi.mocked(useStore).mockReturnValue(offlineState as unknown as ReturnType<typeof useStore>);
    rerender(<ChatView contact={contact} input="" setInput={vi.fn()} />);
    expect(screen.getByRole("button", { name: "粘贴密文" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "导入密文文件" })).toBeTruthy();
  });

  it("MessageBubble 悬浮复制正文与右键上下文菜单（含查看加密与签名状态）", async () => {
    const state = makeBaseStore();
    vi.mocked(useStore).mockReturnValue(state as unknown as ReturnType<typeof useStore>);
    const msg: Message = {
      id: 10,
      contactId: 1,
      groupId: null,
      direction: "in",
      body: "密文核验正文",
      blocks: ["-----BEGIN PIGEON MESSAGE-----\nXYZ\n-----END PIGEON MESSAGE-----"],
      signatureOk: true,
      status: "sent",
      senderFpr: "b".repeat(40),
      createdAt: Date.now(),
      msgId: "m10",
    };

    const { container } = render(<MessageBubble message={msg} isDirectChat />);
    fireEvent.click(screen.getByRole("button", { name: "复制正文" }));
    await waitFor(() => expect(copyText).toHaveBeenCalledWith("密文核验正文"));

    const article = container.querySelector("article.message") as HTMLElement;
    fireEvent.contextMenu(article, { clientX: 120, clientY: 120 });
    const menu = screen.getByRole("menu", { name: "消息操作" });
    expect(within(menu).getByRole("menuitem", { name: "复制正文" })).toBeTruthy();

    fireEvent.click(within(menu).getByRole("menuitem", { name: "查看加密与签名状态" }));
    expect(state.toast).toHaveBeenCalledWith(expect.stringContaining("发送者端到端签名已通过本机验证"), "info");
  });

  it("Sidebar 未读角标、键盘上下导航与右键标为已读菜单", () => {
    const state = makeBaseStore();
    const onMarkRead = vi.fn();
    vi.mocked(useStore).mockReturnValue(state as unknown as ReturnType<typeof useStore>);

    render(
      <Sidebar
        onAddContact={vi.fn()}
        onCreateRoom={vi.fn()}
        onJoin={vi.fn()}
        onServerSettings={vi.fn()}
        unreadCounts={{ "chat:1": 3 }}
        onMarkRead={onMarkRead}
      />,
    );

    expect(screen.getByLabelText("3 条未读消息")).toBeTruthy();

    const firstConv = screen.getByRole("button", { name: /秘密联系人/ });
    const secondConv = screen.getByRole("button", { name: /周明/ });
    firstConv.focus();
    fireEvent.keyDown(firstConv, { key: "ArrowDown" });
    expect(document.activeElement).toBe(secondConv);

    fireEvent.contextMenu(firstConv, { clientX: 80, clientY: 100 });
    const menu = screen.getByRole("menu", { name: "会话操作" });
    fireEvent.click(within(menu).getByRole("menuitem", { name: "标为已读" }));
    expect(onMarkRead).toHaveBeenCalledWith("chat:1");
  });

  it("App 动态窗口标题（锁屏零泄露）与全局快捷键（⌘, / ⌘N / ⇧⌘J / ⇧⌘L 与模态防穿透）", () => {
    const setView = vi.fn();
    const lock = vi.fn();
    const state = makeBaseStore({
      view: { type: "chat", contactId: 1 },
      setView,
      lock,
    });
    vi.mocked(useStore).mockReturnValue(state as unknown as ReturnType<typeof useStore>);

    const { rerender } = render(<App />);
    expect(document.title).toBe("秘密联系人");

    // ⌘, 切换设置
    fireEvent.keyDown(window, { key: ",", metaKey: true });
    expect(setView).toHaveBeenCalledWith({ type: "settings" });

    // ⌘N 打开新建房间；打开期间 ⇧⌘J 不得穿透叠加第二个弹窗
    fireEvent.keyDown(window, { key: "n", metaKey: true });
    expect(screen.getByRole("dialog", { name: "新建房间" })).toBeTruthy();
    fireEvent.keyDown(window, { key: "j", metaKey: true, shiftKey: true });
    expect(screen.queryByRole("dialog", { name: "加入加密房间" })).toBeNull();

    // ⇧⌘L 最高优先级：即使打开弹窗仍可立即锁屏
    fireEvent.keyDown(window, { key: "l", metaKey: true, shiftKey: true });
    expect(lock).toHaveBeenCalledTimes(1);

    // 锁屏后窗口标题必须回退为「密鸽」，绝不泄露联系人名
    vi.mocked(useStore).mockReturnValue(makeBaseStore({
      unlocked: false,
      view: { type: "chat", contactId: 1 },
      toasts: [{ id: 32, kind: "error", text: "秘密联系人发来的附件" }],
    }) as unknown as ReturnType<typeof useStore>);
    rerender(<App />);
    expect(document.title).toBe("密鸽");
    expect(document.body.textContent).not.toContain("秘密联系人");
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("同步审批期间挂起图片预览和键盘拦截，审批关闭后恢复预览", () => {
    vi.mocked(useStore).mockReturnValue(makeBaseStore() as unknown as ReturnType<typeof useStore>);
    const onClose = vi.fn();
    const view = (suspended: boolean) => (
      <ModalSuspendProvider suspended={suspended}>
        <ImageLightbox src="blob:demo" name="sample.png" size={128} sha256={"a".repeat(64)} onSave={vi.fn()} onClose={onClose} />
        {suspended && <Modal title="收到附件取回请求" ignoreGlobalSuspend onClose={vi.fn()}><p>核对请求</p></Modal>}
      </ModalSuspendProvider>
    );
    const { rerender } = render(view(false));
    expect(screen.getByRole("button", { name: "关闭预览" })).toBeTruthy();
    rerender(view(true));
    expect(screen.getAllByRole("dialog")).toHaveLength(1);
    expect(screen.getByRole("dialog", { name: "收到附件取回请求" })).toBeTruthy();
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onClose).not.toHaveBeenCalled();
    rerender(view(false));
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "关闭预览" }));
  });

  it("聊天中损坏的分片不导致白屏，放弃前先聚焦取消并要求确认", async () => {
    const clearPartial = vi.fn().mockResolvedValue(undefined);
    const state = makeBaseStore({
      clearPartial,
      partials: [{ msgId: "P1", contextContactId: 1, total: 3, received: "{" }],
    });
    vi.mocked(useStore).mockReturnValue(state as unknown as ReturnType<typeof useStore>);
    render(<ChatView contact={state.contacts[0]} input="" setInput={vi.fn()} />);
    expect(screen.getByText(/无法核对已收分片/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "放弃" }));
    const dialog = screen.getByRole("dialog", { name: "放弃这条未完成的密文分片？" });
    expect(document.activeElement).toBe(within(dialog).getByRole("button", { name: "取消" }));
    expect(clearPartial).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole("button", { name: "确认放弃" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(clearPartial).toHaveBeenCalledWith("P1");
  });

  it("ImageLightbox 键盘 Focus Trap 与关闭后焦点恢复", () => {
    const onClose = vi.fn();
    const trigger = document.createElement("button");
    trigger.textContent = "打开预览";
    document.body.appendChild(trigger);
    trigger.focus();

    const { unmount } = render(
      <ImageLightbox
        src="blob:demo"
        name="sample.png"
        size={1024}
        sha256={"ab".repeat(32)}
        onSave={vi.fn()}
        onClose={onClose}
      />,
    );

    const dialog = screen.getByRole("dialog", { name: "sample.png" });
    const buttons = Array.from(dialog.querySelectorAll<HTMLButtonElement>("button:not(:disabled)"));
    expect(buttons.length).toBeGreaterThan(2);

    // 末尾按钮按 Tab 应循环回到首个按钮
    buttons[buttons.length - 1].focus();
    fireEvent.keyDown(window, { key: "Tab" });
    expect(document.activeElement).toBe(buttons[0]);

    // 首个按钮按 Shift+Tab 应循环到末尾按钮
    fireEvent.keyDown(window, { key: "Tab", shiftKey: true });
    expect(document.activeElement).toBe(buttons[buttons.length - 1]);

    // ⌘. 关闭，卸载后焦点恢复至原触发按钮
    fireEvent.keyDown(window, { key: ".", metaKey: true });
    expect(onClose).toHaveBeenCalledTimes(1);
    unmount();
    expect(document.activeElement).toBe(trigger);
    trigger.remove();
  });

  it("Toasts 有界队列（最多 2 条）、报错可手动关闭且锁屏立即清零残留", () => {
    const state = makeBaseStore({
      toasts: [
        { id: 1, kind: "info", text: "提示一" },
        { id: 2, kind: "success", text: "提示二" },
        { id: 3, kind: "error", text: "网络发送失败" },
      ],
    });
    vi.mocked(useStore).mockReturnValue(state as unknown as ReturnType<typeof useStore>);

    const { container, rerender } = render(<Toasts />);
    expect(container.querySelectorAll(".toast-item")).toHaveLength(2);
    expect(screen.queryByText("提示一")).toBeNull();
    expect(screen.getByText("提示二")).toBeTruthy();
    expect(screen.getByText("网络发送失败")).toBeTruthy();

    // 锁屏立即清空保留的报错 Toast，防锁屏残留泄露
    vi.mocked(useStore).mockReturnValue(makeBaseStore({ unlocked: false, toasts: [] }) as unknown as ReturnType<typeof useStore>);
    rerender(<Toasts />);
    expect(screen.queryByText("网络发送失败")).toBeNull();

    // 重新解锁并验证手动关闭按钮
    vi.mocked(useStore).mockReturnValue(makeBaseStore({
      unlocked: true,
      toasts: [{ id: 9, kind: "error", text: "可手动关闭的报错" }],
    }) as unknown as ReturnType<typeof useStore>);
    rerender(<Toasts />);
    expect(screen.getByText("可手动关闭的报错")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "关闭提示" }));
    expect(screen.queryByText("可手动关闭的报错")).toBeNull();
  });

  it("Telegram 紧凑气泡：内嵌时间戳与状态、聚类入站 local 不破坏聚类、群聊头像底部锚定、附件与重试按钮完好", async () => {
    const retryMessage = vi.fn().mockResolvedValue(undefined);
    const state = makeBaseStore({ retryMessage });
    vi.mocked(useStore).mockReturnValue(state as unknown as ReturnType<typeof useStore>);

    const now = Date.now();
    const inFirst: Message = {
      id: 101,
      contactId: 1,
      groupId: null,
      direction: "in",
      body: "乖",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: "b".repeat(40),
      createdAt: now,
      msgId: "m101",
    };
    const inLast: Message = {
      id: 102,
      contactId: 1,
      groupId: null,
      direction: "in",
      body: "这不好吧",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: "b".repeat(40),
      createdAt: now + 1000,
      msgId: "m102",
    };
    const outSent: Message = {
      id: 103,
      contactId: 1,
      groupId: null,
      direction: "out",
      body: "收到啦",
      blocks: ["-----BEGIN PIGEON MESSAGE-----\nABC\n-----END PIGEON MESSAGE-----"],
      signatureOk: true,
      status: "sent",
      senderFpr: "a".repeat(40),
      createdAt: now + 2000,
      msgId: "m103",
    };
    const outFailed: Message = {
      id: 104,
      contactId: 1,
      groupId: null,
      direction: "out",
      body: "稍后重发",
      blocks: ["-----BEGIN PIGEON MESSAGE-----\nDEF\n-----END PIGEON MESSAGE-----"],
      signatureOk: true,
      status: "failed",
      senderFpr: "a".repeat(40),
      createdAt: now + 3000,
      msgId: "m104",
    };

    const { container } = render(
      <div>
        <MessageBubble message={inFirst} sender="小明" groupPosition="first" />
        <MessageBubble message={inLast} sender="小明" groupPosition="last" />
        <MessageBubble message={outSent} sender="林岚" groupPosition="single" isDirectChat />
        <MessageBubble message={outFailed} sender="林岚" groupPosition="single" isDirectChat />
      </div>,
    );

    const articles = container.querySelectorAll("article.message");
    expect(articles).toHaveLength(4);

    // 1. 聚类入站（status: "local"）：不产生外部 .message-meta 或 .message-footer-actions 行，元信息内嵌在 .letter 中
    const firstArticle = articles[0] as HTMLElement;
    const lastArticle = articles[1] as HTMLElement;
    expect(firstArticle.querySelector(".message-bubble-wrap")).toBeTruthy();
    expect(firstArticle.querySelector(".letter .bubble-inline-meta")).toBeTruthy();
    expect(firstArticle.querySelector(".message-meta")).toBeNull();
    expect(firstArticle.querySelector(".message-footer-actions")).toBeNull();
    expect(lastArticle.querySelector(".letter .bubble-inline-meta")).toBeTruthy();
    expect(lastArticle.querySelector(".message-footer-actions")).toBeNull();

    // 2. 群聊聚类（A4 / L2）：发送者名称与头像统一锚定在组首 first（顶对齐气泡），组尾 last 使用占位槽
    expect(firstArticle.getAttribute("data-group-chat")).toBe("true");
    expect(firstArticle.querySelector(".message-sender")?.textContent).toBe("小明");
    expect(firstArticle.querySelector(".avatar")).toBeTruthy();
    expect(firstArticle.querySelector(".message-avatar-slot")).toBeNull();
    expect(lastArticle.querySelector(".message-sender")).toBeNull();
    expect(lastArticle.querySelector(".avatar")).toBeNull();
    expect(lastArticle.querySelector(".message-avatar-slot")).toBeTruthy();

    // 3. VerifiedShieldBadge 仍在内嵌元信息内且可点击展开 tooltip
    const shieldBtns = screen.getAllByRole("button", { name: "已验证签名" });
    expect(shieldBtns).toHaveLength(2);
    fireEvent.click(shieldBtns[0]);
    const tooltips = screen.getAllByRole("tooltip");
    expect(tooltips[0].getAttribute("data-open")).toBe("true");

    // 4. 出站已发送消息：时间与勾选状态图标内嵌于气泡右下角（保留 aria-label="已发送"，不冗余展示文字标签），密文面板保留在下方
    const sentArticle = articles[2] as HTMLElement;
    const sentMeta = sentArticle.querySelector(".letter .bubble-inline-meta") as HTMLElement;
    expect(sentMeta).toBeTruthy();
    expect(within(sentMeta).getByLabelText("已发送")).toBeTruthy();
    expect(within(sentMeta).queryByText("已发送")).toBeNull();
    expect(sentArticle.querySelector(".cipher-panel")).toBeTruthy();
    expect(sentArticle.querySelector(".message-footer-actions")).toBeNull();

    // 5. 出站失败消息：气泡内显示「发送失败」标签，外部仅渲染 .message-footer-actions 重试按钮与密文面板
    const failedArticle = articles[3] as HTMLElement;
    expect(within(failedArticle.querySelector(".letter .bubble-inline-meta") as HTMLElement).getByText("发送失败")).toBeTruthy();
    const retryBtn = within(failedArticle.querySelector(".message-footer-actions") as HTMLElement).getByRole("button", {
      name: "重试",
    });
    fireEvent.click(retryBtn);
    await waitFor(() => expect(retryMessage).toHaveBeenCalledWith(outFailed));
  });

  it("H1, H2, H3, H4, U1, U3, U5, U7, M-1, M-3 & L2: enforces HIG red-lines, single-stack history sync, primary CTA uniqueness, reduced-motion jump, settings IA, and cancelled upload UX", async () => {
    // 1. H1: Single-profile UnlockModal hides profile pill; multi-profile Onboarding menu shows anonymous slots ONLY
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        unlocked: false,
        profiles: [{ id: "default", label: "真实秘密姓名", fingerprintPrefix: "deadbeef12345678", createdAt: 1, lastUsedAt: 1 }],
        activeProfileId: "default",
        switchProfile: vi.fn(),
        createProfile: vi.fn(),
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { unmount: unmountUnlock } = render(<UnlockModal />);
    expect(screen.queryByTestId("unlock-active-profile")).toBeNull();
    expect(document.body.textContent).not.toContain("真实秘密姓名");
    expect(document.body.textContent).not.toContain("DEADBEEF");
    unmountUnlock();

    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        hasIdentity: false,
        unlocked: false,
        profiles: [
          { id: "default", label: "秘密甲", fingerprintPrefix: "aaaaaaaa11111111", createdAt: 1, lastUsedAt: 1 },
          { id: "p2", label: "秘密乙", fingerprintPrefix: "bbbbbbbb22222222", createdAt: 2, lastUsedAt: 2 },
          { id: "p3", label: "新建空槽", fingerprintPrefix: null, createdAt: 3, lastUsedAt: 3 },
        ],
        activeProfileId: "p3",
        switchProfile: vi.fn(),
        createIdentity: vi.fn(),
        importIdentityFlow: vi.fn(),
        importFullBackup: vi.fn(),
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { unmount: unmountOnboarding } = render(<Onboarding />);
    fireEvent.click(screen.getByTestId("onboarding-switch-profile-btn"));
    expect(screen.getByTestId("onboarding-profile-option-default").textContent).toContain("身份 1");
    expect(screen.getByTestId("onboarding-profile-option-p2").textContent).toContain("身份 2");
    expect(document.body.textContent).not.toContain("秘密甲");
    expect(document.body.textContent).not.toContain("秘密乙");
    expect(document.body.textContent).not.toContain("AAAAAAAA");
    unmountOnboarding();

    // 2. H2, H4, U7 & M-3: SettingsView ConfirmDialog blocks Enter implicit submit, <=1 Primary CTA per tab, media controls in Tab 4, and 8-gen cap confirm
    const clearWipePassphrase = vi.fn().mockResolvedValue(undefined);
    const rotateKeys = vi.fn().mockResolvedValue(undefined);
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        identity: {
          name: "林岚",
          email: "lin@example.org",
          fingerprint: "a".repeat(40),
          publicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----",
          privateKey: "",
          hasPassphrase: true,
        },
        wipeProtection: { hasWipePassphrase: true, failedWipeLimit: 10, failedUnlockCount: 0 },
        clearWipePassphrase,
        setWipePassphrase: vi.fn(),
        setFailedWipeLimit: vi.fn(),
        rotateKeys,
        retiringPrekeyCount: 8,
        relayDeviceCount: 1,
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { container: settingsBox, unmount: unmountSettings } = render(<SettingsView initialTab="identity" />);
    // H4 Tab 1: expanding backup form demotes trigger -> strictly 1 primary CTA visible
    fireEvent.click(screen.getByRole("button", { name: "导出完整加密备份" }));
    const visiblePrimariesTab1 = Array.from(settingsBox.querySelectorAll(".button.primary")).filter(
      (el) => !el.closest("[hidden]"),
    );
    expect(visiblePrimariesTab1).toHaveLength(1);

    // H2 & H4 Tab 2: disabling wipe passphrase uses ConfirmDialog where Enter does NOT trigger destructive submit
    fireEvent.click(screen.getByRole("tab", { name: "锁定与数据保护" }));
    // U7: Image compression & PGB1 blob bypass are NO LONGER in Tab 2
    const securityPanel = settingsBox.querySelector('[id$="-panel-security"]') as HTMLElement;
    expect(within(securityPanel).queryByLabelText(/发图本地智能压缩/)).toBeNull();
    expect(within(securityPanel).queryByLabelText(/使用中继加密大对象旁路/)).toBeNull();
    // H4 Tab 2: when editing new passphrase + wipe passphrase editor simultaneously, still <= 1 primary CTA
    expect(securityPanel.querySelectorAll(".button.primary").length).toBeLessThanOrEqual(1);
    fireEvent.change(within(securityPanel).getByLabelText("新口令（至少 6 位）"), { target: { value: "NewPass#123" } });
    fireEvent.click(within(securityPanel).getByRole("button", { name: "修改备用口令" }));
    expect(securityPanel.querySelectorAll(".button.primary")).toHaveLength(1);

    fireEvent.click(within(securityPanel).getByRole("button", { name: "关闭" }));
    const wipeDialog = screen.getByRole("dialog", { name: "关闭备用抹除口令？" });
    const passInput = within(wipeDialog).getByLabelText("当前访问口令");
    fireEvent.change(passInput, { target: { value: "my-secret-pass" } });
    fireEvent.keyDown(passInput, { key: "Enter" });
    expect(clearWipePassphrase).not.toHaveBeenCalled();
    fireEvent.click(within(wipeDialog).getByRole("button", { name: "关闭备用口令" }));
    await waitFor(() => expect(clearWipePassphrase).toHaveBeenCalledWith("my-secret-pass"));

    // U7 & M-3 Tab 4: media switches live in Tab 4, and retiringPrekeyCount >= 8 opens confirm dialog before rotating
    fireEvent.click(screen.getByRole("tab", { name: "高级密码学与传输" }));
    const advPanel = settingsBox.querySelector('[id$="-panel-advanced"]') as HTMLElement;
    expect(within(advPanel).getByLabelText(/发图本地智能压缩/)).toBeTruthy();
    expect(within(advPanel).getByLabelText(/使用中继加密大对象旁路/)).toBeTruthy();
    expect(advPanel.textContent).toContain("8 / 8");
    fireEvent.click(within(advPanel).getByRole("button", { name: "立即滚动封装钥" }));
    expect(rotateKeys).not.toHaveBeenCalled();
    const rotDialog = screen.getByRole("dialog", { name: /提前淘汰最旧历史代次/ });
    fireEvent.click(within(rotDialog).getByRole("button", { name: "继续滚动" }));
    await waitFor(() => expect(rotateKeys).toHaveBeenCalledWith({ confirmEvictRetiring: true }));
    unmountSettings();

    // 3. H4 UpdatePanel: strictly 1 Primary button even with alternates; radio switches selected asset; busy download disables radios
    const downloadAsset = vi.fn();
    const updateRelease = {
      tag: "v27.9.1",
      version: "27.9.1",
      date: "2026-12-28",
      url: "https://github.com/EventHorizonXT/pigeon/releases/tag/v27.9.1",
      notes: "Update notes",
      assets: [
        { name: "Pigeon_v27.9.1_macos_arm64.dmg", size: 1024, url: "https://example.org/a.dmg", sha256: "a".repeat(64) },
        { name: "Pigeon_v27.9.1_macos_universal.dmg", size: 2048, url: "https://example.org/b.dmg", sha256: "b".repeat(64) },
      ],
    };
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        updates: {
          platform: { os: "macos", arch: "aarch64", browser: false },
          loading: false,
          release: updateRelease,
          newer: updateRelease,
          error: null,
          waiting: false,
          badge: true,
          download: { status: "idle", downloaded: 0, total: 0 },
          check: vi.fn(),
          downloadAsset,
          cancelDownload: vi.fn(),
          installDownloaded: vi.fn(),
          apply: vi.fn(),
        },
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { container: updBox, rerender: rerenderUpd, unmount: unmountUpd } = render(<UpdatePanel />);
    expect(updBox.querySelectorAll(".button.primary")).toHaveLength(1);
    const univRadio = screen.getByLabelText(/Pigeon_v27\.9\.1_macos_universal\.dmg/) as HTMLInputElement;
    fireEvent.click(univRadio);
    expect(univRadio.checked).toBe(true);
    expect(updBox.querySelectorAll(".button.primary")).toHaveLength(1);
    // While downloading primary, alternate radio is disabled (no silent no-op conflict)
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        updates: {
          platform: { os: "macos", arch: "aarch64", browser: false },
          loading: false,
          release: updateRelease,
          newer: updateRelease,
          error: null,
          waiting: false,
          badge: true,
          download: { status: "downloading", assetName: "Pigeon_v27.9.1_macos_arm64.dmg", route: "github", downloaded: 512, total: 1024 },
          check: vi.fn(),
          downloadAsset,
          cancelDownload: vi.fn(),
          installDownloaded: vi.fn(),
          apply: vi.fn(),
        },
      }) as unknown as ReturnType<typeof useStore>,
    );
    rerenderUpd(<UpdatePanel />);
    expect((screen.getByLabelText(/Pigeon_v27\.9\.1_macos_universal\.dmg/) as HTMLInputElement).disabled).toBe(true);
    unmountUpd();

    // 4. H3 & U5: HistorySyncModal suspends open ServerModal (single-stack dialog[open] === 1) & ImageLightbox blocks ⌘N/⌘, while preserving ⇧⌘L
    const lockFn = vi.fn();
    const setViewFn = vi.fn();
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        lock: lockFn,
        setView: setViewFn,
        incomingHistorySync: null,
        outgoingHistorySync: null,
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { rerender: rerenderApp, unmount: unmountApp } = render(<App />);
    fireEvent.click(screen.getByRole("button", { name: /私人中继/ }));
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);

    // Incoming history sync arrives -> ServerModal suspends, strictly 1 dialog[open] remains!
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        lock: lockFn,
        setView: setViewFn,
        incomingHistorySync: {
          syncId: "sync_1",
          requesterDeviceId: "dev_2",
          requesterName: "新手机",
          pairCode: "123456",
          phase: "awaiting_approval",
          expiresAt: Date.now() + 60_000,
          totalContacts: 2,
          totalGroups: 1,
          totalMessages: 10,
          totalBatches: 1,
          sentBatches: 0,
        },
        outgoingHistorySync: null,
      }) as unknown as ReturnType<typeof useStore>,
    );
    rerenderApp(<App />);
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);
    expect(screen.getByRole("dialog", { name: "收到历史记录同步请求" })).toBeTruthy();

    // Sync closes -> ServerModal resumes cleanly!
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        lock: lockFn,
        setView: setViewFn,
        incomingHistorySync: null,
        outgoingHistorySync: null,
      }) as unknown as ReturnType<typeof useStore>,
    );
    rerenderApp(<App />);
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);
    expect(screen.getByRole("dialog", { name: "私人中继（推荐）" })).toBeTruthy();
    // Close ServerModal, then mount ImageLightbox backdrop to test U5 shortcut guard
    fireEvent.click(screen.getByRole("button", { name: "关闭" }));
    const { unmount: unmountLb } = render(
      <ImageLightbox src="blob:test" name="photo.png" size={123} sha256={"a".repeat(64)} onSave={vi.fn()} onClose={vi.fn()} />,
    );
    fireEvent.keyDown(window, { key: ",", metaKey: true });
    fireEvent.keyDown(window, { key: "n", metaKey: true });
    expect(setViewFn).not.toHaveBeenCalled();
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(0);
    // ⇧⌘L lock still takes highest priority!
    fireEvent.keyDown(window, { key: "l", metaKey: true, shiftKey: true });
    expect(lockFn).toHaveBeenCalledTimes(1);
    unmountLb();
    unmountApp();

    // 5. U1, U3, I-3 & M-1: ChatView pending upload card matches MessageBubble layout, jump-to-unread obeys prefers-reduced-motion, image compression aborts on lock/switch, and cancelled attachment hides dead Retry
    const scrollToSpy = vi.fn();
    Object.defineProperty(window, "matchMedia", {
      writable: true,
      configurable: true,
      value: vi.fn((query: string) => ({
        matches: query.includes("prefers-reduced-motion"),
        media: query,
        onchange: null,
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
        addListener: vi.fn(),
        removeListener: vi.fn(),
        dispatchEvent: vi.fn(),
      })),
    });
    const sendFileSpy = vi.fn().mockResolvedValue(undefined);
    let releaseCompress!: (res: Awaited<ReturnType<typeof imageCompress.maybeCompressImageFile>>) => void;
    const compressSpy = vi.spyOn(imageCompress, "maybeCompressImageFile").mockImplementation(
      () =>
        new Promise((resolve) => {
          releaseCompress = resolve;
        }),
    );
    const base = makeBaseStore({
      relayStatus: "online",
      sendFile: sendFileSpy,
      fileTransfers: {
        pending_u1: {
          fileId: "pending_u1",
          storageId: "pending_u1",
          name: "draft-video.mp4",
          mime: "video/mp4",
          size: 4096,
          totalChunks: 2,
          completedChunks: 1,
          direction: "out",
          status: "sending",
          stage: "transferring",
          contactId: 1,
        },
        ["c".repeat(32)]: {
          fileId: "c".repeat(32),
          storageId: "c".repeat(32),
          name: "aborted.pdf",
          mime: "application/pdf",
          size: 2048,
          totalChunks: 1,
          completedChunks: 0,
          direction: "out",
          status: "cancelled",
          error: "已取消上传",
          contactId: 1,
        },
      },
      messages: {
        "1": [
          {
            id: 500,
            contactId: 1,
            groupId: null,
            direction: "in",
            body: "未读起点消息",
            blocks: [],
            signatureOk: true,
            status: "sent",
            senderFpr: "b".repeat(40),
            createdAt: Date.now() - 10_000,
            msgId: "m500",
          },
          {
            id: 501,
            contactId: 1,
            groupId: null,
            direction: "out",
            body: encodeAttachmentMessage({
              fileId: "c".repeat(32),
              storageId: "c".repeat(32),
              name: "aborted.pdf",
              mime: "application/pdf",
              size: 2048,
              totalChunks: 1,
              sha256: "d".repeat(64),
            }),
            blocks: [],
            signatureOk: true,
            status: "failed",
            senderFpr: "a".repeat(40),
            createdAt: Date.now(),
            msgId: "m501",
          },
        ],
      },
    });
    vi.mocked(useStore).mockReturnValue(base as unknown as ReturnType<typeof useStore>);
    const { container: chatBox, rerender: rerenderChat, unmount: unmountChat } = render(
      <ChatView
        contact={base.contacts[0]}
        input=""
        setInput={vi.fn()}
        unreadAnchor={{ convKey: "chat:1", firstUnreadMsgId: 500, unreadCount: 1 }}
      />,
    );
    const pendingCard = screen.getByTestId("pending-upload-card");
    expect(pendingCard.tagName).toBe("ARTICLE");
    expect(pendingCard.getAttribute("data-direction")).toBe("out");
    expect(pendingCard.querySelector(".letter.attachment-letter")).toBeTruthy();
    // Progress bar is a sibling of .attachment-card (never squished inside flex-row .attachment-card)
    expect(pendingCard.querySelector(".attachment-card .attachment-progress-wrap")).toBeNull();
    expect(pendingCard.querySelector(".letter.attachment-letter > .attachment-progress-wrap")).toBeTruthy();
    // M-1: cancelled outgoing attachment hides Retry button and tells user to re-select file
    expect(chatBox.textContent).toContain("文件上传已取消，请重新选择文件发送");
    expect(screen.queryByRole("button", { name: "重试" })).toBeNull();

    // U3: trigger jumpToFirstUnread with prefers-reduced-motion: reduce -> scrollTo uses behavior: "auto"
    const scrollEl = chatBox.querySelector(".message-scroll") as HTMLDivElement;
    const unreadDivider = screen.getByTestId("unread-divider");
    Object.defineProperty(scrollEl, "scrollTo", { value: scrollToSpy, configurable: true });
    vi.spyOn(scrollEl, "getBoundingClientRect").mockReturnValue({ top: 100, bottom: 500, left: 0, right: 400, width: 400, height: 400, x: 0, y: 100, toJSON: () => ({}) });
    vi.spyOn(unreadDivider, "getBoundingClientRect").mockReturnValue({ top: 20, bottom: 40, left: 0, right: 400, width: 400, height: 20, x: 0, y: 20, toJSON: () => ({}) });
    fireEvent.scroll(scrollEl);
    const jumpPill = await screen.findByTestId("unread-jump-pill");
    fireEvent.click(jumpPill);
    expect(scrollToSpy).toHaveBeenCalledWith(expect.objectContaining({ behavior: "auto" }));

    // I-3: Pick an image file, lock/switch identity while compression is still pending -> resolving compression MUST NOT invoke sendFile!
    const fileInput = chatBox.querySelector('input[type="file"]') as HTMLInputElement;
    const imgFile = new File([new Uint8Array(200 * 1024)], "secret.png", { type: "image/png" });
    fireEvent.change(fileInput, { target: { files: [imgFile] } });
    await waitFor(() => expect(compressSpy).toHaveBeenCalledTimes(1));
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({ ...base, unlocked: false, identity: null, sendFile: sendFileSpy }) as unknown as ReturnType<typeof useStore>,
    );
    rerenderChat(<ChatView contact={base.contacts[0]} input="" setInput={vi.fn()} />);
    releaseCompress({ file: imgFile, compressed: false, originalSize: imgFile.size, compressedSize: imgFile.size });
    await new Promise((r) => setTimeout(r, 30));
    expect(sendFileSpy).not.toHaveBeenCalled();
    compressSpy.mockRestore();
    unmountChat();

    // 6. U7 ServerModal QR Switch + missing myBundleHash disclosure, and L2 Sidebar Esc clear search + context menu
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        relayStatus: "online",
        relayUrl: "wss://relay.example",
        relaySecret: "sec",
        relayServerName: "MyRelay",
        myBundleHash: null,
        relayQueueStats: null,
        relayQueueStatsUpdatedAt: null,
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { unmount: unmountSrv } = render(<ServerModal onClose={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: "邀请二维码" }));
    const qrSwitch = screen.getByRole("switch", { name: /附带我的指纹与密钥束防篡改摘要/ });
    expect(qrSwitch.classList.contains("switch-input")).toBe(true);
    expect(document.body.textContent).toContain("仅附带你的长期指纹，不包含摘要字段");
    unmountSrv();

    const deleteContact = vi.fn().mockResolvedValue(undefined);
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({ deleteContact }) as unknown as ReturnType<typeof useStore>,
    );
    render(
      <Sidebar
        onAddContact={vi.fn()}
        onCreateRoom={vi.fn()}
        onServerSettings={vi.fn()}
        onJoin={vi.fn()}
      />,
    );
    const searchInput = screen.getByLabelText("搜索会话或房间") as HTMLInputElement;
    fireEvent.change(searchInput, { target: { value: "秘密" } });
    const convBtn = screen.getByRole("button", { name: /秘密联系人/ });
    convBtn.focus();
    fireEvent.keyDown(convBtn, { key: "Escape" });
    expect(searchInput.value).toBe("");
    fireEvent.contextMenu(convBtn);
    expect(screen.getByRole("menuitem", { name: "查看详情" })).toBeTruthy();
    fireEvent.click(screen.getByRole("menuitem", { name: "删除联系人" }));
    expect(deleteContact).not.toHaveBeenCalled();
    const delDlg = screen.getByRole("dialog", { name: "删除联系人「秘密联系人」？" });
    fireEvent.click(within(delDlg).getByRole("button", { name: "确认删除" }));
    await waitFor(() => expect(deleteContact).toHaveBeenCalledWith(1));
  });

  it("Round-2 HIG & UI regressions (N1, M-1 persisted, M-3 busy, H3 drawer suspend, H4 PWA+newer, I-3 mixed .pigeon-file unmount, L2 standalone group leave, U2/U4/L1 CSS)", async () => {
    // 1. N1 & M-3: SettingsView reports honest mlock capability (never "已锁内存页") and disables rotateKeys while busy
    let releaseRotate!: () => void;
    const rotatePending = vi.fn(() => new Promise<void>((resolve) => { releaseRotate = resolve; }));
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        securityPosture: {
          ramEncryptedCustody: true,
          kdfDefault: "ARGON2ID",
          coreDumpDisabled: true,
          mlockSupported: true,
          dumpableDisabled: true,
          debuggerAttachBlocked: true,
          keystoreBackend: "keychain",
          backupExcluded: true,
        },
        rotateKeys: rotatePending,
        retiringPrekeyCount: 2,
        relayDeviceCount: 1,
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { unmount: unmountN1 } = render(<SettingsView initialTab="security" />);
    expect(document.body.textContent).toContain("系统支持锁页（当前密钥尚未锁页）");
    expect(document.body.textContent).not.toContain("已锁内存页");
    expect(document.body.textContent).toContain("已禁进程转储（PR_SET_DUMPABLE=0）");
    fireEvent.click(screen.getByRole("tab", { name: "高级密码学与传输" }));
    const rotBtn = screen.getByRole("button", { name: "立即滚动封装钥" }) as HTMLButtonElement;
    fireEvent.click(rotBtn);
    await waitFor(() => expect(rotatePending).toHaveBeenCalledTimes(1));
    expect(rotBtn.disabled).toBe(true);
    fireEvent.click(rotBtn);
    expect(rotatePending).toHaveBeenCalledTimes(1);
    releaseRotate();
    await waitFor(() => expect(rotBtn.disabled).toBe(false));
    unmountN1();

    // 2. H4 & U4: UpdatePanel with BOTH PWA waiting=true AND newer release renders strictly 1 .button.primary and sets .update-asset-option
    const releaseBoth = {
      tag: "v27.9.2",
      version: "27.9.2",
      date: "2026-12-28",
      url: "https://github.com/EventHorizonXT/pigeon/releases/tag/v27.9.2",
      notes: "Notes",
      assets: [
        { name: "Pigeon_v27.9.2_macos_arm64.dmg", size: 1024, url: "https://example.org/a.dmg", sha256: "a".repeat(64) },
        { name: "Pigeon_v27.9.2_macos_universal.dmg", size: 2048, url: "https://example.org/b.dmg", sha256: "b".repeat(64) },
      ],
    };
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        updates: {
          platform: { os: "macos", arch: "aarch64", browser: false },
          loading: false,
          release: releaseBoth,
          newer: releaseBoth,
          error: null,
          waiting: true,
          badge: true,
          download: { status: "idle", downloaded: 0, total: 0 },
          check: vi.fn(),
          downloadAsset: vi.fn(),
          cancelDownload: vi.fn(),
          installDownloaded: vi.fn(),
          apply: vi.fn(),
        },
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { container: updBothBox, unmount: unmountUpdBoth } = render(<UpdatePanel />);
    const primaryBtns = updBothBox.querySelectorAll(".button.primary");
    expect(primaryBtns).toHaveLength(1);
    expect(primaryBtns[0].textContent).toContain("立即刷新应用新版");
    expect(updBothBox.querySelectorAll("label.update-asset-option")).toHaveLength(2);
    unmountUpdBoth();

    // 3. H3: Narrow-screen ContactDetail drawer suspends when HistorySyncModal opens (strictly 1 dialog[open])
    mockMatchMedia(false);
    const baseAppState = makeBaseStore({
      view: { type: "chat", contactId: 1 },
      incomingHistorySync: null,
      outgoingHistorySync: null,
    });
    vi.mocked(useStore).mockReturnValue(baseAppState as unknown as ReturnType<typeof useStore>);
    const { rerender: rerenderDrawerApp, unmount: unmountDrawerApp } = render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "联系人详情" }));
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);
    expect(screen.getByRole("dialog", { name: "联系人详情" })).toBeTruthy();

    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        view: { type: "chat", contactId: 1 },
        incomingHistorySync: {
          syncId: "sync_drawer_1",
          requesterDeviceId: "dev_9",
          requesterName: "iPad",
          pairCode: "654321",
          phase: "awaiting_approval",
          expiresAt: Date.now() + 60_000,
          totalContacts: 1,
          totalGroups: 0,
          totalMessages: 5,
          totalBatches: 1,
          sentBatches: 0,
        },
        outgoingHistorySync: null,
      }) as unknown as ReturnType<typeof useStore>,
    );
    rerenderDrawerApp(<App />);
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);
    expect(screen.getByRole("dialog", { name: "收到历史记录同步请求" })).toBeTruthy();

    vi.mocked(useStore).mockReturnValue(baseAppState as unknown as ReturnType<typeof useStore>);
    rerenderDrawerApp(<App />);
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);
    expect(screen.getByRole("dialog", { name: "联系人详情" })).toBeTruthy();
    unmountDrawerApp();

    // 4. I-3: Mixed selection (.pigeon-file + image) aborts cleanly if ChatView unmounts during .pigeon-file import
    let releaseImport!: () => void;
    const importOfflineEncryptedFile = vi.fn(
      () => new Promise<void>((resolve) => { releaseImport = resolve; }),
    );
    const sendFileMixed = vi.fn().mockResolvedValue({});
    const mixedBase = makeBaseStore({
      relayStatus: "online",
      importOfflineEncryptedFile,
      sendFile: sendFileMixed,
    });
    vi.mocked(useStore).mockReturnValue(mixedBase as unknown as ReturnType<typeof useStore>);
    const { container: mixedBox, unmount: unmountMixed } = render(
      <ChatView contact={mixedBase.contacts[0]} input="" setInput={vi.fn()} />,
    );
    const mixedInput = mixedBox.querySelector('input[type="file"]') as HTMLInputElement;
    const f1 = new File([new Uint8Array(64)], "incoming.pigeon-file", { type: "application/octet-stream" });
    const f2 = new File([new Uint8Array(64)], "photo.png", { type: "image/png" });
    fireEvent.change(mixedInput, { target: { files: [f1, f2] } });
    await waitFor(() => expect(importOfflineEncryptedFile).toHaveBeenCalledTimes(1));
    unmountMixed();
    releaseImport();
    await new Promise((r) => setTimeout(r, 40));
    expect(sendFileMixed).not.toHaveBeenCalled();

    // 5. M-1: Persisted cancelled: true in AttachmentDescriptor hides Retry even with empty fileTransfers (after lock/unlock!)
    vi.mocked(useStore).mockReturnValue(makeBaseStore({ fileTransfers: {} }) as unknown as ReturnType<typeof useStore>);
    const persistedCancelMsg: Message = {
      id: 777,
      contactId: 1,
      groupId: null,
      direction: "out",
      body: encodeAttachmentMessage({
        fileId: "e".repeat(32),
        storageId: "e".repeat(32),
        name: "reloaded-cancelled.pdf",
        mime: "application/pdf",
        size: 1024,
        totalChunks: 1,
        sha256: "f".repeat(64),
        cancelled: true,
      }),
      blocks: [],
      signatureOk: true,
      status: "failed",
      senderFpr: "a".repeat(40),
      createdAt: Date.now(),
      msgId: "m777",
    };
    const { unmount: unmountCancelledBubble } = render(<MessageBubble message={persistedCancelMsg} isDirectChat />);
    expect(document.body.textContent).toContain("文件上传已取消，请重新选择文件发送");
    expect(screen.queryByRole("button", { name: "重试" })).toBeNull();
    unmountCancelledBubble();

    // 6. L2: Sidebar standalone room group leave truthfully defaults to keeping local history with optional deleteHistory checkbox
    const leaveGroup = vi.fn().mockResolvedValue(undefined);
    const roomEp = {
      id: "ep_grp_1",
      name: "独立群房间",
      url: "wss://room.example",
      secret: "sec",
      mode: "group" as const,
      groupId: "sr_grp_1",
      createdAt: 1000,
    };
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        groups: [{ id: "sr_grp_1", name: "独立群房间", creator: "a".repeat(40), members: ["a".repeat(40), "b".repeat(40)], createdAt: 1000 }],
        roomEndpoints: [roomEp],
        endpointForGroup: (id: string) => (id === "sr_grp_1" ? roomEp : undefined),
        leaveGroup,
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { unmount: unmountSidebarL2 } = render(
      <Sidebar onAddContact={vi.fn()} onCreateRoom={vi.fn()} onServerSettings={vi.fn()} onJoin={vi.fn()} />,
    );
    fireEvent.contextMenu(screen.getByRole("button", { name: /独立群房间/ }));
    fireEvent.click(screen.getByRole("menuitem", { name: "退出群聊" }));
    const grpDlg = screen.getByRole("dialog", { name: "退出群聊「独立群房间」？" });
    expect(grpDlg.textContent).toContain("默认保留本机聊天记录");
    const delHistChk = within(grpDlg).getByLabelText("同时删除本机群聊天记录") as HTMLInputElement;
    expect(delHistChk.checked).toBe(false);
    fireEvent.click(within(grpDlg).getByRole("button", { name: "确认退出" }));
    await waitFor(() => expect(leaveGroup).toHaveBeenCalledWith("sr_grp_1", { leaveServer: true, deleteHistory: false }));
    unmountSidebarL2();

    // 7. U2, U4 & L1: Verify unlayered prefers-contrast + prefers-reduced-transparency override and coarse touch rules in src/styles.css
    const fsMod = (await import(/* @vite-ignore */ `${"node:"}fs`)) as {
      readFileSync: (p: string, enc: string) => string;
    };
    const pathMod = (await import(/* @vite-ignore */ `${"node:"}path`)) as {
      resolve: (...segments: string[]) => string;
    };
    const cssText = fsMod.readFileSync(pathMod.resolve("src/styles.css"), "utf8");
    const componentsIdx = cssText.indexOf("@layer components");
    const unlayeredOpaqueIdx = cssText.indexOf("@media (prefers-reduced-transparency: reduce), (prefers-contrast: more)");
    expect(componentsIdx).toBeGreaterThan(-1);
    expect(unlayeredOpaqueIdx).toBeGreaterThan(componentsIdx);
    const baseContrastSlice = cssText.slice(cssText.indexOf("@media (prefers-contrast: more)"), componentsIdx);
    expect(baseContrastSlice).not.toContain(".drop-overlay");
    expect(cssText).toContain(".update-asset-option");
    expect(cssText).toContain(".confirm-checkbox-row");
    expect(cssText).toContain(".composer textarea { font-size: 1rem !important; }");

    // 8. Round-3 H3 & Touch Target Minor: Global ModalSuspendProvider suspends non-detail ConfirmDialog (Sidebar delete confirm) when HistorySyncModal opens, strictly 1 dialog[open], and restores it after sync closes; ConfirmDialog checkbox carries .confirm-checkbox-row
    const appStateConfirm = makeBaseStore({
      deleteContact: vi.fn().mockResolvedValue(undefined),
      incomingHistorySync: null,
      outgoingHistorySync: null,
    });
    vi.mocked(useStore).mockReturnValue(appStateConfirm as unknown as ReturnType<typeof useStore>);
    const { rerender: rerenderConfirmApp, unmount: unmountConfirmApp } = render(<App />);
    fireEvent.contextMenu(screen.getByRole("button", { name: /秘密联系人/ }));
    fireEvent.click(screen.getByRole("menuitem", { name: "删除联系人" }));
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);
    expect(screen.getByRole("dialog", { name: "删除联系人「秘密联系人」？" })).toBeTruthy();

    // HistorySyncModal arrives while Sidebar ConfirmDialog is open -> ConfirmDialog auto-suspends via ModalSuspendProvider!
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        deleteContact: vi.fn().mockResolvedValue(undefined),
        incomingHistorySync: {
          syncId: "sync_sidebar_confirm",
          requesterDeviceId: "dev_11",
          requesterName: "MacMini",
          pairCode: "987654",
          phase: "awaiting_approval",
          expiresAt: Date.now() + 60_000,
          totalContacts: 2,
          totalGroups: 0,
          totalMessages: 4,
          totalBatches: 1,
          sentBatches: 0,
        },
        outgoingHistorySync: null,
      }) as unknown as ReturnType<typeof useStore>,
    );
    rerenderConfirmApp(<App />);
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);
    expect(screen.getByRole("dialog", { name: "收到历史记录同步请求" })).toBeTruthy();

    // HistorySyncModal closes -> Sidebar ConfirmDialog resumes cleanly!
    vi.mocked(useStore).mockReturnValue(appStateConfirm as unknown as ReturnType<typeof useStore>);
    rerenderConfirmApp(<App />);
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);
    expect(screen.getByRole("dialog", { name: "删除联系人「秘密联系人」？" })).toBeTruthy();
    unmountConfirmApp();

    // Verify ConfirmDialog checkbox renders .confirm-checkbox-row
    const leaveGroupChk = vi.fn().mockResolvedValue(undefined);
    const roomEpChk = {
      id: "ep_grp_chk",
      name: "触控群房间",
      url: "wss://room.example",
      secret: "sec",
      mode: "group" as const,
      groupId: "sr_grp_chk",
      createdAt: 1000,
    };
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        groups: [{ id: "sr_grp_chk", name: "触控群房间", creator: "a".repeat(40), members: ["a".repeat(40), "b".repeat(40)], createdAt: 1000 }],
        roomEndpoints: [roomEpChk],
        endpointForGroup: (id: string) => (id === "sr_grp_chk" ? roomEpChk : undefined),
        leaveGroup: leaveGroupChk,
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { unmount: unmountChk } = render(
      <Sidebar onAddContact={vi.fn()} onCreateRoom={vi.fn()} onServerSettings={vi.fn()} onJoin={vi.fn()} />,
    );
    fireEvent.contextMenu(screen.getByRole("button", { name: /触控群房间/ }));
    fireEvent.click(screen.getByRole("menuitem", { name: "退出群聊" }));
    const chkLabel = document.querySelector("label.confirm-checkbox-row");
    expect(chkLabel).toBeTruthy();
    unmountChk();

    // Verify M-1 defense-in-depth: MessageBubble hides dead Retry when local attachment copy is confirmed missing on disk
    const { tauri } = await import("../lib/db");
    const attInfoSpy = vi.spyOn(tauri, "attachmentInfo").mockResolvedValue({ exists: false, size: 0, verified: false });
    vi.mocked(useStore).mockReturnValue(makeBaseStore({ fileTransfers: {} }) as unknown as ReturnType<typeof useStore>);
    const missingCopyMsg: Message = {
      id: 778,
      contactId: 1,
      groupId: null,
      direction: "out",
      body: encodeAttachmentMessage({
        fileId: "1".repeat(32),
        storageId: "1".repeat(32),
        name: "missing-copy.pdf",
        mime: "application/pdf",
        size: 1024,
        totalChunks: 1,
        sha256: "2".repeat(64),
      }),
      blocks: [],
      signatureOk: true,
      status: "failed",
      senderFpr: "a".repeat(40),
      createdAt: Date.now(),
      msgId: "m778",
    };
    const { unmount: unmountMissing } = render(<MessageBubble message={missingCopyMsg} isDirectChat />);
    await waitFor(() => expect(screen.queryByRole("button", { name: "重试" })).toBeNull());
    attInfoSpy.mockRestore();
    unmountMissing();

    // 9. Round-4 H3 Minor-2: Narrow-screen ContactDetail drawer suspends when its ConfirmDialog opens,
    //    both suspend cleanly for HistorySyncModal, and when HistorySyncModal closes ONLY ConfirmDialog re-opens on top,
    //    keeps activeElement inside ConfirmDialog, and Escape closes ONLY ConfirmDialog to resume ContactDetail drawer!
    mockMatchMedia(false);
    const nestedBase = makeBaseStore({
      view: { type: "chat", contactId: 1 },
      incomingHistorySync: null,
      outgoingHistorySync: null,
    });
    vi.mocked(useStore).mockReturnValue(nestedBase as unknown as ReturnType<typeof useStore>);
    const { rerender: rerenderNested, unmount: unmountNested } = render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "联系人详情" }));
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "删除联系人" }));
    // Drawer itself suspends when its ConfirmDialog opens -> strictly 1 dialog[open] (ConfirmDialog only!)
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);
    const delContactDlg = screen.getByRole("dialog", { name: "删除联系人？" });
    expect(delContactDlg).toBeTruthy();

    // HistorySyncModal arrives -> ConfirmDialog suspends, strictly 1 dialog[open] (HistorySyncModal)
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        view: { type: "chat", contactId: 1 },
        incomingHistorySync: {
          syncId: "sync_nested_1",
          requesterDeviceId: "dev_12",
          requesterName: "Laptop",
          pairCode: "112233",
          phase: "awaiting_approval",
          expiresAt: Date.now() + 60_000,
          totalContacts: 1,
          totalGroups: 0,
          totalMessages: 2,
          totalBatches: 1,
          sentBatches: 0,
        },
        outgoingHistorySync: null,
      }) as unknown as ReturnType<typeof useStore>,
    );
    rerenderNested(<App />);
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);
    expect(screen.getByRole("dialog", { name: "收到历史记录同步请求" })).toBeTruthy();

    // HistorySyncModal closes -> ONLY ConfirmDialog re-opens (drawer stays suspended!), focus is inside ConfirmDialog,
    // and Escape closes ConfirmDialog and resumes ContactDetail drawer!
    vi.mocked(useStore).mockReturnValue(nestedBase as unknown as ReturnType<typeof useStore>);
    rerenderNested(<App />);
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);
    const resumedConfirm = screen.getByRole("dialog", { name: "删除联系人？" });
    expect(resumedConfirm.contains(document.activeElement)).toBe(true);
    fireEvent.keyDown(resumedConfirm, { key: "Escape" });
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);
    expect(screen.getByRole("dialog", { name: "联系人详情" })).toBeTruthy();
    unmountNested();
  });

  it("Full-App HIG P0-1..4: zero nested ServerModal fallback, row actions downgraded from Primary, and unified ConfirmDialog for self-revoke & room removal", async () => {
    const fsMod = (await import(/* @vite-ignore */ `${"node:"}fs`)) as {
      readFileSync: (p: string, enc: string) => string;
    };
    const pathMod = (await import(/* @vite-ignore */ `${"node:"}path`)) as {
      resolve: (...segments: string[]) => string;
    };
    const addSrc = fsMod.readFileSync(pathMod.resolve("src/components/AddContactModal.tsx"), "utf8");
    const createSrc = fsMod.readFileSync(pathMod.resolve("src/components/CreateRoomModal.tsx"), "utf8");
    expect(addSrc).not.toContain("<ServerModal");
    expect(createSrc).not.toContain("<ServerModal");

    // P0-1 & P0-2 (AddContactModal): no nested dialog when onOpenServerSettings omitted, and directory rows use secondary (not primary)
    const dirMember = {
      fingerprint: "e".repeat(40),
      displayName: "DirMemberA",
      online: true,
      hasBundle: true,
      updatedAt: Date.now(),
    };
    const toastSpy = vi.fn();
    const listRelayDirectory = vi.fn().mockResolvedValue({
      enabled: true,
      supported: true,
      members: [dirMember, { ...dirMember, fingerprint: "f".repeat(40), displayName: "DirMemberB" }],
      total: 2,
      hasMore: false,
      nextOffset: 2,
    });
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        relayStatus: "online",
        relayUrl: "wss://relay.example",
        relayConnGen: 1,
        listRelayDirectory,
        toast: toastSpy,
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { unmount: unmountAdd } = render(<AddContactModal onClose={vi.fn()} onAdded={vi.fn()} />);
    await waitFor(() => expect(screen.getAllByRole("button", { name: "添加" })).toHaveLength(2));
    for (const btn of screen.getAllByRole("button", { name: "添加" })) {
      expect(btn.className).toContain("secondary");
      expect(btn.className).not.toContain("primary");
    }
    unmountAdd();

    // P0-2 & P0-4 & P1-13 (RoomWaitingView / RoomInfo): pending join "同意" is secondary; room remove/leave & terminal remove use ConfirmDialog with aria-describedby
    const removeRoomEndpoint = vi.fn().mockResolvedValue(undefined);
    const pendingReq = { fingerprint: "e".repeat(40), displayName: "Applicant", requestedAt: Date.now(), note: "hi" };
    const roomEp = {
      id: "ep_hig_1",
      mode: "group" as const,
      url: "https://room.example",
      secret: "sec-1",
      name: "审批群",
      transport: "ws" as const,
      contactId: null,
      groupId: "sr_grp_1",
      createdAt: Date.now(),
    };
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        removeRoomEndpoint,
        fetchPendingJoins: vi.fn().mockResolvedValue([pendingReq]),
        roomRuntimes: {
          ep_hig_1: {
            status: "online",
            transport: "ws",
            members: [{ fingerprint: "a".repeat(40), online: true, role: "owner" }],
            onlineFprs: ["a".repeat(40)],
            maxMembers: 128,
            myRole: "owner",
            pendingJoinCount: 1,
            pendingJoins: [pendingReq],
          },
        },
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { unmount: unmountRoomInfo } = render(<RoomInfo endpoint={roomEp} />);
    const approveBtn = await screen.findByRole("button", { name: "同意" });
    expect(approveBtn.className).toContain("secondary");
    expect(approveBtn.className).not.toContain("primary");

    fireEvent.click(screen.getByRole("button", { name: "退出服务端房间" }));
    const leaveDlg = screen.getByRole("dialog", { name: "退出服务端房间？" });
    expect(leaveDlg.getAttribute("aria-describedby")).toBeTruthy();
    expect(document.getElementById(leaveDlg.getAttribute("aria-describedby")!)?.textContent).toContain("退出");
    expect(screen.getByRole("checkbox", { name: /同时删除本机群组/ })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "确认退出服务端" }));
    await waitFor(() => expect(removeRoomEndpoint).toHaveBeenCalledWith("ep_hig_1", { leaveServer: true, deleteHistory: false }));
    unmountRoomInfo();

    // P1-13: terminal rejected endpoint requires ConfirmDialog before calling removeRoomEndpoint
    removeRoomEndpoint.mockClear();
    const { unmount: unmountWait } = render(
      <RoomWaitingView
        endpoint={{ ...roomEp, id: "ep_term", groupId: null, approvalStatus: "rejected", approvalReason: "已满" }}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "移除记录" }));
    expect(screen.getByRole("dialog", { name: "移除本地申请记录？" })).toBeTruthy();
    expect(removeRoomEndpoint).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "确认移除" }));
    await waitFor(() => expect(removeRoomEndpoint).toHaveBeenCalledWith("ep_term", { leaveServer: false }));
    unmountWait();

    // P0-3: SettingsView self-revoke opens shared ConfirmDialog with Cancel default focus (even when reason input is present!), Enter blocked, and aria-describedby
    const selfRevoke = vi.fn().mockResolvedValue(undefined);
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({ selfRevoke }) as unknown as ReturnType<typeof useStore>,
    );
    const { unmount: unmountSettings } = render(<SettingsView initialTab="about" />);
    fireEvent.click(screen.getByRole("button", { name: "吊销本身份" }));
    const revokeDlg = screen.getByRole("dialog", { name: "吊销当前身份？" });
    expect(revokeDlg.getAttribute("aria-describedby")).toBeTruthy();
    const cancelRevokeBtn = within(revokeDlg).getByRole("button", { name: "取消" });
    expect(document.activeElement).toBe(cancelRevokeBtn);
    const confirmRevokeBtn = screen.getByRole("button", { name: "确认自吊销" }) as HTMLButtonElement;
    expect(confirmRevokeBtn.disabled).toBe(true);
    const reasonInput = within(revokeDlg).getByLabelText("自吊销原因");
    fireEvent.change(reasonInput, { target: { value: "设备丢失" } });
    fireEvent.keyDown(reasonInput, { key: "Enter" });
    expect(selfRevoke).not.toHaveBeenCalled();
    expect(confirmRevokeBtn.disabled).toBe(false);
    fireEvent.click(confirmRevokeBtn);
    await waitFor(() => expect(selfRevoke).toHaveBeenCalledWith("设备丢失"));
    unmountSettings();
  });

  it("Full-App HIG P1-1, P1-3, P1-4, P1-5, P1-6, P1-7, P1-9, P1-10, P1-11 & P2-1: dirty guards, mobile settings list, menu focus closure, toast overflow/alert, full-row switch, keyboard resizer, dual-encoded online, and semantic tokens", async () => {
    const fsMod = (await import(/* @vite-ignore */ `${"node:"}fs`)) as {
      readFileSync: (p: string, enc: string) => string;
    };
    const pathMod = (await import(/* @vite-ignore */ `${"node:"}path`)) as {
      resolve: (...segments: string[]) => string;
    };

    // P1-1: CreateRoomModal, ServerModal & EditEndpointPanel dirty close guards
    vi.mocked(useStore).mockReturnValue(makeBaseStore({ relayStatus: "disconnected" }) as unknown as ReturnType<typeof useStore>);
    const onCreateClose = vi.fn();
    const { unmount: unmountCr } = render(<CreateRoomModal onClose={onCreateClose} onJoin={vi.fn()} onOpenServerSettings={vi.fn()} />);
    fireEvent.change(screen.getByPlaceholderText("例如：项目协作"), { target: { value: "新群草稿" } });
    fireEvent.click(screen.getByRole("button", { name: "关闭" }));
    expect(onCreateClose).not.toHaveBeenCalled();
    expect(screen.getByText(/有未保存的输入/)).toBeTruthy();
    unmountCr();

    const onSrvClose = vi.fn();
    const { unmount: unmountSrv } = render(<ServerModal onClose={onSrvClose} />);
    fireEvent.change(screen.getByPlaceholderText(/pigeon:\/\/relay/i), { target: { value: "wss://draft.example" } });
    fireEvent.click(screen.getByRole("button", { name: "关闭" }));
    expect(onSrvClose).not.toHaveBeenCalled();
    expect(screen.getByText(/有未保存的输入/)).toBeTruthy();
    unmountSrv();

    const { unmount: unmountEdit } = render(
      <RoomInfo
        endpoint={{
          id: "ep_edit_dirty",
          mode: "dm",
          url: "https://old.example",
          secret: "s1",
          name: "旧节点",
          transport: "ws",
          contactId: 1,
          groupId: null,
          createdAt: Date.now(),
        }}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "编辑节点" }));
    fireEvent.change(screen.getByDisplayValue("旧节点"), { target: { value: "新节点草稿" } });
    fireEvent.click(screen.getByRole("button", { name: "取消" }));
    expect(screen.getByRole("dialog", { name: "放弃未保存的节点更改？" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "放弃并关闭" }));
    await waitFor(() => expect(screen.queryByRole("form", { name: "编辑房间节点" })).toBeNull());
    unmountEdit();

    // P1-3: Compact mobile SettingsView renders iOS 5-row grouped list -> drill-down subpage with back button (no horizontal vertical-tablist mismatch!)
    Object.defineProperty(window, "matchMedia", {
      writable: true,
      configurable: true,
      value: vi.fn((query: string) => ({
        matches: query.includes("max-width: 767.98px"),
        media: query,
        onchange: null,
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
        addListener: vi.fn(),
        removeListener: vi.fn(),
        dispatchEvent: vi.fn(),
      })),
    });
    vi.mocked(useStore).mockReturnValue(makeBaseStore() as unknown as ReturnType<typeof useStore>);
    const { unmount: unmountMobileSet } = render(<SettingsView />);
    expect(screen.queryByRole("tablist")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "锁定与数据保护" }));
    expect(screen.getByRole("heading", { level: 1, name: "锁定与数据保护" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "返回设置分类" }));
    expect(screen.getByRole("heading", { level: 1, name: "设置" })).toBeTruthy();
    unmountMobileSet();
    mockMatchMedia(false);

    // P1-4 & P1-5: ContextMenu roving tabIndex, Arrow wrap, Tab close & trigger focus restore (also reused by ChatView cipher menu!)
    const onSelectA = vi.fn();
    const onSelectB = vi.fn();
    function MenuHarness() {
      const [open, setOpen] = React.useState(false);
      return (
        <div>
          <button type="button" onClick={() => setOpen(true)}>打开菜单</button>
          {open && (
            <ContextMenu
              x={20}
              y={20}
              label="测试菜单"
              onClose={() => setOpen(false)}
              items={[
                { id: "a", label: "选项一", onSelect: onSelectA },
                { id: "b", label: "选项二", onSelect: onSelectB },
              ]}
            />
          )}
        </div>
      );
    }
    const { unmount: unmountMenu } = render(<MenuHarness />);
    const menuTrigger = screen.getByRole("button", { name: "打开菜单" });
    menuTrigger.focus();
    fireEvent.click(menuTrigger);
    const itemA = screen.getByRole("menuitem", { name: "选项一" });
    const itemB = screen.getByRole("menuitem", { name: "选项二" });
    expect(document.activeElement).toBe(itemA);
    expect(itemA.tabIndex).toBe(0);
    expect(itemB.tabIndex).toBe(-1);
    fireEvent.keyDown(window, { key: "ArrowDown" });
    expect(document.activeElement).toBe(itemB);
    expect(itemB.tabIndex).toBe(0);
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("menu")).toBeNull();
    expect(document.activeElement).toBe(menuTrigger);
    unmountMenu();

    // P1-6: Toasts use role=alert/assertive for errors, role=status/polite for info, and expose expandable overflow pill instead of silently dropping >2 toasts
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        toasts: [
          { id: 1, text: "错误一", kind: "error" },
          { id: 2, text: "错误二", kind: "error" },
          { id: 3, text: "普通提示三", kind: "info" },
        ],
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { unmount: unmountToasts } = render(<Toasts />);
    expect(screen.getByRole("alert").textContent).toContain("错误二");
    expect(screen.getByRole("status").textContent).toContain("普通提示三");
    const overflowBtn = screen.getByRole("button", { name: "还有 1 条较早提示" });
    fireEvent.click(overflowBtn);
    expect(screen.getAllByRole("alert")).toHaveLength(2);
    expect(screen.getByText("错误一")).toBeTruthy();
    unmountToasts();

    // P1-7: Switch wraps whole row in <label> with role="switch" + aria-labelledby + aria-describedby
    const onSwitchChange = vi.fn();
    const { unmount: unmountSwitch } = render(
      <Switch label="整行开关" description="说明文字" checked={false} onChange={onSwitchChange} />,
    );
    const sw = screen.getByRole("switch", { name: "整行开关" });
    expect(sw.getAttribute("aria-describedby")).toBeTruthy();
    fireEvent.click(screen.getByText("说明文字"));
    expect(onSwitchChange).toHaveBeenCalledWith(true);
    unmountSwitch();

    // P1-9 & P1-10: Sidebar keyboard resizer & accessible online/verified indicators
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        relayStatus: "online",
        onlineFprs: ["b".repeat(40)],
        contacts: [
          {
            id: 1,
            name: "Alice",
            fingerprint: "b".repeat(40),
            publicKey: "PUB",
            verified: true,
            createdAt: Date.now(),
          },
        ],
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { unmount: unmountSb } = render(
      <Sidebar onAddContact={vi.fn()} onCreateRoom={vi.fn()} onServerSettings={vi.fn()} onJoin={vi.fn()} />,
    );
    expect(screen.getByRole("img", { name: "对方在线" })).toBeTruthy();
    expect(screen.getByRole("img", { name: "已验证身份" })).toBeTruthy();
    const sep = screen.getByRole("separator", { name: "调整边栏宽度" });
    expect(sep.tabIndex).toBe(0);
    const initialNow = Number(sep.getAttribute("aria-valuenow"));
    fireEvent.keyDown(sep, { key: "ArrowRight" });
    expect(Number(sep.getAttribute("aria-valuenow"))).toBe(initialNow + 16);
    fireEvent.keyDown(sep, { key: "Home" });
    expect(Number(sep.getAttribute("aria-valuenow"))).toBe(260);
    unmountSb();

    // P0-2 & P0-4: Multi-endpoint ContactDetail keeps strictly <=1 Primary when 2nd endpoint enters edit, AND synchronous single-dialog stack (MutationObserver peak dialog[open] <= 1 + exact trigger focus restoration)
    mockMatchMedia(false);
    const contactEp1 = {
      id: "ep_contact_dm_1",
      mode: "dm" as const,
      url: "https://dm1.example",
      secret: "s1",
      name: "私聊节点一",
      transport: "ws" as const,
      contactId: 1,
      groupId: null,
      createdAt: Date.now(),
    };
    const contactEp2 = {
      id: "ep_contact_dm_2",
      mode: "dm" as const,
      url: "https://dm2.example",
      secret: "s2",
      name: "私聊节点二",
      transport: "ws" as const,
      contactId: 1,
      groupId: null,
      createdAt: Date.now() + 1,
    };
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        roomEndpoints: [contactEp1, contactEp2],
        removeRoomEndpoint: vi.fn().mockResolvedValue(undefined),
      }) as unknown as ReturnType<typeof useStore>,
    );
    let maxOpenDialogs = 0;
    const obs = new MutationObserver(() => {
      maxOpenDialogs = Math.max(maxOpenDialogs, document.querySelectorAll("dialog[open]").length);
    });
    obs.observe(document.body, { attributes: true, attributeFilter: ["open"], childList: true, subtree: true });
    const { unmount: unmountCdRoom } = render(
      <ContactDetail
        contact={{
          id: 1,
          name: "秘密联系人",
          fingerprint: "b".repeat(40),
          publicKey: "PUB",
          verified: false,
          createdAt: Date.now(),
        }}
        onClose={vi.fn()}
      />,
    );
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);
    expect(document.querySelectorAll(".button.primary")).toHaveLength(1);
    const editBtns = screen.getAllByRole("button", { name: "编辑节点" });
    fireEvent.click(editBtns[1]);
    expect(document.querySelectorAll(".button.primary")).toHaveLength(1);
    expect((editBtns[0] as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "取消" }));
    expect(document.querySelectorAll(".button.primary")).toHaveLength(1);

    const leaveBtns = screen.getAllByRole("button", { name: "退出服务端房间" });
    leaveBtns[0].focus();
    fireEvent.click(leaveBtns[0]);
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);
    expect(document.querySelectorAll("dialog dialog")).toHaveLength(0);
    const leaveConfirmDlg = screen.getByRole("dialog", { name: "退出服务端房间？" });
    expect(document.activeElement).toBe(within(leaveConfirmDlg).getByRole("button", { name: "取消" }));
    fireEvent.click(within(leaveConfirmDlg).getByRole("button", { name: "取消" }));
    expect(document.querySelectorAll("dialog[open]")).toHaveLength(1);
    expect(screen.getByRole("dialog", { name: "联系人详情" })).toBeTruthy();
    expect(document.activeElement).toBe(leaveBtns[0]);
    expect(maxOpenDialogs).toBeLessThanOrEqual(1);
    obs.disconnect();
    unmountCdRoom();

    // P1-1: IndependentRoom tracks platform & joinApproval edits as dirty
    vi.mocked(useStore).mockReturnValue(makeBaseStore({ relayStatus: "disconnected" }) as unknown as ReturnType<typeof useStore>);
    const onDeployClose = vi.fn();
    const { unmount: unmountIndep } = render(<CreateRoomModal onClose={onDeployClose} onJoin={vi.fn()} onOpenServerSettings={vi.fn()} />);
    fireEvent.click(screen.getByRole("tab", { name: /独立单房间/ }));
    fireEvent.click(screen.getByRole("button", { name: "Vercel" }));
    fireEvent.click(screen.getByRole("button", { name: "关闭" }));
    expect(onDeployClose).not.toHaveBeenCalled();
    expect(screen.getByText(/有未保存的输入/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "继续编辑" }));
    fireEvent.click(screen.getByRole("button", { name: /Cloudflare Workers/ }));
    fireEvent.click(screen.getByRole("button", { name: "群聊" }));
    fireEvent.click(screen.getByRole("checkbox", { name: /开启群聊管理员审批入群/ }));
    fireEvent.click(screen.getByRole("button", { name: "私聊" }));
    fireEvent.click(screen.getByRole("button", { name: "关闭" }));
    expect(onDeployClose).not.toHaveBeenCalled();
    expect(screen.getByText(/有未保存的输入/)).toBeTruthy();
    unmountIndep();

    // P1-4: Sidebar right-click ContextMenu captures anchorEl and restores focus to exact row even when search input was focused
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        relayStatus: "online",
        contacts: [
          {
            id: 1,
            name: "Alice",
            fingerprint: "b".repeat(40),
            publicKey: "PUB",
            verified: true,
            createdAt: Date.now(),
          },
        ],
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { unmount: unmountSbCtx } = render(
      <Sidebar onAddContact={vi.fn()} onCreateRoom={vi.fn()} onServerSettings={vi.fn()} onJoin={vi.fn()} />,
    );
    const searchBox = screen.getByRole("searchbox");
    searchBox.focus();
    expect(document.activeElement).toBe(searchBox);
    const convBtn = screen.getByRole("button", { name: /Alice/ });
    fireEvent.contextMenu(convBtn, { clientX: 40, clientY: 80 });
    expect(screen.getByRole("menu", { name: "会话操作" })).toBeTruthy();
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("menu")).toBeNull();
    expect(document.activeElement).toBe(convBtn);
    unmountSbCtx();

    // P1-6: Shared ToastQueueProvider exposes data-toast-scope="global"|"dialog", carries unread errors into open Modal, filters stale info, and syncs dismiss across both scopes
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        toasts: [
          { id: 10, text: "已有未读错误", kind: "error" },
          { id: 11, text: "旧普通提示", kind: "info" },
        ],
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { unmount: unmountSharedToasts } = render(
      <ToastQueueProvider>
        <Modal title="示例弹窗" onClose={vi.fn()}>
          <p>内容</p>
        </Modal>
        <Toasts />
      </ToastQueueProvider>,
    );
    const globalScope = document.querySelector('.toasts[data-toast-scope="global"]') as HTMLElement;
    const dialogScope = document.querySelector('.toasts[data-toast-scope="dialog"]') as HTMLElement;
    expect(globalScope).toBeTruthy();
    expect(dialogScope).toBeTruthy();
    expect(within(dialogScope).getByRole("alert").textContent).toContain("已有未读错误");
    expect(within(dialogScope).queryByText("旧普通提示")).toBeNull();
    fireEvent.click(within(dialogScope).getByRole("button", { name: "关闭提示" }));
    expect(within(dialogScope).queryByRole("alert")).toBeNull();
    expect(within(globalScope).queryByRole("alert")).toBeNull();
    unmountSharedToasts();

    // P1-11: GroupDetail dual-encodes member online status with visible text & aria-label
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        relayStatus: "online",
        onlineFprs: ["b".repeat(40)],
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { unmount: unmountGd } = render(
      <GroupDetail
        group={{
          id: "g1",
          name: "测试群",
          creator: "a".repeat(40),
          members: ["a".repeat(40), "b".repeat(40)],
          createdAt: Date.now(),
        }}
        onClose={vi.fn()}
      />,
    );
    expect(screen.getByLabelText("秘密联系人 在线")).toBeTruthy();
    expect(screen.getByText("在线")).toBeTruthy();
    unmountGd();

    // P1-2, P1-6, P1-8 & P2-1: CSS mobile sheet drawer, global toast dialog selector, coarse 44px touch targets (incl. sidebar-resizer), and --color-on-* semantic tokens
    const css = fsMod.readFileSync(pathMod.resolve("src/styles.css"), "utf8");
    const lightboxSrc = fsMod.readFileSync(pathMod.resolve("src/components/ImageLightbox.tsx"), "utf8");
    const transferCss = fsMod.readFileSync(pathMod.resolve("src/components/transferCenter.css"), "utf8");
    const searchCss = fsMod.readFileSync(pathMod.resolve("src/components/chatViewExtras.css"), "utf8");
    expect(transferCss).toMatch(/@media \(pointer: coarse\)[\s\S]*?\.tc-filter-btn\s*\{[^}]*min-height:\s*44px/);
    expect(searchCss).toContain('.chat-search-scope-btn[aria-pressed="true"]');
    expect(searchCss).not.toContain("aria-selected");
    expect(css).toContain("--color-on-danger:");
    expect(css).toContain("--color-on-dark:");
    expect(css).toContain("--color-switch-thumb-checked:");
    expect(css).toContain(".overlay.drawer > .sheet");
    expect(css).toContain('body:has(dialog[open]) .toasts[data-toast-scope="global"]');
    expect(css).toContain(".tabs button");
    expect(css).toContain(".lightbox-btn { min-width: 44px; height: 44px; }");
    expect(css).toContain(".sidebar-resizer::before");
    expect(lightboxSrc).not.toContain("text-white");
  });
});
