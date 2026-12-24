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
import { Modal, Toasts } from "../components/common";
import { copyText, openExternalUrl } from "../lib/platform";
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

    render(<App />);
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
    vi.mocked(useStore).mockReturnValue(makeBaseStore({ unlocked: false, view: { type: "chat", contactId: 1 } }) as unknown as ReturnType<typeof useStore>);
    rerender(<App />);
    expect(document.title).toBe("密鸽");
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

    // 2. 群聊聚类：发送者名称在 first 顶部，头像锚定在 last 底部
    expect(firstArticle.querySelector(".message-sender")?.textContent).toBe("小明");
    expect(firstArticle.querySelector(".message-avatar-slot")).toBeTruthy();
    expect(lastArticle.querySelector(".message-sender")).toBeNull();
    expect(lastArticle.querySelector(".message-avatar-slot")).toBeNull();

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
});
