// @vitest-environment jsdom
import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ConfirmDialog, Modal, PigeonIcon } from "../components/common";
import AddContactModal from "../components/AddContactModal";
import ChatView from "../components/ChatView";
import JoinRoomModal from "../components/JoinRoomModal";
import MessageBubble from "../components/MessageBubble";
import Onboarding from "../components/Onboarding";
import SettingsView from "../components/SettingsView";
import UnlockModal from "../components/UnlockModal";
import { buildSignedBundle, createKeyring, pqIdentityAnchor, safetyNumberV2 } from "../lib/bundle";
import { encodeAttachmentMessage } from "../lib/fileTransfer";
import pkg from "../../package.json";
import { generateIdentity, signDetachedWithPrivateKeyB64 } from "../lib/pgp";
import { copyText, loadAttachmentBlobUrl, saveBinaryAttachment } from "../lib/platform";
import { useStore } from "../lib/store";

vi.mock("../lib/store", () => ({ useStore: vi.fn() }));
vi.mock("../lib/platform", () => ({
  copyText: vi.fn(),
  pasteText: vi.fn(),
  saveTextFile: vi.fn(),
  saveBinaryAttachment: vi.fn().mockResolvedValue("report.pdf"),
  loadAttachmentBlobUrl: vi.fn().mockResolvedValue(null),
}));

function mockStore(fields: Record<string, unknown> = {}) {
  vi.mocked(useStore).mockReturnValue({ toasts: [], ...fields } as unknown as ReturnType<typeof useStore>);
}
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("密鸽交互", () => {
  it("多处挂载信鸽时，遮罩和渐变互不干扰", () => {
    const { container } = render(<React.StrictMode><PigeonIcon /><PigeonIcon /></React.StrictMode>);
    const ids = Array.from(container.querySelectorAll("[id]"), (el) => el.id);
    expect(container.querySelectorAll(".pigeon-icon > svg")).toHaveLength(2);
    expect(new Set(ids).size).toBe(ids.length);
    expect(container.querySelectorAll("path[mask]").length).toBeGreaterThan(0);
  });

  it("刷新父组件时保持输入位置，Escape 只调用最新回调", () => {
    mockStore();
    const old = vi.fn(), close = vi.fn();
    const form = (onClose: () => void) => (
      <Modal title="编辑" onClose={onClose}><input /><input aria-label="备注" /></Modal>
    );
    const { rerender } = render(form(old));
    const field = screen.getByLabelText("备注");
    field.focus();
    rerender(form(close));
    expect(document.activeElement).toBe(field);
    fireEvent.keyDown(field, { key: "Escape" });
    expect(close).toHaveBeenCalledOnce();
    expect(old).not.toHaveBeenCalled();
  });

  it("替换邀请地址后清除原口令和预期指纹，探测到必填口令后等待输入", async () => {
    const probeRoom = vi.fn().mockResolvedValue({ roomName: "B", mode: "dm", transports: ["ws"], requiresSecret: true });
    const joinRoomEndpoint = vi.fn().mockResolvedValue({});
    mockStore({ probeRoom, joinRoomEndpoint });
    render(<JoinRoomModal onClose={vi.fn()} />);
    const url = screen.getByLabelText(/邀请链接或房间地址/);
    const secret = screen.getByLabelText(/房间口令/);
    fireEvent.change(url, { target: { value: "pigeon://room?url=https%3A%2F%2Fa.test&secret=first&peer=abc" } });
    expect((secret as HTMLInputElement).value).toBe("first");
    fireEvent.change(url, { target: { value: "https://b.test" } });
    expect((secret as HTMLInputElement).value).toBe("");
    fireEvent.click(screen.getByText("探测房间"));
    await screen.findByText("房间口令（必填）");
    expect(screen.getByText("验证并加入").hasAttribute("disabled")).toBe(true);
    fireEvent.change(secret, { target: { value: "second" } });
    fireEvent.click(screen.getByText("验证并加入"));
    await waitFor(() => expect(joinRoomEndpoint).toHaveBeenCalledWith({
      url: "https://b.test", alias: "", secret: "second", expectedPeerFpr: undefined,
    }));
  });

  it("从已签名的密钥束预览与详情一致的安全码，编辑后撤销预览", async () => {
    const local = { pgpFpr: "a".repeat(40), pqFpr: "b".repeat(64) };
    mockStore({ identity: { fingerprint: local.pgpFpr }, pqAnchor: local.pqFpr });
    const peer = await generateIdentity({ name: "Test", email: "test@example.com" });
    const bundle = await buildSignedBundle(
      { pgpFpr: peer.fingerprint, pgpPublic: peer.publicKey, keyring: createKeyring() },
      (bytes) => signDetachedWithPrivateKeyB64(bytes, peer.privateKey),
    );
    const code = await safetyNumberV2(local, { pgpFpr: peer.fingerprint, pqFpr: pqIdentityAnchor(bundle) });
    const { container } = render(<AddContactModal onAdded={vi.fn()} onClose={vi.fn()} />);
    const field = screen.getByLabelText("对方的公钥或密钥束");
    fireEvent.change(field, { target: { value: JSON.stringify(bundle) } });
    fireEvent.click(screen.getByText("解析公钥"));
    await screen.findByLabelText("备注名");
    expect(container.querySelector(".safety-grid")?.textContent).toBe(code.replaceAll(" ", ""));
    fireEvent.change(field, { target: { value: "invalid" } });
    expect(screen.queryByLabelText("备注名")).toBeNull();
    fireEvent.click(screen.getByText("解析公钥"));
    expect(await screen.findByRole("alert")).toBeTruthy();
  });

  it("离线消息直接复制全部密文块，不复制明文", async () => {
    mockStore();
    render(<MessageBubble message={{
      id: 1, status: "local", direction: "out", body: "本地文字", blocks: ["a", "b"], contactId: 1,
      groupId: null, signatureOk: true, createdAt: 1, msgId: "msg", senderFpr: null,
    }} />);
    fireEvent.click(screen.getByRole("button", { name: "复制密文" }));
    await screen.findByText("已复制");
    expect(copyText).toHaveBeenCalledWith("a\n\nb");
  });

  it("取消危险操作不触发确认，执行失败时保留弹窗", async () => {
    mockStore();
    const confirm = vi.fn().mockRejectedValue(new Error("操作失败"));
    const close = vi.fn();
    render(<ConfirmDialog title="清空？" action="确认清空" description="不可撤销" onConfirm={confirm} onClose={close} />);
    fireEvent.click(screen.getByText("取消"));
    expect(confirm).not.toHaveBeenCalled();
    expect(close).toHaveBeenCalledOnce();
    fireEvent.click(screen.getByText("确认清空"));
    expect((await screen.findByRole("alert")).textContent).toBe("操作失败");
    expect(close).toHaveBeenCalledOnce();
  });

  it("锁屏门禁页不暴露昵称、邮箱与指纹（identity 为空时仅凭 gateHasPassphrase 工作），支持键盘切换明文并提交解锁", async () => {
    const unlock = vi.fn().mockResolvedValue(undefined);
    mockStore({
      identity: null,
      gateHasPassphrase: true,
      unlock,
    });
    const { container } = render(<UnlockModal />);
    expect(container.textContent).toContain("密鸽已锁定");
    const toggleBtn = screen.getByRole("button", { name: "显示口令" });
    expect(toggleBtn.getAttribute("tabindex")).not.toBe("-1");
    expect(toggleBtn.getAttribute("aria-pressed")).toBe("false");
    fireEvent.click(toggleBtn);
    expect(screen.getByRole("button", { name: "隐藏口令" }).getAttribute("aria-pressed")).toBe("true");
    const input = screen.getByLabelText("访问口令");
    fireEvent.change(input, { target: { value: "my-secret-pass" } });
    fireEvent.click(screen.getByRole("button", { name: "解锁" }));
    await waitFor(() => expect(unlock).toHaveBeenCalledWith("my-secret-pass"));
  });

  it("首次创建身份强制至少 6 位访问口令，导入页支持本地文件选择且隐藏原生 file 焦点陷阱", async () => {
    const createIdentity = vi.fn().mockResolvedValue(undefined);
    const importIdentityFlow = vi.fn().mockResolvedValue(undefined);
    mockStore({ createIdentity, importIdentityFlow });
    render(<Onboarding />);

    fireEvent.change(screen.getByLabelText("昵称"), { target: { value: "林晓" } });
    fireEvent.change(screen.getByLabelText("访问口令（至少 6 位）"), { target: { value: "12345" } });
    fireEvent.change(screen.getByLabelText("确认访问口令"), { target: { value: "12345" } });
    fireEvent.click(screen.getByRole("button", { name: "创建身份" }));
    expect((await screen.findByRole("alert")).textContent).toContain("至少需要 6 位");
    expect(createIdentity).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText("访问口令（至少 6 位）"), { target: { value: "pass-123456" } });
    fireEvent.change(screen.getByLabelText("确认访问口令"), { target: { value: "pass-123456" } });
    fireEvent.click(screen.getByRole("button", { name: "创建身份" }));
    await waitFor(() => expect(createIdentity).toHaveBeenCalledWith(expect.objectContaining({
      name: "林晓",
      passphrase: "pass-123456",
    })));

    fireEvent.click(screen.getByRole("button", { name: "导入已有身份" }));
    const fileInput = screen.getByLabelText("选择密钥或备份文件") as HTMLInputElement;
    expect(fileInput.hidden).toBe(true);
    const jsonBytes = new TextEncoder().encode('{"kind":"pigeon-full-backup"}');
    const backupFile = new File([jsonBytes], "backup.pigeon.json", { type: "application/json" });
    Object.defineProperty(backupFile, "arrayBuffer", { value: () => Promise.resolve(jsonBytes.buffer) });
    fireEvent.change(fileInput, { target: { files: [backupFile] } });
    expect(await screen.findByText(/已载入文件：backup\.pigeon\.json/)).toBeTruthy();
  });

  it("设置页展示锁定与数据保护且不含敏感字样，可保存备用抹除口令", async () => {
    const setWipePassphrase = vi.fn().mockResolvedValue(undefined);
    const setFailedWipeLimit = vi.fn().mockResolvedValue(undefined);
    const setSetting = vi.fn().mockResolvedValue(undefined);
    mockStore({
      identity: {
        name: "陈默",
        email: "chenmo@example.com",
        publicKey: "PUB",
        privateKey: "PRIV",
        fingerprint: "a".repeat(40),
        curve: "curve25519",
        hasPassphrase: true,
        createdAt: 1,
      },
      settings: { blockSize: 1200, autoLockMins: 0, lockOnBlur: false },
      wipeProtection: { hasWipePassphrase: false, failedWipeLimit: 0, failedUnlockCount: 0 },
      unlocked: true,
      contacts: [],
      setWipePassphrase,
      clearWipePassphrase: vi.fn(),
      setFailedWipeLimit,
      setSetting,
      changePass: vi.fn(),
      wipeData: vi.fn(),
      toast: vi.fn(),
      lock: vi.fn(),
      setView: vi.fn(),
      pqFpr: "p".repeat(64),
      pqAnchor: "q".repeat(64),
      myOrg: null,
      rotateKeys: vi.fn(),
      selfRevoke: vi.fn(),
      revokeContact: vi.fn(),
      createOrg: vi.fn(),
      issueCertTo: vi.fn(),
      exportFullBackup: vi.fn(),
    });
    const { container } = render(<SettingsView />);
    fireEvent.click(screen.getByRole("tab", { name: "锁定与数据保护" }));
    expect(container.textContent).not.toMatch(/胁迫|duress/i);
    expect(container.textContent).toContain("备用抹除口令");
    expect(container.textContent).toContain("连续输错自动抹掉数据");

    fireEvent.click(screen.getByRole("button", { name: "设置备用口令" }));
    fireEvent.change(screen.getByLabelText("当前访问口令"), { target: { value: "main-pass-1" } });
    fireEvent.change(screen.getByLabelText("备用抹除口令（至少 6 位）"), { target: { value: "erase-pass-9" } });
    fireEvent.change(screen.getByLabelText("确认备用抹除口令"), { target: { value: "erase-pass-9" } });
    expect(screen.getByRole("button", { name: "保存备用抹除口令" }).hasAttribute("disabled")).toBe(true);
    fireEvent.click(screen.getByLabelText(/我已了解，输入备用抹除口令/));
    fireEvent.click(screen.getByRole("button", { name: "保存备用抹除口令" }));
    await waitFor(() => expect(setWipePassphrase).toHaveBeenCalledWith("main-pass-1", "erase-pass-9"));

    fireEvent.click(screen.getByRole("tab", { name: "版本与危险操作" }));
    const expectedVersionRe = new RegExp(`v${pkg.version.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`);
    expect(container.textContent).toMatch(expectedVersionRe);
    expect(container.textContent).not.toMatch(/胁迫|duress/i);
  });

  it("附件消息渲染进度条、取消与保存按钮，绝不暴露内部前缀", async () => {
    const cancelFileTransfer = vi.fn();
    const toast = vi.fn();
    const body = encodeAttachmentMessage({
      fileId: "0123456789abcdef0123456789abcdef",
      name: "季度报告.pdf",
      mime: "application/pdf",
      size: 2 * 1024 * 1024,
      sha256: "abcdef0123456789".repeat(4),
      totalChunks: 12,
      caption: "请查收",
    });

    mockStore({
      toast,
      cancelFileTransfer,
      saveAttachmentFile: saveBinaryAttachment,
      loadAttachmentPreviewUrl: loadAttachmentBlobUrl,
      fileTransfers: {
        "0123456789abcdef0123456789abcdef": {
          fileId: "0123456789abcdef0123456789abcdef",
          name: "季度报告.pdf",
          mime: "application/pdf",
          size: 2 * 1024 * 1024,
          direction: "out",
          completedChunks: 6,
          totalChunks: 12,
          stage: "transferring",
          status: "sending",
        },
      },
    });
    const msg = {
      id: 9,
      status: "sending" as const,
      direction: "out" as const,
      body,
      blocks: [],
      contactId: 1,
      groupId: null,
      signatureOk: true,
      createdAt: 1,
      msgId: "msg-att",
      senderFpr: null,
    };
    const { container, rerender } = render(<MessageBubble message={msg} />);
    expect(container.textContent).toContain("季度报告.pdf");
    expect(container.textContent).toContain("6/12 · 50%");
    expect(container.textContent).toContain("请查收");
    expect(container.textContent).not.toContain("__PIGEON_ATTACHMENT_V1__");
    // P2-02: 进度条必须提供语义化 progressbar role 与 aria-valuenow
    const bar = screen.getByRole("progressbar");
    expect(bar.getAttribute("aria-valuenow")).toBe("50");
    fireEvent.click(screen.getByRole("button", { name: "取消" }));
    expect(cancelFileTransfer).toHaveBeenCalledWith("0123456789abcdef0123456789abcdef");

    mockStore({
      toast,
      cancelFileTransfer,
      saveAttachmentFile: saveBinaryAttachment,
      loadAttachmentPreviewUrl: loadAttachmentBlobUrl,
      fileTransfers: {
        "0123456789abcdef0123456789abcdef": {
          fileId: "0123456789abcdef0123456789abcdef",
          name: "季度报告.pdf",
          mime: "application/pdf",
          size: 2 * 1024 * 1024,
          direction: "out",
          completedChunks: 12,
          totalChunks: 12,
          stage: "ready",
          status: "ready",
        },
      },
    });
    rerender(<MessageBubble message={{ ...msg, status: "sent" }} />);
    fireEvent.click(screen.getByRole("button", { name: "保存文件" }));
    await waitFor(() =>
      expect(saveBinaryAttachment).toHaveBeenCalledWith(
        "0123456789abcdef0123456789abcdef",
        "季度报告.pdf",
        "application/pdf",
        {
          expectedSize: 2 * 1024 * 1024,
          expectedSha256: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        },
      ),
    );
    expect(loadAttachmentBlobUrl).not.toHaveBeenCalled();
  });

  it("聊天页支持选择任意文件端到端加密发送", async () => {
    const sendFile = vi.fn().mockResolvedValue({ fileId: "f1" });
    const contact = {
      id: 1,
      name: "周明",
      publicKey: "PUBKEY",
      fingerprint: "a".repeat(40),
      verified: true,
      createdAt: 1,
    };
    mockStore({
      messages: { "1": [] },
      partials: [],
      contacts: [contact],
      sendMessage: vi.fn(),
      sendGroupMessage: vi.fn(),
      sendFile,
      importOfflineEncryptedFile: vi.fn(),
      receivePaste: vi.fn(),
      unlocked: true,
      relayStatus: "offline",
      toast: vi.fn(),
      identity: { fingerprint: "b".repeat(40), revokedAt: null },
      pqFpr: "p".repeat(64),
      onlineFprs: [],
      roomRuntimes: {},
      endpointForGroup: () => undefined,
      endpointForContact: () => undefined,
      endpointsForContact: () => [],
      reconnectRoomEndpoint: vi.fn(),
      contactSecurity: () => ({ pqFpr: null, pqAnchor: null, legacy: false, chain: null, revoked: null }),
      setView: vi.fn(),
    });
    render(<ChatView contact={contact} input="附带说明" setInput={vi.fn()} />);
    const picker = screen.getByLabelText("选择要加密发送的文件") as HTMLInputElement;
    const f = new File([new Uint8Array([1, 2, 3])], "photo.png", { type: "image/png" });
    fireEvent.change(picker, { target: { files: [f] } });
    await waitFor(() =>
      expect(sendFile).toHaveBeenCalledWith(
        expect.objectContaining({
          contact,
          group: undefined,
          preferredEndpointId: undefined,
          expectedSenderFpr: "b".repeat(40),
          expectedPeerFpr: contact.fingerprint.toLowerCase(),
        }),
        f,
        { caption: "附带说明" },
      ),
    );
  });
});
