// @vitest-environment jsdom
import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ConfirmDialog, Modal, PigeonIcon } from "../components/common";
import AddContactModal from "../components/AddContactModal";
import JoinRoomModal from "../components/JoinRoomModal";
import MessageBubble from "../components/MessageBubble";
import { buildSignedBundle, createKeyring, pqIdentityAnchor, safetyNumberV2 } from "../lib/bundle";
import { generateIdentity, signDetachedWithPrivateKeyB64 } from "../lib/pgp";
import { copyText } from "../lib/platform";
import { useStore } from "../lib/store";

vi.mock("../lib/store", () => ({ useStore: vi.fn() }));
vi.mock("../lib/platform", () => ({ copyText: vi.fn() }));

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
});
