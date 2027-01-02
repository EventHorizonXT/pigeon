// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { createMockTauriDb } from "./mockTauriDb";

const mockDb = createMockTauriDb();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => mockDb.invoke(cmd, args),
}));

vi.mock("../lib/platform", () => ({
  copyText: vi.fn(),
  openExternalUrl: vi.fn(),
  pasteText: vi.fn(),
}));

import { StoreProvider, useStore } from "../lib/store";
import * as pgp from "../lib/pgp";
import * as pqSession from "../lib/pqSession";
import { RelayClient, type WebSocketLike } from "../lib/relay";
import { buildRelayInvite } from "../lib/roomInvite";
import AddContactModal from "../components/AddContactModal";
import CreateRoomModal from "../components/CreateRoomModal";
import ServerModal from "../components/ServerModal";

class FakeSocket implements WebSocketLike {
  sent: Array<Record<string, unknown>> = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;

  send(data: string) {
    this.sent.push(JSON.parse(data) as Record<string, unknown>);
  }
  close() {
    this.closed = true;
    this.onclose?.();
  }
  emit(frame: Record<string, unknown>) {
    this.onmessage?.({ data: JSON.stringify(frame) });
  }
}

async function renderWithStore(children: React.ReactNode) {
  let latest!: ReturnType<typeof useStore>;
  function Probe() {
    latest = useStore();
    return null;
  }
  const view = render(
    <StoreProvider>
      <Probe />
      {children}
    </StoreProvider>,
  );
  await waitFor(() => expect(latest?.ready).toBe(true));
  return { getStore: () => latest, ...view };
}

beforeEach(() => {
  mockDb.reset();
  pgp.lockIdentity();
  vi.clearAllMocks();
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("同中继成员发现与「在此中继中隐藏我」隐私控制", () => {
  it("RelayClient: 握手零窗口携带 discoverable，等待 visibility_ok，兼容旧版 bad_frame 且不断连", async () => {
    const sockets: FakeSocket[] = [];
    const visEvents: Array<[boolean | null, boolean | null]> = [];
    const alice = await pgp.generateIdentity({ name: "Alice", email: "a@example.com", passphrase: "pw" });
    await pgp.unlockIdentity(alice.privateKey, "pw");
    let desired = false;

    const client = new RelayClient({
      secret: "s1",
      getDesiredDiscoverable: () => desired,
      socketFactory: () => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      },
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => null,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      getToken: () => null,
      setToken: () => {},
      handlers: {
        onVisibilityState: (disc, dirEnabled) => visEvents.push([disc, dirEnabled]),
      },
    });

    client.connect("wss://relay-a.workers.dev");
    const ws = sockets[0];
    ws.emit({ type: "hello", server_name: "Relay A", nonce: "n1" });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "auth")).toBe(true));
    expect(ws.sent.find((f) => f.type === "auth")?.discoverable).toBe(false);

    // 转入 register 时同样携带 discoverable: false
    ws.emit({ type: "error", code: "unknown_account", op: "auth", message: "missing" });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "register")).toBe(true));
    expect(ws.sent.find((f) => f.type === "register")?.discoverable).toBe(false);

    ws.emit({ type: "register_ok", token: "tok-a", discoverable: false, directory_enabled: true });
    expect(client.status).toBe("online");
    expect(visEvents).toEqual([[false, true]]);

    // setDiscoverable 必须严格等待 visibility_ok
    let resolved = false;
    const toggleP = client.setDiscoverable(true).then((r) => {
      resolved = true;
      return r;
    });
    expect(resolved).toBe(false);
    expect(ws.sent[ws.sent.length - 1]).toEqual({ type: "set_discoverable", discoverable: true });
    ws.emit({ type: "visibility_ok", discoverable: true });
    await expect(toggleP).resolves.toEqual({ ok: true, discoverable: true });

    // 旧版不支持 set_discoverable / directory_list：返回 unsupported 且保持在线
    const unsupVisP = client.setDiscoverable(false);
    ws.emit({ type: "error", code: "bad_frame", message: "未知帧类型: set_discoverable" });
    await expect(unsupVisP).resolves.toMatchObject({ ok: false, unsupported: true });
    expect(client.status).toBe("online");

    const unsupDirP = client.listDirectory({ query: "bob" });
    const dirFrame = ws.sent[ws.sent.length - 1];
    expect(dirFrame).toMatchObject({ type: "directory_list", query: "bob" });
    ws.emit({ type: "error", code: "bad_frame", message: "unknown variant `directory_list`" });
    await expect(unsupDirP).resolves.toEqual({
      enabled: false,
      unsupported: true,
      members: [],
      total: 0,
      hasMore: false,
      rawCount: 0,
    });
    expect(client.status).toBe("online");
    desired = true;
    expect(desired).toBe(true);
    client.disconnect();
  }, 60000);

  it("ServerModal & StoreProvider: 按中继地址隔离隐藏偏好（零跨中继泄露）、锁屏竞态不落盘、在线切换等待 visibility_ok", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const { getStore } = await renderWithStore(<ServerModal onClose={() => {}} />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });

    const urlInput = screen.getByLabelText<HTMLInputElement>(/中继地址或邀请链接/);
    const hideCheckbox = screen.getByRole<HTMLInputElement>("switch", { name: /不在同中继成员列表中显示我/ });

    // 1) 连接前对 relay-a 开启隐藏，切换到 relay-b 时必须重置为 false（零跨中继泄露）
    fireEvent.change(urlInput, { target: { value: "https://relay-a.workers.dev" } });
    fireEvent.click(hideCheckbox);
    await waitFor(() => expect(hideCheckbox.checked).toBe(true));
    expect(getStore().getRelayHiddenForUrl("https://relay-a.workers.dev")).toBe(true);
    await waitFor(() => expect(screen.getByText("连接时即隐藏")).toBeTruthy());

    fireEvent.change(urlInput, { target: { value: "https://relay-b.workers.dev" } });
    expect(hideCheckbox.checked).toBe(false);
    expect(getStore().getRelayHiddenForUrl("https://relay-b.workers.dev")).toBe(false);

    // 切回 relay-a 后依然为隐藏，点击连接时首帧即携带 discoverable: false
    fireEvent.change(urlInput, { target: { value: "https://relay-a.workers.dev" } });
    expect(hideCheckbox.checked).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "连接私人中继" }));
    await waitFor(() => expect(sockets.length).toBe(1));
    act(() => {
      sockets[0].emit({ type: "hello", server_name: "Relay A", nonce: "n1" });
    });
    await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "auth")).toBe(true));
    expect(sockets[0].sent.find((f) => f.type === "auth")?.discoverable).toBe(false);

    act(() => {
      sockets[0].emit({ type: "auth_ok", token: "tok-a", queued: 0, discoverable: false, directory_enabled: true });
    });
    await waitFor(() => expect(screen.getByText("已在此中继隐藏")).toBeTruthy());

    // 2) 在线切换为可见：等待 visibility_ok 期间显示「等待中继确认…」，确认后才改为「同中继成员可见」
    fireEvent.click(hideCheckbox);
    await waitFor(() => expect(screen.getByText("等待中继确认…")).toBeTruthy());
    expect(screen.getByText("等待中继确认…")).toBeTruthy();
    expect(sockets[0].sent.some((f) => f.type === "set_discoverable" && f.discoverable === true)).toBe(true);
    act(() => {
      sockets[0].emit({ type: "visibility_ok", discoverable: true });
    });
    await waitFor(() => expect(screen.getByText("同中继成员可见")).toBeTruthy());
    expect(getStore().relayServerHidden).toBe(false);

    // 3) 断开连接后接入 relay-b，不应继承 relay-a 的偏好（未修改默认省略 discoverable）
    fireEvent.click(screen.getByRole("button", { name: "断开连接" }));
    act(() => {
      getStore().connectRelay("wss://relay-b.workers.dev", "secret-b");
    });
    await waitFor(() => expect(sockets.length).toBe(2));
    act(() => {
      sockets[1].emit({ type: "hello", server_name: "Relay B", nonce: "n2" });
    });
    await waitFor(() => expect(sockets[1].sent.some((f) => f.type === "auth")).toBe(true));
    expect(sockets[1].sent.find((f) => f.type === "auth")?.discoverable).toBeUndefined();

    // 4) 锁屏竞态安全：离线保存 relayVisibilityEnc 时被锁屏中止，严禁锁屏后落盘
    act(() => {
      getStore().disconnectRelay();
    });
    await act(async () => {
      await new Promise((r) => setTimeout(r, 30));
    });
    const origVis = await mockDb.invoke("settings_get", { key: "relayVisibilityEnc" });
    const origEnc = pqSession.encryptLocalStringWithSession;
    let releaseEnc!: () => void;
    let hitEnc!: () => void;
    const hitEncP = new Promise<void>((r) => { hitEnc = r; });
    const spy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (h, plain, aad) => {
      if (aad === "relay-visibility" && plain.includes("relay-c.workers.dev")) {
        hitEnc();
        await new Promise<void>((r) => { releaseEnc = r; });
      }
      return origEnc(h, plain, aad);
    });

    let toggleRes!: Promise<boolean>;
    act(() => {
      toggleRes = getStore().setRelayHidden(true, "https://relay-c.workers.dev");
    });
    await hitEncP;
    act(() => {
      getStore().lock();
    });
    releaseEnc();
    expect(await toggleRes!).toBe(false);
    spy.mockRestore();
    expect(await mockDb.invoke("settings_get", { key: "relayVisibilityEnc" })).toBe(origVis);
  }, 60000);

  it("AddContactModal: 同中继成员搜索/零信任一键添加（忽略服务端伪造昵称）及目录关闭/不支持状态", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const bobKey = await pgp.generateIdentity({ name: "Bob真实姓名", email: "bob@example.com", passphrase: "" });
    const onAdded = vi.fn();

    const { getStore } = await renderWithStore(<AddContactModal onClose={() => {}} onAdded={onAdded} />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "",
        curve: "curve25519",
      });
    });

    // 离线时默认打开粘贴公钥
    expect(screen.getByRole("tab", { name: "粘贴公钥" }).getAttribute("aria-selected")).toBe("true");
    // 切到同中继成员，确认提示文案已更新为「私人中继」
    fireEvent.click(screen.getByRole("tab", { name: "按指纹查找" }));
    expect(screen.getByText(/连接私人中继/)).toBeTruthy();

    // 上线并切换到同中继成员
    act(() => {
      getStore().connectRelay("wss://relay-dir.workers.dev", "dir-sec");
    });
    await waitFor(() => expect(sockets.length).toBe(1));
    act(() => {
      sockets[0].emit({ type: "hello", server_name: "Dir Relay", nonce: "n1" });
    });
    await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "auth")).toBe(true));
    act(() => {
      sockets[0].emit({ type: "auth_ok", token: "tok", queued: 0, discoverable: true, directory_enabled: true });
    });
    await waitFor(() => expect(getStore().relayStatus).toBe("online"));

    fireEvent.click(screen.getByRole("tab", { name: "同中继成员" }));
    await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "directory_list")).toBe(true));
    const dirReq = sockets[0].sent.find((f) => f.type === "directory_list")!;
    act(() => {
      sockets[0].emit({
        type: "directory",
        req_id: dirReq.req_id,
        enabled: true,
        total: 1,
        has_more: false,
        members: [
          {
            fingerprint: bobKey.fingerprint,
            display_name: "服务端冒名昵称",
            has_bundle: false,
            online: true,
          },
        ],
      });
    });

    await screen.findByText("服务端冒名昵称");
    fireEvent.click(screen.getByRole("button", { name: "添加" }));
    await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "key_lookup")).toBe(true));
    act(() => {
      sockets[0].emit({
        type: "key",
        fingerprint: bobKey.fingerprint,
        public_key: bobKey.publicKey,
        bundle: null,
      });
    });

    await waitFor(() => expect(onAdded).toHaveBeenCalledTimes(1));
    // 严格断言：最终联系人昵称来自经本机验真的 OpenPGP 公钥，绝非服务端返回昵称！
    expect(onAdded.mock.calls[0][0].name).toBe("Bob真实姓名");
    expect(onAdded.mock.calls[0][0].fingerprint).toBe(bobKey.fingerprint);

    // 验证目录关闭状态
    fireEvent.click(screen.getByRole("button", { name: "刷新成员目录" }));
    const dirReqs = sockets[0].sent.filter((f) => f.type === "directory_list");
    const lastReq = dirReqs[dirReqs.length - 1];
    act(() => {
      sockets[0].emit({
        type: "directory",
        req_id: lastReq.req_id,
        enabled: false,
        total: 0,
        has_more: false,
        members: [],
      });
    });
    await screen.findByText(/此中继已关闭成员目录/);

    // 验证旧版本不支持状态
    fireEvent.click(screen.getByRole("button", { name: "刷新成员目录" }));
    act(() => {
      sockets[0].emit({
        type: "error",
        code: "bad_frame",
        message: "未知帧类型: directory_list",
      });
    });
    await screen.findByText(/当前私人中继版本不支持成员目录/);
  }, 60000);

  it("CreateRoomModal: 在线时可选择尚未添加的同中继成员，提交建群前自动零信任核验添加再建群", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const carolKey = await pgp.generateIdentity({ name: "Carol本机名", email: "carol@example.com", passphrase: "" });
    const onClose = vi.fn();

    const { getStore } = await renderWithStore(<CreateRoomModal onClose={onClose} onJoin={() => {}} />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "",
        curve: "curve25519",
      });
    });

    act(() => {
      getStore().connectRelay("wss://relay-grp.workers.dev", "grp-sec");
    });
    await waitFor(() => expect(sockets.length).toBe(1));
    act(() => {
      sockets[0].emit({ type: "hello", server_name: "Group Relay", nonce: "n1" });
    });
    await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "auth")).toBe(true));
    act(() => {
      sockets[0].emit({ type: "auth_ok", token: "tok", queued: 0, discoverable: true, directory_enabled: true });
    });
    await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "directory_list")).toBe(true));

    const dirReq = sockets[0].sent.find((f) => f.type === "directory_list")!;
    act(() => {
      sockets[0].emit({
        type: "directory",
        req_id: dirReq.req_id,
        enabled: true,
        total: 1,
        has_more: false,
        members: [
          {
            fingerprint: carolKey.fingerprint,
            display_name: "Carol展示名",
            has_bundle: false,
            online: true,
          },
        ],
      });
    });

    const listGroup = await screen.findByRole("group", { name: "同中继可发现成员列表" });
    fireEvent.change(screen.getByLabelText("群名称"), { target: { value: "新项目群" } });
    fireEvent.click(within(listGroup).getByRole("button", { name: /Carol展示名/ }));
    expect(screen.getByText("选择成员（1 人）")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "创建群组" }));
    await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "key_lookup")).toBe(true));
    act(() => {
      sockets[0].emit({
        type: "key",
        fingerprint: carolKey.fingerprint,
        public_key: carolKey.publicKey,
        bundle: null,
      });
    });

    await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "group_create")).toBe(true));
    expect(sockets[0].sent.find((f) => f.type === "group_create")).toEqual({
      type: "group_create",
      name: "新项目群",
      members: [carolKey.fingerprint],
    });
    expect(getStore().contacts.find((c) => c.fingerprint === carolKey.fingerprint)?.name).toBe("Carol本机名");
    await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));
  }, 60000);

  it("DIR-P1-01: held setRelayHidden 遇上并发 connectRelay 时串行落盘且不覆盖最新配置；已隐藏中继 A 可显式以 hidden:false 重连；busy 禁用连接按钮", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const { getStore } = await renderWithStore(<ServerModal onClose={() => {}} />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });

    // 先对 relay-a 开启隐藏
    await act(async () => {
      await getStore().setRelayHidden(true, "wss://relay-a.workers.dev");
    });
    expect(getStore().getRelayHiddenForUrl("wss://relay-a.workers.dev")).toBe(true);

    // 挂起 setRelayHidden(true, relay-c) 的加密步骤，制造并发竞态
    const origEnc = pqSession.encryptLocalStringWithSession;
    let releaseStale!: () => void;
    let hitStale!: () => void;
    const hitStaleP = new Promise<void>((r) => { hitStale = r; });
    const spy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (h, plain, aad) => {
      if (aad === "relay-visibility" && plain.includes("relay-c.workers.dev")) {
        hitStale();
        await new Promise<void>((r) => { releaseStale = r; });
      }
      return origEnc(h, plain, aad);
    });

    let stalePromise!: Promise<boolean>;
    act(() => {
      stalePromise = getStore().setRelayHidden(true, "wss://relay-c.workers.dev");
    });
    await hitStaleP;

    // 加密未完成期间，连接按钮必须处于 disabled（relayVisibilityBusy === true）
    const urlInput = screen.getByLabelText<HTMLInputElement>(/中继地址或邀请链接/);
    fireEvent.change(urlInput, { target: { value: "https://relay-a.workers.dev" } });
    expect(screen.getByRole("button", { name: "连接私人中继" }).hasAttribute("disabled")).toBe(true);

    // 并发调用 connectRelay(relay-a, sec, { hidden: false }) 显式覆盖此前隐藏态
    act(() => {
      getStore().connectRelay("wss://relay-a.workers.dev", "sec-a", { hidden: false });
    });
    releaseStale();
    expect(await stalePromise).toBe(false);
    spy.mockRestore();

    // 等串行写入链排空后，锁定并重新解锁验证持久态：必须是 relay-a + hidden:false
    await act(async () => {
      await new Promise((r) => setTimeout(r, 20));
    });
    act(() => {
      getStore().lock();
    });
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    expect(getStore().relayUrl).toBe("wss://relay-a.workers.dev");
    expect(getStore().relaySecret).toBe("sec-a");
    expect(getStore().relayHidden).toBe(false);
    expect(getStore().getRelayHiddenForUrl("wss://relay-a.workers.dev")).toBe(false);
  }, 60000);

  it("DIR-P1-02: CreateRoomModal 选两位目录成员建群，首位成功、第二位失败时不产生幽灵计数且重试可成功建群", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const bobKey = await pgp.generateIdentity({ name: "Bob成功", email: "bob@example.com", passphrase: "" });
    const carolKey = await pgp.generateIdentity({ name: "Carol重试", email: "carol@example.com", passphrase: "" });
    const onClose = vi.fn();

    const { getStore } = await renderWithStore(<CreateRoomModal onClose={onClose} onJoin={() => {}} />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "",
        curve: "curve25519",
      });
    });

    act(() => {
      getStore().connectRelay("wss://relay-partial.workers.dev", "p-sec");
    });
    await waitFor(() => expect(sockets.length).toBe(1));
    act(() => {
      sockets[0].emit({ type: "hello", server_name: "Partial Relay", nonce: "n1" });
    });
    await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "auth")).toBe(true));
    act(() => {
      sockets[0].emit({ type: "auth_ok", token: "tok", queued: 0, discoverable: true, directory_enabled: true });
    });
    await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "directory_list")).toBe(true));
    const dirReq = sockets[0].sent.find((f) => f.type === "directory_list")!;
    act(() => {
      sockets[0].emit({
        type: "directory",
        req_id: dirReq.req_id,
        enabled: true,
        total: 2,
        has_more: false,
        members: [
          { fingerprint: bobKey.fingerprint, display_name: "Bob展示", has_bundle: false, online: true },
          { fingerprint: carolKey.fingerprint, display_name: "Carol展示", has_bundle: false, online: true },
        ],
      });
    });

    const listGroup = await screen.findByRole("group", { name: "同中继可发现成员列表" });
    fireEvent.change(screen.getByLabelText("群名称"), { target: { value: "双人协作群" } });
    fireEvent.click(within(listGroup).getByRole("button", { name: /Bob展示/ }));
    fireEvent.click(within(listGroup).getByRole("button", { name: /Carol展示/ }));
    expect(screen.getByText("选择成员（2 人）")).toBeTruthy();

    // 提交：Bob 返回有效公钥，Carol 返回伪造不匹配公钥导致失败
    fireEvent.click(screen.getByRole("button", { name: "创建群组" }));
    await waitFor(() => expect(sockets[0].sent.filter((f) => f.type === "key_lookup").length).toBe(1));
    act(() => {
      sockets[0].emit({ type: "key", fingerprint: bobKey.fingerprint, public_key: bobKey.publicKey, bundle: null });
    });
    await waitFor(() => expect(sockets[0].sent.filter((f) => f.type === "key_lookup").length).toBe(2));
    act(() => {
      sockets[0].emit({ type: "key", fingerprint: carolKey.fingerprint, public_key: bobKey.publicKey, bundle: null });
    });

    await screen.findByRole("alert");
    // Bob 已移入已选联系人且从目录列表消失，总选中数严格保持 2（无双计/幽灵计数）
    expect(screen.getByText("选择成员（2 人）")).toBeTruthy();
    expect(screen.getByText("已选 1")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Bob成功", pressed: true })).toBeTruthy();

    // 重试仅再次查询 Carol 并成功建群
    fireEvent.click(screen.getByRole("button", { name: "创建群组" }));
    await waitFor(() => expect(sockets[0].sent.filter((f) => f.type === "key_lookup").length).toBe(3));
    expect(sockets[0].sent.filter((f) => f.type === "key_lookup")[2].fingerprint).toBe(carolKey.fingerprint);
    act(() => {
      sockets[0].emit({ type: "key", fingerprint: carolKey.fingerprint, public_key: carolKey.publicKey, bundle: null });
    });
    await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "group_create")).toBe(true));
    const grp = sockets[0].sent.find((f) => f.type === "group_create")!;
    expect((grp.members as string[]).sort()).toEqual([bobKey.fingerprint, carolKey.fingerprint].sort());
    await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));
  }, 60000);

  it("DIR-P2-01: RelayClient 并发 directory_list 时，req_2 错误不会中止无关在途 req_1", async () => {
    const sockets: FakeSocket[] = [];
    const alice = await pgp.generateIdentity({ name: "Alice", email: "a@example.com", passphrase: "pw" });
    await pgp.unlockIdentity(alice.privateKey, "pw");
    const client = new RelayClient({
      secret: "s1",
      handlers: {},
      socketFactory: () => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      },
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => null,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      getToken: () => null,
      setToken: () => {},
    });

    client.connect("wss://relay-conc.workers.dev");
    const ws = sockets[0];
    ws.emit({ type: "hello", server_name: "Conc", nonce: "n1" });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "auth")).toBe(true));
    ws.emit({ type: "auth_ok", token: "tok", queued: 0, discoverable: true, directory_enabled: true });

    const p1 = client.listDirectory({ query: "bob" });
    const p2 = client.listDirectory({ query: "bad" });
    const dirs = ws.sent.filter((f) => f.type === "directory_list");
    expect(dirs).toHaveLength(2);
    const req1 = String(dirs[0].req_id);
    const req2 = String(dirs[1].req_id);

    ws.emit({ type: "error", code: "bad_frame", op: "directory_list", req_id: req2, message: "query 格式无效" });
    await expect(p2).rejects.toThrow(/query 格式无效/);

    // req_1 依然在途并可正常收到响应
    ws.emit({
      type: "directory",
      req_id: req1,
      enabled: true,
      total: 0,
      has_more: false,
      members: [],
    });
    await expect(p1).resolves.toEqual({ enabled: true, members: [], total: 0, hasMore: false, rawCount: 0 });
    client.disconnect();
  }, 60000);

  it("P1-1: A 与 B 均隐藏时取消 A 隐藏期间粘贴 B 邀请链接并释放，B 仍保持隐藏且首帧发送 discoverable:false；支持 A->B->A", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const { getStore } = await renderWithStore(<ServerModal onClose={() => {}} />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    await act(async () => {
      await getStore().setRelayHidden(true, "https://relay-a.workers.dev");
      await getStore().setRelayHidden(true, "https://relay-b.workers.dev");
    });

    const origEnc = pqSession.encryptLocalStringWithSession;
    let releaseA!: () => void;
    let hitA!: () => void;
    const hitAP = new Promise<void>((r) => { hitA = r; });
    const spy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (h, plain, aad) => {
      if (aad === "relay-visibility" && plain.includes("relay-a.workers.dev") && plain.includes("false")) {
        hitA();
        await new Promise<void>((r) => { releaseA = r; });
      }
      return origEnc(h, plain, aad);
    });

    const urlInput = screen.getByLabelText<HTMLInputElement>(/中继地址或邀请链接/);
    const hideCheckbox = screen.getByRole<HTMLInputElement>("switch", { name: /不在同中继成员列表中显示我/ });
    fireEvent.change(urlInput, { target: { value: "https://relay-a.workers.dev" } });
    expect(hideCheckbox.checked).toBe(true);
    fireEvent.click(hideCheckbox);
    await hitAP;

    // 切换粘贴 B 的邀请链接
    const inviteB = buildRelayInvite({ url: "https://relay-b.workers.dev", secret: "sec-b", name: "Relay B" });
    fireEvent.change(urlInput, { target: { value: inviteB } });
    expect(hideCheckbox.checked).toBe(true);

    // 释放 A 的加密完成后，B 的勾选框与存储仍须为 true
    releaseA();
    await act(async () => {
      await new Promise((r) => setTimeout(r, 20));
    });
    spy.mockRestore();
    expect(hideCheckbox.checked).toBe(true);
    expect(getStore().getRelayHiddenForUrl("https://relay-b.workers.dev")).toBe(true);

    fireEvent.click(screen.getByRole("button", { name: "连接私人中继" }));
    await waitFor(() => expect(sockets.length).toBe(1));
    act(() => {
      sockets[0].emit({ type: "hello", server_name: "Relay B", nonce: "nb" });
    });
    await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "auth")).toBe(true));
    expect(sockets[0].sent.find((f) => f.type === "auth")?.discoverable).toBe(false);
    expect(getStore().getRelayHiddenForUrl("https://relay-b.workers.dev")).toBe(true);
  }, 60000);

  it("P1-2 (A & B): 在线隐藏确认遇批量写失败后重解锁绝不发送 discoverable:true；加密挂起时断开仍持久化隐藏偏好", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const { getStore } = await renderWithStore(<div />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });

    act(() => {
      getStore().connectRelay("wss://relay-p12.workers.dev", "s12");
    });
    await waitFor(() => expect(sockets.length).toBe(1));
    act(() => {
      sockets[0].emit({ type: "hello", server_name: "P12", nonce: "n1" });
    });
    await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "auth")).toBe(true));
    act(() => {
      sockets[0].emit({ type: "auth_ok", token: "tok-12", queued: 0, discoverable: true, directory_enabled: true });
    });
    await waitFor(() => expect(getStore().relayStatus).toBe("online"));

    // 复现 A: 拦截 settings_batch_set_guarded 模拟落盘失败
    const origInvoke = mockDb.invoke;
    const batchFailSpy = vi.spyOn(mockDb, "invoke").mockImplementation(async (cmd, args) => {
      if (cmd === "settings_batch_set_guarded") {
        throw new Error("simulated disk failure");
      }
      return origInvoke(cmd, args);
    });
    await act(async () => {
      const ok = await getStore().setRelayHidden(true);
      expect(ok).toBe(false);
    });
    // 预落盘失败时未向中继提交错误宣称
    expect(sockets[0].sent.some((f) => f.type === "set_discoverable")).toBe(false);
    batchFailSpy.mockRestore();

    // 复现 A (post-ack failure): 模拟 pre-write 成功但仅 post-ack 失败，仍不得在下一次解锁时发送 discoverable:true
    let batchCount = 0;
    const postFailSpy = vi.spyOn(mockDb, "invoke").mockImplementation(async (cmd, args) => {
      if (cmd === "settings_batch_set_guarded") {
        batchCount += 1;
        if (batchCount === 2) throw new Error("post-ack disk failure");
      }
      return origInvoke(cmd, args);
    });
    let hideP!: Promise<boolean>;
    act(() => {
      hideP = getStore().setRelayHidden(true);
    });
    await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "set_discoverable" && f.discoverable === false)).toBe(true));
    act(() => {
      sockets[0].emit({ type: "visibility_ok", discoverable: false });
    });
    await act(async () => {
      await hideP;
    });
    postFailSpy.mockRestore();

    // 锁屏后重新解锁：自动重连 resume 绝不能发送 discoverable:true（必为 false）
    act(() => {
      getStore().lock();
    });
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    await waitFor(() => expect(sockets.length).toBe(2));
    act(() => {
      sockets[1].emit({ type: "hello", server_name: "P12", nonce: "n2" });
    });
    await waitFor(() => expect(sockets[1].sent.some((f) => f.type === "resume")).toBe(true));
    expect(sockets[1].sent.find((f) => f.type === "resume")?.discoverable).toBe(false);

    // 复现 B: 挂起本地 relay-visibility 加密期间点击 disconnectRelay，解锁后偏好必须仍为 hidden:true
    act(() => {
      sockets[1].emit({ type: "auth_ok", token: "tok-12", queued: 0, discoverable: true, directory_enabled: true });
    });
    await waitFor(() => expect(getStore().relayStatus).toBe("online"));
    await act(async () => {
      const showP = getStore().setRelayHidden(false);
      await waitFor(() => expect(sockets[1].sent.some((f) => f.type === "set_discoverable" && f.discoverable === true)).toBe(true));
      act(() => {
        sockets[1].emit({ type: "visibility_ok", discoverable: true });
      });
      await showP;
    });

    const origEnc = pqSession.encryptLocalStringWithSession;
    let releaseVis!: () => void;
    let hitVis!: () => void;
    const hitVisP = new Promise<void>((r) => { hitVis = r; });
    let holdOnce = true;
    const encSpy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (h, plain, aad) => {
      if (holdOnce && aad === "relay-visibility" && plain.includes("relay-p12.workers.dev") && plain.includes("true")) {
        holdOnce = false;
        hitVis();
        await new Promise<void>((r) => { releaseVis = r; });
      }
      return origEnc(h, plain, aad);
    });
    let hideBP!: Promise<boolean>;
    act(() => {
      hideBP = getStore().setRelayHidden(true);
    });
    await hitVisP;
    act(() => {
      getStore().disconnectRelay();
    });
    releaseVis();
    await act(async () => {
      await hideBP;
      await new Promise((r) => setTimeout(r, 20));
    });
    encSpy.mockRestore();

    act(() => {
      getStore().lock();
    });
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    expect(getStore().getRelayHiddenForUrl("wss://relay-p12.workers.dev")).toBe(true);
  }, 60000);

  it("P1-3 & P2-5: 切换中继 A->B 时 AddContactModal 与 CreateRoomModal 立刻清空搜索/行/选择，支持同中继隐藏已选成员芯片与原始分页游标", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const aFpr = "a".repeat(40);
    const { getStore } = await renderWithStore(
      <>
        <AddContactModal onClose={() => {}} onAdded={() => {}} />
        <CreateRoomModal onClose={() => {}} onJoin={() => {}} />
      </>,
    );
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "",
        curve: "curve25519",
      });
    });

    // 连上中继 A 并加载 50 条（含 aFpr）
    act(() => {
      getStore().connectRelay("wss://relay-sw-a.workers.dev", "sa");
    });
    await waitFor(() => expect(sockets.length).toBe(1));
    act(() => {
      sockets[0].emit({ type: "hello", server_name: "A", nonce: "na" });
    });
    await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "auth")).toBe(true));
    act(() => {
      sockets[0].emit({ type: "auth_ok", token: "ta", queued: 0, discoverable: true, directory_enabled: true });
    });
    await waitFor(() => expect(sockets[0].sent.filter((f) => f.type === "directory_list").length).toBeGreaterThanOrEqual(1));
    const page1Members = [
      { fingerprint: aFpr, display_name: "RelayA独有成员", has_bundle: false, online: true },
      ...Array.from({ length: 49 }, (_, i) => ({
        fingerprint: (i + 1).toString(16).padStart(40, "0"),
        display_name: `成员${i + 1}`,
        has_bundle: false,
        online: false,
      })),
    ];
    for (const req of sockets[0].sent.filter((f) => f.type === "directory_list")) {
      act(() => {
        sockets[0].emit({
          type: "directory",
          req_id: req.req_id,
          enabled: true,
          total: 120,
          has_more: true,
          members: page1Members,
        });
      });
    }

    const addDialog = screen.getByRole("dialog", { name: "添加联系人" });
    const createDialog = screen.getByRole("dialog", { name: "新建房间" });

    // CreateRoomModal 中选中 RelayA独有成员
    const roomList = await within(createDialog).findByRole("group", { name: "同中继可发现成员列表" });
    fireEvent.click(within(roomList).getByRole("button", { name: /RelayA独有成员/ }));
    expect(within(createDialog).getByRole("list", { name: "已选同中继成员" })).toBeTruthy();

    // P2-5: AddContactModal 加载第 2 页时包含 1 条重叠指纹 -> 去重渲染 99 条，但下一页 wire offset 必须是 100 而非 99
    const beforeAddDirCount = sockets[0].sent.filter((f) => f.type === "directory_list").length;
    fireEvent.click(within(addDialog).getByRole("tab", { name: "同中继成员" }));
    await waitFor(() =>
      expect(sockets[0].sent.filter((f) => f.type === "directory_list").length).toBeGreaterThan(beforeAddDirCount),
    );
    const addPage1Req = sockets[0].sent.filter((f) => f.type === "directory_list").pop()!;
    act(() => {
      sockets[0].emit({
        type: "directory",
        req_id: addPage1Req.req_id,
        enabled: true,
        total: 120,
        has_more: true,
        members: page1Members,
      });
    });
    await within(addDialog).findByText("已显示 50 / 120 位成员");
    fireEvent.click(within(addDialog).getByRole("button", { name: "加载更多" }));
    await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "directory_list" && f.offset === 50)).toBe(true));
    const page2Req = sockets[0].sent.find((f) => f.type === "directory_list" && f.offset === 50)!;
    const page2Members = [
      page1Members[0], // 1 条重叠
      ...Array.from({ length: 49 }, (_, i) => ({
        fingerprint: (i + 51).toString(16).padStart(40, "0"),
        display_name: `二页${i + 1}`,
        has_bundle: false,
        online: false,
      })),
    ];
    act(() => {
      sockets[0].emit({
        type: "directory",
        req_id: page2Req.req_id,
        enabled: true,
        total: 120,
        has_more: true,
        members: page2Members,
      });
    });
    await within(addDialog).findByText("已显示 99 / 120 位成员");
    fireEvent.click(within(addDialog).getByRole("button", { name: "加载更多" }));
    await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "directory_list" && f.offset === 100)).toBe(true));

    // P2-5: 输入变更立即清除旧查询行，不携带旧行到防抖窗口
    fireEvent.change(within(addDialog).getByLabelText("搜索同中继成员"), { target: { value: "新词" } });
    expect(within(addDialog).queryByText("RelayA独有成员")).toBeNull();

    // P1-3: 切换到中继 B -> B 收到的 directory_list 不含 A 的搜索词，旧行与 CreateRoomModal 选中项全部清零
    act(() => {
      getStore().disconnectRelay();
      getStore().connectRelay("wss://relay-sw-b.workers.dev", "sb");
    });
    await waitFor(() => expect(sockets.length).toBe(2));
    act(() => {
      sockets[1].emit({ type: "hello", server_name: "B", nonce: "nb" });
    });
    await waitFor(() => expect(sockets[1].sent.some((f) => f.type === "auth")).toBe(true));
    act(() => {
      sockets[1].emit({ type: "auth_ok", token: "tb", queued: 0, discoverable: true, directory_enabled: true });
    });
    await waitFor(() => expect(sockets[1].sent.some((f) => f.type === "directory_list")).toBe(true));
    for (const req of sockets[1].sent.filter((f) => f.type === "directory_list")) {
      expect(req.query).toBeUndefined();
      act(() => {
        sockets[1].emit({ type: "directory", req_id: req.req_id, enabled: false, total: 0, has_more: false, members: [] });
      });
    }
    expect(within(createDialog).getByText("选择成员（0 人）")).toBeTruthy();
    expect(within(createDialog).queryByRole("list", { name: "已选同中继成员" })).toBeNull();
    expect(within(addDialog).queryByText("RelayA独有成员")).toBeNull();
  }, 60000);

  it("P1-4 & P2-1 & P2-2: 原样旧版 Rust serde 错误不误伤 update_bundle；断连重连清空中途 waiters；无 req_id 响应不误结算显式 req_id 请求", async () => {
    const sockets: FakeSocket[] = [];
    const alice = await pgp.generateIdentity({ name: "Alice", email: "a@example.com", passphrase: "pw" });
    await pgp.unlockIdentity(alice.privateKey, "pw");
    const client = new RelayClient({
      secret: "s1",
      handlers: {},
      socketFactory: () => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      },
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => JSON.stringify({ v: 2, gen: 2 }),
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      getToken: () => null,
      setToken: () => {},
    });

    client.connect("wss://relay-compat.workers.dev");
    const ws1 = sockets[0];
    ws1.emit({ type: "hello", server_name: "OldRust", nonce: "n1" });
    await waitFor(() => expect(ws1.sent.some((f) => f.type === "auth")).toBe(true));
    ws1.emit({ type: "auth_ok", token: "tok", queued: 0 });

    // P1-4: 逐字回放旧版 HEAD Rust serde 错误（expected one of 列表中包含 update_bundle）
    const pDir = client.listDirectory({ query: "bob" });
    ws1.emit({
      type: "error",
      code: "bad_frame",
      message: "无法解析: unknown variant `directory_list`, expected one of `register`, `auth`, `resume`, `update_bundle`, `send`, `group_create`, `group_add`, `group_leave`, `presence`, `key_lookup`, `ack`",
    });
    await expect(pDir).resolves.toEqual({ enabled: false, unsupported: true, members: [], total: 0, hasMore: false, rawCount: 0 });

    const pVis = client.setDiscoverable(false);
    ws1.emit({
      type: "error",
      code: "bad_frame",
      message: "无法解析: unknown variant `set_discoverable`, expected one of `register`, `auth`, `resume`, `update_bundle`, `send`, `group_create`, `group_add`, `group_leave`, `presence`, `key_lookup`, `ack`",
    });
    await expect(pVis).resolves.toMatchObject({ ok: false, unsupported: true });

    // update_bundle 必须仍保持受支持状态
    expect(client.publishBundleWithStatus(true).status).toBe("sent");

    // P2-2: 无 req_id 的 directory 帧不得结算带显式 req_id 的请求
    const pExplicit = client.listDirectory({ query: "b" });
    const reqExplicit = ws1.sent.filter((f) => f.type === "directory_list").pop()!;
    ws1.emit({ type: "directory", enabled: true, total: 1, has_more: false, members: [{ fingerprint: "b".repeat(40), display_name: "错误无ID", has_bundle: false, online: true }] });
    ws1.emit({ type: "directory", req_id: reqExplicit.req_id, enabled: true, total: 0, has_more: false, members: [] });
    await expect(pExplicit).resolves.toMatchObject({ total: 0, members: [] });

    // P2-1: 传输意外关闭（onclose）立即结算旧 socket waiters，不泄露到重连后的 socket
    const pCloseVis = client.setDiscoverable(false);
    const pCloseDir = client.listDirectory({ query: "c" });
    ws1.close();
    await expect(pCloseVis).resolves.toEqual({ ok: false, error: "连接已断开" });
    await expect(pCloseDir).rejects.toThrow("连接已断开");
    client.disconnect();
  }, 60000);
});
