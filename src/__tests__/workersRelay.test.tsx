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
}));

import { StoreProvider, useStore } from "../lib/store";
import * as pgp from "../lib/pgp";
import { copyText, openExternalUrl } from "../lib/platform";
import {
  buildCloudflareRelayDeployUrl,
  buildRelayInvite,
  parseRelayInvite,
} from "../lib/roomInvite";
import ServerModal from "../components/ServerModal";
import JoinRoomModal from "../components/JoinRoomModal";
import CreateRoomModal from "../components/CreateRoomModal";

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

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

beforeEach(() => {
  mockDb.reset();
  pgp.lockIdentity();
  vi.clearAllMocks();
});

describe("Cloudflare Workers 私人中继前端集成", () => {
  it("StoreProvider 静态加密保存 relaySecretEnc（绝不写明文），并在锁屏与断开时清除内存/密文", async () => {
    const rawSettings = new Map<string, string>();
    const origInvoke = mockDb.invoke;
    vi.spyOn(mockDb, "invoke").mockImplementation(async (cmd, args) => {
      if (cmd === "settings_set" && args) {
        rawSettings.set(String(args.key), String(args.value));
      } else if (cmd === "settings_batch_set_guarded" && args && Array.isArray(args.entries)) {
        for (const e of args.entries as Array<{ key: string; value: string }>) {
          rawSettings.set(String(e.key), String(e.value));
        }
      }
      return origInvoke(cmd, args);
    });

    const { getStore } = await renderWithStore(<div />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });

    // 连接（使用 mock WebSocket 避免真实网络）
    const fakeWs = {
      onopen: null as (() => void) | null,
      onmessage: null as ((ev: { data: unknown }) => void) | null,
      onclose: null as (() => void) | null,
      onerror: null as (() => void) | null,
      send: vi.fn(),
      close: vi.fn(),
    };
    vi.stubGlobal("WebSocket", vi.fn(() => fakeWs));

    const secret = "SuperSecretRelayKey_9988";
    act(() => {
      getStore().connectRelay("wss://my-relay.workers.dev", secret);
    });

    await waitFor(() => {
      const saved = rawSettings.get("relaySecretEnc");
      expect(saved).toBeTruthy();
      expect(saved).not.toContain(secret);
    });
    expect(getStore().relaySecret).toBe(secret);

    // 锁屏立即清除内存中的 relaySecret 与 relayError
    act(() => {
      getStore().lock();
    });
    expect(getStore().relaySecret).toBe("");
    expect(getStore().relayError).toBeNull();

    // 解锁后自动从 relaySecretEnc 解密恢复
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    expect(getStore().relaySecret).toBe(secret);

    // 断开连接清除设置与内存
    act(() => {
      getStore().disconnectRelay();
    });
    expect(getStore().relaySecret).toBe("");
    await waitFor(() => {
      expect(rawSettings.get("relaySecretEnc")).toBe("");
    });
  }, 60000);

  it("ServerModal 支持 Workers 部署引导、白名单校验、预填口令、探测与邀请链接复制", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({
          ok: true,
          kind: "pigeon-relay",
          runtime: "cloudflare-workers",
          protocol: 1,
          server_name: "家庭私人中继",
          requires_secret: true,
          limits: { max_blocks: 512, max_block_bytes: 16384, max_group_members: 128 },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    const { getStore } = await renderWithStore(<ServerModal onClose={() => {}} />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "",
        curve: "curve25519",
      });
    });

    const connectTab = screen.getByRole("tab", { name: /连接私人中继/ });
    const deployTab = screen.getByRole("tab", { name: /部署 Workers 中继/ });
    const goDeployBtn = screen.getByRole("button", { name: /前往部署 Workers 中继/ });
    expect(connectTab.getAttribute("aria-selected")).toBe("true");
    expect(deployTab.textContent).not.toMatch(/1 分钟|免费/);
    expect(goDeployBtn.textContent).not.toMatch(/1 分钟|免费/);

    // 键盘切换到部署页
    fireEvent.keyDown(connectTab, { key: "ArrowRight" });
    expect(document.activeElement).toBe(deployTab);
    const deployPanelEl = screen.getByRole("tabpanel", { name: /部署 Workers 中继/ });
    expect(deployPanelEl.textContent).not.toMatch(/1 分钟|免费|零服务器费用/);
    const deployPanel = within(deployPanelEl);
    expect(deployPanel.getByText(/全部私聊 \+ 多个群聊/)).toBeTruthy();
    expect(deployPanel.getByText(/应用层不限群数，受平台配额约束/)).toBeTruthy();

    fireEvent.change(screen.getByLabelText("中继显示名称 RELAY_NAME"), { target: { value: "家庭中继" } });
    const genSecret = within(screen.getByRole("group", { name: "中继注册口令" })).getByText(/^[\w-]{24}$/).textContent!;
    fireEvent.click(screen.getByRole("checkbox", { name: /ALLOWED_FPRS/ }));
    fireEvent.change(screen.getByLabelText(/其他允许接入的 PGP 指纹/), { target: { value: "bad-hex" } });
    expect(screen.getByRole("alert").textContent).toContain("40 或 64");
    fireEvent.change(screen.getByLabelText(/其他允许接入的 PGP 指纹/), { target: { value: "b".repeat(40) } });

    fireEvent.click(screen.getByRole("button", { name: "一键部署到 Cloudflare Workers" }));
    expect(openExternalUrl).toHaveBeenCalledWith(buildCloudflareRelayDeployUrl());

    fireEvent.click(screen.getByRole("button", { name: "复制全部" }));
    expect(copyText).toHaveBeenCalledWith(expect.stringContaining(`RELAY_NAME=家庭中继\nRELAY_SECRET=${genSecret}\nALLOWED_FPRS=`));

    // 点击「部署好了，去连接中继」自动切换并预填口令
    fireEvent.click(screen.getByRole("button", { name: "部署好了，去连接中继" }));
    expect(connectTab.getAttribute("aria-selected")).toBe("true");
    const secretInput = screen.getByLabelText<HTMLInputElement>(/中继注册口令 RELAY_SECRET/);
    expect(secretInput.value).toBe(genSecret);
    expect(secretInput.type).toBe("password");
    fireEvent.click(screen.getByRole("button", { name: "显示口令" }));
    expect(secretInput.type).toBe("text");

    // 粘贴 pigeon://relay 邀请链接自动解析回填
    const invite = buildRelayInvite({
      url: "https://home-relay.workers.dev",
      secret: "inv-secret-42",
      name: "家庭私人中继",
    });
    fireEvent.change(screen.getByLabelText(/中继地址或邀请链接/), { target: { value: invite } });
    expect(screen.getByLabelText<HTMLInputElement>(/中继地址或邀请链接/).value).toBe("https://home-relay.workers.dev");
    expect(secretInput.value).toBe("inv-secret-42");

    // 探测中继
    fireEvent.click(screen.getByRole("button", { name: "探测中继" }));
    await screen.findByText("Workers");
    expect(fetchSpy).toHaveBeenCalledWith("https://home-relay.workers.dev/health", expect.anything());
    expect(parseRelayInvite(invite).secret).toBe("inv-secret-42");
  }, 60000);

  it("JoinRoomModal 识别 pigeon://relay?... 并直连私人中继", async () => {
    const onClose = vi.fn();
    const { getStore } = await renderWithStore(<JoinRoomModal onClose={onClose} />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Bob",
        email: "bob@example.com",
        passphrase: "",
        curve: "curve25519",
      });
    });

    const fakeWs = {
      onopen: null,
      onmessage: null,
      onclose: null,
      onerror: null,
      send: vi.fn(),
      close: vi.fn(),
    };
    vi.stubGlobal("WebSocket", vi.fn(() => fakeWs));

    const invite = buildRelayInvite({
      url: "https://team-relay.workers.dev",
      secret: "team-secret-77",
      name: "团队私人中继",
    });
    fireEvent.change(screen.getByLabelText(/邀请链接或房间地址/), { target: { value: invite } });
    expect(screen.getByText("团队私人中继")).toBeTruthy();
    expect(screen.queryByLabelText(/入群验证附言/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "连接私人中继" }));

    await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));
    expect(getStore().relayUrl).toBe("wss://team-relay.workers.dev");
    expect(getStore().relaySecret).toBe("team-secret-77");
  }, 60000);

  it("CreateRoomModal 默认优先私人中继群聊并保留独立单房间进阶选项", async () => {
    await renderWithStore(<CreateRoomModal onClose={() => {}} onJoin={() => {}} />);
    expect(screen.getByRole("tab", { name: "私人中继群聊（推荐）" }).getAttribute("aria-selected")).toBe("true");
    expect(screen.getByRole("tab", { name: "独立单房间（进阶高隔离）" }).getAttribute("aria-selected")).toBe("false");
    fireEvent.click(screen.getByRole("tab", { name: "独立单房间（进阶高隔离）" }));
    expect(screen.getByText(/进阶选项：1 个 Cloudflare \/ Vercel 部署 = 1 个物理隔离房间/)).toBeTruthy();
  });

  it("WRELAY-P1-03: connectRelay 在非法 URL 时立即拒绝，零持久化写入 relayUrl 或 relaySecretEnc", async () => {
    const writes: Array<{ key: string; value: string }> = [];
    const origInvoke = mockDb.invoke;
    vi.spyOn(mockDb, "invoke").mockImplementation(async (cmd, args) => {
      if (cmd === "settings_set" && args) {
        writes.push({ key: String(args.key), value: String(args.value) });
      }
      return origInvoke(cmd, args);
    });

    const { getStore } = await renderWithStore(<div />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "",
        curve: "curve25519",
      });
    });

    writes.length = 0;
    act(() => {
      getStore().connectRelay("ws://evil.example.com", "secret-should-not-persist");
    });

    await waitFor(() => expect(getStore().relayError).toMatch(/wss:\/\//));
    expect(getStore().relayUrl).toBe("");
    expect(getStore().relaySecret).toBe("");
    expect(writes.filter((w) => w.key === "relayUrl" || w.key === "relaySecretEnc")).toHaveLength(0);
  }, 60000);
});
