// @vitest-environment jsdom
import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import App from "../App";
import { copyText, openExternalUrl } from "../lib/platform";
import { PIGEON_GITHUB_REPO, buildCloudflareDeployUrl } from "../lib/roomInvite";
import { useStore } from "../lib/store";

vi.mock("../lib/store", () => ({
  StoreProvider: ({ children }: React.PropsWithChildren) => children,
  useStore: vi.fn(),
}));
vi.mock("../lib/platform", () => ({ copyText: vi.fn(), openExternalUrl: vi.fn() }));

function setup(relayStatus = "disconnected") {
  const state = {
    ready: true, initState: "ready", hasIdentity: true, unlocked: true,
    identity: { name: "小林", fingerprint: "a".repeat(40) },
    contacts: [
      { id: 1, name: "周明", fingerprint: "b".repeat(40), createdAt: 1 },
      { id: 2, name: "未导入公钥", fingerprint: "", createdAt: 2 },
    ],
    groups: [], roomEndpoints: [], partials: [], messages: {}, onlineFprs: [], toasts: [],
    endpointsForContact: () => [], endpointForContact: () => undefined,
    relayStatus, relayUrl: "", relaySecret: "", relayError: null, relayServerName: "",
    connectRelay: vi.fn(), disconnectRelay: vi.fn(), toast: vi.fn(),
    createGroup: vi.fn(), joinRoomEndpoint: vi.fn(),
  };
  vi.mocked(useStore).mockReturnValue(state as unknown as ReturnType<typeof useStore>);
  const { rerender } = render(<App />);
  const sidebar = within(screen.getByRole("complementary", { name: "会话列表" }));
  fireEvent.click(sidebar.getByRole("button", { name: "新建房间" }));
  return { state, sidebar, refresh: () => rerender(<App />) };
}

const RELAY_TAB = "私人中继群聊（推荐）";
const ROOM_TAB = "独立单房间（进阶高隔离）";
const tab = (name: string) => screen.getByRole("tab", { name });
const button = (name: string | RegExp) => screen.getByRole("button", { name });
const field = (name: string | RegExp) => screen.getByLabelText<HTMLInputElement>(name);
const secret = () => within(screen.getByRole("group", { name: "房间口令" })).getByText(/^[\w-]{24}$/).textContent!;

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("新建房间", () => {
  it("侧栏只保留一个新建房间入口，默认引导私人中继且保留加入/添加联系人", () => {
    const { sidebar } = setup();
    expect(sidebar.getByRole("button", { name: "新建房间" }).title).toContain("私人中继");
    expect(sidebar.queryByRole("button", { name: "新建群组" })).toBeNull();
    expect(sidebar.queryByRole("button", { name: "部署节点" })).toBeNull();
    expect(sidebar.getByRole("button", { name: "加入房间" })).toBeTruthy();
    expect(sidebar.getByRole("button", { name: "添加联系人" })).toBeTruthy();
    expect(sidebar.getByRole("button", { name: /私人中继/ })).toBeTruthy();
  });

  it.each(["disconnected", "connecting", "online"])("中继状态为 %s 时始终默认打开私人中继群聊（推荐）", (status) => {
    setup(status);
    expect(tab(RELAY_TAB).getAttribute("aria-selected")).toBe("true");
    expect(tab(ROOM_TAB).getAttribute("aria-selected")).toBe("false");
  });

  it("离线时可打开私人中继中心或切至独立单房间，键盘和按钮切换均保留两份草稿", () => {
    const { state, refresh } = setup();
    expect(screen.getByText(/Cloudflare Workers 私人中继/)).toBeTruthy();
    fireEvent.change(field("群名称"), { target: { value: "旅行计划" } });
    const groupPanel = within(screen.getByRole("tabpanel", { name: RELAY_TAB }));
    expect(groupPanel.queryByRole("button", { name: "未导入公钥" })).toBeNull();
    fireEvent.click(groupPanel.getByRole("button", { name: "周明" }));
    expect(button("创建群组").hasAttribute("disabled")).toBe(true);

    // 打开私人中继中心弹窗
    fireEvent.click(button("部署 / 连接私人中继（推荐）"));
    const server = screen.getByRole("dialog", { name: "私人中继（推荐）" });
    fireEvent.click(within(server).getByRole("button", { name: "关闭" }));

    // 切换至独立单房间并填写草稿
    fireEvent.click(button(/改用进阶「独立单房间」/));
    expect(document.activeElement).toBe(tab(ROOM_TAB));
    expect(field("房间名称").maxLength).toBe(64);
    expect(button("私聊").getAttribute("aria-pressed")).toBe("true");
    fireEvent.click(button("群聊"));
    fireEvent.change(field("房间名称"), { target: { value: "读书会" } });
    fireEvent.click(button("Vercel"));
    const draftSecret = secret();

    // 键盘切回私人中继，草稿保留
    fireEvent.keyDown(tab(ROOM_TAB), { key: "ArrowLeft" });
    expect(document.activeElement).toBe(tab(RELAY_TAB));
    expect(field("群名称").value).toBe("旅行计划");
    expect(screen.getByText("选择成员（1 人）")).toBeTruthy();

    state.relayStatus = "online";
    refresh();
    expect(groupPanel.getByRole("button", { name: "周明", pressed: true })).toBeTruthy();
    expect(button("创建群组").hasAttribute("disabled")).toBe(false);

    fireEvent.keyDown(tab(RELAY_TAB), { key: "End" });
    expect(document.activeElement).toBe(tab(ROOM_TAB));
    expect(field("房间名称").value).toBe("读书会");
    expect(button("群聊").getAttribute("aria-pressed")).toBe("true");
    expect(button("Vercel").getAttribute("aria-pressed")).toBe("true");
    expect(secret()).toBe(draftSecret);

    fireEvent.keyDown(tab(ROOM_TAB), { key: "Home" });
    expect(document.activeElement).toBe(tab(RELAY_TAB));
  });

  it("独立单房间保留仓库、两种部署链接及复制内容", async () => {
    setup();
    fireEvent.click(tab(ROOM_TAB));
    const roomSecret = secret();
    fireEvent.click(button("打开 GitHub 仓库"));
    expect(openExternalUrl).toHaveBeenCalledWith(PIGEON_GITHUB_REPO);
    fireEvent.click(button("一键部署到 Cloudflare Workers"));
    expect(openExternalUrl).toHaveBeenCalledWith(buildCloudflareDeployUrl());
    fireEvent.click(screen.getByText(/Wrangler CLI/));
    fireEvent.click(button("复制命令"));
    expect(copyText).toHaveBeenCalledWith(expect.stringMatching(/secret put ROOM_SECRET[\s\S]+wrangler deploy/));
    fireEvent.click(button("群聊"));
    fireEvent.click(button("Vercel"));
    fireEvent.click(button("一键部署到 Vercel"));
    const deployUrl = vi.mocked(openExternalUrl).mock.lastCall![0];
    expect(new URL(deployUrl).hostname).toBe("vercel.com");
    expect(deployUrl).not.toContain(roomSecret);
    fireEvent.click(button("复制部署链接"));
    fireEvent.click(button("复制全部"));
    await screen.findAllByText("已复制");
    expect(copyText).toHaveBeenCalledWith(deployUrl);
    expect(copyText).toHaveBeenCalledWith("ROOM_MODE=group\nROOM_NAME=密鸽群聊\nROOM_SECRET=" + roomSecret + "\nJOIN_APPROVAL=true");
  });

  it("独立单房间验证白名单后将房间名称和新生成的口令带入加入流程", async () => {
    const { state } = setup();
    fireEvent.click(tab(ROOM_TAB));
    fireEvent.change(field("房间名称"), { target: { value: " 午后茶室 " } });
    const initial = secret();
    fireEvent.click(button("重新生成"));
    const regenerated = secret();
    expect(regenerated).not.toBe(initial);
    fireEvent.click(screen.getByRole("checkbox", { name: /ALLOWED_FPRS/ }));
    const guests = field(/其他成员的 PGP 指纹/);
    fireEvent.change(guests, { target: { value: "x".repeat(40) } });
    expect(screen.getByRole("alert").textContent).toContain("40 或 64");
    expect(screen.queryByRole("button", { name: /第 4 步/ })).toBeNull();
    fireEvent.change(guests, { target: { value: "b".repeat(40) + "\n" + "c".repeat(64) } });
    expect(screen.getByText(/ROOM_MODE=dm/).textContent).toContain("ALLOWED_FPRS=" + [
      "a".repeat(40), "b".repeat(40), "c".repeat(64),
    ].join(","));
    fireEvent.click(button(/第 4 步/));
    expect(field(/房间口令/).value).toBe(regenerated);
    const address = field(/邀请链接或房间地址/);
    expect(address.value).toBe("");
    fireEvent.change(address, { target: { value: "https://room.test" } });
    fireEvent.click(button("验证并加入"));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(state.joinRoomEndpoint).toHaveBeenCalledWith(expect.objectContaining({
      url: "https://room.test", alias: "午后茶室", secret: regenerated,
    }));
  });

  it("已连接时私人中继建群，创建中不可关闭或切换，失败后可重试", async () => {
    const { state } = setup("online");
    expect(tab(RELAY_TAB).getAttribute("aria-selected")).toBe("true");
    expect(tab(RELAY_TAB).title).toBe("私人中继已连接");
    expect(document.activeElement).toBe(field("群名称"));
    fireEvent.change(field("群名称"), { target: { value: " 项目协作 " } });
    const panel = within(screen.getByRole("tabpanel"));
    fireEvent.click(panel.getByRole("button", { name: "周明" }));
    state.createGroup.mockRejectedValueOnce(new Error("连接不可用")).mockResolvedValueOnce(undefined);
    fireEvent.click(button("创建群组"));
    expect(button("创建中…").hasAttribute("disabled")).toBe(true);
    expect(button("关闭").hasAttribute("disabled")).toBe(true);
    expect(tab(ROOM_TAB).hasAttribute("disabled")).toBe(true);
    fireEvent.keyDown(screen.getByRole("dialog"), { key: "Escape" });
    expect((await screen.findByRole("alert")).textContent).toBe("连接不可用");
    fireEvent.click(button("创建群组"));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(state.createGroup).toHaveBeenLastCalledWith("项目协作", [1]);
  });

  it.each(["unlocked", "hasIdentity"] as const)("失去 %s 后恢复会话不会重新打开含口令的面板", (key) => {
    const { state, refresh } = setup();
    if (key === "unlocked") {
      fireEvent.click(tab(ROOM_TAB));
      fireEvent.click(button(/第 4 步/));
    }
    state[key] = false;
    refresh();
    state[key] = true;
    refresh();
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});
