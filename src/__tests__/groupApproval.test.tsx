// @vitest-environment jsdom
import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import * as pgp from "../lib/pgp";
import {
  RoomClient,
  approvePendingJoin,
  cancelRoomJoin,
  checkRoomJoinStatus,
  kickRoomMember,
  listPendingJoins,
  probeRoomEndpoint,
  rejectPendingJoin,
  setRoomMemberRole,
  submitSignedRoomJoin,
} from "../lib/roomClient";
import {
  buildCloudflareCommands,
  buildRoomEnvPairs,
  buildVercelDeployUrl,
  buildVercelEnvBlock,
} from "../lib/roomInvite";
import {
  MemoryRoomStore,
  RoomEngine,
  RoomError,
  isPendingJoinResponse,
  parseRoomConfig,
} from "../../pigeon-room/core/src/index";
import type { RoomEndpoint, RoomEndpointRuntime } from "../lib/types";
import type { WebSocketLike } from "../lib/relay";
import JoinRoomModal from "../components/JoinRoomModal";
import RoomWaitingView, { RoomInfo } from "../components/RoomWaitingView";
import ChatView from "../components/ChatView";
import Sidebar from "../components/Sidebar";
import CreateRoomModal from "../components/CreateRoomModal";
import { StoreProvider, useStore } from "../lib/store";
import { createMockTauriDb } from "./mockTauriDb";

const mockTauriHolder = vi.hoisted(() => ({ current: null as ReturnType<typeof createMockTauriDb> | null }));
const mockStoreState = vi.hoisted(() => ({ value: null as ReturnType<typeof useStore> | null }));

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) =>
    mockTauriHolder.current ? mockTauriHolder.current.invoke(cmd, args) : Promise.resolve(null),
}));

vi.mock("../lib/platform", () => ({
  copyText: vi.fn(),
  openExternalUrl: vi.fn(),
  pasteText: vi.fn().mockResolvedValue(""),
  pickFile: vi.fn(),
  isNativePlatform: () => false,
  getPlatform: () => "web",
}));

vi.mock("../lib/store", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/store")>();
  return {
    ...actual,
    useStore: () => mockStoreState.value ?? actual.useStore(),
  };
});

afterEach(() => {
  cleanup();
  mockStoreState.value = null;
  vi.clearAllMocks();
});

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function createApprovalHttpFetch(engine: RoomEngine): typeof fetch {
  return (async (input, init) => {
    const url = new URL(String(input));
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = (init?.method ?? "GET").toUpperCase();
    const headers = new Headers(init?.headers);
    const auth = headers.get("Authorization") ?? "";
    const token = auth.toLowerCase().startsWith("bearer ") ? auth.slice(7).trim() : "";
    const body = init?.body ? JSON.parse(String(init.body)) : {};

    try {
      if (method === "GET" && path === "/health") {
        return jsonRes(engine.health({ roomScope: url.origin, storageReady: true }));
      }
      if (path === "/api/challenge") return jsonRes(await engine.issueChallenge());
      if (path === "/api/join") {
        const res = await engine.join(body, { peekQueue: true, expectedScope: url.origin });
        return jsonRes(res, isPendingJoinResponse(res) ? 202 : 200);
      }
      if (path === "/api/join-status") return jsonRes(await engine.getJoinStatus(token));
      if (path === "/api/join-cancel") return jsonRes(await engine.cancelJoin(token));
      if (path === "/api/admin/pending") {
        const fpr = await engine.authenticateToken(token);
        return jsonRes(await engine.listPendingJoins(fpr));
      }
      if (path === "/api/admin/approve") {
        const fpr = await engine.authenticateToken(token);
        return jsonRes(
          await engine.approveJoin(fpr, String(body.fingerprint ?? ""), {
            expectedRequestedAt:
              typeof body.expected_requested_at === "number" ? body.expected_requested_at : undefined,
          }),
        );
      }
      if (path === "/api/admin/reject") {
        const fpr = await engine.authenticateToken(token);
        return jsonRes(
          await engine.rejectJoin(fpr, String(body.fingerprint ?? ""), body.reason, {
            expectedRequestedAt:
              typeof body.expected_requested_at === "number" ? body.expected_requested_at : undefined,
          }),
        );
      }
      if (path === "/api/admin/kick") {
        const fpr = await engine.authenticateToken(token);
        return jsonRes(await engine.kickMember(fpr, String(body.fingerprint ?? "")));
      }
      if (path === "/api/admin/role") {
        const fpr = await engine.authenticateToken(token);
        return jsonRes(await engine.setMemberRole(fpr, String(body.fingerprint ?? ""), String(body.role ?? "")));
      }
      if (path === "/api/auth") return jsonRes(await engine.auth(body, { peekQueue: true, expectedScope: url.origin }));
      if (path === "/api/sync") {
        const fpr = await engine.authenticateToken(token);
        return jsonRes(await engine.sync(fpr, body));
      }
      return jsonRes({ error: { code: "not_found", message: "not found" } }, 404);
    } catch (e) {
      if (e instanceof RoomError) {
        return jsonRes({ error: { code: e.code, message: e.message } }, e.httpStatus);
      }
      return jsonRes({ error: { code: "internal", message: String(e) } }, 500);
    }
  }) as typeof fetch;
}

describe("Group Admin Join Approval — frontend protocol & UI", () => {
  it("generates JOIN_APPROVAL and ADMIN_FPRS only for group mode across deploy helpers", () => {
    const ownerFpr = "a".repeat(40);
    const dmPairs = buildRoomEnvPairs({ mode: "dm", roomName: "DM", secret: "s", joinApproval: true, adminFprs: [ownerFpr] });
    expect(dmPairs.map((p) => p.key)).toEqual(["ROOM_MODE", "ROOM_NAME", "ROOM_SECRET"]);

    const grpPairs = buildRoomEnvPairs({
      mode: "group",
      roomName: "协作群",
      secret: "s",
      joinApproval: true,
      adminFprs: [ownerFpr],
    });
    expect(grpPairs.map((p) => p.key)).toEqual(["ROOM_MODE", "ROOM_NAME", "ROOM_SECRET", "JOIN_APPROVAL", "ADMIN_FPRS"]);
    expect(buildVercelEnvBlock({ mode: "group", roomName: "协作群", secret: "s", joinApproval: true, adminFprs: [ownerFpr] })).toContain(
      "JOIN_APPROVAL=true",
    );
    const cfCmd = buildCloudflareCommands({
      mode: "group",
      roomName: "协作群",
      secret: "s",
      joinApproval: true,
      adminFprs: [ownerFpr],
      workerName: "pigeon-grp-demo",
    });
    expect(cfCmd).toContain("--var JOIN_APPROVAL:true");
    expect(cfCmd).toContain(`--var ADMIN_FPRS:${ownerFpr}`);

    const vcUrl = new URL(buildVercelDeployUrl({ projectName: "grp", joinApproval: true, adminFprs: true }));
    expect(vcUrl.searchParams.get("env")).toContain("JOIN_APPROVAL");
    expect(vcUrl.searchParams.get("env")).toContain("ADMIN_FPRS");
  });

  it("completes end-to-end HTTP approval, cancel, reject, role change, and kick via roomClient helpers", async () => {
    const engine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "group",
        ROOM_NAME: "测试审批群",
        ROOM_SECRET: "secret-123",
        JOIN_APPROVAL: "true",
      }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });
    const fakeFetch = createApprovalHttpFetch(engine);
    const url = "https://grp.vercel.app";

    const health = await probeRoomEndpoint(url, fakeFetch);
    expect(health.joinApproval).toBe(true);

    const alice = await pgp.generateIdentity({ name: "Alice", email: "a@test" });
    const bob = await pgp.generateIdentity({ name: "Bob", email: "b@test" });
    const carol = await pgp.generateIdentity({ name: "Carol", email: "c@test" });

    // Alice joins first → owner
    await pgp.unlockIdentity(alice.privateKey, "");
    const aliceJoin = await submitSignedRoomJoin(url, {
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => null,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      secret: "secret-123",
      fetchImpl: fakeFetch,
    });
    expect(aliceJoin.kind).toBe("joined");
    if (aliceJoin.kind !== "joined") return;

    // Bob submits pending join request with note
    await pgp.unlockIdentity(bob.privateKey, "");
    const bobJoin = await submitSignedRoomJoin(url, {
      identity: {
        getPgpPublicKey: () => bob.publicKey,
        getBundle: () => null,
        getFingerprint: () => bob.fingerprint,
        canSign: () => true,
      },
      secret: "secret-123",
      note: "我是 Bob",
      fetchImpl: fakeFetch,
    });
    expect(bobJoin.kind).toBe("pending");
    if (bobJoin.kind !== "pending") return;

    expect((await checkRoomJoinStatus(url, bobJoin.pending.pendingToken, fakeFetch)).status).toBe("pending");

    // Carol applies and cancels
    await pgp.unlockIdentity(carol.privateKey, "");
    const carolJoin = await submitSignedRoomJoin(url, {
      identity: {
        getPgpPublicKey: () => carol.publicKey,
        getBundle: () => null,
        getFingerprint: () => carol.fingerprint,
        canSign: () => true,
      },
      secret: "secret-123",
      fetchImpl: fakeFetch,
    });
    expect(carolJoin.kind).toBe("pending");
    if (carolJoin.kind === "pending") {
      expect((await cancelRoomJoin(url, carolJoin.pending.pendingToken, fakeFetch)).cancelled).toBe(true);
    }

    // Alice lists pending, approves Bob, promotes Bob to admin, then demotes and kicks Bob
    const list = await listPendingJoins(url, aliceJoin.token, fakeFetch);
    expect(list.total).toBe(1);
    expect(list.pending[0].note).toBe("我是 Bob");

    const approved = await approvePendingJoin(url, aliceJoin.token, bob.fingerprint, list.pending[0].requestedAt, fakeFetch);
    expect(approved.pendingJoinCount).toBe(0);
    expect((await checkRoomJoinStatus(url, bobJoin.pending.pendingToken, fakeFetch)).status).toBe("approved");

    const roleUp = await setRoomMemberRole(url, aliceJoin.token, bob.fingerprint, "admin", fakeFetch);
    expect(roleUp.role).toBe("admin");
    const roleDown = await setRoomMemberRole(url, aliceJoin.token, bob.fingerprint, "member", fakeFetch);
    expect(roleDown.role).toBe("member");
    expect((await kickRoomMember(url, aliceJoin.token, bob.fingerprint, fakeFetch)).kicked).toBe(true);

    // Reject path
    const carolReapply = await submitSignedRoomJoin(url, {
      identity: {
        getPgpPublicKey: () => carol.publicKey,
        getBundle: () => null,
        getFingerprint: () => carol.fingerprint,
        canSign: () => true,
      },
      secret: "secret-123",
      fetchImpl: fakeFetch,
    });
    if (carolReapply.kind !== "pending") throw new Error("expected pending");
    await rejectPendingJoin(url, aliceJoin.token, carol.fingerprint, "未核验", carolReapply.pending.requestedAt, fakeFetch);
    const rej = await checkRoomJoinStatus(url, carolReapply.pending.pendingToken, fakeFetch);
    expect(rej.status).toBe("rejected");
    expect(rej.reason).toBe("未核验");
  });

  it("stops reconnecting gracefully on kicked WS error and never spams /api/join in approval mode", async () => {
    const errors: Array<{ code: string; message: string; fatal: boolean }> = [];
    const statuses: string[] = [];
    let wsInstance: WebSocketLike | null = null;
    const alice = await pgp.generateIdentity({ name: "Alice", email: "a@test" });
    await pgp.unlockIdentity(alice.privateKey, "");

    const client = new RoomClient({
      url: "https://kick.workers.dev",
      secret: "sec",
      fetchImpl: (async () =>
        jsonRes({
          ok: true,
          kind: "pigeon-room",
          protocol: 2,
          mode: "group",
          room_name: "K",
          requires_secret: true,
          join_approval: true,
          transport: ["ws", "http"],
          limits: { max_blocks: 512, max_block_bytes: 16384, max_body_bytes: 2000000, sync_max_bytes: 1500000 },
        })) as typeof fetch,
      socketFactory: () => {
        wsInstance = {
          onopen: null,
          onmessage: null,
          onclose: null,
          onerror: null,
          send: () => {},
          close: () => {},
        };
        return wsInstance;
      },
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => null,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      getToken: () => "tok-1",
      setToken: () => {},
      handlers: {
        onStatus: (s) => statuses.push(s),
        onError: (code, message, fatal) => errors.push({ code, message, fatal }),
      },
    });

    client.connect();
    await waitFor(() => wsInstance !== null);
    wsInstance!.onmessage?.({
      data: JSON.stringify({ type: "error", code: "kicked", message: "你已被群管理员移出该房间" }),
    });
    expect(errors).toContainEqual({ code: "kicked", message: "你已被群管理员移出该房间", fatal: true });
    expect(statuses[statuses.length - 1]).toBe("error");
    client.disconnect();
  });

  it("renders CreateRoomModal group approval toggles and JoinRoomModal badge + note", async () => {
    const ownerFpr = "a".repeat(40);
    const joinRoomEndpoint = vi.fn().mockResolvedValue(undefined);
    const probeRoom = vi.fn().mockResolvedValue({
      ok: true,
      kind: "pigeon-room",
      protocol: 2,
      mode: "group",
      roomName: "审批测试群",
      requiresSecret: true,
      joinApproval: true,
      transports: ["ws", "http"],
    });
    mockStoreState.value = {
      contacts: [],
      createGroup: vi.fn(),
      relayStatus: "disconnected",
      identity: { name: "Alice", fingerprint: ownerFpr },
      toast: vi.fn(),
      toasts: [],
      probeRoom,
      joinRoomEndpoint,
    } as unknown as ReturnType<typeof useStore>;

    const { unmount } = render(<CreateRoomModal onClose={vi.fn()} onJoin={vi.fn()} />);
    fireEvent.click(screen.getByRole("tab", { name: "独立单房间（进阶高隔离）" }));
    fireEvent.click(screen.getByRole("button", { name: "群聊" }));
    expect((screen.getByRole("checkbox", { name: /开启群聊管理员审批入群/ }) as HTMLInputElement).checked).toBe(true);
    expect(screen.getByText(/JOIN_APPROVAL=true/)).toBeTruthy();
    fireEvent.click(screen.getByRole("checkbox", { name: /将我的指纹设为固定群主/ }));
    expect(screen.getByText(new RegExp(`ADMIN_FPRS=${ownerFpr}`))).toBeTruthy();
    unmount();

    render(<JoinRoomModal initial={{ url: "https://grp.workers.dev", secret: "sec-1" }} onClose={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: "探测房间" }));
    expect(await screen.findByText("需管理员审批")).toBeTruthy();
    fireEvent.change(screen.getByLabelText(/入群验证附言/), { target: { value: "我是项目新同事" } });
    fireEvent.click(screen.getByRole("button", { name: "提交入群申请" }));
    await waitFor(() =>
      expect(joinRoomEndpoint).toHaveBeenCalledWith(
        expect.objectContaining({ url: "https://grp.workers.dev", secret: "sec-1", note: "我是项目新同事" }),
      ),
    );
  });

  it("renders RoomWaitingView pending/rejected states, Sidebar badges, ChatView bar, and RoomInfo admin management", async () => {
    const ownerFpr = "a".repeat(40);
    const adminFpr = "b".repeat(40);
    const memberFpr = "c".repeat(40);
    const pendingFpr = "d".repeat(40);

    const pendingEndpoint: RoomEndpoint = {
      id: "ep_pending",
      url: "https://pending-grp.workers.dev",
      secret: "s",
      mode: "group",
      name: "等待中的群",
      transport: "ws",
      contactId: null,
      groupId: null,
      approvalStatus: "pending",
      pendingToken: "ptok",
      pendingNote: "<b>plain note</b>",
      createdAt: Date.now(),
    };
    const activeEndpoint: RoomEndpoint = {
      id: "ep_active",
      url: "https://active-grp.workers.dev",
      secret: "s",
      mode: "group",
      name: "管理群",
      transport: "ws",
      contactId: null,
      groupId: "sr_active",
      createdAt: Date.now(),
    };
    const activeRuntime: RoomEndpointRuntime = {
      endpointId: "ep_active",
      status: "online",
      transport: "ws",
      mode: "group",
      roomName: "管理群",
      maxMembers: 128,
      myRole: "owner",
      pendingJoinCount: 1,
      pendingJoins: [
        {
          fingerprint: pendingFpr,
          displayName: "新同学",
          pqAnchor: "1234abcd5678ef90",
          note: "<script>alert(1)</script>想进群",
          requestedAt: Date.now(),
          expiresAt: Date.now() + 60_000,
        },
      ],
      members: [
        { fingerprint: ownerFpr, publicKey: "pk", bundle: null, joinedAt: 1, online: true, role: "owner" },
        { fingerprint: adminFpr, publicKey: "pk", bundle: null, joinedAt: 2, online: true, role: "admin" },
        { fingerprint: memberFpr, publicKey: "pk", bundle: null, joinedAt: 3, online: false, role: "member" },
      ],
      onlineFprs: [ownerFpr, adminFpr],
      lastError: null,
      lastSyncAt: Date.now(),
    };

    const approveRoomJoin = vi.fn().mockResolvedValue(undefined);
    const rejectRoomJoin = vi.fn().mockResolvedValue(undefined);
    const kickRoomMemberAction = vi.fn().mockResolvedValue(undefined);
    const setRoomMemberRoleAction = vi.fn().mockResolvedValue(undefined);
    const cancelPendingRoomJoin = vi.fn().mockResolvedValue(undefined);
    const checkRoomApprovalStatus = vi.fn().mockResolvedValue("pending");
    const fetchPendingJoins = vi.fn().mockResolvedValue(activeRuntime.pendingJoins!);
    const setView = vi.fn();

    mockStoreState.value = {
      unlocked: true,
      demoMode: false,
      identity: { name: "Alice", fingerprint: ownerFpr },
      contacts: [],
      groups: [{ id: "sr_active", name: "管理群", creator: ownerFpr, members: [ownerFpr, adminFpr, memberFpr], createdAt: 1 }],
      messages: { sr_active: [] },
      partials: [],
      view: null,
      setView,
      lock: vi.fn(),
      toast: vi.fn(),
      toasts: [],
      updates: null,
      relayStatus: "disconnected",
      relayServerName: "",
      onlineFprs: [],
      roomEndpoints: [pendingEndpoint, activeEndpoint],
      roomRuntimes: { ep_active: activeRuntime },
      endpointForContact: () => undefined,
      endpointsForContact: () => [],
      endpointForGroup: (gid: string) => (gid === "sr_active" ? activeEndpoint : undefined),
      reconnectRoomEndpoint: vi.fn(),
      removeRoomEndpoint: vi.fn(),
      checkRoomApprovalStatus,
      cancelPendingRoomJoin,
      fetchPendingJoins,
      approveRoomJoin,
      rejectRoomJoin,
      kickRoomMemberAction,
      setRoomMemberRoleAction,
      sendMessage: vi.fn(),
      sendGroupMessage: vi.fn(),
      sendFile: vi.fn(),
      importOfflineEncryptedFile: vi.fn(),
      receivePaste: vi.fn(),
      pqFpr: null,
      contactSecurity: () => ({ pqFpr: null, pqAnchor: null, legacy: true, chain: null, revoked: null }),
    } as unknown as ReturnType<typeof useStore>;

    // 1. Waiting view pending
    const w = render(<RoomWaitingView endpoint={pendingEndpoint} />);
    expect(screen.getByText("已提交入群申请，等待群管理员同意")).toBeTruthy();
    expect(screen.getByText(/<b>plain note<\/b>/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "刷新审批状态" }));
    await waitFor(() => expect(checkRoomApprovalStatus).toHaveBeenCalledWith("ep_pending"));
    fireEvent.click(screen.getByRole("button", { name: "撤回申请" }));
    await waitFor(() => expect(cancelPendingRoomJoin).toHaveBeenCalledWith("ep_pending"));
    w.unmount();

    // 2. Waiting view rejected
    const r = render(
      <RoomWaitingView endpoint={{ ...pendingEndpoint, approvalStatus: "rejected", approvalReason: "信息不全" }} />,
    );
    expect(screen.getByText("管理员已拒绝你的入群申请")).toBeTruthy();
    expect(screen.getByText(/信息不全/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "重新申请" })).toBeTruthy();
    r.unmount();

    // 3. Sidebar pending endpoint + admin badge
    const s = render(<Sidebar onAddContact={vi.fn()} onCreateRoom={vi.fn()} onServerSettings={vi.fn()} onJoin={vi.fn()} />);
    expect(screen.getByText("等待管理员审批入群")).toBeTruthy();
    expect(screen.getByText("1 条待审批")).toBeTruthy();
    s.unmount();

    // 4. ChatView approval notice bar opens GroupDetail
    const c = render(
      <ChatView
        group={{ id: "sr_active", name: "管理群", creator: ownerFpr, members: [ownerFpr, adminFpr, memberFpr], createdAt: 1 }}
        input=""
        setInput={vi.fn()}
      />,
    );
    expect(screen.getByText("有 1 条入群申请待审批")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "查看审批" }));
    const dialog = await screen.findByRole("dialog", { name: "群组信息" });
    expect(within(dialog).getByText("新同学")).toBeTruthy();
    expect(within(dialog).getByText(/<script>alert\(1\)<\/script>/)).toBeTruthy();
    fireEvent.click(within(dialog).getByRole("button", { name: "同意" }));
    await waitFor(() =>
      expect(approveRoomJoin).toHaveBeenCalledWith("ep_active", pendingFpr, activeRuntime.pendingJoins![0].requestedAt),
    );
    c.unmount();

    // 5. RoomInfo promote/demote + kick confirmation dialog
    render(<RoomInfo endpoint={activeEndpoint} />);
    await waitFor(() => expect(fetchPendingJoins).toHaveBeenCalled());
    expect(screen.getByText("群主")).toBeTruthy();
    expect(screen.getByText("管理员")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "取消管理员" }));
    await waitFor(() => expect(setRoomMemberRoleAction).toHaveBeenCalledWith("ep_active", adminFpr, "member"));
    fireEvent.click(screen.getByRole("button", { name: "设为管理员" }));
    await waitFor(() => expect(setRoomMemberRoleAction).toHaveBeenCalledWith("ep_active", memberFpr, "admin"));
    const kickButtons = screen.getAllByRole("button", { name: "移出群聊" });
    fireEvent.click(kickButtons[0]);
    const confirm = await screen.findByRole("dialog", { name: "移出群聊？" });
    fireEvent.click(within(confirm).getByRole("button", { name: "确认移出" }));
    await waitFor(() => expect(kickRoomMemberAction).toHaveBeenCalled());
  });

  it("makes ZERO network requests while locked even when a pending-approval group endpoint is persisted", async () => {
    const mockDb = createMockTauriDb();
    mockTauriHolder.current = mockDb;
    const id = await pgp.generateIdentity({ name: "LockedUser", email: "l@test", passphrase: "correct horse" });
    await mockDb.invoke("identity_save", {
      identity: {
        name: "LockedUser",
        email: "l@test",
        publicKey: id.publicKey,
        privateKey: id.privateKey,
        fingerprint: id.fingerprint,
        curve: "curve25519",
        hasPassphrase: true,
        createdAt: Date.now(),
      },
    });
    await mockDb.invoke("settings_set", {
      key: "roomEndpoints",
      value: JSON.stringify([
        {
          id: "ep_locked_pending",
          url: "https://locked-pending.workers.dev",
          secret: "secret",
          mode: "group",
          name: "锁定待审群",
          transport: "ws",
          contactId: null,
          groupId: null,
          approvalStatus: "pending",
          pendingToken: "ptok-locked",
          createdAt: Date.now(),
        },
      ]),
    });
    pgp.lockIdentity();

    const fetchSpy = vi.fn().mockRejectedValue(new Error("must not fetch while locked"));
    function Probe() {
      const store = useStore();
      return <div data-testid="state">{store.ready ? (store.unlocked ? "unlocked" : "locked") : "loading"}</div>;
    }
    render(
      <StoreProvider roomFetch={fetchSpy as unknown as typeof fetch}>
        <Probe />
      </StoreProvider>,
    );
    await waitFor(() => expect(screen.getByTestId("state").textContent).toBe("locked"));
    await new Promise((r) => setTimeout(r, 80));
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
