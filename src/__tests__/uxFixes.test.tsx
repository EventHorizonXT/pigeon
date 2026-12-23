// @vitest-environment jsdom
import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import * as openpgp from "openpgp";
import * as pgp from "../lib/pgp";
import { extractDisplayNameFromPublicKey } from "../../pigeon-room/core/src/auth";
import {
  MemoryRoomStore,
  RoomEngine,
  RoomError,
  authPayload,
  isPendingJoinResponse,
  parseRoomConfig,
} from "../../pigeon-room/core/src/index";
import ImageLightbox from "../components/ImageLightbox";
import MessageBubble from "../components/MessageBubble";
import RoomWaitingView, { RoomInfo } from "../components/RoomWaitingView";
import Sidebar from "../components/Sidebar";
import type { RoomEndpoint, RoomEndpointRuntime } from "../lib/types";
import { createMockTauriDb } from "./mockTauriDb";

const mockHolder = vi.hoisted(() => ({
  db: null as ReturnType<typeof createMockTauriDb> | null,
  storeOverride: null as Record<string, unknown> | null,
}));

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) =>
    mockHolder.db ? mockHolder.db.invoke(cmd, args) : Promise.resolve(null),
}));

vi.mock("../lib/platform", () => ({
  copyText: vi.fn(),
  openExternalUrl: vi.fn(),
  pasteText: vi.fn().mockResolvedValue(""),
  pickFile: vi.fn(),
  isNativePlatform: () => false,
  getPlatform: () => "web",
  revokeTrackedPreviewUrl: vi.fn(),
}));

import { StoreProvider, useStore } from "../lib/store";

vi.mock("../lib/store", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/store")>();
  return {
    ...actual,
    useStore: () => (mockHolder.storeOverride as unknown as ReturnType<typeof useStore>) ?? actual.useStore(),
  };
});

afterEach(() => {
  cleanup();
  mockHolder.storeOverride = null;
  pgp.lockIdentity();
  localStorage.clear();
  vi.clearAllMocks();
});

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function createEnginesFetch(routes: Record<string, RoomEngine>): typeof fetch {
  return (async (input, init) => {
    const url = new URL(String(input));
    const engine = routes[url.origin];
    if (!engine) return jsonResp({ error: { code: "not_found", message: "not found" } }, 404);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = (init?.method ?? "GET").toUpperCase();
    const headers = new Headers(init?.headers);
    const auth = headers.get("Authorization") ?? "";
    const token = auth.toLowerCase().startsWith("bearer ") ? auth.slice(7).trim() : "";
    const body = init?.body ? JSON.parse(String(init.body)) : {};

    try {
      if (method === "GET" && path === "/health") {
        return jsonResp(engine.health({ roomScope: url.origin, storageReady: true }));
      }
      if (path === "/api/challenge") return jsonResp(await engine.issueChallenge());
      if (path === "/api/join") {
        const res = await engine.join(body, { peekQueue: true, expectedScope: url.origin });
        return jsonResp(res, isPendingJoinResponse(res) ? 202 : 200);
      }
      if (path === "/api/join-status") return jsonResp(await engine.getJoinStatus(token));
      if (path === "/api/join-cancel") return jsonResp(await engine.cancelJoin(token));
      if (path === "/api/auth") {
        return jsonResp(await engine.auth(body, { peekQueue: true, expectedScope: url.origin }));
      }
      if (path === "/api/sync") {
        const fpr = await engine.authenticateToken(token);
        return jsonResp(await engine.sync(fpr, body));
      }
      if (path === "/api/send") {
        const fpr = await engine.authenticateToken(token);
        return jsonResp(await engine.send(fpr, body));
      }
      if (path === "/api/ack") {
        const fpr = await engine.authenticateToken(token);
        return jsonResp(await engine.ack(fpr, body.queue_ids ?? []));
      }
      if (path === "/api/leave") {
        const fpr = await engine.authenticateToken(token);
        return jsonResp(await engine.leave(fpr));
      }
      return jsonResp({ error: { code: "not_found", message: "not found" } }, 404);
    } catch (e) {
      if (e instanceof RoomError) {
        return jsonResp({ error: { code: e.code, message: e.message } }, e.httpStatus);
      }
      return jsonResp({ error: { code: "internal", message: String(e) } }, 500);
    }
  }) as typeof fetch;
}

async function joinEngineDirectly(engine: RoomEngine, pub: string, priv: string, secret: string) {
  const key = await openpgp.readPrivateKey({ armoredKey: priv });
  const fpr = key.getFingerprint().toLowerCase();
  const ch = await engine.issueChallenge();
  const msg = await openpgp.createMessage({ binary: authPayload("pigeon-room-join", fpr, ch.nonce) });
  const sig = (await openpgp.sign({ message: msg, signingKeys: key, detached: true, format: "binary" })) as Uint8Array;
  let bin = "";
  for (let i = 0; i < sig.length; i++) bin += String.fromCharCode(sig[i]);
  await engine.join({
    fingerprint: fpr,
    public_key: pub,
    sig_b64: btoa(bin),
    nonce: ch.nonce,
    secret,
  });
  return fpr;
}

describe("Real-device UX fixes (ImageLightbox, no-email PGP User ID, bubble UI, edit endpoint)", () => {
  it("Fix 1: ImageLightbox supports wheel zoom, double-click toggle, rotate, reset, save, keyboard shortcuts, and drag guard", () => {
    const onSave = vi.fn();
    const onClose = vi.fn();
    render(
      <ImageLightbox
        src="blob:test-image"
        name="photo.png"
        size={2048}
        sha256={"ab".repeat(32)}
        onSave={onSave}
        onClose={onClose}
      />,
    );

    const dialog = screen.getByRole("dialog", { name: "photo.png" });
    const stage = dialog.querySelector(".lightbox-stage") as HTMLDivElement;
    const img = screen.getByRole("img", { name: "photo.png" });
    expect(screen.getByText(/100%/)).toBeTruthy();
    expect(screen.getByText(/2\.0 KB/)).toBeTruthy();

    // Wheel zoom in & double-click toggle
    fireEvent.wheel(stage, { deltaY: -120 });
    expect(img.style.transform).toMatch(/scale\(1\.18/);

    fireEvent.click(screen.getByRole("button", { name: /重置缩放/ }));
    expect(screen.getByText("100%")).toBeTruthy();

    fireEvent.doubleClick(stage);
    expect(screen.getByText("250%")).toBeTruthy();

    // Drag while zoomed MUST NOT trigger backdrop close
    fireEvent.pointerDown(stage, { pointerId: 1, button: 0, clientX: 100, clientY: 100, pointerType: "mouse" });
    fireEvent.pointerMove(stage, { pointerId: 1, clientX: 160, clientY: 140, pointerType: "mouse" });
    fireEvent.pointerUp(stage, { pointerId: 1, clientX: 160, clientY: 140, pointerType: "mouse" });
    fireEvent.click(stage);
    expect(onClose).not.toHaveBeenCalled();

    // Rotate via keyboard 'r', zoom via '+', reset via '0'
    fireEvent.keyDown(window, { key: "r" });
    expect(img.style.transform).toContain("rotate(90deg)");
    fireEvent.keyDown(window, { key: "+" });
    expect(screen.getByText("300%")).toBeTruthy();
    fireEvent.keyDown(window, { key: "0" });
    expect(screen.getByText("100%")).toBeTruthy();
    expect(img.style.transform).toContain("rotate(0deg)");

    // Save button
    fireEvent.click(screen.getByRole("button", { name: "保存图片" }));
    expect(onSave).toHaveBeenCalledTimes(1);

    // Backdrop click closes when not dragging
    fireEvent.click(dialog);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("Fix 2A: parses no-email PGP User IDs consistently across pgp.ts and pigeon-room/core", async () => {
    const cases = [
      { uid: { name: "test", email: "" }, expectedName: "test", expectedEmail: "" },
      { uid: { name: "小明", email: "" }, expectedName: "小明", expectedEmail: "" },
      { uid: { name: "Alice", comment: "phone", email: "" }, expectedName: "Alice", expectedEmail: "" },
      { uid: { name: "", email: "only@example.com" }, expectedName: "", expectedEmail: "only@example.com" },
      { uid: { name: "张三", comment: "Dev", email: "zs@example.com" }, expectedName: "张三", expectedEmail: "zs@example.com" },
      { uid: { name: "", email: "" }, expectedName: "", expectedEmail: "" },
    ];
    for (const c of cases) {
      const gen = await openpgp.generateKey({ type: "curve25519", userIDs: [c.uid], format: "armored" });
      const info = await pgp.inspectPublicKey(gen.publicKey);
      expect(info.name).toBe(c.expectedName);
      expect(info.email).toBe(c.expectedEmail);
      const imp = await pgp.importIdentity(gen.privateKey, "");
      expect(imp.name).toBe(c.expectedName);
      expect(imp.email).toBe(c.expectedEmail);
      const serverName = await extractDisplayNameFromPublicKey(gen.publicKey);
      if (c.expectedName) {
        expect(serverName).toBe(c.expectedName);
      }
    }
  });

  it("Fix 2B & 2C: MessageBubble renders avatar + nickname for both sides and compact green shield with hover/tap tooltip", () => {
    mockHolder.storeOverride = {
      identity: { name: "我本人", fingerprint: "a".repeat(40) },
      retryMessage: vi.fn(),
      toast: vi.fn(),
      fileTransfers: {},
      cancelFileTransfer: vi.fn(),
      saveAttachmentFile: vi.fn(),
      loadAttachmentPreviewUrl: vi.fn(),
    };

    const { rerender } = render(
      <MessageBubble
        message={{
          id: 1,
          contactId: 1,
          groupId: null,
          direction: "in",
          body: "你好",
          msgId: "M1",
          blocks: [],
          signatureOk: true,
          status: "sent",
          senderFpr: "b".repeat(40),
          createdAt: Date.now(),
        }}
        sender="小明"
      />,
    );

    expect(screen.getByText("小明")).toBeTruthy();
    expect(screen.queryByText("已验签")).toBeNull();
    const shield = screen.getByRole("button", { name: "已验证签名" });
    expect(shield.getAttribute("title")).toBe("已验证签名");
    const tooltip = screen.getByRole("tooltip");
    expect(tooltip.textContent).toBe("已验证签名");
    expect(tooltip.getAttribute("data-open")).toBe("false");
    fireEvent.click(shield);
    expect(tooltip.getAttribute("data-open")).toBe("true");
    fireEvent.keyDown(window, { key: "Escape" });
    expect(tooltip.getAttribute("data-open")).toBe("false");

    // Unverified incoming keeps alert text
    rerender(
      <MessageBubble
        message={{
          id: 2,
          contactId: 1,
          groupId: null,
          direction: "in",
          body: "可疑消息",
          msgId: "M2",
          blocks: [],
          signatureOk: false,
          status: "sent",
          senderFpr: "b".repeat(40),
          createdAt: Date.now(),
        }}
        sender="小明"
      />,
    );
    expect(screen.getByText("未验签")).toBeTruthy();

    // Outgoing shows sender nickname & avatar
    rerender(
      <MessageBubble
        message={{
          id: 3,
          contactId: 1,
          groupId: null,
          direction: "out",
          body: "收到",
          msgId: "M3",
          blocks: [],
          signatureOk: true,
          status: "sent",
          senderFpr: "a".repeat(40),
          createdAt: Date.now(),
        }}
        sender="我本人"
      />,
    );
    expect(screen.getByText("我本人")).toBeTruthy();
  });

  it("Fix 2A auto-heal & Fix 3 updateRoomEndpoint: heals fallback KeyID contact name, preserves history & DM peer pin across URL/secret edit", async () => {
    const mockDb = createMockTauriDb();
    mockHolder.db = mockDb;

    const alice = await pgp.generateIdentity({ name: "Alice", email: "" });
    const bob = await pgp.generateIdentity({ name: "小明", email: "" });
    const bobInfo = await pgp.inspectPublicKey(bob.publicKey);
    const carol = await pgp.generateIdentity({ name: "Carol", email: "" });

    const oldEngine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "dm", ROOM_NAME: "旧私聊", ROOM_SECRET: "old-sec" }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });
    const newEngine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "dm", ROOM_NAME: "新私聊", ROOM_SECRET: "new-sec" }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });
    const wrongPeerEngine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "dm", ROOM_NAME: "错误对端", ROOM_SECRET: "evil-sec" }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });
    const wrongModeEngine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "group", ROOM_NAME: "群", ROOM_SECRET: "grp-sec" }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });

    await joinEngineDirectly(oldEngine, bob.publicKey, bob.privateKey, "old-sec");
    await joinEngineDirectly(newEngine, bob.publicKey, bob.privateKey, "new-sec");
    await joinEngineDirectly(wrongPeerEngine, carol.publicKey, carol.privateKey, "evil-sec");

    const fakeFetch = createEnginesFetch({
      "https://dm-old.workers.dev": oldEngine,
      "https://dm-new.workers.dev": newEngine,
      "https://dm-evil.workers.dev": wrongPeerEngine,
      "https://wrong-mode.workers.dev": wrongModeEngine,
    });

    await mockDb.invoke("identity_save", {
      identity: {
        name: "Alice",
        email: "",
        publicKey: alice.publicKey,
        privateKey: alice.privateKey,
        fingerprint: alice.fingerprint,
        curve: "curve25519",
        hasPassphrase: false,
        createdAt: Date.now(),
      },
    });
    // Seed Bob with legacy fallback KeyID name
    const seededBob = (await mockDb.invoke("contact_add", {
      contact: {
        name: bobInfo.keyId,
        publicKey: bob.publicKey,
        fingerprint: bob.fingerprint,
        verified: false,
        createdAt: Date.now(),
      },
    })) as { id: number };
    await mockDb.invoke("message_add", {
      message: {
        contactId: seededBob.id,
        groupId: null,
        direction: "in",
        body: "历史消息保留",
        msgId: "HIST_1",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: bob.fingerprint,
        createdAt: Date.now(),
      },
    });

    let latestStore: ReturnType<typeof useStore> | null = null;
    function Capture() {
      latestStore = useStore();
      return null;
    }
    render(
      <StoreProvider roomFetch={fakeFetch}>
        <Capture />
      </StoreProvider>,
    );
    await waitFor(() => expect(latestStore?.ready && latestStore?.unlocked).toBe(true));

    let ep!: RoomEndpoint;
    await act(async () => {
      ep = await latestStore!.joinRoomEndpoint({
        url: "https://dm-old.workers.dev",
        secret: "old-sec",
        alias: "旧私聊",
      });
    });

    // Sync auto-heals Bob's fallback KeyID name -> "小明"
    await waitFor(() => {
      expect(latestStore?.contacts.find((c) => c.id === seededBob.id)?.name).toBe("小明");
    });

    // Rejects mode mismatch without destroying old endpoint
    await expect(
      latestStore!.updateRoomEndpoint(ep.id, { url: "https://wrong-mode.workers.dev", secret: "grp-sec" }),
    ).rejects.toThrow(/模式/);

    // Rejects non-HTTPS remote URL
    await expect(
      latestStore!.updateRoomEndpoint(ep.id, { url: "http://insecure.workers.dev", secret: "sec" }),
    ).rejects.toThrow(/https/i);

    // Valid in-place URL + secret + name edit preserves endpoint id, contactId, expectedPeerFpr pin, and chat history!
    let updated!: RoomEndpoint;
    await act(async () => {
      updated = await latestStore!.updateRoomEndpoint(ep.id, {
        url: "https://dm-new.workers.dev",
        secret: "new-sec",
        name: "新私聊备注",
      });
    });
    expect(updated.id).toBe(ep.id);
    expect(updated.url).toBe("https://dm-new.workers.dev");
    expect(updated.secret).toBe("new-sec");
    expect(updated.name).toBe("新私聊备注");
    expect(updated.contactId).toBe(seededBob.id);
    expect(updated.expectedPeerFpr).toBe(bob.fingerprint);
    expect(latestStore!.messages[String(seededBob.id)]?.[0]?.body).toBe("历史消息保留");
    await waitFor(() => expect(latestStore!.roomRuntimes[ep.id]?.status).toBe("online"));
  });

  it("Fix 3 UI: RoomInfo always exposes 编辑节点 button even when online, supports invite paste, secret toggle, and keeps edits on error", async () => {
    const updateRoomEndpoint = vi.fn().mockRejectedValueOnce(new Error("口令错误")).mockResolvedValueOnce({});
    const probeRoom = vi.fn().mockResolvedValue({
      ok: true,
      kind: "pigeon-room",
      protocol: 2,
      mode: "dm",
      roomName: "新节点",
      requiresSecret: true,
      transports: ["ws", "http"],
    });
    const endpoint: RoomEndpoint = {
      id: "ep_1",
      url: "https://old.workers.dev",
      secret: "old-secret",
      mode: "dm",
      name: "老节点",
      transport: "ws",
      contactId: 1,
      groupId: null,
      createdAt: Date.now(),
    };
    const runtime: RoomEndpointRuntime = {
      endpointId: "ep_1",
      status: "online",
      transport: "ws",
      mode: "dm",
      roomName: "老节点",
      maxMembers: 2,
      members: [],
      onlineFprs: [],
      lastError: null,
      lastSyncAt: Date.now(),
    };
    mockHolder.storeOverride = {
      identity: { name: "Alice", fingerprint: "a".repeat(40) },
      contacts: [],
      roomRuntimes: { ep_1: runtime },
      reconnectRoomEndpoint: vi.fn(),
      removeRoomEndpoint: vi.fn(),
      fetchPendingJoins: vi.fn(),
      approveRoomJoin: vi.fn(),
      rejectRoomJoin: vi.fn(),
      kickRoomMemberAction: vi.fn(),
      setRoomMemberRoleAction: vi.fn(),
      probeRoom,
      updateRoomEndpoint,
      toast: vi.fn(),
      toasts: [],
    };

    render(<RoomInfo endpoint={endpoint} />);
    fireEvent.click(screen.getByRole("button", { name: "编辑节点" }));
    const form = within(screen.getByRole("form", { name: "编辑房间节点" }));
    const urlInput = form.getByLabelText(/节点地址/) as HTMLInputElement;
    const secretInput = form.getByLabelText(/房间口令/) as HTMLInputElement;
    expect(secretInput.type).toBe("password");
    fireEvent.click(form.getByRole("button", { name: "显示口令" }));
    expect(secretInput.type).toBe("text");

    fireEvent.change(urlInput, {
      target: { value: "pigeon://room?url=https%3A%2F%2Fnew.workers.dev&secret=new-secret&name=%E6%96%B0%E5%90%8D" },
    });
    expect(urlInput.value).toBe("https://new.workers.dev");
    expect(secretInput.value).toBe("new-secret");

    fireEvent.click(form.getByRole("button", { name: "探测房间" }));
    expect(await form.findByText("新节点")).toBeTruthy();

    fireEvent.click(form.getByRole("button", { name: "保存并重连" }));
    expect((await form.findByRole("alert")).textContent).toBe("口令错误");
    expect(urlInput.value).toBe("https://new.workers.dev");

    fireEvent.click(form.getByRole("button", { name: "保存并重连" }));
    await waitFor(() =>
      expect(updateRoomEndpoint).toHaveBeenLastCalledWith("ep_1", {
        url: "https://new.workers.dev",
        secret: "new-secret",
        name: "新名",
      }),
    );
  });

  it("AUDIT-P1-01: ImageLightbox portals to body, ignores click/dblclick on <img>, prevents touch dblclick bounce, and closes on empty stage click", () => {
    const onClose = vi.fn();
    const { container } = render(
      <ImageLightbox
        src="blob:test-image"
        name="portal.png"
        size={1024}
        sha256={"cd".repeat(32)}
        onSave={vi.fn()}
        onClose={onClose}
      />,
    );

    const dialog = screen.getByRole("dialog", { name: "portal.png" });
    expect(container.contains(dialog)).toBe(false);
    expect(dialog.parentElement).toBe(document.body);

    const stage = dialog.querySelector(".lightbox-stage") as HTMLDivElement;
    const img = screen.getByRole("img", { name: "portal.png" });

    // Simulate real Chromium setPointerCapture retargeting:
    // pointerdown starts on <img>, pointerup/click are retargeted to .lightbox-stage.
    fireEvent.pointerDown(img, { pointerId: 10, button: 0, clientX: 80, clientY: 80, pointerType: "mouse" });
    fireEvent.pointerUp(stage, { pointerId: 10, button: 0, clientX: 80, clientY: 80, pointerType: "mouse" });
    fireEvent.click(stage);
    expect(onClose).not.toHaveBeenCalled();

    // Real double-click sequence on <img> with retargeted click/dblclick toggles zoom to 250% without closing
    fireEvent.pointerDown(img, { pointerId: 11, button: 0, clientX: 80, clientY: 80, pointerType: "mouse" });
    fireEvent.pointerUp(stage, { pointerId: 11, button: 0, clientX: 80, clientY: 80, pointerType: "mouse" });
    fireEvent.click(stage);
    fireEvent.pointerDown(img, { pointerId: 12, button: 0, clientX: 80, clientY: 80, pointerType: "mouse" });
    fireEvent.pointerUp(stage, { pointerId: 12, button: 0, clientX: 80, clientY: 80, pointerType: "mouse" });
    fireEvent.click(stage);
    fireEvent.dblClick(stage);
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.getByText("250%")).toBeTruthy();

    // Reset back to 100% then simulate touch double-tap + synthetic browser dblclick -> stays at 250%
    fireEvent.click(screen.getByRole("button", { name: /重置缩放/ }));
    expect(screen.getByText("100%")).toBeTruthy();
    fireEvent.pointerDown(img, { pointerId: 1, button: 0, clientX: 50, clientY: 50, pointerType: "touch" });
    fireEvent.pointerUp(img, { pointerId: 1, clientX: 50, clientY: 50, pointerType: "touch" });
    fireEvent.pointerDown(img, { pointerId: 2, button: 0, clientX: 50, clientY: 50, pointerType: "touch" });
    fireEvent.pointerUp(img, { pointerId: 2, clientX: 50, clientY: 50, pointerType: "touch" });
    expect(screen.getByText("250%")).toBeTruthy();
    fireEvent.dblClick(img);
    expect(screen.getByText("250%")).toBeTruthy();

    // pointerCancel on stage backdrop must reset pointerDownOnStageBackdropRef and never toggle zoom
    fireEvent.pointerDown(stage, { pointerId: 3, button: 0, clientX: 50, clientY: 50, pointerType: "touch" });
    fireEvent.pointerCancel(stage, { pointerId: 3, clientX: 50, clientY: 50, pointerType: "touch" });
    fireEvent.click(stage);
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.getByText("250%")).toBeTruthy();

    // Clicking empty dark stage backdrop (pointerDown -> pointerUp -> click on stage) closes cleanly
    fireEvent.pointerDown(stage, { pointerId: 4, button: 0, clientX: 10, clientY: 10, pointerType: "mouse" });
    fireEvent.pointerUp(stage, { pointerId: 4, button: 0, clientX: 10, clientY: 10, pointerType: "mouse" });
    fireEvent.click(stage);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("AUDIT-P1-03: editing a pending group endpoint to an open group creates local group, switches to group view, and never shows DM copy", async () => {
    const mockDb = createMockTauriDb();
    mockHolder.db = mockDb;

    const owner = await pgp.generateIdentity({ name: "Owner", email: "" });
    const alice = await pgp.generateIdentity({ name: "Alice", email: "" });

    const approvalGroup = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "group", ROOM_NAME: "审批群A", ROOM_SECRET: "sec-a", JOIN_APPROVAL: "true" }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });
    await joinEngineDirectly(approvalGroup, owner.publicKey, owner.privateKey, "sec-a");

    const openGroup = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "group", ROOM_NAME: "开放群B", ROOM_SECRET: "sec-b" }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });

    const fakeFetch = createEnginesFetch({
      "https://grp-a.workers.dev": approvalGroup,
      "https://grp-b.workers.dev": openGroup,
    });

    await mockDb.invoke("identity_save", {
      identity: {
        name: "Alice",
        email: "",
        publicKey: alice.publicKey,
        privateKey: alice.privateKey,
        fingerprint: alice.fingerprint,
        curve: "curve25519",
        hasPassphrase: false,
        createdAt: Date.now(),
      },
    });

    let latestStore: ReturnType<typeof useStore> | null = null;
    function Capture() {
      latestStore = useStore();
      return null;
    }
    render(
      <StoreProvider roomFetch={fakeFetch}>
        <Capture />
      </StoreProvider>,
    );
    await waitFor(() => expect(latestStore?.ready && latestStore?.unlocked).toBe(true));

    let ep!: RoomEndpoint;
    await act(async () => {
      ep = await latestStore!.joinRoomEndpoint({
        url: "https://grp-a.workers.dev",
        secret: "sec-a",
        alias: "审批群A",
      });
    });
    expect(ep.approvalStatus).toBe("pending");
    expect(ep.groupId).toBeNull();
    expect(latestStore!.view).toEqual({ type: "room", endpointId: ep.id });

    // Edit pending group endpoint to open group B -> creates local group & switches view cleanly!
    let updated!: RoomEndpoint;
    await act(async () => {
      updated = await latestStore!.updateRoomEndpoint(ep.id, {
        url: "https://grp-b.workers.dev",
        secret: "sec-b",
        name: "开放群B",
      });
    });
    expect(updated.approvalStatus).toBeNull();
    expect(updated.groupId).toBeTruthy();
    expect(latestStore!.groups.some((g) => g.id === updated.groupId)).toBe(true);
    expect(latestStore!.view).toEqual({ type: "group", groupId: updated.groupId });

    // Also verify fallback RoomWaitingView for a group endpoint NEVER shows DM copy
    cleanup();
    mockHolder.storeOverride = {
      unlocked: true,
      roomRuntimes: {
        ep_grp_fallback: {
          endpointId: "ep_grp_fallback",
          status: "online",
          transport: "ws",
          mode: "group",
          roomName: "开放群B",
          maxMembers: 128,
          members: [],
          onlineFprs: [],
          lastError: null,
          lastSyncAt: Date.now(),
        },
      },
      identity: { name: "Alice", fingerprint: alice.fingerprint },
      contacts: [],
      reconnectRoomEndpoint: vi.fn(),
      removeRoomEndpoint: vi.fn(),
      checkRoomApprovalStatus: vi.fn(),
      cancelPendingRoomJoin: vi.fn(),
      fetchPendingJoins: vi.fn(),
      approveRoomJoin: vi.fn(),
      rejectRoomJoin: vi.fn(),
      kickRoomMemberAction: vi.fn(),
      setRoomMemberRoleAction: vi.fn(),
      probeRoom: vi.fn(),
      updateRoomEndpoint: vi.fn(),
      toast: vi.fn(),
      toasts: [],
    };
    render(
      <RoomWaitingView
        endpoint={{
          id: "ep_grp_fallback",
          url: "https://grp-b.workers.dev",
          secret: "sec-b",
          mode: "group",
          name: "开放群B",
          transport: "ws",
          contactId: null,
          groupId: null,
          createdAt: Date.now(),
        }}
      />,
    );
    expect(screen.getByText("正在同步群聊成员")).toBeTruthy();
    expect(screen.queryByText(/私聊房间/)).toBeNull();
    expect(screen.queryByText(/等待另一位成员加入/)).toBeNull();
    expect(screen.queryByText(/两人加入后/)).toBeNull();
  });

  it("AUDIT-P1-04: mid-flight lock() during updateRoomEndpoint aborts cleanly without wiping old session tokens or writing roomEndpoints", async () => {
    const mockDb = createMockTauriDb();
    mockHolder.db = mockDb;

    const alice = await pgp.generateIdentity({ name: "Alice", email: "", passphrase: "secret-pass" });
    await mockDb.invoke("identity_save", {
      identity: {
        name: "Alice",
        email: "",
        publicKey: alice.publicKey,
        privateKey: alice.privateKey,
        fingerprint: alice.fingerprint,
        curve: "curve25519",
        hasPassphrase: true,
        createdAt: Date.now(),
      },
    });

    const oldEngine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "dm", ROOM_NAME: "旧房", ROOM_SECRET: "old-s" }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });
    const baseFetch = createEnginesFetch({ "https://dm-old.workers.dev": oldEngine });

    let releaseProbe!: () => void;
    let probeStartedResolve!: () => void;
    const probeStarted = new Promise<void>((r) => {
      probeStartedResolve = r;
    });
    const heldFetch: typeof fetch = async (input, init) => {
      const url = new URL(String(input));
      if (url.origin === "https://dm-new.workers.dev" && url.pathname === "/health") {
        probeStartedResolve();
        await new Promise<void>((r) => {
          releaseProbe = r;
        });
        return jsonResp({
          ok: true,
          kind: "pigeon-room",
          protocol: 2,
          mode: "dm",
          room_name: "新房",
          requires_secret: true,
          transport: ["http"],
          limits: { max_blocks: 512, max_block_bytes: 16384, max_body_bytes: 2000000, sync_max_bytes: 1500000 },
        });
      }
      return baseFetch(input, init);
    };

    let latestStore: ReturnType<typeof useStore> | null = null;
    function Capture() {
      latestStore = useStore();
      return null;
    }
    render(
      <StoreProvider roomFetch={heldFetch}>
        <Capture />
      </StoreProvider>,
    );
    await waitFor(() => expect(latestStore?.ready).toBe(true));
    await act(async () => {
      await latestStore!.unlock("secret-pass");
    });
    await waitFor(() => expect(latestStore?.unlocked).toBe(true));

    let ep!: RoomEndpoint;
    await act(async () => {
      ep = await latestStore!.joinRoomEndpoint({ url: "https://dm-old.workers.dev", secret: "old-s", alias: "旧房" });
    });
    await waitFor(() => expect(latestStore?.roomRuntimes[ep.id]?.status).toBe("online"));
    const savedTokensBefore = await mockDb.invoke("settings_get", { key: "session_tokens_v1" });
    const savedEndpointsBefore = await mockDb.invoke("settings_get", { key: "roomEndpoints" });
    expect(savedTokensBefore).toBeTruthy();
    expect(savedEndpointsBefore).toBeTruthy();

    let editPromise!: Promise<unknown>;
    act(() => {
      editPromise = latestStore!
        .updateRoomEndpoint(ep.id, { url: "https://dm-new.workers.dev", secret: "new-s" })
        .catch((err) => err);
    });
    await probeStarted;
    act(() => {
      latestStore!.lock();
    });
    releaseProbe();
    const outcome = await editPromise;
    expect(outcome).toBeInstanceOf(Error);
    expect(await mockDb.invoke("settings_get", { key: "roomEndpoints" })).toBe(savedEndpointsBefore);
    expect(await mockDb.invoke("settings_get", { key: "session_tokens_v1" })).toBe(savedTokensBefore);
  });

  it("AUDIT-P2-02: expired pending join stops 5s polling and renders terminal UI in RoomWaitingView and Sidebar", async () => {
    vi.useFakeTimers();
    try {
      const expiredEp: RoomEndpoint = {
        id: "ep_exp",
        url: "https://exp.workers.dev",
        secret: "s",
        mode: "group",
        name: "过期群",
        transport: "ws",
        contactId: null,
        groupId: null,
        approvalStatus: "pending",
        pendingToken: "old-ptok",
        createdAt: Date.now(),
      };
      const checkRoomApprovalStatus = vi.fn().mockResolvedValue("expired");
      mockHolder.storeOverride = {
        unlocked: true,
        demoMode: false,
        identity: { name: "Alice", fingerprint: "a".repeat(40) },
        contacts: [],
        groups: [],
        messages: {},
        partials: [],
        view: null,
        setView: vi.fn(),
        lock: vi.fn(),
        toast: vi.fn(),
        toasts: [],
        updates: null,
        relayStatus: "disconnected",
        relayServerName: "",
        onlineFprs: [],
        roomEndpoints: [{ ...expiredEp, approvalStatus: "expired", pendingToken: null, approvalReason: "入群申请已过期或已失效，请重新申请" }],
        roomRuntimes: {},
        endpointForContact: () => undefined,
        endpointsForContact: () => [],
        endpointForGroup: () => undefined,
        checkRoomApprovalStatus,
        cancelPendingRoomJoin: vi.fn(),
        removeRoomEndpoint: vi.fn(),
        reconnectRoomEndpoint: vi.fn(),
        fetchPendingJoins: vi.fn(),
        approveRoomJoin: vi.fn(),
        rejectRoomJoin: vi.fn(),
        kickRoomMemberAction: vi.fn(),
        setRoomMemberRoleAction: vi.fn(),
        probeRoom: vi.fn(),
        updateRoomEndpoint: vi.fn(),
      };

      const w = render(<RoomWaitingView endpoint={expiredEp} />);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(5000);
      });
      expect(checkRoomApprovalStatus).toHaveBeenCalledTimes(1);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(15000);
      });
      // Once non-pending ("expired") is returned, polling stops immediately!
      expect(checkRoomApprovalStatus).toHaveBeenCalledTimes(1);
      w.unmount();

      render(
        <RoomWaitingView
          endpoint={{
            ...expiredEp,
            approvalStatus: "expired",
            pendingToken: null,
            approvalReason: "入群申请已过期或已失效，请重新申请",
          }}
        />,
      );
      expect(screen.getByText("入群申请已过期或已失效")).toBeTruthy();
      expect(screen.getByRole("button", { name: "重新申请" })).toBeTruthy();
      expect(screen.getByRole("button", { name: "移除记录" })).toBeTruthy();
      cleanup();

      render(<Sidebar onAddContact={vi.fn()} onCreateRoom={vi.fn()} onServerSettings={vi.fn()} onJoin={vi.fn()} />);
      expect(screen.getByText("入群申请已过期，请重新申请")).toBeTruthy();
    } finally {
      vi.useRealTimers();
    }
  });
});
