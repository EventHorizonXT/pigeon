// @vitest-environment jsdom
import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { sha3_256 } from "@noble/hashes/sha3.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import * as pgp from "../lib/pgp";
import * as pqSession from "../lib/pqSession";
import { bundleCanonicalHash, canonicalJson, verifyBundleSelfSig, type BundleV2 } from "../lib/bundle";
import { RelayClient, type WebSocketLike } from "../lib/relay";
import { RoomClient } from "../lib/roomClient";
import { buildCloudflareCommands, buildCloudflareRelayCommands } from "../lib/roomInvite";
import {
  MemoryRoomStore,
  RoomEngine,
  RoomError,
  isPendingJoinResponse,
  parseRoomConfig,
} from "../../pigeon-room/core/src/index";
import ServerModal from "../components/ServerModal";
import RoomWaitingView from "../components/RoomWaitingView";
import type { RoomEndpoint } from "../lib/types";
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
  vi.restoreAllMocks();
  vi.clearAllMocks();
});

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function makeFakeBundle(pub: string, fpr: string, gen: number): string {
  const edSk = crypto.getRandomValues(new Uint8Array(32));
  const edPk = bytesToBase64(ed25519.getPublicKey(edSk));
  const xPk = bytesToBase64(x25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32))));
  const dsa = ml_dsa65.keygen();
  const mldsaPk = bytesToBase64(dsa.publicKey);
  const kemPk = bytesToBase64(ml_kem768.keygen().publicKey);
  const enc = new TextEncoder();
  const pqFpr = bytesToHex(sha3_256(enc.encode(`${edPk}:${mldsaPk}:${kemPk}:${xPk}:2`)));
  const pqAnchor = bytesToHex(sha3_256(enc.encode(`${edPk}:${mldsaPk}:anchor:2`)));
  const base = {
    v: 2,
    pgp: pub,
    pgpFpr: fpr,
    gen,
    edPk,
    mldsaPk,
    kemPk,
    xPk,
    kemPrevPk: null,
    xPrevPk: null,
    pqFpr,
    pqAnchor,
    certs: [],
    revocations: [],
  };
  return JSON.stringify({ ...base, sigs: { ed: "AA==", pq: "AA==" } });
}

class FakeSocket implements WebSocketLike {
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  sent: Array<Record<string, unknown>> = [];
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

describe("Pigeon v26.12.22 audit remediation regressions", () => {
  it("P2-05: generated Cloudflare CLI commands never embed plaintext secrets", () => {
    const relayCmd = buildCloudflareRelayCommands({
      relayName: "Test Relay",
      secret: "TOP_SECRET_RELAY_999",
      workerName: "my-relay",
    });
    expect(relayCmd).not.toContain("TOP_SECRET_RELAY_999");
    expect(relayCmd).toContain("wrangler secret put RELAY_SECRET");

    const roomCmd = buildCloudflareCommands({
      mode: "group",
      roomName: "Test Room",
      secret: "TOP_SECRET_ROOM_888",
      workerName: "my-room",
      joinApproval: true,
    });
    expect(roomCmd).not.toContain("TOP_SECRET_ROOM_888");
    expect(roomCmd).toContain("wrangler secret put ROOM_SECRET");
  });

  it("P1-01: ServerModal clears password draft on cancel and when switching relay URL", () => {
    const connectRelay = vi.fn();
    const disconnectRelay = vi.fn();
    mockHolder.storeOverride = {
      identity: { fingerprint: "a".repeat(40) },
      relayUrl: "https://relay-a.workers.dev",
      relaySecret: "secret-a",
      relayError: null,
      relayStatus: "connecting",
      relayServerName: "Relay A",
      probeRelay: vi.fn(),
      connectRelay,
      disconnectRelay,
      toast: vi.fn(),
      toasts: [],
    };
    const { rerender } = render(<ServerModal onClose={() => {}} />);
    const secretInput = screen.getByPlaceholderText("留空表示免口令接入") as HTMLInputElement;
    expect(secretInput.value).toBe("secret-a");

    fireEvent.click(screen.getByRole("button", { name: "取消连接" }));
    expect(disconnectRelay).toHaveBeenCalledTimes(1);
    expect(secretInput.value).toBe("");

    // Switch URL to B even when parent still shows relayUrl=""
    mockHolder.storeOverride = {
      ...mockHolder.storeOverride,
      relayUrl: "",
      relaySecret: "",
      relayStatus: "disconnected",
    };
    rerender(<ServerModal onClose={() => {}} />);
    const urlInput = screen.getByPlaceholderText(/pigeon:\/\/relay/) as HTMLInputElement;
    fireEvent.change(secretInput, { target: { value: "manual-a" } });
    fireEvent.change(urlInput, { target: { value: "https://relay-b.workers.dev" } });
    expect(secretInput.value).toBe("");

    fireEvent.click(screen.getByRole("button", { name: "连接私人中继" }));
    // P1-04: 未主动勾选/取消隐藏复选框时省略 { hidden }，避免向服务端发送 discoverable:true 覆盖已有隐藏账号
    expect(connectRelay).toHaveBeenCalledWith("wss://relay-b.workers.dev", "");
  });

  it("P1-01: interrupted relay secret encryption across lock/unlock preserves A and discards mismatched bound records", async () => {
    const alice = await pgp.generateIdentity({ name: "Alice", email: "", passphrase: "pw" });
    const mockDb = createMockTauriDb();
    mockHolder.db = mockDb;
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

    const storeRef: { current: ReturnType<typeof useStore> | null } = { current: null };
    function Capture() {
      storeRef.current = useStore();
      return null;
    }
    render(
      <StoreProvider>
        <Capture />
      </StoreProvider>,
    );
    await waitFor(() => expect(storeRef.current?.ready).toBe(true));
    await act(async () => {
      await storeRef.current!.unlock("pw");
    });
    await waitFor(() => expect(storeRef.current?.unlocked).toBe(true));

    await act(async () => {
      storeRef.current!.connectRelay("wss://relay-a.workers.dev", "secret-A");
    });
    await waitFor(async () => {
      expect(await mockDb.invoke("settings_get", { key: "relayUrl" })).toBe("wss://relay-a.workers.dev");
      expect(await mockDb.invoke("settings_get", { key: "relaySecretEnc" })).toBeTruthy();
    });
    const cipherA = await mockDb.invoke("settings_get", { key: "relaySecretEnc" });

    // Suspend encryption when saving relay B, then lock before encryption resolves
    const origEnc = pqSession.encryptLocalStringWithSession;
    let releaseB!: () => void;
    let hitB!: () => void;
    const hitBP = new Promise<void>((r) => { hitB = r; });
    const spy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (handle, plain, aad) => {
      if (aad === "relay-secret" && plain.includes("relay-b.workers.dev")) {
        hitB();
        await new Promise<void>((r) => { releaseB = r; });
      }
      return origEnc(handle, plain, aad);
    });

    act(() => {
      storeRef.current!.connectRelay("wss://relay-b.workers.dev", "secret-B");
    });
    await hitBP;
    act(() => {
      storeRef.current!.lock();
    });
    releaseB();
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    spy.mockRestore();

    // Neither relayUrl nor relaySecretEnc should have split to B + A's secret
    expect(await mockDb.invoke("settings_get", { key: "relayUrl" })).toBe("wss://relay-a.workers.dev");
    expect(await mockDb.invoke("settings_get", { key: "relaySecretEnc" })).toBe(cipherA);

    // Now force a URL mismatch in storage and verify unlock discards the secret
    await mockDb.invoke("settings_set", { key: "relayUrl", value: "wss://relay-b.workers.dev" });
    await act(async () => {
      await storeRef.current!.unlock("pw");
    });
    await waitFor(() => expect(storeRef.current?.unlocked).toBe(true));
    expect(storeRef.current?.relayUrl).toBe("wss://relay-b.workers.dev");
    expect(storeRef.current?.relaySecret).toBe("");
  });

  it("P1-02 & P1-04: RelayClient keeps sender online on target errors and publishes gen 2 bundle via update_bundle on resume", async () => {
    const alice = await pgp.generateIdentity({ name: "Alice", email: "", passphrase: "pw" });
    await pgp.unlockIdentity(alice.privateKey, "pw");
    let currentBundle = makeFakeBundle(alice.publicKey, alice.fingerprint, 1);
    let token = "";
    let published: { generation: number; hash: string } | null = null;
    const errors: Array<{ code: string; fatal?: boolean; op?: string }> = [];
    const sockets: FakeSocket[] = [];

    const client = new RelayClient({
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => currentBundle,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      getToken: () => token || null,
      setToken: (t) => { token = t; },
      getPublishedBundleState: () => published,
      setPublishedBundleState: (st) => { published = st; },
      socketFactory: () => {
        const s = new FakeSocket();
        sockets.push(s);
        return s;
      },
      handlers: {
        onError: (code, _msg, fatal, ctx) => {
          errors.push({ code, fatal, op: ctx?.op });
        },
      },
    });

    // 1. auth_ok path + target errors MUST NOT trigger unsolicited register or disconnect
    client.connect("wss://relay.example.com");
    const ws1 = sockets[0];
    ws1.emit({ type: "hello", server_name: "R", nonce: "n1" });
    await waitFor(() => expect(ws1.sent.some((f) => f.type === "auth")).toBe(true));
    ws1.emit({ type: "auth_ok", token: "tok1", queued: 0, bundle_gen: 1, bundle_hash: "h1" });
    expect(client.status).toBe("online");
    ws1.sent = [];
    // Even legacy unknown_account after auth_ok MUST NOT send register
    ws1.emit({ type: "error", code: "unknown_account", message: "contact missing", op: "group_create" });
    ws1.emit({ type: "error", code: "target_not_allowed", message: "blocked", op: "send", msg_id: "m1" });
    await Promise.resolve();
    expect(ws1.sent.some((f) => f.type === "register")).toBe(false);
    expect(client.status).toBe("online");
    expect(errors.map((e) => e.code)).toEqual(["unknown_account", "target_not_allowed"]);
    expect(errors.every((e) => e.fatal === false)).toBe(true);

    // 2. resume_ok after gen 2 rotation publishes update_bundle and updates published state on bundle_ok
    currentBundle = makeFakeBundle(alice.publicKey, alice.fingerprint, 2);
    client.connect("wss://relay.example.com");
    const ws2 = sockets[1];
    ws2.emit({ type: "hello", server_name: "R", nonce: "n2" });
    expect(ws2.sent[0]).toMatchObject({ type: "resume", token: "tok1" });
    ws2.emit({ type: "resume_ok", token: "tok1", queued: 0 });
    const updFrame = ws2.sent.find((f) => f.type === "update_bundle");
    expect(updFrame).toBeTruthy();
    expect(updFrame?.bundle).toBe(currentBundle);
    const gen2Hash = bundleCanonicalHash(JSON.parse(currentBundle) as BundleV2);
    ws2.emit({ type: "bundle_ok", generation: 2, hash: gen2Hash });
    expect(published).toEqual({ generation: 2, hash: gen2Hash });
    client.disconnect();
  });

  it("P1-09/P1-10/P1-11: retains pending state on 503 cancel, ignores stale poll after edit A->B, and aborts encryption on lock", async () => {
    const alice = await pgp.generateIdentity({ name: "Alice", email: "", passphrase: "pw" });
    const mockDb = createMockTauriDb();
    mockHolder.db = mockDb;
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

    let releasePollA!: () => void;
    let pollAStarted!: () => void;
    const pollAStartedP = new Promise<void>((r) => { pollAStarted = r; });

    const roomFetch: typeof fetch = async (input) => {
      const u = new URL(String(input));
      if (u.pathname === "/health") {
        return jsonResp({
          ok: true,
          kind: "pigeon-room",
          protocol: 2,
          mode: "group",
          room_name: u.origin.includes("room-a") ? "Room A" : "Room B",
          requires_secret: false,
          join_approval: true,
          transport: ["http"],
          limits: { max_blocks: 512, max_block_bytes: 16384, max_body_bytes: 2000000, sync_max_bytes: 1500000 },
        });
      }
      if (u.pathname === "/api/challenge") return jsonResp({ nonce: "n1" });
      if (u.pathname === "/api/join") {
        return jsonResp({
          status: "pending_approval",
          pending_token: u.origin.includes("room-a") ? "ptok-a" : "ptok-b",
          fingerprint: alice.fingerprint,
          room_name: u.origin.includes("room-a") ? "Room A" : "Room B",
          requested_at: Date.now(),
          expires_at: Date.now() + 60_000,
          note: "hi",
        }, 202);
      }
      if (u.pathname === "/api/join-cancel") {
        return jsonResp({ error: { code: "internal", message: "service unavailable" } }, 503);
      }
      if (u.pathname === "/api/join-status") {
        if (u.origin.includes("room-a")) {
          pollAStarted();
          await new Promise<void>((r) => { releasePollA = r; });
          return jsonResp({ status: "rejected", fingerprint: alice.fingerprint, room_name: "Room A", reason: "old-reason-A" });
        }
        return jsonResp({ status: "pending", fingerprint: alice.fingerprint, room_name: "Room B" });
      }
      return jsonResp({ error: { code: "not_found", message: "nf" } }, 404);
    };

    const storeRef: { current: ReturnType<typeof useStore> | null } = { current: null };
    function Capture() {
      storeRef.current = useStore();
      return null;
    }
    render(
      <StoreProvider roomFetch={roomFetch}>
        <Capture />
      </StoreProvider>,
    );
    await waitFor(() => expect(storeRef.current?.ready).toBe(true));
    await act(async () => {
      await storeRef.current!.unlock("pw");
    });
    await waitFor(() => expect(storeRef.current?.unlocked).toBe(true));

    let ep!: RoomEndpoint;
    await act(async () => {
      ep = await storeRef.current!.joinRoomEndpoint({ url: "https://room-a.workers.dev", secret: "", alias: "Room A" });
    });

    // P1-09: HTTP 503 on cancel retains endpoint and pendingToken
    await expect(storeRef.current!.cancelPendingRoomJoin(ep.id)).rejects.toThrow(/已保留本机记录与申请令牌/);
    expect(storeRef.current?.roomEndpoints.find((e) => e.id === ep.id)?.pendingToken).toBe("ptok-a");

    // P1-10: start status poll on A, edit A -> B, release A's delayed rejection -> B MUST stay pending!
    let pollPromise!: Promise<string>;
    act(() => {
      pollPromise = storeRef.current!.checkRoomApprovalStatus(ep.id);
    });
    await pollAStartedP;
    await act(async () => {
      await storeRef.current!.updateRoomEndpoint(ep.id, { url: "https://room-b.workers.dev", secret: "", name: "Room B" });
    });
    releasePollA();
    await pollPromise;
    const epAfter = storeRef.current!.roomEndpoints.find((e) => e.id === ep.id)!;
    expect(epAfter.url).toBe("https://room-b.workers.dev");
    expect(epAfter.approvalStatus).toBe("pending");
    expect(epAfter.approvalReason).toBeNull();
    expect(epAfter.pendingToken).toBe("ptok-b");

    // P1-11: suspend updateRoomEndpoint RIGHT inside endpoints encryption + lock -> nothing persisted
    const endpointsBefore = await mockDb.invoke("settings_get", { key: "roomEndpoints" });
    const tokensBefore = await mockDb.invoke("settings_get", { key: "session_tokens_v1" });
    const origEnc = pqSession.encryptLocalStringWithSession;
    let releaseEnc!: () => void;
    let encHit!: () => void;
    const encHitP = new Promise<void>((r) => { encHit = r; });
    const encSpy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (h, plain, aad) => {
      if (aad === "endpoints" && plain.includes("room-c.workers.dev")) {
        encHit();
        await new Promise<void>((r) => { releaseEnc = r; });
      }
      return origEnc(h, plain, aad);
    });

    let editC!: Promise<unknown>;
    act(() => {
      editC = storeRef.current!
        .updateRoomEndpoint(ep.id, { url: "https://room-c.workers.dev", secret: "sec-c", name: "Room C" })
        .catch((err) => err);
    });
    await encHitP;
    act(() => {
      storeRef.current!.lock();
    });
    releaseEnc();
    expect(await editC).toBeInstanceOf(Error);
    encSpy.mockRestore();
    expect(await mockDb.invoke("settings_get", { key: "roomEndpoints" })).toBe(endpointsBefore);
    expect(await mockDb.invoke("settings_get", { key: "session_tokens_v1" })).toBe(tokensBefore);
  });

  it("P1-09 UI: RoomWaitingView offers explicit local removal alongside cancel retry", async () => {
    const removeRoomEndpoint = vi.fn().mockResolvedValue(undefined);
    mockHolder.storeOverride = {
      roomRuntimes: {},
      unlocked: true,
      checkRoomApprovalStatus: vi.fn().mockResolvedValue("pending"),
      cancelPendingRoomJoin: vi.fn().mockRejectedValue(new Error("撤回申请失败（503）")),
      removeRoomEndpoint,
    };
    render(
      <RoomWaitingView
        endpoint={{
          id: "ep_1",
          url: "https://room.workers.dev",
          secret: "",
          mode: "group",
          name: "测试群",
          transport: "http",
          contactId: null,
          groupId: null,
          approvalStatus: "pending",
          pendingToken: "ptok-1",
          createdAt: Date.now(),
        }}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "撤回申请" }));
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("503"));
    expect(screen.getByRole("button", { name: "重试撤回申请" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "仅移除本地记录" }));
    expect(screen.getByRole("dialog", { name: "仅移除本地记录？" })).toBeTruthy();
    expect(removeRoomEndpoint).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "确认仅移除本地" }));
    await waitFor(() => expect(removeRoomEndpoint).toHaveBeenCalledWith("ep_1", { leaveServer: false }));
  });

  it("P2-02: cold-restarted approved group member removed offline fails with kicked on HTTP and WS without re-joining", async () => {
    const alice = await pgp.generateIdentity({ name: "Alice", email: "", passphrase: "pw" });
    await pgp.unlockIdentity(alice.privateKey, "pw");
    const store = new MemoryRoomStore();
    const engine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "group", ROOM_SECRET: "s", JOIN_APPROVAL: "true" }),
      store,
      transports: ["http"],
    });
    let joinCalls = 0;
    const httpFetch: typeof fetch = async (input, init) => {
      const u = new URL(String(input));
      if (u.pathname === "/health") return jsonResp(engine.health({ roomScope: u.origin, storageReady: true }));
      if (u.pathname === "/api/challenge") return jsonResp(await engine.issueChallenge());
      if (u.pathname === "/api/auth") {
        try {
          return jsonResp(await engine.auth(JSON.parse(String(init?.body ?? "{}"))));
        } catch (e) {
          if (e instanceof RoomError) return jsonResp({ error: { code: e.code, message: e.message } }, e.httpStatus);
          throw e;
        }
      }
      if (u.pathname === "/api/join") {
        joinCalls += 1;
        const res = await engine.join(JSON.parse(String(init?.body ?? "{}")));
        return jsonResp(res, isPendingJoinResponse(res) ? 202 : 200);
      }
      return jsonResp({ error: { code: "bad_token", message: "expired" } }, 401);
    };

    const httpErrors: string[] = [];
    const httpClient = new RoomClient({
      url: "https://grp.workers.dev",
      secret: "s",
      preferredTransport: "http",
      expectedMode: "group",
      preferAuth: true,
      fetchImpl: httpFetch,
      getToken: () => "stale-member-tok",
      setToken: () => {},
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => null,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      handlers: {
        onError: (code) => { httpErrors.push(code); },
      },
    });
    httpClient.connect();
    await waitFor(() => expect(httpErrors).toContain("kicked"));
    expect(joinCalls).toBe(0);
    httpClient.disconnect();

    // WS path
    let wsJoinCalls = 0;
    const wsSockets: FakeSocket[] = [];
    const wsErrors: string[] = [];
    const wsClient = new RoomClient({
      url: "https://grp.workers.dev",
      secret: "s",
      preferredTransport: "ws",
      expectedMode: "group",
      preferAuth: true,
      fetchImpl: async () => jsonResp({
        ok: true,
        kind: "pigeon-room",
        protocol: 2,
        mode: "group",
        room_name: "G",
        requires_secret: true,
        join_approval: true,
        transport: ["ws", "http"],
        limits: { max_blocks: 512, max_block_bytes: 16384, max_body_bytes: 2000000, sync_max_bytes: 1500000 },
      }),
      socketFactory: () => {
        const s = new FakeSocket();
        wsSockets.push(s);
        return s;
      },
      getToken: () => null,
      setToken: () => {},
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => null,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      handlers: {
        onError: (code) => { wsErrors.push(code); },
      },
    });
    wsClient.connect();
    await waitFor(() => expect(wsSockets.length).toBe(1));
    wsSockets[0].onopen?.();
    wsSockets[0].emit({ type: "hello", nonce: "n1" });
    await waitFor(() => expect(wsSockets[0].sent.some((f) => f.type === "auth")).toBe(true));
    wsSockets[0].emit({ type: "error", code: "unknown_member", message: "not a member" });
    await waitFor(() => expect(wsErrors).toContain("kicked"));
    wsJoinCalls = wsSockets[0].sent.filter((f) => f.type === "join").length;
    expect(wsJoinCalls).toBe(0);
    wsClient.disconnect();
  });

  it("P1-01 (R2): failed atomic batch write during relay switch A -> B preserves complete config A across unlock", async () => {
    const mockDb = createMockTauriDb();
    mockHolder.db = mockDb;
    const alice = await pgp.generateIdentity({ name: "Alice", email: "", passphrase: "pw" });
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
    vi.stubGlobal("WebSocket", vi.fn(() => new FakeSocket()));

    const storeRef: { current: ReturnType<typeof useStore> | null } = { current: null };
    function Capture() {
      storeRef.current = useStore();
      return null;
    }
    render(
      <StoreProvider>
        <Capture />
      </StoreProvider>,
    );
    await waitFor(() => expect(storeRef.current?.ready).toBe(true));
    await act(async () => {
      await storeRef.current!.unlock("pw");
    });
    await waitFor(() => expect(storeRef.current?.unlocked).toBe(true));

    await act(async () => {
      storeRef.current!.connectRelay("wss://relay-a.workers.dev", "secret-A");
    });
    await waitFor(async () => {
      expect(await mockDb.invoke("settings_get", { key: "relayUrl" })).toBe("wss://relay-a.workers.dev");
      expect(await mockDb.invoke("settings_get", { key: "relaySecretEnc" })).toBeTruthy();
    });
    const cipherA = await mockDb.invoke("settings_get", { key: "relaySecretEnc" });

    // Simulate storage failure during atomic relay batch write for B
    const origInvoke = mockDb.invoke;
    const failSpy = vi.spyOn(mockDb, "invoke").mockImplementation(async (cmd, args) => {
      if (
        cmd === "settings_batch_set_guarded" &&
        Array.isArray(args?.entries) &&
        args.entries.some((e: { key: string; value: string }) => e.key === "relayUrl" && e.value === "wss://relay-b.workers.dev")
      ) {
        throw new Error("simulated sqlite write failure");
      }
      return origInvoke(cmd, args);
    });

    await act(async () => {
      storeRef.current!.connectRelay("wss://relay-b.workers.dev", "secret-B");
      await new Promise((r) => setTimeout(r, 40));
    });
    failSpy.mockRestore();

    expect(await mockDb.invoke("settings_get", { key: "relayUrl" })).toBe("wss://relay-a.workers.dev");
    expect(await mockDb.invoke("settings_get", { key: "relaySecretEnc" })).toBe(cipherA);

    act(() => {
      storeRef.current!.lock();
    });
    await act(async () => {
      await storeRef.current!.unlock("pw");
    });
    await waitFor(() => expect(storeRef.current?.unlocked).toBe(true));
    expect(storeRef.current?.relayUrl).toBe("wss://relay-a.workers.dev");
    expect(storeRef.current?.relaySecret).toBe("secret-A");
  });

  it("P1-10 (R2) & R2-P2-01: held rejection encryption cannot overwrite B, and explicit expired / 401 exit pending_approval", async () => {
    const mockDb = createMockTauriDb();
    mockHolder.db = mockDb;
    const alice = await pgp.generateIdentity({ name: "Alice", email: "", passphrase: "pw" });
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

    let statusMode: "rejected" | "expired" | "401" = "rejected";
    const roomFetch: typeof fetch = async (input) => {
      const u = new URL(String(input));
      if (u.pathname === "/health") {
        return jsonResp({
          ok: true,
          kind: "pigeon-room",
          protocol: 2,
          mode: "group",
          room_name: u.origin.includes("room-a") ? "Room A" : "Room B",
          requires_secret: false,
          join_approval: true,
          transport: ["http"],
          limits: { max_blocks: 512, max_block_bytes: 16384, max_body_bytes: 2000000, sync_max_bytes: 1500000 },
        });
      }
      if (u.pathname === "/api/challenge") return jsonResp({ nonce: "n1" });
      if (u.pathname === "/api/join") {
        return jsonResp({
          status: "pending_approval",
          pending_token: u.origin.includes("room-a") ? "ptok-a" : "ptok-b",
          fingerprint: alice.fingerprint,
          room_name: u.origin.includes("room-a") ? "Room A" : "Room B",
          requested_at: Date.now(),
          expires_at: Date.now() + 60_000,
          note: "hi",
        }, 202);
      }
      if (u.pathname === "/api/join-status") {
        if (statusMode === "rejected") {
          return jsonResp({ status: "rejected", fingerprint: alice.fingerprint, room_name: "Room A", reason: "old-rej" });
        }
        if (statusMode === "expired") {
          return jsonResp({ status: "expired", fingerprint: alice.fingerprint, room_name: "Room B" });
        }
        return jsonResp({ error: { code: "bad_pending_token", message: "expired" } }, 401);
      }
      return jsonResp({ error: { code: "not_found", message: "nf" } }, 404);
    };

    const storeRef: { current: ReturnType<typeof useStore> | null } = { current: null };
    function Capture() {
      storeRef.current = useStore();
      return null;
    }
    render(
      <StoreProvider roomFetch={roomFetch}>
        <Capture />
      </StoreProvider>,
    );
    await waitFor(() => expect(storeRef.current?.ready).toBe(true));
    await act(async () => {
      await storeRef.current!.unlock("pw");
    });
    await waitFor(() => expect(storeRef.current?.unlocked).toBe(true));

    let ep!: RoomEndpoint;
    await act(async () => {
      ep = await storeRef.current!.joinRoomEndpoint({ url: "https://room-a.workers.dev", secret: "", alias: "Room A" });
    });

    // Hold A's rejection AFTER HTTP response, RIGHT inside endpoints encryption
    const origEnc = pqSession.encryptLocalStringWithSession;
    let encAHit!: () => void;
    let releaseEncA!: () => void;
    const encAHitP = new Promise<void>((r) => { encAHit = r; });
    const encSpy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (h, plain, aad) => {
      if (aad === "endpoints" && plain.includes("old-rej")) {
        encAHit();
        await new Promise<void>((r) => { releaseEncA = r; });
      }
      return origEnc(h, plain, aad);
    });

    let pollPromise!: Promise<string>;
    act(() => {
      pollPromise = storeRef.current!.checkRoomApprovalStatus(ep.id);
    });
    await encAHitP;

    await act(async () => {
      await storeRef.current!.updateRoomEndpoint(ep.id, { url: "https://room-b.workers.dev", secret: "", name: "Room B" });
    });
    const cipherB = await mockDb.invoke("settings_get", { key: "roomEndpoints" });
    const revB = storeRef.current!.roomEndpoints.find((e) => e.id === ep.id)!.revision;
    releaseEncA();
    await pollPromise;
    encSpy.mockRestore();

    expect(await mockDb.invoke("settings_get", { key: "roomEndpoints" })).toBe(cipherB);
    const curB = storeRef.current!.roomEndpoints.find((e) => e.id === ep.id)!;
    expect(curB.url).toBe("https://room-b.workers.dev");
    expect(curB.approvalStatus).toBe("pending");
    expect(curB.pendingToken).toBe("ptok-b");
    expect(curB.revision).toBe(revB);
    expect(storeRef.current!.roomRuntimes[ep.id]?.status).toBe("pending_approval");

    // R2-P2-01a: explicit status: "expired" transitions runtime out of pending_approval to error
    statusMode = "expired";
    let resExp!: string;
    await act(async () => {
      resExp = await storeRef.current!.checkRoomApprovalStatus(ep.id);
    });
    expect(resExp).toBe("expired");
    expect(storeRef.current!.roomEndpoints.find((e) => e.id === ep.id)?.approvalStatus).toBe("expired");
    expect(storeRef.current!.roomRuntimes[ep.id]?.status).toBe("error");

    // Re-apply to room-b to test R2-P2-01b: HTTP 401 transitions runtime out of pending_approval to error
    await act(async () => {
      await storeRef.current!.updateRoomEndpoint(ep.id, { url: "https://room-b.workers.dev", secret: "", name: "Room B" });
    });
    expect(storeRef.current!.roomRuntimes[ep.id]?.status).toBe("pending_approval");
    statusMode = "401";
    let res401!: string;
    await act(async () => {
      res401 = await storeRef.current!.checkRoomApprovalStatus(ep.id);
    });
    expect(res401).toBe("expired");
    expect(storeRef.current!.roomEndpoints.find((e) => e.id === ep.id)?.approvalStatus).toBe("expired");
    expect(storeRef.current!.roomRuntimes[ep.id]?.status).toBe("error");
  });

  it("P1-11 (R2): guards EndpointManager token write and local removal on lock, and keeps A intact if batch write fails", async () => {
    const mockDb = createMockTauriDb();
    mockHolder.db = mockDb;
    const alice = await pgp.generateIdentity({ name: "Alice", email: "", passphrase: "pw" });
    const dmEngine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "dm", ROOM_NAME: "DM-A", ALLOW_PUBLIC_ROOM: "true" }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });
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

    const roomFetch: typeof fetch = async (input, init) => {
      const u = new URL(String(input));
      if (u.pathname === "/health") {
        return jsonResp(dmEngine.health({ roomScope: u.origin, storageReady: true }));
      }
      if (u.pathname === "/api/challenge") return jsonResp(await dmEngine.issueChallenge());
      if (u.pathname === "/api/join") {
        const res = await dmEngine.join(JSON.parse(String(init?.body ?? "{}")), { peekQueue: true, expectedScope: u.origin });
        return jsonResp(res, 200);
      }
      if (u.pathname === "/api/sync") {
        const auth = new Headers(init?.headers).get("Authorization")?.replace(/^Bearer\s+/i, "") ?? "";
        const fpr = await dmEngine.authenticateToken(auth);
        return jsonResp(await dmEngine.sync(fpr));
      }
      return jsonResp({ error: { code: "not_found", message: "nf" } }, 404);
    };

    const storeRef: { current: ReturnType<typeof useStore> | null } = { current: null };
    function Capture() {
      storeRef.current = useStore();
      return null;
    }
    render(
      <StoreProvider roomFetch={roomFetch}>
        <Capture />
      </StoreProvider>,
    );
    await waitFor(() => expect(storeRef.current?.ready).toBe(true));
    await act(async () => {
      await storeRef.current!.unlock("pw");
    });
    await waitFor(() => expect(storeRef.current?.unlocked).toBe(true));

    // (b) Hold DM login token encryption -> lock -> release -> disk session_tokens_v1 unchanged
    const tokensBeforeDm = await mockDb.invoke("settings_get", { key: "session_tokens_v1" });
    const origEnc = pqSession.encryptLocalStringWithSession;
    let tokHit!: () => void;
    let releaseTok!: () => void;
    const tokHitP = new Promise<void>((r) => { tokHit = r; });
    const tokSpy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (h, plain, aad) => {
      const result = await origEnc(h, plain, aad);
      if (aad === "tokens" && plain.includes("dm-tok-a.workers.dev")) {
        tokHit();
        await new Promise<void>((r) => { releaseTok = r; });
      }
      return result;
    });
    let ep!: RoomEndpoint;
    await act(async () => {
      ep = await storeRef.current!.joinRoomEndpoint({ url: "https://dm-tok-a.workers.dev", secret: "", alias: "DM A" });
    });
    await tokHitP;
    act(() => {
      storeRef.current!.lock();
    });
    releaseTok();
    await act(async () => {
      await new Promise((r) => setTimeout(r, 30));
    });
    tokSpy.mockRestore();
    expect(await mockDb.invoke("settings_get", { key: "session_tokens_v1" })).toBe(tokensBeforeDm);

    // Re-unlock for (c) and (d)
    await act(async () => {
      await storeRef.current!.unlock("pw");
    });
    await waitFor(() => expect(storeRef.current?.unlocked).toBe(true));
    const endpointsWithDm = await mockDb.invoke("settings_get", { key: "roomEndpoints" });
    const tokensAfterUnlock = await mockDb.invoke("settings_get", { key: "session_tokens_v1" });

    // (d) Simulate storage failure during updateRoomEndpoint atomic batch write -> disk remains A after fresh unlock
    const origInvoke = mockDb.invoke;
    const failBatchSpy = vi.spyOn(mockDb, "invoke").mockImplementation(async (cmd, args) => {
      if (
        cmd === "settings_batch_set_guarded" &&
        Array.isArray(args?.entries) &&
        args.entries.some((e: { key: string }) => e.key === "roomEndpoints")
      ) {
        throw new Error("simulated batch failure");
      }
      return origInvoke(cmd, args);
    });
    await expect(
      storeRef.current!.updateRoomEndpoint(ep.id, { url: "https://dm-tok-b.workers.dev", secret: "", name: "DM B" }),
    ).rejects.toThrow(/simulated batch failure/);
    failBatchSpy.mockRestore();
    expect(await mockDb.invoke("settings_get", { key: "roomEndpoints" })).toBe(endpointsWithDm);
    expect(await mockDb.invoke("settings_get", { key: "session_tokens_v1" })).toBe(tokensAfterUnlock);

    // (c) Local-only removal encryption held -> lock -> release -> disk roomEndpoints unchanged
    let remHit!: () => void;
    let releaseRem!: () => void;
    const remHitP = new Promise<void>((r) => { remHit = r; });
    const remSpy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (h, plain, aad) => {
      const result = await origEnc(h, plain, aad);
      if (aad === "endpoints" && plain === "[]") {
        remHit();
        await new Promise<void>((r) => { releaseRem = r; });
      }
      return result;
    });
    let remPromise!: Promise<void>;
    act(() => {
      remPromise = storeRef.current!.removeRoomEndpoint(ep.id, { leaveServer: false });
    });
    await remHitP;
    act(() => {
      storeRef.current!.lock();
    });
    releaseRem();
    await remPromise;
    remSpy.mockRestore();
    expect(await mockDb.invoke("settings_get", { key: "roomEndpoints" })).toBe(endpointsWithDm);
  });

  it("P2-02 (R2): legacy restored group endpoint without wasApproved avoids auto-join on both HTTP and WS", async () => {
    const mockDb = createMockTauriDb();
    mockHolder.db = mockDb;
    const alice = await pgp.generateIdentity({ name: "Alice", email: "", passphrase: "pw" });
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
    // Seed legacy v26.12.21 group endpoint WITHOUT wasApproved field
    await mockDb.invoke("settings_set", {
      key: "roomEndpoints",
      value: JSON.stringify([
        {
          id: "ep_legacy_http",
          url: "https://legacy-http.workers.dev",
          secret: "s",
          mode: "group",
          name: "Legacy HTTP",
          transport: "http",
          contactId: null,
          groupId: "sr_legacy_http",
          createdAt: 1,
        },
        {
          id: "ep_legacy_ws",
          url: "https://legacy-ws.workers.dev",
          secret: "s",
          mode: "group",
          name: "Legacy WS",
          transport: "ws",
          contactId: null,
          groupId: "sr_legacy_ws",
          createdAt: 2,
        },
      ]),
    });

    let httpJoinCalls = 0;
    const roomFetch: typeof fetch = async (input) => {
      const u = new URL(String(input));
      if (u.pathname === "/health") {
        const isWs = u.origin.includes("legacy-ws");
        return jsonResp({
          ok: true,
          kind: "pigeon-room",
          protocol: 2,
          mode: "group",
          room_name: isWs ? "Legacy WS" : "Legacy HTTP",
          requires_secret: true,
          join_approval: true,
          transport: isWs ? ["ws", "http"] : ["http"],
          limits: { max_blocks: 512, max_block_bytes: 16384, max_body_bytes: 2000000, sync_max_bytes: 1500000 },
        });
      }
      if (u.pathname === "/api/challenge") return jsonResp({ nonce: "n-legacy" });
      if (u.pathname === "/api/auth") {
        return jsonResp({ error: { code: "unknown_member", message: "removed" } }, 403);
      }
      if (u.pathname === "/api/join") {
        httpJoinCalls += 1;
        return jsonResp({ error: { code: "should_not_join", message: "no" } }, 500);
      }
      return jsonResp({ error: { code: "bad_token", message: "expired" } }, 401);
    };

    const wsSockets: FakeSocket[] = [];
    const roomSocketFactory = () => {
      const s = new FakeSocket();
      wsSockets.push(s);
      queueMicrotask(() => {
        s.onopen?.();
        s.emit({ type: "hello", nonce: "n-ws-legacy", mode: "group", room_name: "Legacy WS" });
      });
      return s;
    };

    const storeRef: { current: ReturnType<typeof useStore> | null } = { current: null };
    function Capture() {
      storeRef.current = useStore();
      return null;
    }
    render(
      <StoreProvider roomFetch={roomFetch} roomSocketFactory={roomSocketFactory}>
        <Capture />
      </StoreProvider>,
    );
    await waitFor(() => expect(storeRef.current?.ready).toBe(true));
    await act(async () => {
      await storeRef.current!.unlock("pw");
    });
    await waitFor(() => expect(storeRef.current?.roomEndpoints.every((e) => e.wasApproved === true)).toBe(true));

    await waitFor(() => expect(wsSockets.length).toBeGreaterThanOrEqual(1));
    await waitFor(() => expect(wsSockets[0].sent.some((f) => f.type === "auth")).toBe(true));
    act(() => {
      wsSockets[0].emit({ type: "error", code: "unknown_member", message: "removed" });
    });

    await waitFor(() => {
      expect(storeRef.current?.roomRuntimes["ep_legacy_http"]?.status).toBe("error");
      expect(storeRef.current?.roomRuntimes["ep_legacy_ws"]?.status).toBe("error");
    });
    expect(httpJoinCalls).toBe(0);
    expect(wsSockets[0].sent.filter((f) => f.type === "join")).toHaveLength(0);
    expect(storeRef.current?.roomRuntimes["ep_legacy_http"]?.lastError).toMatch(/不再是该群聊成员|移出/);
    expect(storeRef.current?.roomRuntimes["ep_legacy_ws"]?.lastError).toMatch(/不再是该群聊成员|移出/);
  });

  it("R2-P2-02: rotateKeys does not claim relay sync success before bundle_ok and surfaces unsupported server error", async () => {
    const mockDb = createMockTauriDb();
    mockHolder.db = mockDb;
    const sockets: FakeSocket[] = [];
    vi.stubGlobal("WebSocket", vi.fn(() => {
      const s = new FakeSocket();
      sockets.push(s);
      return s;
    }));

    const storeRef: { current: ReturnType<typeof useStore> | null } = { current: null };
    function Capture() {
      storeRef.current = useStore();
      return null;
    }
    render(
      <StoreProvider>
        <Capture />
      </StoreProvider>,
    );
    await waitFor(() => expect(storeRef.current?.ready).toBe(true));
    await act(async () => {
      await storeRef.current!.createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    await waitFor(() => expect(storeRef.current?.unlocked).toBe(true));

    act(() => {
      storeRef.current!.connectRelay("wss://old-relay.workers.dev", "");
    });
    await waitFor(() => expect(sockets.length).toBe(1));
    await act(async () => {
      sockets[0].emit({ type: "hello", server_name: "OldRelay", nonce: "n1" });
      await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "auth")).toBe(true));
      sockets[0].emit({ type: "error", code: "unknown_account", message: "missing" });
      await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "register")).toBe(true));
      sockets[0].emit({ type: "register_ok", token: "tok-1", queued: 0 });
    });
    await waitFor(() => expect(storeRef.current?.relayStatus).toBe("online"));

    await act(async () => {
      await storeRef.current!.rotateKeys();
    });
    await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "update_bundle")).toBe(true));
    // Before bundle_ok arrives, MUST NOT claim relay sync succeeded
    const preAckTexts = storeRef.current!.toasts.map((t) => t.text).join("\n");
    expect(preAckTexts).not.toContain("已向私人中继同步新密钥束");
    expect(preAckTexts).not.toContain("已确认同步新密钥束");
    expect(preAckTexts).toContain("等待服务端确认");

    // Simulate older relay rejecting update_bundle with bad_frame
    act(() => {
      sockets[0].emit({ type: "error", code: "bad_frame", message: "unknown frame type: update_bundle" });
    });
    await waitFor(() => {
      const texts = storeRef.current!.toasts.map((t) => t.text).join("\n");
      expect(texts).toContain("不支持 update_bundle");
      expect(texts).not.toContain("已向私人中继同步新密钥束");
      expect(texts).not.toContain("已确认同步新密钥束");
    });
  });

  it("R3-P1-01: held approved response returning after A -> B edit leaves B pending and creates ZERO Room A group metadata", async () => {
    const mockDb = createMockTauriDb();
    mockHolder.db = mockDb;
    const alice = await pgp.generateIdentity({ name: "Alice", email: "", passphrase: "pw" });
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

    let approveAHit!: () => void;
    let releaseApproveA!: () => void;
    const approveAHitP = new Promise<void>((r) => { approveAHit = r; });

    const roomFetch: typeof fetch = async (input) => {
      const u = new URL(String(input));
      if (u.pathname === "/health") {
        return jsonResp({
          ok: true,
          kind: "pigeon-room",
          protocol: 2,
          mode: "group",
          room_name: u.origin.includes("room-a") ? "Room A" : "Room B",
          requires_secret: false,
          join_approval: true,
          transport: ["http"],
          limits: { max_blocks: 512, max_block_bytes: 16384, max_body_bytes: 2000000, sync_max_bytes: 1500000 },
        });
      }
      if (u.pathname === "/api/challenge") return jsonResp({ nonce: "n-r3" });
      if (u.pathname === "/api/join") {
        return jsonResp({
          status: "pending_approval",
          pending_token: u.origin.includes("room-a") ? "ptok-a" : "ptok-b",
          fingerprint: alice.fingerprint,
          room_name: u.origin.includes("room-a") ? "Room A" : "Room B",
          requested_at: Date.now(),
          expires_at: Date.now() + 60_000,
          note: "hi",
        }, 202);
      }
      if (u.pathname === "/api/join-status") {
        if (u.origin.includes("room-a")) {
          approveAHit();
          await new Promise<void>((r) => { releaseApproveA = r; });
          return jsonResp({ status: "approved", fingerprint: alice.fingerprint, room_name: "Room A" });
        }
        return jsonResp({ status: "pending", fingerprint: alice.fingerprint, room_name: "Room B" });
      }
      return jsonResp({ error: { code: "not_found", message: "nf" } }, 404);
    };

    const storeRef: { current: ReturnType<typeof useStore> | null } = { current: null };
    function Capture() {
      storeRef.current = useStore();
      return null;
    }
    render(
      <StoreProvider roomFetch={roomFetch}>
        <Capture />
      </StoreProvider>,
    );
    await waitFor(() => expect(storeRef.current?.ready).toBe(true));
    await act(async () => {
      await storeRef.current!.unlock("pw");
    });
    await waitFor(() => expect(storeRef.current?.unlocked).toBe(true));

    let ep!: RoomEndpoint;
    await act(async () => {
      ep = await storeRef.current!.joinRoomEndpoint({ url: "https://room-a.workers.dev", secret: "", alias: "Room A" });
    });

    let pollPromise!: Promise<string>;
    act(() => {
      pollPromise = storeRef.current!.checkRoomApprovalStatus(ep.id);
    });
    await approveAHitP;

    await act(async () => {
      await storeRef.current!.updateRoomEndpoint(ep.id, { url: "https://room-b.workers.dev", secret: "", name: "Room B" });
    });
    releaseApproveA();
    const out = await pollPromise;
    expect(out).toBe("pending");

    const cur = storeRef.current!.roomEndpoints.find((e) => e.id === ep.id)!;
    expect(cur.url).toBe("https://room-b.workers.dev");
    expect(cur.approvalStatus).toBe("pending");
    expect(cur.pendingToken).toBe("ptok-b");
    expect(storeRef.current!.groups).toHaveLength(0);
    expect(await mockDb.invoke("groups_list")).toEqual([]);
  });

  it("R3-P1-02 (Web) & R3-P1-03: rejects null/short optional BundleV2 entry sigs and rejects incomplete or mismatched bundle_ok", async () => {
    // R3-P1-02 Web parity: verifyBundleSelfSig rejects null collections and short optional entry sigs
    const alice = await pgp.generateIdentity({ name: "Alice", email: "", passphrase: "pw" });
    await pgp.unlockIdentity(alice.privateKey, "pw");
    const baseBundle = JSON.parse(makeFakeBundle(alice.publicKey, alice.fingerprint, 1)) as BundleV2;
    const validEdSig = bytesToBase64(new Uint8Array(64).fill(1));
    const validPqSig = bytesToBase64(new Uint8Array(3309).fill(2));
    expect(verifyBundleSelfSig({ ...baseBundle, certs: null as unknown as BundleV2["certs"] })).toBe(false);
    expect(verifyBundleSelfSig({ ...baseBundle, revocations: null as unknown as BundleV2["revocations"] })).toBe(false);
    expect(
      verifyBundleSelfSig({
        ...baseBundle,
        certs: [{
          v: 1,
          org: "acme",
          subject: alice.fingerprint,
          subjectPq: "ab".repeat(32),
          role: "member",
          notBefore: 1000,
          notAfter: 9000,
          issuer: alice.fingerprint,
          sigs: { ed: bytesToBase64(new Uint8Array(63).fill(1)), pq: validPqSig },
        }],
      }),
    ).toBe(false);
    expect(
      verifyBundleSelfSig({
        ...baseBundle,
        revocations: [{
          v: 1,
          subject: alice.fingerprint,
          by: alice.fingerprint,
          at: 2000,
          reason: "rot",
          sigs: { ed: validEdSig, pq: bytesToBase64(new Uint8Array(3308).fill(2)) },
        }],
      }),
    ).toBe(false);

    // R3-P1-02 (Round 4): recompute valid Ed25519 + ML-DSA-65 self-signatures for 10 malformed xPk & kemPk fixtures
    const makeNonCanonicalB64 = (b64: string): string => {
      const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
      const eqIdx = b64.indexOf("=");
      if (eqIdx > 0) {
        const lastChar = b64[eqIdx - 1];
        const idx = alphabet.indexOf(lastChar);
        // Flip an unused trailing padding bit (32B -> 2 unused bits on '='; 1184B -> 2 unused bits on '=')
        const flipped = alphabet[idx ^ 1];
        return `${b64.slice(0, eqIdx - 1)}${flipped}${b64.slice(eqIdx)}`;
      }
      return `${b64}==`;
    };
    const edSk = crypto.getRandomValues(new Uint8Array(32));
    const edPkStr = bytesToBase64(ed25519.getPublicKey(edSk));
    const dsaKeys = ml_dsa65.keygen();
    const mldsaPkStr = bytesToBase64(dsaKeys.publicKey);
    const validXPkStr = bytesToBase64(x25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32))));
    const validKemPkStr = bytesToBase64(ml_kem768.keygen().publicKey);
    const enc = new TextEncoder();
    const signBundleMut = (xPk: string, kemPk: string): BundleV2 => {
      const pqFpr = bytesToHex(sha3_256(enc.encode(`${edPkStr}:${mldsaPkStr}:${kemPk}:${xPk}:2`)));
      const pqAnchor = bytesToHex(sha3_256(enc.encode(`${edPkStr}:${mldsaPkStr}:anchor:2`)));
      const base = {
        v: 2,
        pgp: alice.publicKey,
        pgpFpr: alice.fingerprint,
        gen: 1,
        edPk: edPkStr,
        mldsaPk: mldsaPkStr,
        kemPk,
        xPk,
        kemPrevPk: null,
        xPrevPk: null,
        pqFpr,
        pqAnchor,
        certs: [],
        revocations: [],
      };
      const msg = enc.encode(canonicalJson(base));
      return {
        ...base,
        sigs: {
          ed: bytesToBase64(ed25519.sign(msg, edSk)),
          pq: bytesToBase64(ml_dsa65.sign(msg, dsaKeys.secretKey)),
        },
      };
    };

    expect(verifyBundleSelfSig(signBundleMut(validXPkStr, validKemPkStr))).toBe(true);

    const malformedXPks = [
      bytesToBase64(new Uint8Array(1).fill(7)),          // tiny
      bytesToBase64(new Uint8Array(31).fill(7)),         // short
      bytesToBase64(new Uint8Array(33).fill(7)),         // long
      ` ${validXPkStr} `,                                // whitespace
      makeNonCanonicalB64(validXPkStr),                  // non-canonical padding bits
    ];
    for (const badXPk of malformedXPks) {
      expect(verifyBundleSelfSig(signBundleMut(badXPk, validKemPkStr))).toBe(false);
    }

    const malformedKemPks = [
      bytesToBase64(new Uint8Array(1).fill(9)),          // tiny
      bytesToBase64(new Uint8Array(1183).fill(9)),       // short
      bytesToBase64(new Uint8Array(1185).fill(9)),       // long
      ` ${validKemPkStr} `,                              // whitespace
      makeNonCanonicalB64(validKemPkStr),                // non-canonical padding bits
    ];
    for (const badKemPk of malformedKemPks) {
      expect(verifyBundleSelfSig(signBundleMut(validXPkStr, badKemPk))).toBe(false);
    }

    // R3-P1-03: bundle_ok missing generation, missing hash, mismatched hash, or whitespace-padded hash MUST NOT confirm sync
    const results: Array<{ status: string; message?: string }> = [];
    let published: { generation: number; hash: string } | null = null;
    const sockets: FakeSocket[] = [];
    const bundleGen2 = makeFakeBundle(alice.publicKey, alice.fingerprint, 2);
    const expectedGen2Hash = bundleCanonicalHash(JSON.parse(bundleGen2) as BundleV2);
    const client = new RelayClient({
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => bundleGen2,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      getToken: () => "tok-1",
      setToken: () => {},
      getPublishedBundleState: () => published,
      setPublishedBundleState: (st) => { published = st; },
      socketFactory: () => {
        const s = new FakeSocket();
        sockets.push(s);
        return s;
      },
      handlers: {
        onBundlePublishResult: (r) => results.push(r),
      },
    });
    client.connect("wss://r3-relay.workers.dev");
    sockets[0].emit({ type: "hello", server_name: "R3", nonce: "n1" });
    sockets[0].emit({ type: "resume_ok", token: "tok-1", queued: 0 });
    await waitFor(() => expect(sockets[0].sent.some((f) => f.type === "update_bundle")).toBe(true));

    // Missing generation
    sockets[0].emit({ type: "bundle_ok", hash: "abc123" });
    expect(published).toBeNull();
    expect(results[results.length - 1]?.status).toBe("error");

    // Re-send and emit missing hash
    expect(client.publishBundleWithStatus(true).status).toBe("sent");
    sockets[0].emit({ type: "bundle_ok", generation: 2 });
    expect(published).toBeNull();
    expect(results[results.length - 1]?.status).toBe("error");

    // Re-send and emit mismatched hash
    expect(client.publishBundleWithStatus(true).status).toBe("sent");
    sockets[0].emit({ type: "bundle_ok", generation: 2, hash: "0000wrong" });
    expect(published).toBeNull();
    expect(results[results.length - 1]?.status).toBe("error");

    // Re-send and emit whitespace-padded hash (MUST NOT trim and accept)
    expect(client.publishBundleWithStatus(true).status).toBe("sent");
    sockets[0].emit({ type: "bundle_ok", generation: 2, hash: ` ${expectedGen2Hash} ` });
    expect(published).toBeNull();
    expect(results[results.length - 1]?.status).toBe("error");
    client.disconnect();
  });
});
