// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createMockTauriDb } from "./mockTauriDb";
import { StoreProvider, useStore } from "../lib/store";
import ChatView from "../components/ChatView";
import * as pgp from "../lib/pgp";
import * as pqSession from "../lib/pqSession";
import { buildSignedBundle, createKeyring, normalizeFpr } from "../lib/bundle";
import { RelayClient, type WebSocketLike } from "../lib/relay";
import { encodeMessageAction, localMessageKey } from "../lib/messageActions";
import { parseSortPreferences } from "../lib/conversationPreferences";
import { sha256BytesHex } from "../lib/blobBypass";
import { encodeAttachmentMessage, FILE_CHUNK_SIZE } from "../lib/fileTransfer";
import { LOCAL_ENC_PREFIX } from "../lib/localCrypto";
import type { Contact, Message } from "../lib/types";

const CONVERSATION_PREFS = "pigeon_conversation_prefs_v1";
const HIDDEN_MESSAGES_PREFS = "pigeon_hidden_messages_v1";

const PASS = "Round6Strong#2026";
let mock = createMockTauriDb();
let invokeInterceptor:
  | ((cmd: string, args: Record<string, unknown> | undefined, next: () => Promise<unknown>) => Promise<unknown>)
  | null = null;

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => {
    const next = () => mock.invoke(cmd, args);
    return invokeInterceptor ? invokeInterceptor(cmd, args, next) : next();
  },
}));

class FakeSocket implements WebSocketLike {
  static instances: FakeSocket[] = [];
  url: string;
  sent: Array<Record<string, unknown>> = [];
  closed = false;
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(url: string) {
    this.url = url;
    FakeSocket.instances.push(this);
  }
  send(data: string) {
    const parsed = JSON.parse(data) as Record<string, unknown>;
    this.sent.push(parsed);
    if (parsed.type === "key_lookup" && typeof parsed.fingerprint === "string") {
      const fpr = parsed.fingerprint;
      queueMicrotask(() => {
        if (!this.closed) {
          this.emit({ type: "key", fingerprint: fpr, public_key: null, bundle: null });
        }
      });
    }
  }
  close() {
    if (this.closed) return;
    this.closed = true;
    this.onclose?.();
  }
  emit(frame: Record<string, unknown>) {
    this.onmessage?.({ data: JSON.stringify(frame) });
  }
  static last(): FakeSocket {
    return FakeSocket.instances[FakeSocket.instances.length - 1];
  }
}

async function authenticateRelay(ws: FakeSocket, name = "RelayR6") {
  await act(async () => {
    ws.onopen?.();
    ws.emit({ type: "hello", server_name: name, nonce: `nonce-${Date.now()}` });
  });
  await waitFor(() =>
    expect(ws.sent.some((f) => f.type === "auth" || f.type === "resume" || f.type === "register")).toBe(true),
  );
  const isResume = ws.sent.some((f) => f.type === "resume");
  await act(async () => {
    ws.emit({
      type: isResume ? "resume_ok" : "auth_ok",
      server_name: name,
      token: `tok-${Date.now()}`,
      queued: 0,
      device_sync_enabled: true,
      blob_bypass_enabled: true,
      blob_max_bytes: 50 * 1024 * 1024,
      devices: [
        { device_id: "peer_dev_r6_0001", device_name: "SecondDevice", online: true, last_seen: Date.now() },
      ],
    });
  });
}

async function connectRelayOnline(
  getStore: () => ReturnType<typeof useStore>,
  url = "wss://relay-r6.example.test",
  name = "RelayR6",
) {
  act(() => {
    getStore().connectRelay(url);
  });
  const ws = FakeSocket.last();
  await authenticateRelay(ws, name);
  await waitFor(() => expect(getStore().relayStatus).toBe("online"));
  return ws;
}

async function mountStore(
  extraUi?: React.ReactNode,
  providerProps?: {
    roomFetch?: typeof fetch;
    roomSocketFactory?: (wsUrl: string) => WebSocketLike;
    allowInsecureRoomUrls?: boolean;
  },
) {
  let latest!: ReturnType<typeof useStore>;
  function Probe() {
    latest = useStore();
    return null;
  }
  const rendered = render(
    <StoreProvider
      allowInsecureRoomUrls={providerProps?.allowInsecureRoomUrls ?? true}
      roomFetch={providerProps?.roomFetch}
      roomSocketFactory={providerProps?.roomSocketFactory}
    >
      <Probe />
      {extraUi}
    </StoreProvider>,
  );
  await waitFor(() => expect(latest.ready).toBe(true));
  return { getStore: () => latest, ...rendered };
}

function makeRoomHarness(bobFpr: string, opts?: { onBlobUpload?: (url: string) => void; blobFail?: boolean }) {
  const roomSocketsByHost = new Map<string, FakeSocket[]>();
  const roomSocketFactory = (wsUrl: string) => {
    const s = new FakeSocket(wsUrl);
    const host = new URL(wsUrl).host;
    const list = roomSocketsByHost.get(host) ?? [];
    list.push(s);
    roomSocketsByHost.set(host, list);
    queueMicrotask(() => {
      s.onopen?.();
      s.emit({ type: "hello", nonce: `n-${host}`, mode: "dm", room_name: host });
    });
    return s;
  };
  const roomFetch: typeof fetch = async (input, init) => {
    const u = new URL(typeof input === "string" ? input : input.toString());
    if (u.pathname === "/health") {
      return new Response(
        JSON.stringify({
          ok: true,
          kind: "pigeon-room",
          mode: "dm",
          room_name: u.host,
          requires_secret: false,
          transport: ["ws"],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (u.pathname === "/api/challenge") {
      return new Response(JSON.stringify({ nonce: `ch-${u.host}` }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (u.pathname === "/api/join") {
      return new Response(
        JSON.stringify({
          ok: true,
          status: "approved",
          token: `tok-${u.host}`,
          mode: "dm",
          room_name: u.host,
          members: [{ fpr: bobFpr, name: "Bob", pubkey: "", role: "owner" }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (u.pathname.includes("/blob") || (init?.method ?? "GET").toUpperCase() === "PUT") {
      opts?.onBlobUpload?.(u.toString());
      if (opts?.blobFail) return new Response("fail", { status: 500 });
      const rawBody =
        init?.body instanceof ArrayBuffer
          ? new Uint8Array(init.body)
          : init?.body instanceof Uint8Array
            ? init.body
            : new Uint8Array(0);
      const sha256 = sha256BytesHex(rawBody);
      return new Response(
        JSON.stringify({
          ok: true,
          blob_id: "0123456789abcdef0123456789abcdef",
          sha256,
          size: rawBody.byteLength,
          expires_at: Date.now() + 86_400_000,
        }),
        {
          status: 200,
          headers: { "Content-Type": "application/json" },
        },
      );
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };
  const bringRoomOnline = async (
    host: string,
    myFpr: string,
    alicePub: string,
    bobPub: string,
  ): Promise<FakeSocket> => {
    await waitFor(() => expect((roomSocketsByHost.get(host) ?? []).length).toBeGreaterThan(0));
    const socks = roomSocketsByHost.get(host)!;
    const ws = socks[socks.length - 1];
    await waitFor(() =>
      expect(ws.sent.some((f) => f.type === "auth" || f.type === "resume" || f.type === "join")).toBe(true),
    );
    const isJoin = ws.sent.some((f) => f.type === "join");
    await act(async () => {
      ws.emit({
        type: isJoin ? "join_ok" : "auth_ok",
        token: `tok-${host}`,
        room: {
          mode: "dm",
          name: host,
          members: [
            { fingerprint: myFpr, public_key: alicePub, role: "member", online: true },
            { fingerprint: bobFpr, public_key: bobPub, role: "owner", online: true },
          ],
        },
        online: [myFpr, bobFpr],
      });
    });
    return ws;
  };
  return { roomSocketsByHost, roomSocketFactory, roomFetch, bringRoomOnline };
}

beforeEach(() => {
  mock = createMockTauriDb();
  invokeInterceptor = null;
  FakeSocket.instances = [];
  localStorage.clear();
  sessionStorage.clear();
  vi.stubGlobal("WebSocket", FakeSocket);
});

afterEach(async () => {
  invokeInterceptor = null;
  cleanup();
  await pgp.lockIdentityAsync().catch(() => {});
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("Round-6 Concurrency & Persistence Regressions (R5-1..R5-9 & Section 5)", () => {
  it("R5-1: zero single-remaining-room or zero-room guessing on legacy rows, online_only refuses unconverted local+null and failed+null, and reply fails closed on missing/recalled target", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const bobFpr = normalizeFpr(bobId.fingerprint);
    const { roomSocketsByHost, roomSocketFactory, roomFetch, bringRoomOnline } = makeRoomHarness(bobFpr);
    const { getStore } = await mountStore(undefined, { roomFetch, roomSocketFactory });
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    const alicePub = getStore().identity!.publicKey;

    // Join E1 & E2, then remove E1 (keeping history) so ONLY E2 remains online!
    await act(async () => {
      await getStore().joinRoomEndpoint({ url: "https://r51-e1.example.test", secret: "", alias: "E1", expectedPeerFpr: bobFpr });
      await getStore().joinRoomEndpoint({ url: "https://r51-e2.example.test", secret: "", alias: "E2", expectedPeerFpr: bobFpr });
    });
    const ep1 = getStore().roomEndpoints.find((e) => e.url.includes("r51-e1.example.test"))!;
    const ep2 = getStore().roomEndpoints.find((e) => e.url.includes("r51-e2.example.test"))!;
    await bringRoomOnline("r51-e1.example.test", myFpr, alicePub, bobId.publicKey);
    await bringRoomOnline("r51-e2.example.test", myFpr, alicePub, bobId.publicKey);
    await act(async () => {
      await getStore().removeRoomEndpoint(ep1.id);
    });
    expect(getStore().roomEndpoints.filter((e) => e.contactId === bob.id).map((e) => e.id)).toEqual([ep2.id]);

    // Seed legacy E1 room rows (endpointId=null), inbound room row (endpointId=null), and unconverted local+null / failed+null rows
    const baseTs = Date.now() - 50_000;
    mock.db.messages.push(
      {
        id: 5101,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: "遗留无端点房间已发消息",
        msgId: "leg-room-sent-5101",
        blocks: ["B5101"],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        channel: "room",
        endpointId: null,
        createdAt: baseTs + 1,
      },
      {
        id: 5102,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: "遗留无端点房间失败消息",
        msgId: "leg-room-fail-5102",
        blocks: ["B5102"],
        signatureOk: true,
        status: "failed",
        senderFpr: myFpr,
        channel: "room",
        endpointId: null,
        createdAt: baseTs + 2,
      },
      {
        id: 5103,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: "遗留无端点房间入站消息",
        msgId: "leg-room-in-5103",
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "room",
        endpointId: null,
        createdAt: baseTs + 3,
      },
      {
        id: 5104,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: "未转换local空通道",
        msgId: "unconverted-local-null-5104",
        blocks: ["B5104"],
        signatureOk: true,
        status: "local",
        senderFpr: myFpr,
        channel: null,
        endpointId: null,
        createdAt: baseTs + 4,
      },
      {
        id: 5105,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: "未转换failed空通道",
        msgId: "unconverted-failed-null-5105",
        blocks: ["B5105"],
        signatureOk: true,
        status: "failed",
        senderFpr: myFpr,
        channel: null,
        endpointId: null,
        createdAt: baseTs + 5,
      },
      {
        id: 5106,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: "正常中继原文",
        msgId: "relay-orig-5106",
        blocks: ["B5106"],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        channel: "relay",
        endpointId: null,
        createdAt: baseTs + 6,
      },
    );
    mock.db.nextMsgId = 5200;
    roomSocketsByHost.clear();
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const wsE2 = await bringRoomOnline("r51-e2.example.test", myFpr, alicePub, bobId.publicKey);
    await waitFor(() => expect(getStore().roomRuntimes[ep2.id]?.status).toBe("online"));
    const wsRelay = await connectRelayOnline(getStore);
    wsE2.sent = [];
    wsRelay.sent = [];

    // 1) Even though ONLY E2 remains online, legacy room rows with endpointId=null MUST fail closed (0 frames on E2 & relay, 0 mirrors)!
    await expect(
      getStore().sendMessage(
        bob,
        encodeMessageAction({ type: "edit", targetMsgId: "leg-room-sent-5101", targetSender: myFpr, text: "篡改" }),
      ),
    ).rejects.toThrow(/未记录原端点|拒绝猜测/);
    await expect(
      getStore().sendMessage(
        bob,
        encodeMessageAction({ type: "recall", targetMsgId: "leg-room-sent-5101", targetSender: myFpr }),
      ),
    ).rejects.toThrow(/未记录原端点|拒绝猜测/);
    const failRoomRow = getStore().messages[String(bob.id)].find((m) => m.id === 5102)!;
    const repRoomRes = await getStore().replaceUndeliveredMessage(failRoomRow, "改道E2", undefined, {
      deliveryIntent: "online_only",
    });
    expect(repRoomRes.outcome).toBe("rejected");
    await expect(getStore().retryMessage(failRoomRow)).rejects.toThrow(/未记录原端点|拒绝猜测/);

    // Auto read receipts MUST NOT guess E2 for leg-room-in-5103!
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
    act(() => getStore().setView({ type: "chat", contactId: bob.id }));
    await act(async () => {
      await new Promise((r) => setTimeout(r, 750));
    });
    expect(wsE2.sent.filter((f) => f.type === "send")).toHaveLength(0);
    expect(wsRelay.sent.filter((f) => f.type === "send" || f.type === "sync_send")).toHaveLength(0);

    // 2) Remove ALL rooms (0 rooms bound) -> unconverted local+null AND failed+null MUST STILL refuse online_only / retry (no relay guess!)
    act(() => getStore().setView(null));
    await act(async () => {
      await getStore().removeRoomEndpoint(ep2.id);
    });
    expect(getStore().roomEndpoints.filter((e) => e.contactId === bob.id)).toHaveLength(0);
    const localNullRow = getStore().messages[String(bob.id)].find((m) => m.id === 5104)!;
    const failedNullRow = getStore().messages[String(bob.id)].find((m) => m.id === 5105)!;
    const repLocalNullOnline = await getStore().replaceUndeliveredMessage(localNullRow, "强行联网1", undefined, {
      deliveryIntent: "online_only",
    });
    expect(repLocalNullOnline.outcome).toBe("rejected");
    const repFailedNullOnline = await getStore().replaceUndeliveredMessage(failedNullRow, "强行联网2", undefined, {
      deliveryIntent: "online_only",
    });
    expect(repFailedNullOnline.outcome).toBe("rejected");
    await expect(getStore().retryMessage(failedNullRow)).rejects.toThrow(/未记录所属通道/);
    expect(wsRelay.sent.filter((f) => f.type === "send" || f.type === "sync_send")).toHaveLength(0);

    // 3) New reply with missing target fails closed (never falls back to default relay!)
    await expect(
      getStore().sendMessage(
        bob,
        encodeMessageAction({ type: "reply", targetMsgId: "non-existent-target", targetSender: myFpr, text: "空引用" }),
      ),
    ).rejects.toThrow(/不存在|已被移除/);
    expect(wsRelay.sent.filter((f) => f.type === "send")).toHaveLength(0);

    // 4) New reply whose valid target is recalled mid-encryption -> 0 DB writes & 0 network frames!
    let msgAddCalls = 0;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_add" && (args?.message as Message | undefined)?.direction === "out") msgAddCalls += 1;
      return next();
    };
    const origEnc = pgp.encryptFor;
    const spy = vi.spyOn(pgp, "encryptFor").mockImplementationOnce(async (encoded, pub) => {
      // Inject confirmed recall on relay-orig-5106 mid-encryption
      const recallRow: Message = {
        id: mock.db.nextMsgId++,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: encodeMessageAction({ type: "recall", targetMsgId: "relay-orig-5106", targetSender: myFpr }),
        msgId: "rec-5106-mid",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        channel: "relay",
        endpointId: null,
        createdAt: Date.now() + 10,
      };
      mock.db.messages.push(recallRow);
      // Deliver confirmed recall into store state by injecting a real incoming message? Even cleaner: reload or simulate recall via relay
      // Actually Bob can't recall Alice's message; let Alice's own sync or direct state: sendMessage on another valid row, OR recall target from Bob!
      return origEnc(encoded, pub);
    });
    spy.mockRestore();
    invokeInterceptor = null;

    // Clean real test for mid-encryption reply target recall: Bob sends inbound relay message, Alice replies to Bob -> mid-encrypt Bob's signed recall arrives!
    const bobOrigMsgId = "bob-reply-target-5199";
    mock.db.messages.push({
      id: 5199,
      contactId: bob.id,
      groupId: null,
      direction: "in",
      body: "Bob原文待引用",
      msgId: bobOrigMsgId,
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: bobFpr,
      channel: "relay",
      endpointId: null,
      createdAt: Date.now(),
    });
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const wsR2 = await connectRelayOnline(getStore);
    wsR2.sent = [];

    // Pre-build Bob's signed recall frame for bobOrigMsgId
    const { splitMessageForNetwork, DEFAULT_RELAY_BLOCK_LIMITS } = await import("../lib/envelope");
    await pgp.unlockIdentity(bobId.privateKey, "");
    const recMsgId = "bob-recall-5199";
    const recEnc = pgp.encodePgpContext({
      text: encodeMessageAction({ type: "recall", targetMsgId: bobOrigMsgId, targetSender: bobFpr }),
      from: bobFpr,
      roomId: `relay-dm:${[bobFpr, myFpr].sort().join(":")}`,
      msgId: recMsgId,
      recipients: [myFpr],
      ts: Date.now(),
    });
    const recBin = await pgp.encryptFor(recEnc, alicePub);
    const recBlocks = splitMessageForNetwork(recBin, DEFAULT_RELAY_BLOCK_LIMITS, {
      preferredChunkSize: 800,
      msgId: recMsgId,
    }).map((b) => b.text);
    await pgp.unlockIdentity(getStore().identity!.privateKey, PASS);

    msgAddCalls = 0;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_add" && (args?.message as Message | undefined)?.direction === "out") msgAddCalls += 1;
      return next();
    };
    const replyEncSpy = vi.spyOn(pgp, "encryptFor").mockImplementationOnce(async (encoded, pub) => {
      wsR2.emit({
        type: "message",
        queue_id: 77001,
        from: bobFpr,
        group_id: null,
        msg_id: recMsgId,
        blocks: recBlocks,
        created_at: Date.now(),
      });
      await waitFor(() =>
        expect(getStore().messages[String(bob.id)].find((m) => m.msgId === bobOrigMsgId)?.actions?.recalled).toBe(true),
      );
      return origEnc(encoded, pub);
    });
    await expect(
      getStore().sendMessage(
        bob,
        encodeMessageAction({ type: "reply", targetMsgId: bobOrigMsgId, targetSender: bobFpr, text: "引用已撤回原文" }),
      ),
    ).rejects.toThrow(/已撤回/);
    replyEncSpy.mockRestore();
    invokeInterceptor = null;
    expect(msgAddCalls).toBe(0);
    expect(wsR2.sent.filter((f) => f.type === "send")).toHaveLength(0);
  }, 25000);

  it("R5-2: attachment retry pins initial room version across prefetch mutation, aborts on prefetch recall, enforces conditional old-row delete, rejects group offline/null, and proves large-file blob upload positive/negative controls", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const bobFpr = normalizeFpr(bobId.fingerprint);
    let blobUploads = 0;
    const origGlobalFetch = globalThis.fetch;
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.includes("/api/blob") || url.includes("/blob")) {
        blobUploads += 1;
        return new Response(
          JSON.stringify({ ok: true, id: `blob-id-${blobUploads}`, expires_at: Date.now() + 86_400_000 }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return origGlobalFetch(input, init);
    });

    const { roomSocketsByHost, roomSocketFactory, roomFetch, bringRoomOnline } = makeRoomHarness(bobFpr, {
      onBlobUpload: () => {
        blobUploads += 1;
      },
    });
    const { getStore } = await mountStore(undefined, { roomFetch, roomSocketFactory });
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    const alicePub = getStore().identity!.publicKey;

    await act(async () => {
      await getStore().joinRoomEndpoint({ url: "https://r52-e1.example.test", secret: "", alias: "R52E1", expectedPeerFpr: bobFpr });
    });
    const ep1 = getStore().roomEndpoints.find((e) => e.url.includes("r52-e1.example.test"))!;
    const wsE1 = await bringRoomOnline("r52-e1.example.test", myFpr, alicePub, bobId.publicKey);
    await waitFor(() => expect(getStore().roomRuntimes[ep1.id]?.status).toBe("online"));

    // Send a real small file on E1 -> mark as failed in DB & state
    const sendPromise = getStore().sendFile(
      { contact: bob, preferredEndpointId: ep1.id },
      { name: "doc.bin", type: "application/octet-stream", data: new Uint8Array(512).fill(7) },
    );
    // Reject manifest ACK so message ends up failed with verified local slot!
    await waitFor(() => expect(wsE1.sent.some((f) => f.type === "send")).toBe(true));
    const sentFrame = wsE1.sent.find((f) => f.type === "send")!;
    act(() => {
      wsE1.emit({ type: "error", msg_id: sentFrame.msg_id, code: "delivery_failed", message: "fail" });
    });
    await sendPromise.catch(() => {});
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)].some((m) => m.status === "failed" && m.endpointId === ep1.id)).toBe(true),
    );
    const attRow = getStore().messages[String(bob.id)].find((m) => m.status === "failed" && m.endpointId === ep1.id)!;
    const attSid = JSON.parse(attRow.body.slice(attRow.body.indexOf("{"))).storageId as string;
    expect(mock.db.attVerified.has(attSid)).toBe(true);

    // Subcase A: Same-ID E1 changes secret (config version v -> v') and comes back online DURING attachmentInfo prefetch!
    wsE1.sent = [];
    let mutatedDuringPrefetch = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "attachment_info" && !mutatedDuringPrefetch) {
        mutatedDuringPrefetch = true;
        await getStore().updateRoomEndpoint(ep1.id, { url: ep1.url, secret: "rotated-secret-v2" });
        await bringRoomOnline("r52-e1.example.test", myFpr, alicePub, bobId.publicKey);
        await waitFor(() => expect(getStore().roomRuntimes[ep1.id]?.status).toBe("online"));
      }
      return next();
    };
    await expect(getStore().retryMessage(attRow)).rejects.toThrow(/配置已变更|版本/);
    invokeInterceptor = null;
    expect(mutatedDuringPrefetch).toBe(true);
    const allE1SendsAfterMut = (roomSocketsByHost.get("r52-e1.example.test") ?? []).flatMap((s) =>
      s.sent.filter((f) => f.type === "send"),
    );
    expect(allE1SendsAfterMut.filter((f) => f.msg_id !== sentFrame.msg_id)).toHaveLength(0);
    expect(mock.db.messages.some((m) => m.id === attRow.id)).toBe(true);
    expect(mock.db.attVerified.has(attSid)).toBe(true);

    // Subcase B: Real in-memory `partial` attachment retry succeeds sending new copy, but `message_delete_conditional` returns deleted:false ->
    //            WAL rolled back, old row & verified old slot intact!
    await act(async () => {
      mock.db.messages.find((m) => m.id === attRow.id)!.status = "partial";
      getStore().lock();
    });
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const wsE1Partial = await bringRoomOnline("r52-e1.example.test", myFpr, alicePub, bobId.publicKey);
    await waitFor(() => expect(getStore().roomRuntimes[ep1.id]?.status).toBe("online"));
    wsE1Partial.sent = [];
    const partialRow = getStore().messages[String(bob.id)].find((m) => m.id === attRow.id)!;
    expect(partialRow.status).toBe("partial");
    let condDeleteCalls = 0;
    let attDeleteCalls = 0;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_delete_conditional") {
        condDeleteCalls += 1;
        return { deleted: false, reason: "status_mismatch" };
      }
      if (cmd === "attachment_delete") attDeleteCalls += 1;
      return next();
    };
    const retryPartialP = getStore().retryMessage(partialRow);
    // ACK all frames sent by retryPartialP on wsE1Partial
    const acked = new Set<string>();
    const ackTimer = setInterval(() => {
      for (const f of wsE1Partial.sent) {
        if (f.type === "send" && typeof f.msg_id === "string" && !acked.has(f.msg_id)) {
          acked.add(f.msg_id);
          wsE1Partial.emit({ type: "sent_ack", msg_id: f.msg_id, delivered: 1, queued: 0 });
        }
      }
    }, 10);
    try {
      await retryPartialP;
    } finally {
      clearInterval(ackTimer);
      invokeInterceptor = null;
    }
    expect(condDeleteCalls).toBe(1);
    expect(attDeleteCalls).toBe(0);
    expect(mock.db.messages.some((m) => m.id === attRow.id)).toBe(true);
    expect(mock.db.attVerified.has(attSid)).toBe(true);

    // Subcase B2: Confirmed recall arrives DURING attachment_info prefetch -> aborts with 0 frames, 0 uploads, old row & slot intact!
    wsE1Partial.sent = [];
    const recallAttRow: Message = {
      id: mock.db.nextMsgId++,
      contactId: bob.id,
      groupId: null,
      direction: "out",
      body: encodeMessageAction({ type: "recall", targetMsgId: partialRow.msgId, targetSender: myFpr }),
      msgId: "rec-att-prefetch-52",
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: myFpr,
      channel: "room",
      endpointId: ep1.id,
      createdAt: Date.now() + 50,
    };
    let recalledInPrefetch = false;
    let prefetchRecallMsgId = "";
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "attachment_info" && !recalledInPrefetch) {
        recalledInPrefetch = true;
        // Inject confirmed recall into DB + state via real store sendMessage on ep1:
        await act(async () => {
          const recP = getStore().sendMessage(bob, recallAttRow.body, ep1.id);
          await waitFor(() => expect(wsE1Partial.sent.some((f) => f.type === "send")).toBe(true));
          const rf = wsE1Partial.sent.find((f) => f.type === "send")!;
          prefetchRecallMsgId = String(rf.msg_id);
          wsE1Partial.emit({ type: "sent_ack", msg_id: rf.msg_id, delivered: 1, queued: 0 });
          await recP;
        });
        await waitFor(() =>
          expect(getStore().messages[String(bob.id)].find((m) => m.id === partialRow.id)?.actions?.recalled).toBe(true),
        );
      }
      return next();
    };
    const uploadsBeforePrefetchRecall = blobUploads;
    await expect(getStore().retryMessage(partialRow)).rejects.toThrow(/已撤回/);
    invokeInterceptor = null;
    expect(recalledInPrefetch).toBe(true);
    expect(blobUploads).toBe(uploadsBeforePrefetchRecall);
    // Only the recall frame itself was sent, 0 attachment retry manifest/chunk frames!
    expect(wsE1Partial.sent.filter((f) => f.type === "send")).toHaveLength(1);
    expect(mock.db.messages.some((m) => m.id === partialRow.id)).toBe(true);
    expect(mock.db.attVerified.has(attSid)).toBe(true);
    // Remove recall row by msgId so Subcase D negative control can retry the unrecalled E1 row offline!
    mock.db.messages = mock.db.messages.filter((m) => m.msgId !== prefetchRecallMsgId);

    // Subcase C: Group offline/null attachment refuses online retry!
    const grp = {
      id: "g_r52_att",
      name: "群附件测试",
      creator: myFpr,
      members: [myFpr, bobFpr],
      membershipUnverified: false,
      createdAt: 1000,
    };
    mock.db.groups.push(grp);
    const grpAttBody = encodeAttachmentMessage({
      fileId: "a1b2c3d4e5f600001111222233334444",
      storageId: attSid,
      name: "grp.bin",
      mime: "application/octet-stream",
      size: 512,
      sha256: "a".repeat(64),
      totalChunks: 1,
    });
    mock.db.messages.push(
      {
        id: 5251,
        contactId: null,
        groupId: grp.id,
        direction: "out",
        body: grpAttBody,
        msgId: "grp-att-null-5251",
        blocks: [],
        signatureOk: true,
        status: "failed",
        senderFpr: myFpr,
        channel: null,
        endpointId: null,
        createdAt: Date.now(),
      },
      {
        id: 5252,
        contactId: null,
        groupId: grp.id,
        direction: "out",
        body: grpAttBody,
        msgId: "grp-att-off-5252",
        blocks: [],
        signatureOk: true,
        status: "failed",
        senderFpr: myFpr,
        channel: "offline",
        endpointId: null,
        createdAt: Date.now() + 1,
      },
    );
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const wsRelay52 = await connectRelayOnline(getStore);
    wsRelay52.sent = [];
    const grpNullRow = getStore().messages[grp.id].find((m) => m.id === 5251)!;
    const grpOffRow = getStore().messages[grp.id].find((m) => m.id === 5252)!;
    await expect(getStore().retryMessage(grpNullRow)).rejects.toThrow(/未记录所属通道/);
    await expect(getStore().retryMessage(grpOffRow)).rejects.toThrow(/离线群附件/);
    expect(wsRelay52.sent.filter((f) => f.type === "send")).toHaveLength(0);

    // Subcase D: Large file (> 256KiB bypass threshold) positive control uploads blob on relay, while offline E1 room does 0 blob uploads!
    blobUploads = 0;
    const largeBytes = new Uint8Array(FILE_CHUNK_SIZE * 2 + 4096);
    largeBytes.fill(42);
    const largeRelayP = getStore().sendFile(
      { contact: bob, requiredChannel: "relay" },
      { name: "large.bin", type: "application/octet-stream", data: largeBytes },
    );
    const ackedLarge = new Set<string>();
    const largeTimer = setInterval(() => {
      for (const f of wsRelay52.sent) {
        if (f.type === "send" && typeof f.msg_id === "string" && !ackedLarge.has(f.msg_id)) {
          ackedLarge.add(f.msg_id);
          wsRelay52.emit({ type: "sent_ack", msg_id: f.msg_id, to: bobFpr, queued: false });
        }
      }
    }, 10);
    try {
      await largeRelayP;
    } finally {
      clearInterval(largeTimer);
    }
    // Positive control proved REAL encrypted blob bypass upload succeeded (blobUploads === 1)!
    expect(blobUploads).toBe(1);
    expect(wsRelay52.sent.filter((f) => f.type === "send").length).toBeGreaterThan(0);

    // Negative control: E1 offline -> retrying E1 attachment emits 0 blob uploads & 0 relay frames!
    const beforeNegUploads = blobUploads;
    wsRelay52.sent = [];
    const e1RowOffline = getStore().messages[String(bob.id)].find((m) => m.id === attRow.id)!;
    await expect(getStore().retryMessage(e1RowOffline)).rejects.toThrow(/独立房间.*未连接/);
    expect(blobUploads).toBe(beforeNegUploads);
    expect(wsRelay52.sent.filter((f) => f.type === "send")).toHaveLength(0);

    fetchSpy.mockRestore();
  }, 30000);

  it("R5-3 & R5-4: fast-retry sending reservation failure NEVER queues orphaned sending; post-await relay switch / room version change / post-commit recall aborts with 0 network frames", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const bobFpr = normalizeFpr(bobId.fingerprint);
    const { roomSocketFactory, roomFetch, bringRoomOnline } = makeRoomHarness(bobFpr);
    const { getStore } = await mountStore(undefined, { roomFetch, roomSocketFactory });
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    const alicePub = getStore().identity!.publicKey;
    const wsR1 = await connectRelayOnline(getStore, "wss://r53-r1.example.test", "R1");

    // Send a relay message and fail it via server error so it sits in outgoingTargetMapRef (fast-retry eligible!)
    wsR1.sent = [];
    const send1P = getStore().sendMessage(bob, "快重试测试消息");
    await waitFor(() => expect(wsR1.sent.some((f) => f.type === "send")).toBe(true));
    const firstFrame = wsR1.sent.find((f) => f.type === "send")!;
    act(() => {
      wsR1.emit({ type: "error", op: "send", msg_id: firstFrame.msg_id, code: "delivery_failed", message: "temp" });
    });
    await send1P;
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)].find((m) => m.msgId === firstFrame.msg_id)?.status).toBe("failed"),
    );
    const failedDmRelay = getStore().messages[String(bob.id)].find((m) => m.msgId === firstFrame.msg_id)!;

    // R5-3: Inject 1-time DB failure on sending reservation -> after backoff (> 200ms), DB & UI MUST NOT become orphaned "sending"!
    wsR1.sent = [];
    let failSendingOnce = true;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === failedDmRelay.id && args?.status === "sending" && failSendingOnce) {
        failSendingOnce = false;
        throw new Error("模拟 sending 预留写失败");
      }
      return next();
    };
    await expect(getStore().retryMessage(failedDmRelay)).rejects.toThrow(/无法更新本地消息发送状态/);
    invokeInterceptor = null;
    // Wait well past 80ms deferred backoff window to prove NO background task flips it to orphaned "sending"
    await act(async () => {
      await new Promise((r) => setTimeout(r, 220));
    });
    expect(mock.db.messages.find((m) => m.id === failedDmRelay.id)?.status).toBe("failed");
    expect(getStore().messages[String(bob.id)].find((m) => m.id === failedDmRelay.id)?.status).toBe("failed");
    expect(wsR1.sent.filter((f) => f.type === "send")).toHaveLength(0);

    // R5-4 (Fast retry): Pause message_set_status("sending") -> switch relay from R1 to R2 online -> release -> 0 frames on R1 & R2, status reverted to "failed"!
    let releaseSendingWrite!: () => void;
    let enteredSendingWriteResolve!: () => void;
    const enteredSendingWrite = new Promise<void>((r) => { enteredSendingWriteResolve = r; });
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === failedDmRelay.id && args?.status === "sending") {
        const res = await next();
        enteredSendingWriteResolve();
        await new Promise<void>((r) => { releaseSendingWrite = r; });
        return res;
      }
      return next();
    };
    const fastRetryP = getStore().retryMessage(failedDmRelay).catch((e) => e as Error);
    await enteredSendingWrite;
    invokeInterceptor = null;
    const wsR2 = await connectRelayOnline(getStore, "wss://r53-r2.example.test", "R2");
    wsR1.sent = [];
    wsR2.sent = [];
    releaseSendingWrite();
    const fastErr = await fastRetryP;
    expect(fastErr).toBeInstanceOf(Error);
    expect(wsR1.sent.filter((f) => f.type === "send")).toHaveLength(0);
    expect(wsR2.sent.filter((f) => f.type === "send")).toHaveLength(0);
    expect(mock.db.messages.find((m) => m.id === failedDmRelay.id)?.status).toBe("failed");
    expect(getStore().messages[String(bob.id)].find((m) => m.id === failedDmRelay.id)?.status).toBe("failed");

    // R5-4 (Slow / new control post-commit barrier): Pause right as message_add returns (DB committed!) ->
    //        inject confirmed recall on target -> release -> 0 network frames & committed control settled to "failed"!
    const origMsg = {
      id: mock.db.nextMsgId++,
      contactId: bob.id,
      groupId: null,
      direction: "in" as const,
      body: "Bob可反应消息",
      msgId: "bob-react-target-54",
      blocks: [] as string[],
      signatureOk: true,
      status: "local" as const,
      senderFpr: bobFpr,
      channel: "relay" as const,
      endpointId: null,
      createdAt: Date.now(),
    };
    mock.db.messages.push(origMsg);
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const wsPost = await connectRelayOnline(getStore, "wss://r54-post.example.test", "R54Post");
    wsPost.sent = [];

    // Pre-build Bob's signed recall for bob-react-target-54
    const { splitMessageForNetwork, DEFAULT_RELAY_BLOCK_LIMITS } = await import("../lib/envelope");
    await pgp.unlockIdentity(bobId.privateKey, "");
    const recId54 = "bob-recall-54";
    const recEnc54 = pgp.encodePgpContext({
      text: encodeMessageAction({ type: "recall", targetMsgId: origMsg.msgId, targetSender: bobFpr }),
      from: bobFpr,
      roomId: `relay-dm:${[bobFpr, myFpr].sort().join(":")}`,
      msgId: recId54,
      recipients: [myFpr],
      ts: Date.now(),
    });
    const recBin54 = await pgp.encryptFor(recEnc54, alicePub);
    const recBlocks54 = splitMessageForNetwork(recBin54, DEFAULT_RELAY_BLOCK_LIMITS, {
      preferredChunkSize: 800,
      msgId: recId54,
    }).map((b) => b.text);
    await pgp.unlockIdentity(getStore().identity!.privateKey, PASS);

    let releaseAddReturn!: () => void;
    let enteredAddReturnResolve!: () => void;
    const enteredAddReturn = new Promise<void>((r) => { enteredAddReturnResolve = r; });
    invokeInterceptor = async (cmd, args, next) => {
      const res = await next();
      if (cmd === "message_add" && (args?.message as Message | undefined)?.direction === "out") {
        enteredAddReturnResolve();
        await new Promise<void>((r) => { releaseAddReturn = r; });
      }
      return res;
    };
    const reactP = getStore().sendMessage(
      bob,
      encodeMessageAction({ type: "reaction", targetMsgId: origMsg.msgId, targetSender: bobFpr, emoji: "👍", active: true }),
    );
    await enteredAddReturn;
    invokeInterceptor = null;
    // Target is recalled AFTER message_add committed in DB but BEFORE message_add returns to JS!
    wsPost.emit({
      type: "message",
      queue_id: 77054,
      from: bobFpr,
      group_id: null,
      msg_id: recId54,
      blocks: recBlocks54,
      created_at: Date.now(),
    });
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)].find((m) => m.msgId === origMsg.msgId)?.actions?.recalled).toBe(true),
    );
    releaseAddReturn();
    await reactP;
    expect(wsPost.sent.filter((f) => f.type === "send")).toHaveLength(0);

    // Also test DM room fast-retry R5-3 & R5-4 (room version update during sending write)
    await act(async () => {
      await getStore().joinRoomEndpoint({ url: "https://r54-room.example.test", secret: "", alias: "R54Room", expectedPeerFpr: bobFpr });
    });
    const epRoom = getStore().roomEndpoints.find((e) => e.url.includes("r54-room.example.test"))!;
    const wsRoom = await bringRoomOnline("r54-room.example.test", myFpr, alicePub, bobId.publicKey);
    await waitFor(() => expect(getStore().roomRuntimes[epRoom.id]?.status).toBe("online"));
    wsRoom.sent = [];
    const sendRoomP = getStore().sendMessage(bob, "房间快重试测试", epRoom.id);
    await waitFor(() => expect(wsRoom.sent.some((f) => f.type === "send")).toBe(true));
    const roomFrame = wsRoom.sent.find((f) => f.type === "send")!;
    act(() => {
      wsRoom.emit({ type: "error", msg_id: roomFrame.msg_id, code: "delivery_failed", message: "temp" });
    });
    await sendRoomP;
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)].find((m) => m.msgId === roomFrame.msg_id)?.status).toBe("failed"),
    );
    const failedRoomMsg = getStore().messages[String(bob.id)].find((m) => m.msgId === roomFrame.msg_id)!;

    // Pause room sending write -> mutate endpoint version -> release -> 0 frames sent & reverted to failed!
    let releaseRoomSendStatus!: () => void;
    let enteredRoomSendStatusResolve!: () => void;
    const enteredRoomSendStatus = new Promise<void>((r) => { enteredRoomSendStatusResolve = r; });
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === failedRoomMsg.id && args?.status === "sending") {
        const res = await next();
        enteredRoomSendStatusResolve();
        await new Promise<void>((r) => { releaseRoomSendStatus = r; });
        return res;
      }
      return next();
    };
    const roomFastP = getStore().retryMessage(failedRoomMsg).catch((e) => e as Error);
    await enteredRoomSendStatus;
    invokeInterceptor = null;
    await act(async () => {
      await getStore().updateRoomEndpoint(epRoom.id, { url: epRoom.url, secret: "room-v2-secret" });
    });
    const wsRoomV2 = await bringRoomOnline("r54-room.example.test", myFpr, alicePub, bobId.publicKey);
    wsRoom.sent = [];
    wsRoomV2.sent = [];
    releaseRoomSendStatus();
    const roomFastErr = await roomFastP;
    expect(roomFastErr).toBeInstanceOf(Error);
    expect(wsRoom.sent.filter((f) => f.type === "send")).toHaveLength(0);
    expect(wsRoomV2.sent.filter((f) => f.type === "send")).toHaveLength(0);
    expect(mock.db.messages.find((m) => m.id === failedRoomMsg.id)?.status).toBe("failed");

    // R5-3 DM Room matrix: send a fresh room message on wsRoomV2 and fail it so it is fast-retry eligible,
    // then inject sending reservation failure -> NEVER queues orphaned sending!
    wsRoomV2.sent = [];
    const sendRoomV2P = getStore().sendMessage(bob, "房间v2快重试消息", epRoom.id);
    await waitFor(() => expect(wsRoomV2.sent.some((f) => f.type === "send")).toBe(true));
    const roomV2Frame = wsRoomV2.sent.find((f) => f.type === "send")!;
    act(() => {
      wsRoomV2.emit({ type: "error", msg_id: roomV2Frame.msg_id, code: "delivery_failed", message: "temp" });
    });
    await sendRoomV2P;
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)].find((m) => m.msgId === roomV2Frame.msg_id)?.status).toBe("failed"),
    );
    const failedRoomMsgV2 = getStore().messages[String(bob.id)].find((m) => m.msgId === roomV2Frame.msg_id)!;
    wsRoomV2.sent = [];
    let failRoomSendingOnce = true;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === failedRoomMsgV2.id && args?.status === "sending" && failRoomSendingOnce) {
        failRoomSendingOnce = false;
        throw new Error("模拟房间 sending 预留失败");
      }
      return next();
    };
    await expect(getStore().retryMessage(failedRoomMsgV2)).rejects.toThrow(/无法更新本地消息发送状态/);
    invokeInterceptor = null;
    await act(async () => {
      await new Promise((r) => setTimeout(r, 220));
    });
    expect(mock.db.messages.find((m) => m.id === failedRoomMsgV2.id)?.status).toBe("failed");
    expect(wsRoomV2.sent.filter((f) => f.type === "send")).toHaveLength(0);

    // R5-3 & R5-4 Group Relay matrix: add a PQ bundle-v2 contact Carol so relay group send works cleanly;
    // sending reservation failure -> no orphaned sending;
    // AND group member removed DURING sending write -> 0 network frames & reverted to failed!
    const carolId = await pgp.generateIdentity({ name: "Carol", email: "carol@example.test", passphrase: "" });
    const carolFpr = normalizeFpr(carolId.fingerprint);
    const carolPqBundle = await buildSignedBundle(
      { pgpPublic: carolId.publicKey, pgpFpr: carolFpr, keyring: createKeyring() },
      (payload) => pgp.signDetachedWithPrivateKeyB64(payload, carolId.privateKey, ""),
    );
    await act(async () => {
      await getStore().addContactFromKey(JSON.stringify(carolPqBundle), "Carol");
    });
    const wsGrp = await connectRelayOnline(getStore, "wss://r54-grp.example.test", "GrpRelay");
    const grpId = "g_r53_r54_relay";
    await act(async () => {
      wsGrp.emit({
        type: "group_state",
        group_id: grpId,
        name: "R54测试群",
        creator: myFpr,
        members: [myFpr, carolFpr],
      });
    });
    await waitFor(() => expect(getStore().groups.some((g) => g.id === grpId)).toBe(true));
    const grpObj = getStore().groups.find((g) => g.id === grpId)!;
    wsGrp.sent = [];
    const sendGrpP = getStore().sendGroupMessage(grpObj, "群快重试原消息");
    await waitFor(() => expect(wsGrp.sent.some((f) => f.type === "send")).toBe(true));
    const grpSendFrame = wsGrp.sent.find((f) => f.type === "send")!;
    act(() => {
      wsGrp.emit({ type: "error", op: "send", msg_id: grpSendFrame.msg_id, code: "delivery_failed", message: "temp" });
    });
    await sendGrpP;
    await waitFor(() =>
      expect(getStore().messages[grpId]?.find((m) => m.msgId === grpSendFrame.msg_id)?.status).toBe("failed"),
    );
    const failedGrpRelay = getStore().messages[grpId].find((m) => m.msgId === grpSendFrame.msg_id)!;

    // Group Relay R5-3: sending reservation failure -> NEVER orphaned sending
    let failGrpSendingOnce = true;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === failedGrpRelay.id && args?.status === "sending" && failGrpSendingOnce) {
        failGrpSendingOnce = false;
        throw new Error("模拟群 sending 预留失败");
      }
      return next();
    };
    wsGrp.sent = [];
    await expect(getStore().retryMessage(failedGrpRelay)).rejects.toThrow(/无法更新本地消息发送状态/);
    invokeInterceptor = null;
    await act(async () => {
      await new Promise((r) => setTimeout(r, 220));
    });
    expect(mock.db.messages.find((m) => m.id === failedGrpRelay.id)?.status).toBe("failed");
    expect(wsGrp.sent.filter((f) => f.type === "send")).toHaveLength(0);

    // Group Relay R5-4: Bob removed from group DURING sending write -> post-await check aborts with 0 network frames!
    let releaseGrpSendWrite!: () => void;
    let enteredGrpSendWriteResolve!: () => void;
    const enteredGrpSendWrite = new Promise<void>((r) => { enteredGrpSendWriteResolve = r; });
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === failedGrpRelay.id && args?.status === "sending") {
        const res = await next();
        enteredGrpSendWriteResolve();
        await new Promise<void>((r) => { releaseGrpSendWrite = r; });
        return res;
      }
      return next();
    };
    const grpFastRetryP = getStore().retryMessage(failedGrpRelay).catch((e) => e as Error);
    await enteredGrpSendWrite;
    invokeInterceptor = null;
    await act(async () => {
      wsGrp.emit({
        type: "group_state",
        group_id: grpId,
        name: "R54测试群",
        creator: myFpr,
        members: [myFpr],
      });
    });
    await waitFor(() => expect(getStore().groups.find((g) => g.id === grpId)?.members).toEqual([myFpr]));
    wsGrp.sent = [];
    releaseGrpSendWrite();
    const grpFastErr = await grpFastRetryP;
    expect(grpFastErr).toBeInstanceOf(Error);
    expect(wsGrp.sent.filter((f) => f.type === "send")).toHaveLength(0);
    expect(mock.db.messages.find((m) => m.id === failedGrpRelay.id)?.status).toBe("failed");
  }, 30000);

  it("R5-5: serialized PENDING_SENT_COMMITS prevents reversed-order ACK overwrite, corrupted evidence blocks sending->failed downgrade, sent->read evidence preserved, and earlyDelivered promotes after queued persists", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const bobFpr = normalizeFpr(bobId.fingerprint);
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });
    const ws = await connectRelayOnline(getStore);

    // 1) Send two messages A and B -> both get sent_ack("sent") whose DB message_set_status fails ->
    //    Pause [A]'s encryption of pigeon_pending_sent_commits_v1 while [A, B] is queued ->
    //    Queue serializes writes so final persisted evidence contains BOTH A and B!
    ws.sent = [];
    await getStore().sendMessage(bob, "并发ACK消息A");
    await getStore().sendMessage(bob, "并发ACK消息B");
    await waitFor(() => expect(ws.sent.filter((f) => f.type === "send")).toHaveLength(2));
    const [fA, fB] = ws.sent.filter((f) => f.type === "send");
    const rowA = getStore().messages[String(bob.id)].find((m) => m.msgId === fA.msg_id)!;
    const rowB = getStore().messages[String(bob.id)].find((m) => m.msgId === fB.msg_id)!;

    let releaseFirstEnc!: () => void;
    let firstEncEnteredResolve!: () => void;
    const firstEncEntered = new Promise<void>((r) => { firstEncEnteredResolve = r; });
    const origLocalEnc = pqSession.encryptLocalStringWithSession;
    let pscEncCount = 0;
    const encSpy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (handle, plain, aad) => {
      if (aad === "pending-sent-commits") {
        pscEncCount += 1;
        if (pscEncCount === 1) {
          firstEncEnteredResolve();
          await new Promise<void>((r) => { releaseFirstEnc = r; });
        }
      }
      return origLocalEnc(handle, plain, aad);
    });
    let pscWrites = 0;
    let bothWrittenResolve!: () => void;
    const bothWritten = new Promise<void>((r) => { bothWrittenResolve = r; });
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && (args?.id === rowA.id || args?.id === rowB.id) && args?.status === "sent") {
        throw new Error("模拟并发 ACK 写 sent 失败");
      }
      const res = await next();
      if (cmd === "settings_set" && args?.key === "pigeon_pending_sent_commits_v1") {
        pscWrites += 1;
        if (pscWrites >= 2) bothWrittenResolve();
      }
      return res;
    };

    act(() => {
      ws.emit({ type: "sent_ack", msg_id: fA.msg_id, to: bobFpr, queued: false });
      ws.emit({ type: "sent_ack", msg_id: fB.msg_id, to: bobFpr, queued: false });
    });
    await firstEncEntered;
    // Even if we delay first encrypt before releasing, serial queue ensures second encrypt runs AFTER and writes BOTH A & B!
    releaseFirstEnc();
    await bothWritten;
    encSpy.mockRestore();
    invokeInterceptor = null;

    // Lock & unlock -> BOTH A and B MUST converge to "sent" (neither downgraded to "failed"!)
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(mock.db.messages.find((m) => m.id === rowA.id)?.status).toBe("sent");
    expect(mock.db.messages.find((m) => m.id === rowB.id)?.status).toBe("sent");

    // 1b) sent -> read pending commit evidence MUST be preserved & promoted on unlock (NOT discarded because row is "sent"!)
    const readEvPlain = JSON.stringify([
      {
        id: rowA.id,
        msgId: rowA.msgId,
        targetKey: String(bob.id),
        status: "read",
        ts: Date.now(),
      },
    ]);
    const encReadEv = await pqSession.encryptLocalStringWithSession(null, readEvPlain, "pending-sent-commits");
    mock.db.settings.set("pigeon_pending_sent_commits_v1", encReadEv);
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(mock.db.messages.find((m) => m.id === rowA.id)?.status).toBe("read");

    // 1c) Cross-session same numeric id in deferredMessageStatusRef: Session 1 paused deferred retry MUST NOT delete Session 2's entry for same id!
    const wsCross = await connectRelayOnline(getStore);
    wsCross.sent = [];
    await getStore().sendMessage(bob, "跨会话同号延迟重试消息");
    await waitFor(() => expect(wsCross.sent.filter((f) => f.type === "send")).toHaveLength(1));
    const fCross = wsCross.sent.find((f) => f.type === "send")!;
    const rowCross = getStore().messages[String(bob.id)].find((m) => m.msgId === fCross.msg_id)!;
    let firstDeferredFailDone = false;
    let pauseOldSessionRetryRelease!: () => void;
    let enteredOldSessionRetryResolve!: () => void;
    const enteredOldSessionRetry = new Promise<void>((r) => { enteredOldSessionRetryResolve = r; });
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === rowCross.id && args?.status === "sent") {
        if (!firstDeferredFailDone) {
          firstDeferredFailDone = true;
          throw new Error("首次写 sent 失败以触发 deferredMessageStatusRef");
        }
        // Pause Session 1's first deferred backoff attempt!
        enteredOldSessionRetryResolve();
        await new Promise<void>((r) => { pauseOldSessionRetryRelease = r; });
        throw new Error("旧会话过期返回");
      }
      return next();
    };
    act(() => {
      wsCross.emit({ type: "sent_ack", msg_id: fCross.msg_id, to: bobFpr, queued: false });
    });
    await enteredOldSessionRetry;
    invokeInterceptor = null;
    // Lock & unlock into Session 2 (rowCross.id is promoted to sent on unlock; now release Session 1's stale retry -> must NOT clobber anything!)
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    pauseOldSessionRetryRelease();
    await act(async () => {
      await new Promise((r) => setTimeout(r, 40));
    });
    expect(mock.db.messages.find((m) => m.id === rowCross.id)?.status).toBe("sent");

    // 2) Corrupted pigeon_pending_sent_commits_v1 protects sending row from silent downgrade & is NOT overwritten!
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    mock.db.messages.push({
      id: 5501,
      contactId: bob.id,
      groupId: null,
      direction: "out",
      body: "受保护的sending消息",
      msgId: "prot-sending-5501",
      blocks: ["B5501"],
      signatureOk: true,
      status: "sending",
      senderFpr: myFpr,
      channel: "relay",
      endpointId: null,
      createdAt: Date.now(),
    });
    mock.db.settings.set("pigeon_pending_sent_commits_v1", "pgloc2:corrupted-evidence");
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(mock.db.messages.find((m) => m.id === 5501)?.status).toBe("sending");
    expect(mock.db.settings.get("pigeon_pending_sent_commits_v1")).toBe("pgloc2:corrupted-evidence");

    // 3) Clean evidence, test earlyDelivered arriving WHILE queued ACK DB write is awaiting -> auto-promotes to "sent"!
    mock.db.settings.delete("pigeon_pending_sent_commits_v1");
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const wsQ = await connectRelayOnline(getStore);
    wsQ.sent = [];
    await getStore().sendMessage(bob, "queued写库中途delivered消息");
    await waitFor(() => expect(wsQ.sent.filter((f) => f.type === "send")).toHaveLength(1));
    const fQ = wsQ.sent.find((f) => f.type === "send")!;
    const rowQ = getStore().messages[String(bob.id)].find((m) => m.msgId === fQ.msg_id)!;

    let releaseQueuedWrite!: () => void;
    let enteredQueuedWriteResolve!: () => void;
    const enteredQueuedWrite = new Promise<void>((r) => { enteredQueuedWriteResolve = r; });
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === rowQ.id && args?.status === "queued") {
        const res = await next();
        enteredQueuedWriteResolve();
        await new Promise<void>((r) => { releaseQueuedWrite = r; });
        return res;
      }
      return next();
    };
    act(() => {
      wsQ.emit({ type: "sent_ack", msg_id: fQ.msg_id, to: bobFpr, queued: true });
    });
    await enteredQueuedWrite;
    invokeInterceptor = null;
    // delivered arrives while queued write is still awaiting return!
    act(() => {
      wsQ.emit({ type: "delivered", to: bobFpr, msg_id: fQ.msg_id });
    });
    releaseQueuedWrite();
    await waitFor(() => expect(mock.db.messages.find((m) => m.id === rowQ.id)?.status).toBe("sent"));
    expect(getStore().messages[String(bob.id)].find((m) => m.id === rowQ.id)?.status).toBe("sent");
  }, 25000);

  it("R5-6 & R5-7: stale reconcileConversationFromDb NEVER clobbers concurrent new message/recall; deterministic rollback & lost-reply-with-A-intact preserve real editor draft while lock clears draft", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const bobFpr = normalizeFpr(bobId.fingerprint);
    function ChatHarness() {
      const { contacts, view } = useStore();
      const [input, setInput] = React.useState("");
      const activeContact = view?.type === "chat" ? contacts.find((c) => c.id === view.contactId) : undefined;
      return activeContact ? <ChatView contact={activeContact} input={input} setInput={setInput} /> : null;
    }
    const { getStore } = await mountStore(<ChatHarness />);
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    const alicePub = getStore().identity!.publicKey;
    mock.db.messages.push(
      {
        id: 5601,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: "待替换旧消息A",
        msgId: "r56-old-A",
        blocks: ["B5601"],
        signatureOk: true,
        status: "failed",
        senderFpr: myFpr,
        channel: "relay",
        endpointId: null,
        createdAt: 1000,
      },
      {
        id: 5602,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: "将被并发撤回的Bob消息",
        msgId: "r56-bob-orig",
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "relay",
        endpointId: null,
        createdAt: 1001,
      },
    );
    mock.db.nextMsgId = 5620;
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const ws = await connectRelayOnline(getStore);
    act(() => getStore().setView({ type: "chat", contactId: bob.id }));
    await waitFor(() => expect(screen.getByRole("textbox")).toBeTruthy());

    // Pre-build a Bob new message + Bob recall to fire DURING reconcileConversationFromDb decrypt!
    const { splitMessageForNetwork, DEFAULT_RELAY_BLOCK_LIMITS } = await import("../lib/envelope");
    await pgp.unlockIdentity(bobId.privateKey, "");
    const makeBobFrame = async (msgId: string, text: string) => {
      const enc = pgp.encodePgpContext({
        text,
        from: bobFpr,
        roomId: `relay-dm:${[bobFpr, myFpr].sort().join(":")}`,
        msgId,
        recipients: [myFpr],
        ts: Date.now(),
      });
      const bin = await pgp.encryptFor(enc, alicePub);
      return splitMessageForNetwork(bin, DEFAULT_RELAY_BLOCK_LIMITS, { preferredChunkSize: 800, msgId }).map((b) => b.text);
    };
    const newMsgBlocks = await makeBobFrame("r56-concurrent-new", "并发到达的新消息");
    const recBlocks = await makeBobFrame(
      "r56-concurrent-rec",
      encodeMessageAction({ type: "recall", targetMsgId: "r56-bob-orig", targetSender: bobFpr }),
    );
    await pgp.unlockIdentity(getStore().identity!.privateKey, PASS);

    // R5-6: Force message_replace conditional reject (replaced:false) and pause decrypt inside reconcileConversationFromDb!
    let releaseReconcileDecrypt!: () => void;
    let enteredReconcileDecryptResolve!: () => void;
    const enteredReconcileDecrypt = new Promise<void>((r) => { enteredReconcileDecryptResolve = r; });
    const origBatchDec = pqSession.decryptLocalStringsBatchWithSession;
    const origSingleDec = pqSession.decryptLocalStringWithSession;
    let pausedOnce = false;
    const decBatchSpy = vi.spyOn(pqSession, "decryptLocalStringsBatchWithSession").mockImplementation(async (h, items) => {
      if (!pausedOnce && items.length >= 2) {
        pausedOnce = true;
        enteredReconcileDecryptResolve();
        await new Promise<void>((r) => { releaseReconcileDecrypt = r; });
      }
      return origBatchDec(h, items);
    });
    const decSingleSpy = vi.spyOn(pqSession, "decryptLocalStringWithSession").mockImplementation(async (h, s, aad, o) => {
      if (!pausedOnce && aad === "msg") {
        pausedOnce = true;
        enteredReconcileDecryptResolve();
        await new Promise<void>((r) => { releaseReconcileDecrypt = r; });
      }
      return origSingleDec(h, s, aad, o);
    });
    // Mark 5601 as sent in DB so message_replace returns { replaced: false, reason: "status_mismatch" } -> triggers reconcileConversationFromDb
    mock.db.messages.find((m) => m.id === 5601)!.status = "sent";
    const staleRowA = getStore().messages[String(bob.id)].find((m) => m.id === 5601)!;
    const repReconcileP = getStore().replaceUndeliveredMessage(staleRowA, "不会覆盖并发新消息", undefined, {
      deliveryIntent: "online_only",
    });
    await enteredReconcileDecrypt;
    decBatchSpy.mockRestore();
    decSingleSpy.mockRestore();

    // Concurrently deliver a brand-new message, a confirmed recall, AND replace a third row while reconcile decrypt is paused!
    mock.db.messages.push(
      {
        id: 5603,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: "并发被替换的旧行",
        msgId: "r56-other-old",
        blocks: ["B5603"],
        signatureOk: true,
        status: "failed",
        senderFpr: myFpr,
        channel: "relay",
        endpointId: null,
        createdAt: 1002,
      },
    );
    ws.emit({ type: "message", queue_id: 56001, from: bobFpr, group_id: null, msg_id: "r56-concurrent-new", blocks: newMsgBlocks, created_at: Date.now() });
    ws.emit({ type: "message", queue_id: 56002, from: bobFpr, group_id: null, msg_id: "r56-concurrent-rec", blocks: recBlocks, created_at: Date.now() + 1 });
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)].some((m) => m.msgId === "r56-concurrent-new")).toBe(true),
    );
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)].find((m) => m.msgId === "r56-bob-orig")?.actions?.recalled).toBe(true),
    );
    // Also send another concurrent outbound message so state has a newer outbound row absent from the paused snapshot!
    await act(async () => {
      await getStore().sendMessage(bob, "并发新发出的消息C");
    });
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)].some((m) => m.body === "并发新发出的消息C")).toBe(true),
    );
    releaseReconcileDecrypt();
    const repReconcileRes = await repReconcileP;
    expect(repReconcileRes.outcome).toBe("rejected");
    // Stale reconcile MUST NOT erase r56-concurrent-new, MUST NOT erase 并发新发出的消息C, and MUST NOT resurrect recalled r56-bob-orig, YET DID refresh focusRow 5601 to "sent"!
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)].find((m) => m.id === 5601)?.status).toBe("sent"),
    );
    expect(getStore().messages[String(bob.id)].some((m) => m.msgId === "r56-concurrent-new")).toBe(true);
    expect(getStore().messages[String(bob.id)].some((m) => m.body === "并发新发出的消息C")).toBe(true);
    expect(getStore().messages[String(bob.id)].find((m) => m.msgId === "r56-bob-orig")?.actions?.recalled).toBe(true);

    // R5-7: Real ChatView editor draft preservation across:
    // (1) deterministic [REPLACE_ROLLED_BACK] -> rejected, draft B preserved!
    // (2) lost reply with A intact in DB -> same-session DB probe returns rejected, draft B preserved!
    // (3) real lock mid-replace -> committed_interrupted, sensitive draft cleared!
    mock.db.messages.push({
      id: 5701,
      contactId: bob.id,
      groupId: null,
      direction: "out",
      body: "编辑器测试原消息",
      msgId: "r57-editor-A",
      blocks: ["B5701"],
      signatureOk: true,
      status: "failed",
      senderFpr: myFpr,
      channel: "relay",
      endpointId: null,
      createdAt: Date.now() + 50,
    });
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    await connectRelayOnline(getStore);
    act(() => getStore().setView({ type: "chat", contactId: bob.id }));
    await waitFor(() => expect(screen.getByText("编辑器测试原消息")).toBeTruthy());

    // Enter replace mode on real ChatView
    const bubbleMoreBtns = screen.getAllByRole("button", { name: /更多消息操作/ });
    fireEvent.click(bubbleMoreBtns[bubbleMoreBtns.length - 1]);
    fireEvent.click(screen.getByRole("menuitem", { name: "修改并重发" }));
    const textarea = screen.getByRole("textbox") as HTMLTextAreaElement;
    fireEvent.change(textarea, { target: { value: "用户辛苦编辑的长草稿B" } });
    expect(textarea.value).toBe("用户辛苦编辑的长草稿B");

    // (1) Deterministic rollback -> draft B MUST STAY in real editor!
    invokeInterceptor = async (cmd, _args, next) => {
      if (cmd === "message_replace") {
        throw new Error("[REPLACE_ROLLED_BACK] SQLite trigger ABORT");
      }
      return next();
    };
    fireEvent.click(screen.getByRole("button", { name: "修改并重发" }));
    await waitFor(() => expect(getStore().toasts.some((t) => t.text.includes("ABORT"))).toBe(true));
    expect((screen.getByRole("textbox") as HTMLTextAreaElement).value).toBe("用户辛苦编辑的长草稿B");

    // (2) Lost reply (non-tagged error) while DB still has A & no B -> same-session probe preserves draft B!
    invokeInterceptor = async (cmd, _args, next) => {
      if (cmd === "message_replace") {
        throw new Error("IPC channel timeout before commit");
      }
      return next();
    };
    fireEvent.click(screen.getByRole("button", { name: "修改并重发" }));
    await waitFor(() => expect(getStore().toasts.some((t) => t.text.includes("已保留草稿"))).toBe(true));
    expect((screen.getByRole("textbox") as HTMLTextAreaElement).value).toBe("用户辛苦编辑的长草稿B");

    // (3) Real lock mid-replace -> committed_interrupted & sensitive draft cleared!
    let releaseLockRep!: () => void;
    let enteredLockRepResolve!: () => void;
    const enteredLockRep = new Promise<void>((r) => { enteredLockRepResolve = r; });
    invokeInterceptor = async (cmd, _args, next) => {
      if (cmd === "message_replace") {
        const res = await next();
        enteredLockRepResolve();
        await new Promise<void>((r) => { releaseLockRep = r; });
        return res;
      }
      return next();
    };
    fireEvent.click(screen.getByRole("button", { name: "修改并重发" }));
    await enteredLockRep;
    act(() => getStore().lock());
    releaseLockRep();
    invokeInterceptor = null;
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    // Re-unlock: A was atomically replaced by B in DB, and sensitive editor draft was cleared on lock!
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(mock.db.messages.some((m) => m.id === 5701)).toBe(false);
    expect(getStore().messages[String(bob.id)].some((m) => m.body === "用户辛苦编辑的长草稿B")).toBe(true);
    act(() => getStore().setView({ type: "chat", contactId: bob.id }));
    await waitFor(() => expect(screen.getByRole("textbox")).toBeTruthy());
    expect((screen.getByRole("textbox") as HTMLTextAreaElement).value).toBe("");
  }, 30000);

  it("R5-8: cross-profile late hidden decrypt rejection NEVER leaks Profile A backup into Profile B; single-profile healthy -> empty-string reload preserves legacy backup", async () => {
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "ProfileA", email: "a@example.test", passphrase: PASS, curve: "curve25519" });
    });
    const myFprA = normalizeFpr(getStore().identity!.fingerprint);
    const keyA = JSON.stringify([101, "msg-A-secret", myFprA, null, 1]);
    const encSortA = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({ pinned: ["chat:1"], archived: [], hidden: [keyA] }),
      CONVERSATION_PREFS,
    );
    const encHiddenA = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({ hidden: [keyA] }),
      HIDDEN_MESSAGES_PREFS,
    );
    mock.db.settings.set(CONVERSATION_PREFS, encSortA);
    mock.db.settings.set(HIDDEN_MESSAGES_PREFS, encHiddenA);

    // Part 1: Single-profile healthy -> empty-string "" reload -> sort write MUST preserve legacy backup keyA!
    await act(async () => {
      await getStore().retryLoadConversationPreferences();
    });
    expect(getStore().hiddenPrefsCorrupted).toBe(false);
    // Now independent hidden key becomes empty string "" while legacy combined key still holds keyA!
    mock.db.settings.set(HIDDEN_MESSAGES_PREFS, "");
    await act(async () => {
      const res = await getStore().retryLoadConversationPreferences();
      expect(res.hiddenOk).toBe(false);
      expect(res.sortOk).toBe(true);
    });
    expect(getStore().hiddenPrefsCorrupted).toBe(true);
    await act(async () => {
      await getStore().setConversationPreference("pinned", "chat:2", true);
    });
    const sortAfterEmptyReload = await pqSession.decryptLocalStringWithSession(
      null,
      mock.db.settings.get(CONVERSATION_PREFS)!,
      CONVERSATION_PREFS,
      { allowLegacyPlaintext: false },
    );
    const parsedAfterEmpty = parseSortPreferences(sortAfterEmptyReload);
    expect(parsedAfterEmpty.pinned.has("chat:2")).toBe(true);
    expect(parsedAfterEmpty.legacyHidden?.has(keyA)).toBe(true);
    expect(mock.db.settings.get(HIDDEN_MESSAGES_PREFS)).toBe("");

    // Part 2: Cross-profile / cross-session isolation:
    // Session A starts retryLoad (reads A's legacyHidden=[keyA]), pauses on independent hidden key decrypt ->
    // Lock & unlock fresh Profile B (whose own independent hidden key is corrupted, NO legacy hidden backup) ->
    // Reject Session A's paused hidden decrypt AFTER Profile B unlocked -> Profile B pins a chat ->
    // Decrypt Profile B's sort setting: MUST contain ZERO keys from Profile A!
    mock.db.settings.set(HIDDEN_MESSAGES_PREFS, "pgloc2:broken-A");
    let rejectPausedHiddenDecrypt!: (err: Error) => void;
    let enteredHiddenDecResolve!: () => void;
    const enteredHiddenDec = new Promise<void>((r) => { enteredHiddenDecResolve = r; });
    const origDec = pqSession.decryptLocalStringWithSession;
    const decSpy = vi.spyOn(pqSession, "decryptLocalStringWithSession").mockImplementation(async (h, stored, aad, o) => {
      if (aad === HIDDEN_MESSAGES_PREFS && stored === "pgloc2:broken-A") {
        enteredHiddenDecResolve();
        return new Promise<string>((_res, rej) => {
          rejectPausedHiddenDecrypt = rej;
        });
      }
      return origDec(h, stored, aad, o);
    });
    const staleRetryA = getStore().retryLoadConversationPreferences();
    await enteredHiddenDec;
    decSpy.mockRestore();

    // Create & switch to Profile B (distinct identity + clean DB settings with B's own corrupted independent key)
    await act(async () => {
      await getStore().createProfile("ProfileB");
      await getStore().createIdentity({ name: "ProfileB", email: "b@example.test", passphrase: PASS, curve: "curve25519" });
    });
    const encSortB = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({ pinned: [], archived: [] }),
      CONVERSATION_PREFS,
    );
    mock.db.settings.set(CONVERSATION_PREFS, encSortB);
    mock.db.settings.set(HIDDEN_MESSAGES_PREFS, "pgloc2:broken-B");
    await act(async () => {
      await getStore().retryLoadConversationPreferences();
    });
    expect(getStore().hiddenPrefsCorrupted).toBe(true);

    // Now reject Session A's paused decrypt AFTER Profile B is active!
    rejectPausedHiddenDecrypt(new Error("late decrypt fail from Profile A"));
    await staleRetryA;

    // Profile B performs a sort write -> Profile B's setting MUST NOT contain Profile A's keyA!
    await act(async () => {
      await getStore().setConversationPreference("pinned", "chat:9", true);
    });
    const sortBPlain = await pqSession.decryptLocalStringWithSession(
      null,
      mock.db.settings.get(CONVERSATION_PREFS)!,
      CONVERSATION_PREFS,
      { allowLegacyPlaintext: false },
    );
    const parsedB = parseSortPreferences(sortBPlain);
    expect(parsedB.pinned.has("chat:9")).toBe(true);
    expect(parsedB.legacyHidden).toBeUndefined();
    expect(sortBPlain).not.toContain("msg-A-secret");
  }, 25000);

  it("R5-9: serialized read-receipt watermark prevents out-of-order 64-over-68 regression, settles Chunk 1 even if hiddenPrefsCorrupted flips on Chunk 2, and corrupted watermark NEVER gets overwritten by local read progress", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const bobFpr = normalizeFpr(bobId.fingerprint);
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });
    const alicePub = getStore().identity!.publicKey;
    const { parseBlocks, assemble } = await import("../lib/envelope");
    const decodeIds = async (frames: Array<Record<string, unknown>>): Promise<string[]> => {
      await pgp.unlockIdentity(bobId.privateKey, "");
      const out: string[] = [];
      for (const f of frames) {
        const parsed = parseBlocks((f.blocks as string[]).join("\n\n"));
        const asm = assemble(parsed.blocks);
        const dec = await pgp.decryptFrom(asm.binary!, alicePub);
        const txt = pgp.decodePgpContext(dec.text).text;
        out.push(...(JSON.parse(txt.slice(txt.indexOf("{"))) as { msgIds: string[] }).msgIds);
      }
      await pgp.unlockIdentity(getStore().identity!.privateKey, PASS);
      return out;
    };

    Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
    // Establish initial empty baseline
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    await waitFor(() => expect(mock.db.settings.get("pigeon_read_receipt_watermarks_v1")).toBeTruthy());

    // Part 1: Chunk 1 (64 msgs) succeeds, Chunk 2 throws AND hiddenPrefsCorrupted flips true mid-flight ->
    //         Chunk 1 prefix watermark MUST STILL persist in finally!
    const tsBase = Date.now() - 20_000;
    for (let i = 1; i <= 68; i++) {
      mock.db.messages.push({
        id: mock.db.nextMsgId++,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: `R59分批-${i}`,
        msgId: `r59-m-${i}`,
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "relay",
        endpointId: null,
        createdAt: tsBase + i,
      });
    }
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const ws1 = await connectRelayOnline(getStore);
    ws1.sent = [];
    const origEnc = pgp.encryptFor;
    let encCount = 0;
    let wmSavedResolve!: () => void;
    const wmSaved = new Promise<void>((r) => { wmSavedResolve = r; });
    invokeInterceptor = async (cmd, args, next) => {
      const res = await next();
      if (cmd === "settings_set" && args?.key === "pigeon_read_receipt_watermarks_v1") {
        wmSavedResolve();
      }
      return res;
    };
    const encSpy = vi.spyOn(pgp, "encryptFor").mockImplementation(async (encoded, pub) => {
      encCount += 1;
      if (encCount === 2) {
        // Flip hiddenPrefsCorrupted = true right as Chunk 2 fails!
        mock.db.settings.set(HIDDEN_MESSAGES_PREFS, "pgloc2:broken-mid-chunk2");
        await getStore().retryLoadConversationPreferences();
        throw new Error("Chunk 2 encrypt failure after hidden corruption");
      }
      return origEnc(encoded, pub);
    });
    act(() => getStore().setView({ type: "chat", contactId: bob.id }));
    await wmSaved;
    encSpy.mockRestore();
    invokeInterceptor = null;
    await waitFor(() => expect(getStore().hiddenPrefsCorrupted).toBe(true));
    expect(ws1.sent.filter((f) => f.type === "send")).toHaveLength(1);
    const sentChunk1 = await decodeIds(ws1.sent.filter((f) => f.type === "send"));
    expect(sentChunk1).toHaveLength(64);

    // Restore clean hidden prefs, reload -> ONLY 65..68 remain (1..64 NOT re-sent)!
    mock.db.settings.delete(HIDDEN_MESSAGES_PREFS);
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const ws2 = await connectRelayOnline(getStore);
    ws2.sent = [];

    // Part 2: Verify serialized watermark queue prevents out-of-order 64-over-68 overwrite!
    // Deliver 2nd batch (65..68) and pause its watermark encryption, then add msg 69..70 and let it queue behind ->
    // Serial queue ensures 70 is persisted LAST and survives unlock!
    let wmPersistCount = 0;
    let firstWmPauseRelease!: () => void;
    let firstWmPausedResolve!: () => void;
    const firstWmPaused = new Promise<void>((r) => { firstWmPausedResolve = r; });
    let secondWmSavedResolve!: () => void;
    const secondWmSaved = new Promise<void>((r) => { secondWmSavedResolve = r; });
    const origLocalEnc = pqSession.encryptLocalStringWithSession;
    const localEncSpy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (h, plain, aad) => {
      if (aad === "read-receipt-watermarks") {
        wmPersistCount += 1;
        if (wmPersistCount === 1) {
          firstWmPausedResolve();
          await new Promise<void>((r) => { firstWmPauseRelease = r; });
        }
      }
      return origLocalEnc(h, plain, aad);
    });
    invokeInterceptor = async (cmd, args, next) => {
      const res = await next();
      if (cmd === "settings_set" && args?.key === "pigeon_read_receipt_watermarks_v1" && wmPersistCount >= 2) {
        secondWmSavedResolve();
      }
      return res;
    };
    act(() => getStore().setView({ type: "chat", contactId: bob.id }));
    await firstWmPaused;
    // While watermark 68 write is paused, deliver 2 new inbound relay messages (69, 70) via real WS frames!
    const { splitMessageForNetwork, DEFAULT_RELAY_BLOCK_LIMITS } = await import("../lib/envelope");
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    await pgp.unlockIdentity(bobId.privateKey, "");
    const makeInBlocks = async (msgId: string, body: string) => {
      const enc = pgp.encodePgpContext({
        text: body,
        from: bobFpr,
        roomId: `relay-dm:${[bobFpr, myFpr].sort().join(":")}`,
        msgId,
        recipients: [myFpr],
        ts: Date.now(),
      });
      const bin = await pgp.encryptFor(enc, alicePub);
      return splitMessageForNetwork(bin, DEFAULT_RELAY_BLOCK_LIMITS, { preferredChunkSize: 800, msgId }).map((b) => b.text);
    };
    const blk69 = await makeInBlocks("r59-m-69", "新增69");
    const blk70 = await makeInBlocks("r59-m-70", "新增70");
    await pgp.unlockIdentity(getStore().identity!.privateKey, PASS);
    ws2.emit({ type: "message", queue_id: 59069, from: bobFpr, group_id: null, msg_id: "r59-m-69", blocks: blk69, created_at: tsBase + 69 });
    ws2.emit({ type: "message", queue_id: 59070, from: bobFpr, group_id: null, msg_id: "r59-m-70", blocks: blk70, created_at: tsBase + 70 });
    await waitFor(() => expect(ws2.sent.filter((f) => f.type === "send")).toHaveLength(2), { timeout: 3000 });
    // Release paused first watermark write -> serial queue guarantees second write runs AFTER with max watermark 70!
    firstWmPauseRelease();
    await secondWmSaved;
    localEncSpy.mockRestore();
    invokeInterceptor = null;

    // Unlock and verify persisted watermark is >= 70 (65..70 NOT re-sent!)
    const persistedWmPlain = await pqSession.decryptLocalStringWithSession(
      null,
      mock.db.settings.get("pigeon_read_receipt_watermarks_v1")!,
      "read-receipt-watermarks",
      { allowLegacyPlaintext: false },
    );
    const persistedWm = JSON.parse(persistedWmPlain) as Record<string, { lastReadCreatedAt: number }>;
    expect(persistedWm[`${bob.id}:relay`]?.lastReadCreatedAt).toBeGreaterThanOrEqual(tsBase + 70);

    // Part 3: Corrupted existing read-receipt watermark ciphertext while local readWatermarks is already ahead ->
    //         MUST NOT overwrite corrupted ciphertext with local readWatermarks and MUST NOT skip unsent messages!
    mock.db.settings.set("pigeon_read_receipt_watermarks_v1", "pgloc2:corrupted-wm");
    const tsCorrupt = Date.now() + 90_000;
    mock.db.messages.push({
      id: mock.db.nextMsgId++,
      contactId: bob.id,
      groupId: null,
      direction: "in",
      body: "坏水位不跳过消息",
      msgId: "r59-unsent-after-corrupt",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: bobFpr,
      channel: "relay",
      endpointId: null,
      createdAt: tsCorrupt,
    });
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    // Corrupted ciphertext preserved untouched (never overwritten with local readWatermarks!)
    expect(mock.db.settings.get("pigeon_read_receipt_watermarks_v1")).toBe("pgloc2:corrupted-wm");
    const ws3 = await connectRelayOnline(getStore);
    ws3.sent = [];
    act(() => getStore().setView({ type: "chat", contactId: bob.id }));
    await waitFor(
      () => expect(ws3.sent.filter((f) => f.type === "send").length).toBeGreaterThanOrEqual(2),
      { timeout: 5000 },
    );
    const idsUnderCorrupt = await decodeIds(ws3.sent.filter((f) => f.type === "send"));
    expect(idsUnderCorrupt).toContain("r59-unsent-after-corrupt");
    // Even after sending, corrupted ciphertext is STILL preserved untouched!
    expect(mock.db.settings.get("pigeon_read_receipt_watermarks_v1")).toBe("pgloc2:corrupted-wm");

    // Part 4 (Section 5 R3-8/R4-9 gap): Two-chunk (68 msgs) 4-round shrink exhaustion on Chunk 1 ->
    // Chunk 2 MUST NOT be attempted and watermark MUST NOT advance!
    mock.db.messages = [];
    const emptyWmBaseline = await pqSession.encryptLocalStringWithSession(null, JSON.stringify({}), "read-receipt-watermarks");
    mock.db.settings.set("pigeon_read_receipt_watermarks_v1", emptyWmBaseline);
    mock.db.settings.delete("pigeon_read_watermarks_v1");
    const tsShrink = Date.now() - 10_000;
    const shrinkTargetIds: string[] = [];
    for (let i = 1; i <= 68; i++) {
      const mid = `r59-shrink-${i}`;
      shrinkTargetIds.push(mid);
      mock.db.messages.push({
        id: mock.db.nextMsgId++,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: `R59收缩-${i}`,
        msgId: mid,
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "relay",
        endpointId: null,
        createdAt: tsShrink + i,
      });
    }
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const ws4 = await connectRelayOnline(getStore);
    ws4.sent = [];
    // During each of the 4 shrink attempts of Chunk 1, hide 1 message from Chunk 1 so visibleIds shrinks every round and exhausts 4 rounds!
    // Capture Batch 1's outcome right after round 4 completes (before the 600ms debounce timer re-schedules a fresh batch for the remaining messages).
    let shrinkRound = 0;
    let round4HitResolve!: () => void;
    const round4Hit = new Promise<void>((r) => { round4HitResolve = r; });
    const encShrinkSpy = vi.spyOn(pgp, "encryptFor").mockImplementation(async (encoded, pub) => {
      shrinkRound += 1;
      const targetHideRow = getStore().messages[String(bob.id)].find((m) => m.msgId === `r59-shrink-${shrinkRound}`);
      if (targetHideRow && shrinkRound <= 4) {
        await getStore().hideLocalMessage(targetHideRow);
      }
      const res = await origEnc(encoded, pub);
      if (shrinkRound === 4) round4HitResolve();
      return res;
    });
    act(() => getStore().setView({ type: "chat", contactId: bob.id }));
    await round4Hit;
    // Wait 120ms (> Chunk 2 execution time, < 600ms re-schedule debounce) to prove Chunk 2 was NEVER attempted!
    await act(async () => {
      await new Promise((r) => setTimeout(r, 120));
    });
    encShrinkSpy.mockRestore();
    // Chunk 1 exhausted 4 shrink rounds -> 0 frames emitted (Chunk 2 NEVER attempted!) and watermark did NOT advance to tsShrink!
    expect(shrinkRound).toBe(4);
    expect(ws4.sent.filter((f) => f.type === "send")).toHaveLength(0);
    const wmAfterShrinkRaw = mock.db.settings.get("pigeon_read_receipt_watermarks_v1");
    if (wmAfterShrinkRaw) {
      const wmAfterShrink = JSON.parse(
        await pqSession.decryptLocalStringWithSession(null, wmAfterShrinkRaw, "read-receipt-watermarks", {
          allowLegacyPlaintext: false,
        }),
      ) as Record<string, { lastReadCreatedAt: number }>;
      expect((wmAfterShrink[`${bob.id}:relay`]?.lastReadCreatedAt ?? 0) < tsShrink).toBe(true);
    }
  }, 40000);
});
