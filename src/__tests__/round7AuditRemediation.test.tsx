// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createMockTauriDb } from "./mockTauriDb";
import { StoreProvider, useStore } from "../lib/store";
import ChatView from "../components/ChatView";
import MessageBubble from "../components/MessageBubble";
import * as pgp from "../lib/pgp";
import * as pqSession from "../lib/pqSession";
import { buildSignedBundle, createKeyring, normalizeFpr, rotateKeyring } from "../lib/bundle";
import { type WebSocketLike } from "../lib/relay";
import { encodeMessageAction } from "../lib/messageActions";
import { parseAttachmentMessage } from "../lib/fileTransfer";
import {
  advanceReceiptWatermarkWithSentRows,
  encodeReadReceiptPayload,
  isMessageAfterReceiptWatermark,
  maxReceiptWatermark,
  parseReceiptWatermarksStrict,
} from "../lib/readReceipts";
import { sha256BytesHex } from "../lib/blobBypass";
import { encodeSyncPayload, selfSyncRoomId } from "../lib/deviceSync";
import { sealToBytes } from "../lib/km";
import { parseBlocks, assemble, splitMessage } from "../lib/envelope";
import type { Contact, Group, Message } from "../lib/types";

function ChatHarness() {
  const { view, contacts } = useStore();
  const [input, setInput] = React.useState("");
  const activeContact = view?.type === "chat" ? contacts.find((c) => c.id === view.contactId) : undefined;
  return activeContact ? <ChatView contact={activeContact} input={input} setInput={setInput} /> : null;
}

const PASS = "Round7Strong#2026";
const PENDING_SENT_COMMITS_SETTING = "pigeon_pending_sent_commits_v1";
const READ_RECEIPT_WM_SETTING = "pigeon_read_receipt_watermarks_v1";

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

function createDeferred<T = void>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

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

async function authenticateRelay(ws: FakeSocket, name = "RelayR7") {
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
        { device_id: "peer_dev_r7_0001", device_name: "SecondDevice", online: true, last_seen: Date.now() },
      ],
    });
  });
}

async function connectRelayOnline(
  getStore: () => ReturnType<typeof useStore>,
  url = "wss://relay-r7.example.test",
  name = "RelayR7",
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

function makeFlexibleRoomHarness(opts: {
  peers: Array<{ fpr: string; name: string; pubkey: string; bundle?: string }>;
  modeByHost?: Record<string, "dm" | "group">;
  onBlobUpload?: (url: string) => void;
}) {
  const roomSocketsByHost = new Map<string, FakeSocket[]>();
  const modeFor = (host: string): "dm" | "group" => opts.modeByHost?.[host] ?? "dm";
  const roomSocketFactory = (wsUrl: string) => {
    const s = new FakeSocket(wsUrl);
    const host = new URL(wsUrl).host;
    const list = roomSocketsByHost.get(host) ?? [];
    list.push(s);
    roomSocketsByHost.set(host, list);
    queueMicrotask(() => {
      s.onopen?.();
      s.emit({ type: "hello", nonce: `n-${host}`, mode: modeFor(host), room_name: host });
    });
    return s;
  };
  const roomFetch: typeof fetch = async (input, init) => {
    const u = new URL(typeof input === "string" ? input : input.toString());
    const mode = modeFor(u.host);
    if (u.pathname === "/health") {
      return new Response(
        JSON.stringify({
          ok: true,
          kind: "pigeon-room",
          mode,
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
          mode,
          room_name: u.host,
          members: opts.peers.map((p, idx) => ({
            fpr: p.fpr,
            name: p.name,
            pubkey: p.pubkey,
            ...(p.bundle ? { bundle: p.bundle } : {}),
            role: idx === 0 ? "owner" : "member",
          })),
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (u.pathname.includes("/blob") || (init?.method ?? "GET").toUpperCase() === "PUT") {
      opts.onBlobUpload?.(u.toString());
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
        { status: 200, headers: { "Content-Type": "application/json" } },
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
    membersOverride?: Array<{ fingerprint: string; public_key: string; role: string; online: boolean }>,
  ): Promise<FakeSocket> => {
    const mode = modeFor(host);
    await waitFor(() => expect((roomSocketsByHost.get(host) ?? []).length).toBeGreaterThan(0));
    const socks = roomSocketsByHost.get(host)!;
    const ws = socks[socks.length - 1];
    await waitFor(() =>
      expect(ws.sent.some((f) => f.type === "auth" || f.type === "resume" || f.type === "join")).toBe(true),
    );
    const isJoin = ws.sent.some((f) => f.type === "join");
    const members =
      membersOverride ?? [
        { fingerprint: myFpr, public_key: alicePub, role: "member", online: true },
        ...opts.peers.map((p, idx) => ({
          fingerprint: p.fpr,
          public_key: p.pubkey,
          ...(p.bundle ? { bundle: p.bundle } : {}),
          role: idx === 0 ? "owner" : "member",
          online: true,
        })),
      ];
    await act(async () => {
      ws.emit({
        type: isJoin ? "join_ok" : "auth_ok",
        token: `tok-${host}`,
        room: {
          mode,
          name: host,
          members,
        },
        online: members.map((m) => m.fingerprint),
      });
    });
    return ws;
  };
  return { roomSocketsByHost, roomSocketFactory, roomFetch, bringRoomOnline };
}

/** 生成带抗量子签名密钥束（Bundle v2）的测试对端身份 */
async function makePeerWithBundle(name: string, email: string) {
  const id = await pgp.generateIdentity({ name, email, passphrase: "" });
  const fpr = normalizeFpr(id.fingerprint);
  const keyring = createKeyring();
  await pgp.unlockIdentity(id.privateKey, "");
  const bundle = await buildSignedBundle(
    { pgpPublic: id.publicKey, pgpFpr: fpr, keyring, gen: keyring.gen },
    (payload) => pgp.signDetachedB64(payload),
  );
  await pgp.lockIdentityAsync();
  return { id, fpr, keyring, bundle, bundleStr: JSON.stringify(bundle) };
}

/** 用 Bob 身份签名加密一条消息发给 Alice，再还原 Alice 解锁态 */
async function encryptSignedFromPeerToAlice(
  peerId: { privateKey: string; fingerprint: string },
  aliceId: { privateKey: string; publicKey: string; fingerprint: string },
  plaintext: string,
  msgId: string,
  roomId?: string,
): Promise<string[]> {
  await pgp.unlockIdentity(peerId.privateKey, "");
  try {
    const peerNorm = normalizeFpr(peerId.fingerprint);
    const aliceNorm = normalizeFpr(aliceId.fingerprint);
    const effectiveRoomId = roomId ?? `relay-dm:${[peerNorm, aliceNorm].sort().join(":")}`;
    const contextual = pgp.encodePgpContext({
      text: plaintext,
      from: peerNorm,
      roomId: effectiveRoomId,
      msgId,
      recipients: [aliceNorm],
      ts: Date.now(),
    });
    const binary = await pgp.encryptFor(contextual, aliceId.publicKey);
    return splitMessage(binary, { msgId }).map((b) => b.text);
  } finally {
    await pgp.unlockIdentity(aliceId.privateKey, PASS);
  }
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

describe("Round-7 Concurrency, Contract & Fault-Injection Regressions (R6-1..R6-9)", () => {
  it("R6-1: legacy group null/room-without-endpoint rows refuse edit/recall/reaction/reply (0 frames), and inbound read/delivered receipts strictly isolate by (channel, endpointId)", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const bobFpr = normalizeFpr(bobId.fingerprint);
    const { roomSocketFactory, roomFetch, bringRoomOnline } = makeFlexibleRoomHarness({
      peers: [{ fpr: bobFpr, name: "Bob", pubkey: bobId.publicKey }],
      modeByHost: { "r61-dm.example.test": "dm" },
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
    const aliceId = getStore().identity!;

    const relayWs = await connectRelayOnline(getStore, "wss://relay-r61.example.test");
    await act(async () => {
      await getStore().joinRoomEndpoint({
        url: "https://r61-dm.example.test",
        secret: "",
        alias: "DM-R61",
        expectedPeerFpr: bobFpr,
      });
    });
    const dmEp = getStore().roomEndpoints.find((e) => e.url.includes("r61-dm.example.test"))!;
    const dmRoomWs = await bringRoomOnline("r61-dm.example.test", myFpr, aliceId.publicKey);
    await waitFor(() => expect(getStore().roomRuntimes[dmEp.id]?.status).toBe("online"));

    // Seed a verified relay group (0 group rooms bound) and legacy null-channel & room-without-endpoint rows
    const grpId = "g_legacy_r61";
    const grp: Group = {
      id: grpId,
      name: "LegacyGroupR61",
      creator: myFpr,
      members: [myFpr, bobFpr],
      createdAt: Date.now() - 30_000,
    };
    mock.db.groups.push(grp);
    const ts = Date.now() - 20_000;
    mock.db.messages.push(
      {
        id: 6101,
        contactId: null,
        groupId: grpId,
        direction: "out",
        body: "遗留群空通道消息",
        msgId: "grp-legacy-null-6101",
        blocks: ["B6101"],
        signatureOk: true,
        status: "local",
        senderFpr: myFpr,
        channel: null,
        endpointId: null,
        createdAt: ts + 1,
      },
      {
        id: 6102,
        contactId: null,
        groupId: grpId,
        direction: "out",
        body: "遗留群无端点房间消息",
        msgId: "grp-legacy-room-6102",
        blocks: ["B6102"],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        channel: "room",
        endpointId: null,
        createdAt: ts + 2,
      },
      // DM room outbound messages for receipt isolation checks
      {
        id: 6103,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: "独立房间已发消息",
        msgId: "R61_SHARED_READ_ID",
        blocks: ["B6103"],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        channel: "room",
        endpointId: dmEp.id,
        createdAt: ts + 3,
      },
      {
        id: 6104,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: "独立房间排队态同ID消息",
        msgId: "R61_SHARED_DELIV_ID",
        blocks: ["B6104"],
        signatureOk: true,
        status: "queued",
        senderFpr: myFpr,
        channel: "room",
        endpointId: dmEp.id,
        createdAt: ts + 4,
      },
    );
    await act(async () => {
      await getStore().refresh();
    });

    const sendFramesBefore = relayWs.sent.filter((f) => f.type === "send" || f.type === "sync_out").length;

    // 1. Legacy group null-channel & room-without-endpoint rows MUST refuse edit, recall, reaction, and new reply
    for (const target of [
      { msgId: "grp-legacy-null-6101" },
      { msgId: "grp-legacy-room-6102" },
    ]) {
      const editBody = encodeMessageAction({
        type: "edit",
        targetMsgId: target.msgId,
        targetSender: myFpr,
        text: "禁止改道中继编辑",
      });
      const recallBody = encodeMessageAction({
        type: "recall",
        targetMsgId: target.msgId,
        targetSender: myFpr,
      });
      const reactBody = encodeMessageAction({
        type: "reaction",
        targetMsgId: target.msgId,
        targetSender: myFpr,
        emoji: "👍",
        active: true,
      });
      const replyBody = encodeMessageAction({
        type: "reply",
        targetMsgId: target.msgId,
        targetSender: myFpr,
        text: "禁止改道中继回复",
      });
      for (const actionBody of [editBody, recallBody, reactBody, replyBody]) {
        await expect(getStore().sendGroupMessage(grp, actionBody)).rejects.toThrow();
      }
    }
    const sendFramesAfter = relayWs.sent.filter((f) => f.type === "send" || f.type === "sync_out").length;
    expect(sendFramesAfter).toBe(sendFramesBefore);

    // 2. Inbound relay `delivered` frame with same msgId MUST NOT promote DM room row 6104
    await act(async () => {
      relayWs.emit({ type: "delivered", msg_id: "R61_SHARED_DELIV_ID", to: bobFpr });
    });
    await new Promise((r) => setTimeout(r, 40));
    expect(getStore().messages[String(bob.id)].find((m) => m.id === 6104)?.status).toBe("queued");
    expect(mock.db.messages.find((m) => m.id === 6104)?.status).toBe("queued");

    // 3. Inbound relay `read` receipt with same msgId MUST NOT promote DM room row 6103
    const crossRelayRcptId = "R61XRCPT";
    const crossRelayBlocks = await encryptSignedFromPeerToAlice(
      bobId,
      aliceId,
      encodeReadReceiptPayload(["R61_SHARED_READ_ID"], Date.now()),
      crossRelayRcptId,
    );
    await act(async () => {
      relayWs.emit({
        type: "message",
        msg_id: crossRelayRcptId,
        from: bobFpr,
        group_id: null,
        blocks: crossRelayBlocks,
        queue_id: 6101,
      });
    });
    await waitFor(() =>
      expect(relayWs.sent.some((f) => f.type === "ack" && Array.isArray(f.ids) && f.ids.includes(6101))).toBe(true),
    );
    expect(getStore().messages[String(bob.id)].find((m) => m.id === 6103)?.status).toBe("sent");
    expect(mock.db.messages.find((m) => m.id === 6103)?.status).toBe("sent");

    // 4. Positive control: matching room E1 `read` receipt DOES promote row 6103 to "read"!
    const matchingRoomRcptId = "R61MRCPT";
    const matchingRoomBlocks = await encryptSignedFromPeerToAlice(
      bobId,
      aliceId,
      encodeReadReceiptPayload(["R61_SHARED_READ_ID"], Date.now()),
      matchingRoomRcptId,
      `room:${dmEp.url}`,
    );
    await act(async () => {
      dmRoomWs.emit({
        type: "message",
        msg_id: matchingRoomRcptId,
        from: bobFpr,
        blocks: matchingRoomBlocks,
        created_at: Date.now(),
      });
    });
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)].find((m) => m.id === 6103)?.status).toBe("read"),
    );
    expect(mock.db.messages.find((m) => m.id === 6103)?.status).toBe("read");
  }, 25000);

  it("R6-2: streaming group attachment retry aborts on mid-message_add member revocation & original row promotion, and lost-response conditional delete reconciles DB to prevent orphaned shared slots", async () => {
    const bobPeer = await makePeerWithBundle("Bob", "bob@example.test");
    const carolPeer = await makePeerWithBundle("Carol", "carol@example.test");
    const bobFpr = bobPeer.fpr;
    const carolFpr = carolPeer.fpr;
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    let carol!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobPeer.bundleStr, "Bob");
      carol = await getStore().addContactFromKey(carolPeer.bundleStr, "Carol");
      await getStore().createOrg("R62Org");
      await getStore().issueCertTo(carol.id, "member");
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    const relayWs = await connectRelayOnline(getStore, "wss://relay-r62.example.test");
    const grp: Group = {
      id: "g_att_r62",
      name: "AttGroupR62",
      creator: myFpr,
      members: [myFpr, bobFpr, carolFpr],
      createdAt: Date.now() - 10_000,
    };
    mock.db.groups.push(grp);
    await act(async () => {
      await getStore().refresh();
    });

    // Helper: create a genuine failed attachment message + verified local slot via real sendFile!
    const createFailedAttachmentViaSendFile = async (
      target: { contact?: Contact; group?: Group },
      name: string,
    ): Promise<{ row: Message; storageId: string }> => {
      const origSend = relayWs.send.bind(relayWs);
      relayWs.send = (data: string) => {
        origSend(data);
        const p = JSON.parse(data) as Record<string, unknown>;
        if (p.type === "send" && typeof p.msg_id === "string") {
          queueMicrotask(() =>
            relayWs.emit({ type: "error", op: "send", msg_id: p.msg_id, code: "delivery_failed", message: "initial att fail" }),
          );
        }
      };
      const convKey = target.group ? target.group.id : String(target.contact!.id);
      const beforeIds = new Set((getStore().messages[convKey] ?? []).map((m) => m.id));
      await act(async () => {
        await getStore()
          .sendFile(target, { name, type: "application/octet-stream", data: new Uint8Array(256).fill(9) })
          .catch(() => {});
      });
      relayWs.send = origSend;
      await waitFor(() =>
        expect(
          (getStore().messages[convKey] ?? []).some((m) => !beforeIds.has(m.id) && m.status === "failed"),
        ).toBe(true),
      );
      const row = (getStore().messages[convKey] ?? []).find((m) => !beforeIds.has(m.id) && m.status === "failed")!;
      const storageId = JSON.parse(row.body.slice(row.body.indexOf("{"))).storageId as string;
      expect(mock.db.attVerified.has(storageId)).toBe(true);
      return { row, storageId };
    };

    // Case A: Group streaming attachment retry paused at message_add -> Carol revoked mid-message_add -> MUST abort with 0 frames!
    const attA = await createFailedAttachmentViaSendFile({ group: grp }, "secret-a.bin");
    const addEntered = createDeferred<void>();
    const releaseAdd = createDeferred<void>();
    let pausedOnce = false;
    invokeInterceptor = async (cmd, _args, next) => {
      if (cmd === "message_add" && !pausedOnce) {
        pausedOnce = true;
        const res = await next();
        addEntered.resolve();
        await releaseAdd.promise;
        return res;
      }
      return next();
    };
    const framesBeforeA = relayWs.sent.filter((f) => f.type === "send").length;
    const retryAPromise = getStore().retryMessage(attA.row);
    await addEntered.promise;
    await act(async () => {
      await getStore().revokeContact(carol.id, "compromised-mid-retry");
    });
    releaseAdd.resolve();
    await expect(retryAPromise).rejects.toThrow();
    invokeInterceptor = null;
    expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(framesBeforeA);

    // Case B: Original attachment row promoted to "sent" during prefetch -> MUST abort with 0 frames!
    const attB = await createFailedAttachmentViaSendFile({ contact: bob }, "secret-b.bin");
    const infoEntered = createDeferred<void>();
    const releaseInfo = createDeferred<void>();
    let infoIntercepted = false;
    invokeInterceptor = async (cmd, _args, next) => {
      if (cmd === "attachment_info" && !infoIntercepted) {
        infoIntercepted = true;
        infoEntered.resolve();
        await releaseInfo.promise;
      }
      return next();
    };
    const framesBeforeB = relayWs.sent.filter((f) => f.type === "send").length;
    const retryBPromise = getStore().retryMessage(attB.row);
    await infoEntered.promise;
    await act(async () => {
      mock.db.messages.find((m) => m.id === attB.row.id)!.status = "sent";
      await getStore().refresh();
    });
    releaseInfo.resolve();
    await expect(retryBPromise).rejects.toThrow();
    invokeInterceptor = null;
    expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(framesBeforeB);

    // Case C: Conditional delete actually deletes old row in DB, THEN throws lost-response ->
    //         same-session DB probe sees old row gone -> completes WAL & cleans unreferenced old slot (zero orphaned slot)!
    const attC = await createFailedAttachmentViaSendFile({ contact: bob }, "secret-c.bin");
    const origSendAutoAck = relayWs.send.bind(relayWs);
    relayWs.send = (data: string) => {
      origSendAutoAck(data);
      const p = JSON.parse(data) as Record<string, unknown>;
      if (p.type === "send" && typeof p.msg_id === "string") {
        queueMicrotask(() =>
          relayWs.emit({ type: "sent_ack", msg_id: p.msg_id, to: String(p.to ?? bobFpr), queued: false }),
        );
      }
    };
    let lostAfterDeleteInjected = false;
    invokeInterceptor = async (cmd, _args, next) => {
      if (cmd === "message_delete_conditional" && !lostAfterDeleteInjected) {
        lostAfterDeleteInjected = true;
        await next(); // execute real delete in DB first, THEN lose IPC reply!
        throw new Error("IPC reply lost after delete commit");
      }
      return next();
    };
    await act(async () => {
      await getStore().retryMessage(attC.row);
    });
    invokeInterceptor = null;
    expect(mock.db.messages.some((m) => m.id === attC.row.id)).toBe(false);
    expect(mock.db.attVerified.has(attC.storageId)).toBe(false);

    // Case D (Negative control): Conditional delete throws BEFORE deleting old row ->
    //         same-session DB probe sees old row STILL in DB -> rolls back WAL & preserves old row + verified slot!
    relayWs.send = origSendAutoAck;
    const attD = await createFailedAttachmentViaSendFile({ contact: bob }, "secret-d.bin");
    relayWs.send = (data: string) => {
      origSendAutoAck(data);
      const p = JSON.parse(data) as Record<string, unknown>;
      if (p.type === "send" && typeof p.msg_id === "string") {
        queueMicrotask(() =>
          relayWs.emit({ type: "sent_ack", msg_id: p.msg_id, to: String(p.to ?? bobFpr), queued: false }),
        );
      }
    };
    let failBeforeDeleteInjected = false;
    invokeInterceptor = async (cmd, _args, next) => {
      if (cmd === "message_delete_conditional" && !failBeforeDeleteInjected) {
        failBeforeDeleteInjected = true;
        throw new Error("IPC rejected before delete commit");
      }
      return next();
    };
    await act(async () => {
      await getStore().retryMessage(attD.row);
    });
    invokeInterceptor = null;
    expect(mock.db.messages.some((m) => m.id === attD.row.id)).toBe(true);
    expect(mock.db.attVerified.has(attD.storageId)).toBe(true);
  }, 30000);

  it("R6-3: all 4 fast-retry paths (DM relay, DM room, Group relay, Group room) handle committed-but-lost-response sending reservation via DB probe and background reconciliation", async () => {
    const bobPeer = await makePeerWithBundle("Bob", "bob@example.test");
    const bobFpr = bobPeer.fpr;
    const { roomSocketFactory, roomFetch, bringRoomOnline } = makeFlexibleRoomHarness({
      peers: [{ fpr: bobFpr, name: "Bob", pubkey: bobPeer.id.publicKey, bundle: bobPeer.bundleStr }],
      modeByHost: {
        "r63-dm.example.test": "dm",
        "r63-grp.example.test": "group",
      },
    });
    const { getStore } = await mountStore(undefined, { roomFetch, roomSocketFactory });
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobPeer.bundleStr, "Bob");
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    const alicePub = getStore().identity!.publicKey;

    const relayWs = await connectRelayOnline(getStore, "wss://relay-r63.example.test");
    await act(async () => {
      await getStore().joinRoomEndpoint({
        url: "https://r63-dm.example.test",
        secret: "",
        alias: "DM-R63",
        expectedPeerFpr: bobFpr,
      });
      await getStore().joinRoomEndpoint({
        url: "https://r63-grp.example.test",
        secret: "",
        alias: "GRP-R63",
      });
    });
    const dmEp = getStore().roomEndpoints.find((e) => e.url.includes("r63-dm.example.test"))!;
    const grpEp = getStore().roomEndpoints.find((e) => e.url.includes("r63-grp.example.test"))!;
    const dmRoomWs = await bringRoomOnline("r63-dm.example.test", myFpr, alicePub);
    const grpRoomWs = await bringRoomOnline("r63-grp.example.test", myFpr, alicePub);
    await waitFor(() => expect(getStore().roomRuntimes[dmEp.id]?.status).toBe("online"));
    await waitFor(() => expect(getStore().roomRuntimes[grpEp.id]?.status).toBe("online"));
    const roomGrpId = grpEp.groupId!;
    await waitFor(() => expect(getStore().groups.some((g) => g.id === roomGrpId && g.members.includes(bobFpr))).toBe(true));
    const roomGrp = getStore().groups.find((g) => g.id === roomGrpId)!;

    const relayGrp: Group = {
      id: "g_relay_r63",
      name: "RelayGrpR63",
      creator: myFpr,
      members: [myFpr, bobFpr],
      createdAt: Date.now() - 5000,
    };
    mock.db.groups.push(relayGrp);
    await act(async () => {
      await getStore().refresh();
    });

    const failNextOnSocket = (sock: FakeSocket) => {
      const orig = sock.send.bind(sock);
      sock.send = (data: string) => {
        orig(data);
        const p = JSON.parse(data) as Record<string, unknown>;
        if (p.type === "send" && typeof p.msg_id === "string") {
          sock.send = orig;
          queueMicrotask(() =>
            sock.emit({ type: "error", op: "send", msg_id: p.msg_id, code: "delivery_failed", message: "initial send fail" }),
          );
        }
      };
    };

    // 1) DM relay
    failNextOnSocket(relayWs);
    await act(async () => {
      await getStore().sendMessage(bob, "R63 DM Relay", undefined, { requiredChannel: "relay" });
    });
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)]?.some((m) => m.body === "R63 DM Relay" && m.status === "failed")).toBe(true),
    );
    const dmRelayMsg = getStore().messages[String(bob.id)].find((m) => m.body === "R63 DM Relay")!;

    // 2) DM room
    failNextOnSocket(dmRoomWs);
    await act(async () => {
      await getStore().sendMessage(bob, "R63 DM Room", dmEp.id, { requiredChannel: "room", requiredEndpointId: dmEp.id });
    });
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)]?.some((m) => m.body === "R63 DM Room" && m.status === "failed")).toBe(true),
    );
    const dmRoomMsg = getStore().messages[String(bob.id)].find((m) => m.body === "R63 DM Room")!;

    // 3) Group relay
    failNextOnSocket(relayWs);
    await act(async () => {
      await getStore().sendGroupMessage(relayGrp, "R63 Group Relay");
    });
    await waitFor(() =>
      expect(getStore().messages[relayGrp.id]?.some((m) => m.body === "R63 Group Relay" && m.status === "failed")).toBe(true),
    );
    const grpRelayMsg = getStore().messages[relayGrp.id].find((m) => m.body === "R63 Group Relay")!;

    // 4) Group room
    failNextOnSocket(grpRoomWs);
    await act(async () => {
      await getStore().sendGroupMessage(roomGrp, "R63 Group Room");
    });
    await waitFor(() =>
      expect(getStore().messages[roomGrp.id]?.some((m) => m.body === "R63 Group Room" && m.status === "failed")).toBe(true),
    );
    const grpRoomMsg = getStore().messages[roomGrp.id].find((m) => m.body === "R63 Group Room")!;

    // Part A: ALL 4 fast-retry paths commit `sending` in DB, THEN throw lost-response ->
    //         DB probe detects committed `sending` and cleanly reverts DB & memory back to `failed` with 0 network frames!
    const cases: Array<{ label: string; msg: Message; key: string; sock: FakeSocket }> = [
      { label: "DM relay", msg: dmRelayMsg, key: String(bob.id), sock: relayWs },
      { label: "DM room", msg: dmRoomMsg, key: String(bob.id), sock: dmRoomWs },
      { label: "Group relay", msg: grpRelayMsg, key: relayGrp.id, sock: relayWs },
      { label: "Group room", msg: grpRoomMsg, key: roomGrp.id, sock: grpRoomWs },
    ];
    for (const c of cases) {
      const sentBefore = c.sock.sent.filter((f) => f.type === "send").length;
      let lostOnce = false;
      invokeInterceptor = async (cmd, args, next) => {
        if (cmd === "message_set_status" && args?.id === c.msg.id && args?.status === "sending" && !lostOnce) {
          lostOnce = true;
          await next();
          throw new Error(`IPC lost after sending commit (${c.label})`);
        }
        return next();
      };
      await expect(getStore().retryMessage(c.msg)).rejects.toThrow();
      invokeInterceptor = null;
      expect(c.sock.sent.filter((f) => f.type === "send").length).toBe(sentBefore);
      expect(mock.db.messages.find((m) => m.id === c.msg.id)?.status).toBe("failed");
      expect(getStore().messages[c.key].find((m) => m.id === c.msg.id)?.status).toBe("failed");
    }

    // Part B: DB commits `sending`, throws lost-response, AND immediate DB probe ALSO throws ->
    //         memory MUST remain non-retryable "sending" (NEVER falsely report "failed"!),
    //         and once DB recovers, background unknownSendingReconcile reverts BOTH DB & memory to "failed"!
    const sentBeforeB = relayWs.sent.filter((f) => f.type === "send").length;
    let blockProbe = true;
    let lostB = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === dmRelayMsg.id && args?.status === "sending" && !lostB) {
        lostB = true;
        await next();
        throw new Error("IPC lost after sending commit (Part B)");
      }
      if (cmd === "messages_list" && blockProbe) {
        throw new Error("DB temporarily unreachable during probe");
      }
      return next();
    };
    await act(async () => {
      await expect(getStore().retryMessage(dmRelayMsg)).rejects.toThrow();
    });
    expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(sentBeforeB);
    expect(mock.db.messages.find((m) => m.id === dmRelayMsg.id)?.status).toBe("sending");
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)].find((m) => m.id === dmRelayMsg.id)?.status).toBe("sending"),
    );

    blockProbe = false;
    invokeInterceptor = null;
    await waitFor(
      () => {
        expect(mock.db.messages.find((m) => m.id === dmRelayMsg.id)?.status).toBe("failed");
        expect(getStore().messages[String(bob.id)].find((m) => m.id === dmRelayMsg.id)?.status).toBe("failed");
      },
      { timeout: 3000 },
    );
  }, 30000);

  it("R6-4: failed reply to recalled target X is disabled in MessageBubble and rejected across fast-retry, slow-retry atomicReplace, and replaceUndeliveredMessage; mid-encryption DM/Group revocation & bundleGen rotation abort before send", async () => {
    const bobPeer = await makePeerWithBundle("Bob", "bob@example.test");
    const carolPeer = await makePeerWithBundle("Carol", "carol@example.test");
    const bobId = bobPeer.id;
    const bobFpr = bobPeer.fpr;
    const carolFpr = carolPeer.fpr;
    const { getStore } = await mountStore(<ChatHarness />);
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    let carol!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobPeer.bundleStr, "Bob");
      carol = await getStore().addContactFromKey(carolPeer.bundleStr, "Carol");
      await getStore().createOrg("R64Org");
      await getStore().issueCertTo(carol.id, "member");
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    const relayWs = await connectRelayOnline(getStore, "wss://relay-r64.example.test");
    const grp: Group = {
      id: "g_revoke_r64",
      name: "RevokeGrpR64",
      creator: myFpr,
      members: [myFpr, bobFpr, carolFpr],
      createdAt: Date.now() - 5000,
    };
    mock.db.groups.push(grp);
    await act(async () => {
      await getStore().refresh();
    });

    // 1. Send original X (sent), then send reply B targeting X (fails initially -> populates outgoingTargetMapRef)
    let autoAck = true;
    const origSend = relayWs.send.bind(relayWs);
    relayWs.send = (data: string) => {
      origSend(data);
      const p = JSON.parse(data) as Record<string, unknown>;
      if (p.type === "send" && typeof p.msg_id === "string") {
        queueMicrotask(() =>
          relayWs.emit(
            autoAck
              ? { type: "sent_ack", msg_id: p.msg_id, to: String(p.to ?? bobFpr), queued: false }
              : { type: "error", op: "send", msg_id: p.msg_id, code: "delivery_failed", message: "fail B" },
          ),
        );
      }
    };
    await act(async () => {
      await getStore().sendMessage(bob, "原消息X");
    });
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)]?.some((m) => m.body === "原消息X" && m.status === "sent")).toBe(true),
    );
    const msgX = getStore().messages[String(bob.id)].find((m) => m.body === "原消息X")!;

    autoAck = false;
    const replyBody = encodeMessageAction({
      type: "reply",
      targetMsgId: msgX.msgId,
      targetSender: myFpr,
      text: "回复X的失败消息B",
    });
    await act(async () => {
      await getStore().sendMessage(bob, replyBody);
    });
    await waitFor(() =>
      expect(
        (getStore().messages[String(bob.id)] ?? []).some((m) => m.body === "回复X的失败消息B" && m.status === "failed"),
      ).toBe(true),
    );
    const msgB = getStore().messages[String(bob.id)].find((m) => m.body === "回复X的失败消息B" && m.status === "failed")!;

    // Now recall X!
    autoAck = true;
    const recallX = encodeMessageAction({
      type: "recall",
      targetMsgId: msgX.msgId,
      targetSender: myFpr,
    });
    await act(async () => {
      await getStore().sendMessage(bob, recallX);
    });
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)]?.find((m) => m.id === msgX.id)?.actions?.recalled).toBe(true),
    );

    // Check MessageBubble disables/hides retry for failed reply B whose target X was recalled!
    const bubbleMsgB = getStore().messages[String(bob.id)].find((m) => m.id === msgB.id)!;
    expect(bubbleMsgB.actions?.reply?.preview).toBe("已撤回");
    const bubbleRender = render(
      <StoreProvider allowInsecureRoomUrls>
        <MessageBubble
          message={bubbleMsgB}
          sender="Bob"
          isDirectChat
        />
      </StoreProvider>,
    );
    expect(bubbleRender.queryByRole("button", { name: /重试/ })).toBeNull();
    bubbleRender.unmount();

    const sentBeforeReplyBlocks = relayWs.sent.filter((f) => f.type === "send").length;
    // Fast-retry on B MUST reject (0 frames)
    await expect(getStore().retryMessage(msgB)).rejects.toThrow();
    // Slow-retry (atomicReplace) on B (clear blocks so fast-reuse cannot trigger) MUST ALSO reject (0 frames)
    await expect(getStore().retryMessage({ ...msgB, blocks: [] })).rejects.toThrow();
    // replaceUndeliveredMessage on B MUST return { outcome: "rejected" } with 0 frames!
    let repOutcome: Awaited<ReturnType<ReturnType<typeof useStore>["replaceUndeliveredMessage"]>> | undefined;
    await act(async () => {
      repOutcome = await getStore().replaceUndeliveredMessage(msgB, "改稿后的回复B");
    });
    expect(repOutcome?.outcome).toBe("rejected");
    expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(sentBeforeReplyBlocks);

    // 2. Slow-path DM send paused mid-message_add -> rotate Bob's bundleGen -> post-commit pre-send aborts with 0 frames!
    const bobKr2 = rotateKeyring(bobPeer.keyring);
    await pgp.unlockIdentity(bobId.privateKey, "");
    const bobBundle2 = await buildSignedBundle(
      { pgpPublic: bobId.publicKey, pgpFpr: bobFpr, keyring: bobKr2, gen: bobKr2.gen },
      (payload) => pgp.signDetachedB64(payload),
    );
    await pgp.unlockIdentity(getStore().identity!.privateKey, PASS);
    const dmAddEntered = createDeferred<void>();
    const dmAddRelease = createDeferred<void>();
    let interceptDmAdd = true;
    invokeInterceptor = async (cmd, _args, next) => {
      if (cmd === "message_add" && interceptDmAdd) {
        interceptDmAdd = false;
        const res = await next();
        dmAddEntered.resolve();
        await dmAddRelease.promise;
        return res;
      }
      return next();
    };
    const framesBeforeRot = relayWs.sent.filter((f) => f.type === "send").length;
    const dmSendPromise = getStore().sendMessage(bob, "代次轮换测试消息");
    await dmAddEntered.promise;
    // Deliver real relay key-rotation push (gen 1 -> gen 2) while DM send is paused at message_add!
    await act(async () => {
      relayWs.emit({
        type: "key",
        fingerprint: bobFpr,
        public_key: bobId.publicKey,
        bundle: JSON.stringify(bobBundle2),
      });
    });
    await waitFor(() =>
      expect(getStore().contacts.find((c) => c.id === bob.id)?.publicKey).toContain('"gen":2'),
    );
    dmAddRelease.resolve();
    await act(async () => {
      await dmSendPromise.catch(() => {});
    });
    invokeInterceptor = null;
    expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(framesBeforeRot);

    // 3. Slow-path Group send paused mid-message_add -> revoke Carol -> post-commit pre-send aborts with 0 frames!
    const grpAddEntered = createDeferred<void>();
    const grpAddRelease = createDeferred<void>();
    let interceptGrpAdd = true;
    invokeInterceptor = async (cmd, _args, next) => {
      if (cmd === "message_add" && interceptGrpAdd) {
        interceptGrpAdd = false;
        const res = await next();
        grpAddEntered.resolve();
        await grpAddRelease.promise;
        return res;
      }
      return next();
    };
    const framesBeforeGrpRev = relayWs.sent.filter((f) => f.type === "send").length;
    const grpSendPromise = getStore().sendGroupMessage(grp, "群发中途吊销测试");
    await grpAddEntered.promise;
    await act(async () => {
      await getStore().revokeContact(carol.id, "revoked-mid-group-send");
    });
    grpAddRelease.resolve();
    await act(async () => {
      await grpSendPromise.catch(() => {});
    });
    invokeInterceptor = null;
    expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(framesBeforeGrpRev);
  }, 30000);

  it("R6-5: ACK persist failure sets fail-closed dirty sentinel blocking sending->failed downgrade on unlock, 2-ACK serialization preserves both A and B without overtaking, cross-session deferred queue does not delete Session 2, and real inbound read receipt survives DB failure across unlock", async () => {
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
    const aliceId = getStore().identity!;
    const relayWs = await connectRelayOnline(getStore, "wss://relay-r65.example.test");

    // Part 1: Deterministic 2-ACK serialization (A and B) -> 2nd encrypt does NOT race ahead, final snapshot has BOTH A and B!
    await act(async () => {
      await getStore().sendMessage(bob, "ACK-A");
      await getStore().sendMessage(bob, "ACK-B");
    });
    const msgA = getStore().messages[String(bob.id)].find((m) => m.body === "ACK-A")!;
    const msgB = getStore().messages[String(bob.id)].find((m) => m.body === "ACK-B")!;

    const enc1Entered = createDeferred<void>();
    const enc1Release = createDeferred<void>();
    let encCallCount = 0;
    let secondEnteredEarly = false;
    let enc1Released = false;
    const origEnc = pqSession.encryptLocalStringWithSession;
    const encSpy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (h, plain, aad) => {
      if (aad === "pending-sent-commits") {
        encCallCount += 1;
        if (encCallCount === 1) {
          enc1Entered.resolve();
          await enc1Release.promise;
        } else if (!enc1Released) {
          secondEnteredEarly = true;
        }
      }
      return origEnc(h, plain, aad);
    });
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && (args?.id === msgA.id || args?.id === msgB.id) && args?.status === "sent") {
        throw new Error("DB status write failed for A/B");
      }
      return next();
    };
    act(() => {
      relayWs.emit({ type: "sent_ack", msg_id: msgA.msgId, to: bobFpr, queued: false });
    });
    await enc1Entered.promise;
    act(() => {
      relayWs.emit({ type: "sent_ack", msg_id: msgB.msgId, to: bobFpr, queued: false });
    });
    await new Promise((r) => setTimeout(r, 30));
    expect(secondEnteredEarly).toBe(false);
    enc1Released = true;
    enc1Release.resolve();
    await waitFor(async () => {
      const raw = mock.db.settings.get(PENDING_SENT_COMMITS_SETTING);
      expect(raw).toBeTruthy();
      const dec = await pqSession.decryptLocalStringWithSession(null, raw!, "pending-sent-commits", {
        allowLegacyPlaintext: false,
      });
      const arr = JSON.parse(dec) as Array<{ id: number; status: string }>;
      expect(arr.some((e) => e.id === msgA.id && e.status === "sent")).toBe(true);
      expect(arr.some((e) => e.id === msgB.id && e.status === "sent")).toBe(true);
    });
    encSpy.mockRestore();
    invokeInterceptor = null;
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(mock.db.messages.find((m) => m.id === msgA.id)?.status).toBe("sent");
    expect(mock.db.messages.find((m) => m.id === msgB.id)?.status).toBe("sent");

    // Part 2: PENDING_SENT_COMMITS_SETTING write ALSO fails (ALL settings_set fail!) while ACK sent DB write fails ->
    //         immediate lock & unlock -> fail-closed dirty sentinel blocks sending -> failed downgrade!
    const relayWs2 = await connectRelayOnline(getStore, "wss://relay-r65.example.test");
    await act(async () => {
      await getStore().sendMessage(bob, "ACK-DIRTY-FAIL-CLOSED");
    });
    const msgDirty = getStore().messages[String(bob.id)].find((m) => m.body === "ACK-DIRTY-FAIL-CLOSED")!;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === msgDirty.id && args?.status === "sent") {
        throw new Error("DB status write failed");
      }
      if (cmd === "settings_set") {
        throw new Error("ALL settings_set DB writes failed");
      }
      return next();
    };
    act(() => {
      relayWs2.emit({ type: "sent_ack", msg_id: msgDirty.msgId, to: bobFpr, queued: false });
    });
    await new Promise((r) => setTimeout(r, 80));
    act(() => getStore().lock());
    invokeInterceptor = null;
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(mock.db.messages.find((m) => m.id === msgDirty.id)?.status).toBe("sending");
    expect(getStore().messages[String(bob.id)].find((m) => m.id === msgDirty.id)?.status).toBe("sending");

    // Part 3 & 4: Cross-session same numeric id in deferredMessageStatusRef WITH Session 2 queueing on same id +
    //             REAL inbound Bob read receipt surviving DB failure across lock/unlock via persisted PENDING_SENT_COMMITS!
    const s1Paused = createDeferred<void>();
    const s1Release = createDeferred<void>();
    let failInitialS1 = true;
    let pauseRetryS1 = true;
    const relayWs3 = await connectRelayOnline(getStore, "wss://relay-r65.example.test");
    await act(async () => {
      await getStore().sendMessage(bob, "CROSS-SESSION-DEFERRED");
    });
    const msgCross = getStore().messages[String(bob.id)].find((m) => m.body === "CROSS-SESSION-DEFERRED")!;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === msgCross.id && args?.status === "sent") {
        if (failInitialS1) {
          failInitialS1 = false;
          throw new Error("S1 initial fail");
        }
        if (pauseRetryS1) {
          pauseRetryS1 = false;
          s1Paused.resolve();
          await s1Release.promise;
          return next();
        }
      }
      return next();
    };
    act(() => {
      relayWs3.emit({ type: "sent_ack", msg_id: msgCross.msgId, to: bobFpr, queued: false });
    });
    await s1Paused.promise;

    invokeInterceptor = null;
    act(() => getStore().lock());
    mock.db.settings.delete(PENDING_SENT_COMMITS_SETTING);
    localStorage.clear();
    mock.db.messages.find((m) => m.id === msgCross.id)!.status = "sent";
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const relayWs4 = await connectRelayOnline(getStore, "wss://relay-r65.example.test");

    let failReadOnce = true;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === msgCross.id && args?.status === "read" && failReadOnce) {
        failReadOnce = false;
        throw new Error("S2 initial read write fail");
      }
      return next();
    };
    const realReadId = "R65READ1";
    const realReadBlocks = await encryptSignedFromPeerToAlice(
      bobId,
      aliceId,
      encodeReadReceiptPayload([msgCross.msgId], Date.now()),
      realReadId,
    );
    await act(async () => {
      relayWs4.emit({ type: "message", msg_id: realReadId, from: bobFpr, group_id: null, blocks: realReadBlocks, queue_id: 6501 });
    });
    s1Release.resolve();
    await waitFor(() => {
      expect(mock.db.messages.find((m) => m.id === msgCross.id)?.status).toBe("read");
      expect(getStore().messages[String(bob.id)].find((m) => m.id === msgCross.id)?.status).toBe("read");
    });

    // Real inbound Bob read receipt for msgA fails DB write persistently -> lock & unlock -> promotes sent -> read!
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === msgA.id && args?.status === "read") {
        throw new Error("DB read write persistent failure before lock");
      }
      return next();
    };
    const realReadAId = "R65READA";
    const realReadABlocks = await encryptSignedFromPeerToAlice(
      bobId,
      aliceId,
      encodeReadReceiptPayload([msgA.msgId], Date.now()),
      realReadAId,
    );
    await act(async () => {
      relayWs4.emit({ type: "message", msg_id: realReadAId, from: bobFpr, group_id: null, blocks: realReadABlocks, queue_id: 6502 });
    });
    await waitFor(() =>
      expect(relayWs4.sent.some((f) => f.type === "ack" && Array.isArray(f.ids) && f.ids.includes(6502))).toBe(true),
    );
    expect(mock.db.messages.find((m) => m.id === msgA.id)?.status).toBe("sent");
    act(() => getStore().lock());
    invokeInterceptor = null;
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(mock.db.messages.find((m) => m.id === msgA.id)?.status).toBe("read");
    expect(getStore().messages[String(bob.id)].find((m) => m.id === msgA.id)?.status).toBe("read");
  }, 30000);

  it("R6-6: stale reconcileConversationFromDb NEVER overwrites concurrent sync_message recall, NEVER overwrites mutated focusRowId (uses fresh single-row CAS), and NEVER resurrects a concurrently deleted contact", async () => {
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
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    const relayWs = await connectRelayOnline(getStore, "wss://relay-r66.example.test");

    // Seed original sent message X and failed message A
    const ts = Date.now() - 10_000;
    const encX = await pqSession.encryptLocalStringWithSession(null, "同步撤回目标原文", "msg");
    const encA = await pqSession.encryptLocalStringWithSession(null, "待替换失败消息A", "msg");
    mock.db.messages.push(
      {
        id: 6601,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: encX,
        msgId: "r66-orig-X",
        blocks: ["BX"],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        channel: "relay",
        endpointId: null,
        createdAt: ts + 1,
      },
      {
        id: 6602,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: encA,
        msgId: "r66-fail-A",
        blocks: ["BA"],
        signatureOk: true,
        status: "failed",
        senderFpr: myFpr,
        channel: "relay",
        endpointId: null,
        createdAt: ts + 2,
      },
    );
    await act(async () => {
      await getStore().refresh();
    });
    const msgA = getStore().messages[String(bob.id)].find((m) => m.id === 6602)!;

    // Build a genuine sealed self-sync recall frame BEFORE pausing reconcile!
    const myKeyring = await pqSession.buildBundleWithSession(null, {
      pgpPublic: getStore().identity!.publicKey,
      pgpFpr: myFpr,
    });
    const recallSyncMsgId = "R66RECL1";
    const outerSyncMsgId = "R66SYNC1";
    const recallSyncText = encodeMessageAction({
      type: "recall",
      targetMsgId: "r66-orig-X",
      targetSender: myFpr,
    });
    const syncSeal = await pqSession.sealV2WithActive(
      encodeSyncPayload({
        v: 1,
        kind: "pigeon-sync-out-msg",
        originDeviceId: "peer_dev_r7_0001",
        targetType: "dm",
        peerFpr: bobFpr,
        msgId: recallSyncMsgId,
        text: recallSyncText,
        createdAt: ts + 5,
        status: "sent",
      }),
      myFpr,
      [{ fpr: myFpr, bundle: myKeyring }],
      {
        bundle: myKeyring,
        ctx: { roomId: selfSyncRoomId(myFpr), msgId: outerSyncMsgId, recipients: [myFpr] },
        padBucket: false,
      },
    );
    const syncBlocks = splitMessage(sealToBytes(syncSeal), { msgId: outerSyncMsgId }).map((b) => b.text);

    // Force DB row 6602 to "queued" so message_replace returns replaced:false -> triggers reconcileConversationFromDb(focusRowId=6602)!
    mock.db.messages.find((m) => m.id === 6602)!.status = "queued";
    const reconDecEntered = createDeferred<void>();
    const reconDecRelease = createDeferred<void>();
    let pausedRecon = false;
    const origDecBatch = pqSession.decryptLocalStringsBatchWithSession;
    const decSpy = vi.spyOn(pqSession, "decryptLocalStringsBatchWithSession").mockImplementation(async (h, items) => {
      if (!pausedRecon && items.some((it) => it.stored === encA)) {
        pausedRecon = true;
        reconDecEntered.resolve();
        await reconDecRelease.promise;
      }
      return origDecBatch(h, items);
    });

    const replacePromise = getStore().replaceUndeliveredMessage(msgA, "新版本B");
    await reconDecEntered.promise;

    // Concurrently: (1) advance focusRowId 6602 to "sent" in DB, and (2) deliver cross-device sync_message recall for 6601!
    await act(async () => {
      mock.db.messages.find((m) => m.id === 6602)!.status = "sent";
      relayWs.emit({
        type: "sync_message",
        from_device_id: "peer_dev_r7_0001",
        msg_id: outerSyncMsgId,
        blocks: syncBlocks,
        queue_id: 6609,
      });
    });
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)]?.find((m) => m.id === 6601)?.actions?.recalled).toBe(true),
    );
    expect(mock.db.messages.some((m) => m.msgId === recallSyncMsgId)).toBe(true);
    let repRes!: Awaited<ReturnType<ReturnType<typeof useStore>["replaceUndeliveredMessage"]>>;
    await act(async () => {
      reconDecRelease.resolve();
      repRes = await replacePromise;
    });
    decSpy.mockRestore();

    expect(repRes.outcome).toBe("rejected");
    const afterList = getStore().messages[String(bob.id)];
    expect(mock.db.messages.some((m) => m.msgId === recallSyncMsgId)).toBe(true);
    expect(afterList.find((m) => m.id === 6601)?.actions?.recalled).toBe(true);
    expect(afterList.find((m) => m.id === 6602)?.status).toBe("sent");

    // Part B: Concurrently delete contact Bob during reconcileConversationFromDb -> NEVER resurrect deleted conversation!
    const encA2 = await pqSession.encryptLocalStringWithSession(null, "待删联系人失败消息", "msg");
    mock.db.messages.push({
      id: 6603,
      contactId: bob.id,
      groupId: null,
      direction: "out",
      body: encA2,
      msgId: "r66-fail-A2",
      blocks: ["BA2"],
      signatureOk: true,
      status: "failed",
      senderFpr: myFpr,
      channel: "relay",
      endpointId: null,
      createdAt: ts + 10,
    });
    await act(async () => {
      await getStore().refresh();
    });
    const msgA2 = getStore().messages[String(bob.id)].find((m) => m.id === 6603)!;
    mock.db.messages.find((m) => m.id === 6603)!.status = "sent";
    const delReconEntered = createDeferred<void>();
    const delReconRelease = createDeferred<void>();
    let pausedDelRecon = false;
    const decSpy2 = vi.spyOn(pqSession, "decryptLocalStringsBatchWithSession").mockImplementation(async (h, items) => {
      if (!pausedDelRecon && items.some((it) => it.stored === encA2)) {
        pausedDelRecon = true;
        delReconEntered.resolve();
        await delReconRelease.promise;
      }
      return origDecBatch(h, items);
    });
    const rep2Promise = getStore().replaceUndeliveredMessage(msgA2, "不应复活");
    await delReconEntered.promise;
    await act(async () => {
      await getStore().deleteContact(bob.id);
    });
    delReconRelease.resolve();
    await rep2Promise;
    decSpy2.mockRestore();

    expect(getStore().contacts.some((c) => c.id === bob.id)).toBe(false);
    expect(getStore().messages[String(bob.id)]).toBeUndefined();
  }, 25000);

  it("R6-7: real ChatView editor preserves long draft on real [REPLACE_ROLLED_BACK] and on lost-response+probe-failure (unknown), clears draft on lock (committed_interrupted), and B-only probe rejects mismatched channel/sender", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const { getStore } = await mountStore(<ChatHarness />);
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    await connectRelayOnline(getStore, "wss://relay-r67.example.test");

    mock.db.messages.push({
      id: 6701,
      contactId: bob.id,
      groupId: null,
      direction: "out",
      body: "原始失败草稿A",
      msgId: "r67-fail-A",
      blocks: ["BA67"],
      signatureOk: true,
      status: "failed",
      senderFpr: myFpr,
      channel: "relay",
      endpointId: null,
      createdAt: Date.now() - 5000,
    });
    await act(async () => {
      await getStore().refresh();
      getStore().setView({ type: "chat", contactId: bob.id });
    });
    await waitFor(() => expect(screen.getByText("原始失败草稿A")).toBeTruthy());

    // Enter real ChatView edit/replace mode for failed message A
    const moreBtn = await screen.findByRole("button", { name: /更多消息操作/ });
    fireEvent.click(moreBtn);
    const editItem = await screen.findByRole("menuitem", { name: /修改并重发/ });
    fireEvent.click(editItem);
    const textarea = screen.getByRole("textbox") as HTMLTextAreaElement;
    const LONG_DRAFT = "用户花十分钟精心撰写的长草稿B，绝对不能在未知或回滚时丢失！";
    fireEvent.change(textarea, { target: { value: LONG_DRAFT } });
    expect(textarea.value).toBe(LONG_DRAFT);

    // Case 1: Real mock.db.failNextReplaceRollback ([REPLACE_ROLLED_BACK]) -> rejected, A intact, draft B preserved!
    mock.db.failNextReplaceRollback = "simulated SQLite trigger ABORT";
    const submitBtn = screen.getByRole("button", { name: "修改并重发" });
    await act(async () => {
      fireEvent.click(submitBtn);
    });
    await waitFor(() => expect(mock.db.failNextReplaceRollback).toBeNull());
    expect(textarea.value).toBe(LONG_DRAFT);
    expect(mock.db.messages.some((m) => m.id === 6701 && m.msgId === "r67-fail-A")).toBe(true);

    // Case 2: message_replace response lost AND subsequent DB probe ALSO throws -> outcome="unknown", draft B PRESERVED!
    let lostReplace = false;
    invokeInterceptor = async (cmd, _args, next) => {
      if (cmd === "message_replace" && !lostReplace) {
        lostReplace = true;
        throw new Error("IPC connection reset during message_replace");
      }
      if (cmd === "messages_list") {
        throw new Error("DB probe also failed");
      }
      return next();
    };
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "修改并重发" }));
    });
    await waitFor(() => expect(lostReplace).toBe(true));
    await new Promise((r) => setTimeout(r, 40));
    invokeInterceptor = null;
    expect((screen.getByRole("textbox") as HTMLTextAreaElement).value).toBe(LONG_DRAFT);

    // Case 3: B-only probe identity mismatch (row with same msgId exists in DB, but wrong channel/sender) -> outcome="unknown"!
    const msgA = getStore().messages[String(bob.id)].find((m) => m.id === 6701)!;
    let fakeMismatchInjected = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_replace" && !fakeMismatchInjected) {
        fakeMismatchInjected = true;
        const replacement = (args as { replacement?: { msgId?: string } })?.replacement;
        mock.db.messages = mock.db.messages.filter((m) => m.id !== 6701);
        mock.db.messages.push({
          id: 9999,
          contactId: bob.id,
          groupId: null,
          direction: "out",
          body: "mismatched",
          msgId: replacement?.msgId ?? "unknown",
          blocks: [],
          signatureOk: true,
          status: "sending",
          senderFpr: myFpr,
          channel: "room",
          endpointId: "ep-wrong",
          createdAt: Date.now(),
        });
        throw new Error("IPC response lost");
      }
      return next();
    };
    let mismatchOutcome: Awaited<ReturnType<ReturnType<typeof useStore>["replaceUndeliveredMessage"]>> | undefined;
    await act(async () => {
      mismatchOutcome = await getStore().replaceUndeliveredMessage(msgA, "不应误认B");
    });
    invokeInterceptor = null;
    expect(mismatchOutcome?.outcome).toBe("unknown");

    // Case 4: Real lock mid-message_replace -> returns committed_interrupted!
    mock.db.messages = mock.db.messages.filter((m) => m.id !== 9999);
    mock.db.messages.push({
      id: 6702,
      contactId: bob.id,
      groupId: null,
      direction: "out",
      body: "锁屏中断测试A",
      msgId: "r67-lock-A",
      blocks: ["BA672"],
      signatureOk: true,
      status: "failed",
      senderFpr: myFpr,
      channel: "relay",
      endpointId: null,
      createdAt: Date.now() - 2000,
    });
    await act(async () => {
      await getStore().refresh();
    });
    const msgA2 = getStore().messages[String(bob.id)].find((m) => m.id === 6702)!;
    const repEntered = createDeferred<void>();
    const repRelease = createDeferred<void>();
    invokeInterceptor = async (cmd, _args, next) => {
      if (cmd === "message_replace") {
        const res = await next();
        repEntered.resolve();
        await repRelease.promise;
        return res;
      }
      return next();
    };
    const lockPromise = getStore().replaceUndeliveredMessage(msgA2, "锁屏前修改B");
    await repEntered.promise;
    act(() => getStore().lock());
    repRelease.resolve();
    const lockRes = await lockPromise;
    invokeInterceptor = null;
    expect(lockRes.outcome).toBe("committed_interrupted");
  }, 30000);

  it("R6-9: contiguousRowId never skips delayed lower-timestamp message, dirty watermark recovers across lock/unlock with no new batch, corrupted watermark protects ahead-of-unsent local progress, and 68-msg partial failure / 4-round shrink exhaustion assert exact IDs", async () => {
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
    const decodeReceiptIds = async (frames: Array<Record<string, unknown>>): Promise<string[]> => {
      await pgp.unlockIdentity(bobId.privateKey, "");
      const out: string[] = [];
      try {
        for (const f of frames) {
          const parsed = parseBlocks((f.blocks as string[]).join("\n\n"));
          const asm = assemble(parsed.blocks);
          const dec = await pgp.decryptFrom(asm.binary!, alicePub);
          const txt = pgp.decodePgpContext(dec.text).text;
          out.push(...(JSON.parse(txt.slice(txt.indexOf("{"))) as { msgIds: string[] }).msgIds);
        }
      } finally {
        await pgp.unlockIdentity(getStore().identity!.privateKey, PASS);
      }
      return out;
    };

    Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const relayWs = await connectRelayOnline(getStore, "wss://relay-r69.example.test");

    // Part 1: Delayed lower-timestamp message MUST NOT be skipped!
    // Use contiguous row IDs starting from 1 so strict nextId === current + 1 advances contiguousRowId cleanly.
    const T = Date.now() - 30_000;
    mock.db.messages.push({
      id: 1,
      contactId: bob.id,
      groupId: null,
      direction: "in",
      body: "先到达的高时间戳消息",
      msgId: "r69-hi-ts-1",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: bobFpr,
      channel: "relay",
      endpointId: null,
      createdAt: T + 5000,
    });
    await act(async () => {
      await getStore().refresh();
      getStore().setView({ type: "chat", contactId: bob.id });
    });
    await waitFor(() => expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(1));
    expect(await decodeReceiptIds(relayWs.sent.filter((f) => f.type === "send"))).toEqual(["r69-hi-ts-1"]);

    // Delayed Message 2 arrives with LOWER createdAt = T + 1000 (id=2)!
    mock.db.messages.push({
      id: 2,
      contactId: bob.id,
      groupId: null,
      direction: "in",
      body: "迟到的低时间戳消息",
      msgId: "r69-delayed-low-ts-2",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: bobFpr,
      channel: "relay",
      endpointId: null,
      createdAt: T + 1000,
    });
    await act(async () => {
      await getStore().refresh();
    });
    await waitFor(() => expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(2));
    expect(await decodeReceiptIds(relayWs.sent.filter((f) => f.type === "send").slice(1))).toEqual([
      "r69-delayed-low-ts-2",
    ]);

    // Part 2: Dirty watermark recovery across lock/unlock with NO new batch!
    let blockWmWrite = true;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "settings_set" && args?.key === READ_RECEIPT_WM_SETTING && blockWmWrite) {
        throw new Error("DB watermark persist fail");
      }
      return next();
    };
    mock.db.messages.push({
      id: 3,
      contactId: bob.id,
      groupId: null,
      direction: "in",
      body: "水位落盘失败后跨锁屏恢复",
      msgId: "r69-dirty-recover-3",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: bobFpr,
      channel: "relay",
      endpointId: null,
      createdAt: T + 6000,
    });
    await act(async () => {
      await getStore().refresh();
    });
    await waitFor(() => expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(3));
    await new Promise((r) => setTimeout(r, 60));
    act(() => getStore().lock());
    blockWmWrite = false;
    invokeInterceptor = null;
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const recoveredRaw = mock.db.settings.get(READ_RECEIPT_WM_SETTING);
    expect(recoveredRaw).toBeTruthy();
    const recoveredJson = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, recoveredRaw!, "read-receipt-watermarks", {
        allowLegacyPlaintext: false,
      }),
    ) as Record<string, { contiguousRowId?: number }>;
    expect(recoveredJson[`${bob.id}:relay`]?.contiguousRowId).toBe(3);
    const relayWs2 = await connectRelayOnline(getStore, "wss://relay-r69.example.test");
    await act(async () => {
      getStore().setView({ type: "chat", contactId: bob.id });
    });
    await new Promise((r) => setTimeout(r, 80));
    expect(relayWs2.sent.filter((f) => f.type === "send").length).toBe(0);

    // Part 3: Corrupted DB watermark while local readWatermarks is STRICTLY AHEAD of an unsent message!
    mock.db.messages.push({
      id: 4,
      contactId: bob.id,
      groupId: null,
      direction: "in",
      body: "本地已读领先但未发回执",
      msgId: "r69-ahead-unsent-4",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: bobFpr,
      channel: "relay",
      endpointId: null,
      createdAt: T + 7000,
    });
    const encLocalAhead = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({ [String(bob.id)]: { lastReadCreatedAt: T + 50_000, lastReadMsgId: "r69-future" } }),
      "read-watermarks",
    );
    mock.db.settings.set("pigeon_read_watermarks_v1", encLocalAhead);
    mock.db.settings.set(READ_RECEIPT_WM_SETTING, "pgloc2:corrupted-wm-r69");
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const relayWs3 = await connectRelayOnline(getStore, "wss://relay-r69.example.test");
    await act(async () => {
      getStore().setView({ type: "chat", contactId: bob.id });
    });
    await waitFor(() => expect(relayWs3.sent.filter((f) => f.type === "send").length).toBeGreaterThanOrEqual(1));
    const sentWhenCorrupted = await decodeReceiptIds(relayWs3.sent.filter((f) => f.type === "send"));
    expect(sentWhenCorrupted).toContain("r69-ahead-unsent-4");
    expect(mock.db.settings.get(READ_RECEIPT_WM_SETTING)).toBe("pgloc2:corrupted-wm-r69");

    // Part 4: 68 contiguous messages (5..72) -> (a) 4-round shrink exhaustion sends 0 frames & keeps contiguousRowId=4;
    //         (b) Chunk 1 (64) succeeds, Chunk 2 (4) throws -> contiguousRowId stops at 68, unlock sends EXACT IDs 65..68!
    const cleanWm = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({ [`${bob.id}:relay`]: { lastReadCreatedAt: T + 7000, lastReadMsgId: 4, contiguousRowId: 4 } }),
      "read-receipt-watermarks",
    );
    mock.db.settings.set(READ_RECEIPT_WM_SETTING, cleanWm);
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const baseRowId = 4;
    for (let i = 1; i <= 68; i++) {
      mock.db.messages.push({
        id: baseRowId + i,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: `批量68-${i}`,
        msgId: `r69-b68-${i}`,
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "relay",
        endpointId: null,
        createdAt: T + 10_000 + i,
      });
    }

    const relayWs4 = await connectRelayOnline(getStore, "wss://relay-r69.example.test");
    const origEncryptFor = pgp.encryptFor;
    const shrinkSpy = vi.spyOn(pgp, "encryptFor").mockImplementation(async (plain, pub) => {
      if (plain.includes("r69-b68-")) {
        return new Uint8Array(256 * 1024);
      }
      return origEncryptFor(plain, pub);
    });
    await act(async () => {
      await getStore().refresh();
      getStore().setView({ type: "chat", contactId: bob.id });
    });
    await new Promise((r) => setTimeout(r, 120));
    shrinkSpy.mockRestore();
    expect(relayWs4.sent.filter((f) => f.type === "send").length).toBe(0);
    const wmAfterExhaust = JSON.parse(
      await pqSession.decryptLocalStringWithSession(
        null,
        mock.db.settings.get(READ_RECEIPT_WM_SETTING)!,
        "read-receipt-watermarks",
        { allowLegacyPlaintext: false },
      ),
    ) as Record<string, { contiguousRowId?: number }>;
    expect(wmAfterExhaust[`${bob.id}:relay`]?.contiguousRowId).toBe(4);

    const failChunk2Spy = vi.spyOn(pgp, "encryptFor").mockImplementation(async (plain, pub) => {
      if (plain.includes("r69-b68-65")) {
        throw new Error("Chunk 2 encrypt failed");
      }
      return origEncryptFor(plain, pub);
    });
    await act(async () => {
      getStore().setView({ type: "settings" });
    });
    await act(async () => {
      getStore().setView({ type: "chat", contactId: bob.id });
    });
    await waitFor(() => expect(relayWs4.sent.filter((f) => f.type === "send").length).toBe(1));
    await new Promise((r) => setTimeout(r, 80));
    failChunk2Spy.mockRestore();
    const chunk1Ids = await decodeReceiptIds(relayWs4.sent.filter((f) => f.type === "send"));
    expect(chunk1Ids).toHaveLength(64);
    expect(chunk1Ids[0]).toBe("r69-b68-1");
    expect(chunk1Ids[63]).toBe("r69-b68-64");
    const wmAfterChunk1 = JSON.parse(
      await pqSession.decryptLocalStringWithSession(
        null,
        mock.db.settings.get(READ_RECEIPT_WM_SETTING)!,
        "read-receipt-watermarks",
        { allowLegacyPlaintext: false },
      ),
    ) as Record<string, { contiguousRowId?: number }>;
    expect(wmAfterChunk1[`${bob.id}:relay`]?.contiguousRowId).toBe(baseRowId + 64);

    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const relayWs5 = await connectRelayOnline(getStore, "wss://relay-r69.example.test");
    await act(async () => {
      getStore().setView({ type: "chat", contactId: bob.id });
    });
    await waitFor(() => expect(relayWs5.sent.filter((f) => f.type === "send").length).toBe(1));
    const chunk2Ids = await decodeReceiptIds(relayWs5.sent.filter((f) => f.type === "send"));
    expect(chunk2Ids).toEqual(["r69-b68-65", "r69-b68-66", "r69-b68-67", "r69-b68-68"]);
    await waitFor(async () => {
      const wmFinal = JSON.parse(
        await pqSession.decryptLocalStringWithSession(
          null,
          mock.db.settings.get(READ_RECEIPT_WM_SETTING)!,
          "read-receipt-watermarks",
          { allowLegacyPlaintext: false },
        ),
      ) as Record<string, { contiguousRowId?: number }>;
      expect(wmFinal[`${bob.id}:relay`]?.contiguousRowId).toBe(baseRowId + 68);
    });
  }, 30000);

  it("Round-8 R6-3: unknownSendingReconcile retains entry past 12 consecutive DB probe failures without silent deletion, keeps row non-retryable sending, and recovers on 13th retrigger", async () => {
    const bobPeer = await makePeerWithBundle("Bob", "bob@example.test");
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobPeer.bundleStr, "Bob");
    });
    const relayWs = await connectRelayOnline(getStore, "wss://relay-r8-r63.example.test");
    // Fail initial send so outgoingTargetMapRef is populated for fast-retry
    const origSend = relayWs.send.bind(relayWs);
    relayWs.send = (data: string) => {
      origSend(data);
      const p = JSON.parse(data) as Record<string, unknown>;
      if (p.type === "send" && typeof p.msg_id === "string") {
        relayWs.send = origSend;
        queueMicrotask(() =>
          relayWs.emit({ type: "error", op: "send", msg_id: p.msg_id, code: "delivery_failed", message: "fail" }),
        );
      }
    };
    await act(async () => {
      await getStore().sendMessage(bob, "R8-R63-持久对账测试", undefined, { requiredChannel: "relay" });
    });
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)]?.some((m) => m.body === "R8-R63-持久对账测试" && m.status === "failed")).toBe(true),
    );
    const targetMsg = getStore().messages[String(bob.id)].find((m) => m.body === "R8-R63-持久对账测试")!;

    let blockProbes = true;
    let probeFailureCount = 0;
    let probeSuccessCount = 0;
    let lostOnce = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === targetMsg.id && args?.status === "sending" && !lostOnce) {
        lostOnce = true;
        await next(); // commit sending in DB, then lose IPC reply!
        throw new Error("IPC lost after sending commit");
      }
      if (cmd === "messages_list" && args?.contactId === bob.id) {
        if (blockProbes) {
          probeFailureCount += 1;
          throw new Error(`DB probe fail #${probeFailureCount}`);
        }
        probeSuccessCount += 1;
      }
      return next();
    };

    const sentBefore = relayWs.sent.filter((f) => f.type === "send").length;
    await act(async () => {
      await expect(getStore().retryMessage(targetMsg)).rejects.toThrow();
    });
    // Initial inline probe inside reserveMessageSendingStatus failed (#1), row MUST stay non-retryable "sending"
    expect(probeFailureCount).toBe(1);
    expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(sentBefore);
    expect(mock.db.messages.find((m) => m.id === targetMsg.id)?.status).toBe("sending");
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)].find((m) => m.id === targetMsg.id)?.status).toBe("sending"),
    );

    // Deterministically drive 12 MORE consecutive background probe failures (crossing old limit of 10 -> 11 -> 12!)
    // via real window `online` recovery triggers (retriggerUnknownSendingReconciles), and verify 15s slow-recovery timer scheduling!
    const setTimeoutSpy = vi.spyOn(globalThis, "setTimeout");
    try {
      for (let targetCount = 2; targetCount <= 13; targetCount++) {
        act(() => {
          window.dispatchEvent(new Event("online"));
        });
        await waitFor(() => expect(probeFailureCount).toBeGreaterThanOrEqual(targetCount), { timeout: 2000 });
      }
      expect(setTimeoutSpy.mock.calls.some((call) => call[1] === 15_000)).toBe(true);
    } finally {
      setTimeoutSpy.mockRestore();
    }
    // After 12+ background probe failures (past 10!), entry MUST still be retained (proven by 11th & 12th probes running),
    // slow-recovery toast emitted EXACTLY ONCE, and row MUST STILL remain non-retryable "sending" in BOTH DB & memory!
    expect(probeFailureCount).toBeGreaterThanOrEqual(13);
    expect(
      getStore().toasts.filter((t) => t.text.includes("部分消息状态尚未完成本地对账")),
    ).toHaveLength(1);
    expect(mock.db.messages.find((m) => m.id === targetMsg.id)?.status).toBe("sending");
    expect(getStore().messages[String(bob.id)].find((m) => m.id === targetMsg.id)?.status).toBe("sending");
    expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(sentBefore);

    // Now unblock DB probes (keeping counter interceptor active!) and trigger recovery via REAL refresh()!
    blockProbes = false;
    await act(async () => {
      await getStore().refresh();
    });
    await waitFor(
      () => {
        expect(mock.db.messages.find((m) => m.id === targetMsg.id)?.status).toBe("failed");
        expect(getStore().messages[String(bob.id)].find((m) => m.id === targetMsg.id)?.status).toBe("failed");
      },
      { timeout: 3000 },
    );
    expect(probeSuccessCount).toBeGreaterThanOrEqual(1);
    // Entry MUST be removed from unknownSendingReconcileRef after recovery: firing online again triggers 0 extra probes!
    const probesAfterRecover = probeSuccessCount;
    act(() => {
      window.dispatchEvent(new Event("online"));
    });
    await new Promise((r) => setTimeout(r, 80));
    expect(probeSuccessCount).toBe(probesAfterRecover);
    expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(sentBefore);
  }, 30000);

  it("Round-8 R6-6: real handleSelfSyncMessage pigeon-sync-contact delete AND direct joinRoomEndpoint group merge both bump convMutationSeqRef and block stale reconcileConversationFromDb", async () => {
    const bobPeer = await makePeerWithBundle("Bob", "bob@example.test");
    const bobFpr = bobPeer.fpr;
    const { roomSocketFactory, roomFetch, bringRoomOnline } = makeFlexibleRoomHarness({
      peers: [{ fpr: bobFpr, name: "Bob", pubkey: bobPeer.id.publicKey, bundle: bobPeer.bundleStr }],
      modeByHost: { "r8-r66-grp.example.test": "group" },
    });
    const { getStore } = await mountStore(undefined, { roomFetch, roomSocketFactory });
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobPeer.bundleStr, "Bob");
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    const relayWs = await connectRelayOnline(getStore, "wss://relay-r8-r66.example.test");

    // Part A: Real handleSelfSyncMessage pigeon-sync-contact delete during paused reconcileConversationFromDb ->
    //         Bob and Bob's messages MUST NEVER resurrect!
    const ts = Date.now() - 10_000;
    const encA = await pqSession.encryptLocalStringWithSession(null, "同步删联系人前失败消息A", "msg");
    mock.db.messages.push({
      id: 8601,
      contactId: bob.id,
      groupId: null,
      direction: "out",
      body: encA,
      msgId: "r866-fail-A",
      blocks: ["BA86"],
      signatureOk: true,
      status: "failed",
      senderFpr: myFpr,
      channel: "relay",
      endpointId: null,
      createdAt: ts + 1,
    });
    await act(async () => {
      await getStore().refresh();
    });
    const msgA = getStore().messages[String(bob.id)].find((m) => m.id === 8601)!;

    // Build genuine sealed self-sync contact delete payload
    const myBundle = await pqSession.buildBundleWithSession(null, {
      pgpPublic: getStore().identity!.publicKey,
      pgpFpr: myFpr,
    });
    const outerDelMsgId = "R866CDEL";
    const delSeal = await pqSession.sealV2WithActive(
      encodeSyncPayload({
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "peer_dev_r7_0001",
        action: "delete",
        fingerprint: bobFpr,
        updatedAt: Date.now() + 5000,
      }),
      myFpr,
      [{ fpr: myFpr, bundle: myBundle }],
      {
        bundle: myBundle,
        ctx: { roomId: selfSyncRoomId(myFpr), msgId: outerDelMsgId, recipients: [myFpr] },
        padBucket: false,
      },
    );
    const delBlocks = splitMessage(sealToBytes(delSeal), { msgId: outerDelMsgId }).map((b) => b.text);

    // Force replaced:false -> reconcileConversationFromDb, pause inside decryptLocalStringsBatchWithSession
    mock.db.messages.find((m) => m.id === 8601)!.status = "sent";
    const syncDelReconEntered = createDeferred<void>();
    const syncDelReconRelease = createDeferred<void>();
    let pausedSyncDel = false;
    const origDecBatch = pqSession.decryptLocalStringsBatchWithSession;
    const decSpy = vi.spyOn(pqSession, "decryptLocalStringsBatchWithSession").mockImplementation(async (h, items) => {
      if (!pausedSyncDel && items.some((it) => it.stored === encA)) {
        pausedSyncDel = true;
        syncDelReconEntered.resolve();
        await syncDelReconRelease.promise;
      }
      return origDecBatch(h, items);
    });

    const replacePromise = getStore().replaceUndeliveredMessage(msgA, "不应复活已同步删除联系人");
    await syncDelReconEntered.promise;
    await act(async () => {
      relayWs.emit({
        type: "sync_message",
        from_device_id: "peer_dev_r7_0001",
        msg_id: outerDelMsgId,
        blocks: delBlocks,
        queue_id: 8609,
      });
    });
    await waitFor(() => expect(getStore().contacts.some((c) => c.id === bob.id)).toBe(false));
    await act(async () => {
      syncDelReconRelease.resolve();
      await replacePromise;
    });
    decSpy.mockRestore();
    expect(getStore().contacts.some((c) => c.id === bob.id)).toBe(false);
    expect(getStore().messages[String(bob.id)]).toBeUndefined();

    // Part B: Direct merge path (joinRoomEndpoint merging freshly persisted group message into messagesRef.current[gid])
    //         concurrently interleaved with paused reconcileConversationFromDb -> newly merged message survives!
    await act(async () => {
      bob = await getStore().addContactFromKey(bobPeer.bundleStr, "Bob");
    });
    await act(async () => {
      await getStore().joinRoomEndpoint({
        url: "https://r8-r66-grp.example.test",
        secret: "",
        alias: "R8-GRP",
      });
    });
    const grpEp = getStore().roomEndpoints.find((e) => e.url.includes("r8-r66-grp.example.test"))!;
    const gid = grpEp.groupId!;
    await bringRoomOnline("r8-r66-grp.example.test", myFpr, getStore().identity!.publicKey);
    await waitFor(() => expect(getStore().roomRuntimes[grpEp.id]?.status).toBe("online"));
    const encGrpFail = await pqSession.encryptLocalStringWithSession(null, "群内失败旧消息", "msg");
    mock.db.messages.push({
      id: 8610,
      contactId: null,
      groupId: gid,
      direction: "out",
      body: encGrpFail,
      msgId: "r866-grp-fail",
      blocks: ["BG1"],
      signatureOk: true,
      status: "failed",
      senderFpr: myFpr,
      channel: "room",
      endpointId: grpEp.id,
      createdAt: ts + 10,
    });
    await act(async () => {
      await getStore().refresh();
    });
    // Ensure group has Bob in members so group replace can proceed to DB message_replace
    const grpObj = mock.db.groups.find((g) => g.id === gid)!;
    if (!grpObj.members.includes(bobFpr)) grpObj.members.push(bobFpr);
    await act(async () => {
      await getStore().refresh();
    });
    const grpFailMsg = getStore().messages[gid].find((m) => m.id === 8610)!;
    // Force replaced:false -> reconcileConversationFromDb(gid, focusRowId=8610)
    mock.db.messages.find((m) => m.id === 8610)!.status = "sent";
    const grpReconEntered = createDeferred<void>();
    const grpReconRelease = createDeferred<void>();
    let pausedGrpRecon = false;
    const decSpy2 = vi.spyOn(pqSession, "decryptLocalStringsBatchWithSession").mockImplementation(async (h, items) => {
      if (!pausedGrpRecon && items.some((it) => it.stored === encGrpFail)) {
        pausedGrpRecon = true;
        grpReconEntered.resolve();
        await grpReconRelease.promise;
      }
      return origDecBatch(h, items);
    });
    // Online room replace hits message_replace -> replaced:false -> reconcileConversationFromDb(gid, focusRowId=8610)!
    const grpRepPromise = getStore().replaceUndeliveredMessage(grpFailMsg, "替换群消息");
    await grpReconEntered.promise;
    // While reconcile is paused with stale snapshot [8610], push a brand-new group message 8611 into DB
    // and invoke joinRoomEndpoint (direct merge path at store.tsx:14952!) to merge 8611 into messagesRef[gid]!
    const encMergedNew = await pqSession.encryptLocalStringWithSession(null, "重连直接合并的新群消息", "msg");
    mock.db.messages.push({
      id: 8611,
      contactId: null,
      groupId: gid,
      direction: "in",
      body: encMergedNew,
      msgId: "r866-grp-merged-8611",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: bobFpr,
      channel: "room",
      endpointId: grpEp.id,
      createdAt: ts + 20,
    });
    await act(async () => {
      await getStore().joinRoomEndpoint({
        url: "https://r8-r66-grp.example.test",
        secret: "",
        alias: "R8-GRP",
      });
    });
    expect(getStore().messages[gid].some((m) => m.id === 8611)).toBe(true);
    await act(async () => {
      grpReconRelease.resolve();
      await grpRepPromise;
    });
    decSpy2.mockRestore();
    // Stale reconcile MUST NOT overwrite direct-merged message 8611!
    expect(getStore().messages[gid].some((m) => m.id === 8611 && m.body === "重连直接合并的新群消息")).toBe(true);
  }, 30000);

  it("Round-8 R6-9: strict contiguousRowId stops at 1 on [1, 3] gap with ackedAboveRanges=[[3,3]], never re-sends 3 across unlock, sends 2 when it arrives and closes gap to contiguousRowId=3", async () => {
    // Part 1: Pure CRDT unit assertions (gap stop, out-of-order merge commutativity, strict validation)
    const wm13 = advanceReceiptWatermarkWithSentRows(undefined, [
      { id: 1, createdAt: 100 },
      { id: 3, createdAt: 300 },
    ]);
    expect(wm13.contiguousRowId).toBe(1);
    expect(wm13.ackedAboveRanges).toEqual([[3, 3]]);
    expect(isMessageAfterReceiptWatermark({ id: 1, createdAt: 100 }, wm13)).toBe(false);
    expect(isMessageAfterReceiptWatermark({ id: 2, createdAt: 200 }, wm13)).toBe(true);
    expect(isMessageAfterReceiptWatermark({ id: 3, createdAt: 300 }, wm13)).toBe(false);

    const wm2Only = advanceReceiptWatermarkWithSentRows(undefined, [{ id: 2, createdAt: 200 }]);
    expect(wm2Only.contiguousRowId).toBe(0);
    expect(wm2Only.ackedAboveRanges).toEqual([[2, 2]]);
    const mergedAB = maxReceiptWatermark(wm13, wm2Only)!;
    const mergedBA = maxReceiptWatermark(wm2Only, wm13)!;
    expect(mergedAB.contiguousRowId).toBe(3);
    expect(mergedAB.ackedAboveRanges).toBeUndefined();
    expect(mergedBA.contiguousRowId).toBe(3);
    expect(mergedBA.ackedAboveRanges).toBeUndefined();
    expect(() =>
      parseReceiptWatermarksStrict(
        JSON.stringify({ "1:relay": { lastReadCreatedAt: 100, lastReadMsgId: 1, contiguousRowId: 1, ackedAboveRanges: [[5, 3]] } }),
      ),
    ).toThrow("read_receipt_watermarks_invalid_ranges");

    // Part 2: End-to-end StoreProvider reproduction of GPT counterexample [1, 3] -> unlock -> arrival of 2 -> contiguousRowId=3!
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
    const decodeReceiptIds = async (frames: Array<Record<string, unknown>>): Promise<string[]> => {
      await pgp.unlockIdentity(bobId.privateKey, "");
      const out: string[] = [];
      try {
        for (const f of frames) {
          const parsed = parseBlocks((f.blocks as string[]).join("\n\n"));
          const asm = assemble(parsed.blocks);
          const dec = await pgp.decryptFrom(asm.binary!, alicePub);
          const txt = pgp.decodePgpContext(dec.text).text;
          out.push(...(JSON.parse(txt.slice(txt.indexOf("{"))) as { msgIds: string[] }).msgIds);
        }
      } finally {
        await pgp.unlockIdentity(getStore().identity!.privateKey, PASS);
      }
      return out;
    };

    Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const relayWs = await connectRelayOnline(getStore, "wss://relay-r8-r69.example.test");
    const T = Date.now() - 20_000;

    // Seed candidate IDs [1, 3] (gap at ID 2!)
    mock.db.messages.push(
      {
        id: 1,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: "间隙测试-1",
        msgId: "gap-m-1",
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "relay",
        endpointId: null,
        createdAt: T + 100,
      },
      {
        id: 3,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: "间隙测试-3",
        msgId: "gap-m-3",
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "relay",
        endpointId: null,
        createdAt: T + 300,
      },
    );
    await act(async () => {
      await getStore().refresh();
      getStore().setView({ type: "chat", contactId: bob.id });
    });
    await waitFor(() => expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(1));
    expect(await decodeReceiptIds(relayWs.sent.filter((f) => f.type === "send"))).toEqual(["gap-m-1", "gap-m-3"]);

    // Assert persisted DB watermark STOPS at contiguousRowId === 1 (NOT 3!) with ackedAboveRanges === [[3, 3]]!
    await waitFor(async () => {
      const raw = mock.db.settings.get(READ_RECEIPT_WM_SETTING);
      expect(raw).toBeTruthy();
      const wmMap = JSON.parse(
        await pqSession.decryptLocalStringWithSession(null, raw!, "read-receipt-watermarks", {
          allowLegacyPlaintext: false,
        }),
      ) as Record<string, { contiguousRowId?: number; ackedAboveRanges?: Array<[number, number]> }>;
      expect(wmMap[`${bob.id}:relay`]?.contiguousRowId).toBe(1);
      expect(wmMap[`${bob.id}:relay`]?.ackedAboveRanges).toEqual([[3, 3]]);
    });

    // Lock & unlock -> reconnect -> reopen chat -> span FULL >600ms debounce window -> IDs 1 & 3 MUST NOT re-send!
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const relayWs2 = await connectRelayOnline(getStore, "wss://relay-r8-r69.example.test");
    await act(async () => {
      getStore().setView({ type: "chat", contactId: bob.id });
    });
    await new Promise((r) => setTimeout(r, 750));
    expect(relayWs2.sent.filter((f) => f.type === "send").length).toBe(0);

    // Section 3 extra round-trip: insert id=5 (ts=T+500) then id=4 (ts=T+250, lower ts than T+500, leaving gap at 2 & 3? Wait: insert 5 first -> ackedAboveRanges=[[3,3],[5,5]], then insert 4 with lower ts -> ONLY ackedAboveRanges changes to [[3,5]] while contiguousRowId=1, lastReadCreatedAt=T+500, lastReadMsgId=5 stay UNCHANGED!)
    mock.db.messages.push({
      id: 5,
      contactId: bob.id,
      groupId: null,
      direction: "in",
      body: "跨洞消息-5",
      msgId: "gap-m-5",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: bobFpr,
      channel: "relay",
      endpointId: null,
      createdAt: T + 500,
    });
    await act(async () => {
      await getStore().refresh();
    });
    await waitFor(() => expect(relayWs2.sent.filter((f) => f.type === "send").length).toBe(1));
    expect(await decodeReceiptIds(relayWs2.sent.filter((f) => f.type === "send"))).toEqual(["gap-m-5"]);
    await waitFor(async () => {
      const raw = mock.db.settings.get(READ_RECEIPT_WM_SETTING);
      const wmMap = JSON.parse(
        await pqSession.decryptLocalStringWithSession(null, raw!, "read-receipt-watermarks", {
          allowLegacyPlaintext: false,
        }),
      ) as Record<string, { contiguousRowId?: number; ackedAboveRanges?: Array<[number, number]>; lastReadCreatedAt: number; lastReadMsgId: number }>;
      expect(wmMap[`${bob.id}:relay`]?.contiguousRowId).toBe(1);
      expect(wmMap[`${bob.id}:relay`]?.ackedAboveRanges).toEqual([[3, 3], [5, 5]]);
      expect(wmMap[`${bob.id}:relay`]?.lastReadCreatedAt).toBe(T + 500);
      expect(wmMap[`${bob.id}:relay`]?.lastReadMsgId).toBe(5);
    });

    // Now insert id=4 with LOWER ts (T+250): contiguousRowId (1), lastReadCreatedAt (T+500), lastReadMsgId (5) ALL stay unchanged; ONLY ackedAboveRanges changes to [[3, 5]] and MUST persist!
    relayWs2.sent.length = 0;
    mock.db.messages.push({
      id: 4,
      contactId: bob.id,
      groupId: null,
      direction: "in",
      body: "仅区间变更-4",
      msgId: "gap-m-4",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: bobFpr,
      channel: "relay",
      endpointId: null,
      createdAt: T + 250,
    });
    await act(async () => {
      await getStore().refresh();
    });
    await waitFor(() => expect(relayWs2.sent.filter((f) => f.type === "send").length).toBe(1));
    expect(await decodeReceiptIds(relayWs2.sent.filter((f) => f.type === "send"))).toEqual(["gap-m-4"]);
    await waitFor(async () => {
      const raw = mock.db.settings.get(READ_RECEIPT_WM_SETTING);
      const wmMap = JSON.parse(
        await pqSession.decryptLocalStringWithSession(null, raw!, "read-receipt-watermarks", {
          allowLegacyPlaintext: false,
        }),
      ) as Record<string, { contiguousRowId?: number; ackedAboveRanges?: Array<[number, number]>; lastReadCreatedAt: number; lastReadMsgId: number }>;
      expect(wmMap[`${bob.id}:relay`]?.contiguousRowId).toBe(1);
      expect(wmMap[`${bob.id}:relay`]?.ackedAboveRanges).toEqual([[3, 5]]);
      expect(wmMap[`${bob.id}:relay`]?.lastReadCreatedAt).toBe(T + 500);
      expect(wmMap[`${bob.id}:relay`]?.lastReadMsgId).toBe(5);
    });

    // Now ID 2 arrives -> receipt IS sent for EXACTLY ID 2, and watermark absorbs [[3, 5]] to close gap to contiguousRowId === 5!
    relayWs2.sent.length = 0;
    mock.db.messages.push({
      id: 2,
      contactId: bob.id,
      groupId: null,
      direction: "in",
      body: "补齐间隙-2",
      msgId: "gap-m-2",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: bobFpr,
      channel: "relay",
      endpointId: null,
      createdAt: T + 200,
    });
    await act(async () => {
      await getStore().refresh();
    });
    await waitFor(() => expect(relayWs2.sent.filter((f) => f.type === "send").length).toBe(1));
    expect(await decodeReceiptIds(relayWs2.sent.filter((f) => f.type === "send"))).toEqual(["gap-m-2"]);

    await waitFor(async () => {
      const raw = mock.db.settings.get(READ_RECEIPT_WM_SETTING);
      const wmMap = JSON.parse(
        await pqSession.decryptLocalStringWithSession(null, raw!, "read-receipt-watermarks", {
          allowLegacyPlaintext: false,
        }),
      ) as Record<string, { contiguousRowId?: number; ackedAboveRanges?: Array<[number, number]> }>;
      expect(wmMap[`${bob.id}:relay`]?.contiguousRowId).toBe(5);
      expect(wmMap[`${bob.id}:relay`]?.ackedAboveRanges).toBeUndefined();
    });
  }, 30000);

  it("Round-9 R8-1a: in-flight B added while A probe is paused auto-reconciles with ZERO external events; stale probe never overwrites newer sent ACK; provably-unsent row recovers across PENDING_SENT_COMMITS_DIRTY while ACKed row stays protected", async () => {
    const bobPeer = await makePeerWithBundle("Bob", "bob-r81a@example.test");
    const carolPeer = await makePeerWithBundle("Carol", "carol-r81a@example.test");
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice-r81a@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    let carol!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobPeer.bundleStr, "Bob");
      carol = await getStore().addContactFromKey(carolPeer.bundleStr, "Carol");
    });
    const relayWs = await connectRelayOnline(getStore, "wss://relay-r9-r81a.example.test");

    // Seed 3 failed fast-retry messages: A (Bob), B (Carol), C (Bob for stale-probe-vs-ACK test)
    const sendAndFail = async (contact: Contact, text: string): Promise<Message> => {
      const origSend = relayWs.send.bind(relayWs);
      relayWs.send = (data: string) => {
        origSend(data);
        const p = JSON.parse(data) as Record<string, unknown>;
        if (p.type === "send" && typeof p.msg_id === "string") {
          relayWs.send = origSend;
          queueMicrotask(() =>
            relayWs.emit({ type: "error", op: "send", msg_id: p.msg_id, code: "delivery_failed", message: "fail" }),
          );
        }
      };
      await act(async () => {
        await getStore().sendMessage(contact, text, undefined, { requiredChannel: "relay" });
      });
      await waitFor(() =>
        expect(getStore().messages[String(contact.id)]?.some((m) => m.body === text && m.status === "failed")).toBe(true),
      );
      return getStore().messages[String(contact.id)].find((m) => m.body === text)!;
    };

    const msgA = await sendAndFail(bob, "R9-R81A-MsgA");
    const msgB = await sendAndFail(carol, "R9-R81A-MsgB");
    const msgC = await sendAndFail(bob, "R9-R81A-MsgC");

    // --- Sub-scenario 1: Pause A's background DB probe -> insert B in-flight -> release A -> ZERO external events -> B auto-reconciles! ---
    const pauseAProbe = createDeferred<void>();
    let aProbePaused = false;
    let aLostOnce = false;
    let aInitialInlineFailed = false;
    let bLostOnce = false;
    let bInitialInlineFailed = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === msgA.id && args?.status === "sending" && !aLostOnce) {
        aLostOnce = true;
        await next();
        throw new Error("A lost sending reply");
      }
      if (cmd === "messages_list" && args?.contactId === bob.id && aLostOnce && !aInitialInlineFailed) {
        aInitialInlineFailed = true;
        throw new Error("A initial inline probe fail");
      }
      if (cmd === "messages_list" && args?.contactId === bob.id && aInitialInlineFailed && !aProbePaused) {
        aProbePaused = true;
        await pauseAProbe.promise;
        return next();
      }
      if (cmd === "message_set_status" && args?.id === msgB.id && args?.status === "sending" && !bLostOnce) {
        bLostOnce = true;
        await next();
        throw new Error("B lost sending reply");
      }
      if (cmd === "messages_list" && args?.contactId === carol.id && bLostOnce && !bInitialInlineFailed) {
        bInitialInlineFailed = true;
        throw new Error("B initial inline probe fail");
      }
      return next();
    };

    const sendsBefore = relayWs.sent.filter((f) => f.type === "send").length;
    await act(async () => {
      await expect(getStore().retryMessage(msgA)).rejects.toThrow();
    });
    // Wait until A's scheduled background reconcile pass enters messages_list and pauses!
    await waitFor(() => expect(aProbePaused).toBe(true), { timeout: 2000 });

    // While A's pass is in-flight, B fails reservation + inline probe and enters the SAME unknownSendingReconcileRef Map!
    await act(async () => {
      await expect(getStore().retryMessage(msgB)).rejects.toThrow();
    });
    expect(mock.db.messages.find((m) => m.id === msgB.id)?.status).toBe("sending");
    expect(getStore().messages[String(carol.id)].find((m) => m.id === msgB.id)?.status).toBe("sending");

    // Release A's paused probe and do NOT dispatch any online / refresh / visibilitychange event!
    pauseAProbe.resolve();
    await waitFor(
      () => {
        expect(mock.db.messages.find((m) => m.id === msgA.id)?.status).toBe("failed");
        expect(getStore().messages[String(bob.id)].find((m) => m.id === msgA.id)?.status).toBe("failed");
        expect(mock.db.messages.find((m) => m.id === msgB.id)?.status).toBe("failed");
        expect(getStore().messages[String(carol.id)].find((m) => m.id === msgB.id)?.status).toBe("failed");
      },
      { timeout: 3000 },
    );
    expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(sendsBefore);

    // --- Sub-scenario 2: Stale probe returning "failed" arrives AFTER newer "sent" ACK -> MUST NOT overwrite "sent"! ---
    const pauseCProbe = createDeferred<void>();
    let cProbePaused = false;
    let cLostOnce = false;
    let cInlineFailed = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === msgC.id && args?.status === "sending" && !cLostOnce) {
        cLostOnce = true;
        await next();
        throw new Error("C lost sending reply");
      }
      if (cmd === "messages_list" && args?.contactId === bob.id && cLostOnce && !cInlineFailed) {
        cInlineFailed = true;
        throw new Error("C initial inline probe fail");
      }
      if (cmd === "messages_list" && args?.contactId === bob.id && cInlineFailed && !cProbePaused) {
        cProbePaused = true;
        // Capture stale snapshot showing failed BEFORE newer sent ACK arrives!
        const staleRows = (await next()) as Message[];
        const staleWithFailed = staleRows.map((r) => (r.id === msgC.id ? { ...r, status: "failed" as const } : r));
        await pauseCProbe.promise;
        return staleWithFailed;
      }
      return next();
    };
    await act(async () => {
      await expect(getStore().retryMessage(msgC)).rejects.toThrow();
    });
    await waitFor(() => expect(cProbePaused).toBe(true), { timeout: 2000 });
    // Now a newer ACK advances msgC to "sent" in DB & memory while the stale probe (which captured "failed") is paused!
    mock.db.messages.find((m) => m.id === msgC.id)!.status = "sent";
    await act(async () => {
      await getStore().refresh();
    });
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)].find((m) => m.id === msgC.id)?.status).toBe("sent"),
    );
    expect(mock.db.messages.find((m) => m.id === msgC.id)?.status).toBe("sent");
    // Release stale probe returning "failed" -> MUST NOT overwrite "sent" in memory or DB!
    pauseCProbe.resolve();
    await new Promise((r) => setTimeout(r, 150));
    expect(getStore().messages[String(bob.id)].find((m) => m.id === msgC.id)?.status).toBe("sent");
    expect(mock.db.messages.find((m) => m.id === msgC.id)?.status).toBe("sent");

    // --- Sub-scenario 3: Lock with PENDING_SENT_COMMITS_DIRTY protecting message Y while provably-unsent unknownSending X recovers cleanly! ---
    const msgY = await sendAndFail(carol, "R9-R81A-ProtectedY");
    // Put Y in DB "sending" WITHOUT unsent proof, and set PENDING_SENT_COMMITS_DIRTY = "1"
    const dbY = mock.db.messages.find((m) => m.id === msgY.id)!;
    dbY.status = "sending";
    mock.db.settings.set("pigeon_pending_sent_dirty_v1", "1");

    // Put msgA into unknownSendingReconcile (provably unsent -> writes encrypted unsent proof!) and keep probes failing
    let aLostAgain = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === msgA.id && args?.status === "sending" && !aLostAgain) {
        aLostAgain = true;
        await next();
        throw new Error("A lost sending reply 2");
      }
      if (cmd === "messages_list" && args?.contactId === bob.id && aLostAgain) {
        throw new Error("A probe blocked until lock");
      }
      return next();
    };
    await act(async () => {
      await expect(getStore().retryMessage(msgA)).rejects.toThrow();
    });
    // Wait briefly so async encrypted unsent proof persists to localStorage
    await waitFor(() => expect(localStorage.getItem("pigeon_unsent_sending_proof_v1")).toBeTruthy());

    invokeInterceptor = null;
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    // Y (no unsent proof, protected by PENDING_SENT_COMMITS_DIRTY) MUST STAY "sending" (anti-resend intact!)
    expect(mock.db.messages.find((m) => m.id === msgY.id)?.status).toBe("sending");
    expect(getStore().messages[String(carol.id)].find((m) => m.id === msgY.id)?.status).toBe("sending");
    // X / msgA (provably never sent over network) safely recovers to "failed"!
    expect(mock.db.messages.find((m) => m.id === msgA.id)?.status).toBe("failed");
    expect(getStore().messages[String(bob.id)].find((m) => m.id === msgA.id)?.status).toBe("failed");
  }, 30000);

  it("Round-9 R8-1b: initial probe sees DB sending but revert write fails 13 consecutive times (past old 12-attempt deferred limit) -> single-writer keeps entry, emits toast once, and recovers on 14th with 0 extra sends", async () => {
    const bobPeer = await makePeerWithBundle("Bob", "bob-r81b@example.test");
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice-r81b@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobPeer.bundleStr, "Bob");
    });
    const relayWs = await connectRelayOnline(getStore, "wss://relay-r9-r81b.example.test");

    const origSend = relayWs.send.bind(relayWs);
    relayWs.send = (data: string) => {
      origSend(data);
      const p = JSON.parse(data) as Record<string, unknown>;
      if (p.type === "send" && typeof p.msg_id === "string") {
        relayWs.send = origSend;
        queueMicrotask(() =>
          relayWs.emit({ type: "error", op: "send", msg_id: p.msg_id, code: "delivery_failed", message: "fail" }),
        );
      }
    };
    await act(async () => {
      await getStore().sendMessage(bob, "R9-R81B-回退写失败13次", undefined, { requiredChannel: "relay" });
    });
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)]?.some((m) => m.body === "R9-R81B-回退写失败13次" && m.status === "failed")).toBe(true),
    );
    const targetMsg = getStore().messages[String(bob.id)].find((m) => m.body === "R9-R81B-回退写失败13次")!;

    let lostSendingOnce = false;
    let failRevertWrites = true;
    let revertWriteFailures = 0;
    let revertWriteSuccesses = 0;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === targetMsg.id && args?.status === "sending" && !lostSendingOnce) {
        lostSendingOnce = true;
        await next(); // commit sending in DB, then lose IPC reply!
        throw new Error("IPC lost after sending commit");
      }
      // messages_list SUCCEEDS (sees DB "sending"!), ONLY revert message_set_status("failed") fails!
      if (cmd === "message_set_status" && args?.id === targetMsg.id && args?.status === "failed") {
        if (failRevertWrites) {
          revertWriteFailures += 1;
          throw new Error(`revert DB write fail #${revertWriteFailures}`);
        }
        revertWriteSuccesses += 1;
      }
      return next();
    };

    const sendsBefore = relayWs.sent.filter((f) => f.type === "send").length;
    await act(async () => {
      await expect(getStore().retryMessage(targetMsg)).rejects.toThrow();
    });
    // Initial inline probe succeeded (saw DB "sending") and inline revert failed (#1), handed off to single-writer unknownSendingReconcile!
    expect(revertWriteFailures).toBe(1);
    expect(mock.db.messages.find((m) => m.id === targetMsg.id)?.status).toBe("sending");
    expect(getStore().messages[String(bob.id)].find((m) => m.id === targetMsg.id)?.status).toBe("sending");

    // Drive 12 MORE consecutive revert write failures (total 13 failures, past old 12-attempt deferredMessageStatusRef deletion cap!)
    for (let targetFailures = 2; targetFailures <= 13; targetFailures++) {
      act(() => {
        window.dispatchEvent(new Event("online"));
      });
      await waitFor(() => expect(revertWriteFailures).toBeGreaterThanOrEqual(targetFailures), { timeout: 2000 });
    }
    expect(revertWriteFailures).toBeGreaterThanOrEqual(13);
    expect(
      getStore().toasts.filter((t) => t.text.includes("部分消息状态尚未完成本地对账")),
    ).toHaveLength(1);
    expect(mock.db.messages.find((m) => m.id === targetMsg.id)?.status).toBe("sending");
    expect(getStore().messages[String(bob.id)].find((m) => m.id === targetMsg.id)?.status).toBe("sending");
    expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(sendsBefore);

    // Unblock revert write on 14th attempt and trigger via real refresh() -> DB & memory return to "failed", 0 extra network sends!
    failRevertWrites = false;
    await act(async () => {
      await getStore().refresh();
    });
    await waitFor(
      () => {
        expect(mock.db.messages.find((m) => m.id === targetMsg.id)?.status).toBe("failed");
        expect(getStore().messages[String(bob.id)].find((m) => m.id === targetMsg.id)?.status).toBe("failed");
      },
      { timeout: 3000 },
    );
    expect(revertWriteSuccesses).toBe(1);
    expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(sendsBefore);
    // Map is cleanly emptied after recovery
    act(() => {
      window.dispatchEvent(new Event("online"));
    });
    await new Promise((r) => setTimeout(r, 80));
    expect(revertWriteSuccesses).toBe(1);
  }, 30000);

  it("Round-9 R8-2: 8193 non-adjacent singleton ranges + DB/dirty merge crossing 8192->8193 round-trips with ZERO corruption, preserves second contact, zero resends, and closes gap id=3", async () => {
    const bobPeer = await makePeerWithBundle("Bob", "bob-r82@example.test");
    const carolPeer = await makePeerWithBundle("Carol", "carol-r82@example.test");
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice-r82@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    let carol!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobPeer.bundleStr, "Bob");
      carol = await getStore().addContactFromKey(carolPeer.bundleStr, "Carol");
    });

    // Construct DB watermark with 8192 non-adjacent singleton ranges [2,2], [4,4], ..., [16384,16384] for Bob + Carol contiguousRowId=10,
    // AND an encrypted dirty backup adding the 8193rd range [16386,16386] so unlock merges 8192 -> 8193!
    const ranges8192: Array<[number, number]> = [];
    for (let i = 1; i <= 8192; i += 1) {
      ranges8192.push([i * 2, i * 2]);
    }
    const dbWmObj = {
      [`${bob.id}:relay`]: {
        contiguousRowId: 0,
        ackedAboveRanges: ranges8192,
        lastReadCreatedAt: 1700000000000 + 16384,
        lastReadMsgId: 16384,
      },
      [`${carol.id}:relay`]: {
        contiguousRowId: 10,
        lastReadCreatedAt: 1700000000000 + 10,
        lastReadMsgId: 10,
      },
    };
    const dirtyWmObj = {
      [`${bob.id}:relay`]: {
        contiguousRowId: 0,
        ackedAboveRanges: [[16386, 16386] as [number, number]],
        lastReadCreatedAt: 1700000000000 + 16386,
        lastReadMsgId: 16386,
      },
    };
    // Verify pure strict parser accepts 8193 ranges losslessly and still rejects malformed/unsorted/overlapping ranges
    const mergedPure = maxReceiptWatermark(dbWmObj[`${bob.id}:relay`], dirtyWmObj[`${bob.id}:relay`])!;
    expect(mergedPure.contiguousRowId).toBe(0);
    expect(mergedPure.ackedAboveRanges).toHaveLength(8193);
    const parsed8193 = parseReceiptWatermarksStrict(JSON.stringify({ [`${bob.id}:relay`]: mergedPure }));
    expect(parsed8193[`${bob.id}:relay`].ackedAboveRanges).toHaveLength(8193);
    expect(() =>
      parseReceiptWatermarksStrict(
        JSON.stringify({ [`${bob.id}:relay`]: { contiguousRowId: 0, ackedAboveRanges: [[4, 4], [2, 2]], lastReadCreatedAt: 1, lastReadMsgId: 4 } }),
      ),
    ).toThrow("read_receipt_watermarks_invalid_ranges");

    // Persist DB (8192) + dirty backup (8193rd), plus sample Bob messages at id=2, 4, 16386 (already acked) and Carol id=10 (already acked)
    const dbEnc = await pqSession.encryptLocalStringWithSession(null, JSON.stringify(dbWmObj), "read-receipt-watermarks");
    const dirtyEnc = await pqSession.encryptLocalStringWithSession(null, JSON.stringify(dirtyWmObj), "read-receipt-watermarks");
    mock.db.settings.set(READ_RECEIPT_WM_SETTING, dbEnc);
    localStorage.setItem("pigeon_read_receipt_wm_dirty_v1", dirtyEnc);

    const T = 1700000000000;
    for (const id of [2, 4, 16386]) {
      mock.db.messages.push({
        id,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: `sparse-bob-${id}`,
        msgId: `sparse-bob-${id}`,
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobPeer.fpr,
        channel: "relay",
        endpointId: null,
        createdAt: T + id,
      });
    }
    mock.db.messages.push({
      id: 10,
      contactId: carol.id,
      groupId: null,
      direction: "in",
      body: "carol-10",
      msgId: "carol-10",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: carolPeer.fpr,
      channel: "relay",
      endpointId: null,
      createdAt: T + 10,
    });

    // Lock & unlock -> DB + dirty MUST merge cleanly to 8193 ranges, persist back to DB with ZERO corruption!
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    await waitFor(async () => {
      const persisted = mock.db.settings.get(READ_RECEIPT_WM_SETTING);
      expect(persisted).toBeTruthy();
      const plain = await pqSession.decryptLocalStringWithSession(null, persisted!, "read-receipt-watermarks", {
        allowLegacyPlaintext: false,
      });
      const map = parseReceiptWatermarksStrict(plain);
      expect(map[`${bob.id}:relay`]?.ackedAboveRanges).toHaveLength(8193);
      expect(map[`${carol.id}:relay`]?.contiguousRowId).toBe(10);
    });
    expect(localStorage.getItem("pigeon_read_receipt_wm_dirty_v1")).toBeNull();

    // Reconnect & open Bob + Carol chats across FULL >600ms debounce -> ZERO duplicate receipts!
    const relayWs = await connectRelayOnline(getStore, "wss://relay-r9-r82.example.test");
    await act(async () => {
      getStore().setView({ type: "chat", contactId: bob.id });
    });
    await new Promise((r) => setTimeout(r, 750));
    expect(relayWs.sent.filter((f) => f.type === "send")).toHaveLength(0);

    await act(async () => {
      getStore().setView({ type: "chat", contactId: carol.id });
    });
    await new Promise((r) => setTimeout(r, 750));
    expect(relayWs.sent.filter((f) => f.type === "send")).toHaveLength(0);

    // Now insert gap id=3 for Bob -> receipt IS sent for id=3, merging [2,2]+[3,3]+[4,4] into [2,4] (8192 ranges)!
    mock.db.messages.push({
      id: 3,
      contactId: bob.id,
      groupId: null,
      direction: "in",
      body: "gap-bob-3",
      msgId: "sparse-bob-3",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: bobPeer.fpr,
      channel: "relay",
      endpointId: null,
      createdAt: T + 3,
    });
    await act(async () => {
      await getStore().refresh();
      getStore().setView({ type: "chat", contactId: bob.id });
    });
    await waitFor(() => expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(1), { timeout: 3000 });
    await waitFor(async () => {
      const persisted = mock.db.settings.get(READ_RECEIPT_WM_SETTING);
      const plain = await pqSession.decryptLocalStringWithSession(null, persisted!, "read-receipt-watermarks", {
        allowLegacyPlaintext: false,
      });
      const map = parseReceiptWatermarksStrict(plain);
      expect(map[`${bob.id}:relay`]?.contiguousRowId).toBe(0);
      expect(map[`${bob.id}:relay`]?.ackedAboveRanges).toHaveLength(8192);
      expect(map[`${bob.id}:relay`]?.ackedAboveRanges?.[0]).toEqual([2, 4]);
      expect(map[`${carol.id}:relay`]?.contiguousRowId).toBe(10);
    });
  }, 30000);

  it("Round-9 R8-3: legacy numeric contact key upgrade never suppresses post-upgrade lower-ts row id=4, never resends pre-upgrade 1..3, and isolates E1/E2 room endpoints", async () => {
    const bobId = await pgp.generateIdentity({ name: "BobR83", email: "bob-r83@example.test", passphrase: "" });
    const bobFpr = normalizeFpr(bobId.fingerprint);
    const { roomSocketFactory, roomFetch, bringRoomOnline } = makeFlexibleRoomHarness({
      peers: [{ fpr: bobFpr, name: "BobR83", pubkey: bobId.publicKey }],
    });
    const { getStore } = await mountStore(undefined, { roomSocketFactory, roomFetch });
    await act(async () => {
      await getStore().createIdentity({ name: "AliceR83", email: "alice-r83@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "BobR83");
    });
    const alicePub = getStore().identity!.publicKey;
    const decodeReceiptIds = async (frames: Array<Record<string, unknown>>): Promise<string[]> => {
      await pgp.unlockIdentity(bobId.privateKey, "");
      const out: string[] = [];
      try {
        for (const f of frames) {
          const parsed = parseBlocks((f.blocks as string[]).join("\n\n"));
          const asm = assemble(parsed.blocks);
          const dec = await pgp.decryptFrom(asm.binary!, alicePub);
          const txt = pgp.decodePgpContext(dec.text).text;
          out.push(...(JSON.parse(txt.slice(txt.indexOf("{"))) as { msgIds: string[] }).msgIds);
        }
      } finally {
        await pgp.unlockIdentity(getStore().identity!.privateKey, PASS);
      }
      return out;
    };

    // Seed authentic pre-upgrade legacy numeric key ONLY: { [bob.id]: { lastReadCreatedAt: 300, lastReadMsgId: 3 } }
    // and pre-upgrade DB rows id=1..3 (ts=100..300)
    const legacyEnc = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({ [String(bob.id)]: { lastReadCreatedAt: 300, lastReadMsgId: 3 } }),
      "read-receipt-watermarks",
    );
    mock.db.settings.set(READ_RECEIPT_WM_SETTING, legacyEnc);
    mock.db.messages.push(
      { id: 1, contactId: bob.id, groupId: null, direction: "in", body: "old-1", msgId: "leg-m-1", blocks: [], signatureOk: true, status: "local", senderFpr: bobFpr, channel: "relay", endpointId: null, createdAt: 100 },
      { id: 2, contactId: bob.id, groupId: null, direction: "in", body: "old-2", msgId: "leg-m-2", blocks: [], signatureOk: true, status: "local", senderFpr: bobFpr, channel: "relay", endpointId: null, createdAt: 200 },
      { id: 3, contactId: bob.id, groupId: null, direction: "in", body: "old-3", msgId: "leg-m-3", blocks: [], signatureOk: true, status: "local", senderFpr: bobFpr, channel: "relay", endpointId: null, createdAt: 300 },
    );

    // Unlock -> upgrades legacy key with legacyCutoffRowId=3 (NOT contiguousRowId=3!)
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    await waitFor(async () => {
      const raw = mock.db.settings.get(READ_RECEIPT_WM_SETTING)!;
      const map = parseReceiptWatermarksStrict(
        await pqSession.decryptLocalStringWithSession(null, raw, "read-receipt-watermarks", { allowLegacyPlaintext: false }),
      );
      expect(map[String(bob.id)]?.legacyCutoffRowId).toBe(3);
      expect(map[String(bob.id)]?.contiguousRowId).toBeUndefined();
    });

    const relayWs = await connectRelayOnline(getStore, "wss://relay-r9-r83.example.test");
    // Deliver ONLY ONE post-upgrade inbound relay row id=4 with LOWER timestamp createdAt=200 (< 300!), no other trigger message!
    mock.db.messages.push({
      id: 4,
      contactId: bob.id,
      groupId: null,
      direction: "in",
      body: "new-post-upgrade-4",
      msgId: "leg-m-4",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: bobFpr,
      channel: "relay",
      endpointId: null,
      createdAt: 200,
    });
    await act(async () => {
      await getStore().refresh();
      getStore().setView({ type: "chat", contactId: bob.id });
    });
    await waitFor(() => expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(1), { timeout: 3000 });
    expect(await decodeReceiptIds(relayWs.sent.filter((f) => f.type === "send"))).toEqual(["leg-m-4"]);

    // Re-unlock & reopen across full >600ms debounce -> ZERO resends (neither 1..3 nor 4)!
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const relayWs2 = await connectRelayOnline(getStore, "wss://relay-r9-r83.example.test");
    await act(async () => {
      getStore().setView({ type: "chat", contactId: bob.id });
    });
    await new Promise((r) => setTimeout(r, 750));
    expect(relayWs2.sent.filter((f) => f.type === "send")).toHaveLength(0);

    // Part 2: Coexisting legacy key + TWO independent room endpoints E1 and E2 for the SAME contact Bob!
    const ep1 = await act(async () =>
      getStore().joinRoomEndpoint({
        url: "https://room-e1-r83.example.test",
        secret: "sec-e1-r83",
        alias: "E1",
        expectedPeerFpr: bobFpr,
      }),
    );
    const ep2 = await act(async () =>
      getStore().joinRoomEndpoint({
        url: "https://room-e2-r83.example.test",
        secret: "sec-e2-r83",
        alias: "E2",
        expectedPeerFpr: bobFpr,
      }),
    );
    const aliceFpr = normalizeFpr(getStore().identity!.fingerprint);
    const wsE1 = await bringRoomOnline("room-e1-r83.example.test", aliceFpr, alicePub);
    const wsE2 = await bringRoomOnline("room-e2-r83.example.test", aliceFpr, alicePub);
    wsE1.sent.length = 0;
    wsE2.sent.length = 0;
    relayWs2.sent.length = 0;

    // Insert post-upgrade low-timestamp room messages id=5 on E1 (ts=150) and id=6 on E2 (ts=140)
    mock.db.messages.push(
      { id: 5, contactId: bob.id, groupId: null, direction: "in", body: "e1-5", msgId: "e1-m-5", blocks: [], signatureOk: true, status: "local", senderFpr: bobFpr, channel: "room", endpointId: ep1.id, createdAt: 150 },
      { id: 6, contactId: bob.id, groupId: null, direction: "in", body: "e2-6", msgId: "e2-m-6", blocks: [], signatureOk: true, status: "local", senderFpr: bobFpr, channel: "room", endpointId: ep2.id, createdAt: 140 },
    );
    await act(async () => {
      await getStore().refresh();
    });
    await waitFor(
      () => {
        expect(wsE1.sent.filter((f) => f.type === "send").length).toBe(1);
        expect(wsE2.sent.filter((f) => f.type === "send").length).toBe(1);
      },
      { timeout: 3000 },
    );
    expect(relayWs2.sent.filter((f) => f.type === "send")).toHaveLength(0);
    expect(await decodeReceiptIds(wsE1.sent.filter((f) => f.type === "send"))).toEqual(["e1-m-5"]);
    expect(await decodeReceiptIds(wsE2.sent.filter((f) => f.type === "send"))).toEqual(["e2-m-6"]);
  }, 30000);

  it("Round-9 R8-5: offline export paused after attachmentMarkVerified commits (before finish) triggers 0 downloads, keeps verified copy+local, renders unconfirmed status + re-export button, completes on re-export, plus positive & attachmentInfo-error controls", async () => {
    const bobPeer = await makePeerWithBundle("Bob", "bob-r85@example.test");
    const origCreateObjectURL = (URL as unknown as { createObjectURL?: unknown }).createObjectURL;
    const origRevokeObjectURL = (URL as unknown as { revokeObjectURL?: unknown }).revokeObjectURL;
    const createObjUrlSpy = vi.fn().mockReturnValue("blob:r85-test-url");
    const revokeObjUrlSpy = vi.fn();
    Object.defineProperty(URL, "createObjectURL", { configurable: true, writable: true, value: createObjUrlSpy });
    Object.defineProperty(URL, "revokeObjectURL", { configurable: true, writable: true, value: revokeObjUrlSpy });
    const anchorClickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    try {

    let currentMsgForBubble: Message | null = null;
    function BubbleHarness() {
      const s = useStore();
      const bobList = Object.values(s.messages).flat();
      const liveMsg = currentMsgForBubble ? bobList.find((m) => m.id === currentMsgForBubble!.id) ?? null : null;
      return liveMsg ? <MessageBubble message={liveMsg} isDirectChat /> : null;
    }

    let storeRef!: ReturnType<typeof useStore>;
    function ProbeWithBubble() {
      storeRef = useStore();
      return <BubbleHarness />;
    }
    const ui = render(
      <StoreProvider allowInsecureRoomUrls>
        <ProbeWithBubble />
      </StoreProvider>,
    );
    await waitFor(() => expect(storeRef.ready).toBe(true));
    await act(async () => {
      await storeRef.createIdentity({ name: "AliceR85", email: "alice-r85@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await storeRef.addContactFromKey(bobPeer.bundleStr, "Bob");
    });

    // --- Scenario A: Pause right AFTER attachment_mark_verified REAL commit, BEFORE writer.finish() -> lock! ---
    const pauseAfterMarkVerified = createDeferred<void>();
    let markVerifiedCommitted = false;
    let verifiedStorageId = "";
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "attachment_mark_verified" && !markVerifiedCommitted) {
        const res = await next(); // REAL DB commit!
        verifiedStorageId = String(args?.fileId ?? "");
        markVerifiedCommitted = true;
        await pauseAfterMarkVerified.promise;
        return res;
      }
      return next();
    };

    const payloadA = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    const sendAPromise = storeRef
      .sendFile({ contact: bob }, { name: "r85-interrupted.bin", type: "application/octet-stream", data: payloadA })
      .catch((e) => e);
    await waitFor(() => expect(markVerifiedCommitted).toBe(true), { timeout: 5000 });
    // Lock BEFORE attachment_mark_verified returns (so writer.finish() NEVER runs!)
    act(() => storeRef.lock());
    pauseAfterMarkVerified.resolve();
    await act(async () => {
      await sendAPromise;
      await new Promise((r) => setTimeout(r, 30));
    });
    invokeInterceptor = null;

    // ZERO downloads/finish calls occurred!
    expect(anchorClickSpy).toHaveBeenCalledTimes(0);
    expect(createObjUrlSpy).toHaveBeenCalledTimes(0);

    // Re-unlock -> verified local copy + status="local" BOTH preserved, exportCompleted === false!
    await act(async () => {
      await storeRef.unlock(PASS);
    });
    expect(mock.db.attVerified.has(verifiedStorageId)).toBe(true);
    expect(mock.db.attFiles.has(verifiedStorageId)).toBe(true);
    const interruptedMsg = (storeRef.messages[String(bob.id)] ?? []).find(
      (m) => parseAttachmentMessage(m.body)?.name === "r85-interrupted.bin",
    )!;
    expect(interruptedMsg).toBeTruthy();
    expect(interruptedMsg.status).toBe("local");
    expect(interruptedMsg.channel).toBe("offline");
    expect(parseAttachmentMessage(interruptedMsg.body)?.exportCompleted).toBe(false);

    // Render MessageBubble -> MUST display honest unconfirmed label + re-export button, NEVER "已触发浏览器下载" / "已导出密文文件"!
    currentMsgForBubble = interruptedMsg;
    await act(async () => {
      await storeRef.refresh();
    });
    await waitFor(() => expect(screen.getByText("本机副本已就绪，导出状态待确认")).toBeTruthy());
    expect(screen.queryByText("已触发浏览器下载")).toBeNull();
    expect(screen.queryByText("已导出密文文件")).toBeNull();
    const reexportBtn = screen.getByRole("button", { name: "重新导出" });
    expect(reexportBtn).toBeTruthy();

    // Click "重新导出" -> finish() succeeds (download click === 1), updates exportCompleted=true -> survives re-unlock as "已触发浏览器下载"!
    await act(async () => {
      fireEvent.click(reexportBtn);
    });
    await waitFor(() => expect(anchorClickSpy).toHaveBeenCalledTimes(1), { timeout: 5000 });
    await waitFor(() => {
      const updated = (storeRef.messages[String(bob.id)] ?? []).find((m) => m.id === interruptedMsg.id)!;
      expect(parseAttachmentMessage(updated.body)?.exportCompleted).toBe(true);
    });
    act(() => storeRef.lock());
    await act(async () => {
      await storeRef.unlock(PASS);
    });
    await waitFor(() => expect(screen.getByText("已触发浏览器下载")).toBeTruthy());
    expect(screen.queryByText("本机副本已就绪，导出状态待确认")).toBeNull();

    // --- Scenario B (Positive control): Normal full offline export through finish() -> re-unlock shows "已触发浏览器下载"! ---
    const payloadB = new Uint8Array([9, 8, 7, 6, 5]);
    await act(async () => {
      await storeRef.sendFile({ contact: bob }, { name: "r85-normal.bin", type: "application/octet-stream", data: payloadB });
    });
    expect(anchorClickSpy).toHaveBeenCalledTimes(2);
    const normalMsg = (storeRef.messages[String(bob.id)] ?? []).find(
      (m) => parseAttachmentMessage(m.body)?.name === "r85-normal.bin",
    )!;
    expect(normalMsg.status).toBe("local");
    expect(parseAttachmentMessage(normalMsg.body)?.exportCompleted).toBe(true);
    currentMsgForBubble = normalMsg;
    act(() => storeRef.lock());
    await act(async () => {
      await storeRef.unlock(PASS);
    });
    await waitFor(() => expect(screen.getByText("已触发浏览器下载")).toBeTruthy());

    // --- Scenario C (Error control): On unlock, attachment_info throws I/O error -> offline local message stays "local" (NOT downgraded to "failed")! ---
    let attachmentInfoErrorHits = 0;
    invokeInterceptor = async (cmd, _args, next) => {
      if (cmd === "attachment_info") {
        attachmentInfoErrorHits += 1;
        throw new Error("EIO: disk read failed");
      }
      return next();
    };
    act(() => storeRef.lock());
    await act(async () => {
      await storeRef.unlock(PASS);
    });
    invokeInterceptor = null;
    expect(attachmentInfoErrorHits).toBeGreaterThanOrEqual(1);
    const normalAfterIoErr = (storeRef.messages[String(bob.id)] ?? []).find((m) => m.id === normalMsg.id)!;
    expect(normalAfterIoErr.status).toBe("local");
    expect(mock.db.messages.find((m) => m.id === normalMsg.id)?.status).toBe("local");
    ui.unmount();
    } finally {
      Object.defineProperty(URL, "createObjectURL", { configurable: true, writable: true, value: origCreateObjectURL });
      Object.defineProperty(URL, "revokeObjectURL", { configurable: true, writable: true, value: origRevokeObjectURL });
    }
  }, 30000);

  it("Round-10 R9-1: per-attempt proof invalidation blocks stale proof across 2nd retry+ACK+DIRTY, refresh/retry/replace obey unknownSending ownership, [A,B] vs [B] proof writes serialize without stale overwrite, malformed proof rejected whole-table, partial fallback fidelity preserved", async () => {
    const bobPeer = await makePeerWithBundle("BobR91", "bob-r91@example.test");
    const carolPeer = await makePeerWithBundle("CarolR91", "carol-r91@example.test");
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "AliceR91", email: "alice-r91@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    let carol!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobPeer.bundleStr, "BobR91");
      carol = await getStore().addContactFromKey(carolPeer.bundleStr, "CarolR91");
    });
    const relayWs = await connectRelayOnline(getStore, "wss://relay-r10-r91.example.test");
    const origSend = relayWs.send.bind(relayWs);

    const sendAndFail = async (c: Contact, text: string): Promise<Message> => {
      relayWs.send = (data: string) => {
        origSend(data);
        const p = JSON.parse(data) as Record<string, unknown>;
        if (p.type === "send" && typeof p.msg_id === "string") {
          relayWs.send = origSend;
          queueMicrotask(() =>
            relayWs.emit({ type: "error", op: "send", msg_id: p.msg_id, code: "delivery_failed", message: "fail" }),
          );
        }
      };
      await act(async () => {
        await getStore().sendMessage(c, text, undefined, { requiredChannel: "relay" });
      });
      await waitFor(() =>
        expect(getStore().messages[String(c.id)]?.some((m) => m.body === text && m.status === "failed")).toBe(true),
      );
      return getStore().messages[String(c.id)].find((m) => m.body === text)!;
    };

    const msgA = await sendAndFail(bob, "R10-R91-MsgA");
    const msgB = await sendAndFail(carol, "R10-R91-MsgB");

    // --- Part 1: Out-of-order [A, B] vs [B] proof encryption + unknownSending ownership during refresh/retry/replace ---
    const origEncryptLocal = pqSession.encryptLocalStringWithSession;
    const pauseFirstProofEncrypt = createDeferred<void>();
    let firstProofEncryptPaused = false;
    const encryptSpy = vi
      .spyOn(pqSession, "encryptLocalStringWithSession")
      .mockImplementation(async (handle, plain, ctx, ...rest) => {
        if (ctx === "unsent-sending-proof" && !firstProofEncryptPaused) {
          firstProofEncryptPaused = true;
          await pauseFirstProofEncrypt.promise;
        }
        return origEncryptLocal(handle, plain, ctx, ...rest);
      });

    // Trigger unknownSending for A (DB did NOT even commit sending -> DB still "failed", inline probe fails!)
    let aReserveThrown = false;
    let blockAProbes = true;
    let bReserveThrown = false;
    let blockBProbes = true;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === msgA.id && args?.status === "sending" && !aReserveThrown) {
        aReserveThrown = true;
        throw new Error("A reserve IPC failed before commit");
      }
      if (cmd === "messages_list" && args?.contactId === bob.id && aReserveThrown && blockAProbes) {
        throw new Error("A probe temporarily failing");
      }
      if (cmd === "message_set_status" && args?.id === msgB.id && args?.status === "sending" && !bReserveThrown) {
        bReserveThrown = true;
        await next(); // commit sending in DB, then lose IPC reply
        throw new Error("B reserve lost reply");
      }
      if (cmd === "messages_list" && args?.contactId === carol.id && bReserveThrown && blockBProbes) {
        throw new Error("B probe temporarily failing");
      }
      return next();
    };

    await act(async () => {
      await expect(getStore().retryMessage(msgA)).rejects.toThrow();
    });
    await waitFor(() => expect(firstProofEncryptPaused).toBe(true));

    // While A is owned by unknownSendingReconcile (even though DB has "failed"!), refresh() MUST NOT leak "failed",
    // AND retryMessage(A) & replaceUndeliveredMessage(A) MUST BOTH reject!
    blockAProbes = false;
    // Pause A's background probe briefly? Instead, verify refresh() overlays DB "failed" -> "sending" BEFORE releasing probe:
    blockAProbes = true;
    await act(async () => {
      await getStore().refresh();
    });
    expect(mock.db.messages.find((m) => m.id === msgA.id)?.status).toBe("failed");
    expect(getStore().messages[String(bob.id)].find((m) => m.id === msgA.id)?.status).toBe("sending");
    await act(async () => {
      await expect(getStore().retryMessage(msgA)).rejects.toThrow(/后台核对/);
      const repOut = await getStore().replaceUndeliveredMessage(msgA, "Attempt bypass while owned");
      expect(repOut.outcome).toBe("rejected");
    });

    // Now B also enters unknownSendingReconcile while 1st proof encrypt ([A]) is still paused!
    await act(async () => {
      await expect(getStore().retryMessage(msgB)).rejects.toThrow();
    });
    // Recover A (A leaves unknownSendingReconcile while B stays!) BEFORE releasing paused 1st encrypt!
    blockAProbes = false;
    act(() => {
      window.dispatchEvent(new Event("online"));
    });
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)].find((m) => m.id === msgA.id)?.status).toBe("failed"),
    );

    // Now release the paused earlier encryption -> serialized queue MUST detect mutation and persist ONLY [B] (NEVER [A] or [A,B])!
    pauseFirstProofEncrypt.resolve();
    await waitFor(async () => {
      const rawProof = localStorage.getItem("pigeon_unsent_sending_proof_v1");
      expect(rawProof).toBeTruthy();
      const dec = await pqSession.decryptLocalStringWithSession(null, rawProof!, "unsent-sending-proof", {
        allowLegacyPlaintext: false,
      });
      const arr = JSON.parse(dec) as Array<{ id: number; msgId: string; fallbackStatus: string }>;
      expect(arr.map((x) => x.id)).toEqual([msgB.id]);
    });
    encryptSpy.mockRestore();

    // --- Part 2: Same row A retried a 2nd time -> real sent_ack + status&commits DB write fail -> DIRTY -> lock -> unlock MUST keep A "sending"! ---
    // Even if we deliberately leave a stale encrypted proof containing A in localStorage before 2nd retry,
    // reserveMessageSendingStatus MUST await invalidation before sending (here B is also recovered first so LS clears cleanly).
    blockBProbes = false;
    act(() => {
      window.dispatchEvent(new Event("online"));
    });
    await waitFor(() =>
      expect(getStore().messages[String(carol.id)].find((m) => m.id === msgB.id)?.status).toBe("failed"),
    );

    let realAckEmitted = false;
    relayWs.send = (data: string) => {
      origSend(data);
      const p = JSON.parse(data) as Record<string, unknown>;
      if (p.type === "send" && p.msg_id === msgA.msgId) {
        realAckEmitted = true;
        queueMicrotask(() => relayWs.emit({ type: "sent_ack", msg_id: msgA.msgId, status: "sent" }));
      }
    };
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === msgA.id && args?.status === "sent") {
        throw new Error("DB sent commit failed on 2nd attempt");
      }
      if (cmd === "settings_set" && args?.key === PENDING_SENT_COMMITS_SETTING) {
        throw new Error("DB pending_sent_commits write failed on 2nd attempt");
      }
      return next();
    };

    const msgAFresh = getStore().messages[String(bob.id)].find((m) => m.id === msgA.id)!;
    await act(async () => {
      await getStore().retryMessage(msgAFresh);
    });
    await waitFor(() => expect(realAckEmitted).toBe(true));
    await waitFor(() => expect(localStorage.getItem("pigeon_pending_sent_dirty_v1")).toBe("1"));
    expect(localStorage.getItem("pigeon_unsent_sending_proof_v1")).toBeNull();

    // Lock & unlock -> A received REAL ACK on attempt #2 and has NO valid unsent proof -> MUST STAY "sending" (NOT downgraded)!
    invokeInterceptor = null;
    relayWs.send = origSend;
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(mock.db.messages.find((m) => m.id === msgA.id)?.status).toBe("sending");
    expect(getStore().messages[String(bob.id)].find((m) => m.id === msgA.id)?.status).toBe("sending");
    // Visible non-blocking notice shown for protected sending row!
    expect(getStore().toasts.some((t) => t.text.includes("未完成确认的发送中消息"))).toBe(true);

    // --- Part 3: Strict whole-table proof parser rejects invalid fallbackStatus / duplicate id -> keeps sending under DIRTY! ---
    const dbB = mock.db.messages.find((m) => m.id === msgB.id)!;
    dbB.status = "sending";
    mock.db.settings.set("pigeon_pending_sent_dirty_v1", "1");
    localStorage.setItem("pigeon_pending_sent_dirty_v1", "1");
    const badProofCipher = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify([
        { id: msgB.id, msgId: msgB.msgId, fallbackStatus: "bogus_status" },
      ]),
      "unsent-sending-proof",
    );
    localStorage.setItem("pigeon_unsent_sending_proof_v1", badProofCipher);
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    // Whole-table rejected -> msgB stays conservatively "sending"!
    expect(mock.db.messages.find((m) => m.id === msgB.id)?.status).toBe("sending");

    // --- Part 4: Valid "partial" unsent proof whose unlock fallback write fails -> preserves "partial" (NOT coerced to "failed")! ---
    const partialProofCipher = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify([{ id: msgB.id, msgId: msgB.msgId, fallbackStatus: "partial" }]),
      "unsent-sending-proof",
    );
    localStorage.setItem("pigeon_unsent_sending_proof_v1", partialProofCipher);
    let failUnlockPartialWrite = true;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === msgB.id && failUnlockPartialWrite) {
        throw new Error("unlock fallback DB write transient failure");
      }
      return next();
    };
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    // Still "sending" while write is failing, NOT corrupted to "failed"
    expect(mock.db.messages.find((m) => m.id === msgB.id)?.status).toBe("sending");
    // Unblock DB write & retrigger -> MUST converge to "partial" (preserving exact fallbackStatus!)
    failUnlockPartialWrite = false;
    act(() => {
      window.dispatchEvent(new Event("online"));
    });
    await waitFor(
      () => {
        expect(mock.db.messages.find((m) => m.id === msgB.id)?.status).toBe("partial");
        expect(getStore().messages[String(carol.id)].find((m) => m.id === msgB.id)?.status).toBe("partial");
      },
      { timeout: 3000 },
    );

    // --- Part 5: Lock IMMEDIATELY before unsent proof encryption resolves while DIRTY is active ->
    // proof is unavailable on unlock, so row stays conservatively "sending" (anti-resend) AND emits visible recovery notice! ---
    const relayWsImm = await connectRelayOnline(getStore, "wss://relay-r10-r91.example.test");
    const origSendImm = relayWsImm.send.bind(relayWsImm);
    relayWsImm.send = (data: string) => {
      origSendImm(data);
      const p = JSON.parse(data) as Record<string, unknown>;
      if (p.type === "send" && typeof p.msg_id === "string") {
        relayWsImm.send = origSendImm;
        queueMicrotask(() =>
          relayWsImm.emit({ type: "error", op: "send", msg_id: p.msg_id, code: "delivery_failed", message: "fail C" }),
        );
      }
    };
    await act(async () => {
      await getStore().sendMessage(carol, "R10-R91-MsgC-ImmLock", undefined, { requiredChannel: "relay" });
    });
    await waitFor(() =>
      expect(getStore().messages[String(carol.id)]?.some((m) => m.body === "R10-R91-MsgC-ImmLock" && m.status === "failed")).toBe(true),
    );
    const msgCImm = getStore().messages[String(carol.id)].find((m) => m.body === "R10-R91-MsgC-ImmLock")!;

    const pauseImmediateLockProof = createDeferred<void>();
    let immProofPaused = false;
    const origEncImm = pqSession.encryptLocalStringWithSession;
    const immEncSpy = vi
      .spyOn(pqSession, "encryptLocalStringWithSession")
      .mockImplementation(async (handle, plain, ctx, ...rest) => {
        if (ctx === "unsent-sending-proof" && !immProofPaused) {
          immProofPaused = true;
          await pauseImmediateLockProof.promise;
        }
        return origEncImm(handle, plain, ctx, ...rest);
      });
    let immReserveLost = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === msgCImm.id && args?.status === "sending" && !immReserveLost) {
        immReserveLost = true;
        await next(); // commit sending in DB, then lose IPC reply!
        throw new Error("C reserve lost reply before immediate lock");
      }
      if (cmd === "messages_list" && args?.contactId === carol.id && immReserveLost) {
        throw new Error("C inline probe blocked before immediate lock");
      }
      return next();
    };
    await act(async () => {
      await expect(getStore().retryMessage(msgCImm)).rejects.toThrow();
    });
    await waitFor(() => expect(immProofPaused).toBe(true));
    // Lock BEFORE unsent proof finishes encrypting/writing, while DIRTY is active from another message!
    mock.db.settings.set("pigeon_pending_sent_dirty_v1", "1");
    localStorage.setItem("pigeon_pending_sent_dirty_v1", "1");
    expect(localStorage.getItem("pigeon_unsent_sending_proof_v1")).toBeNull();
    act(() => getStore().lock());
    pauseImmediateLockProof.resolve();
    immEncSpy.mockRestore();
    invokeInterceptor = null;
    await act(async () => {
      await getStore().unlock(PASS);
    });
    // Proof was unavailable -> conservatively kept in "sending" (non-retryable) AND visible info toast displayed!
    expect(mock.db.messages.find((m) => m.id === msgCImm.id)?.status).toBe("sending");
    expect(getStore().messages[String(carol.id)].find((m) => m.id === msgCImm.id)?.status).toBe("sending");
    expect(getStore().toasts.some((t) => t.text.includes("未完成确认的发送中消息"))).toBe(true);
  }, 30000);

  it("Round-10 R9-2: unrelated message Z succeeding on pendingSentCommits + deferred convergence across two lock/unlock cycles NEVER clears DIRTY protection for older ACK-uncertain message Y", async () => {
    const bobPeer = await makePeerWithBundle("BobR92", "bob-r92@example.test");
    const carolPeer = await makePeerWithBundle("CarolR92", "carol-r92@example.test");
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "AliceR92", email: "alice-r92@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    let carol!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobPeer.bundleStr, "BobR92");
      carol = await getStore().addContactFromKey(carolPeer.bundleStr, "CarolR92");
    });
    const relayWs1 = await connectRelayOnline(getStore, "wss://relay-r10-r92.example.test");
    const origSend1 = relayWs1.send.bind(relayWs1);

    // 1. Send message Y -> real sent_ack arrives, BOTH status write AND PENDING_SENT_COMMITS_SETTING write fail -> leaves DIRTY!
    let yAckSent = false;
    relayWs1.send = (data: string) => {
      origSend1(data);
      const p = JSON.parse(data) as Record<string, unknown>;
      if (p.type === "send" && typeof p.msg_id === "string") {
        yAckSent = true;
        queueMicrotask(() => relayWs1.emit({ type: "sent_ack", msg_id: p.msg_id, status: "sent" }));
      }
    };
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.status === "sent") {
        throw new Error("Y sent DB write failed");
      }
      if (cmd === "settings_set" && args?.key === PENDING_SENT_COMMITS_SETTING) {
        throw new Error("Y pending_sent_commits write failed");
      }
      return next();
    };
    await act(async () => {
      await getStore().sendMessage(bob, "R10-R92-ProtectedY", undefined, { requiredChannel: "relay" });
    });
    await waitFor(() => expect(yAckSent).toBe(true));
    await waitFor(() => expect(localStorage.getItem("pigeon_pending_sent_dirty_v1")).toBe("1"));
    const msgY = getStore().messages[String(bob.id)].find((m) => m.body === "R10-R92-ProtectedY")!;

    // 2. Lock #1 -> Unlock #1: Y stays "sending" and enters protectedDirtySendingRows!
    invokeInterceptor = null;
    relayWs1.send = origSend1;
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(mock.db.messages.find((m) => m.id === msgY.id)?.status).toBe("sending");
    expect(getStore().messages[String(bob.id)].find((m) => m.id === msgY.id)?.status).toBe("sending");

    // 3. Reconnect relay & send unrelated message Z -> Z status write fails ONCE, PENDING_SENT_COMMITS_SETTING SUCCEEDS,
    //    then Z's deferred status retry SUCCEEDS and empties pendingSentCommits to []!
    const relayWs2 = await connectRelayOnline(getStore, "wss://relay-r10-r92.example.test");
    const origSend2 = relayWs2.send.bind(relayWs2);
    relayWs2.send = (data: string) => {
      origSend2(data);
      const p = JSON.parse(data) as Record<string, unknown>;
      if (p.type === "send" && typeof p.msg_id === "string") {
        queueMicrotask(() => relayWs2.emit({ type: "sent_ack", msg_id: p.msg_id, status: "sent" }));
      }
    };
    let zSentFailedOnce = false;
    let pendingCommitsSuccessWrites = 0;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.status === "sent" && args?.id !== msgY.id && !zSentFailedOnce) {
        zSentFailedOnce = true;
        throw new Error("Z sent write fails once");
      }
      if (cmd === "settings_set" && args?.key === PENDING_SENT_COMMITS_SETTING) {
        const res = await next();
        pendingCommitsSuccessWrites += 1;
        return res;
      }
      return next();
    };
    await act(async () => {
      await getStore().sendMessage(carol, "R10-R92-UnrelatedZ", undefined, { requiredChannel: "relay" });
    });
    const msgZ = getStore().messages[String(carol.id)].find((m) => m.body === "R10-R92-UnrelatedZ")!;
    // Wait until Z's deferred retry converges to "sent" AND pendingSentCommits has written cleanly >= 2 times (Z added, then Z cleared to [])!
    await waitFor(
      () => {
        expect(mock.db.messages.find((m) => m.id === msgZ.id)?.status).toBe("sent");
        expect(pendingCommitsSuccessWrites).toBeGreaterThanOrEqual(2);
      },
      { timeout: 5000 },
    );
    // Z succeeding MUST NOT have cleared DIRTY protection for Y!
    expect(localStorage.getItem("pigeon_pending_sent_dirty_v1")).toBe("1");

    // 4. Lock #2 -> Unlock #2: Y MUST STILL BE "sending" (NOT downgraded to "failed") and MUST reject retryMessage!
    invokeInterceptor = null;
    relayWs2.send = origSend2;
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(mock.db.messages.find((m) => m.id === msgY.id)?.status).toBe("sending");
    const msgYAfterUnlock2 = getStore().messages[String(bob.id)].find((m) => m.id === msgY.id)!;
    expect(msgYAfterUnlock2.status).toBe("sending");
    await act(async () => {
      await expect(getStore().retryMessage(msgYAfterUnlock2)).rejects.toThrow(/无需重试|正在发送/);
    });
  }, 30000);

  it("Round-10 R9-3: missing primary receipt watermark key + initial DB write failure preserves dirty cutoff=3 across low-ts row id=4 arrival and re-unlock (never drifts to 4, sends ONLY id=4, 0 resends)", async () => {
    const bobId = await pgp.generateIdentity({ name: "BobR93", email: "bob-r93@example.test", passphrase: "" });
    const bobFpr = normalizeFpr(bobId.fingerprint);
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "AliceR93", email: "alice-r93@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "BobR93");
    });
    const alicePub = getStore().identity!.publicKey;
    const decodeReceiptIds = async (frames: Array<Record<string, unknown>>): Promise<string[]> => {
      await pgp.unlockIdentity(bobId.privateKey, "");
      const out: string[] = [];
      try {
        for (const f of frames) {
          const parsed = parseBlocks((f.blocks as string[]).join("\n\n"));
          const asm = assemble(parsed.blocks);
          const dec = await pgp.decryptFrom(asm.binary!, alicePub);
          const txt = pgp.decodePgpContext(dec.text).text;
          out.push(...(JSON.parse(txt.slice(txt.indexOf("{"))) as { msgIds: string[] }).msgIds);
        }
      } finally {
        await pgp.unlockIdentity(getStore().identity!.privateKey, PASS);
      }
      return out;
    };

    // Seed normal readWatermarks (ts=300, id=3) + messages id=1..3, and DELETE primary READ_RECEIPT_WATERMARKS_SETTING!
    const rwEnc = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({ [`chat:${bob.id}`]: { lastReadCreatedAt: 300, lastReadMsgId: 3 } }),
      "read-watermarks",
    );
    mock.db.settings.set("pigeon_read_watermarks_v1", rwEnc);
    mock.db.settings.delete(READ_RECEIPT_WM_SETTING);
    localStorage.removeItem("pigeon_read_receipt_wm_dirty_v1");
    mock.db.messages.push(
      { id: 1, contactId: bob.id, groupId: null, direction: "in", body: "m1", msgId: "r93-m-1", blocks: [], signatureOk: true, status: "local", senderFpr: bobFpr, channel: "relay", endpointId: null, createdAt: 100 },
      { id: 2, contactId: bob.id, groupId: null, direction: "in", body: "m2", msgId: "r93-m-2", blocks: [], signatureOk: true, status: "local", senderFpr: bobFpr, channel: "relay", endpointId: null, createdAt: 200 },
      { id: 3, contactId: bob.id, groupId: null, direction: "in", body: "m3", msgId: "r93-m-3", blocks: [], signatureOk: true, status: "local", senderFpr: bobFpr, channel: "relay", endpointId: null, createdAt: 300 },
    );

    // Unlock #1: fail initial DB write for READ_RECEIPT_WATERMARKS_SETTING so primary key REMAINS missing,
    // while encrypted dirty backup MUST already be persisted with legacyCutoffRowId=3!
    let initialWmWriteAttempts = 0;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "settings_set" && args?.key === READ_RECEIPT_WM_SETTING) {
        initialWmWriteAttempts += 1;
        throw new Error("initial receipt wm DB write failed");
      }
      return next();
    };
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    await waitFor(() => expect(initialWmWriteAttempts).toBeGreaterThanOrEqual(1));
    expect(mock.db.settings.get(READ_RECEIPT_WM_SETTING)).toBeUndefined();
    const dirtyRaw1 = localStorage.getItem("pigeon_read_receipt_wm_dirty_v1");
    expect(dirtyRaw1).toBeTruthy();
    const dirtyMap1 = parseReceiptWatermarksStrict(
      await pqSession.decryptLocalStringWithSession(null, dirtyRaw1!, "read-receipt-watermarks", {
        allowLegacyPlaintext: false,
      }),
    );
    expect(dirtyMap1[String(bob.id)]?.legacyCutoffRowId).toBe(3);

    // Before opening chat, receive low-timestamp row id=4 (createdAt=200 < 300), then lock & unlock #2 (primary key STILL missing!)
    mock.db.messages.push({
      id: 4,
      contactId: bob.id,
      groupId: null,
      direction: "in",
      body: "m4-low-ts",
      msgId: "r93-m-4",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: bobFpr,
      channel: "relay",
      endpointId: null,
      createdAt: 200,
    });
    invokeInterceptor = null;
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    // Primary key gets persisted now from recovered dirty backup -> legacyCutoffRowId MUST STAY 3 (NEVER drift to 4)!
    await waitFor(async () => {
      const dbRaw = mock.db.settings.get(READ_RECEIPT_WM_SETTING);
      expect(dbRaw).toBeTruthy();
      const map = parseReceiptWatermarksStrict(
        await pqSession.decryptLocalStringWithSession(null, dbRaw!, "read-receipt-watermarks", {
          allowLegacyPlaintext: false,
        }),
      );
      expect(map[String(bob.id)]?.legacyCutoffRowId).toBe(3);
    });

    // Connect relay & open chat -> MUST send receipt for ONLY ["r93-m-4"]!
    const relayWs = await connectRelayOnline(getStore, "wss://relay-r10-r93.example.test");
    await act(async () => {
      getStore().setView({ type: "chat", contactId: bob.id });
    });
    await waitFor(() => expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(1), { timeout: 3000 });
    expect(await decodeReceiptIds(relayWs.sent.filter((f) => f.type === "send"))).toEqual(["r93-m-4"]);

    // Lock & unlock #3 -> ZERO duplicate receipts!
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const relayWs2 = await connectRelayOnline(getStore, "wss://relay-r10-r93.example.test");
    await act(async () => {
      getStore().setView({ type: "chat", contactId: bob.id });
    });
    await new Promise((r) => setTimeout(r, 750));
    expect(relayWs2.sent.filter((f) => f.type === "send")).toHaveLength(0);
  }, 30000);

  it("Round-10 R9-4: offline reexport aborts with 0 finish() + abort() called + intact verified copy when DM contact revoked/key-rotated/row-hidden or group members change during picker or final chunk", async () => {
    const bobPeer = await makePeerWithBundle("BobR94", "bob-r94@example.test");
    const carolPeer = await makePeerWithBundle("CarolR94", "carol-r94@example.test");
    const davePeer = await makePeerWithBundle("DaveR94", "dave-r94@example.test");
    const origPicker = (window as unknown as Record<string, unknown>).showSaveFilePicker;

    try {
      const { getStore } = await mountStore();
      await act(async () => {
        await getStore().createIdentity({ name: "AliceR94", email: "alice-r94@example.test", passphrase: PASS, curve: "curve25519" });
      });
      let bob!: Contact;
      let carol!: Contact;
      let dave!: Contact;
      await act(async () => {
        bob = await getStore().addContactFromKey(bobPeer.bundleStr, "BobR94");
        carol = await getStore().addContactFromKey(carolPeer.bundleStr, "CarolR94");
        dave = await getStore().addContactFromKey(davePeer.bundleStr, "DaveR94");
        await getStore().createOrg("R94Org");
        await getStore().issueCertTo(bob.id, "member");
      });
      // Seed offline verified local attachments (autoDownloadOffline: false -> exportCompleted === false!)
      let dmSendRes!: Awaited<ReturnType<ReturnType<typeof useStore>["sendFile"]>>;
      await act(async () => {
        dmSendRes = await getStore().sendFile(
          { contact: bob },
          { name: "r94-dm.bin", type: "application/octet-stream", data: new Uint8Array([11, 22, 33, 44]) },
          { autoDownloadOffline: false },
        );
      });
      const dmMsg = getStore().messages[String(bob.id)].find((m) => parseAttachmentMessage(m.body)?.name === "r94-dm.bin")!;
      expect(parseAttachmentMessage(dmMsg.body)?.exportCompleted).toBe(false);
      const dmSid = dmSendRes.storageId!;

      let attachmentDeleteCalls = 0;
      invokeInterceptor = async (cmd, _args, next) => {
        if (cmd === "attachment_delete") attachmentDeleteCalls += 1;
        return next();
      };

      // --- Case A: Pause during showSaveFilePicker -> rotate Bob's bundle/publicKey -> resume -> 0 finish, 1 abort, copy intact! ---
      const pausePickerA = createDeferred<void>();
      let closeCallsA = 0;
      let abortCallsA = 0;
      (window as unknown as Record<string, unknown>).showSaveFilePicker = vi.fn(async () => {
        await pausePickerA.promise;
        return {
          name: "r94-dm.bin.pigeon-file",
          createWritable: async () => ({
            write: vi.fn(async () => {}),
            close: vi.fn(async () => {
              closeCallsA += 1;
            }),
            abort: vi.fn(async () => {
              abortCallsA += 1;
            }),
          }),
        };
      });
      const reexpA = getStore().reexportOfflineAttachment(dmMsg).catch((e) => e);
      await waitFor(() => expect((window as unknown as { showSaveFilePicker: ReturnType<typeof vi.fn> }).showSaveFilePicker).toHaveBeenCalledTimes(1));
      // Rotate Bob's bundle to gen+1 while picker is open!
      await pgp.unlockIdentity(bobPeer.id.privateKey, "");
      const rotKr = rotateKeyring(bobPeer.keyring);
      const bobBundle2 = await buildSignedBundle(
        { pgpPublic: bobPeer.id.publicKey, pgpFpr: bobPeer.fpr, keyring: rotKr, gen: rotKr.gen },
        (p) => pgp.signDetachedB64(p),
      );
      await pgp.unlockIdentity(getStore().identity!.privateKey, PASS);
      mock.db.contacts.find((c) => c.id === bob.id)!.publicKey = JSON.stringify(bobBundle2);
      await act(async () => {
        await getStore().refresh();
      });
      pausePickerA.resolve();
      const errA = await reexpA;
      expect(errA).toBeInstanceOf(Error);
      expect(closeCallsA).toBe(0);
      expect(abortCallsA).toBe(1);
      expect(attachmentDeleteCalls).toBe(0);
      expect(mock.db.attVerified.has(dmSid)).toBe(true);
      expect(parseAttachmentMessage(getStore().messages[String(bob.id)].find((m) => m.id === dmMsg.id)!.body)?.exportCompleted).toBe(false);

      // --- Case B: Pause during attachment_read_chunk -> revoke Bob -> resume -> 0 finish, 1 abort, copy intact! ---
      let closeCallsB = 0;
      let abortCallsB = 0;
      (window as unknown as Record<string, unknown>).showSaveFilePicker = vi.fn(async () => ({
        name: "r94-dm.bin.pigeon-file",
        createWritable: async () => ({
          write: vi.fn(async () => {}),
          close: vi.fn(async () => {
            closeCallsB += 1;
          }),
          abort: vi.fn(async () => {
            abortCallsB += 1;
          }),
        }),
      }));
      const pauseChunkB = createDeferred<void>();
      let chunkBPaused = false;
      invokeInterceptor = async (cmd, _args, next) => {
        if (cmd === "attachment_delete") attachmentDeleteCalls += 1;
        if (cmd === "attachment_read_chunk" && !chunkBPaused) {
          chunkBPaused = true;
          const res = await next();
          await pauseChunkB.promise;
          return res;
        }
        return next();
      };
      const reexpB = getStore().reexportOfflineAttachment(dmMsg).catch((e) => e);
      await waitFor(() => expect(chunkBPaused).toBe(true), { timeout: 5000 });
      await act(async () => {
        await getStore().revokeContact(bob.id, "compromised-during-reexport");
      });
      pauseChunkB.resolve();
      const errB = await reexpB;
      expect(errB).toBeInstanceOf(Error);
      expect(closeCallsB).toBe(0);
      expect(abortCallsB).toBe(1);
      expect(attachmentDeleteCalls).toBe(0);
      expect(mock.db.attVerified.has(dmSid)).toBe(true);

      // --- Case C: Group re-export paused during picker -> mutate group members (replace Bob with Dave) -> 0 finish, 1 abort, copy intact! ---
      // Also create a Carol DM attachment to test mid-chunk hideMessage!
      let carolSendRes!: Awaited<ReturnType<ReturnType<typeof useStore>["sendFile"]>>;
      await act(async () => {
        carolSendRes = await getStore().sendFile(
          { contact: carol },
          { name: "r94-carol.bin", type: "application/octet-stream", data: new Uint8Array([1, 3, 5, 7]) },
          { autoDownloadOffline: false },
        );
      });
      const carolMsg = getStore().messages[String(carol.id)].find((m) => parseAttachmentMessage(m.body)?.name === "r94-carol.bin")!;
      let closeCallsC = 0;
      let abortCallsC = 0;
      const pauseChunkC = createDeferred<void>();
      let chunkCPaused = false;
      (window as unknown as Record<string, unknown>).showSaveFilePicker = vi.fn(async () => ({
        name: "r94-carol.bin.pigeon-file",
        createWritable: async () => ({
          write: vi.fn(async () => {}),
          close: vi.fn(async () => {
            closeCallsC += 1;
          }),
          abort: vi.fn(async () => {
            abortCallsC += 1;
          }),
        }),
      }));
      invokeInterceptor = async (cmd, _args, next) => {
        if (cmd === "attachment_delete") attachmentDeleteCalls += 1;
        if (cmd === "attachment_read_chunk" && !chunkCPaused) {
          chunkCPaused = true;
          const res = await next();
          await pauseChunkC.promise;
          return res;
        }
        return next();
      };
      const reexpC = getStore().reexportOfflineAttachment(carolMsg).catch((e) => e);
      await waitFor(() => expect(chunkCPaused).toBe(true), { timeout: 5000 });
      await act(async () => {
        await getStore().hideLocalMessage(carolMsg);
      });
      pauseChunkC.resolve();
      const errC = await reexpC;
      expect(errC).toBeInstanceOf(Error);
      expect(closeCallsC).toBe(0);
      expect(abortCallsC).toBe(1);
      expect(attachmentDeleteCalls).toBe(0);
      expect(mock.db.attVerified.has(carolSendRes.storageId!)).toBe(true);

      // --- Case D: Group offline re-export paused during picker -> group members change -> 0 finish, 1 abort, copy intact! ---
      const myFpr = normalizeFpr(getStore().identity!.fingerprint);
      const grp2Id = "grp-r94-2";
      mock.db.groups.push({
        id: grp2Id,
        name: "R94群2",
        creator: myFpr,
        members: [myFpr, carolPeer.fpr, davePeer.fpr],
        createdAt: Date.now(),
      });
      const grp2EncBody = await pqSession.encryptLocalStringWithSession(null, carolMsg.body, "msg");
      const grp2RowId = mock.db.nextMsgId++;
      mock.db.messages.push({
        id: grp2RowId,
        contactId: null,
        groupId: grp2Id,
        direction: "out",
        body: grp2EncBody,
        msgId: "r94-grp2-offline-msg",
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: myFpr,
        channel: "offline",
        endpointId: null,
        createdAt: Date.now(),
      });
      await act(async () => {
        await getStore().refresh();
      });
      const grp2Msg = getStore().messages[grp2Id].find((m) => m.id === grp2RowId)!;
      expect(grp2Msg).toBeTruthy();
      const pausePickerD = createDeferred<void>();
      let closeCallsD = 0;
      let abortCallsD = 0;
      (window as unknown as Record<string, unknown>).showSaveFilePicker = vi.fn(async () => {
        await pausePickerD.promise;
        return {
          name: "r94-carol.bin.pigeon-file",
          createWritable: async () => ({
            write: vi.fn(async () => {}),
            close: vi.fn(async () => {
              closeCallsD += 1;
            }),
            abort: vi.fn(async () => {
              abortCallsD += 1;
            }),
          }),
        };
      });
      invokeInterceptor = async (cmd, _args, next) => {
        if (cmd === "attachment_delete") attachmentDeleteCalls += 1;
        return next();
      };
      const reexpD = getStore().reexportOfflineAttachment(grp2Msg).catch((e) => e);
      await waitFor(() => expect((window as unknown as { showSaveFilePicker: ReturnType<typeof vi.fn> }).showSaveFilePicker).toHaveBeenCalledTimes(1));
      // Mutate group members in DB and refresh!
      const dbGrp2 = mock.db.groups.find((g) => g.id === grp2Id)!;
      dbGrp2.members = [myFpr, carolPeer.fpr];
      await act(async () => {
        await getStore().refresh();
      });
      pausePickerD.resolve();
      const errD = await reexpD;
      expect(errD).toBeInstanceOf(Error);
      expect(closeCallsD).toBe(0);
      expect(abortCallsD).toBe(1);
      expect(attachmentDeleteCalls).toBe(0);
      expect(mock.db.attVerified.has(carolSendRes.storageId!)).toBe(true);
    } finally {
      (window as unknown as Record<string, unknown>).showSaveFilePicker = origPicker;
    }
  }, 30000);

  it("Round-10 R9-5: external finish() failure during initial offline export AND re-export aborts underlying stream (platform closed-order fix), preserves verified copy + status=local + exportCompleted=false with 0 attachment_delete, and subsequent re-export succeeds", async () => {
    const bobPeer = await makePeerWithBundle("BobR95", "bob-r95@example.test");
    const origPicker = (window as unknown as Record<string, unknown>).showSaveFilePicker;
    try {
      const { getStore } = await mountStore();
      await act(async () => {
        await getStore().createIdentity({ name: "AliceR95", email: "alice-r95@example.test", passphrase: PASS, curve: "curve25519" });
      });
      let bob!: Contact;
      await act(async () => {
        bob = await getStore().addContactFromKey(bobPeer.bundleStr, "BobR95");
      });

      let attachmentDeleteCalls = 0;
      invokeInterceptor = async (cmd, _args, next) => {
        if (cmd === "attachment_delete") attachmentDeleteCalls += 1;
        return next();
      };

      // 1. Initial offline export via FSA where writable.close() THROWS after attachmentMarkVerified commits!
      let initAbortCalls = 0;
      (window as unknown as Record<string, unknown>).showSaveFilePicker = vi.fn(async () => ({
        name: "r95-file.bin.pigeon-file",
        createWritable: async () => ({
          write: vi.fn(async () => {}),
          close: vi.fn(async () => {
            throw new Error("ENOSPC: disk full on close");
          }),
          abort: vi.fn(async () => {
            initAbortCalls += 1;
          }),
        }),
      }));

      const rawPayload = new Uint8Array([10, 20, 30, 40, 50, 60]);
      await act(async () => {
        await expect(
          getStore().sendFile(
            { contact: bob },
            { name: "r95-file.bin", type: "application/octet-stream", data: rawPayload },
          ),
        ).rejects.toThrow(/ENOSPC/);
      });
      // Underlying FSA stream MUST have been aborted (proving closed=true moved after close()!)
      expect(initAbortCalls).toBe(1);
      // Verified local copy MUST NOT be deleted, and row MUST stay status="local", exportCompleted=false!
      expect(attachmentDeleteCalls).toBe(0);
      const savedMsg = getStore().messages[String(bob.id)].find((m) => parseAttachmentMessage(m.body)?.name === "r95-file.bin")!;
      expect(savedMsg).toBeTruthy();
      expect(savedMsg.status).toBe("local");
      expect(savedMsg.channel).toBe("offline");
      const savedAtt = parseAttachmentMessage(savedMsg.body)!;
      expect(savedAtt.exportCompleted).toBe(false);
      const sid = savedAtt.storageId ?? savedAtt.fileId;
      expect(mock.db.attVerified.has(sid)).toBe(true);
      expect(mock.db.attFiles.has(sid)).toBe(true);

      // 2. Re-export where writable.close() ALSO throws -> aborts stream, 0 attachment_delete, keeps local/false/verified!
      let reexpAbortCalls = 0;
      (window as unknown as Record<string, unknown>).showSaveFilePicker = vi.fn(async () => ({
        name: "r95-file.bin.pigeon-file",
        createWritable: async () => ({
          write: vi.fn(async () => {}),
          close: vi.fn(async () => {
            throw new Error("EIO: reexport close failed");
          }),
          abort: vi.fn(async () => {
            reexpAbortCalls += 1;
          }),
        }),
      }));
      await act(async () => {
        await expect(getStore().reexportOfflineAttachment(savedMsg)).rejects.toThrow(/EIO/);
      });
      expect(reexpAbortCalls).toBe(1);
      expect(attachmentDeleteCalls).toBe(0);
      expect(mock.db.attVerified.has(sid)).toBe(true);
      expect(getStore().messages[String(bob.id)].find((m) => m.id === savedMsg.id)?.status).toBe("local");
      expect(parseAttachmentMessage(getStore().messages[String(bob.id)].find((m) => m.id === savedMsg.id)!.body)?.exportCompleted).toBe(false);

      // 3. Subsequent re-export succeeds -> writes valid offline stream, sets exportCompleted=true & deliveryKind="fsa"!
      const writtenParts: string[] = [];
      (window as unknown as Record<string, unknown>).showSaveFilePicker = vi.fn(async () => ({
        name: "r95-file.bin.pigeon-file",
        createWritable: async () => ({
          write: vi.fn(async (data: Uint8Array | string) => {
            writtenParts.push(typeof data === "string" ? data : new TextDecoder().decode(data));
          }),
          close: vi.fn(async () => {}),
          abort: vi.fn(async () => {}),
        }),
      }));
      await act(async () => {
        const res = await getStore().reexportOfflineAttachment(savedMsg);
        expect(res.deliveryKind).toBe("fsa");
      });
      const exportedText = writtenParts.join("");
      expect(exportedText).toContain("pigeon-offline-stream");
      expect(exportedText).toContain("-----BEGIN PIGEON MESSAGE-----");
      expect(exportedText).toContain("nonceB64");
      const doneAtt = parseAttachmentMessage(getStore().messages[String(bob.id)].find((m) => m.id === savedMsg.id)!.body)!;
      expect(doneAtt.exportCompleted).toBe(true);
      expect(doneAtt.deliveryKind).toBe("fsa");
      expect(attachmentDeleteCalls).toBe(0);
    } finally {
      (window as unknown as Record<string, unknown>).showSaveFilePicker = origPicker;
    }
  }, 30000);

  it("Round-10 R9-6: cross-profile late message_update_body resolution and late error during reexport NEVER leak Profile A filename/error into Profile B toasts or rendered UI; same-session writeback failure shows explicit warning", async () => {
    const bobPeer = await makePeerWithBundle("BobR96", "bob-r96@example.test");
    const origPicker = (window as unknown as Record<string, unknown>).showSaveFilePicker;
    try {
      (window as unknown as Record<string, unknown>).showSaveFilePicker = vi.fn(async () => ({
        name: "top-secret-alpha-plan.bin.pigeon-file",
        createWritable: async () => ({
          write: vi.fn(async () => {}),
          close: vi.fn(async () => {}),
          abort: vi.fn(async () => {}),
        }),
      }));

      let currentMsgForBubble: Message | null = null;
      let storeRef!: ReturnType<typeof useStore>;
      function CrossProfileHarness() {
        storeRef = useStore();
        const liveMsg = currentMsgForBubble
          ? Object.values(storeRef.messages).flat().find((m) => m.id === currentMsgForBubble!.id) ?? null
          : null;
        return (
          <div>
            {liveMsg && <MessageBubble message={liveMsg} isDirectChat />}
            <div data-testid="r96-toast-host">
              {storeRef.toasts.map((t) => (
                <div key={t.id} data-testid="r96-toast-item">
                  {t.text}
                </div>
              ))}
            </div>
          </div>
        );
      }

      const ui = render(
        <StoreProvider allowInsecureRoomUrls>
          <CrossProfileHarness />
        </StoreProvider>,
      );
      await waitFor(() => expect(storeRef.ready).toBe(true));

      // Create Profile A ("default") with secret offline attachment
      await act(async () => {
        await storeRef.createIdentity({ name: "AliceA", email: "alice-a-r96@example.test", passphrase: PASS, curve: "curve25519" });
      });
      let bobA!: Contact;
      await act(async () => {
        bobA = await storeRef.addContactFromKey(bobPeer.bundleStr, "BobR96");
      });
      await act(async () => {
        await storeRef.sendFile(
          { contact: bobA },
          { name: "top-secret-alpha-plan.bin", type: "application/octet-stream", data: new Uint8Array([42, 43, 44]) },
          { autoDownloadOffline: false },
        );
      });
      const secretMsgA = storeRef.messages[String(bobA.id)].find(
        (m) => parseAttachmentMessage(m.body)?.name === "top-secret-alpha-plan.bin",
      )!;
      expect(secretMsgA).toBeTruthy();

      // Create Profile B and create its identity, then switch back to Profile A & unlock Profile A
      await act(async () => {
        await storeRef.createProfile("ProfileB-R96");
      });
      const profileBId = storeRef.activeProfileId;
      expect(profileBId).not.toBe("default");
      await act(async () => {
        await storeRef.createIdentity({ name: "UserB", email: "user-b-r96@example.test", passphrase: PASS, curve: "curve25519" });
      });
      await act(async () => {
        await storeRef.switchProfile("default");
      });
      await act(async () => {
        await storeRef.unlock(PASS);
      });

      const liveSecretMsgA = storeRef.messages[String(bobA.id)].find((m) => m.id === secretMsgA.id)!;
      currentMsgForBubble = liveSecretMsgA;
      await act(async () => {
        await storeRef.refresh();
      });

      // --- Part 1: Pause message_update_body AFTER commit -> switch & unlock Profile B -> release late success! ---
      const pauseUpdateBody = createDeferred<void>();
      let updateBodyPaused = false;
      invokeInterceptor = async (cmd, args, next) => {
        if (cmd === "message_update_body" && args?.id === secretMsgA.id && !updateBodyPaused) {
          updateBodyPaused = true;
          const res = await next();
          await pauseUpdateBody.promise;
          return res;
        }
        return next();
      };
      const reexpLateOk = storeRef.reexportOfflineAttachment(liveSecretMsgA).catch((e) => e);
      await waitFor(() => expect(updateBodyPaused).toBe(true), { timeout: 5000 });

      // Switch to Profile B & unlock Profile B while Profile A's message_update_body is still paused!
      currentMsgForBubble = null;
      await act(async () => {
        await storeRef.switchProfile(profileBId);
      });
      await act(async () => {
        await storeRef.unlock(PASS);
      });
      expect(storeRef.activeProfileId).toBe(profileBId);

      // Release Profile A's late response -> MUST NOT inject A's filename into Profile B's toasts OR rendered DOM!
      pauseUpdateBody.resolve();
      await act(async () => {
        await reexpLateOk;
        await new Promise((r) => setTimeout(r, 80));
      });
      expect(storeRef.toasts.some((t) => t.text.includes("top-secret-alpha-plan"))).toBe(false);
      expect(screen.getByTestId("r96-toast-host").textContent).not.toContain("top-secret-alpha-plan");

      // --- Part 2: Profile A re-export clicked via MessageBubble paused on attachment_read_chunk -> switch & unlock Profile B -> reject late error! ---
      invokeInterceptor = null;
      await act(async () => {
        await storeRef.switchProfile("default");
      });
      await act(async () => {
        await storeRef.unlock(PASS);
      });
      // Reset exportCompleted=false on a 2nd offline message for late-error + same-session writeback tests
      await act(async () => {
        await storeRef.sendFile(
          { contact: bobA },
          { name: "top-secret-alpha-plan-2.bin", type: "application/octet-stream", data: new Uint8Array([99, 98, 97]) },
          { autoDownloadOffline: false },
        );
      });
      const secretMsgA2 = storeRef.messages[String(bobA.id)].find(
        (m) => parseAttachmentMessage(m.body)?.name === "top-secret-alpha-plan-2.bin",
      )!;
      currentMsgForBubble = secretMsgA2;
      await act(async () => {
        await storeRef.refresh();
      });
      const pauseChunkErr = createDeferred<void>();
      let chunkErrPaused = false;
      invokeInterceptor = async (cmd, _args, next) => {
        if (cmd === "attachment_read_chunk" && !chunkErrPaused) {
          chunkErrPaused = true;
          await pauseChunkErr.promise;
          throw new Error("A-PROFILE-SECRET-DISK-ERR: top-secret-alpha-plan-2.bin");
        }
        return next();
      };
      const btn = await waitFor(() => screen.getByRole("button", { name: "重新导出" }));
      fireEvent.click(btn);
      await waitFor(() => expect(chunkErrPaused).toBe(true), { timeout: 5000 });
      // Switch & unlock Profile B while A's bubble click is mid-flight!
      currentMsgForBubble = null;
      await act(async () => {
        await storeRef.switchProfile(profileBId);
      });
      await act(async () => {
        await storeRef.unlock(PASS);
      });
      pauseChunkErr.resolve();
      await act(async () => {
        await new Promise((r) => setTimeout(r, 80));
      });
      expect(storeRef.toasts.some((t) => t.text.includes("A-PROFILE-SECRET-DISK-ERR") || t.text.includes("top-secret-alpha-plan"))).toBe(false);
      expect(screen.getByTestId("r96-toast-host").textContent).not.toContain("A-PROFILE-SECRET-DISK-ERR");
      expect(screen.getByTestId("r96-toast-host").textContent).not.toContain("top-secret-alpha-plan");

      // --- Part 3: Same-session control: finish() succeeds, message_update_body fails -> clear warning toast & stays exportCompleted=false ---
      invokeInterceptor = null;
      await act(async () => {
        await storeRef.switchProfile("default");
      });
      await act(async () => {
        await storeRef.unlock(PASS);
      });
      const liveA2 = storeRef.messages[String(bobA.id)].find((m) => m.id === secretMsgA2.id)!;
      invokeInterceptor = async (cmd, args, next) => {
        if (cmd === "message_update_body" && args?.id === secretMsgA2.id) {
          throw new Error("DB locked on writeback");
        }
        return next();
      };
      await act(async () => {
        await storeRef.reexportOfflineAttachment(liveA2);
      });
      expect(storeRef.toasts.some((t) => t.text.includes("本地状态记录更新失败"))).toBe(true);
      expect(
        parseAttachmentMessage(storeRef.messages[String(bobA.id)].find((m) => m.id === secretMsgA2.id)!.body)?.exportCompleted,
      ).toBe(false);
      ui.unmount();
    } finally {
      (window as unknown as Record<string, unknown>).showSaveFilePicker = origPicker;
    }
  }, 30000);

  it("Round-11 R10-1: locking while real sent_ack message_set_status is in-flight (paused before reject/cancel) synchronously persists DIRTY so re-unlock keeps row sending (never downgraded to failed) and non-retryable", async () => {
    const bobPeer = await makePeerWithBundle("BobR101", "bob-r101@example.test");
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "AliceR101", email: "alice-r101@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobPeer.bundleStr, "BobR101");
    });
    const relayWs = await connectRelayOnline(getStore, "wss://relay-r11-r101.example.test");
    const origSend = relayWs.send.bind(relayWs);

    // Pause message_set_status("sent") IN-FLIGHT (do NOT throw immediately!) when real sent_ack arrives!
    const pauseAckWrite = createDeferred<void>();
    let ackWriteEntered = false;
    let ackWriteMsgId = "";
    relayWs.send = (data: string) => {
      origSend(data);
      const p = JSON.parse(data) as Record<string, unknown>;
      if (p.type === "send" && typeof p.msg_id === "string") {
        ackWriteMsgId = p.msg_id;
        queueMicrotask(() => relayWs.emit({ type: "sent_ack", msg_id: p.msg_id, status: "sent" }));
      }
    };
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.status === "sent" && !ackWriteEntered) {
        ackWriteEntered = true;
        await pauseAckWrite.promise;
        // Simulate write failing/cancelled AFTER lock already happened!
        throw new Error("IPC cancelled after lock");
      }
      return next();
    };

    await act(async () => {
      await getStore().sendMessage(bob, "R11-R101-InFlightAckLock", undefined, { requiredChannel: "relay" });
    });
    await waitFor(() => expect(ackWriteEntered).toBe(true), { timeout: 3000 });
    const targetMsg = getStore().messages[String(bob.id)].find((m) => m.msgId === ackWriteMsgId)!;
    expect(targetMsg).toBeTruthy();
    expect(mock.db.messages.find((m) => m.id === targetMsg.id)?.status).toBe("sending");

    // Lock WHILE message_set_status("sent") is suspended!
    act(() => getStore().lock());
    // DIRTY sentinel MUST ALREADY be synchronously written by lockInternal!
    expect(localStorage.getItem("pigeon_pending_sent_dirty_v1")).toBe("1");

    // Now let the suspended message_set_status reject (catch sees !isGuardAlive())!
    pauseAckWrite.resolve();
    await new Promise((r) => setTimeout(r, 40));

    // Re-unlock -> row MUST remain protected "sending" in DB and memory (NOT downgraded to "failed") and reject retry!
    invokeInterceptor = null;
    relayWs.send = origSend;
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(mock.db.messages.find((m) => m.id === targetMsg.id)?.status).toBe("sending");
    const unlockedMsg = getStore().messages[String(bob.id)].find((m) => m.id === targetMsg.id)!;
    expect(unlockedMsg.status).toBe("sending");
    expect(localStorage.getItem("pigeon_pending_sent_dirty_v1")).toBe("1");
    await act(async () => {
      await expect(getStore().retryMessage(unlockedMsg)).rejects.toThrow(/无需重试|正在发送/);
    });
  }, 30000);

  it("Round-11 R10-2: receipt migration fails closed when localStorage dirty write throws QuotaExceededError — blocks unlock/relay until DB primary write succeeds, cancels cleanly on lock, fails closed if both fail, and preserves cutoff=3 for low-ts row id=4", async () => {
    const bobId = await pgp.generateIdentity({ name: "BobR102", email: "bob-r102@example.test", passphrase: "" });
    const bobFpr = normalizeFpr(bobId.fingerprint);
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "AliceR102", email: "alice-r102@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "BobR102");
    });
    const alicePub = getStore().identity!.publicKey;
    const decodeReceiptIds = async (frames: Array<Record<string, unknown>>): Promise<string[]> => {
      await pgp.unlockIdentity(bobId.privateKey, "");
      const out: string[] = [];
      try {
        for (const f of frames) {
          const parsed = parseBlocks((f.blocks as string[]).join("\n\n"));
          const asm = assemble(parsed.blocks);
          const dec = await pgp.decryptFrom(asm.binary!, alicePub);
          const txt = pgp.decodePgpContext(dec.text).text;
          out.push(...(JSON.parse(txt.slice(txt.indexOf("{"))) as { msgIds: string[] }).msgIds);
        }
      } finally {
        await pgp.unlockIdentity(getStore().identity!.privateKey, PASS);
      }
      return out;
    };

    // Seed normal readWatermarks (ts=300, id=3) + rows 1..3, and DELETE primary READ_RECEIPT_WATERMARKS_SETTING + dirty LS!
    const rwEnc = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({ [`chat:${bob.id}`]: { lastReadCreatedAt: 300, lastReadMsgId: 3 } }),
      "read-watermarks",
    );
    mock.db.settings.set("pigeon_read_watermarks_v1", rwEnc);
    mock.db.settings.delete(READ_RECEIPT_WM_SETTING);
    localStorage.removeItem("pigeon_read_receipt_wm_dirty_v1");
    mock.db.messages.push(
      { id: 1, contactId: bob.id, groupId: null, direction: "in", body: "r102-1", msgId: "r102-m-1", blocks: [], signatureOk: true, status: "local", senderFpr: bobFpr, channel: "relay", endpointId: null, createdAt: 100 },
      { id: 2, contactId: bob.id, groupId: null, direction: "in", body: "r102-2", msgId: "r102-m-2", blocks: [], signatureOk: true, status: "local", senderFpr: bobFpr, channel: "relay", endpointId: null, createdAt: 200 },
      { id: 3, contactId: bob.id, groupId: null, direction: "in", body: "r102-3", msgId: "r102-m-3", blocks: [], signatureOk: true, status: "local", senderFpr: bobFpr, channel: "relay", endpointId: null, createdAt: 300 },
    );

    const origSetItem = Storage.prototype.setItem;
    const setItemSpy = vi.spyOn(Storage.prototype, "setItem").mockImplementation(function (
      this: Storage,
      key: string,
      value: string,
    ) {
      if (key.includes("pigeon_read_receipt_wm_dirty_v1")) {
        throw new DOMException("Quota exceeded", "QuotaExceededError");
      }
      return origSetItem.call(this, key, value);
    });

    try {
      // --- Case A: LS throws QuotaExceededError AND DB settings_set is PAUSED -> workspace MUST NOT publish as unlocked while paused; locking cancels cleanly! ---
      const pauseDbWmA = createDeferred<void>();
      let dbWmAEntered = false;
      invokeInterceptor = async (cmd, args, next) => {
        if (cmd === "settings_set" && args?.key === READ_RECEIPT_WM_SETTING) {
          dbWmAEntered = true;
          await pauseDbWmA.promise;
          return next();
        }
        return next();
      };
      act(() => getStore().lock());
      const unlockAPromise = getStore().unlock(PASS).catch((e) => e);
      await waitFor(() => expect(dbWmAEntered).toBe(true), { timeout: 5000 });
      // Workspace MUST NOT be published as unlocked yet (no receiving opened before boundary persists)!
      expect(getStore().unlocked).toBe(false);
      expect(getStore().relayStatus).toBe("disconnected");
      // Lock during paused DB write -> cancels cleanly without publishing unlocked state!
      act(() => getStore().lock());
      pauseDbWmA.resolve();
      const errA = await unlockAPromise;
      expect(errA).toBeInstanceOf(Error);
      expect(getStore().unlocked).toBe(false);

      // --- Case B: BOTH LS QuotaExceededError AND DB settings_set FAIL -> strict fail-closed (unlock rejects, workspace stays locked)! ---
      mock.db.settings.delete(READ_RECEIPT_WM_SETTING);
      invokeInterceptor = async (cmd, args, next) => {
        if (cmd === "settings_set" && args?.key === READ_RECEIPT_WM_SETTING) {
          throw new Error("SQLITE_FULL: database or disk is full");
        }
        return next();
      };
      await act(async () => {
        await expect(getStore().unlock(PASS)).rejects.toThrow(/已读回执迁移边界/);
      });
      expect(getStore().unlocked).toBe(false);
      expect(mock.db.settings.get(READ_RECEIPT_WM_SETTING)).toBeUndefined();

      // --- Case C: LS throws QuotaExceededError, DB settings_set pauses then SUCCEEDS -> workspace unlocks ONLY after DB primary persists cutoff=3; subsequent low-ts row id=4 receives receipt! ---
      const pauseDbWmC = createDeferred<void>();
      let dbWmCEntered = false;
      invokeInterceptor = async (cmd, args, next) => {
        if (cmd === "settings_set" && args?.key === READ_RECEIPT_WM_SETTING) {
          dbWmCEntered = true;
          await pauseDbWmC.promise;
          return next();
        }
        return next();
      };
      const unlockCPromise = getStore().unlock(PASS);
      await waitFor(() => expect(dbWmCEntered).toBe(true), { timeout: 5000 });
      expect(getStore().unlocked).toBe(false);
      // Release DB settings_set -> succeeds & unlocks!
      pauseDbWmC.resolve();
      await act(async () => {
        await unlockCPromise;
      });
      expect(getStore().unlocked).toBe(true);
      const savedRaw = mock.db.settings.get(READ_RECEIPT_WM_SETTING);
      expect(savedRaw).toBeTruthy();
      const savedMap = parseReceiptWatermarksStrict(
        await pqSession.decryptLocalStringWithSession(null, savedRaw!, "read-receipt-watermarks", {
          allowLegacyPlaintext: false,
        }),
      );
      expect(savedMap[String(bob.id)]?.legacyCutoffRowId).toBe(3);

      // Receive low-timestamp row id=4 (createdAt=200 < 300), lock & re-unlock -> cutoff STILL 3, sends ONLY ["r102-m-4"]!
      mock.db.messages.push({
        id: 4,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: "r102-4-low-ts",
        msgId: "r102-m-4",
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "relay",
        endpointId: null,
        createdAt: 200,
      });
      invokeInterceptor = null;
      act(() => getStore().lock());
      await act(async () => {
        await getStore().unlock(PASS);
      });
      const relayWs = await connectRelayOnline(getStore, "wss://relay-r11-r102.example.test");
      await act(async () => {
        getStore().setView({ type: "chat", contactId: bob.id });
      });
      await waitFor(() => expect(relayWs.sent.filter((f) => f.type === "send").length).toBe(1), { timeout: 3000 });
      expect(await decodeReceiptIds(relayWs.sent.filter((f) => f.type === "send"))).toEqual(["r102-m-4"]);
    } finally {
      setItemSpy.mockRestore();
    }
  }, 30000);

  it("Round-11 R10-3: initial sendFile isolates cross-profile switch both BEFORE showSaveFilePicker returns (aborts writer, zero fileTransfers/ChatView/toast leak) and AFTER picker returns mid-transfer (preserves Profile B transfer on same contactId, zero A filename leak)", async () => {
    const bobPeer = await makePeerWithBundle("BobR103", "bob-r103@example.test");
    const origPicker = (window as unknown as Record<string, unknown>).showSaveFilePicker;
    try {
      let storeRef!: ReturnType<typeof useStore>;
      function ProfileTransferChatHarness() {
        storeRef = useStore();
        const [input, setInput] = React.useState("");
        const v = storeRef.view;
        const activeContact =
          v?.type === "chat"
            ? storeRef.contacts.find((c) => c.id === v.contactId)
            : undefined;
        return (
          <div>
            {activeContact && <ChatView contact={activeContact} input={input} setInput={setInput} />}
            <div data-testid="r103-toast-host">
              {storeRef.toasts.map((t) => (
                <div key={t.id}>{t.text}</div>
              ))}
            </div>
          </div>
        );
      }

      const ui = render(
        <StoreProvider allowInsecureRoomUrls>
          <ProfileTransferChatHarness />
        </StoreProvider>,
      );
      await waitFor(() => expect(storeRef.ready).toBe(true));

      // Create Profile A ("default") with Bob (contactId = 1)
      await act(async () => {
        await storeRef.createIdentity({ name: "AliceA103", email: "alice-a-r103@example.test", passphrase: PASS, curve: "curve25519" });
      });
      let bobA!: Contact;
      await act(async () => {
        bobA = await storeRef.addContactFromKey(bobPeer.bundleStr, "BobA103");
      });

      // Create Profile B with Bob (SAME numeric contactId = 1!)
      await act(async () => {
        await storeRef.createProfile("ProfileB-R103");
      });
      const profileBId = storeRef.activeProfileId;
      await act(async () => {
        await storeRef.createIdentity({ name: "UserB103", email: "user-b-r103@example.test", passphrase: PASS, curve: "curve25519" });
      });
      let bobB!: Contact;
      await act(async () => {
        bobB = await storeRef.addContactFromKey(bobPeer.bundleStr, "BobB103");
      });
      expect(bobB.id).toBe(bobA.id);

      // Switch back to Profile A & unlock Profile A
      await act(async () => {
        await storeRef.switchProfile("default");
      });
      await act(async () => {
        await storeRef.unlock(PASS);
      });

      // --- Sub-scenario 1: Switch A -> B BEFORE showSaveFilePicker returns ---
      const pausePicker1 = createDeferred<void>();
      let picker1Opened = false;
      let writer1AbortCalls = 0;
      (window as unknown as Record<string, unknown>).showSaveFilePicker = vi.fn(async () => {
        picker1Opened = true;
        await pausePicker1.promise;
        return {
          name: "alpha-secret-picker-before.bin.pigeon-file",
          createWritable: async () => ({
            write: vi.fn(async () => {}),
            close: vi.fn(async () => {}),
            abort: vi.fn(async () => {
              writer1AbortCalls += 1;
            }),
          }),
        };
      });

      const sendA1 = storeRef
        .sendFile(
          { contact: bobA },
          { name: "alpha-secret-picker-before.bin", type: "application/octet-stream", data: new Uint8Array([1, 2, 3, 4]) },
        )
        .catch((e) => e);
      await waitFor(() => expect(picker1Opened).toBe(true), { timeout: 3000 });

      // Switch to Profile B, unlock, and open BobB's ChatView (same numeric contactId!)
      await act(async () => {
        await storeRef.switchProfile(profileBId);
      });
      await act(async () => {
        await storeRef.unlock(PASS);
      });
      await act(async () => {
        storeRef.setView({ type: "chat", contactId: bobB.id });
      });

      // Release Profile A's picker -> writer MUST abort, and Profile B's fileTransfers, ChatView, and toasts MUST have ZERO trace of A's filename!
      pausePicker1.resolve();
      await act(async () => {
        const res = await sendA1;
        expect((res as { cancelled?: boolean })?.cancelled).toBe(true);
        await new Promise((r) => setTimeout(r, 60));
      });
      expect(writer1AbortCalls).toBe(1);
      expect(Object.keys(storeRef.fileTransfers)).toHaveLength(0);
      expect(ui.container.textContent).not.toContain("alpha-secret-picker-before");
      expect(screen.getByTestId("r103-toast-host").textContent).not.toContain("alpha-secret-picker-before");

      // --- Sub-scenario 2: Switch A -> B AFTER picker returns (mid attachment_put_chunk), while B runs its own transfer on same contactId ---
      await act(async () => {
        await storeRef.switchProfile("default");
      });
      await act(async () => {
        await storeRef.unlock(PASS);
      });
      let writer2AbortCalls = 0;
      (window as unknown as Record<string, unknown>).showSaveFilePicker = vi.fn(async () => ({
        name: "alpha-secret-mid-chunk.bin.pigeon-file",
        createWritable: async () => ({
          write: vi.fn(async () => {}),
          close: vi.fn(async () => {}),
          abort: vi.fn(async () => {
            writer2AbortCalls += 1;
          }),
        }),
      }));

      const pauseChunkA2 = createDeferred<void>();
      let chunkA2Paused = false;
      const pauseChunkB = createDeferred<void>();
      let chunkBPaused = false;
      invokeInterceptor = async (cmd, _args, next) => {
        if (cmd === "attachment_put_chunk") {
          if (!chunkA2Paused) {
            chunkA2Paused = true;
            await pauseChunkA2.promise;
            return next();
          }
          if (storeRef.activeProfileId === profileBId && !chunkBPaused) {
            chunkBPaused = true;
            await pauseChunkB.promise;
            return next();
          }
        }
        return next();
      };

      const sendA2 = storeRef
        .sendFile(
          { contact: bobA },
          { name: "alpha-secret-mid-chunk.bin", type: "application/octet-stream", data: new Uint8Array([5, 6, 7, 8]) },
        )
        .catch((e) => e);
      await waitFor(() => expect(chunkA2Paused).toBe(true), { timeout: 5000 });

      // Switch to Profile B & unlock & open BobB's ChatView, then start Profile B's own transfer on same contactId!
      await act(async () => {
        await storeRef.switchProfile(profileBId);
      });
      await act(async () => {
        await storeRef.unlock(PASS);
      });
      await act(async () => {
        storeRef.setView({ type: "chat", contactId: bobB.id });
      });
      (window as unknown as Record<string, unknown>).showSaveFilePicker = vi.fn(async () => ({
        name: "beta-own-transfer.bin.pigeon-file",
        createWritable: async () => ({
          write: vi.fn(async () => {}),
          close: vi.fn(async () => {}),
          abort: vi.fn(async () => {}),
        }),
      }));
      const sendB = storeRef.sendFile(
        { contact: bobB },
        { name: "beta-own-transfer.bin", type: "application/octet-stream", data: new Uint8Array([9, 10, 11, 12]) },
      );
      await waitFor(() => expect(chunkBPaused).toBe(true), { timeout: 5000 });
      expect(Object.values(storeRef.fileTransfers).some((t) => t.name === "beta-own-transfer.bin")).toBe(true);

      // Now release Profile A's paused mid-chunk so A enters catch/finally while Profile B is actively transferring!
      pauseChunkA2.resolve();
      await act(async () => {
        await sendA2;
        await new Promise((r) => setTimeout(r, 60));
      });
      expect(writer2AbortCalls).toBe(1);
      // Profile B's transfer MUST remain completely intact AND zero trace of Profile A's filename anywhere!
      expect(Object.values(storeRef.fileTransfers).some((t) => t.name === "beta-own-transfer.bin")).toBe(true);
      expect(Object.values(storeRef.fileTransfers).some((t) => t.name.includes("alpha-secret"))).toBe(false);
      expect(ui.container.textContent).not.toContain("alpha-secret-mid-chunk");
      expect(screen.getByTestId("r103-toast-host").textContent).not.toContain("alpha-secret-mid-chunk");

      // Cleanly finish Profile B's transfer
      pauseChunkB.resolve();
      await act(async () => {
        const resB = await sendB;
        expect(resB.deliveryKind).toBe("fsa");
      });
      ui.unmount();
    } finally {
      (window as unknown as Record<string, unknown>).showSaveFilePicker = origPicker;
    }
  }, 30000);

  it("Round-12 R10-1b: when localStorage DIRTY write throws QuotaExceededError at lock with in-flight sent_ack, immediate unlock awaits DB DIRTY fallback, fails closed if DB fallback fails (re-persisting or aborting unlock), and isolates A->B profile switch while preserving A protection", async () => {
    const bobPeer = await makePeerWithBundle("BobR12", "bob-r12@example.test");
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "AliceA12", email: "alice-a-r12@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bobA!: Contact;
    await act(async () => {
      bobA = await getStore().addContactFromKey(bobPeer.bundleStr, "BobA12");
    });

    // Also pre-create Profile B for Scenario 3 (A -> B switch isolation)
    await act(async () => {
      await getStore().createProfile("ProfileB-R12");
    });
    const profileBId = getStore().activeProfileId;
    await act(async () => {
      await getStore().createIdentity({ name: "UserB12", email: "user-b-r12@example.test", passphrase: PASS, curve: "curve25519" });
    });
    await act(async () => {
      await getStore().switchProfile("default");
    });
    await act(async () => {
      await getStore().unlock(PASS);
    });

    const origSetItem = Storage.prototype.setItem;
    const setItemSpy = vi.spyOn(Storage.prototype, "setItem").mockImplementation(function (
      this: Storage,
      key: string,
      value: string,
    ) {
      if (key.includes("pigeon_pending_sent_dirty_v1")) {
        throw new DOMException("Quota exceeded", "QuotaExceededError");
      }
      return origSetItem.call(this, key, value);
    });

    try {
      // Helper: send a message on relay, emit real sent_ack, and pause message_set_status("sent") IN-FLIGHT!
      const triggerInFlightSentAck = async (
        relayUrl: string,
        text: string,
      ): Promise<{ msg: Message; releaseAckFail: () => void; restoreWs: () => void }> => {
        const ws = await connectRelayOnline(getStore, relayUrl);
        const origSend = ws.send.bind(ws);
        const pauseAck = createDeferred<void>();
        let entered = false;
        let sentMsgId = "";
        ws.send = (data: string) => {
          origSend(data);
          const p = JSON.parse(data) as Record<string, unknown>;
          if (p.type === "send" && typeof p.msg_id === "string") {
            sentMsgId = p.msg_id;
            queueMicrotask(() => ws.emit({ type: "sent_ack", msg_id: p.msg_id, status: "sent" }));
          }
        };
        const prevInterceptor = invokeInterceptor;
        invokeInterceptor = async (cmd, args, next) => {
          if (cmd === "message_set_status" && args?.status === "sent" && !entered) {
            entered = true;
            await pauseAck.promise;
            throw new Error("IPC cancelled after lock");
          }
          return prevInterceptor ? prevInterceptor(cmd, args, next) : next();
        };
        await act(async () => {
          await getStore().sendMessage(bobA, text, undefined, { requiredChannel: "relay" });
        });
        await waitFor(() => expect(entered).toBe(true), { timeout: 3000 });
        const msg = getStore().messages[String(bobA.id)].find((m) => m.msgId === sentMsgId)!;
        expect(msg).toBeTruthy();
        expect(mock.db.messages.find((m) => m.id === msg.id)?.status).toBe("sending");
        return {
          msg,
          releaseAckFail: () => pauseAck.resolve(),
          restoreWs: () => {
            ws.send = origSend;
          },
        };
      };

      // --- Scenario 1: LS fails + DB DIRTY fallback PAUSED + immediate unlock -> unlock MUST await fallback (no premature DB read/downgrade), then succeed keeping row "sending"! ---
      const pauseDbDirty1 = createDeferred<void>();
      let dbDirty1Entered = false;
      let dbDirty1Settled = false;
      let dirtyReadBeforeFallbackSettled = false;
      invokeInterceptor = async (cmd, args, next) => {
        if (cmd === "settings_set" && args?.key === "pigeon_pending_sent_dirty_v1" && args?.value === "1" && !dbDirty1Entered) {
          dbDirty1Entered = true;
          await pauseDbDirty1.promise;
          const res = await next();
          dbDirty1Settled = true;
          return res;
        }
        if (cmd === "settings_get" && args?.key === "pigeon_pending_sent_dirty_v1" && dbDirty1Entered && !dbDirty1Settled) {
          dirtyReadBeforeFallbackSettled = true;
        }
        return next();
      };
      const s1 = await triggerInFlightSentAck("wss://relay-r12-s1.example.test", "R12-S1-PauseFallback");
      act(() => getStore().lock());
      await waitFor(() => expect(dbDirty1Entered).toBe(true), { timeout: 3000 });
      expect(localStorage.getItem("pigeon_pending_sent_dirty_v1")).toBeNull();
      // Immediately start unlock while DB DIRTY fallback is STILL suspended!
      const unlock1Promise = getStore().unlock(PASS);
      await new Promise((r) => setTimeout(r, 80));
      // Unlock MUST still be waiting for DB DIRTY fallback — MUST NOT have read DB or downgraded sending!
      expect(getStore().unlocked).toBe(false);
      expect(dirtyReadBeforeFallbackSettled).toBe(false);
      expect(mock.db.messages.find((m) => m.id === s1.msg.id)?.status).toBe("sending");

      // Release DB DIRTY fallback to succeed + fail the original message_set_status!
      pauseDbDirty1.resolve();
      s1.releaseAckFail();
      await act(async () => {
        await unlock1Promise;
      });
      s1.restoreWs();
      invokeInterceptor = null;
      expect(getStore().unlocked).toBe(true);
      expect(mock.db.settings.get("pigeon_pending_sent_dirty_v1")).toBe("1");
      expect(mock.db.messages.find((m) => m.id === s1.msg.id)?.status).toBe("sending");
      const s1Unlocked = getStore().messages[String(bobA.id)].find((m) => m.id === s1.msg.id)!;
      expect(s1Unlocked.status).toBe("sending");
      await act(async () => {
        await expect(getStore().retryMessage(s1Unlocked)).rejects.toThrow(/无需重试|正在发送/);
      });

      // Clear Scenario 1 DB state cleanly for Scenario 2
      mock.db.messages.find((m) => m.id === s1.msg.id)!.status = "sent";
      mock.db.settings.delete("pigeon_pending_sent_dirty_v1");
      mock.db.settings.delete("pigeon_protected_dirty_sending_v1");
      act(() => getStore().lock());
      await act(async () => {
        await getStore().unlock(PASS);
      });

      // --- Scenario 2: LS fails + lock DB DIRTY fallback FAILS -> (2b) if unlock DB re-persist ALSO fails -> unlock rejects fail-closed & DB row stays "sending"; (2a) once unlock DB re-persist succeeds -> DB gets DIRTY="1" & row stays "sending"! ---
      let failDirtyWrites = true;
      let dirtyWriteAttempts = 0;
      invokeInterceptor = async (cmd, args, next) => {
        if (cmd === "settings_set" && args?.key === "pigeon_pending_sent_dirty_v1" && args?.value === "1") {
          dirtyWriteAttempts += 1;
          if (failDirtyWrites) {
            throw new Error("SQLITE_BUSY: cannot persist DIRTY");
          }
        }
        return next();
      };
      const s2 = await triggerInFlightSentAck("wss://relay-r12-s2.example.test", "R12-S2-FallbackFail");
      act(() => getStore().lock());
      await waitFor(() => expect(dirtyWriteAttempts).toBe(1), { timeout: 3000 });
      s2.releaseAckFail();
      await new Promise((r) => setTimeout(r, 40));

      // Subcase 2b: unlock re-persist ALSO fails -> unlock MUST fail-closed (stay locked, NEVER downgrade DB row to failed)!
      await act(async () => {
        await expect(getStore().unlock(PASS)).rejects.toThrow(/保护标记/);
      });
      expect(dirtyWriteAttempts).toBe(2);
      expect(getStore().unlocked).toBe(false);
      expect(mock.db.messages.find((m) => m.id === s2.msg.id)?.status).toBe("sending");

      // Subcase 2a: now allow DB DIRTY write during unlock -> unlock succeeds with fail-closed protection persisted!
      failDirtyWrites = false;
      await act(async () => {
        await getStore().unlock(PASS);
      });
      s2.restoreWs();
      invokeInterceptor = null;
      expect(dirtyWriteAttempts).toBe(3);
      expect(getStore().unlocked).toBe(true);
      expect(mock.db.settings.get("pigeon_pending_sent_dirty_v1")).toBe("1");
      expect(mock.db.messages.find((m) => m.id === s2.msg.id)?.status).toBe("sending");
      const s2Unlocked = getStore().messages[String(bobA.id)].find((m) => m.id === s2.msg.id)!;
      expect(s2Unlocked.status).toBe("sending");
      await act(async () => {
        await expect(getStore().retryMessage(s2Unlocked)).rejects.toThrow(/无需重试|正在发送/);
      });

      // Clear Scenario 2 DB state cleanly for Scenario 3
      mock.db.messages.find((m) => m.id === s2.msg.id)!.status = "sent";
      mock.db.settings.delete("pigeon_pending_sent_dirty_v1");
      mock.db.settings.delete("pigeon_protected_dirty_sending_v1");
      act(() => getStore().lock());
      await act(async () => {
        await getStore().unlock(PASS);
      });

      // --- Scenario 3: Profile A lock DB DIRTY fallback PAUSED -> switch & unlock Profile B -> release A's old DB fallback (must NOT pollute B!) -> switch back & unlock Profile A (A's row MUST STILL be protected!) ---
      const pauseDbDirtyA3 = createDeferred<void>();
      let dbDirtyA3Entered = false;
      invokeInterceptor = async (cmd, args, next) => {
        if (cmd === "settings_set" && args?.key === "pigeon_pending_sent_dirty_v1" && args?.value === "1" && !dbDirtyA3Entered) {
          dbDirtyA3Entered = true;
          await pauseDbDirtyA3.promise;
          return next();
        }
        return next();
      };
      const s3 = await triggerInFlightSentAck("wss://relay-r12-s3.example.test", "R12-S3-SwitchAtoB");
      act(() => getStore().lock());
      await waitFor(() => expect(dbDirtyA3Entered).toBe(true), { timeout: 3000 });
      s3.releaseAckFail();

      // Switch to Profile B & unlock Profile B while Profile A's DB DIRTY fallback is STILL suspended!
      await act(async () => {
        await getStore().switchProfile(profileBId);
      });
      await act(async () => {
        await getStore().unlock(PASS);
      });
      expect(getStore().activeProfileId).toBe(profileBId);
      expect(getStore().unlocked).toBe(true);

      // Release Profile A's stale DB DIRTY fallback now that Profile B is active ->
      // epoch mismatch rejects it cleanly -> Profile B's DB MUST have ZERO DIRTY contamination!
      pauseDbDirtyA3.resolve();
      await new Promise((r) => setTimeout(r, 60));
      expect(mock.db.settings.get("pigeon_pending_sent_dirty_v1")).toBeUndefined();

      // Now switch back to Profile A & unlock Profile A ->
      // Profile A's per-profile fail-closed memory sentinel MUST trigger, persist DIRTY="1" to A's DB, and keep s3.msg "sending"!
      invokeInterceptor = null;
      await act(async () => {
        await getStore().switchProfile("default");
      });
      await act(async () => {
        await getStore().unlock(PASS);
      });
      s3.restoreWs();
      expect(getStore().activeProfileId).toBe("default");
      expect(mock.db.settings.get("pigeon_pending_sent_dirty_v1")).toBe("1");
      expect(mock.db.messages.find((m) => m.id === s3.msg.id)?.status).toBe("sending");
      const s3Unlocked = getStore().messages[String(bobA.id)].find((m) => m.id === s3.msg.id)!;
      expect(s3Unlocked.status).toBe("sending");
      await act(async () => {
        await expect(getStore().retryMessage(s3Unlocked)).rejects.toThrow(/无需重试|正在发送/);
      });
    } finally {
      setItemSpy.mockRestore();
    }
  }, 30000);
});
