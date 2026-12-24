// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { createMockTauriDb } from "./mockTauriDb";

const mockDb = createMockTauriDb();
let invokeInterceptor: ((cmd: string, args?: Record<string, unknown>) => Promise<unknown> | null) | null = null;

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => {
    const custom = invokeInterceptor?.(cmd, args);
    if (custom !== null && custom !== undefined) return custom;
    return mockDb.invoke(cmd, args);
  },
}));

vi.mock("../lib/platform", () => ({
  copyText: vi.fn().mockResolvedValue(undefined),
  openExternalUrl: vi.fn().mockResolvedValue(undefined),
  pasteText: vi.fn().mockResolvedValue(""),
  saveTextFile: vi.fn().mockResolvedValue(null),
  pickTextFile: vi.fn().mockResolvedValue(null),
}));

import {
  MAX_FUTURE_CLOCK_SKEW_MS,
  MAX_NETWORK_SEND_LAG_MS,
  MIN_VALID_MSG_TS,
  normalizeServerTimestampMs,
  resolveInboundMessageTimestamp,
  sortMessagesChronologically,
  upsertSortedMessage,
} from "../lib/messageOrdering";
import { AppInner } from "../App";
import { StoreProvider, useStore } from "../lib/store";
import { MemoryRoomStore, RoomEngine, RoomError, authPayload, parseRoomConfig } from "../../pigeon-room/core/src/index";
import * as openpgp from "openpgp";
import * as pgp from "../lib/pgp";
import * as pqSession from "../lib/pqSession";
import { buildSignedBundle, createKeyring, normalizeFpr, type BundleV2 } from "../lib/bundle";
import { sealV2 } from "../lib/seal";
import { parseSeal, sealToBytes } from "../lib/km";
import { assemble, bytesToBase64, parseBlocks, randomMsgId, splitMessage } from "../lib/envelope";
import {
  encodeHistorySyncPayload,
  historySyncRoomId,
  parseHistorySyncPayload,
  type HistorySyncPayload,
} from "../lib/historySync";
import type { WebSocketLike } from "../lib/relay";
import type { Message } from "../lib/types";
import { NET_FILE_BLOCK_SIZE, type FileManifestPayload } from "../lib/fileTransfer";

class FakeSocket implements WebSocketLike {
  sent: Array<Record<string, unknown>> = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;
  autoSyncAck = false;

  send(data: string) {
    const frame = JSON.parse(data) as Record<string, unknown>;
    this.sent.push(frame);
    if (this.autoSyncAck && frame.type === "sync_send" && typeof frame.msg_id === "string") {
      const msgId = frame.msg_id;
      queueMicrotask(() => {
        if (!this.closed) {
          this.emit({ type: "sync_ack", msg_id: msgId, delivered: 1, queued: 0 });
        }
      });
    }
  }
  close() {
    this.closed = true;
    this.onclose?.();
  }
  emit(frame: Record<string, unknown>) {
    this.onmessage?.({ data: JSON.stringify(frame) });
  }
  drain(): Array<Record<string, unknown>> {
    const out = this.sent;
    this.sent = [];
    return out;
  }
}

function makeMsg(overrides: Partial<Message> & { id: number; createdAt: number }): Message {
  return {
    contactId: 1,
    groupId: null,
    direction: "in",
    body: `msg-${overrides.id}`,
    msgId: `M_${overrides.id}`,
    blocks: [],
    signatureOk: true,
    status: "local",
    senderFpr: "b".repeat(40),
    channel: "relay",
    ...overrides,
  };
}

async function makePeerWithBundle(name: string, email: string) {
  const id = await pgp.generateIdentity({ name, email, passphrase: "" });
  const kr = createKeyring();
  const bundle = await buildSignedBundle(
    {
      pgpPublic: id.publicKey,
      pgpFpr: id.fingerprint,
      keyring: kr,
    },
    (payload) => pgp.signDetachedWithPrivateKeyB64(payload, id.privateKey, ""),
  );
  return {
    id,
    fpr: normalizeFpr(id.fingerprint),
    kr,
    bundle,
    bundleJson: JSON.stringify(bundle),
  };
}

function dmRoomId(a: string, b: string) {
  const [x, y] = [normalizeFpr(a), normalizeFpr(b)].sort();
  return `relay-dm:${x}:${y}`;
}

function makeSealedBlocks(params: {
  sender: Awaited<ReturnType<typeof makePeerWithBundle>>;
  recipientFpr: string;
  recipientBundle: BundleV2;
  text: string;
  msgId: string;
  roomId: string;
  nowMs?: number;
}): string[] {
  const seal = sealV2(
    params.text,
    { fpr: params.sender.fpr, keyring: params.sender.kr },
    [{ fpr: normalizeFpr(params.recipientFpr), bundle: params.recipientBundle }],
    {
      bundle: params.sender.bundle,
      ctx: {
        roomId: params.roomId,
        msgId: params.msgId,
        recipients: [normalizeFpr(params.recipientFpr)],
      },
      nowMs: params.nowMs,
    },
  );
  return splitMessage(sealToBytes(seal), { msgId: params.msgId }).map((b) => b.text);
}

async function renderStore() {
  let latest!: ReturnType<typeof useStore>;
  function Probe() {
    latest = useStore();
    return null;
  }
  const view = render(
    <StoreProvider>
      <Probe />
    </StoreProvider>,
  );
  await waitFor(() => expect(latest?.ready).toBe(true));
  return { getStore: () => latest, ...view };
}

async function connectFakeRelay(
  getStore: () => ReturnType<typeof useStore>,
  sockets: FakeSocket[],
  opts?: { deviceSync?: boolean; deviceCount?: number },
) {
  const prevCount = sockets.length;
  act(() => {
    getStore().connectRelay("ws://localhost:8787");
  });
  await waitFor(() => expect(sockets.length).toBeGreaterThan(prevCount));
  const ws = sockets[sockets.length - 1];
  act(() => {
    ws.emit({ type: "hello", server_name: "TestRelay", nonce: `nonce-ts-${sockets.length}` });
  });
  await waitFor(() =>
    expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true),
  );
  const authFrame = ws.sent.find((f) => f.type === "auth" || f.type === "register");
  const myBundle = authFrame?.bundle ? (JSON.parse(String(authFrame.bundle)) as BundleV2) : null;
  const myDevId = authFrame?.device_id ? String(authFrame.device_id) : undefined;
  act(() => {
    ws.emit({
      type: "auth_ok",
      token: "tok-ts-1",
      queued: 0,
      ...(opts?.deviceSync
        ? {
            device_sync_enabled: true,
            device_id: myDevId,
            device_count: opts.deviceCount ?? 2,
          }
        : {}),
    });
  });
  await waitFor(() => expect(getStore().relayStatus).toBe("online"));
  return { ws, myBundle, myDevId };
}

function mockScrollMetrics(
  scrollEl: HTMLElement,
  opts: { scrollHeight: number; clientHeight: number; scrollTop: number },
) {
  let currentTop = opts.scrollTop;
  let currentHeight = opts.scrollHeight;
  let currentClientHeight = opts.clientHeight;
  Object.defineProperty(scrollEl, "scrollHeight", {
    configurable: true,
    get: () => currentHeight,
    set: (v: number) => {
      currentHeight = v;
    },
  });
  Object.defineProperty(scrollEl, "clientHeight", {
    configurable: true,
    get: () => currentClientHeight,
    set: (v: number) => {
      currentClientHeight = v;
    },
  });
  Object.defineProperty(scrollEl, "scrollTop", {
    configurable: true,
    get: () => currentTop,
    set: (v: number) => {
      currentTop = v;
    },
  });
  return {
    setScrollHeight: (h: number) => {
      currentHeight = h;
    },
    setScrollTop: (t: number) => {
      currentTop = t;
    },
    getScrollTop: () => currentTop,
  };
}

function mockDividerOffsetTop(el: HTMLElement, offsetTop: number) {
  Object.defineProperty(el, "offsetTop", {
    configurable: true,
    get: () => offsetTop,
  });
}

beforeEach(() => {
  invokeInterceptor = null;
  mockDb.reset();
  pgp.lockIdentity();
  vi.clearAllMocks();
});

afterEach(() => {
  invokeInterceptor = null;
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("1. 纯函数：resolveInboundMessageTimestamp 与时间顺序排列", () => {
  const NOW = 1_750_000_000_000;

  it("保留真实历史离线排队发送时间戳，抵御不可信服务端回拨与发送者未来/远古伪造", () => {
    const threeHoursAgo = NOW - 3 * 3600_000;

    // 1) 真实 3 小时前发出的离线排队消息（服务端同时入队）原样保留
    expect(
      resolveInboundMessageTimestamp({
        signedTs: threeHoursAgo,
        serverQueuedAt: threeHoursAgo + 500,
        receivedAt: NOW,
        isNetwork: true,
      }),
    ).toBe(threeHoursAgo);

    // 2) 发送者伪造未来时间戳（超过 receivedAt + 60s） -> 仅受本地可信时钟夹紧到 receivedAt + 60s
    expect(
      resolveInboundMessageTimestamp({
        signedTs: NOW + 10 * 24 * 3600_000,
        serverQueuedAt: NOW,
        receivedAt: NOW,
        isNetwork: true,
      }),
    ).toBe(NOW + MAX_FUTURE_CLOCK_SKEW_MS);

    // 3) P1-01: 不可信中继/房间伪造极早 created_at（2000-01-01 或十位数伪造值）绝不得将真实签名时间向过去拉回
    expect(
      resolveInboundMessageTimestamp({
        signedTs: threeHoursAgo,
        serverQueuedAt: MIN_VALID_MSG_TS,
        receivedAt: NOW,
        isNetwork: true,
      }),
    ).toBe(threeHoursAgo);
    expect(
      resolveInboundMessageTimestamp({
        signedTs: threeHoursAgo,
        serverQueuedAt: 1_000_000_000,
        receivedAt: NOW,
        isNetwork: true,
      }),
    ).toBe(threeHoursAgo);

    // 4) P1-01: 服务端时钟落后发送者 10 分钟（良性中继时钟偏差）对真实签名时间零影响
    expect(
      resolveInboundMessageTimestamp({
        signedTs: threeHoursAgo,
        serverQueuedAt: threeHoursAgo - 10 * 60_000,
        receivedAt: NOW,
        isNetwork: true,
      }),
    ).toBe(threeHoursAgo);

    // 5) 网络消息发送者伪造超过 30 天的远古时间戳 -> 回退至合法窗口内的 serverQueuedAt（若无合法服务端时间则回退 receivedAt）
    expect(
      resolveInboundMessageTimestamp({
        signedTs: MIN_VALID_MSG_TS,
        serverQueuedAt: threeHoursAgo,
        receivedAt: NOW,
        isNetwork: true,
      }),
    ).toBe(threeHoursAgo);
    expect(
      resolveInboundMessageTimestamp({
        signedTs: NOW - MAX_NETWORK_SEND_LAG_MS - 1_000,
        serverQueuedAt: MIN_VALID_MSG_TS,
        receivedAt: NOW,
        isNetwork: true,
      }),
    ).toBe(NOW);

    // 6) 服务端伪造未来或超窗远古 serverQueuedAt：未来夹紧至 receivedAt，超 30 天远古直接丢弃回退至 receivedAt
    expect(
      resolveInboundMessageTimestamp({
        signedTs: null,
        serverQueuedAt: NOW + 10 * 60_000,
        receivedAt: NOW,
        isNetwork: true,
      }),
    ).toBe(NOW);
    expect(
      resolveInboundMessageTimestamp({
        signedTs: null,
        serverQueuedAt: MIN_VALID_MSG_TS,
        receivedAt: NOW,
        isNetwork: true,
      }),
    ).toBe(NOW);
    expect(
      resolveInboundMessageTimestamp({
        signedTs: null,
        serverQueuedAt: 1_000_000_000,
        receivedAt: NOW,
        isNetwork: true,
      }),
    ).toBe(NOW);

    // 7) 离线手动粘贴/导入允许保留超过 30 天的真实签名发送时间（仍夹紧未来上限）
    const sixtyDaysAgo = NOW - 60 * 24 * 3600_000;
    expect(
      resolveInboundMessageTimestamp({
        signedTs: sixtyDaysAgo,
        serverQueuedAt: null,
        receivedAt: NOW,
        isNetwork: false,
      }),
    ).toBe(sixtyDaysAgo);
    expect(
      resolveInboundMessageTimestamp({
        signedTs: NOW + 5 * 60_000,
        serverQueuedAt: null,
        receivedAt: NOW,
        isNetwork: false,
      }),
    ).toBe(NOW + MAX_FUTURE_CLOCK_SKEW_MS);

    // 8) 缺失/非法 signedTs 依次回退合法窗口内 serverQueuedAt -> receivedAt
    expect(
      resolveInboundMessageTimestamp({
        signedTs: MIN_VALID_MSG_TS - 1,
        serverQueuedAt: threeHoursAgo,
        receivedAt: NOW,
        isNetwork: true,
      }),
    ).toBe(threeHoursAgo);
    expect(
      resolveInboundMessageTimestamp({
        signedTs: Number.NaN,
        serverQueuedAt: -10,
        receivedAt: NOW,
        isNetwork: true,
      }),
    ).toBe(NOW);

    // P1-01: normalizeServerTimestampMs 严格仅接受 epoch 毫秒（>= MIN_VALID_MSG_TS），拒绝十位数秒启发式提升
    expect(normalizeServerTimestampMs(threeHoursAgo)).toBe(threeHoursAgo);
    expect(normalizeServerTimestampMs(1_000_000_000)).toBeUndefined();
    expect(normalizeServerTimestampMs(Math.floor(threeHoursAgo / 1000))).toBeUndefined();
    expect(normalizeServerTimestampMs(MIN_VALID_MSG_TS - 1)).toBeUndefined();
    expect(normalizeServerTimestampMs(0)).toBeUndefined();
    expect(normalizeServerTimestampMs("1700000000000")).toBeUndefined();
  });

  it("P2-04: sealV2 对非法 nowMs（<= 0 / 非整数 / NaN）严格抛错，与原生端一致", async () => {
    const sender = await makePeerWithBundle("SealSender", "sealsender@example.com");
    const recip = await makePeerWithBundle("SealRecip", "sealrecip@example.com");
    for (const badNowMs of [0, -1, -1_000, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() =>
        sealV2("hello", { fpr: sender.fpr, keyring: sender.kr }, [{ fpr: recip.fpr, bundle: recip.bundle }], {
          bundle: sender.bundle,
          nowMs: badNowMs,
        }),
      ).toThrow();
    }
  });

  it("upsertSortedMessage 与 sortMessagesChronologically 保持确定性 (createdAt ASC, id ASC) 顺序并幂等更新", () => {
    const mLive = makeMsg({ id: 2, createdAt: 20_000, body: "live" });
    const mQueuedEarly = makeMsg({ id: 5, createdAt: 10_000, body: "queued-early" });
    const mSameTsLowId = makeMsg({ id: 3, createdAt: 10_000, body: "same-ts-3" });
    const mMid = makeMsg({ id: 4, createdAt: 15_000, body: "mid" });

    let list: Message[] = [];
    list = upsertSortedMessage(list, mLive);
    list = upsertSortedMessage(list, mQueuedEarly);
    list = upsertSortedMessage(list, mSameTsLowId);
    list = upsertSortedMessage(list, mMid);
    expect(list.map((m) => m.id)).toEqual([3, 5, 4, 2]);

    // 重复 id 原地更新并重排（例如状态变化或时间修正）
    list = upsertSortedMessage(list, { ...mMid, status: "sent", body: "mid-updated" });
    expect(list.map((m) => m.id)).toEqual([3, 5, 4, 2]);
    expect(list[2].body).toBe("mid-updated");
    expect(list[2].status).toBe("sent");

    // 无序输入经 sortMessagesChronologically 稳定规整
    expect(sortMessagesChronologically([mLive, mQueuedEarly, mSameTsLowId, mMid]).map((m) => m.id)).toEqual([
      3, 5, 4, 2,
    ]);
  });
});

describe("2. Store 端到端：离线排队原始时间保留、乱序回填排序、PGP/Room 回退与重发保留时间", () => {
  it("3 小时前发出的 PigeonSeal v2 文本与文件清单晚于实时消息到达时，保留原发送时间、排在实时消息之前且跨锁屏持久", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const alice = await makePeerWithBundle("Alice", "alice@example.com");
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "Bob",
        email: "bob@example.com",
        passphrase: "pass-ts-1",
        curve: "curve25519",
      });
    });

    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    let aliceContact!: ReturnType<typeof useStore>["contacts"][number];
    await act(async () => {
      aliceContact = await getStore().addContactFromKey(alice.bundleJson, "Alice");
    });

    const { ws, myBundle: connectedBundle } = await connectFakeRelay(getStore, sockets);
    const myBundle = connectedBundle!;
    const roomId = dmRoomId(myFpr, alice.fpr);
    const now = Date.now();
    const threeHoursAgo = now - 3 * 3600_000;
    const twoHoursAgo = now - 2 * 3600_000;
    const liveTs = now - 2_000;

    // 1) 先收到一条实时消息（liveTs）
    const liveBlocks = makeSealedBlocks({
      sender: alice,
      recipientFpr: myFpr,
      recipientBundle: myBundle,
      text: "刚发出的实时消息",
      msgId: "LIVE_TS_1",
      roomId,
      nowMs: liveTs,
    });
    act(() => {
      ws.emit({
        type: "message",
        from: alice.fpr,
        group_id: null,
        msg_id: "LIVE_TS_1",
        blocks: liveBlocks,
        queue_id: 101,
        created_at: liveTs + 100,
      });
    });
    await waitFor(() => expect(getStore().messages[String(aliceContact.id)]?.length).toBe(1));

    // 2) 后收到 3 小时前发出的离线排队文本消息
    const queuedTextBlocks = makeSealedBlocks({
      sender: alice,
      recipientFpr: myFpr,
      recipientBundle: myBundle,
      text: "三小时前的离线文本",
      msgId: "QUEUED_TXT_1",
      roomId,
      nowMs: threeHoursAgo,
    });
    act(() => {
      ws.emit({
        type: "message",
        from: alice.fpr,
        group_id: null,
        msg_id: "QUEUED_TXT_1",
        blocks: queuedTextBlocks,
        queue_id: 102,
        created_at: threeHoursAgo + 300,
      });
    });
    await waitFor(() => expect(getStore().messages[String(aliceContact.id)]?.length).toBe(2));

    // 3) 再收到 2 小时前发出的离线排队文件清单
    const manifest: FileManifestPayload = {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: "file_ts_2h_ago",
      name: "report.pdf",
      mime: "application/pdf",
      size: 128,
      chunkSize: 192 * 1024,
      totalChunks: 1,
      sha256: "a".repeat(64),
      fileKeyB64: bytesToBase64(new Uint8Array(32).fill(7)),
      caption: "两小时前的离线文件",
    };
    const queuedFileBlocks = makeSealedBlocks({
      sender: alice,
      recipientFpr: myFpr,
      recipientBundle: myBundle,
      text: JSON.stringify(manifest),
      msgId: "QUEUED_FILE_1",
      roomId,
      nowMs: twoHoursAgo,
    });
    act(() => {
      ws.emit({
        type: "message",
        from: alice.fpr,
        group_id: null,
        msg_id: "QUEUED_FILE_1",
        blocks: queuedFileBlocks,
        queue_id: 103,
        created_at: twoHoursAgo + 250,
      });
    });
    await waitFor(() => expect(getStore().messages[String(aliceContact.id)]?.length).toBe(3));

    const ordered = getStore().messages[String(aliceContact.id)];
    expect(ordered.map((m) => m.msgId)).toEqual(["QUEUED_TXT_1", "QUEUED_FILE_1", "LIVE_TS_1"]);
    expect(ordered[0].createdAt).toBe(threeHoursAgo);
    expect(ordered[1].createdAt).toBe(twoHoursAgo);
    expect(ordered[2].createdAt).toBe(liveTs);

    // 锁屏再解锁：从加密 DB 重新加载后顺序与原始发送时间戳完全保持
    act(() => {
      getStore().lock();
    });
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await act(async () => {
      await getStore().unlock("pass-ts-1");
    });
    await waitFor(() => expect(getStore().unlocked).toBe(true));
    const reloaded = getStore().messages[String(aliceContact.id)];
    expect(reloaded.map((m) => m.msgId)).toEqual(["QUEUED_TXT_1", "QUEUED_FILE_1", "LIVE_TS_1"]);
    expect(reloaded[0].createdAt).toBe(threeHoursAgo);
    expect(reloaded[1].createdAt).toBe(twoHoursAgo);
    expect(reloaded[2].createdAt).toBe(liveTs);
  }, 30_000);

  it("经典 PGP PIGEON_CTX_V1 时间戳与中继 serverQueuedAt 回退生效，且 retryMessage 保留原 createdAt", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const peerId = await pgp.generateIdentity({ name: "LegacyPeer", email: "legacy@example.com", passphrase: "" });
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "Owner",
        email: "owner@example.com",
        passphrase: "pass-pgp-1",
        curve: "curve25519",
      });
    });

    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    const myPgpPub = getStore().identity!.publicKey;
    const peerFpr = normalizeFpr(peerId.fingerprint);
    let legacyContact!: ReturnType<typeof useStore>["contacts"][number];
    await act(async () => {
      legacyContact = await getStore().addContactFromKey(peerId.publicKey, "LegacyPeer");
    });

    const { ws } = await connectFakeRelay(getStore, sockets);
    const roomId = dmRoomId(myFpr, peerFpr);
    const now = Date.now();
    const fourHoursAgo = now - 4 * 3600_000;

    // 1) 经典 PGP 带 PIGEON_CTX_V1 ts
    const pgpPlain = pgp.encodePgpContext({
      text: "经典 PGP 历史消息",
      from: peerFpr,
      roomId,
      msgId: "PGP_TS_1",
      recipients: [myFpr],
      ts: fourHoursAgo,
    });
    const encKey = await openpgp.readKey({ armoredKey: myPgpPub });
    const signKey = await openpgp.readPrivateKey({ armoredKey: peerId.privateKey });
    const pgpBin = await openpgp.encrypt({
      message: await openpgp.createMessage({ binary: new TextEncoder().encode(pgpPlain) }),
      encryptionKeys: encKey,
      signingKeys: signKey,
      format: "binary",
    });
    const pgpBlocks = splitMessage(new Uint8Array(pgpBin), { msgId: "PGP_TS_1" }).map((b) => b.text);
    act(() => {
      ws.emit({
        type: "message",
        from: peerFpr,
        group_id: null,
        msg_id: "PGP_TS_1",
        blocks: pgpBlocks,
        queue_id: 201,
        created_at: fourHoursAgo + 400,
      });
    });
    await waitFor(() => expect(getStore().messages[String(legacyContact.id)]?.length).toBe(1));
    expect(getStore().messages[String(legacyContact.id)][0].createdAt).toBe(fourHoursAgo);

    // 2) 发送一条外发消息并模拟发送失败 -> 断连重连后触发跨路由重签 retryMessage，必须保留原始 createdAt
    await act(async () => {
      await getStore().sendMessage(legacyContact, "需要重试保留原时间");
    });
    const outMsg = getStore().messages[String(legacyContact.id)].find((m) => m.direction === "out")!;
    expect(outMsg).toBeDefined();
    const origCreatedAt = outMsg.createdAt;

    // 模拟锁屏重开（清空 outgoingTargetMapRef，强制 retryMessage 走重新签名分支）并推进时钟 10 秒
    act(() => {
      getStore().lock();
    });
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await act(async () => {
      await getStore().unlock("pass-pgp-1");
    });
    await waitFor(() => expect(getStore().unlocked).toBe(true));
    const { ws: ws2 } = await connectFakeRelay(getStore, sockets);
    expect(ws2).toBeDefined();

    const dateNowSpy = vi.spyOn(Date, "now").mockReturnValue(origCreatedAt + 60_000);
    try {
      const reloadedOut = getStore().messages[String(legacyContact.id)].find((m) => m.direction === "out")!;
      await act(async () => {
        await getStore().retryMessage(reloadedOut);
      });
      const retriedOut = getStore().messages[String(legacyContact.id)].find((m) => m.direction === "out")!;
      expect(retriedOut.createdAt).toBe(origCreatedAt);
    } finally {
      dateNowSpy.mockRestore();
    }
  }, 30_000);

  it("独立单房间通道传递 serverQueuedAt，防远古时间戳伪造并回退至房间入队时间", async () => {
    const roomOrigin = "https://room-ts.example.test";
    const roomSecret = "room-ts-sec";
    const roomStore = new MemoryRoomStore();
    const engine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "dm",
        ROOM_NAME: "TimestampRoom",
        ROOM_SECRET: roomSecret,
      }),
      store: roomStore,
      transports: ["http"],
    });

    const peer = await makePeerWithBundle("RoomPeer", "roompeer@example.com");
    const ch = await engine.issueChallenge();
    const sigObj = await openpgp.sign({
      message: await openpgp.createMessage({
        binary: authPayload("pigeon-room-join", peer.fpr, ch.nonce),
      }),
      signingKeys: await openpgp.readPrivateKey({ armoredKey: peer.id.privateKey }),
      detached: true,
      format: "binary",
    });
    const peerJoin = await engine.join(
      {
        fingerprint: peer.fpr,
        public_key: peer.id.publicKey,
        bundle: peer.bundleJson,
        nonce: ch.nonce,
        sig_b64: bytesToBase64(new Uint8Array(sigObj)),
        secret: roomSecret,
      },
      { peekQueue: true, expectedScope: roomOrigin },
    );
    if ("status" in peerJoin) throw new Error("expected approved peer join");

    const roomFetch: typeof fetch = (async (input, init) => {
      const url = new URL(String(input));
      const path = url.pathname.replace(/\/+$/, "") || "/";
      const method = (init?.method ?? "GET").toUpperCase();
      const headers = new Headers(init?.headers);
      const auth = headers.get("Authorization") ?? "";
      const token = auth.toLowerCase().startsWith("bearer ") ? auth.slice(7).trim() : "";
      const body = init?.body ? JSON.parse(String(init.body)) : {};
      const json = (b: unknown, s = 200) =>
        new Response(JSON.stringify(b), { status: s, headers: { "Content-Type": "application/json" } });
      try {
        if (method === "GET" && path === "/health") {
          return json(engine.health({ roomScope: roomOrigin, storageReady: true }));
        }
        if (path === "/api/challenge") return json(await engine.issueChallenge());
        if (path === "/api/join") return json(await engine.join(body, { peekQueue: true, expectedScope: roomOrigin }));
        if (path === "/api/auth") return json(await engine.auth(body, { peekQueue: true, expectedScope: roomOrigin }));
        if (path === "/api/send") {
          const fpr = await engine.authenticateToken(token);
          return json(await engine.send(fpr, body));
        }
        if (path === "/api/sync") {
          const fpr = await engine.authenticateToken(token);
          return json(await engine.sync(fpr, body));
        }
        if (path === "/api/ack") {
          const fpr = await engine.authenticateToken(token);
          return json(await engine.ack(fpr, body.queue_ids ?? []));
        }
        return json({ error: { code: "not_found", message: "not found" } }, 404);
      } catch (e) {
        if (e instanceof RoomError) return json({ error: { code: e.code, message: e.message } }, e.httpStatus);
        return json({ error: { code: "internal", message: String(e) } }, 500);
      }
    }) as typeof fetch;

    let latestStore!: ReturnType<typeof useStore>;
    function Probe() {
      latestStore = useStore();
      return null;
    }
    render(
      <StoreProvider roomFetch={roomFetch}>
        <Probe />
      </StoreProvider>,
    );
    await waitFor(() => expect(latestStore?.ready).toBe(true));

    await act(async () => {
      await latestStore.createIdentity({
        name: "RoomMe",
        email: "roomme@example.com",
        passphrase: "room-pass-1",
        curve: "curve25519",
      });
    });

    await act(async () => {
      await latestStore.joinRoomEndpoint({ url: roomOrigin, secret: roomSecret, alias: "TimestampRoom" });
    });

    await waitFor(() => expect(latestStore.contacts.some((c) => normalizeFpr(c.fingerprint) === peer.fpr)).toBe(true), {
      timeout: 10_000,
    });
    const peerContact = latestStore.contacts.find((c) => normalizeFpr(c.fingerprint) === peer.fpr)!;
    const myFpr = normalizeFpr(latestStore.identity!.fingerprint);
    const syncRes = await engine.sync(peer.fpr, {});
    const meMember = syncRes.room.members.find((m) => normalizeFpr(m.fingerprint) === myFpr);
    const myBundle = JSON.parse(String(meMember?.bundle)) as BundleV2;

    // 发送者故意伪造 60 天前的 signedTs（超过 30 天网络滞后上限），由房间入队
    const ancientSpoofTs = Date.now() - 60 * 24 * 3600_000;
    const beforeRoomSend = Date.now();
    const blocks = makeSealedBlocks({
      sender: peer,
      recipientFpr: myFpr,
      recipientBundle: myBundle,
      text: "远古伪造时间应回退至房间入队时间",
      msgId: "ROOM_SPOOF_1",
      roomId: `room:${roomOrigin}`,
      nowMs: ancientSpoofTs,
    });
    await engine.send(peer.fpr, { msg_id: "ROOM_SPOOF_1", blocks });
    const afterRoomSend = Date.now();
    expect(peerJoin.token).toBeTruthy();

    await waitFor(() => expect(latestStore.messages[String(peerContact.id)]?.length).toBe(1), { timeout: 10_000 });
    const savedRoomMsg = latestStore.messages[String(peerContact.id)][0];
    expect(savedRoomMsg.createdAt).toBeGreaterThanOrEqual(beforeRoomSend - 1000);
    expect(savedRoomMsg.createdAt).toBeLessThanOrEqual(afterRoomSend + 1000);
    expect(savedRoomMsg.createdAt).not.toBe(ancientSpoofTs);
  }, 30_000);
});

describe("3. App + Sidebar + ChatView：未读分隔条、顶部 ↑ N 条未读消息跳转胶囊、底部新消息胶囊与加密水位持久化", () => {
  it("进入有 12 条未读且最早未读在视口上方的会话：显示分隔条与 ↑ 12 条未读消息，点击跳转与手滚均收起；滚上看历史时新消息显示底部胶囊且回填不跳位", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const alice = await makePeerWithBundle("AliceUI", "alice-ui@example.com");
    let latestStore!: ReturnType<typeof useStore>;
    function Probe() {
      latestStore = useStore();
      return null;
    }

    render(
      <StoreProvider>
        <Probe />
        <AppInner />
      </StoreProvider>,
    );
    await waitFor(() => expect(latestStore?.ready).toBe(true));

    await act(async () => {
      await latestStore.createIdentity({
        name: "Lin",
        email: "lin@example.com",
        passphrase: "ui-pass-1",
        curve: "curve25519",
      });
    });

    const myFpr = normalizeFpr(latestStore.identity!.fingerprint);
    let aliceContact!: ReturnType<typeof useStore>["contacts"][number];
    await act(async () => {
      aliceContact = await latestStore.addContactFromKey(alice.bundleJson, "AliceUI");
    });

    const { ws, myBundle: connectedBundle } = await connectFakeRelay(() => latestStore, sockets);
    const myBundle = connectedBundle!;
    const roomId = dmRoomId(myFpr, alice.fpr);
    const baseTs = Date.now() - 2 * 3600_000;

    // 先接收 1 条消息并进入阅读，建立已读水位
    act(() => {
      ws.emit({
        type: "message",
        from: alice.fpr,
        group_id: null,
        msg_id: "READ_0",
        blocks: makeSealedBlocks({
          sender: alice,
          recipientFpr: myFpr,
          recipientBundle: myBundle,
          text: "已读历史消息 0",
          msgId: "READ_0",
          roomId,
          nowMs: baseTs,
        }),
        queue_id: 1,
        created_at: baseTs,
      });
    });
    await waitFor(() => expect(latestStore.messages[String(aliceContact.id)]?.length).toBe(1));

    // 打开再切回空白页，使 READ_0 落入持久化已读水位
    act(() => {
      latestStore.setView({ type: "chat", contactId: aliceContact.id });
    });
    await waitFor(() => expect(latestStore.readWatermarks[`chat:${aliceContact.id}`]?.lastReadCreatedAt).toBe(baseTs));
    act(() => {
      latestStore.setView(null);
    });

    // 在非当前会话状态下连续收到 12 条离线/排队未读消息
    for (let i = 1; i <= 12; i++) {
      const ts = baseTs + i * 60_000;
      act(() => {
        ws.emit({
          type: "message",
          from: alice.fpr,
          group_id: null,
          msg_id: `UNREAD_${i}`,
          blocks: makeSealedBlocks({
            sender: alice,
            recipientFpr: myFpr,
            recipientBundle: myBundle,
            text: `未读消息 #${i}`,
            msgId: `UNREAD_${i}`,
            roomId,
            nowMs: ts,
          }),
          queue_id: 10 + i,
          created_at: ts,
        });
      });
    }
    await waitFor(() => expect(latestStore.messages[String(aliceContact.id)]?.length).toBe(13), { timeout: 10_000 });

    // 侧栏显示 12 条未读角标
    expect(screen.getByLabelText("12 条未读消息")).toBeTruthy();

    // 锁屏后重新解锁：验证加密水位持久保存，12 条未读仍准确保留，且 settings 存储为密文无明文泄露
    const rawWatermarkSetting = await mockDb.invoke("settings_get", { key: "pigeon_read_watermarks_v1" });
    expect(typeof rawWatermarkSetting).toBe("string");
    expect(String(rawWatermarkSetting)).toMatch(/^__PIGEON_LOCAL_V1__:/);
    expect(String(rawWatermarkSetting)).not.toContain(`chat:${aliceContact.id}`);

    act(() => {
      latestStore.lock();
    });
    await waitFor(() => expect(latestStore.unlocked).toBe(false));
    await act(async () => {
      await latestStore.unlock("ui-pass-1");
    });
    await waitFor(() => expect(latestStore.unlocked).toBe(true));
    await waitFor(() => expect(screen.getByLabelText("12 条未读消息")).toBeTruthy());

    // 点击进入该会话 -> 未读分隔条出现在最早未读消息（UNREAD_1）上方
    fireEvent.click(screen.getByRole("button", { name: /AliceUI/ }));
    const divider = await screen.findByTestId("unread-divider");
    expect(divider.textContent).toContain("以下为未读消息");

    const scrollEl = document.querySelector<HTMLElement>(".message-scroll")!;
    expect(scrollEl).toBeTruthy();
    const metrics = mockScrollMetrics(scrollEl, { scrollHeight: 1600, clientHeight: 400, scrollTop: 1200 });
    mockDividerOffsetTop(divider, 180);

    // 触发滚动评估：最早未读在视口上方（180 < 1200）-> 展示顶部「12 条未读消息」跳转胶囊
    fireEvent.scroll(scrollEl);
    const jumpPill = await screen.findByTestId("unread-jump-pill");
    expect(jumpPill.textContent).toContain("12 条未读消息");

    // 点击顶部跳转胶囊 -> 滚动到最早未读分隔条并隐藏顶部胶囊
    fireEvent.click(jumpPill);
    expect(metrics.getScrollTop()).toBe(168); // Math.max(0, 180 - 12)
    await waitFor(() => expect(screen.queryByTestId("unread-jump-pill")).toBeNull());

    // 此时处于向上翻阅状态，先重连中继再收到 2 条底部新消息 -> 显示底部「2 条新消息」胶囊
    const { ws: ws2 } = await connectFakeRelay(() => latestStore, sockets);
    const live1 = Date.now() - 500;
    const live2 = Date.now() - 200;
    act(() => {
      ws2.emit({
        type: "message",
        from: alice.fpr,
        group_id: null,
        msg_id: "NEW_BOTTOM_1",
        blocks: makeSealedBlocks({
          sender: alice,
          recipientFpr: myFpr,
          recipientBundle: myBundle,
          text: "底部新消息 1",
          msgId: "NEW_BOTTOM_1",
          roomId,
          nowMs: live1,
        }),
        queue_id: 501,
        created_at: live1,
      });
      ws2.emit({
        type: "message",
        from: alice.fpr,
        group_id: null,
        msg_id: "NEW_BOTTOM_2",
        blocks: makeSealedBlocks({
          sender: alice,
          recipientFpr: myFpr,
          recipientBundle: myBundle,
          text: "底部新消息 2",
          msgId: "NEW_BOTTOM_2",
          roomId,
          nowMs: live2,
        }),
        queue_id: 502,
        created_at: live2,
      });
    });
    await waitFor(() => expect(latestStore.messages[String(aliceContact.id)]?.length).toBe(15), { timeout: 10_000 });
    await waitFor(() => expect(screen.getByTestId("new-messages-pill").textContent).toContain("2 条新消息"), {
      timeout: 5_000,
    });
    const bottomPill = screen.getByTestId("new-messages-pill");

    // 模拟更早的历史队列消息回填插入上方（scrollHeight 增加 120px）：滚动位置自动补偿 +120px 不跳动
    const topBeforeBackfill = metrics.getScrollTop();
    const olderBackfillTs = baseTs - 10 * 60_000;
    metrics.setScrollHeight(1720);
    act(() => {
      ws2.emit({
        type: "message",
        from: alice.fpr,
        group_id: null,
        msg_id: "OLD_BACKFILL_1",
        blocks: makeSealedBlocks({
          sender: alice,
          recipientFpr: myFpr,
          recipientBundle: myBundle,
          text: "更早回填的离线消息",
          msgId: "OLD_BACKFILL_1",
          roomId,
          nowMs: olderBackfillTs,
        }),
        queue_id: 503,
        created_at: olderBackfillTs,
      });
    });
    await waitFor(() => expect(latestStore.messages[String(aliceContact.id)]?.length).toBe(16));
    expect(metrics.getScrollTop()).toBe(topBeforeBackfill + 120);
    // 侧栏会话预览仍应反映时间顺序最新的「底部新消息 2」，绝不被刚回填的更早历史消息覆盖
    const sidebarConvBtn = within(screen.getByLabelText("会话列表")).getByRole("button", { name: /AliceUI/ });
    expect(sidebarConvBtn.textContent).toContain("底部新消息 2");
    expect(sidebarConvBtn.textContent).not.toContain("更早回填的离线消息");

    // 点击底部「2 条新消息」回到最新消息底部并隐藏底部胶囊
    fireEvent.click(bottomPill);
    expect(metrics.getScrollTop()).toBe(1320); // 1720 - 400
    await waitFor(() => expect(screen.queryByTestId("new-messages-pill")).toBeNull());
  }, 45_000);

  it("手动向上滚入最早未读位置自动隐藏顶部胶囊；短会话不显示顶部胶囊；已打开会话收到离线突发消息同样建立未读定位", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const alice = await makePeerWithBundle("AliceShort", "alice-short@example.com");
    let latestStore!: ReturnType<typeof useStore>;
    function Probe() {
      latestStore = useStore();
      return null;
    }

    render(
      <StoreProvider>
        <Probe />
        <AppInner />
      </StoreProvider>,
    );
    await waitFor(() => expect(latestStore?.ready).toBe(true));
    await act(async () => {
      await latestStore.createIdentity({
        name: "Lin2",
        email: "lin2@example.com",
        passphrase: "ui-pass-2",
        curve: "curve25519",
      });
    });

    const myFpr = normalizeFpr(latestStore.identity!.fingerprint);
    let aliceContact!: ReturnType<typeof useStore>["contacts"][number];
    await act(async () => {
      aliceContact = await latestStore.addContactFromKey(alice.bundleJson, "AliceShort");
    });

    const { ws, myBundle: connectedBundle } = await connectFakeRelay(() => latestStore, sockets);
    const myBundle = connectedBundle!;
    const roomId = dmRoomId(myFpr, alice.fpr);
    const twoHoursAgo = Date.now() - 2 * 3600_000;

    // 1) 短会话：非活跃状态下收到 2 条未读消息
    for (let i = 1; i <= 2; i++) {
      const ts = twoHoursAgo + i * 60_000;
      act(() => {
        ws.emit({
          type: "message",
          from: alice.fpr,
          group_id: null,
          msg_id: `SHORT_${i}`,
          blocks: makeSealedBlocks({
            sender: alice,
            recipientFpr: myFpr,
            recipientBundle: myBundle,
            text: `短会话未读 ${i}`,
            msgId: `SHORT_${i}`,
            roomId,
            nowMs: ts,
          }),
          queue_id: 600 + i,
          created_at: ts,
        });
      });
    }
    await waitFor(() => expect(latestStore.messages[String(aliceContact.id)]?.length).toBe(2));

    // 进入短会话（视口无需滚动即可看到全部消息）：显示「以下为未读消息」分隔条，但不出现多余的顶部跳转胶囊
    fireEvent.click(screen.getByRole("button", { name: /AliceShort/ }));
    const shortDivider = await screen.findByTestId("unread-divider");
    expect(shortDivider.textContent).toContain("以下为未读消息");
    const scrollEl = document.querySelector<HTMLElement>(".message-scroll")!;
    const metrics = mockScrollMetrics(scrollEl, { scrollHeight: 300, clientHeight: 400, scrollTop: 0 });
    mockDividerOffsetTop(shortDivider, 40);
    fireEvent.scroll(scrollEl);
    expect(screen.queryByTestId("unread-jump-pill")).toBeNull();

    // 2) 切出再切回清空上次未读定位，然后保持会话打开状态下收到一批 1 小时前的离线突发消息
    act(() => {
      latestStore.setView(null);
    });
    act(() => {
      latestStore.setView({ type: "chat", contactId: aliceContact.id });
    });
    await waitFor(() => expect(screen.queryByTestId("unread-divider")).toBeNull());

    const oneHourAgo = Date.now() - 3600_000;
    for (let i = 1; i <= 4; i++) {
      const ts = oneHourAgo + i * 30_000;
      act(() => {
        ws.emit({
          type: "message",
          from: alice.fpr,
          group_id: null,
          msg_id: `BURST_${i}`,
          blocks: makeSealedBlocks({
            sender: alice,
            recipientFpr: myFpr,
            recipientBundle: myBundle,
            text: `已打开会话突发离线消息 ${i}`,
            msgId: `BURST_${i}`,
            roomId,
            nowMs: ts,
          }),
          queue_id: 700 + i,
          created_at: ts,
        });
      });
    }
    const burstDivider = await screen.findByTestId("unread-divider", undefined, { timeout: 10_000 });
    await waitFor(() => expect(latestStore.messages[String(aliceContact.id)]?.length).toBe(6), { timeout: 10_000 });
    const latestBurstDivider = screen.getByTestId("unread-divider");
    expect(latestBurstDivider.textContent).toContain("以下为未读消息");
    expect(burstDivider).toBeTruthy();

    const burstScroll = document.querySelector<HTMLElement>(".message-scroll")!;
    const burstMetrics = mockScrollMetrics(burstScroll, { scrollHeight: 1500, clientHeight: 400, scrollTop: 1100 });
    mockDividerOffsetTop(latestBurstDivider, 200);
    fireEvent.scroll(burstScroll);

    const burstPill = await screen.findByTestId("unread-jump-pill");
    expect(burstPill.textContent).toContain("4 条未读消息");

    // 3) 手动向上滚动直至最早未读进入视口（scrollTop <= 200）-> 顶部胶囊自动隐藏
    burstMetrics.setScrollTop(160);
    fireEvent.scroll(burstScroll);
    await waitFor(() => expect(screen.queryByTestId("unread-jump-pill")).toBeNull());
    expect(metrics).toBeDefined();
  }, 40_000);

  it("首次升级无已存水位记录时将既有历史基线标为已读，不误亮历史未读角标", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const alice = await makePeerWithBundle("AliceUpgrade", "alice-up@example.com");
    let latestStore!: ReturnType<typeof useStore>;
    function Probe() {
      latestStore = useStore();
      return null;
    }

    render(
      <StoreProvider>
        <Probe />
        <AppInner />
      </StoreProvider>,
    );
    await waitFor(() => expect(latestStore?.ready).toBe(true));
    await act(async () => {
      await latestStore.createIdentity({
        name: "LinUp",
        email: "lin-up@example.com",
        passphrase: "up-pass-1",
        curve: "curve25519",
      });
    });

    const myFpr = normalizeFpr(latestStore.identity!.fingerprint);
    let aliceContact!: ReturnType<typeof useStore>["contacts"][number];
    await act(async () => {
      aliceContact = await latestStore.addContactFromKey(alice.bundleJson, "AliceUpgrade");
    });

    const { ws, myBundle: connectedBundle } = await connectFakeRelay(() => latestStore, sockets);
    const myBundle = connectedBundle!;
    const roomId = dmRoomId(myFpr, alice.fpr);
    const histTs = Date.now() - 3600_000;
    act(() => {
      ws.emit({
        type: "message",
        from: alice.fpr,
        group_id: null,
        msg_id: "HIST_OLD_1",
        blocks: makeSealedBlocks({
          sender: alice,
          recipientFpr: myFpr,
          recipientBundle: myBundle,
          text: "旧版本历史消息",
          msgId: "HIST_OLD_1",
          roomId,
          nowMs: histTs,
        }),
        queue_id: 801,
        created_at: histTs,
      });
    });
    await waitFor(() => expect(latestStore.messages[String(aliceContact.id)]?.length).toBe(1));

    // 模拟从旧版本升级：清除已存水位记录并锁屏重开
    act(() => {
      latestStore.lock();
    });
    await waitFor(() => expect(latestStore.unlocked).toBe(false));
    mockDb.db.settings.delete("pigeon_read_watermarks_v1");

    await act(async () => {
      await latestStore.unlock("up-pass-1");
    });
    await waitFor(() => expect(latestStore.unlocked).toBe(true));
    await waitFor(() => expect(latestStore.readWatermarksReady).toBe(true));

    // 历史消息不得误亮未读角标
    expect(screen.queryByLabelText(/条未读消息/)).toBeNull();
    expect(latestStore.readWatermarks[`chat:${aliceContact.id}`]?.lastReadCreatedAt).toBe(histTs);
  }, 30_000);
});

describe("4. Round-1 审计回归：P1-02 / P2-01 / P2-02 / P2-03 / P2-04", () => {
  it("P1-02: 非当前会话收到早于已读水位的历史回填消息，锁屏重开后仍保留未读角标与未读分隔条", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const alice = await makePeerWithBundle("AliceBackfill", "alice-bf@example.com");
    let latestStore!: ReturnType<typeof useStore>;
    function Probe() {
      latestStore = useStore();
      return null;
    }

    render(
      <StoreProvider>
        <Probe />
        <AppInner />
      </StoreProvider>,
    );
    await waitFor(() => expect(latestStore?.ready).toBe(true));
    await act(async () => {
      await latestStore.createIdentity({
        name: "LinBf",
        email: "lin-bf@example.com",
        passphrase: "bf-pass-1",
        curve: "curve25519",
      });
    });

    const myFpr = normalizeFpr(latestStore.identity!.fingerprint);
    let aliceContact!: ReturnType<typeof useStore>["contacts"][number];
    await act(async () => {
      aliceContact = await latestStore.addContactFromKey(alice.bundleJson, "AliceBackfill");
    });

    const { ws, myBundle: connectedBundle } = await connectFakeRelay(() => latestStore, sockets);
    const myBundle = connectedBundle!;
    const roomId = dmRoomId(myFpr, alice.fpr);
    const newerTs = Date.now() - 10 * 60_000;
    const olderTs = newerTs - 30 * 60_000;

    // 1) 先收到较新消息并阅读，建立持久化已读水位 T = newerTs
    act(() => {
      ws.emit({
        type: "message",
        from: alice.fpr,
        group_id: null,
        msg_id: "BF_NEWER_1",
        blocks: makeSealedBlocks({
          sender: alice,
          recipientFpr: myFpr,
          recipientBundle: myBundle,
          text: "较新已读消息",
          msgId: "BF_NEWER_1",
          roomId,
          nowMs: newerTs,
        }),
        queue_id: 901,
        created_at: newerTs,
      });
    });
    await waitFor(() => expect(latestStore.messages[String(aliceContact.id)]?.length).toBe(1), { timeout: 10_000 });
    act(() => {
      latestStore.setView({ type: "chat", contactId: aliceContact.id });
    });
    await waitFor(() => expect(latestStore.readWatermarks[`chat:${aliceContact.id}`]?.lastReadCreatedAt).toBe(newerTs));
    act(() => {
      latestStore.setView(null);
    });

    // 2) 非当前会话状态下收到更早的回填入站消息（createdAt = olderTs < T）
    act(() => {
      ws.emit({
        type: "message",
        from: alice.fpr,
        group_id: null,
        msg_id: "BF_OLDER_1",
        blocks: makeSealedBlocks({
          sender: alice,
          recipientFpr: myFpr,
          recipientBundle: myBundle,
          text: "更早到达的离线回填消息",
          msgId: "BF_OLDER_1",
          roomId,
          nowMs: olderTs,
        }),
        queue_id: 902,
        created_at: olderTs,
      });
    });
    await waitFor(() => expect(latestStore.messages[String(aliceContact.id)]?.length).toBe(2), { timeout: 10_000 });
    await waitFor(() => expect(screen.getByLabelText("1 条未读消息")).toBeTruthy());

    const olderMsg = latestStore.messages[String(aliceContact.id)].find((m) => m.msgId === "BF_OLDER_1")!;
    await waitFor(() =>
      expect(latestStore.readWatermarks[`chat:${aliceContact.id}`]?.backfilledUnreadIds).toContain(olderMsg.id),
    );
    // 等待加密水位落盘
    await waitFor(async () => {
      const raw = await mockDb.invoke("settings_get", { key: "pigeon_read_watermarks_v1" });
      expect(typeof raw).toBe("string");
      expect(String(raw)).toMatch(/^__PIGEON_LOCAL_V1__:/);
    });

    // 3) 锁屏后重新解锁：回填未读不得丢失，仍显示 1 条未读角标
    act(() => {
      latestStore.lock();
    });
    await waitFor(() => expect(latestStore.unlocked).toBe(false));
    await act(async () => {
      await latestStore.unlock("bf-pass-1");
    });
    await waitFor(() => expect(latestStore.unlocked).toBe(true));
    await waitFor(() => expect(screen.getByLabelText("1 条未读消息")).toBeTruthy());

    // 4) 点进会话：显示「以下为未读消息」分隔条并清除持久化回填集合
    fireEvent.click(within(screen.getByLabelText("会话列表")).getByRole("button", { name: /AliceBackfill/ }));
    const divider = await screen.findByTestId("unread-divider");
    expect(divider.textContent).toContain("以下为未读消息");
    await waitFor(() => expect(latestStore.readWatermarks[`chat:${aliceContact.id}`]?.backfilledUnreadIds).toBeUndefined());

    // 5) 再次锁屏重开：已阅读完毕后不再有未读角标
    act(() => {
      latestStore.lock();
    });
    await waitFor(() => expect(latestStore.unlocked).toBe(false));
    await act(async () => {
      await latestStore.unlock("bf-pass-1");
    });
    await waitFor(() => expect(latestStore.unlocked).toBe(true));
    await waitFor(() => expect(latestStore.readWatermarksReady).toBe(true));
    expect(screen.queryByLabelText(/条未读消息/)).toBeNull();
  }, 40_000);

  it("P2-01: 已读水位加密写入期间并发推进 workspaceEpoch（setWipePassphrase）不会静默丢弃新水位", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const alice = await makePeerWithBundle("AliceEpoch", "alice-ep@example.com");
    let latestStore!: ReturnType<typeof useStore>;
    function Probe() {
      latestStore = useStore();
      return null;
    }

    render(
      <StoreProvider>
        <Probe />
        <AppInner />
      </StoreProvider>,
    );
    await waitFor(() => expect(latestStore?.ready).toBe(true));
    await act(async () => {
      await latestStore.createIdentity({
        name: "LinEpoch",
        email: "lin-ep@example.com",
        passphrase: "ep-main-pass-1",
        curve: "curve25519",
      });
    });

    const myFpr = normalizeFpr(latestStore.identity!.fingerprint);
    let aliceContact!: ReturnType<typeof useStore>["contacts"][number];
    await act(async () => {
      aliceContact = await latestStore.addContactFromKey(alice.bundleJson, "AliceEpoch");
    });

    const { ws, myBundle: connectedBundle } = await connectFakeRelay(() => latestStore, sockets);
    const myBundle = connectedBundle!;
    const roomId = dmRoomId(myFpr, alice.fpr);
    const msgTs = Date.now() - 120_000;

    act(() => {
      ws.emit({
        type: "message",
        from: alice.fpr,
        group_id: null,
        msg_id: "EP_MSG_1",
        blocks: makeSealedBlocks({
          sender: alice,
          recipientFpr: myFpr,
          recipientBundle: myBundle,
          text: "代次并发测试消息",
          msgId: "EP_MSG_1",
          roomId,
          nowMs: msgTs,
        }),
        queue_id: 951,
        created_at: msgTs,
      });
    });
    await waitFor(() => expect(latestStore.messages[String(aliceContact.id)]?.length).toBe(1), { timeout: 10_000 });
    await waitFor(() => expect(screen.getByLabelText("1 条未读消息")).toBeTruthy());

    // 暂停下一次 read-watermarks 加密，并在加密挂起期间执行 setWipePassphrase 旋转工作区代次
    const origEncrypt = pqSession.encryptLocalStringWithSession;
    let releaseEncrypt!: () => void;
    let encryptStarted!: () => void;
    const encryptStartedPromise = new Promise<void>((r) => {
      encryptStarted = r;
    });
    const encryptGate = new Promise<void>((r) => {
      releaseEncrypt = r;
    });
    let pausedOnce = false;
    const encryptSpy = vi
      .spyOn(pqSession, "encryptLocalStringWithSession")
      .mockImplementation(async (sessionKey, plaintext, purpose) => {
        if (purpose === "read-watermarks" && !pausedOnce) {
          pausedOnce = true;
          encryptStarted();
          await encryptGate;
        }
        return origEncrypt(sessionKey, plaintext, purpose);
      });

    try {
      // 点进会话触发 markConversationRead -> persistReadWatermarksNow（进入加密挂起）
      act(() => {
        latestStore.setView({ type: "chat", contactId: aliceContact.id });
      });
      await encryptStartedPromise;

      const epochBefore = mockDb.db.workspaceEpoch;
      await act(async () => {
        await latestStore.setWipePassphrase("ep-main-pass-1", "ep-alt-pass-2");
      });
      expect(mockDb.db.workspaceEpoch).not.toBe(epochBefore);

      // 放行在途水位加密写入 -> 必须使用最新 workspaceEpoch 落盘成功
      releaseEncrypt();
      await act(async () => {
        await new Promise((r) => setTimeout(r, 30));
      });
    } finally {
      encryptSpy.mockRestore();
    }

    // 锁屏重开验证：水位已成功持久化，未读角标保持为 0
    act(() => {
      latestStore.lock();
    });
    await waitFor(() => expect(latestStore.unlocked).toBe(false));
    await act(async () => {
      await latestStore.unlock("ep-main-pass-1");
    });
    await waitFor(() => expect(latestStore.unlocked).toBe(true));
    await waitFor(() => expect(latestStore.readWatermarksReady).toBe(true));
    expect(latestStore.readWatermarks[`chat:${aliceContact.id}`]?.lastReadCreatedAt).toBe(msgTs);
    expect(screen.queryByLabelText(/条未读消息/)).toBeNull();
  }, 40_000);

  it("P2-02: 向上翻阅时单次提交同时发生上方回填与底部新增，按锚点元素偏移精准补偿且不累加底部高度", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const alice = await makePeerWithBundle("AliceAnchor", "alice-anc@example.com");
    let latestStore!: ReturnType<typeof useStore>;
    function Probe() {
      latestStore = useStore();
      return null;
    }

    render(
      <StoreProvider>
        <Probe />
        <AppInner />
      </StoreProvider>,
    );
    await waitFor(() => expect(latestStore?.ready).toBe(true));
    await act(async () => {
      await latestStore.createIdentity({
        name: "LinAnchor",
        email: "lin-anc@example.com",
        passphrase: "anc-pass-1",
        curve: "curve25519",
      });
    });

    const myFpr = normalizeFpr(latestStore.identity!.fingerprint);
    let aliceContact!: ReturnType<typeof useStore>["contacts"][number];
    await act(async () => {
      aliceContact = await latestStore.addContactFromKey(alice.bundleJson, "AliceAnchor");
    });

    const { ws, myBundle: connectedBundle } = await connectFakeRelay(() => latestStore, sockets);
    const myBundle = connectedBundle!;
    const roomId = dmRoomId(myFpr, alice.fpr);
    const baseTs = Date.now() - 60 * 60_000;

    // 写入 4 条初始消息并进入会话
    for (let i = 1; i <= 4; i++) {
      const ts = baseTs + i * 60_000;
      act(() => {
        ws.emit({
          type: "message",
          from: alice.fpr,
          group_id: null,
          msg_id: `ANC_INIT_${i}`,
          blocks: makeSealedBlocks({
            sender: alice,
            recipientFpr: myFpr,
            recipientBundle: myBundle,
            text: `初始消息 ${i}`,
            msgId: `ANC_INIT_${i}`,
            roomId,
            nowMs: ts,
          }),
          queue_id: 1000 + i,
          created_at: ts,
        });
      });
    }
    await waitFor(() => expect(latestStore.messages[String(aliceContact.id)]?.length).toBe(4), { timeout: 10_000 });
    act(() => {
      latestStore.setView({ type: "chat", contactId: aliceContact.id });
    });

    const scrollEl = await waitFor(() => {
      const el = document.querySelector<HTMLElement>(".message-scroll");
      expect(el).toBeTruthy();
      return el!;
    });

    // 为现有 4 条消息设置可观测的 DOM 布局偏移，并模拟用户向上滚到第 2 条（scrollTop = 260）
    const initMsgs = latestStore.messages[String(aliceContact.id)];
    const anchorMsg = initMsgs[1];
    let anchorTop = 280;
    const metrics = mockScrollMetrics(scrollEl, { scrollHeight: 1200, clientHeight: 400, scrollTop: 260 });
    initMsgs.forEach((m, idx) => {
      const el = scrollEl.querySelector<HTMLElement>(`[data-msg-id="${m.id}"]`)!;
      expect(el).toBeTruthy();
      Object.defineProperty(el, "offsetTop", {
        configurable: true,
        get: () => (m.id === anchorMsg.id ? anchorTop : 160 + idx * 120),
      });
    });
    fireEvent.scroll(scrollEl);

    // 拦截两条同时到达的入站消息（1 条更早回填 + 1 条最新底部），随后在同一次 React 批次中同时提交
    const pendingAdds: Array<() => void> = [];
    invokeInterceptor = (cmd, args) => {
      if (cmd === "message_add" || cmd === "message_add_if_absent") {
        return new Promise((resolve) => {
          pendingAdds.push(() => {
            resolve(mockDb.invoke(cmd, args));
          });
        });
      }
      return null;
    };

    const olderTs = baseTs - 30 * 60_000;
    const newestTs = Date.now() - 500;
    act(() => {
      ws.emit({
        type: "message",
        from: alice.fpr,
        group_id: null,
        msg_id: "ANC_OLD_ABOVE",
        blocks: makeSealedBlocks({
          sender: alice,
          recipientFpr: myFpr,
          recipientBundle: myBundle,
          text: "上方回填旧消息",
          msgId: "ANC_OLD_ABOVE",
          roomId,
          nowMs: olderTs,
        }),
        queue_id: 1010,
        created_at: olderTs,
      });
      ws.emit({
        type: "message",
        from: alice.fpr,
        group_id: null,
        msg_id: "ANC_NEW_BOTTOM",
        blocks: makeSealedBlocks({
          sender: alice,
          recipientFpr: myFpr,
          recipientBundle: myBundle,
          text: "底部新到达消息",
          msgId: "ANC_NEW_BOTTOM",
          roomId,
          nowMs: newestTs,
        }),
        queue_id: 1011,
        created_at: newestTs,
      });
    });
    await waitFor(() => expect(pendingAdds.length).toBe(2), { timeout: 10_000 });

    // 模拟布局变化：上方回填占 +80px（锚点元素下移 280 -> 360），底部新增占 +120px（总 scrollHeight 1200 -> 1400）
    invokeInterceptor = null;
    anchorTop = 360;
    metrics.setScrollHeight(1400);
    await act(async () => {
      for (const release of pendingAdds) release();
      await Promise.resolve();
    });
    await waitFor(() => expect(latestStore.messages[String(aliceContact.id)]?.length).toBe(6), { timeout: 10_000 });

    // 必须精准按锚点偏移 +80px 补偿（260 -> 340），绝不能误加底部 120px（460）
    expect(metrics.getScrollTop()).toBe(340);
    await waitFor(() => expect(screen.getByTestId("new-messages-pill").textContent).toContain("查看新消息"));
  }, 40_000);

  it("P2-03: 多端历史同步（pigeon-history-batch）导入旧入站消息不会误亮未读角标或弹出未读分隔条", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        ws.autoSyncAck = true;
        sockets.push(ws);
        return ws;
      }),
    );

    const alice = await makePeerWithBundle("AliceHist", "alice-hist@example.com");
    const bob = await makePeerWithBundle("BobHist", "bob-hist@example.com");
    let latestStore!: ReturnType<typeof useStore>;
    function Probe() {
      latestStore = useStore();
      return null;
    }

    render(
      <StoreProvider>
        <Probe />
        <AppInner />
      </StoreProvider>,
    );
    await waitFor(() => expect(latestStore?.ready).toBe(true));
    await act(async () => {
      await latestStore.createIdentity({
        name: "LinHist",
        email: "lin-hist@example.com",
        passphrase: "hist-pass-1",
        curve: "curve25519",
      });
    });

    const myFpr = normalizeFpr(latestStore.identity!.fingerprint);
    let aliceContact!: ReturnType<typeof useStore>["contacts"][number];
    let bobContact!: ReturnType<typeof useStore>["contacts"][number];
    await act(async () => {
      aliceContact = await latestStore.addContactFromKey(alice.bundleJson, "AliceHist");
      bobContact = await latestStore.addContactFromKey(bob.bundleJson, "BobHist");
    });
    // 保持 Bob 会话打开，Alice 会话非活跃
    act(() => {
      latestStore.setView({ type: "chat", contactId: bobContact.id });
    });

    const { ws, myBundle: connectedBundle, myDevId: connectedDevId } = await connectFakeRelay(
      () => latestStore,
      sockets,
      { deviceSync: true, deviceCount: 2 },
    );
    const myBundle = connectedBundle!;
    const myDevId = connectedDevId!;
    ws.drain();

    const oldDev = "old_device_hist_01";
    await act(async () => {
      expect(await latestStore.requestHistorySync(oldDev, "旧设备")).toBe(true);
    });
    const reqFrame = ws.sent.find((f) => f.type === "sync_send")!;
    const reqBlocks = reqFrame.blocks as string[];
    const reqOuterMsgId = String(reqFrame.msg_id);
    const reqParsed = parseBlocks(reqBlocks.join("\n\n")).blocks.filter((b) => b.ok && b.msgId === reqOuterMsgId);
    const reqAsm = assemble(reqParsed);
    expect(reqAsm.complete).toBe(true);
    const reqOpened = await pqSession.openSealV2WithActive(
      parseSeal(reqAsm.binary!),
      myFpr,
      { edPk: myBundle.edPk, mldsaPk: myBundle.mldsaPk },
      { expectedFrom: myFpr, expectedMsgId: reqOuterMsgId, requireRecipients: true },
    );
    const reqPayload = parseHistorySyncPayload(reqOpened.text)!;
    expect(reqPayload.kind).toBe("pigeon-history-req");
    const sid = reqPayload.sessionId;
    ws.drain();

    const sealHistory = async (payload: HistorySyncPayload) => {
      const outerMsgId = randomMsgId();
      const roomId = historySyncRoomId(myFpr, payload.sessionId, payload.fromDeviceId, payload.toDeviceId);
      const seal = await pqSession.sealV2WithActive(
        encodeHistorySyncPayload(payload),
        myFpr,
        [{ fpr: myFpr, bundle: myBundle }],
        { bundle: myBundle, ctx: { roomId, msgId: outerMsgId, recipients: [myFpr] } },
      );
      return {
        msgId: outerMsgId,
        blocks: splitMessage(sealToBytes(seal), { chunkSize: NET_FILE_BLOCK_SIZE, msgId: outerMsgId }).map((b) => b.text),
      };
    };

    const twoHoursAgo = Date.now() - 2 * 3600_000;
    const acceptBlocks = await sealHistory({
      v: 1,
      kind: "pigeon-history-accept",
      sessionId: sid,
      fromDeviceId: oldDev,
      toDeviceId: myDevId,
      totalBatches: 1,
      totalContacts: 0,
      totalGroups: 0,
      totalMessages: 2,
    });
    const batchBlocks = await sealHistory({
      v: 1,
      kind: "pigeon-history-batch",
      sessionId: sid,
      fromDeviceId: oldDev,
      toDeviceId: myDevId,
      batchIdx: 0,
      totalBatches: 1,
      contacts: [],
      groups: [],
      messages: [
        {
          targetType: "dm",
          peerFpr: alice.fpr,
          direction: "in",
          msgId: "HIST_SYNC_ALICE_1",
          body: "历史同步导入的 Alice 旧消息",
          signatureOk: true,
          status: "sent",
          senderFpr: alice.fpr,
          createdAt: twoHoursAgo,
        },
        {
          targetType: "dm",
          peerFpr: bob.fpr,
          direction: "in",
          msgId: "HIST_SYNC_BOB_1",
          body: "历史同步导入的 Bob 旧消息",
          signatureOk: true,
          status: "sent",
          senderFpr: bob.fpr,
          createdAt: twoHoursAgo + 5_000,
        },
      ],
    });

    act(() => {
      ws.emit({ type: "sync_message", from_device_id: oldDev, msg_id: acceptBlocks.msgId, blocks: acceptBlocks.blocks, queue_id: 2001 });
      ws.emit({ type: "sync_message", from_device_id: oldDev, msg_id: batchBlocks.msgId, blocks: batchBlocks.blocks, queue_id: 2002 });
    });

    await waitFor(
      () => {
        expect(latestStore.messages[String(aliceContact.id)]?.length).toBe(1);
        expect(latestStore.messages[String(bobContact.id)]?.length).toBe(1);
      },
      { timeout: 10_000 },
    );

    // 不得出现任何未读角标、未读分隔条或顶部跳转胶囊
    expect(screen.queryByLabelText(/条未读消息/)).toBeNull();
    expect(screen.queryByTestId("unread-divider")).toBeNull();
    expect(screen.queryByTestId("unread-jump-pill")).toBeNull();
    expect(latestStore.readWatermarks[`chat:${aliceContact.id}`]?.lastReadCreatedAt).toBe(twoHoursAgo);
    expect(latestStore.readWatermarks[`chat:${bobContact.id}`]?.lastReadCreatedAt).toBe(twoHoursAgo + 5_000);

    // 锁屏重开后依然保持零误报未读
    act(() => {
      latestStore.lock();
    });
    await waitFor(() => expect(latestStore.unlocked).toBe(false));
    await act(async () => {
      await latestStore.unlock("hist-pass-1");
    });
    await waitFor(() => expect(latestStore.unlocked).toBe(true));
    await waitFor(() => expect(latestStore.readWatermarksReady).toBe(true));
    expect(screen.queryByLabelText(/条未读消息/)).toBeNull();
  }, 45_000);

  it("P2-04: 损坏水位密文触发非阻塞提示并重置基线；向上翻阅时暂缓推进水位使底部未看新消息跨锁屏保留为未读", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const alice = await makePeerWithBundle("AliceP204", "alice-p204@example.com");
    let latestStore!: ReturnType<typeof useStore>;
    function Probe() {
      latestStore = useStore();
      return null;
    }

    render(
      <StoreProvider>
        <Probe />
        <AppInner />
      </StoreProvider>,
    );
    await waitFor(() => expect(latestStore?.ready).toBe(true));
    await act(async () => {
      await latestStore.createIdentity({
        name: "LinP204",
        email: "lin-p204@example.com",
        passphrase: "p204-pass-1",
        curve: "curve25519",
      });
    });

    const myFpr = normalizeFpr(latestStore.identity!.fingerprint);
    let aliceContact!: ReturnType<typeof useStore>["contacts"][number];
    await act(async () => {
      aliceContact = await latestStore.addContactFromKey(alice.bundleJson, "AliceP204");
    });

    const { ws, myBundle: connectedBundle } = await connectFakeRelay(() => latestStore, sockets);
    const myBundle = connectedBundle!;
    const roomId = dmRoomId(myFpr, alice.fpr);
    const t1 = Date.now() - 60_000;

    act(() => {
      ws.emit({
        type: "message",
        from: alice.fpr,
        group_id: null,
        msg_id: "P204_M1",
        blocks: makeSealedBlocks({
          sender: alice,
          recipientFpr: myFpr,
          recipientBundle: myBundle,
          text: "第一条消息",
          msgId: "P204_M1",
          roomId,
          nowMs: t1,
        }),
        queue_id: 3001,
        created_at: t1,
      });
    });
    await waitFor(() => expect(latestStore.messages[String(aliceContact.id)]?.length).toBe(1), { timeout: 10_000 });

    // 1) 模拟损坏的水位密文：解锁后应弹出非阻塞提示并安全重置至当前最新基线
    act(() => {
      latestStore.lock();
    });
    await waitFor(() => expect(latestStore.unlocked).toBe(false));
    mockDb.db.settings.set("pigeon_read_watermarks_v1", "__PIGEON_LOCAL_V1__:corrupted_invalid_ciphertext");

    await act(async () => {
      await latestStore.unlock("p204-pass-1");
    });
    await waitFor(() => expect(latestStore.unlocked).toBe(true));
    await waitFor(() =>
      expect(latestStore.toasts.some((t) => t.text.includes("本地已读进度校验失败，已重置为当前最新位置"))).toBe(true),
    );
    expect(latestStore.readWatermarks[`chat:${aliceContact.id}`]?.lastReadCreatedAt).toBe(t1);

    // 2) 进入会话并向上滚动离开底部（followLatest = false），此时到达的底部新消息不得被提前标为已读
    act(() => {
      latestStore.setView({ type: "chat", contactId: aliceContact.id });
    });
    const scrollEl = await waitFor(() => {
      const el = document.querySelector<HTMLElement>(".message-scroll");
      expect(el).toBeTruthy();
      return el!;
    });
    mockScrollMetrics(scrollEl, { scrollHeight: 1400, clientHeight: 400, scrollTop: 200 });
    fireEvent.scroll(scrollEl);

    const { ws: ws2 } = await connectFakeRelay(() => latestStore, sockets);
    const t2 = Date.now() - 200;
    act(() => {
      ws2.emit({
        type: "message",
        from: alice.fpr,
        group_id: null,
        msg_id: "P204_UNSEEN_LIVE",
        blocks: makeSealedBlocks({
          sender: alice,
          recipientFpr: myFpr,
          recipientBundle: myBundle,
          text: "向上翻阅时到达的底部未读消息",
          msgId: "P204_UNSEEN_LIVE",
          roomId,
          nowMs: t2,
        }),
        queue_id: 3002,
        created_at: t2,
      });
    });
    await waitFor(() => expect(latestStore.messages[String(aliceContact.id)]?.length).toBe(2), { timeout: 10_000 });
    await waitFor(() => expect(screen.getByTestId("new-messages-pill")).toBeTruthy());
    // 已读水位仍停留在 t1，尚未被提前推进至 t2
    expect(latestStore.readWatermarks[`chat:${aliceContact.id}`]?.lastReadCreatedAt).toBe(t1);

    // 3) 未滚回底部即直接锁屏重开：P204_UNSEEN_LIVE 保留为 1 条未读，进入后展示「以下为未读消息」
    act(() => {
      latestStore.lock();
    });
    await waitFor(() => expect(latestStore.unlocked).toBe(false));
    await act(async () => {
      await latestStore.unlock("p204-pass-1");
    });
    await waitFor(() => expect(latestStore.unlocked).toBe(true));
    await waitFor(() => expect(screen.getByLabelText("1 条未读消息")).toBeTruthy());
    fireEvent.click(within(screen.getByLabelText("会话列表")).getByRole("button", { name: /AliceP204/ }));
    expect((await screen.findByTestId("unread-divider")).textContent).toContain("以下为未读消息");
  }, 40_000);
});
