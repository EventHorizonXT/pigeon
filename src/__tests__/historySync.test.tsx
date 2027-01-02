// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createMockTauriDb } from "./mockTauriDb";

const mockDb = createMockTauriDb();
let invokeInterceptor: ((cmd: string, args?: Record<string, unknown>) => Promise<unknown> | null) | null = null;

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => {
    if (invokeInterceptor) {
      const intercepted = invokeInterceptor(cmd, args);
      if (intercepted !== null) return intercepted;
    }
    return mockDb.invoke(cmd, args);
  },
}));

vi.mock("../lib/platform", () => ({
  copyText: vi.fn(),
  openExternalUrl: vi.fn(),
  pasteText: vi.fn(),
  saveTextFile: vi.fn(),
  loadAttachmentBlobUrl: vi.fn(async () => null),
  revokeTrackedPreviewUrl: vi.fn(),
  openStreamingExport: vi.fn(async () => null),
  saveBinaryAttachment: vi.fn(async () => null),
  MAX_MEMORY_FALLBACK_EXPORT_BYTES: 32 * 1024 * 1024,
}));

import { StoreProvider, useStore } from "../lib/store";
import * as pgp from "../lib/pgp";
import * as pqSession from "../lib/pqSession";
import {
  buildSignedBundle,
  createKeyring,
  normalizeFpr,
  type BundleV2,
} from "../lib/bundle";
import { sealToBytes, parseSeal } from "../lib/km";
import { assemble, parseBlocks, randomMsgId, splitMessage } from "../lib/envelope";
import {
  NET_FILE_BLOCK_SIZE,
  deriveLocalStorageId,
  encodeAttachmentMessage,
  generateFileId,
  parseAttachmentMessage,
} from "../lib/fileTransfer";
import { encodeSyncPayload, selfSyncRoomId, type SyncPayload } from "../lib/deviceSync";
import {
  HISTORY_RECEIVE_IDLE_TIMEOUT_MS,
  HISTORY_SESSION_TTL_MS,
  deriveHistoryPairCode,
  encodeHistorySyncPayload,
  generateHistorySessionId,
  historySyncRoomId,
  packHistoryBatches,
  parseHistorySyncPayload,
  stripAttachmentForHistory,
  validateHistoryReqFreshness,
  type HistorySyncPayload,
} from "../lib/historySync";
import type { WebSocketLike } from "../lib/relay";
import HistorySyncModal from "../components/HistorySyncModal";
import { PostImportChecklistCard } from "../components/MigrationChecklistCard";
import SettingsView from "../components/SettingsView";

class FakeSocket implements WebSocketLike {
  sent: Array<Record<string, unknown>> = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;
  autoSyncAck = true;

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

async function renderStore(children?: React.ReactNode) {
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

async function sealHistoryBlocks(params: {
  myFpr: string;
  myBundle: BundleV2;
  payload: HistorySyncPayload;
  roomId?: string;
  outerMsgId?: string;
}): Promise<{ msgId: string; blocks: string[] }> {
  const outerMsgId = params.outerMsgId ?? randomMsgId();
  const roomId =
    params.roomId ??
    historySyncRoomId(
      params.myFpr,
      params.payload.sessionId,
      params.payload.fromDeviceId,
      params.payload.toDeviceId,
    );
  const seal = await pqSession.sealV2WithActive(
    encodeHistorySyncPayload(params.payload),
    params.myFpr,
    [{ fpr: params.myFpr, bundle: params.myBundle }],
    {
      bundle: params.myBundle,
      ctx: { roomId, msgId: outerMsgId, recipients: [params.myFpr] },
    },
  );
  const blocks = splitMessage(sealToBytes(seal), { chunkSize: NET_FILE_BLOCK_SIZE, msgId: outerMsgId }).map(
    (b) => b.text,
  );
  return { msgId: outerMsgId, blocks };
}

async function sealCustomBlocks(params: {
  myFpr: string;
  myBundle: BundleV2;
  text: string;
  roomId: string;
  outerMsgId?: string;
}): Promise<{ msgId: string; blocks: string[] }> {
  const outerMsgId = params.outerMsgId ?? randomMsgId();
  const seal = await pqSession.sealV2WithActive(
    params.text,
    params.myFpr,
    [{ fpr: params.myFpr, bundle: params.myBundle }],
    {
      bundle: params.myBundle,
      ctx: { roomId: params.roomId, msgId: outerMsgId, recipients: [params.myFpr] },
    },
  );
  const blocks = splitMessage(sealToBytes(seal), { chunkSize: NET_FILE_BLOCK_SIZE, msgId: outerMsgId }).map(
    (b) => b.text,
  );
  return { msgId: outerMsgId, blocks };
}

async function openSentHistoryFrame(
  frame: Record<string, unknown>,
  myFpr: string,
  myBundle: BundleV2,
): Promise<HistorySyncPayload> {
  const blocks = frame.blocks as string[];
  const outerMsgId = String(frame.msg_id);
  const parsed = parseBlocks(blocks.join("\n\n")).blocks.filter((b) => b.ok && b.msgId === outerMsgId);
  const asm = assemble(parsed);
  expect(asm.complete).toBe(true);
  const seal = parseSeal(asm.binary!);
  const opened = await pqSession.openSealV2WithActive(
    seal,
    myFpr,
    { edPk: myBundle.edPk, mldsaPk: myBundle.mldsaPk },
    { expectedFrom: myFpr, expectedMsgId: outerMsgId, requireRecipients: true },
  );
  expect(opened.sigOk).toBe(true);
  expect(opened.contextOk).toBe(true);
  const hp = parseHistorySyncPayload(opened.text);
  expect(hp).not.toBeNull();
  return hp!;
}

async function connectAndAuthRelay(
  getStore: () => ReturnType<typeof useStore>,
  deviceCount = 2,
  shouldDrain = true,
  fallbackBundle?: BundleV2,
): Promise<{ ws: FakeSocket; bundle: BundleV2; myDevId: string; myFpr: string }> {
  const ws = new FakeSocket();
  vi.stubGlobal("WebSocket", vi.fn(() => ws));
  act(() => {
    getStore().connectRelay("wss://sync-relay.example.workers.dev", "sec123");
  });
  await waitFor(() => expect(ws.sent.length).toBe(0));
  ws.emit({ type: "hello", server_name: "Sync Relay", nonce: "n-1", requires_secret: true });
  await waitFor(() => expect(ws.sent.some((f) => f.type === "auth" || f.type === "resume")).toBe(true));
  const authFrame = ws.sent.find((f) => f.type === "auth" || f.type === "resume")!;
  const myDevId = String(authFrame.device_id);
  const bundle =
    typeof authFrame.bundle === "string"
      ? (JSON.parse(authFrame.bundle) as BundleV2)
      : fallbackBundle!;
  const myFpr = normalizeFpr(getStore().identity!.fingerprint);
  ws.emit({
    type: "auth_ok",
    token: "tok-dev-1",
    queued: 0,
    discoverable: true,
    directory_enabled: true,
    device_sync_enabled: true,
    device_id: myDevId,
    device_count: deviceCount,
  });
  await waitFor(() => expect(getStore().relayStatus).toBe("online"));
  await waitFor(() => expect(getStore().relayDeviceCount).toBe(deviceCount));
  if (shouldDrain) ws.drain();
  return { ws, bundle, myDevId, myFpr };
}

function getAckedQueueIds(ws: FakeSocket): number[] {
  const ids: number[] = [];
  for (const f of ws.sent) {
    if (f.type === "ack" && Array.isArray(f.ids)) {
      for (const id of f.ids) {
        if (typeof id === "number") ids.push(id);
      }
    }
  }
  return ids;
}

afterEach(() => {
  invokeInterceptor = null;
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

beforeEach(() => {
  invokeInterceptor = null;
  mockDb.reset();
  pgp.lockIdentity();
  vi.clearAllMocks();
});

describe("historySync protocol helpers", () => {
  it("6 位验证码确定性计算且对每个输入参数及方向敏感", () => {
    const fpr = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const sid = "0123456789abcdef0123456789abcdef";
    const req = "dev_requester_01";
    const res = "dev_responder_02";

    const code = deriveHistoryPairCode(fpr, sid, req, res);
    expect(code).toMatch(/^\d{3} \d{3}$/);
    expect(deriveHistoryPairCode(fpr.toUpperCase(), sid, req, res)).toBe(code);

    expect(deriveHistoryPairCode("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", sid, req, res)).not.toBe(code);
    expect(deriveHistoryPairCode(fpr, "fedcba9876543210fedcba9876543210", req, res)).not.toBe(code);
    expect(deriveHistoryPairCode(fpr, sid, "dev_requester_99", res)).not.toBe(code);
    expect(deriveHistoryPairCode(fpr, sid, req, "dev_responder_99")).not.toBe(code);
    expect(deriveHistoryPairCode(fpr, sid, res, req)).not.toBe(code);
  });

  it("stripAttachmentForHistory 剥离 storageId/deliveryKind 并标记占位符；packHistoryBatches 遵守空历史与批上限", () => {
    const fileId = generateFileId();
    const original = encodeAttachmentMessage({
      fileId,
      name: "secret.pdf",
      mime: "application/pdf",
      size: 123456,
      sha256: "a".repeat(64),
      totalChunks: 2,
      caption: "合同扫描件",
      storageId: "local-slot-1",
      deliveryKind: "native",
    });
    const stripped = stripAttachmentForHistory(original);
    const parsed = parseAttachmentMessage(stripped);
    expect(parsed).toMatchObject({
      fileId,
      name: "secret.pdf",
      caption: "合同扫描件",
      syncedFromOtherDevice: true,
    });
    expect(parsed?.storageId).toBeUndefined();
    expect(parsed?.deliveryKind).toBeUndefined();

    const empty = packHistoryBatches(
      { contacts: [], groups: [], messages: [] },
      {
        sessionId: generateHistorySessionId(),
        fromDeviceId: "dev_old_0001",
        toDeviceId: "dev_new_0002",
      },
    );
    expect(empty.batches).toHaveLength(0);
    expect(empty.totalMessages).toBe(0);

    const now = 1_700_000_000_000;
    expect(
      validateHistoryReqFreshness(
        {
          v: 1,
          kind: "pigeon-history-req",
          sessionId: generateHistorySessionId(),
          fromDeviceId: "dev_new_0002",
          toDeviceId: "dev_old_0001",
          requesterName: "New",
          createdAt: now,
          expiresAt: now + HISTORY_SESSION_TTL_MS,
        },
        now,
      ),
    ).toEqual({ ok: true });
    expect(
      validateHistoryReqFreshness(
        {
          v: 1,
          kind: "pigeon-history-req",
          sessionId: generateHistorySessionId(),
          fromDeviceId: "dev_new_0002",
          toDeviceId: "dev_old_0001",
          requesterName: "New",
          createdAt: now - 200_000,
          expiresAt: now - 10_000,
        },
        now,
      ),
    ).toEqual({ ok: false, reason: "expired" });
    expect(
      validateHistoryReqFreshness(
        {
          v: 1,
          kind: "pigeon-history-req",
          sessionId: generateHistorySessionId(),
          fromDeviceId: "dev_new_0002",
          toDeviceId: "dev_old_0001",
          requesterName: "New",
          createdAt: now + 60_000,
          expiresAt: now + 120_000,
        },
        now,
      ),
    ).toEqual({ ok: false, reason: "invalid" });
  });

  it("PHB-P1-03: packHistoryBatches 严格封顶 maxBatches（绝不产出 +1 批）并无损打包 ~60 KiB UTF-8 长消息", () => {
    const sid = generateHistorySessionId();
    const peerFpr = "b".repeat(40);
    const msgs = Array.from({ length: 12 }, (_, i) => ({
      targetType: "dm" as const,
      peerFpr,
      direction: "in" as const,
      msgId: `M-${i}`,
      body: "a".repeat(900),
      signatureOk: true,
      status: "sent" as const,
      senderFpr: peerFpr,
      createdAt: 1000 + i,
    }));
    const capped = packHistoryBatches(
      { contacts: [], groups: [], messages: msgs },
      { sessionId: sid, fromDeviceId: "dev_old_0001", toDeviceId: "dev_new_0002" },
      2048,
      2,
    );
    expect(capped.batches.length).toBeLessThanOrEqual(2);
    expect(capped.batches.length).toBe(2);
    const packedCount = capped.batches.reduce((sum, b) => sum + (b.messages?.length ?? 0), 0);
    expect(capped.totalMessages).toBe(packedCount);
    expect(packedCount).toBeLessThan(msgs.length);
    for (const b of capped.batches) {
      expect(b.totalBatches).toBe(2);
      expect(parseHistorySyncPayload(encodeHistorySyncPayload(b))).not.toBeNull();
    }

    // 20,500 个汉字 ≈ 61.5 KiB UTF-8，必须在 256 KiB 批上限内完整打包与解析
    const bigCjk = "中".repeat(20_500);
    const packedBig = packHistoryBatches(
      {
        contacts: [],
        groups: [],
        messages: [
          {
            targetType: "dm",
            peerFpr,
            direction: "out",
            msgId: "BIG-CJK-1",
            body: bigCjk,
            signatureOk: true,
            status: "sent",
            senderFpr: "a".repeat(40),
            createdAt: 5000,
          },
        ],
      },
      { sessionId: sid, fromDeviceId: "dev_old_0001", toDeviceId: "dev_new_0002" },
    );
    expect(packedBig.batches).toHaveLength(1);
    expect(packedBig.totalMessages).toBe(1);
    const parsedBig = parseHistorySyncPayload(encodeHistorySyncPayload(packedBig.batches[0]));
    expect(parsedBig?.kind).toBe("pigeon-history-batch");
    if (parsedBig?.kind === "pigeon-history-batch") {
      expect(parsedBig.messages?.[0].body).toBe(bigCjk);
    }
  });
});

describe("Multi-device History Sync Phase B (Domain Isolation + E2E + UI)", () => {
  it("严格域隔离：拒绝跨 Phase A/B 域、错 sessionId、错 from/toDeviceId，并拒绝过期/未来偏移请求", async () => {
    const { getStore } = await renderStore(<HistorySyncModal />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const { ws, bundle, myDevId, myFpr } = await connectAndAuthRelay(getStore, 2);
    const sid = generateHistorySessionId();
    const sib = "sibling_dev_002";
    const now = Date.now();

    // 1. Phase A domain carrying history-req -> rejected & ACKed
    const crossA = await sealCustomBlocks({
      myFpr,
      myBundle: bundle,
      roomId: selfSyncRoomId(myFpr),
      text: encodeHistorySyncPayload({
        v: 1,
        kind: "pigeon-history-req",
        sessionId: sid,
        fromDeviceId: sib,
        toDeviceId: myDevId,
        requesterName: "Cross",
        createdAt: now,
        expiresAt: now + HISTORY_SESSION_TTL_MS,
      }),
    });
    // 2. Phase B domain carrying Phase A payload -> rejected & ACKed
    const crossBPayload: SyncPayload = {
      v: 1,
      kind: "pigeon-sync-out-msg",
      originDeviceId: sib,
      targetType: "dm",
      peerFpr: "b".repeat(40),
      msgId: "M1",
      text: "spoof",
      createdAt: now,
      status: "sent",
    };
    const crossB = await sealCustomBlocks({
      myFpr,
      myBundle: bundle,
      roomId: historySyncRoomId(myFpr, sid, sib, myDevId),
      text: encodeSyncPayload(crossBPayload),
    });
    // 3. Wrong sessionId inside roomId
    const wrongSid = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      roomId: historySyncRoomId(myFpr, generateHistorySessionId(), sib, myDevId),
      payload: {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: sid,
        fromDeviceId: sib,
        toDeviceId: myDevId,
        requesterName: "WrongSid",
        createdAt: now,
        expiresAt: now + HISTORY_SESSION_TTL_MS,
      },
    });
    // 4. Wrong toDeviceId
    const wrongTo = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      roomId: historySyncRoomId(myFpr, sid, sib, myDevId),
      payload: {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: sid,
        fromDeviceId: sib,
        toDeviceId: "other_dev_999",
        requesterName: "WrongTo",
        createdAt: now,
        expiresAt: now + HISTORY_SESSION_TTL_MS,
      },
    });
    // 5. Payload fromDeviceId mismatches outer from_device_id
    const wrongFrom = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      roomId: historySyncRoomId(myFpr, sid, sib, myDevId),
      payload: {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: sid,
        fromDeviceId: "impostor_dev_99",
        toDeviceId: myDevId,
        requesterName: "Impostor",
        createdAt: now,
        expiresAt: now + HISTORY_SESSION_TTL_MS,
      },
    });

    act(() => {
      ws.emit({ type: "sync_message", from_device_id: sib, msg_id: crossA.msgId, blocks: crossA.blocks, queue_id: 1 });
      ws.emit({ type: "sync_message", from_device_id: sib, msg_id: crossB.msgId, blocks: crossB.blocks, queue_id: 2 });
      ws.emit({ type: "sync_message", from_device_id: sib, msg_id: wrongSid.msgId, blocks: wrongSid.blocks, queue_id: 3 });
      ws.emit({ type: "sync_message", from_device_id: sib, msg_id: wrongTo.msgId, blocks: wrongTo.blocks, queue_id: 4 });
      ws.emit({ type: "sync_message", from_device_id: sib, msg_id: wrongFrom.msgId, blocks: wrongFrom.blocks, queue_id: 5 });
    });

    await waitFor(() => {
      const acked = getAckedQueueIds(ws);
      expect(acked).toEqual(expect.arrayContaining([1, 2, 3, 4, 5]));
    });
    expect(getStore().incomingHistorySync).toBeNull();
    expect(ws.sent.some((f) => f.type === "sync_send")).toBe(false);

    // 6. Expired req -> sends reject("expired") & ACKs
    const expiredReq = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: generateHistorySessionId(),
        fromDeviceId: sib,
        toDeviceId: myDevId,
        requesterName: "OldReq",
        createdAt: now - 180_000,
        expiresAt: now - 10_000,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: sib, msg_id: expiredReq.msgId, blocks: expiredReq.blocks, queue_id: 6 });
    });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "sync_send")).toBe(true));
    const rejExpired = await openSentHistoryFrame(ws.sent.find((f) => f.type === "sync_send")!, myFpr, bundle);
    expect(rejExpired).toMatchObject({ kind: "pigeon-history-reject", reason: "expired" });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(6));
    ws.drain();

    // 7. Future-skewed req -> sends reject("error") & ACKs
    const futureReq = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: generateHistorySessionId(),
        fromDeviceId: sib,
        toDeviceId: myDevId,
        requesterName: "FutureReq",
        createdAt: now + 60_000,
        expiresAt: now + 120_000,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: sib, msg_id: futureReq.msgId, blocks: futureReq.blocks, queue_id: 7 });
    });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "sync_send")).toBe(true));
    const rejFuture = await openSentHistoryFrame(ws.sent.find((f) => f.type === "sync_send")!, myFpr, bundle);
    expect(rejFuture).toMatchObject({ kind: "pigeon-history-reject", reason: "error" });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(7));
  });

  it("响应端全流程：过滤 pigeon-room 群与附件原件槽、显示 6 位验证码、busy/重复请求处理、窗口化 batch-ack 发送", async () => {
    const bob = await makePeerWithBundle("Bob", "bob@example.com");
    const { getStore } = await renderStore(<HistorySyncModal />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);

    // 预置联系人、私人中继群、pigeon-room 群及消息（含附件消息）
    const bobContact = (await mockDb.invoke("contact_add", {
      contact: { id: 0, name: "Bob", publicKey: bob.bundleJson, fingerprint: bob.fpr, verified: true, createdAt: 1000 },
    })) as { id: number };
    await mockDb.invoke("group_upsert", {
      group: { id: "g_relaysync1", name: "私人中继群", creator: myFpr, members: [myFpr, bob.fpr], createdAt: 1100 },
    });
    await mockDb.invoke("group_upsert", {
      group: { id: "g_roombound1", name: "外部房间群", creator: myFpr, members: [myFpr, bob.fpr], createdAt: 1200 },
    });
    await mockDb.invoke("settings_set", {
      key: "roomEndpoints",
      value: JSON.stringify([
        {
          id: "ep_room_1",
          mode: "group",
          groupId: "g_roombound1",
          url: "https://room.example.workers.dev",
          secret: "top-secret-room-token",
          name: "外部房间",
          state: "approved",
          createdAt: 1200,
          revision: 1,
        },
      ]),
    });
    await mockDb.invoke("message_add", {
      message: {
        id: 0,
        contactId: bobContact.id,
        groupId: null,
        direction: "in",
        body: "dm hello",
        msgId: "DM-1",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: bob.fpr,
        createdAt: 2000,
      },
    });
    await mockDb.invoke("message_add", {
      message: {
        id: 0,
        contactId: bobContact.id,
        groupId: null,
        direction: "out",
        body: encodeAttachmentMessage({
          fileId: generateFileId(),
          name: "report.pdf",
          mime: "application/pdf",
          size: 50000,
          sha256: "c".repeat(64),
          totalChunks: 1,
          storageId: "local-secret-slot",
          deliveryKind: "native",
        }),
        msgId: "DM-ATT-1",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        createdAt: 2100,
      },
    });
    await mockDb.invoke("message_add", {
      message: {
        id: 0,
        contactId: null,
        groupId: "g_relaysync1",
        direction: "out",
        body: "relay group msg",
        msgId: "GRP-1",
        blocks: [],
        signatureOk: true,
        status: "queued",
        senderFpr: myFpr,
        channel: "relay",
        createdAt: 2200,
      },
    });
    await mockDb.invoke("message_add", {
      message: {
        id: 0,
        contactId: null,
        groupId: "g_roombound1",
        direction: "out",
        body: "ROOM SECRET MSG",
        msgId: "ROOM-MSG-1",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        createdAt: 2300,
      },
    });

    // 重新锁定并解锁以加载 roomEndpoints
    act(() => getStore().lock());
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    expect(getStore().roomEndpoints.some((e) => e.groupId === "g_roombound1")).toBe(true);

    const { ws, bundle, myDevId } = await connectAndAuthRelay(getStore, 2);
    const sid = generateHistorySessionId();
    const reqDev = "new_device_002";
    const now = Date.now();
    const reqBlocks = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: sid,
        fromDeviceId: reqDev,
        toDeviceId: myDevId,
        requesterName: "新手机",
        createdAt: now,
        expiresAt: now + HISTORY_SESSION_TTL_MS,
      },
    });

    act(() => {
      ws.emit({ type: "sync_message", from_device_id: reqDev, msg_id: reqBlocks.msgId, blocks: reqBlocks.blocks, queue_id: 20 });
    });

    await waitFor(() => expect(screen.getByTestId("history-pair-code-responder")).toBeTruthy());
    const expectedCode = deriveHistoryPairCode(myFpr, sid, reqDev, myDevId);
    expect(screen.getByTestId("history-pair-code-responder").textContent).toBe(expectedCode);
    // 严格排除了 pigeon-room 群及其消息（仅 1 位联系人、1 个群、3 条消息）
    expect(getStore().incomingHistorySync).toMatchObject({
      totalContacts: 1,
      totalGroups: 1,
      totalMessages: 3,
      totalBatches: 1,
    });

    // 重复同一 sessionId 的 req 静默 ACK，不发送 busy reject
    ws.drain();
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: reqDev, msg_id: reqBlocks.msgId, blocks: reqBlocks.blocks, queue_id: 21 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(21));
    expect(ws.sent.some((f) => f.type === "sync_send")).toBe(false);

    // 另一设备请求 -> 回复 busy reject
    const otherSid = generateHistorySessionId();
    const otherReq = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: otherSid,
        fromDeviceId: "third_dev_003",
        toDeviceId: myDevId,
        requesterName: "第三台设备",
        createdAt: now,
        expiresAt: now + HISTORY_SESSION_TTL_MS,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "third_dev_003", msg_id: otherReq.msgId, blocks: otherReq.blocks, queue_id: 22 });
    });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "sync_send")).toBe(true));
    const busyFrame = ws.sent.find((f) => f.type === "sync_send")!;
    expect(busyFrame.target_device_id).toBe("third_dev_003");
    const busyHp = await openSentHistoryFrame(busyFrame, myFpr, bundle);
    expect(busyHp).toMatchObject({ kind: "pigeon-history-reject", reason: "busy" });
    ws.drain();

    // 点击允许同步 -> 发送 accept -> batch(0) -> 等 batch-ack(0) -> done
    fireEvent.click(screen.getByRole("button", { name: /允许同步/ }));
    await waitFor(() => expect(ws.sent.filter((f) => f.type === "sync_send").length).toBeGreaterThanOrEqual(2));
    const initialSends = ws.sent.filter((f) => f.type === "sync_send");
    expect(initialSends.every((f) => f.target_device_id === reqDev)).toBe(true);
    const acceptHp = await openSentHistoryFrame(initialSends[0], myFpr, bundle);
    expect(acceptHp).toMatchObject({
      kind: "pigeon-history-accept",
      totalBatches: 1,
      totalContacts: 1,
      totalGroups: 1,
      totalMessages: 3,
    });
    const batchHp = await openSentHistoryFrame(initialSends[1], myFpr, bundle);
    expect(batchHp.kind).toBe("pigeon-history-batch");
    if (batchHp.kind === "pigeon-history-batch") {
      expect(batchHp.groups?.map((g) => g.id)).toEqual(["g_relaysync1"]);
      expect(batchHp.messages?.some((m) => m.groupId === "g_roombound1" || m.body === "ROOM SECRET MSG")).toBe(false);
      const attMsg = batchHp.messages?.find((m) => m.msgId === "DM-ATT-1");
      expect(attMsg).toBeTruthy();
      const attDesc = parseAttachmentMessage(attMsg!.body);
      expect(attDesc?.syncedFromOtherDevice).toBe(true);
      expect(attDesc?.storageId).toBeUndefined();
      expect(attDesc?.deliveryKind).toBeUndefined();
    }
    ws.drain();

    // 模拟请求端返回 batch-ack(0)
    const ack0 = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-batch-ack",
        sessionId: sid,
        fromDeviceId: reqDev,
        toDeviceId: myDevId,
        batchIdx: 0,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: reqDev, msg_id: ack0.msgId, blocks: ack0.blocks, queue_id: 23 });
    });

    await waitFor(() => expect(ws.sent.some((f) => f.type === "sync_send")).toBe(true));
    const doneHp = await openSentHistoryFrame(ws.sent.find((f) => f.type === "sync_send")!, myFpr, bundle);
    expect(doneHp).toMatchObject({ kind: "pigeon-history-done", totalBatches: 1 });
    await waitFor(() => expect(getStore().incomingHistorySync?.phase).toBe("done"));
  });

  it("请求端全流程：安全合并(防降级/PQ 锚保护/verified 保真)、in/out 去重、落库前不 ACK、重复批次幂等", async () => {
    const bobOld = await makePeerWithBundle("Bob", "bob@example.com");
    const carol = await makePeerWithBundle("Carol", "carol@example.com");
    const dave = await makePeerWithBundle("Dave", "dave@example.com");
    // 伪造与 Bob 指纹相同但 PQ 身份锚不同的另一个 BundleV2
    const bobBadAnchorKr = createKeyring();
    const bobBadAnchorBundle = await buildSignedBundle(
      { pgpPublic: bobOld.id.publicKey, pgpFpr: bobOld.id.fingerprint, keyring: bobBadAnchorKr },
      (payload) => pgp.signDetachedWithPrivateKeyB64(payload, bobOld.id.privateKey, ""),
    );

    const { getStore } = await renderStore(<HistorySyncModal />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);

    // 预置本地联系人：Bob (BundleV2, verified: true)、Dave (BundleV2, verified: true)
    let bobLocal!: ReturnType<typeof useStore>["contacts"][number];
    await act(async () => {
      bobLocal = await getStore().addContactFromKey(bobOld.bundleJson, "BobLocal");
      await getStore().setContactVerified(bobLocal.id, true);
      await getStore().addContactFromKey(dave.bundleJson, "DaveLocal");
    });

    // 预置本地 pigeon-room 群（确保导入时不被覆盖）
    await mockDb.invoke("group_upsert", {
      group: { id: "g_roombound1", name: "本地外部房间", creator: myFpr, members: [myFpr], createdAt: 1000 },
    });
    await mockDb.invoke("settings_set", {
      key: "roomEndpoints",
      value: JSON.stringify([
        {
          id: "ep_local_1",
          mode: "group",
          groupId: "g_roombound1",
          url: "https://room.example.workers.dev",
          secret: "sec",
          name: "外部房间",
          state: "approved",
          createdAt: 1000,
          revision: 1,
        },
      ]),
    });
    // 预置 Bob 会话中已有一条 in 和一条 out 消息，再重新解锁以同步加载至内存态与 DB
    await mockDb.invoke("message_add", {
      message: {
        id: 0,
        contactId: bobLocal.id,
        groupId: null,
        direction: "in",
        body: "existing-in",
        msgId: "SHARED-IN",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: bobOld.fpr,
        createdAt: 3000,
      },
    });
    await mockDb.invoke("message_add", {
      message: {
        id: 0,
        contactId: bobLocal.id,
        groupId: null,
        direction: "out",
        body: "existing-out",
        msgId: "SHARED-OUT",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        createdAt: 3100,
      },
    });
    act(() => getStore().lock());
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });

    const { ws, bundle, myDevId } = await connectAndAuthRelay(getStore, 2);
    const oldDev = "old_laptop_001";
    await act(async () => {
      expect(await getStore().requestHistorySync(oldDev, "旧笔记本")).toBe(true);
    });
    const reqSend = ws.sent.find((f) => f.type === "sync_send")!;
    expect(reqSend.target_device_id).toBe(oldDev);
    const reqHp = await openSentHistoryFrame(reqSend, myFpr, bundle);
    expect(reqHp.kind).toBe("pigeon-history-req");
    const sid = reqHp.sessionId;
    expect(screen.getByTestId("history-pair-code-requester").textContent).toBe(
      deriveHistoryPairCode(myFpr, sid, myDevId, oldDev),
    );
    ws.drain();

    // 拦截 message_add 以验证：落库完成前绝不发送 batch-ack 或 relay ack
    let releaseFirstAdd!: () => void;
    let firstAddEntered!: () => void;
    const addEnteredPromise = new Promise<void>((r) => {
      firstAddEntered = r;
    });
    let delayedOnce = false;
    invokeInterceptor = (cmd, args) => {
      if ((cmd === "message_add" || cmd === "message_add_if_absent") && !delayedOnce) {
        delayedOnce = true;
        firstAddEntered();
        return new Promise((resolve) => {
          releaseFirstAdd = () => resolve(mockDb.invoke(cmd, args));
        });
      }
      return null;
    };

    const acceptBlocks = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-accept",
        sessionId: sid,
        fromDeviceId: oldDev,
        toDeviceId: myDevId,
        totalBatches: 2,
        totalContacts: 3,
        totalGroups: 2,
        totalMessages: 5,
      },
    });
    const histFileId = generateFileId();
    const batch0Blocks = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-batch",
        sessionId: sid,
        fromDeviceId: oldDev,
        toDeviceId: myDevId,
        batchIdx: 0,
        totalBatches: 2,
        contacts: [
          // 1. 正常新增经典 PGP 联系人 Carol
          { fingerprint: carol.fpr, name: "Carol", publicKey: carol.id.publicKey, verified: true, createdAt: 1000 },
          // 2. 尝试将 BundleV2 Bob 覆盖为不同 PQ 锚 + 尝试降级 verified: true -> false
          { fingerprint: bobOld.fpr, name: "BobEvil", publicKey: JSON.stringify(bobBadAnchorBundle), verified: false, createdAt: 1000 },
          // 3. 尝试将 BundleV2 Dave 降级为经典 PGP
          { fingerprint: dave.fpr, name: "DaveLegacy", publicKey: dave.id.publicKey, verified: false, createdAt: 1000 },
        ],
        groups: [
          { id: "g_imported1", name: "同步群", creator: myFpr, members: [myFpr, carol.fpr], createdAt: 1500 },
          { id: "g_roombound1", name: "伪造覆盖房间", creator: myFpr, members: [myFpr, carol.fpr], createdAt: 1500 },
        ],
        messages: [
          // 重复 in 与 out 消息（均应去重跳过）
          { targetType: "dm", peerFpr: bobOld.fpr, direction: "in", msgId: "SHARED-IN", body: "dup-in", signatureOk: true, status: "sent", senderFpr: bobOld.fpr, createdAt: 3000 },
          { targetType: "dm", peerFpr: bobOld.fpr, direction: "out", msgId: "SHARED-OUT", body: "dup-out", signatureOk: true, status: "sent", senderFpr: myFpr, createdAt: 3100 },
          // 早于 existing-in 的消息 -> 应按 createdAt 排在最前
          { targetType: "dm", peerFpr: bobOld.fpr, direction: "in", msgId: "OLD-IN", body: "older-history", signatureOk: true, status: "sent", senderFpr: bobOld.fpr, createdAt: 1500 },
          // 附件占位消息
          {
            targetType: "dm",
            peerFpr: carol.fpr,
            direction: "out",
            msgId: "ATT-HIST-1",
            body: encodeAttachmentMessage({
              fileId: histFileId,
              name: "pic.png",
              mime: "image/png",
              size: 8192,
              sha256: "d".repeat(64),
              totalChunks: 1,
              syncedFromOtherDevice: true,
            }),
            signatureOk: true,
            status: "sent",
            senderFpr: myFpr,
            createdAt: 2500,
          },
        ],
      },
    });

    act(() => {
      ws.emit({ type: "sync_message", from_device_id: oldDev, msg_id: acceptBlocks.msgId, blocks: acceptBlocks.blocks, queue_id: 100 });
      ws.emit({ type: "sync_message", from_device_id: oldDev, msg_id: batch0Blocks.msgId, blocks: batch0Blocks.blocks, queue_id: 101 });
    });

    await addEnteredPromise;
    // 严格校验：DB 写入挂起时，batch-ack 与 queue_id=101 的 relay ack 均不得提前发出！
    expect(getAckedQueueIds(ws)).not.toContain(101);
    expect(ws.sent.some((f) => f.type === "sync_send")).toBe(false);

    // 放行 DB 写入
    releaseFirstAdd();
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(101));
    await waitFor(() => expect(ws.sent.some((f) => f.type === "sync_send")).toBe(true));
    const batchAck0 = await openSentHistoryFrame(ws.sent.find((f) => f.type === "sync_send")!, myFpr, bundle);
    expect(batchAck0).toMatchObject({ kind: "pigeon-history-batch-ack", batchIdx: 0 });
    ws.drain();

    // 校验安全合并结果
    const bobAfter = getStore().contacts.find((c) => c.fingerprint === bobOld.fpr)!;
    expect(bobAfter.verified).toBe(true);
    expect(bobAfter.publicKey).toBe(bobOld.bundleJson); // PQ 锚不一致被拒绝
    const daveAfter = getStore().contacts.find((c) => c.fingerprint === dave.fpr)!;
    expect(daveAfter.publicKey).toBe(dave.bundleJson); // 未被降级为 PGP
    const carolAfter = getStore().contacts.find((c) => c.fingerprint === carol.fpr)!;
    expect(carolAfter).toBeTruthy();
    expect(getStore().groups.some((g) => g.id === "g_imported1")).toBe(true);
    const roomGrp = getStore().groups.find((g) => g.id === "g_roombound1")!;
    expect(roomGrp.name).toBe("本地外部房间"); // 未被覆盖

    const bobMsgs = getStore().messages[String(bobLocal.id)]!;
    expect(bobMsgs.filter((m) => m.msgId === "SHARED-IN")).toHaveLength(1);
    expect(bobMsgs.filter((m) => m.msgId === "SHARED-OUT")).toHaveLength(1);
    expect(bobMsgs[0].msgId).toBe("OLD-IN"); // 按 createdAt 升序

    const carolMsgs = getStore().messages[String(carolAfter.id)]!;
    const att = parseAttachmentMessage(carolMsgs.find((m) => m.msgId === "ATT-HIST-1")!.body);
    expect(att?.syncedFromOtherDevice).toBe(true);
    expect(att?.storageId).toBe(
      deriveLocalStorageId(myFpr, histFileId, { conversationKey: `c:${carolAfter.id}` }),
    ); // 与 sendFile / Phase A handleSelfSyncMessage 的 c:${contactId} 完全一致

    // 重复投递 batch 0 -> 幂等重发 batch-ack 与 ACK 102，不产生重复消息
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: oldDev, msg_id: batch0Blocks.msgId, blocks: batch0Blocks.blocks, queue_id: 102 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(102));
    expect(getStore().messages[String(bobLocal.id)]!.filter((m) => m.msgId === "OLD-IN")).toHaveLength(1);
    ws.drain();

    // PHB-P2-01: totalBatches 不一致的 done（accept=2, done=1）必须被忽略且 ACK，绝不提前标记完成
    const badDoneBlocks = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-done",
        sessionId: sid,
        fromDeviceId: oldDev,
        toDeviceId: myDevId,
        totalBatches: 1,
        totalContacts: 3,
        totalGroups: 2,
        totalMessages: 5,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: oldDev, msg_id: badDoneBlocks.msgId, blocks: badDoneBlocks.blocks, queue_id: 109 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(109));
    expect(getStore().outgoingHistorySync?.phase).toBe("receiving");
    expect(getStore().outgoingHistorySync?.totalBatches).toBe(2);
    ws.drain();

    // batch 1 + done -> 完成
    const batch1Blocks = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-batch",
        sessionId: sid,
        fromDeviceId: oldDev,
        toDeviceId: myDevId,
        batchIdx: 1,
        totalBatches: 2,
        messages: [
          { targetType: "group", groupId: "g_imported1", direction: "in", msgId: "GRP-HIST-1", body: "hello grp", signatureOk: true, status: "sent", senderFpr: carol.fpr, createdAt: 4000 },
        ],
      },
    });
    const doneBlocks = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-done",
        sessionId: sid,
        fromDeviceId: oldDev,
        toDeviceId: myDevId,
        totalBatches: 2,
        totalContacts: 3,
        totalGroups: 2,
        totalMessages: 5,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: oldDev, msg_id: batch1Blocks.msgId, blocks: batch1Blocks.blocks, queue_id: 103 });
      ws.emit({ type: "sync_message", from_device_id: oldDev, msg_id: doneBlocks.msgId, blocks: doneBlocks.blocks, queue_id: 104 });
    });
    await waitFor(() => expect(getStore().outgoingHistorySync?.phase).toBe("done"));
    expect(getStore().messages["g_imported1"]?.some((m) => m.msgId === "GRP-HIST-1")).toBe(true);
    await waitFor(() => expect(getAckedQueueIds(ws)).toEqual(expect.arrayContaining([103, 104])));
  });

  it("空历史 0 批完成、拒绝/取消、中途锁屏阻断晚到落库 ACK、sync_send 错误立即失败", async () => {
    const { getStore } = await renderStore(<HistorySyncModal />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const { ws, bundle, myDevId, myFpr } = await connectAndAuthRelay(getStore, 2);
    const sib = "old_empty_001";

    // 1. 响应端空历史 (0 批) 审批 -> accept(0) + done(0)
    const emptySid = generateHistorySessionId();
    const now = Date.now();
    const emptyReq = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: emptySid,
        fromDeviceId: sib,
        toDeviceId: myDevId,
        requesterName: "EmptyNew",
        createdAt: now,
        expiresAt: now + HISTORY_SESSION_TTL_MS,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: sib, msg_id: emptyReq.msgId, blocks: emptyReq.blocks, queue_id: 30 });
    });
    await waitFor(() => expect(getStore().incomingHistorySync?.totalBatches).toBe(0));
    ws.drain();
    fireEvent.click(screen.getByRole("button", { name: /允许同步/ }));
    await waitFor(() => expect(getStore().incomingHistorySync?.phase).toBe("done"));
    const emptySends = ws.sent.filter((f) => f.type === "sync_send");
    expect(emptySends).toHaveLength(2);
    expect((await openSentHistoryFrame(emptySends[0], myFpr, bundle)).kind).toBe("pigeon-history-accept");
    expect((await openSentHistoryFrame(emptySends[1], myFpr, bundle)).kind).toBe("pigeon-history-done");
    act(() => getStore().dismissHistorySyncModal("responder"));
    ws.drain();

    // 2. 请求端遇到 reject("denied")
    await act(async () => {
      await getStore().requestHistorySync(sib, "旧机");
    });
    const req1 = await openSentHistoryFrame(ws.sent.find((f) => f.type === "sync_send")!, myFpr, bundle);
    const rejBlocks = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-reject",
        sessionId: req1.sessionId,
        fromDeviceId: sib,
        toDeviceId: myDevId,
        reason: "denied",
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: sib, msg_id: rejBlocks.msgId, blocks: rejBlocks.blocks, queue_id: 31 });
    });
    await waitFor(() => expect(getStore().outgoingHistorySync?.phase).toBe("rejected"));
    act(() => getStore().dismissHistorySyncModal("requester"));
    ws.drain();

    // 3. 请求端取消同步 -> 发送 pigeon-history-cancel
    await act(async () => {
      await getStore().requestHistorySync(sib, "旧机");
    });
    const req2 = await openSentHistoryFrame(ws.sent.find((f) => f.type === "sync_send")!, myFpr, bundle);
    ws.drain();
    await act(async () => {
      await getStore().cancelHistorySync("requester");
    });
    expect(getStore().outgoingHistorySync?.phase).toBe("cancelled");
    const cancelHp = await openSentHistoryFrame(ws.sent.find((f) => f.type === "sync_send")!, myFpr, bundle);
    expect(cancelHp).toMatchObject({ kind: "pigeon-history-cancel", sessionId: req2.sessionId });
    act(() => getStore().dismissHistorySyncModal("requester"));
    ws.drain();

    // 4. sync_send 返回 unknown_device -> 立即进入 error 而非等待超时
    await act(async () => {
      await getStore().requestHistorySync(sib, "旧机");
    });
    ws.drain();
    act(() => {
      ws.emit({
        type: "error",
        code: "unknown_device",
        op: "sync_send",
        target_device_id: sib,
        message: "device not found",
      });
    });
    await waitFor(() => expect(getStore().outgoingHistorySync?.phase).toBe("error"));
    expect(getStore().outgoingHistorySync?.error).toContain("目标设备已离线或已被移除");
    act(() => getStore().dismissHistorySyncModal("requester"));
    ws.drain();

    // 5. 落库中途断连 -> 晚到 DB 写入完成绝不发 batch-ack 或 relay ACK
    await act(async () => {
      await getStore().requestHistorySync(sib, "旧机");
    });
    const reqDc = await openSentHistoryFrame(ws.sent.find((f) => f.type === "sync_send")!, myFpr, bundle);
    ws.drain();

    const carol = await makePeerWithBundle("Carol", "carol@example.com");
    let releaseDcAdd!: () => void;
    let enteredDcAdd!: () => void;
    const enteredDcPromise = new Promise<void>((r) => {
      enteredDcAdd = r;
    });
    invokeInterceptor = (cmd, args) => {
      if (cmd === "contact_add") {
        enteredDcAdd();
        return new Promise((resolve) => {
          releaseDcAdd = () => resolve(mockDb.invoke(cmd, args));
        });
      }
      return null;
    };

    const dcBatch = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-batch",
        sessionId: reqDc.sessionId,
        fromDeviceId: sib,
        toDeviceId: myDevId,
        batchIdx: 0,
        totalBatches: 1,
        contacts: [
          { fingerprint: carol.fpr, name: "Carol", publicKey: carol.id.publicKey, verified: false, createdAt: 1000 },
        ],
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: sib, msg_id: dcBatch.msgId, blocks: dcBatch.blocks, queue_id: 39 });
    });
    await enteredDcPromise;
    act(() => ws.close());
    releaseDcAdd();
    await new Promise((r) => setTimeout(r, 30));
    expect(getAckedQueueIds(ws)).not.toContain(39);
    expect(ws.sent.some((f) => f.type === "sync_send")).toBe(false);
    expect(getStore().outgoingHistorySync).toBeNull();

    // 重新连接以验证中途锁屏
    invokeInterceptor = null;
    const reConn = await connectAndAuthRelay(getStore, 2, true, bundle);
    const ws2 = reConn.ws;

    // 6. 落库中途锁屏 -> 晚到 DB 写入完成绝不发 batch-ack 或 relay ACK
    await act(async () => {
      await getStore().requestHistorySync(sib, "旧机");
    });
    const req4 = await openSentHistoryFrame(ws2.sent.find((f) => f.type === "sync_send")!, reConn.myFpr, reConn.bundle);
    ws2.drain();

    let releaseContactAdd!: () => void;
    let enteredContactAdd!: () => void;
    const enteredPromise = new Promise<void>((r) => {
      enteredContactAdd = r;
    });
    invokeInterceptor = (cmd, args) => {
      if (cmd === "contact_add") {
        enteredContactAdd();
        return new Promise((resolve) => {
          releaseContactAdd = () => resolve(mockDb.invoke(cmd, args));
        });
      }
      return null;
    };

    const erin = await makePeerWithBundle("Erin", "erin@example.com");
    const batchBlocks = await sealHistoryBlocks({
      myFpr: reConn.myFpr,
      myBundle: reConn.bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-batch",
        sessionId: req4.sessionId,
        fromDeviceId: sib,
        toDeviceId: reConn.myDevId,
        batchIdx: 0,
        totalBatches: 1,
        contacts: [
          { fingerprint: erin.fpr, name: "Erin", publicKey: erin.id.publicKey, verified: false, createdAt: 1000 },
        ],
      },
    });
    act(() => {
      ws2.emit({ type: "sync_message", from_device_id: sib, msg_id: batchBlocks.msgId, blocks: batchBlocks.blocks, queue_id: 40 });
    });
    await enteredPromise;
    act(() => getStore().lock());
    releaseContactAdd();
    await new Promise((r) => setTimeout(r, 30));
    expect(getAckedQueueIds(ws2)).not.toContain(40);
    expect(ws2.sent.some((f) => f.type === "sync_send")).toBe(false);
    expect(getStore().outgoingHistorySync).toBeNull();
  });

  it("PHB-P2-01: receiving 阶段触发空闲超时后干净中止会话并展示错误", async () => {
    const { getStore } = await renderStore(<HistorySyncModal />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const { ws, bundle, myDevId, myFpr } = await connectAndAuthRelay(getStore, 2);
    const sib = "old_timeout_01";

    const origSetTimeout = globalThis.setTimeout.bind(globalThis);
    let idleCallback: (() => void) | null = null;
    vi.spyOn(globalThis, "setTimeout").mockImplementation(((fn: (...args: unknown[]) => void, ms?: number, ...rest: unknown[]) => {
      if (ms === HISTORY_RECEIVE_IDLE_TIMEOUT_MS) {
        idleCallback = () => fn(...rest);
      }
      return origSetTimeout(fn, ms, ...rest);
    }) as typeof setTimeout);

    await act(async () => {
      await getStore().requestHistorySync(sib, "旧机");
    });
    const req = await openSentHistoryFrame(ws.sent.find((f) => f.type === "sync_send")!, myFpr, bundle);
    ws.drain();

    const acceptBlocks = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-accept",
        sessionId: req.sessionId,
        fromDeviceId: sib,
        toDeviceId: myDevId,
        totalBatches: 2,
        totalContacts: 0,
        totalGroups: 0,
        totalMessages: 2,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: sib, msg_id: acceptBlocks.msgId, blocks: acceptBlocks.blocks, queue_id: 50 });
    });
    await waitFor(() => expect(getStore().outgoingHistorySync?.phase).toBe("receiving"));
    expect(idleCallback).not.toBeNull();

    act(() => {
      idleCallback!();
    });
    await waitFor(() => expect(getStore().outgoingHistorySync?.phase).toBe("error"));
    expect(getStore().outgoingHistorySync?.error).toContain("等待对方设备下一批数据超时");
  });

  it("SettingsView 已连接设备管理 UI：列表展示、重命名、确认移除、触发历史同步弹窗", async () => {
    const { getStore } = await renderStore(
      <>
        <SettingsView />
        <HistorySyncModal />
      </>,
    );
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const { ws, myDevId } = await connectAndAuthRelay(getStore, 3, false);
    const devListFrame = await vi.waitFor(() => {
      const f = ws.sent.find((x) => x.type === "device_list");
      expect(f).toBeTruthy();
      return f!;
    });
    act(() => {
      ws.emit({
        type: "devices",
        req_id: devListFrame.req_id,
        devices: [
          { device_id: myDevId, device_name: "本机Mac", online: true, created_at: 1000, last_seen_at: 3000, is_current: true },
          { device_id: "sib_online_002", device_name: "随身手机", online: true, created_at: 1000, last_seen_at: 2900, is_current: false },
          { device_id: "sib_offline_03", device_name: "家中台式", online: false, created_at: 1000, last_seen_at: 2000, is_current: false },
        ],
      });
    });

    fireEvent.click(screen.getByRole("tab", { name: "设备与多端同步" }));
    await waitFor(() => expect(screen.getByText("随身手机")).toBeTruthy());
    expect(screen.getByText("家中台式")).toBeTruthy();
    // 仅另一台在线设备显示「同步历史记录」按钮
    expect(screen.getAllByRole("button", { name: /同步历史记录/ })).toHaveLength(1);
    // 仅其他两台设备显示「移除」按钮
    expect(screen.getAllByRole("button", { name: "移除" })).toHaveLength(2);

    // 触发历史同步 -> 打开 App 级弹窗并定向发送 sync_send
    ws.drain();
    fireEvent.click(screen.getByRole("button", { name: /同步历史记录/ }));
    await waitFor(() => expect(screen.getByTestId("history-pair-code-requester")).toBeTruthy());
    const syncSend = ws.sent.find((f) => f.type === "sync_send");
    expect(syncSend?.target_device_id).toBe("sib_online_002");
    act(() => getStore().dismissHistorySyncModal("requester"));

    // 重命名本机设备
    ws.drain();
    const input = screen.getByPlaceholderText("例如：工作笔记本");
    fireEvent.change(input, { target: { value: "办公室Mac" } });
    fireEvent.click(screen.getByRole("button", { name: "保存名称" }));
    await waitFor(() => expect(ws.sent.some((f) => f.type === "device_rename")).toBe(true));
    const renFrame = ws.sent.find((f) => f.type === "device_rename")!;
    act(() => {
      ws.emit({ type: "device_ok", req_id: renFrame.req_id, op: "device_rename", device_id: myDevId, device_name: "办公室Mac" });
    });
    await waitFor(() => expect(getStore().deviceName).toBe("办公室Mac"));

    // 移除离线设备 -> 弹出 ConfirmDialog -> 确认 -> 发送 device_revoke
    ws.drain();
    const removeButtons = screen.getAllByRole("button", { name: "移除" });
    fireEvent.click(removeButtons[1]);
    await waitFor(() => expect(screen.getByText(/移除设备「家中台式」？/)).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "确认移除" }));
    await waitFor(() => expect(ws.sent.some((f) => f.type === "device_revoke")).toBe(true));
    const revFrame = ws.sent.find((f) => f.type === "device_revoke")!;
    expect(revFrame.device_id).toBe("sib_offline_03");
    act(() => {
      ws.emit({ type: "device_ok", req_id: revFrame.req_id, op: "device_revoke", device_id: "sib_offline_03", device_count: 2 });
    });
    await waitFor(() => expect(screen.queryByText("家中台式")).toBeNull());
  });

  it("Round-9 R8-4: 接收旧协议批次中含遗留 out+queued+channel=null（群聊与私聊）时按条跳过、不猜 relay 不伪装 sent、导入前后合法记录并 ACK 且重试幂等；导出端亦过滤并计入 omittedMessages", async () => {
    const bob = await makePeerWithBundle("BobR84", "bob-r84@example.com");
    const { getStore } = await renderStore(<HistorySyncModal />);
    await act(async () => {
      await getStore().createIdentity({
        name: "AliceR84",
        email: "alice-r84@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    const bobContact = await act(async () => getStore().addContactFromKey(bob.bundleJson, "BobR84"));
    const { ws, bundle, myDevId } = await connectAndAuthRelay(getStore, 2, false);
    const oldDevId = "legacy_old_dev_r84";
    const groupId = "g_legacy_r84_group";

    // Part 1: 接收旧机发来的旧协议批次，包含 [合法前导 A (DM+Group), 遗留 out+queued+channel=null X (DM+Group), 合法后续 B (DM+Group)]
    const runOldProtocolImport = async (batchQueueIdBase: number) => {
      ws.drain();
      const started = await act(async () => getStore().requestHistorySync(oldDevId, "旧设备"));
      expect(started).toBe(true);
      const reqFrame = ws.sent.find((f) => f.type === "sync_send");
      expect(reqFrame).toBeTruthy();
      const sid = getStore().outgoingHistorySync!.sessionId;
      ws.drain();

      // 1) accept (totalBatches = 1)
      const acceptSealed = await sealHistoryBlocks({
        myFpr,
        myBundle: bundle,
        payload: {
          v: 1,
          kind: "pigeon-history-accept",
          sessionId: sid,
          fromDeviceId: oldDevId,
          toDeviceId: myDevId,
          totalBatches: 1,
          totalContacts: 1,
          totalGroups: 1,
          totalMessages: 6,
        },
      });
      act(() => {
        ws.emit({
          type: "sync_message",
          queue_id: batchQueueIdBase,
          from_device_id: oldDevId,
          msg_id: acceptSealed.msgId,
          blocks: acceptSealed.blocks,
        });
      });
      await waitFor(() => expect(getStore().outgoingHistorySync?.phase).toBe("receiving"));

      // 2) batch 0: 绕过新版 message_add，直接构造旧协议载荷（含两条无 channel 的 out+queued 记录！）
      const batchSealed = await sealHistoryBlocks({
        myFpr,
        myBundle: bundle,
        payload: {
          v: 1,
          kind: "pigeon-history-batch",
          sessionId: sid,
          fromDeviceId: oldDevId,
          toDeviceId: myDevId,
          batchIdx: 0,
          totalBatches: 1,
          contacts: [
            {
              name: "BobR84",
              fingerprint: bob.fpr,
              publicKey: bob.bundleJson,
              verified: true,
              createdAt: 1000,
            },
          ],
          groups: [
            {
              id: groupId,
              name: "旧群组R84",
              creator: myFpr,
              members: [myFpr, bob.fpr],
              createdAt: 1000,
            },
          ],
          messages: [
            {
              targetType: "dm",
              peerFpr: bob.fpr,
              direction: "out",
              msgId: "R84-DM-A",
              body: "DM 前导合法记录 A",
              signatureOk: true,
              status: "sent",
              senderFpr: myFpr,
              channel: "relay",
              createdAt: 2001,
            },
            {
              targetType: "dm",
              peerFpr: bob.fpr,
              direction: "out",
              msgId: "R84-DM-LEGACY-X",
              body: "DM 遗留空通道 queued X",
              signatureOk: true,
              status: "queued",
              senderFpr: myFpr,
              // 旧机无 channel 字段！
              createdAt: 2002,
            },
            {
              targetType: "dm",
              peerFpr: bob.fpr,
              direction: "in",
              msgId: "R84-DM-B",
              body: "DM 后续合法记录 B",
              signatureOk: true,
              status: "local",
              senderFpr: bob.fpr,
              createdAt: 2003,
            },
            {
              targetType: "group",
              groupId,
              direction: "out",
              msgId: "R84-GRP-A",
              body: "群聊前导合法记录 A",
              signatureOk: true,
              status: "sent",
              senderFpr: myFpr,
              channel: "relay",
              createdAt: 2004,
            },
            {
              targetType: "group",
              groupId,
              direction: "out",
              msgId: "R84-GRP-LEGACY-X",
              body: "群聊遗留空通道 queued X",
              signatureOk: true,
              status: "queued",
              senderFpr: myFpr,
              // 旧机无 channel 字段！
              createdAt: 2005,
            },
            {
              targetType: "group",
              groupId,
              direction: "out",
              msgId: "R84-GRP-B",
              body: "群聊后续合法记录 B",
              signatureOk: true,
              status: "queued",
              senderFpr: myFpr,
              channel: "relay",
              createdAt: 2006,
            },
          ],
        },
      });
      act(() => {
        ws.emit({
          type: "sync_message",
          queue_id: batchQueueIdBase + 1,
          from_device_id: oldDevId,
          msg_id: batchSealed.msgId,
          blocks: batchSealed.blocks,
        });
      });

      // Round-10 Section 4: 等待第 1 批确认落库并 ACK 后，同会话内用新传输 msgId 重发完全相同的 batchIdx=0（在 done 之前）验证同会话重复批幂等！
      await waitFor(() => {
        expect(getAckedQueueIds(ws)).toContain(batchQueueIdBase + 1);
      });
      const dupBatchSealed = await sealHistoryBlocks({
        myFpr,
        myBundle: bundle,
        payload: {
          v: 1,
          kind: "pigeon-history-batch",
          sessionId: sid,
          fromDeviceId: oldDevId,
          toDeviceId: myDevId,
          batchIdx: 0,
          totalBatches: 1,
          contacts: [
            {
              name: "BobR84",
              fingerprint: bob.fpr,
              publicKey: bob.bundleJson,
              verified: true,
              createdAt: 1000,
            },
          ],
          groups: [
            {
              id: groupId,
              name: "旧群组R84",
              creator: myFpr,
              members: [myFpr, bob.fpr],
              createdAt: 1000,
            },
          ],
          messages: [
            {
              targetType: "dm",
              peerFpr: bob.fpr,
              direction: "out",
              msgId: "R84-DM-A",
              body: "DM 前导合法记录 A",
              signatureOk: true,
              status: "sent",
              senderFpr: myFpr,
              channel: "relay",
              createdAt: 2001,
            },
          ],
        },
      });
      act(() => {
        ws.emit({
          type: "sync_message",
          queue_id: batchQueueIdBase + 10,
          from_device_id: oldDevId,
          msg_id: dupBatchSealed.msgId,
          blocks: dupBatchSealed.blocks,
        });
      });
      await waitFor(() => {
        expect(getAckedQueueIds(ws)).toContain(batchQueueIdBase + 10);
      });

      // 3) done
      const doneSealed = await sealHistoryBlocks({
        myFpr,
        myBundle: bundle,
        payload: {
          v: 1,
          kind: "pigeon-history-done",
          sessionId: sid,
          fromDeviceId: oldDevId,
          toDeviceId: myDevId,
          totalBatches: 1,
          totalContacts: 1,
          totalGroups: 1,
          totalMessages: 6,
        },
      });
      act(() => {
        ws.emit({
          type: "sync_message",
          queue_id: batchQueueIdBase + 2,
          from_device_id: oldDevId,
          msg_id: doneSealed.msgId,
          blocks: doneSealed.blocks,
        });
      });

      await waitFor(() => expect(getStore().outgoingHistorySync?.phase).toBe("done"), { timeout: 5000 });
      // 必须发出 batch-ack、done-ack 与对应 queueId ACK，并逐条解包验证 kind、batchIdx 与 totalBatches！
      await waitFor(() => {
        const ackedIds = getAckedQueueIds(ws);
        expect(ackedIds).toContain(batchQueueIdBase + 1);
        expect(ackedIds).toContain(batchQueueIdBase + 10);
        expect(ackedIds).toContain(batchQueueIdBase + 2);
      });
      const outSyncFrames = ws.sent.filter((f) => f.type === "sync_send" && f.target_device_id === oldDevId);
      const decodedOutPayloads: HistorySyncPayload[] = [];
      for (const frame of outSyncFrames) {
        decodedOutPayloads.push(await openSentHistoryFrame(frame, myFpr, bundle));
      }
      const batchAcks = decodedOutPayloads.filter(
        (p): p is Extract<HistorySyncPayload, { kind: "pigeon-history-batch-ack" }> =>
          p.kind === "pigeon-history-batch-ack" && p.sessionId === sid,
      );
      const doneAcks = decodedOutPayloads.filter(
        (p): p is Extract<HistorySyncPayload, { kind: "pigeon-history-done-ack" }> =>
          p.kind === "pigeon-history-done-ack" && p.sessionId === sid,
      );
      expect(batchAcks.length).toBeGreaterThanOrEqual(2);
      expect(batchAcks.every((a) => a.batchIdx === 0)).toBe(true);
      expect(doneAcks).toHaveLength(1);
      expect(doneAcks[0].totalBatches).toBe(1);
    };

    await runOldProtocolImport(9100);
    const firstDone = getStore().outgoingHistorySync!;
    expect(firstDone.importedMessages).toBe(4);
    expect(firstDone.skippedMessages).toBe(2);
    expect(firstDone.skippedIncompatibleMessages).toBe(2);
    expect(firstDone.failedMessages).toBe(0);

    // 验证 A 与 B（私聊与群聊）均真实落库，而两条遗留 X 均未被猜成 relay 或伪装成 sent 写入！
    const dmMsgs = mockDb.db.messages.filter((m) => m.contactId === bobContact.id);
    const grpMsgs = mockDb.db.messages.filter((m) => m.groupId === groupId);
    expect(dmMsgs.map((m) => m.msgId)).toEqual(["R84-DM-A", "R84-DM-B"]);
    expect(grpMsgs.map((m) => m.msgId)).toEqual(["R84-GRP-A", "R84-GRP-B"]);
    expect(mockDb.db.messages.some((m) => m.msgId === "R84-DM-LEGACY-X" || m.msgId === "R84-GRP-LEGACY-X")).toBe(false);
    // 弹窗展示准确跳过说明与统计数字
    await waitFor(() => expect(screen.getByTestId("history-sync-skipped-incompatible")).toBeTruthy());
    expect(screen.getByTestId("history-sync-skipped-incompatible").textContent).toContain("已安全跳过 2 条旧版来源不明的未确认消息");
    expect(screen.getByTestId("history-sync-stat-records").textContent).toBe("4");
    // 跳过计数 = 1 位已存在联系人 Bob + 2 条旧版来源不明未确认消息 = 3
    expect(screen.getByTestId("history-sync-stat-skipped").textContent).toBe("3");

    // 重复导入同一旧协议批次完全幂等（0 新增、6 跳过含 2 不兼容、仍发 ACK 且不重复写行）
    act(() => getStore().dismissHistorySyncModal("requester"));
    await runOldProtocolImport(9200);
    const retryDone = getStore().outgoingHistorySync!;
    expect(retryDone.importedMessages).toBe(0);
    expect(retryDone.skippedMessages).toBe(6);
    expect(retryDone.skippedIncompatibleMessages).toBe(2);
    expect(retryDone.failedMessages).toBe(0);
    expect(mockDb.db.messages.filter((m) => m.contactId === bobContact.id)).toHaveLength(2);
    expect(mockDb.db.messages.filter((m) => m.groupId === groupId)).toHaveLength(2);

    // Part 2: 导出端验证——直接向旧库塞入遗留 out+queued+channel=null 行（绕过新版 message_add）-> 导出跳过该行并计入 omittedMessages！
    act(() => getStore().dismissHistorySyncModal("requester"));
    mockDb.db.messages.push(
      {
        id: mockDb.db.nextMsgId++,
        contactId: bobContact.id,
        groupId: null,
        direction: "out",
        body: "旧库遗留私聊空通道 queued",
        msgId: "EXPORT-LEGACY-DM-Q",
        blocks: [],
        signatureOk: true,
        status: "queued",
        senderFpr: myFpr,
        channel: null,
        endpointId: null,
        createdAt: 3001,
      },
      {
        id: mockDb.db.nextMsgId++,
        contactId: null,
        groupId,
        direction: "out",
        body: "旧库遗留群聊空通道 queued",
        msgId: "EXPORT-LEGACY-GRP-Q",
        blocks: [],
        signatureOk: true,
        status: "queued",
        senderFpr: myFpr,
        channel: null,
        endpointId: null,
        createdAt: 3002,
      },
    );
    const expSid = generateHistorySessionId();
    const reqDev = "new_device_r84_recv";
    const expNow = Date.now();
    const expReqSealed = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: expSid,
        fromDeviceId: reqDev,
        requesterName: "新机",
        toDeviceId: myDevId,
        createdAt: expNow,
        expiresAt: expNow + HISTORY_SESSION_TTL_MS,
      },
    });
    ws.drain();
    act(() => {
      ws.emit({
        type: "sync_message",
        queue_id: 9300,
        from_device_id: reqDev,
        msg_id: expReqSealed.msgId,
        blocks: expReqSealed.blocks,
      });
    });
    await waitFor(() => expect(getStore().incomingHistorySync?.phase).toBe("awaiting_approval"));
    // 点击弹窗「允许同步」并拦截发出的批次与 accept
    fireEvent.click(screen.getByRole("button", { name: /允许同步/ }));
    // 自动检查发出的 accept 与 batch 载荷
    await waitFor(() => {
      const sends = ws.sent.filter((f) => f.type === "sync_send" && f.target_device_id === reqDev);
      expect(sends.length).toBeGreaterThanOrEqual(2);
    });
    const sentPayloads: HistorySyncPayload[] = [];
    for (const f of ws.sent.filter((x) => x.type === "sync_send" && x.target_device_id === reqDev)) {
      const p = await openSentHistoryFrame(f, myFpr, bundle);
      sentPayloads.push(p);
    }
    const acceptOut = sentPayloads.find((p) => p.kind === "pigeon-history-accept");
    expect(acceptOut && acceptOut.kind === "pigeon-history-accept" ? acceptOut.omittedMessages : 0).toBe(2);
    expect(acceptOut && acceptOut.kind === "pigeon-history-accept" ? acceptOut.totalMessages : 0).toBe(4);
    const batchOut = sentPayloads.find((p) => p.kind === "pigeon-history-batch");
    expect(batchOut && batchOut.kind === "pigeon-history-batch").toBe(true);
    if (batchOut && batchOut.kind === "pigeon-history-batch") {
      const exportedIds = (batchOut.messages ?? []).map((m) => m.msgId);
      expect(exportedIds).toContain("R84-DM-A");
      expect(exportedIds).toContain("R84-GRP-B");
      expect(exportedIds).not.toContain("EXPORT-LEGACY-DM-Q");
      expect(exportedIds).not.toContain("EXPORT-LEGACY-GRP-Q");
    }
    // 取消收尾避免等待未应答的 batch-ack 超时
    await act(async () => {
      await getStore().cancelHistorySync("responder");
    });

    // Round-10 Section 3 & 4: 渲染换机核对卡验证双向计数（发送端 omittedMessages 与接收端 skippedIncompatibleMessages 分列展示）
    const cardRender = render(
      <PostImportChecklistCard
        handoff={{ kind: "full_backup", importedAt: Date.now() }}
        onDismissHandoff={() => {}}
        relayStatus="online"
        relayDeviceSyncEnabled
        currentDeviceId={myDevId}
        relayDevices={[
          { deviceId: myDevId, deviceName: "当前新机", online: true, createdAt: Date.now(), lastSeenAt: Date.now(), isCurrent: true },
          { deviceId: oldDevId, deviceName: "旧电脑", online: true, createdAt: Date.now(), lastSeenAt: Date.now(), isCurrent: false },
        ]}
        outgoingHistorySync={{
          sessionId: "sid-r10-card",
          targetDeviceId: oldDevId,
          targetDeviceName: "旧电脑",
          pairCode: "123456",
          expiresAt: Date.now() + 60_000,
          phase: "done",
          totalBatches: 1,
          receivedBatches: 1,
          totalContacts: 1,
          totalGroups: 1,
          totalMessages: 7,
          importedContacts: 1,
          importedGroups: 1,
          importedMessages: 4,
          skippedContacts: 0,
          skippedGroups: 0,
          skippedMessages: 3,
          skippedIncompatibleMessages: 3,
          omittedMessages: 2,
          syncedMessageIds: [],
        }}
        messagesByConv={{}}
        fileTransfers={{}}
        enabled
      />,
    );
    expect(cardRender.container.textContent).toContain("来源未包含 2 条记录");
    expect(cardRender.container.textContent).toContain("接收端安全跳过 3 条旧版来源不明的未确认记录");
    cardRender.unmount();
  }, 30000);
});
