// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createMockTauriDb } from "./mockTauriDb";

const mockDb = createMockTauriDb();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => mockDb.invoke(cmd, args),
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
  b64,
  buildSignedBundle,
  createKeyring,
  normalizeFpr,
  toHex,
  type BundleV2,
} from "../lib/bundle";
import { sha256 } from "@noble/hashes/sha2.js";
import { sealV2 } from "../lib/seal";
import { sealToBytes } from "../lib/km";
import { splitMessage, randomMsgId } from "../lib/envelope";
import {
  FILE_CHUNK_SIZE,
  NET_FILE_BLOCK_SIZE,
  encodeAttachmentMessage,
  encryptFileChunk,
  generateFileId,
  generateFileKey,
  totalChunksForSize,
} from "../lib/fileTransfer";
import { encodeSyncPayload, parseSyncPayload, selfSyncRoomId, type SyncPayload } from "../lib/deviceSync";
import { RelayClient, probeRelayEndpoint, type WebSocketLike } from "../lib/relay";
import MessageBubble from "../components/MessageBubble";
import SettingsView from "../components/SettingsView";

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

async function sealSyncBlocks(params: {
  myFpr: string;
  myBundle: BundleV2;
  payload: SyncPayload;
  roomId?: string;
  outerMsgId?: string;
  innerMsgId?: string;
}): Promise<{ msgId: string; blocks: string[] }> {
  const outerMsgId = params.outerMsgId ?? randomMsgId();
  const innerMsgId = params.innerMsgId ?? outerMsgId;
  const roomId = params.roomId ?? selfSyncRoomId(params.myFpr);
  const seal = await pqSession.sealV2WithActive(
    encodeSyncPayload(params.payload),
    params.myFpr,
    [{ fpr: params.myFpr, bundle: params.myBundle }],
    {
      bundle: params.myBundle,
      ctx: { roomId, msgId: innerMsgId, recipients: [params.myFpr] },
    },
  );
  const blocks = splitMessage(sealToBytes(seal), { chunkSize: NET_FILE_BLOCK_SIZE, msgId: outerMsgId }).map(
    (b) => b.text,
  );
  return { msgId: outerMsgId, blocks };
}

async function connectAndAuthRelay(
  getStore: () => ReturnType<typeof useStore>,
  deviceCount = 2,
): Promise<{ ws: FakeSocket; bundle: BundleV2 }> {
  const ws = new FakeSocket();
  vi.stubGlobal("WebSocket", vi.fn(() => ws));
  act(() => {
    getStore().connectRelay("wss://sync-relay.example.workers.dev", "sec123");
  });
  await waitFor(() => expect(ws.sent.length).toBe(0));
  ws.emit({ type: "hello", server_name: "Sync Relay", nonce: "n-1", requires_secret: true });
  await waitFor(() => expect(ws.sent.some((f) => f.type === "auth")).toBe(true));
  const authFrame = ws.sent.find((f) => f.type === "auth")!;
  expect(authFrame.device_id).toMatch(/^[a-zA-Z0-9_-]{8,64}$/);
  const bundle = JSON.parse(String(authFrame.bundle)) as BundleV2;
  ws.emit({
    type: "auth_ok",
    token: "tok-dev-1",
    queued: 0,
    discoverable: true,
    directory_enabled: true,
    device_sync_enabled: true,
    device_id: authFrame.device_id,
    device_count: deviceCount,
  });
  await waitFor(() => expect(getStore().relayStatus).toBe("online"));
  await waitFor(() => expect(getStore().relayDeviceCount).toBe(deviceCount));
  ws.drain();
  return { ws, bundle };
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

beforeEach(() => {
  mockDb.reset();
  pgp.lockIdentity();
  vi.clearAllMocks();
});

describe("Multi-device Sync Phase A (RelayClient + StoreProvider + UI)", () => {
  it("probeRelayEndpoint 解析 device_sync_enabled；RelayClient 支持设备管理、旧服务端降级与 device_revoked 清除令牌并终止重连", async () => {
    const info = await probeRelayEndpoint("https://relay.example.workers.dev", async () => {
      return new Response(
        JSON.stringify({
          ok: true,
          kind: "pigeon-relay",
          protocol: 1,
          server_name: "Test",
          requires_secret: false,
          device_sync_enabled: true,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    });
    expect(info.deviceSyncEnabled).toBe(true);

    const alice = await makePeerWithBundle("Alice", "alice@example.com");
    await pgp.unlockIdentity(alice.id.privateKey, "");
    let token = "tok-initial";
    const errors: Array<{ code: string; fatal?: boolean }> = [];
    const devStates: Array<{ enabled: boolean; deviceId: string | null; deviceCount: number }> = [];
    const socket = new FakeSocket();

    const client = new RelayClient({
      socketFactory: () => socket,
      identity: {
        getPgpPublicKey: () => alice.id.publicKey,
        getBundle: () => alice.bundleJson,
        getFingerprint: () => alice.fpr,
        canSign: () => true,
      },
      getToken: () => token,
      setToken: (t) => {
        token = t;
      },
      getDeviceInfo: () => ({ deviceId: "dev_alpha_001", deviceName: "Alpha" }),
      handlers: {
        onDeviceSyncState: (s) => devStates.push(s),
        onError: (code, _msg, fatal) => errors.push({ code, fatal }),
      },
    });
    client.connect("wss://relay.example.workers.dev");
    socket.emit({ type: "hello", server_name: "Relay", nonce: "n1" });
    expect(socket.sent[0]).toMatchObject({
      type: "resume",
      token: "tok-initial",
      device_id: "dev_alpha_001",
      device_name: "Alpha",
    });
    socket.emit({
      type: "auth_ok",
      token: "tok-initial",
      queued: 0,
      device_sync_enabled: true,
      device_id: "dev_alpha_001",
      device_count: 2,
    });
    expect(devStates[0]).toEqual({ enabled: true, deviceId: "dev_alpha_001", deviceCount: 2 });

    // device_list & legacy fallback
    const listPromise = client.listDevices();
    const listFrame = socket.sent[socket.sent.length - 1];
    socket.emit({
      type: "error",
      code: "bad_frame",
      op: "device_list",
      req_id: listFrame.req_id,
      message: "未知帧类型: device_list",
    });
    expect(await listPromise).toEqual({ devices: [], unsupported: true });

    // renameDevice success
    const renamePromise = client.renameDevice("主力机");
    const renFrame = socket.sent[socket.sent.length - 1];
    socket.emit({
      type: "device_ok",
      req_id: renFrame.req_id,
      op: "device_rename",
      device_id: "dev_alpha_001",
      device_name: "主力机",
    });
    expect(await renamePromise).toMatchObject({ ok: true, deviceName: "主力机" });

    // device_revoked clears token and stops reconnect fatally
    socket.emit({ type: "error", code: "device_revoked", message: "该设备已被其他设备移除" });
    expect(token).toBe("");
    expect(socket.closed).toBe(true);
    expect(client.status).toBe("disconnected");
    expect(errors).toEqual([{ code: "device_revoked", fatal: true }]);
  });

  it("发送 DM/群消息确认后镜像 sync_send；单设备时不镜像；入站自同步按 createdAt 排序去重并拒绝伪造/错域/自身回显", async () => {
    const bob = await makePeerWithBundle("Bob", "bob@example.com");
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    expect(getStore().deviceId).toMatch(/^[a-zA-Z0-9_-]{8,64}$/);
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);

    // 单设备连接 -> 发送不镜像
    const { ws: activeWs, bundle: realBundle } = await connectAndAuthRelay(getStore, 1);
    let bobContact!: ReturnType<typeof useStore>["contacts"][number];
    await act(async () => {
      bobContact = await getStore().addContactFromKey(bob.bundleJson, "Bob");
    });
    await act(async () => {
      await getStore().sendMessage(bobContact, "solo-msg");
    });
    const soloSend = activeWs.sent.find((f) => f.type === "send")!;
    act(() => {
      activeWs.emit({ type: "sent_ack", msg_id: soloSend.msg_id, to: bob.fpr, queued: false });
    });
    await new Promise((r) => setTimeout(r, 30));
    expect(activeWs.sent.some((f) => f.type === "sync_send")).toBe(false);

    // 动态收到 devices_changed: 2 -> 发送确认后触发 sync_send
    act(() => {
      activeWs.emit({ type: "devices_changed", device_count: 2 });
    });
    await waitFor(() => expect(getStore().relayDeviceCount).toBe(2));
    activeWs.drain();
    await act(async () => {
      await getStore().sendMessage(bobContact, "mirrored-dm");
    });
    const dmSend = activeWs.sent.find((f) => f.type === "send")!;
    expect(activeWs.sent.some((f) => f.type === "sync_send")).toBe(false);
    act(() => {
      activeWs.emit({ type: "sent_ack", msg_id: dmSend.msg_id, to: bob.fpr, queued: true });
    });
    await waitFor(() => expect(activeWs.sent.some((f) => f.type === "sync_send")).toBe(true));
    activeWs.drain();

    // 入站：两条来自兄弟设备的消息（乱序 createdAt + 重复），应按 createdAt 升序排列并去重
    const lateSync = await sealSyncBlocks({
      myFpr,
      myBundle: realBundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-msg",
        originDeviceId: "sibling_dev_002",
        targetType: "dm",
        peerFpr: bob.fpr,
        msgId: "SYNC-LATE",
        text: "later message",
        createdAt: 2000,
        status: "sent",
      },
    });
    const earlySync = await sealSyncBlocks({
      myFpr,
      myBundle: realBundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-msg",
        originDeviceId: "sibling_dev_002",
        targetType: "dm",
        peerFpr: bob.fpr,
        msgId: "SYNC-EARLY",
        text: "earlier message",
        createdAt: 1000,
        status: "queued",
      },
    });
    act(() => {
      activeWs.emit({
        type: "sync_message",
        from_device_id: "sibling_dev_002",
        msg_id: lateSync.msgId,
        blocks: lateSync.blocks,
        queue_id: 101,
      });
    });
    await waitFor(() =>
      expect(getStore().messages[String(bobContact.id)]?.some((m) => m.msgId === "SYNC-LATE")).toBe(true),
    );
    act(() => {
      activeWs.emit({
        type: "sync_message",
        from_device_id: "sibling_dev_002",
        msg_id: earlySync.msgId,
        blocks: earlySync.blocks,
        queue_id: 102,
      });
      // 重复投递 SYNC-EARLY
      activeWs.emit({
        type: "sync_message",
        from_device_id: "sibling_dev_002",
        msg_id: earlySync.msgId,
        blocks: earlySync.blocks,
        queue_id: 103,
      });
    });
    await waitFor(() =>
      expect(getStore().messages[String(bobContact.id)]?.some((m) => m.msgId === "SYNC-EARLY")).toBe(true),
    );
    const list = getStore().messages[String(bobContact.id)]!;
    const idxEarly = list.findIndex((m) => m.msgId === "SYNC-EARLY");
    const idxLate = list.findIndex((m) => m.msgId === "SYNC-LATE");
    expect(idxEarly).toBeGreaterThanOrEqual(0);
    expect(idxLate).toBeGreaterThan(idxEarly);
    expect(list.filter((m) => m.msgId === "SYNC-EARLY")).toHaveLength(1);

    // 拒绝错误 domain (wrong roomId) 与伪造发送者与自身回显
    const wrongDomain = await sealSyncBlocks({
      myFpr,
      myBundle: realBundle,
      roomId: `relay-dm:${myFpr}:${bob.fpr}`,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-msg",
        originDeviceId: "sibling_dev_002",
        targetType: "dm",
        peerFpr: bob.fpr,
        msgId: "SYNC-WRONG-ROOM",
        text: "bad domain",
        createdAt: 3000,
        status: "sent",
      },
    });
    const forgedSeal = sealV2(
      encodeSyncPayload({
        v: 1,
        kind: "pigeon-sync-out-msg",
        originDeviceId: "sibling_dev_002",
        targetType: "dm",
        peerFpr: bob.fpr,
        msgId: "SYNC-FORGED",
        text: "forged",
        createdAt: 3001,
        status: "sent",
      }),
      { fpr: bob.fpr, keyring: bob.kr },
      [{ fpr: myFpr, bundle: realBundle }],
      { bundle: bob.bundle, ctx: { roomId: selfSyncRoomId(myFpr), msgId: "FORGED_OUTER", recipients: [myFpr] } },
    );
    const forgedBlocks = splitMessage(sealToBytes(forgedSeal), { chunkSize: NET_FILE_BLOCK_SIZE, msgId: "FORGED_OUTER" }).map(
      (b) => b.text,
    );
    const selfEcho = await sealSyncBlocks({
      myFpr,
      myBundle: realBundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-msg",
        originDeviceId: getStore().deviceId,
        targetType: "dm",
        peerFpr: bob.fpr,
        msgId: "SYNC-ECHO",
        text: "echo",
        createdAt: 3002,
        status: "sent",
      },
    });

    act(() => {
      activeWs.emit({
        type: "sync_message",
        from_device_id: "sibling_dev_002",
        msg_id: wrongDomain.msgId,
        blocks: wrongDomain.blocks,
        queue_id: 104,
      });
      activeWs.emit({
        type: "sync_message",
        from_device_id: "sibling_dev_002",
        msg_id: "FORGED_OUTER",
        blocks: forgedBlocks,
        queue_id: 105,
      });
      activeWs.emit({
        type: "sync_message",
        from_device_id: getStore().deviceId,
        msg_id: selfEcho.msgId,
        blocks: selfEcho.blocks,
        queue_id: 106,
      });
    });
    await new Promise((r) => setTimeout(r, 80));
    const afterBad = getStore().messages[String(bobContact.id)]!;
    expect(afterBad.some((m) => m.msgId === "SYNC-WRONG-ROOM")).toBe(false);
    expect(afterBad.some((m) => m.msgId === "SYNC-FORGED")).toBe(false);
    expect(afterBad.some((m) => m.msgId === "SYNC-ECHO")).toBe(false);
    const ackedIds = activeWs.sent
      .filter((f) => f.type === "ack")
      .flatMap((f) => f.ids as number[]);
    expect(ackedIds).toEqual(expect.arrayContaining([101, 102, 103, 104, 105, 106]));
  });

  it("缺失联系人与缺失群聊时先缓冲不 ACK，查钥/group_state 到达后自动重放；联系人 upsert/delete 不降级且不覆盖异常 PQ 锚", async () => {
    const carol = await makePeerWithBundle("Carol", "carol@example.com");
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    const ws = new FakeSocket();
    vi.stubGlobal("WebSocket", vi.fn(() => ws));
    act(() => {
      getStore().connectRelay("wss://sync-relay.example.workers.dev", "sec123");
    });
    ws.emit({ type: "hello", server_name: "Sync Relay", nonce: "n-3", requires_secret: true });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "auth")).toBe(true));
    const authFrame = ws.sent.find((f) => f.type === "auth")!;
    const myBundle = JSON.parse(String(authFrame.bundle)) as BundleV2;
    ws.emit({
      type: "auth_ok",
      token: "tok-3",
      queued: 0,
      discoverable: true,
      directory_enabled: true,
      device_sync_enabled: true,
      device_id: authFrame.device_id,
      device_count: 2,
    });
    await waitFor(() => expect(getStore().relayStatus).toBe("online"));
    ws.drain();

    // 1. 缺失 DM 联系人 -> 缓冲 + key_lookup，不提前 ACK
    const pendingDm = await sealSyncBlocks({
      myFpr,
      myBundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-msg",
        originDeviceId: "sibling_dev_002",
        targetType: "dm",
        peerFpr: carol.fpr,
        msgId: "PENDING-DM-1",
        text: "hello missing carol",
        createdAt: 5000,
        status: "sent",
      },
    });
    // 2. 缺失群 -> 缓冲不 ACK
    const pendingGrp = await sealSyncBlocks({
      myFpr,
      myBundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-msg",
        originDeviceId: "sibling_dev_002",
        targetType: "group",
        groupId: "g_syncgrp1",
        msgId: "PENDING-GRP-1",
        text: "hello missing group",
        createdAt: 6000,
        status: "queued",
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sibling_dev_002", msg_id: pendingDm.msgId, blocks: pendingDm.blocks, queue_id: 201 });
      ws.emit({ type: "sync_message", from_device_id: "sibling_dev_002", msg_id: pendingGrp.msgId, blocks: pendingGrp.blocks, queue_id: 202 });
    });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "key_lookup" && f.fingerprint === carol.fpr)).toBe(true));
    await new Promise((r) => setTimeout(r, 60));
    expect(ws.sent.some((f) => f.type === "ack")).toBe(false);

    // 补回 Carol 公钥与群状态 -> 两者自动重放落库并 ACK
    act(() => {
      ws.emit({ type: "key", fingerprint: carol.fpr, public_key: carol.id.publicKey, bundle: carol.bundleJson });
      ws.emit({ type: "group_state", group_id: "g_syncgrp1", name: "同步群", creator: myFpr, members: [myFpr, carol.fpr] });
    });
    await waitFor(() => {
      const c = getStore().contacts.find((x) => normalizeFpr(x.fingerprint) === carol.fpr);
      expect(c).toBeTruthy();
      expect(getStore().messages[String(c!.id)]?.some((m) => m.msgId === "PENDING-DM-1")).toBe(true);
      expect(getStore().messages["g_syncgrp1"]?.some((m) => m.msgId === "PENDING-GRP-1")).toBe(true);
    });
    await waitFor(() => {
      const acks = ws.sent.filter((f) => f.type === "ack").flatMap((f) => f.ids as number[]);
      expect(acks).toEqual(expect.arrayContaining([201, 202]));
    });

    // 3. 联系人同步：拒绝 BundleV2 -> classic PGP 降级；拒绝不同 PQ 身份锚覆盖；接受合法 delete
    const downgrade = await sealSyncBlocks({
      myFpr,
      myBundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sibling_dev_002",
        action: "upsert",
        fingerprint: carol.fpr,
        name: "Downgraded",
        publicKey: carol.id.publicKey,
        updatedAt: 7000,
      },
    });
    const wrongKr = createKeyring();
    const wrongBundle = await buildSignedBundle(
      { pgpPublic: carol.id.publicKey, pgpFpr: carol.id.fingerprint, keyring: wrongKr },
      (p) => pgp.signDetachedWithPrivateKeyB64(p, carol.id.privateKey, ""),
    );
    const badAnchor = await sealSyncBlocks({
      myFpr,
      myBundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sibling_dev_002",
        action: "upsert",
        fingerprint: carol.fpr,
        name: "Evil Anchor",
        publicKey: JSON.stringify(wrongBundle),
        updatedAt: 7001,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sibling_dev_002", msg_id: downgrade.msgId, blocks: downgrade.blocks, queue_id: 203 });
      ws.emit({ type: "sync_message", from_device_id: "sibling_dev_002", msg_id: badAnchor.msgId, blocks: badAnchor.blocks, queue_id: 204 });
    });
    await new Promise((r) => setTimeout(r, 80));
    const carolNow = getStore().contacts.find((x) => normalizeFpr(x.fingerprint) === carol.fpr)!;
    expect(carolNow.publicKey).toBe(carol.bundleJson);

    const delContact = await sealSyncBlocks({
      myFpr,
      myBundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sibling_dev_002",
        action: "delete",
        fingerprint: carol.fpr,
        updatedAt: 8000,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sibling_dev_002", msg_id: delContact.msgId, blocks: delContact.blocks, queue_id: 205 });
    });
    await waitFor(() => expect(getStore().contacts.some((x) => normalizeFpr(x.fingerprint) === carol.fpr)).toBe(false));
  });

  it("≤ 2 MiB 图片同步组装并标记 ready；> 2 MiB 拒绝内联 fileKey 并渲染占位卡片；锁屏清理缓冲区与设备状态；SettingsView 开关与多端轮换提示", async () => {
    const bob = await makePeerWithBundle("Bob", "bob@example.com");
    const { getStore } = await renderStore(<SettingsView />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    let bobContact!: ReturnType<typeof useStore>["contacts"][number];
    await act(async () => {
      bobContact = await getStore().addContactFromKey(bob.bundleJson, "Bob");
    });

    const ws = new FakeSocket();
    vi.stubGlobal("WebSocket", vi.fn(() => ws));
    act(() => {
      getStore().connectRelay("wss://sync-relay.example.workers.dev", "sec123");
    });
    ws.emit({ type: "hello", server_name: "Sync Relay", nonce: "n-4", requires_secret: true });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "auth")).toBe(true));
    const authFrame = ws.sent.find((f) => f.type === "auth")!;
    const myBundle = JSON.parse(String(authFrame.bundle)) as BundleV2;
    ws.emit({
      type: "auth_ok",
      token: "tok-4",
      queued: 0,
      discoverable: true,
      directory_enabled: true,
      device_sync_enabled: true,
      device_id: authFrame.device_id,
      device_count: 2,
    });
    await waitFor(() => expect(getStore().relayStatus).toBe("online"));
    ws.drain();

    // 1. 解析器拒绝 > 2 MiB 文件携带 fileKeyB64
    expect(
      parseSyncPayload(
        JSON.stringify({
          v: 1,
          kind: "pigeon-sync-out-attachment",
          originDeviceId: "sibling_dev_002",
          targetType: "dm",
          peerFpr: bob.fpr,
          msgId: "LARGE-BAD",
          attachment: {
            fileId: generateFileId(),
            name: "big.png",
            mime: "image/png",
            size: 3 * 1024 * 1024,
            sha256: "a".repeat(64),
            totalChunks: totalChunksForSize(3 * 1024 * 1024, FILE_CHUNK_SIZE),
          },
          createdAt: 1000,
          hasInlineImageSync: false,
          fileKeyB64: b64(generateFileKey()),
        }),
      ),
    ).toBeNull();

    // 2. 小 PNG 同步（先 meta 后 chunk）
    const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]);
    const fileSha = toHex(sha256(pngBytes));
    const fileId = generateFileId();
    const fileKey = generateFileKey();
    const encChunk = encryptFileChunk({
      fileKey,
      fileId,
      idx: 0,
      totalChunks: 1,
      fileSha256: fileSha,
      plaintext: pngBytes,
    });
    const attMeta = await sealSyncBlocks({
      myFpr,
      myBundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-attachment",
        originDeviceId: "sibling_dev_002",
        targetType: "dm",
        peerFpr: bob.fpr,
        msgId: "IMG-SYNC-1",
        attachment: {
          fileId,
          name: "cat.png",
          mime: "image/png",
          size: pngBytes.byteLength,
          sha256: fileSha,
          totalChunks: 1,
        },
        createdAt: 9000,
        hasInlineImageSync: true,
        fileKeyB64: b64(fileKey),
      },
    });
    const imgChunk = await sealSyncBlocks({
      myFpr,
      myBundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sibling_dev_002",
        fileId,
        storageKey: generateFileId(),
        idx: 0,
        totalChunks: 1,
        fileSha256: fileSha,
        nonceB64: encChunk.nonceB64,
        ctB64: encChunk.ctB64,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sibling_dev_002", msg_id: attMeta.msgId, blocks: attMeta.blocks, queue_id: 301 });
    });
    await waitFor(() =>
      expect(getStore().messages[String(bobContact.id)]?.some((m) => m.msgId === "IMG-SYNC-1")).toBe(true),
    );
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sibling_dev_002", msg_id: imgChunk.msgId, blocks: imgChunk.blocks, queue_id: 302 });
    });
    await waitFor(() => {
      const transfers = Object.values(getStore().fileTransfers);
      expect(transfers.some((t) => t.fileId === fileId && t.status === "ready")).toBe(true);
    });

    // 3. 占位卡片 UI 渲染（大文件未缓存原件）
    const placeholderBody = encodeAttachmentMessage({
      fileId: generateFileId(),
      name: "archive.zip",
      mime: "application/zip",
      size: 10 * 1024 * 1024,
      sha256: "b".repeat(64),
      totalChunks: 60,
      syncedFromOtherDevice: true,
    });
    render(
      <StoreProvider>
        <MessageBubble
          message={{
            id: 999,
            contactId: bobContact.id,
            groupId: null,
            direction: "out",
            body: placeholderBody,
            msgId: "PLACEHOLDER-1",
            blocks: [],
            signatureOk: true,
            status: "sent",
            senderFpr: myFpr,
            createdAt: Date.now(),
          }}
        />
      </StoreProvider>,
    );
    expect(await screen.findByText("来自其他设备 · 本机未缓存原件")).toBeTruthy();

    // 4. SettingsView: 切换到「设备与多端同步」验证图片同步开关，切换到「高级密码学与传输」验证多端轮换确认弹窗
    fireEvent.click(screen.getByRole("tab", { name: "设备与多端同步" }));
    const toggle = screen.getByLabelText(/多端同步 ≤ 2 MB 图片/) as HTMLInputElement;
    expect(toggle.checked).toBe(true);
    fireEvent.click(toggle);
    await waitFor(() => expect(getStore().settings.syncSmallImages).toBe(false));

    fireEvent.click(screen.getByRole("tab", { name: "高级密码学与传输" }));
    const rotateBtn = screen.getByRole("button", { name: /立即滚动封装钥/ });
    fireEvent.click(rotateBtn);
    expect(await screen.findByText("确认在多设备环境下滚动封装钥？")).toBeTruthy();

    // 5. 锁屏彻底清理设备与同步状态
    act(() => {
      getStore().lock();
    });
    expect(getStore().deviceId).toBe("");
    expect(getStore().relayDeviceCount).toBe(0);
    expect(getStore().relayDeviceSyncEnabled).toBe(false);
    expect(getStore().relayDevices).toEqual([]);
  });

  it("Round-1 审计回归（P1-05, P2-02, P2-03, P2-04）：too_many_devices 致命停止、断连清同步状态、发送报错清 mirror、并发联系人同步去重、跨 op waiter 隔离、重复分片 ACK 与写失败不 ACK", async () => {
    const alice = await makePeerWithBundle("AliceR1", "alice-r1@example.com");
    await pgp.unlockIdentity(alice.id.privateKey, "");
    const socket = new FakeSocket();
    const errs: Array<{ code: string; fatal?: boolean; targetDeviceId?: string }> = [];
    const client = new RelayClient({
      socketFactory: () => socket,
      identity: {
        getPgpPublicKey: () => alice.id.publicKey,
        getBundle: () => alice.bundleJson,
        getFingerprint: () => alice.fpr,
        canSign: () => true,
      },
      getToken: () => null,
      setToken: () => {},
      getDeviceInfo: () => ({ deviceId: "dev_r1_001", deviceName: "R1" }),
      handlers: {
        onError: (code, _msg, fatal, ctx) => errs.push({ code, fatal, targetDeviceId: ctx?.targetDeviceId }),
      },
    });
    client.connect("wss://relay.example.workers.dev");
    socket.emit({ type: "hello", server_name: "Relay", nonce: "n1" });
    await waitFor(() => expect(socket.sent.some((f) => f.type === "auth")).toBe(true));
    socket.emit({
      type: "auth_ok",
      token: "t",
      queued: 0,
      device_sync_enabled: true,
      device_id: "dev_r1_001",
      device_count: 2,
    });

    // [P2-02] 无 req_id 的 device_rename 错误不得误结算在途 device_revoke waiter；ctx.targetDeviceId 正确透传
    const revokeP = client.revokeDevice("dev_r1_002");
    let renameSettled = false;
    const renameP = client.renameDevice("NewName").then((r) => {
      renameSettled = true;
      return r;
    });
    socket.emit({ type: "error", code: "unknown_device", op: "device_rename", message: "missing" });
    const renameRes = await renameP;
    expect(renameSettled).toBe(true);
    expect(renameRes.ok).toBe(false);
    let revokeDone = false;
    void revokeP.then(() => {
      revokeDone = true;
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(revokeDone).toBe(false);
    socket.emit({ type: "device_ok", req_id: socket.sent.find((f) => f.type === "device_revoke")!.req_id, op: "device_revoke", device_id: "dev_r1_002", device_count: 1 });
    expect((await revokeP).ok).toBe(true);

    // target_device_id 透传 & [P1-05b] too_many_devices fatal stop
    socket.emit({ type: "error", code: "unknown_device", op: "sync_send", msg_id: "M1", target_device_id: "dev_ghost", message: "missing" });
    expect(errs[errs.length - 1]).toEqual({ code: "unknown_device", fatal: false, targetDeviceId: "dev_ghost" });
    socket.emit({ type: "error", code: "too_many_devices", op: "auth", message: "limit" });
    expect(errs[errs.length - 1]).toMatchObject({ code: "too_many_devices", fatal: true });
    expect(client.status).toBe("disconnected");
    expect(socket.closed).toBe(true);

    // StoreProvider regressions
    pgp.lockIdentity();
    const bob = await makePeerWithBundle("BobR1", "bob-r1@example.com");
    const { getStore } = await renderStore(<SettingsView />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    const { ws, bundle: myBundle } = await connectAndAuthRelay(getStore, 2);

    // [P2-03] 多端轮换弹窗文案准确提示其他设备不会自动获得新私钥
    fireEvent.click(screen.getByRole("tab", { name: "高级密码学与传输" }));
    fireEvent.click(screen.getByRole("button", { name: /立即滚动封装钥/ }));
    expect(await screen.findByText(/其他设备不会自动获得新的封装私钥/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "取消" }));

    // [P1-05d] 并发 addContactFromKey + incoming pigeon-sync-contact upsert 不重复插入
    const syncContact = await sealSyncBlocks({
      myFpr,
      myBundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sibling_dev_002",
        action: "upsert",
        fingerprint: bob.fpr,
        name: "BobSync",
        publicKey: bob.bundleJson,
        updatedAt: 1000,
      },
    });
    await act(async () => {
      const p1 = getStore().addContactFromKey(bob.bundleJson, "BobLocal");
      ws.emit({ type: "sync_message", from_device_id: "sibling_dev_002", msg_id: syncContact.msgId, blocks: syncContact.blocks, queue_id: 401 });
      await p1;
    });
    await waitFor(() => expect(getStore().contacts.filter((c) => normalizeFpr(c.fingerprint) === bob.fpr)).toHaveLength(1));
    const bobContact = getStore().contacts.find((c) => normalizeFpr(c.fingerprint) === bob.fpr)!;

    // [P1-05c] send 报错清理 pendingSyncOutMirrorsRef，后续晚到 sent_ack 不得镜像失败消息
    ws.drain();
    await act(async () => {
      await getStore().sendMessage(bobContact, "will-fail");
    });
    const failSend = ws.sent.find((f) => f.type === "send")!;
    act(() => {
      ws.emit({ type: "error", code: "queue_full", op: "send", msg_id: failSend.msg_id, message: "full" });
      ws.emit({ type: "sent_ack", msg_id: failSend.msg_id, to: bob.fpr, queued: true });
    });
    await new Promise((r) => setTimeout(r, 40));
    expect(ws.sent.some((f) => f.type === "sync_send")).toBe(false);

    // [P2-04 & Round-21 Important 3] 重复 pre-manifest chunk 在仅存内存、尚未持久化落盘前严禁提前 ACK；
    // attachmentPutChunk 写失败时不 ACK 任一分片；恢复写入并终验落盘后正确 ACK
    const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 9, 8, 7, 6]);
    const fileSha = toHex(sha256(pngBytes));
    const fileId = generateFileId();
    const fileKey = generateFileKey();
    const encC0 = encryptFileChunk({ fileKey, fileId, idx: 0, totalChunks: 1, fileSha256: fileSha, plaintext: pngBytes });
    const c0Frame = await sealSyncBlocks({
      myFpr,
      myBundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sibling_dev_002",
        fileId,
        storageKey: generateFileId(),
        idx: 0,
        totalChunks: 1,
        fileSha256: fileSha,
        nonceB64: encC0.nonceB64,
        ctB64: encC0.ctB64,
      },
    });
    ws.drain();
    const ackSpy = vi.spyOn(RelayClient.prototype, "ack");
    const dispSyncSpy = vi.spyOn(RelayClient.prototype, "dispatchSyncMessage");
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sibling_dev_002", msg_id: c0Frame.msgId, blocks: c0Frame.blocks, queue_id: 501 });
      ws.emit({ type: "sync_message", from_device_id: "sibling_dev_002", msg_id: c0Frame.msgId, blocks: c0Frame.blocks, queue_id: 502 });
    });
    await waitFor(() => expect(dispSyncSpy).toHaveBeenCalledTimes(2));
    await act(async () => {
      await Promise.all(dispSyncSpy.mock.results.map((r) => r.value));
    });
    const ackedBeforeManifest = ackSpy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []));
    expect(ackedBeforeManifest).not.toContain(501);
    expect(ackedBeforeManifest).not.toContain(502);

    const origInvoke = mockDb.invoke;
    const putFailSpy = vi.spyOn(mockDb, "invoke").mockImplementation(async (cmd, args) => {
      if (cmd === "attachment_put_chunk") throw new Error("disk_full");
      return origInvoke(cmd, args);
    });
    const attMeta = await sealSyncBlocks({
      myFpr,
      myBundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-attachment",
        originDeviceId: "sibling_dev_002",
        targetType: "dm",
        peerFpr: bob.fpr,
        msgId: "IMG-WRITE-FAIL",
        attachment: { fileId, name: "fail.png", mime: "image/png", size: pngBytes.byteLength, sha256: fileSha, totalChunks: 1 },
        createdAt: 9999,
        hasInlineImageSync: true,
        fileKeyB64: b64(fileKey),
      },
    });
    ackSpy.mockClear();
    ws.drain();
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sibling_dev_002", msg_id: attMeta.msgId, blocks: attMeta.blocks, queue_id: 503 });
    });
    await waitFor(() => expect(dispSyncSpy).toHaveBeenCalledTimes(3));
    await act(async () => {
      await dispSyncSpy.mock.results[2].value;
    });
    const ackedAfterFail = ackSpy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []));
    expect(ackedAfterFail).toContain(503);
    expect(ackedAfterFail).not.toContain(501);
    expect(ackedAfterFail).not.toContain(502);
    putFailSpy.mockRestore();

    // 磁盘恢复后重投分片：落盘终验并持久化完成证据后方才 ACK
    ackSpy.mockClear();
    ws.drain();
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sibling_dev_002", msg_id: c0Frame.msgId, blocks: c0Frame.blocks, queue_id: 504 });
    });
    await waitFor(() => expect(dispSyncSpy).toHaveBeenCalledTimes(4));
    await act(async () => {
      await dispSyncSpy.mock.results[3].value;
    });
    const ackedAfterRecover = ackSpy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []));
    expect(ackedAfterRecover).toContain(504);
    dispSyncSpy.mockRestore();
    ackSpy.mockRestore();

    // [P1-05a] 非 online 状态立即清空设备计数与列表
    act(() => {
      ws.close();
    });
    await waitFor(() => expect(getStore().relayDeviceCount).toBe(0));
    expect(getStore().relayDeviceSyncEnabled).toBe(false);
    expect(getStore().relayDevices).toEqual([]);
  });
});
