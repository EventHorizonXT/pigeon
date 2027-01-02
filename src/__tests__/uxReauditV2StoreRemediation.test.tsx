// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createMockTauriDb } from "./mockTauriDb";

let mock = createMockTauriDb();
let contactUpdateHook: (() => void) | null = null;
let invokeInterceptor:
  | ((cmd: string, args: Record<string, unknown> | undefined, next: () => Promise<unknown>) => Promise<unknown>)
  | null = null;

vi.mock("@tauri-apps/api/core", () => ({
  invoke: async (cmd: string, args?: Record<string, unknown>) => {
    const run = async () => {
      const res = await mock.invoke(cmd, args);
      if (cmd === "contact_update" && contactUpdateHook) {
        const fn = contactUpdateHook;
        contactUpdateHook = null;
        fn();
      }
      return res;
    };
    if (invokeInterceptor) {
      return await invokeInterceptor(cmd, args, run);
    }
    return await run();
  },
}));

vi.mock("../lib/platform", () => ({
  copyText: vi.fn().mockResolvedValue(undefined),
  openExternalUrl: vi.fn().mockResolvedValue(undefined),
  pasteText: vi.fn().mockResolvedValue(""),
  saveTextFile: vi.fn().mockResolvedValue(null),
  loadAttachmentBlobUrl: vi.fn(async () => null),
  revokeTrackedPreviewUrl: vi.fn(),
  openStreamingExport: vi.fn(async () => null),
  saveBinaryAttachment: vi.fn(async () => null),
  MAX_MEMORY_FALLBACK_EXPORT_BYTES: 32 * 1024 * 1024,
}));

import { StoreProvider, useStore, type InviteResult } from "../lib/store";
import * as pgp from "../lib/pgp";
import { buildSignedBundle, createKeyring, normalizeFpr } from "../lib/bundle";
import { encodeMessageAction, localMessageKey, projectConversation } from "../lib/messageActions";
import { encodeAttachmentMessage } from "../lib/fileTransfer";
import { LOCAL_ENC_PREFIX } from "../lib/localCrypto";
import * as pqSession from "../lib/pqSession";
import { createHistorySyncController, type HistorySyncRelayClient } from "../lib/historySyncController";
import type { HistorySyncPayload } from "../lib/historySync";
import { RelayClient, type WebSocketLike } from "../lib/relay";
import type { Contact, Message } from "../lib/types";
import JoinRoomModal from "../components/JoinRoomModal";
import { InvitationStep } from "../components/InvitationStep";

class FakeRelaySocket implements WebSocketLike {
  static instances: FakeRelaySocket[] = [];
  url: string;
  sent: Array<Record<string, unknown>> = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;

  constructor(url: string) {
    this.url = url;
    FakeRelaySocket.instances.push(this);
  }
  send(data: string) {
    this.sent.push(JSON.parse(data) as Record<string, unknown>);
  }
  close() {
    if (this.closed) return;
    this.closed = true;
    this.onclose?.();
  }
  emit(frame: Record<string, unknown>) {
    this.onmessage?.({ data: JSON.stringify(frame) });
  }
  static last(): FakeRelaySocket {
    return FakeRelaySocket.instances[FakeRelaySocket.instances.length - 1]!;
  }
}

async function authenticateRelaySocket(ws: FakeRelaySocket, serverName = "TestRelay") {
  await act(async () => {
    ws.onopen?.();
    ws.emit({ type: "hello", nonce: "n-1", server_name: serverName });
  });
  await waitFor(() => expect(ws.sent.some((f) => f.type === "auth" || f.type === "resume")).toBe(true));
  const isResume = ws.sent.some((f) => f.type === "resume");
  await act(async () => {
    ws.emit({
      type: isResume ? "resume_ok" : "auth_ok",
      server_name: serverName,
      token: "tok-1",
      queued: 0,
      device_sync_enabled: true,
      device_count: 2,
      directory_enabled: true,
    });
  });
}

async function connectAndAuthRelay(
  getStore: () => ReturnType<typeof useStore>,
  url = "wss://relay.example.test",
): Promise<FakeRelaySocket> {
  const before = FakeRelaySocket.instances.length;
  act(() => {
    getStore().disconnectRelay();
    getStore().connectRelay(url);
  });
  await waitFor(() => expect(FakeRelaySocket.instances.length).toBeGreaterThan(before));
  const ws = FakeRelaySocket.last();
  await authenticateRelaySocket(ws);
  await waitFor(() => expect(getStore().relayStatus).toBe("online"));
  return ws;
}

const PASS = "ReauditV2-Pass#2026";

async function mountStore(
  children?: React.ReactNode,
  providerProps?: Partial<React.ComponentProps<typeof StoreProvider>>,
) {
  let latest!: ReturnType<typeof useStore>;
  function Probe() {
    latest = useStore();
    return null;
  }
  const view = render(
    <StoreProvider allowInsecureRoomUrls {...providerProps}>
      <Probe />
      {children}
    </StoreProvider>,
  );
  await waitFor(() => expect(latest?.ready).toBe(true));
  return { getStore: () => latest, ...view };
}

beforeEach(() => {
  mock = createMockTauriDb();
  contactUpdateHook = null;
  invokeInterceptor = null;
  localStorage.clear();
  sessionStorage.clear();
  FakeRelaySocket.instances = [];
  vi.stubGlobal("WebSocket", FakeRelaySocket);
});

afterEach(async () => {
  cleanup();
  await pgp.lockIdentityAsync().catch(() => {});
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("Reaudit v2 Store Remediation (I-1..I-7, M-7, M-8)", () => {
  it("I-1: failed/offline message replaced into single deliverable version B, peer receives only B, stale A retry throws", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });

    // Connect relay and make message A fail delivery
    act(() => {
      getStore().connectRelay("wss://relay.example.test");
    });
    const ws = FakeRelaySocket.last();
    await authenticateRelaySocket(ws);
    await waitFor(() => expect(getStore().relayStatus).toBe("online"));

    await act(async () => {
      await getStore().sendMessage(bob, "敏感原文A");
    });
    const sendA = ws.sent.find((f) => f.type === "send")!;
    expect(sendA).toBeTruthy();
    const msgIdA = String(sendA.msg_id);
    await act(async () => {
      ws.emit({ type: "error", code: "rate_limited", message: "限流", op: "send", msg_id: msgIdA });
    });
    await waitFor(() => expect(getStore().messages[String(bob.id)]?.[0]?.status).toBe("failed"));
    const staleFailedA = getStore().messages[String(bob.id)][0];

    // Remote edit overlay on failed A must be rejected by store
    await expect(
      getStore().sendMessage(
        bob,
        encodeMessageAction({
          type: "edit",
          targetMsgId: staleFailedA.msgId,
          targetSender: normalizeFpr(getStore().identity!.fingerprint),
          text: "叠层B",
        }),
      ),
    ).rejects.toThrow(/不支持远程编辑|修改并重发/);

    // Replace failed A with single deliverable version B
    ws.sent = [];
    await act(async () => {
      await getStore().replaceUndeliveredMessage(staleFailedA, "最终安全正文B");
    });
    const sendFramesAfterReplace = ws.sent.filter((f) => f.type === "send");
    expect(sendFramesAfterReplace).toHaveLength(1);
    const msgIdB = String(sendFramesAfterReplace[0].msg_id);
    expect(msgIdB).not.toBe(msgIdA);

    // Acknowledge B and verify ONLY B exists in store & DB, and stale copy of A cannot be retried
    await act(async () => {
      ws.emit({ type: "sent_ack", msg_id: msgIdB, to: bob.fingerprint, queued: false });
    });
    await waitFor(() => expect(getStore().messages[String(bob.id)]).toHaveLength(1));
    expect(getStore().messages[String(bob.id)][0].body).toBe("最终安全正文B");
    expect(getStore().messages[String(bob.id)][0].msgId).toBe(msgIdB);
    expect(mock.db.messages.some((m) => m.id === staleFailedA.id)).toBe(false);

    await expect(getStore().retryMessage(staleFailedA)).rejects.toThrow(/不存在|已被替换/);

    // Offline local message replacement: generates single local B and removes A
    act(() => {
      getStore().disconnectRelay();
    });
    await act(async () => {
      await getStore().sendMessage(bob, "离线敏感A");
    });
    const localA = getStore().messages[String(bob.id)].find((m) => m.body === "离线敏感A")!;
    expect(localA.status).toBe("local");
    await act(async () => {
      await getStore().replaceUndeliveredMessage(localA, "离线新版B");
    });
    const afterOfflineReplace = getStore().messages[String(bob.id)];
    expect(afterOfflineReplace.some((m) => m.body === "离线敏感A")).toBe(false);
    expect(afterOfflineReplace.some((m) => m.body === "离线新版B" && m.status === "local")).toBe(true);
  });

  it("I-2: fast-retrying a failed recall within 5 minutes rebuilds mirror record so second device receives sync_send once", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });

    act(() => {
      getStore().connectRelay("wss://relay.example.test");
    });
    const ws = FakeRelaySocket.last();
    await authenticateRelaySocket(ws);
    await waitFor(() => expect(getStore().relayStatus).toBe("online"));

    // Send original message and mark sent
    await act(async () => {
      await getStore().sendMessage(bob, "待撤回内容");
    });
    const origSend = ws.sent.find((f) => f.type === "send")!;
    const origMsgId = String(origSend.msg_id);
    await act(async () => {
      ws.emit({ type: "sent_ack", msg_id: origMsgId, to: bob.fingerprint, queued: false });
    });
    await waitFor(() => expect(getStore().messages[String(bob.id)]?.[0]?.status).toBe("sent"));

    // Send recall action -> first send errors (deletes pending mirror)
    ws.sent = [];
    const recallEnvelope = encodeMessageAction({
      type: "recall",
      targetMsgId: origMsgId,
      targetSender: normalizeFpr(getStore().identity!.fingerprint),
    });
    await act(async () => {
      await getStore().sendMessage(bob, recallEnvelope, undefined, { requiredChannel: "relay" });
    });
    const recallSend = ws.sent.find((f) => f.type === "send")!;
    const recallMsgId = String(recallSend.msg_id);
    await act(async () => {
      ws.emit({ type: "error", code: "rate_limited", message: "临时限流", op: "send", msg_id: recallMsgId });
    });
    await waitFor(() =>
      expect(getStore().messages[String(bob.id)]?.[0]?.actions?.pendingActions?.[0]?.status).toBe("failed"),
    );
    const failedActionId = getStore().messages[String(bob.id)][0].actions!.pendingActions![0].id;

    // Fast retry within 5 min -> relay sends sent_ack -> sync_send mirror MUST be emitted once!
    ws.sent = [];
    await act(async () => {
      await getStore().retryAction(getStore().messages[String(bob.id)][0], failedActionId);
    });
    expect(ws.sent.some((f) => f.type === "send" && f.msg_id === recallMsgId)).toBe(true);
    await act(async () => {
      ws.emit({ type: "sent_ack", msg_id: recallMsgId, to: bob.fingerprint, queued: false });
    });
    await waitFor(() => expect(ws.sent.filter((f) => f.type === "sync_send")).toHaveLength(1));
    await waitFor(() => expect(getStore().messages[String(bob.id)]?.[0]?.actions?.recalled).toBe(true));

    // Duplicate sent_ack must NOT double-mirror
    await act(async () => {
      ws.emit({ type: "sent_ack", msg_id: recallMsgId, to: bob.fingerprint, queued: false });
    });
    expect(ws.sent.filter((f) => f.type === "sync_send")).toHaveLength(1);
  });

  it("I-3: forbids cross-channel edit/recall between disconnected standalone room and online private relay", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });

    // Seed a room-channel sent message bound to a disconnected room endpoint into DB and reload via unlock
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    mock.db.messages.push({
      id: mock.db.nextMsgId++,
      contactId: bob.id,
      groupId: null,
      direction: "out",
      body: "独立房间机密A",
      msgId: "room-msg-1",
      blocks: ["BLK_ROOM"],
      signatureOk: true,
      status: "sent",
      senderFpr: myFpr,
      channel: "room",
      endpointId: "ep_i3_disconnected_room",
      createdAt: Date.now() - 10_000,
    });
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });

    // Connect private relay online while standalone room is offline/absent
    act(() => {
      getStore().connectRelay("wss://relay.example.test");
    });
    const ws = FakeRelaySocket.last();
    await authenticateRelaySocket(ws);
    await waitFor(() => expect(getStore().relayStatus).toBe("online"));
    ws.sent = [];

    const editRoomMsg = encodeMessageAction({
      type: "edit",
      targetMsgId: "room-msg-1",
      targetSender: myFpr,
      text: "试图经中继修改房间消息",
    });
    const recallRoomMsg = encodeMessageAction({
      type: "recall",
      targetMsgId: "room-msg-1",
      targetSender: myFpr,
    });
    await expect(getStore().sendMessage(bob, editRoomMsg)).rejects.toThrow(/独立房间.*禁止改.*私人中继/);
    await expect(getStore().sendMessage(bob, recallRoomMsg)).rejects.toThrow(/独立房间.*禁止改.*私人中继/);
    // Zero relay frames emitted, zero mirror records leaked!
    expect(ws.sent.filter((f) => f.type === "send" || f.type === "sync_send")).toHaveLength(0);
  });

  it("I-4: historySyncController filters unconfirmed outbound local/sending controls while keeping inbound local messages intact", async () => {
    const myFpr = "1".repeat(40);
    const peerId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const peerFpr = normalizeFpr(peerId.fingerprint);
    const origMsg: Message = {
      id: 1,
      contactId: 10,
      groupId: null,
      direction: "out",
      body: "应当保持完整的原文",
      msgId: "orig-1",
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: myFpr,
      channel: "relay",
      createdAt: 1000,
    };
    const unsentLocalRecall: Message = {
      id: 2,
      contactId: 10,
      groupId: null,
      direction: "out",
      body: encodeMessageAction({ type: "recall", targetMsgId: "orig-1", targetSender: myFpr }),
      msgId: "recall-local-1",
      blocks: ["BLK_LOCAL_RECALL"],
      signatureOk: true,
      status: "local",
      senderFpr: myFpr,
      channel: "offline",
      createdAt: 2000,
    };
    const sendingEdit: Message = {
      id: 3,
      contactId: 10,
      groupId: null,
      direction: "out",
      body: encodeMessageAction({ type: "edit", targetMsgId: "orig-1", targetSender: myFpr, text: "未确认编辑" }),
      msgId: "edit-sending-1",
      blocks: ["BLK_SENDING_EDIT"],
      signatureOk: true,
      status: "sending",
      senderFpr: myFpr,
      channel: "relay",
      createdAt: 2500,
    };
    const inboundLocalMsg: Message = {
      id: 4,
      contactId: 10,
      groupId: null,
      direction: "in",
      body: "对方发来的正常入站消息",
      msgId: "in-1",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: peerFpr,
      channel: "relay",
      createdAt: 3000,
    };

    const sentPayloads: HistorySyncPayload[] = [];
    const relayClient: HistorySyncRelayClient = {
      status: "online",
      getConnectionGen: () => 1,
      syncSend: (_msgId, blocks) => {
        sentPayloads.push(JSON.parse(blocks[0]) as HistorySyncPayload);
        return true;
      },
      ack: () => {},
    };

    const exportedContacts: Contact[] = [
      { id: 10, name: "Bob", publicKey: peerId.publicKey, fingerprint: peerFpr, verified: true, createdAt: 100 },
    ];
    const dummyBundle = await buildSignedBundle(
      { pgpPublic: peerId.publicKey, pgpFpr: myFpr, keyring: createKeyring() },
      (payload) => pgp.signDetachedWithPrivateKeyB64(payload, peerId.privateKey, ""),
    );
    let incomingState: unknown = null;
    const senderCtrl = createHistorySyncController({
      session: {
        getIdentity: () => ({ myFpr, myDeviceId: "dev_old_0001", myDeviceName: "旧机", startEpoch: 1, writeToken: 1, wsEpoch: "ws-1" }),
        getRelay: () => ({ client: relayClient, deviceSyncEnabled: true }),
        isCryptoReady: () => true,
        getPadSealedMessages: () => false,
        getMyBundle: async () => dummyBundle,
        sealAndSplit: async ({ payload }) => [JSON.stringify(payload)],
        inspectPgpPublicKey: async (armor) => pgp.inspectPublicKey(armor).catch(() => null),
        encryptMessageBody: async (s) => s,
        decryptMessageRows: async (rows) => rows,
      },
      storage: {
        contactsList: async () => exportedContacts,
        groupsList: async () => [],
        groupUpsert: async (g) => g,
        messagesList: async () => [origMsg, unsentLocalRecall, sendingEdit, inboundLocalMsg],
        messagesListByGroup: async () => [],
        contactAdd: async () => { throw new Error("unused"); },
        contactUpdate: async () => { throw new Error("unused"); },
        messageAddIfAbsent: async () => { throw new Error("unused"); },
        settingsSet: async () => undefined,
        withContactFprLock: async (_f, fn) => fn(),
        withContactClockWriteLock: async (fn) => fn(),
        getContactClockMap: () => new Map(),
        setContactClockMap: () => {},
        getContactClockVersion: () => 0,
        buildEncryptedContactClockEntry: async () => ({ key: "k", value: "v" }),
        isRoomBoundDmFpr: () => false,
        isRoomBoundGroupId: () => false,
        getReadWatermarks: () => ({}),
        commitReadWatermarks: () => {},
      },
      ui: {
        getContacts: () => exportedContacts,
        setContacts: () => {},
        getGroups: () => [],
        setGroups: () => {},
        syncUnverifiedGroupIds: () => {},
        ensureMessageBucket: () => {},
        insertMessageSorted: () => {},
        markHistorySyncedMessageId: () => {},
        setIncomingState: (u) => { incomingState = typeof u === "function" ? u(incomingState as never) : u; },
        setOutgoingState: () => {},
        drainPendingForContact: () => {},
        toast: () => {},
      },
    });

    const sid = "a".repeat(32);
    const snap = await senderCtrl.buildSnapshot(sid, "dev_new_0002", "dev_old_0001", () => true);
    expect(snap).toBeTruthy();
    const exportedMsgs = snap!.batches.flatMap((b) => b.messages ?? []);
    expect(exportedMsgs.map((m) => m.msgId)).toEqual(["orig-1", "in-1"]);

    // Also test receiver-side defense-in-depth if a legacy sender injects an unconfirmed outbound recall!
    const importedRows: Message[] = [];
    let nextId = 100;
    const recvContacts: Contact[] = [
      { id: 20, name: "Bob", publicKey: peerId.publicKey, fingerprint: peerFpr, verified: true, createdAt: 100 },
    ];
    let outgoingState: unknown = null;
    const receiverCtrl = createHistorySyncController({
      session: {
        getIdentity: () => ({ myFpr, myDeviceId: "dev_new_0002", myDeviceName: "新机", startEpoch: 1, writeToken: 1, wsEpoch: "ws-2" }),
        getRelay: () => ({ client: relayClient, deviceSyncEnabled: true }),
        isCryptoReady: () => true,
        getPadSealedMessages: () => false,
        getMyBundle: async () => dummyBundle,
        sealAndSplit: async ({ payload }) => [JSON.stringify(payload)],
        inspectPgpPublicKey: async (armor) => pgp.inspectPublicKey(armor).catch(() => null),
        encryptMessageBody: async (s) => s,
        decryptMessageRows: async (rows) => rows,
      },
      storage: {
        contactsList: async () => recvContacts,
        groupsList: async () => [],
        groupUpsert: async (g) => g,
        messagesList: async () => importedRows,
        messagesListByGroup: async () => [],
        contactAdd: async (c) => ({ ...c, id: 20 }),
        contactUpdate: async (c) => c,
        messageAddIfAbsent: async (m) => {
          const saved = { ...m, id: nextId++ };
          importedRows.push(saved);
          return { inserted: true, message: saved };
        },
        settingsSet: async () => undefined,
        withContactFprLock: async (_f, fn) => fn(),
        withContactClockWriteLock: async (fn) => fn(),
        getContactClockMap: () => new Map(),
        setContactClockMap: () => {},
        getContactClockVersion: () => 0,
        buildEncryptedContactClockEntry: async () => ({ key: "k", value: "v" }),
        isRoomBoundDmFpr: () => false,
        isRoomBoundGroupId: () => false,
        getReadWatermarks: () => ({}),
        commitReadWatermarks: () => {},
      },
      ui: {
        getContacts: () => recvContacts,
        setContacts: () => {},
        getGroups: () => [],
        setGroups: () => {},
        syncUnverifiedGroupIds: () => {},
        ensureMessageBucket: () => {},
        insertMessageSorted: () => {},
        markHistorySyncedMessageId: () => {},
        setIncomingState: () => {},
        setOutgoingState: (u) => { outgoingState = typeof u === "function" ? u(outgoingState as never) : u; },
        drainPendingForContact: () => {},
        toast: () => {},
      },
    });
    const reqPromise = receiverCtrl.requestSync("dev_old_0001", "旧机");
    await waitFor(() => expect(outgoingState).toBeTruthy());
    const reqSid = (outgoingState as { sessionId: string }).sessionId;
    const recvCtx = { boundClient: relayClient, startConnGen: 1, startEpoch: 1, writeToken: 1, isCurrent: () => true };
    await receiverCtrl.handlePayload(
      {
        v: 1,
        kind: "pigeon-history-accept",
        sessionId: reqSid,
        fromDeviceId: "dev_old_0001",
        toDeviceId: "dev_new_0002",
        totalBatches: 1,
        totalContacts: 0,
        totalGroups: 0,
        totalMessages: 3,
      },
      "dev_old_0001",
      undefined,
      recvCtx,
    );
    await receiverCtrl.handlePayload(
      {
        v: 1,
        kind: "pigeon-history-batch",
        sessionId: reqSid,
        fromDeviceId: "dev_old_0001",
        toDeviceId: "dev_new_0002",
        batchIdx: 0,
        totalBatches: 1,
        messages: [
          { targetType: "dm", peerFpr, direction: "out", msgId: "orig-1", body: "应当保持完整的原文", signatureOk: true, status: "sent", senderFpr: myFpr, createdAt: 1000, channel: "relay" },
          { targetType: "dm", peerFpr, direction: "out", msgId: "recall-local-1", body: unsentLocalRecall.body, signatureOk: true, status: "local", senderFpr: myFpr, createdAt: 2000, channel: "offline" },
          { targetType: "dm", peerFpr, direction: "in", msgId: "in-1", body: "对方发来的正常入站消息", signatureOk: true, status: "local", senderFpr: peerFpr, createdAt: 3000, channel: "relay" },
        ],
      },
      "dev_old_0001",
      undefined,
      recvCtx,
    );
    await waitFor(() => expect(importedRows).toHaveLength(2));
    const projectedOnNewDevice = projectConversation(importedRows, myFpr, new Set());
    expect(projectedOnNewDevice.map((m) => m.body)).toEqual(["应当保持完整的原文", "对方发来的正常入站消息"]);
    expect(projectedOnNewDevice[0].actions?.recalled).toBeUndefined();
    receiverCtrl.abortAll(true);
    await reqPromise.catch(() => {});
  });

  it("I-5: split hidden/sort encrypted prefs, fail-closed on hidden corruption without overwrite on pin, and instant recovery on retry", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });

    await act(async () => {
      await getStore().sendMessage(bob, "普通可见消息");
      await getStore().sendMessage(bob, "机密隐藏消息");
    });
    const secretMsg = getStore().messages[String(bob.id)].find((m) => m.body === "机密隐藏消息")!;
    await act(async () => {
      await getStore().hideLocalMessage(secretMsg);
    });
    expect(getStore().messages[String(bob.id)].map((m) => m.body)).toEqual(["普通可见消息"]);

    // Verify stored under separate encrypted key pigeon_hidden_messages_v1
    const goodHiddenCipher = mock.db.settings.get("pigeon_hidden_messages_v1");
    expect(goodHiddenCipher).toBeTruthy();

    // Corrupt hidden prefs ciphertext, lock and unlock
    mock.db.settings.set("pigeon_hidden_messages_v1", "pgloc2:corrupted-ciphertext");
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });

    // Fail-closed: hiddenPrefsCorrupted is true, hidden text MUST NOT reappear!
    expect(getStore().hiddenPrefsCorrupted).toBe(true);
    expect(getStore().sortPrefsCorrupted).toBe(false);
    expect(getStore().messages[String(bob.id)] ?? []).toEqual([]);

    // Pinning a conversation MUST NOT overwrite the corrupted hidden ciphertext
    await act(async () => {
      await getStore().setConversationPreference("pinned", `chat:${bob.id}`, true);
    });
    expect(mock.db.settings.get("pigeon_hidden_messages_v1")).toBe("pgloc2:corrupted-ciphertext");
    expect(getStore().conversationPreferences.pinned.has(`chat:${bob.id}`)).toBe(true);

    // Restore ciphertext and retry load -> hidden filter immediately takes effect!
    mock.db.settings.set("pigeon_hidden_messages_v1", goodHiddenCipher!);
    await act(async () => {
      const res = await getStore().retryLoadConversationPreferences();
      expect(res.hiddenOk).toBe(true);
    });
    expect(getStore().hiddenPrefsCorrupted).toBe(false);
    expect(getStore().messages[String(bob.id)].map((m) => m.body)).toEqual(["普通可见消息"]);
    expect(getStore().conversationPreferences.hidden.has(localMessageKey(secretMsg))).toBe(true);

    // Corrupt ONLY sort prefs -> hidden prefs remain completely unaffected and sort ciphertext is protected
    mock.db.settings.set("pigeon_conversation_prefs_v1", "pgloc2:broken-sort");
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(getStore().sortPrefsCorrupted).toBe(true);
    expect(getStore().hiddenPrefsCorrupted).toBe(false);
    expect(getStore().messages[String(bob.id)].map((m) => m.body)).toEqual(["普通可见消息"]);
    await expect(getStore().setConversationPreference("pinned", `chat:${bob.id}`, false)).rejects.toThrow(/保护原加密数据/);
    expect(mock.db.settings.get("pigeon_conversation_prefs_v1")).toBe("pgloc2:broken-sort");
  });

  it("I-6: self-invite rejected before dropping existing relay, Back cancels in-flight lookup without adding contact, disconnect shows retryable error", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const bobFpr = normalizeFpr(bobId.fingerprint);
    const { getStore } = await mountStore(<JoinRoomModal onClose={vi.fn()} />);
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);

    // Connect healthy existing relay first
    act(() => {
      getStore().connectRelay("wss://healthy.example.test");
    });
    const healthyWs = FakeRelaySocket.last();
    await authenticateRelaySocket(healthyWs, "HealthyRelay");
    await waitFor(() => expect(getStore().relayStatus).toBe("online"));

    // 1) Self-invite via connectRelay MUST NOT disconnect healthyWs
    const selfCallback = vi.fn();
    act(() => {
      getStore().connectRelay("wss://other.example.test", "", {
        inviterFpr: myFpr,
        taskId: "self-t1",
        onInviteResult: selfCallback,
      });
    });
    expect(healthyWs.closed).toBe(false);
    expect(getStore().relayStatus).toBe("online");
    expect(selfCallback).toHaveBeenCalledWith(expect.objectContaining({ error: expect.stringContaining("你自己的邀请链接") }));

    // 2) Start invite lookup in JoinRoomModal, click Back while lookup is in-flight -> late key response must NOT jump back or add contact
    const input = screen.getByPlaceholderText(/pigeon:\/\/relay/);
    fireEvent.change(input, {
      target: { value: `pigeon://relay?url=https%3A%2F%2Fhealthy.example.test&f=${bobFpr}` },
    });
    fireEvent.click(screen.getByRole("button", { name: "连接私人中继" }));
    await waitFor(() => expect(screen.getByText(/正在连接并在本机核验好友公钥与签名/)).toBeTruthy());
    await waitFor(() => expect(healthyWs.sent.some((f) => f.type === "key_lookup")).toBe(true));

    // User clicks Back before key response arrives
    fireEvent.click(screen.getByRole("button", { name: "返回" }));
    await waitFor(() => expect(screen.getByPlaceholderText(/pigeon:\/\/relay/)).toBeTruthy());

    // Late key response arrives -> MUST NOT jump back to InvitationStep and MUST NOT add Bob to contacts!
    await act(async () => {
      healthyWs.emit({ type: "key", fingerprint: bobFpr, public_key: bobId.publicKey });
    });
    await new Promise((r) => setTimeout(r, 40));
    expect(screen.queryByText(/确认好友名称与安全码/)).toBeNull();
    expect(getStore().contacts.some((c) => normalizeFpr(c.fingerprint) === bobFpr)).toBe(false);

    // 3) Start lookup again, disconnect socket mid-lookup -> shows retryable error instead of hanging on loading
    healthyWs.sent = [];
    fireEvent.click(screen.getByRole("button", { name: "连接私人中继" }));
    await waitFor(() => expect(screen.getByText(/正在连接并在本机核验好友公钥与签名/)).toBeTruthy());
    await act(async () => {
      healthyWs.close();
    });
    await waitFor(() => expect(screen.getByRole("button", { name: "重试核验" })).toBeTruthy());
    expect(screen.queryByText(/正在连接并在本机核验好友公钥与签名/)).toBeNull();
  });

  it("I-7: setContactVerified converges memory, clock and UI cleanly when network drops right after DB commit", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const bobFpr = normalizeFpr(bobId.fingerprint);
    const onClose = vi.fn();
    let setStepResult!: React.Dispatch<React.SetStateAction<Parameters<typeof InvitationStep>[0]["result"]>>;

    function Host() {
      const s = useStore();
      const [res, setRes] = React.useState<Parameters<typeof InvitationStep>[0]["result"]>(null);
      setStepResult = setRes;
      if (!s.unlocked || !res) return null;
      return <InvitationStep result={res} onBack={vi.fn()} onClose={onClose} suspended={false} />;
    }

    const { getStore } = await mountStore(<Host />);
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });

    act(() => {
      getStore().connectRelay("wss://relay.example.test");
    });
    const ws = FakeRelaySocket.last();
    await authenticateRelaySocket(ws);
    await waitFor(() => expect(getStore().relayStatus).toBe("online"));

    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });
    act(() => {
      setStepResult({
        taskId: "t-i7",
        contact: bob,
        generation: getStore().relayConnGen,
        socketGen: getStore().relaySocketGen,
        verifiedPqBundle: false,
      });
    });

    // Confirm classic-only verification copy (I-6)
    await waitFor(() => expect(screen.getByText(/本次仅核验了经典公钥指纹/)).toBeTruthy());
    fireEvent.change(screen.getByLabelText("好友名称"), { target: { value: "鲍勃已核验" } });
    fireEvent.click(screen.getByLabelText(/已与好友核对安全码/));

    // Inject disconnect immediately after DB contact_update commits!
    contactUpdateHook = () => {
      ws.close();
    };
    fireEvent.click(screen.getByRole("button", { name: "开始聊天" }));

    await waitFor(() => expect(screen.getByText(/已保存联系人并标记为已验证；当前连接已断开/)).toBeTruthy());
    expect(screen.queryByText(/未能保存联系人/)).toBeNull();
    // Verify DB & in-memory contact & verified flag converged identically
    const dbBob = mock.db.contacts.find((c) => c.id === bob.id)!;
    const memBob = getStore().contacts.find((c) => c.id === bob.id)!;
    expect(dbBob.verified).toBe(true);
    expect(dbBob.name).toBe("鲍勃已核验");
    expect(memBob.verified).toBe(true);
    expect(memBob.name).toBe("鲍勃已核验");
    expect(getStore().view).toBeNull();
  });

  it("M-7 & M-8: caches untouched conversation projections by reference and skips read receipts for recalled/hidden messages", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const carolId = await pgp.generateIdentity({ name: "Carol", email: "carol@example.test", passphrase: "" });
    const bobFpr = normalizeFpr(bobId.fingerprint);
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    let carol!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
      carol = await getStore().addContactFromKey(carolId.publicKey, "Carol");
    });

    // Seed messages in both conversations & a recalled inbound message + hidden inbound message in Bob's chat
    const recalledMsgId = "in-recalled-1";
    const hiddenMsgId = "in-hidden-1";
    const normalMsgId = "in-normal-1";
    mock.db.messages.push(
      {
        id: mock.db.nextMsgId++,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: "将被撤回的入站消息",
        msgId: recalledMsgId,
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "relay",
        createdAt: Date.now() - 5000,
      },
      {
        id: mock.db.nextMsgId++,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: encodeMessageAction({ type: "recall", targetMsgId: recalledMsgId, targetSender: bobFpr }),
        msgId: "in-recall-ctrl-1",
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "relay",
        createdAt: Date.now() - 4000,
      },
      {
        id: mock.db.nextMsgId++,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: "本机隐藏的入站消息",
        msgId: hiddenMsgId,
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "relay",
        createdAt: Date.now() - 3000,
      },
      {
        id: mock.db.nextMsgId++,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: "正常可见入站消息",
        msgId: normalMsgId,
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "relay",
        createdAt: Date.now() - 2000,
      },
      {
        id: mock.db.nextMsgId++,
        contactId: carol.id,
        groupId: null,
        direction: "out",
        body: "Carol会话消息",
        msgId: "carol-1",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: normalizeFpr(getStore().identity!.fingerprint),
        channel: "relay",
        createdAt: Date.now() - 1000,
      },
    );
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });

    // M-7: hide one message in Bob's chat and verify Carol's projected array reference is preserved (===)
    const carolRefBefore = getStore().messages[String(carol.id)];
    const hiddenRow = getStore().messages[String(bob.id)].find((m) => m.msgId === hiddenMsgId)!;
    await act(async () => {
      await getStore().hideLocalMessage(hiddenRow);
    });
    expect(getStore().messages[String(carol.id)]).toBe(carolRefBefore);

    // Send a new message to Bob -> Carol's projected array reference STILL preserved (===)
    await act(async () => {
      await getStore().sendMessage(bob, "新消息给Bob");
    });
    expect(getStore().messages[String(carol.id)]).toBe(carolRefBefore);

    // M-8: Connect relay and open Bob's chat -> read receipt batch MUST contain ONLY normalMsgId (NOT recalled or hidden!)
    act(() => {
      getStore().connectRelay("wss://relay.example.test");
    });
    const ws = FakeRelaySocket.last();
    await authenticateRelaySocket(ws);
    await waitFor(() => expect(getStore().relayStatus).toBe("online"));
    ws.sent = [];

    // Ensure document.visibilityState is visible and open chat view
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
    act(() => {
      getStore().setView({ type: "chat", contactId: bob.id });
    });

    await waitFor(() => expect(ws.sent.some((f) => f.type === "send")).toBe(true), { timeout: 2500 });
    const alicePub = getStore().identity!.publicKey;
    const receiptSend = ws.sent.find((f) => f.type === "send")!;
    const blocks = receiptSend.blocks as string[];
    // Decrypt receipt with Bob's private key to confirm exact msgIds inside the receipt payload!
    const { parseBlocks, assemble } = await import("../lib/envelope");
    const parsed = parseBlocks(blocks.join("\n\n"));
    const asm = assemble(parsed.blocks);
    expect(asm.complete && asm.binary).toBeTruthy();
    await pgp.unlockIdentity(bobId.privateKey, "");
    const decrypted = await pgp.decryptFrom(asm.binary!, alicePub);
    const decoded = pgp.decodePgpContext(decrypted.text);
    const textPayload = decoded.text;
    expect(textPayload).toContain(normalMsgId);
    expect(textPayload).not.toContain(recalledMsgId);
    expect(textPayload).not.toContain(hiddenMsgId);
  });
});

describe("Round-4 Fault-Injection & Interleaving Regressions (R3-1..R3-8 & Minor M-7)", () => {
  it("R3-1: atomic message_replace fault injection guarantees at most 1 deliverable version across tx rejection, send()===false, post-commit lock, and slow-path retry", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });

    act(() => getStore().connectRelay("wss://relay.example.test"));
    const ws = FakeRelaySocket.last();
    await authenticateRelaySocket(ws);
    await waitFor(() => expect(getStore().relayStatus).toBe("online"));

    // Send A and fail it
    await act(async () => {
      await getStore().sendMessage(bob, "敏感初版A");
    });
    const sendA = ws.sent.find((f) => f.type === "send")!;
    const msgIdA = String(sendA.msg_id);
    await act(async () => {
      ws.emit({ type: "error", code: "rate_limited", message: "限流", op: "send", msg_id: msgIdA });
    });
    await waitFor(() => expect(getStore().messages[String(bob.id)]?.[0]?.status).toBe("failed"));
    const failedA = getStore().messages[String(bob.id)][0];

    // Fault 1: Transaction rejection (original row transitioned to sent right before message_replace runs)
    ws.sent = [];
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_replace") {
        // Simulate concurrent ACK promoting A to sent in DB before tx executes
        const row = mock.db.messages.find((m) => m.id === failedA.id);
        if (row) row.status = "sent";
      }
      return next();
    };
    const rejRes = await getStore().replaceUndeliveredMessage(failedA, "冲突替换B1");
    invokeInterceptor = null;
    expect(rejRes.outcome).toBe("rejected");
    expect(ws.sent.filter((f) => f.type === "send")).toHaveLength(0);
    // R4-4: 条件拒绝（replaced: false）必须主动重读并刷新陈旧内存行，使 UI/内存立即收敛为 DB 实态 "sent"
    await waitFor(() => expect(getStore().messages[String(bob.id)][0].status).toBe("sent"));

    // Restore A to failed in DB and refresh into memory via lock/unlock (or send fresh failed row) for Fault 2
    mock.db.messages.find((m) => m.id === failedA.id)!.status = "failed";
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const wsAfterReconcile = await connectAndAuthRelay(getStore);
    const failedA2 = getStore().messages[String(bob.id)][0];
    expect(failedA2.status).toBe("failed");

    // Fault 2: message_replace commits B atomically, then network send() fails (ws.send throws / relay closed)
    wsAfterReconcile.sent = [];
    invokeInterceptor = async (cmd, args, next) => {
      const res = await next();
      if (cmd === "message_replace") {
        // Simulate ws dropping right after DB commit before send()
        wsAfterReconcile.closed = true;
        wsAfterReconcile.onclose?.();
      }
      return res;
    };
    let resFail!: Awaited<ReturnType<ReturnType<typeof useStore>["replaceUndeliveredMessage"]>>;
    await act(async () => {
      resFail = await getStore().replaceUndeliveredMessage(failedA2, "替换后发包失败B2");
    });
    invokeInterceptor = null;
    expect(resFail.outcome).toBe("replaced_failed");
    // DB & list must have AT MOST 1 deliverable version: ONLY B2 (status=failed), NO A!
    const afterFailDb = mock.db.messages.filter((m) => m.contactId === bob.id);
    expect(afterFailDb).toHaveLength(1);
    expect(afterFailDb[0].id).toBe(resFail.outcome === "replaced_failed" ? resFail.newId : -1);
    expect(afterFailDb[0].status).toBe("failed");
    expect(getStore().messages[String(bob.id)]).toHaveLength(1);
    expect(getStore().messages[String(bob.id)][0].body).toBe("替换后发包失败B2");

    // Reconnect relay for Fault 3: lock immediately after message_replace commits -> DB holds ONLY B3 (never A+B, never 0)
    await connectAndAuthRelay(getStore);
    const failedB2 = getStore().messages[String(bob.id)][0];

    let releaseCommit!: () => void;
    let commitDoneResolve!: () => void;
    const commitDone = new Promise<void>((r) => { commitDoneResolve = r; });
    invokeInterceptor = async (cmd, args, next) => {
      const res = await next();
      if (cmd === "message_replace") {
        commitDoneResolve();
        await new Promise<void>((r) => { releaseCommit = r; });
      }
      return res;
    };
    const lockRacePromise = getStore().replaceUndeliveredMessage(failedB2, "提交后锁屏B3");
    await commitDone;
    act(() => getStore().lock());
    releaseCommit();
    const lockRaceOut = await lockRacePromise;
    invokeInterceptor = null;
    // R4-4: 已发起 DB 提交后发生锁屏，绝不伪装为 rejected（未替换），必须明确返回 committed_interrupted！
    expect(lockRaceOut.outcome).toBe("committed_interrupted");
    // DB must hold ONLY B3 (old B2 atomically removed in same tx!)
    const dbAfterLock = mock.db.messages.filter((m) => m.contactId === bob.id);
    expect(dbAfterLock).toHaveLength(1);
    expect(dbAfterLock[0].id).not.toBe(failedB2.id);

    // Unlock: B3 recovers cleanly as failed (no A/B2 resurrection), and slow-path retry uses atomic message_replace!
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(getStore().messages[String(bob.id)]).toHaveLength(1);
    expect(getStore().messages[String(bob.id)][0].body).toBe("提交后锁屏B3");
    expect(getStore().messages[String(bob.id)][0].status).toBe("failed");

    await connectAndAuthRelay(getStore);
    let replaceCalledForSlowRetry = 0;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_replace") replaceCalledForSlowRetry += 1;
      return next();
    };
    const failedB3 = getStore().messages[String(bob.id)][0];
    await act(async () => {
      await getStore().retryMessage(failedB3);
    });
    invokeInterceptor = null;
    expect(replaceCalledForSlowRetry).toBe(1);
    expect(mock.db.messages.filter((m) => m.contactId === bob.id)).toHaveLength(1);
  });

  it("R3-2: cross-session row lock isolation, unconfirmed outbound controls do not supersede original, stale retryAction rejected, group edit eligibility enforced", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    const bobFpr = normalizeFpr(bobId.fingerprint);

    // Seed a failed DM row with id=501 + an unconfirmed outbound local recall (must NOT falsely mark 501 superseded!)
    mock.db.messages.push(
      {
        id: 501,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: "可重试原文",
        msgId: "m-501",
        blocks: ["BLK_501"],
        signatureOk: true,
        status: "failed",
        senderFpr: myFpr,
        channel: "relay",
        createdAt: 1000,
      },
      {
        id: 502,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: encodeMessageAction({ type: "recall", targetMsgId: "m-501", targetSender: myFpr }),
        msgId: "m-502",
        blocks: ["BLK_502"],
        signatureOk: true,
        status: "local",
        senderFpr: myFpr,
        channel: "offline",
        createdAt: 1001,
      },
    );
    mock.db.nextMsgId = 600;
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });

    await connectAndAuthRelay(getStore);

    // Pause session 1 retryMessage on id=501 inside pgp.encryptFor -> lock -> unlock -> session 2 holds id=501 -> release session 1 finally!
    let releaseOldEnc!: () => void;
    let oldEnteredResolve!: () => void;
    const oldEntered = new Promise<void>((r) => { oldEnteredResolve = r; });
    let releaseNewEnc!: () => void;
    let newEnteredResolve!: () => void;
    const newEntered = new Promise<void>((r) => { newEnteredResolve = r; });
    let encCallCount = 0;
    const origEnc = pgp.encryptFor;
    const encSpy = vi.spyOn(pgp, "encryptFor").mockImplementation(async (...args) => {
      encCallCount += 1;
      if (encCallCount === 1) {
        oldEnteredResolve();
        await new Promise<void>((r) => { releaseOldEnc = r; });
      } else if (encCallCount === 2) {
        newEnteredResolve();
        await new Promise<void>((r) => { releaseNewEnc = r; });
      }
      return origEnc(...args);
    });

    const target501 = getStore().messages[String(bob.id)].find((m) => m.id === 501)!;
    // Unconfirmed outbound local recall MUST NOT block retrying 501!
    const oldRetryP = getStore().retryMessage(target501).catch(() => {});
    await oldEntered;

    // Lock and unlock into a fresh session (replaces rowOpLocksRef with new Map)
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    await connectAndAuthRelay(getStore);

    const target501NewSession = getStore().messages[String(bob.id)].find((m) => m.id === 501)!;
    const newRetryP = getStore().retryMessage(target501NewSession);
    await newEntered;

    // Release OLD session retry so it runs its finally block while NEW session still holds lock on id=501!
    releaseOldEnc();
    await oldRetryP;

    // Concurrent 3rd retry in NEW session on id=501 MUST STILL BE REJECTED!
    await expect(getStore().retryMessage(target501NewSession)).rejects.toThrow(/正在重试中/);

    releaseNewEnc();
    await act(async () => {
      await newRetryP;
    });
    encSpy.mockRestore();

    // Stale retryAction rejected when original already recalled or superseded by newer confirmed edit
    mock.db.messages.push(
      {
        id: 610,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: "已发原文610",
        msgId: "m-610",
        blocks: ["B610"],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        channel: "relay",
        createdAt: 2000,
      },
      {
        id: 611,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: encodeMessageAction({ type: "edit", targetMsgId: "m-610", targetSender: myFpr, text: "旧失败编辑" }),
        msgId: "m-611",
        blocks: ["B611"],
        signatureOk: true,
        status: "failed",
        senderFpr: myFpr,
        channel: "relay",
        createdAt: 2001,
      },
      {
        id: 612,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: encodeMessageAction({ type: "edit", targetMsgId: "m-610", targetSender: myFpr, text: "更新的已确认编辑" }),
        msgId: "m-612",
        blocks: ["B612"],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        channel: "relay",
        createdAt: 2002,
      },
    );
    // Group remote edit eligibility symmetry: failed group original rejects remote edit
    const grp = {
      id: "grp-r3-2",
      name: "对称校验群",
      creator: myFpr,
      members: [myFpr, bobFpr],
      membershipUnverified: false,
      createdAt: 1000,
    };
    mock.db.groups.push(grp);
    mock.db.messages.push({
      id: 620,
      contactId: null,
      groupId: grp.id,
      direction: "out",
      body: "失败群消息",
      msgId: "gm-620",
      blocks: ["BG620"],
      signatureOk: true,
      status: "failed",
      senderFpr: myFpr,
      channel: "relay",
      createdAt: 3000,
    });
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    await connectAndAuthRelay(getStore);

    const orig610 = getStore().messages[String(bob.id)].find((m) => m.id === 610)!;
    await expect(getStore().retryAction(orig610, 611)).rejects.toThrow(/已有更新的已确认编辑|已失效/);

    await expect(
      getStore().sendGroupMessage(
        grp,
        encodeMessageAction({ type: "edit", targetMsgId: "gm-620", targetSender: myFpr, text: "非法群编辑" }),
      ),
    ).rejects.toThrow(/不支持远程编辑|修改并重发/);
  });

  it("R3-3: blocks undecrypted text/control/empty-block-attachment rows across all store write paths and preserves reply quote on failed reply replace", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    const bobFpr = normalizeFpr(bobId.fingerprint);

    // Seed undecrypted rows (corrupted LOCAL_ENC_PREFIX ciphertext so decryptLocalString fails -> tracked in undecryptedMessageIdsRef):
    // 1) undecrypted plain text, 2) undecrypted empty-block attachment (blocks: [])
    // Plus 3) a valid delivered original + failed reply to it
    mock.db.messages.push(
      {
        id: 701,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: `${LOCAL_ENC_PREFIX}corrupted-text-cipher`,
        msgId: "m-undec-text",
        blocks: ["BLK_UT"],
        signatureOk: true,
        status: "failed",
        senderFpr: myFpr,
        channel: "relay",
        createdAt: 1000,
      },
      {
        id: 702,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: `${LOCAL_ENC_PREFIX}corrupted-empty-block-att-cipher`,
        msgId: "m-undec-att",
        blocks: [],
        signatureOk: true,
        status: "failed",
        senderFpr: myFpr,
        channel: "relay",
        createdAt: 1001,
      },
      {
        id: 703,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: "Bob原文703",
        msgId: "m-bob-703",
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "relay",
        createdAt: 1002,
      },
      {
        id: 704,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: encodeMessageAction({ type: "reply", targetMsgId: "m-bob-703", targetSender: bobFpr, text: "失败的回复A" }),
        msgId: "m-fail-reply-704",
        blocks: ["BLK_R704"],
        signatureOk: true,
        status: "failed",
        senderFpr: myFpr,
        channel: "relay",
        createdAt: 1003,
      },
    );
    mock.db.nextMsgId = 750;
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    act(() => getStore().connectRelay("wss://relay.example.test"));
    const ws = FakeRelaySocket.last();
    await authenticateRelaySocket(ws);
    await waitFor(() => expect(getStore().relayStatus).toBe("online"));
    ws.sent = [];

    const undecText = getStore().messages[String(bob.id)].find((m) => m.id === 701)!;
    const undecAtt = getStore().messages[String(bob.id)].find((m) => m.id === 702)!;
    expect(undecText.actions?.undecrypted).toBe(true);
    expect(undecAtt.actions?.undecrypted).toBe(true);

    // Replace, retry, retryAction, remote edit/recall all REJECT on undecrypted rows without deleting or sending packets
    const repUndec1 = await getStore().replaceUndeliveredMessage(undecText, "企图替换未解密行");
    const repUndec2 = await getStore().replaceUndeliveredMessage(undecAtt, "企图替换未解密空块附件");
    expect(repUndec1.outcome).toBe("rejected");
    expect(repUndec2.outcome).toBe("rejected");
    await expect(getStore().retryMessage(undecText)).rejects.toThrow(/未成功解密/);
    await expect(getStore().retryMessage(undecAtt)).rejects.toThrow(/未成功解密/);
    await expect(getStore().retryAction(undecText, 701)).rejects.toThrow(/未成功解密/);
    await expect(
      getStore().sendMessage(
        bob,
        encodeMessageAction({ type: "recall", targetMsgId: "m-undec-text", targetSender: myFpr }),
      ),
    ).rejects.toThrow(/未成功解密/);
    expect(ws.sent.filter((f) => f.type === "send")).toHaveLength(0);
    expect(mock.db.messages.some((m) => m.id === 701)).toBe(true);
    expect(mock.db.messages.some((m) => m.id === 702)).toBe(true);

    // Failed reply replacement preserves reply quote metadata!
    const failedReply = getStore().messages[String(bob.id)].find((m) => m.id === 704)!;
    expect(failedReply.body).toBe("失败的回复A");
    expect(failedReply.actions?.reply).toEqual({ id: 703, preview: "Bob原文703" });

    let repReplyRes!: Awaited<ReturnType<ReturnType<typeof useStore>["replaceUndeliveredMessage"]>>;
    await act(async () => {
      repReplyRes = await getStore().replaceUndeliveredMessage(failedReply, "修正后的回复B");
    });
    expect(repReplyRes.outcome).toBe("replaced_sent");
    expect(mock.db.messages.some((m) => m.id === 704)).toBe(false);
    const replacedReplyVisible = getStore().messages[String(bob.id)].find(
      (m) => m.id === (repReplyRes.outcome === "replaced_sent" ? repReplyRes.newId : -1),
    )!;
    expect(replacedReplyVisible.body).toBe("修正后的回复B");
    expect(replacedReplyVisible.actions?.reply).toEqual({ id: 703, preview: "Bob原文703" });

    // Section 5 gap (R3-3): decrypt actual transmitted network frame of replaced failed reply to verify real reply envelope!
    const replySendFrame = ws.sent.find((f) => f.type === "send")!;
    expect(replySendFrame).toBeTruthy();
    const { parseBlocks, assemble } = await import("../lib/envelope");
    const parsedReplyBlocks = parseBlocks((replySendFrame.blocks as string[]).join("\n\n"));
    const asmReply = assemble(parsedReplyBlocks.blocks);
    expect(asmReply.complete && asmReply.binary).toBeTruthy();
    const alicePub = getStore().identity!.publicKey;
    await pgp.unlockIdentity(bobId.privateKey, "");
    const decReply = await pgp.decryptFrom(asmReply.binary!, alicePub);
    const decodedReplyWire = pgp.decodePgpContext(decReply.text).text;
    expect(decodedReplyWire).toBe(
      encodeMessageAction({ type: "reply", targetMsgId: "m-bob-703", targetSender: bobFpr, text: "修正后的回复B" }),
    );
    await pgp.unlockIdentity(getStore().identity!.privateKey, PASS);

    // Section 5 gap (R3-3): readable original + undecrypted control row MUST be rejected cleanly by retryAction!
    mock.db.messages.push({
      id: 705,
      contactId: bob.id,
      groupId: null,
      direction: "out",
      body: `${LOCAL_ENC_PREFIX}corrupted-control-cipher`,
      msgId: "m-undec-ctrl-705",
      blocks: ["BLK_UC705"],
      signatureOk: true,
      status: "failed",
      senderFpr: myFpr,
      channel: "relay",
      createdAt: 1004,
    });
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const readable703 = getStore().messages[String(bob.id)].find((m) => m.id === 703)!;
    expect(readable703.actions?.undecrypted).toBeUndefined();
    await expect(getStore().retryAction(readable703, 705)).rejects.toThrow(/不存在|失效|未成功解密/);
    expect(mock.db.messages.some((m) => m.id === 705)).toBe(true);
    // Ensure we didn't confuse attachment prefix helper
    expect(encodeAttachmentMessage({ fileId: "f1", name: "a.txt", mime: "text/plain", size: 1, sha256: "a".repeat(64), totalChunks: 1 })).toContain("a.txt");
  });

  it("R3-4: bidirectional cross-channel isolation, caller parameter conflict rejection, multi-endpoint persisted endpointId across unlock, legacy ambiguity fail-closed, and history import room control rejection", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const bobFpr = normalizeFpr(bobId.fingerprint);

    const roomSocketsByHost = new Map<string, FakeRelaySocket[]>();
    const roomSocketFactory = (wsUrl: string) => {
      const s = new FakeRelaySocket(wsUrl);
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
    const roomFetch: typeof fetch = async (input) => {
      const u = new URL(typeof input === "string" ? input : input.toString());
      if (u.pathname === "/health") {
        return new Response(
          JSON.stringify({ ok: true, kind: "pigeon-room", mode: "dm", room_name: u.host, requires_secret: false, transport: ["ws"] }),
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
            members: [{ fpr: bobFpr, name: "Bob", pubkey: bobId.publicKey, role: "owner" }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "Content-Type": "application/json" } });
    };

    const { getStore } = await mountStore(undefined, { roomFetch, roomSocketFactory });
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);

    const bringRoomOnline = async (host: string) => {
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
              { fingerprint: myFpr, public_key: getStore().identity!.publicKey, role: "member", online: true },
              { fingerprint: bobFpr, public_key: bobId.publicKey, role: "owner", online: true },
            ],
          },
          online: [myFpr, bobFpr],
        });
      });
      return ws;
    };

    // Join TWO standalone DM room endpoints for Bob: ep1 (room1.example.test) and ep2 (room2.example.test)
    await act(async () => {
      await getStore().joinRoomEndpoint({ url: "https://room1.example.test", secret: "", alias: "Room1", expectedPeerFpr: bobFpr });
      await getStore().joinRoomEndpoint({ url: "https://room2.example.test", secret: "", alias: "Room2", expectedPeerFpr: bobFpr });
    });
    await bringRoomOnline("room1.example.test");
    const wsRoom2 = await bringRoomOnline("room2.example.test");
    const ep1 = getStore().roomEndpoints.find((e) => e.url.includes("room1.example.test"))!;
    const ep2 = getStore().roomEndpoints.find((e) => e.url.includes("room2.example.test"))!;
    await waitFor(() => expect(getStore().roomRuntimes[ep1.id]?.status).toBe("online"));
    await waitFor(() => expect(getStore().roomRuntimes[ep2.id]?.status).toBe("online"));

    // Send a message explicitly over ep2 -> verify endpointId === ep2.id persisted in DB!
    wsRoom2.sent = [];
    await act(async () => {
      await getStore().sendMessage(bob, "Room2专属消息", ep2.id);
    });
    const sentEp2Frame = wsRoom2.sent.find((f) => f.type === "send")!;
    const ep2MsgId = String(sentEp2Frame.msg_id);
    await act(async () => {
      wsRoom2.emit({ type: "sent_ack", msg_id: ep2MsgId, delivered: 1, queued: 0 });
    });
    await waitFor(() => expect(mock.db.messages.find((m) => m.msgId === ep2MsgId)?.status).toBe("sent"));
    const ep2DbRow = mock.db.messages.find((m) => m.msgId === ep2MsgId)!;
    expect(ep2DbRow.channel).toBe("room");
    expect(ep2DbRow.endpointId).toBe(ep2.id);

    // Seed: (1) a legacy room message with endpointId: null (ambiguous under 2 endpoints),
    // (2) a failed relay message (must refuse replace/retry via online room!),
    // (3) a failed room message on ep2 (must refuse replace/retry via online relay when ep2 offline!)
    mock.db.messages.push(
      {
        id: 801,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: "遗留无端点ID房间消息",
        msgId: "legacy-room-no-ep",
        blocks: ["BL"],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        channel: "room",
        endpointId: null,
        createdAt: 1000,
      },
      {
        id: 802,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: "中继失败消息",
        msgId: "relay-fail-802",
        blocks: ["BRF"],
        signatureOk: true,
        status: "failed",
        senderFpr: myFpr,
        channel: "relay",
        endpointId: null,
        createdAt: 1001,
      },
    );
    mock.db.nextMsgId = 850;

    // Lock & Unlock to wipe outgoingTargetMapRef! Multi-endpoint routing must restore purely from persisted endpointId!
    roomSocketsByHost.clear();
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const wsRoom1After = await bringRoomOnline("room1.example.test");
    const wsRoom2After = await bringRoomOnline("room2.example.test");
    await waitFor(() => expect(getStore().roomRuntimes[ep1.id]?.status).toBe("online"));
    await waitFor(() => expect(getStore().roomRuntimes[ep2.id]?.status).toBe("online"));

    // 1) Caller parameter conflict: trying to send edit on ep2 message with requiredChannel: "relay" MUST reject!
    await expect(
      getStore().sendMessage(
        bob,
        encodeMessageAction({ type: "edit", targetMsgId: ep2MsgId, targetSender: myFpr, text: "冲突参数编辑" }),
        ep1.id,
        { requiredChannel: "relay" },
      ),
    ).rejects.toThrow(/通道参数冲突|独立房间/);

    // 2) Post-unlock edit on ep2 message routes STRICTLY to ep2 (NOT ep1 even if ep1 passed as preferredEndpointId!)
    wsRoom1After.sent = [];
    wsRoom2After.sent = [];
    await act(async () => {
      await getStore().sendMessage(
        bob,
        encodeMessageAction({ type: "edit", targetMsgId: ep2MsgId, targetSender: myFpr, text: "重启后仍精准发回ep2" }),
        ep1.id,
      );
    });
    expect(wsRoom2After.sent.filter((f) => f.type === "send")).toHaveLength(1);
    expect(wsRoom1After.sent.filter((f) => f.type === "send")).toHaveLength(0);

    // 3) Legacy room row with endpointId: null under 2 endpoints -> fail-closed REFUSED!
    await expect(
      getStore().sendMessage(
        bob,
        encodeMessageAction({ type: "recall", targetMsgId: "legacy-room-no-ep", targetSender: myFpr }),
      ),
    ).rejects.toThrow(/多个独立房间端点|拒绝猜测/);

    // 4) Failed relay message refuses BOTH replace & slow-retry when relay is offline and room is online!
    const failedRelay802 = getStore().messages[String(bob.id)].find((m) => m.id === 802)!;
    const repRelayViaRoom = await getStore().replaceUndeliveredMessage(failedRelay802, "企图借房间重发中继消息", ep1.id);
    expect(repRelayViaRoom.outcome).toBe("rejected");
    expect(repRelayViaRoom.outcome === "rejected" && repRelayViaRoom.reason).toMatch(/私人中继未连接|禁止改经独立房间/);
    await expect(getStore().retryMessage(failedRelay802)).rejects.toThrow(/私人中继未连接|禁止改经独立房间/);

    // 5) Disconnect ep2, connect relay -> failed room message on ep2 refuses BOTH replace & retry over online relay!
    mock.db.messages.push({
      id: 803,
      contactId: bob.id,
      groupId: null,
      direction: "out",
      body: "房间2失败消息",
      msgId: "ep2-fail-803",
      blocks: ["BEP2"],
      signatureOk: true,
      status: "failed",
      senderFpr: myFpr,
      channel: "room",
      endpointId: ep2.id,
      createdAt: 1002,
    });
    // Reload so 803 is live, leave ep2 offline while ep1 and relay are online
    roomSocketsByHost.clear();
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    await bringRoomOnline("room1.example.test");
    await waitFor(() => expect(getStore().roomRuntimes[ep1.id]?.status).toBe("online"));
    act(() => {
      getStore().connectRelay("wss://relay.example.test");
    });
    const wsRelay = FakeRelaySocket.last();
    await authenticateRelaySocket(wsRelay);
    await waitFor(() => expect(getStore().relayStatus).toBe("online"));
    expect(getStore().roomRuntimes[ep2.id]?.status).not.toBe("online");
    wsRelay.sent = [];

    const failedRoom803 = getStore().messages[String(bob.id)].find((m) => m.id === 803)!;
    const repRoomViaRelay = await getStore().replaceUndeliveredMessage(failedRoom803, "企图借中继替换房间2消息");
    expect(repRoomViaRelay.outcome).toBe("rejected");
    expect(repRoomViaRelay.outcome === "rejected" && repRoomViaRelay.reason).toMatch(/独立房间.*未连接|禁止改经私人中继/);
    await expect(getStore().retryMessage(failedRoom803)).rejects.toThrow(/独立房间.*未连接|禁止改经私人中继/);
    expect(wsRelay.sent.filter((f) => f.type === "send")).toHaveLength(0);

    // 6) historySyncController import rejects explicit channel:"relay" control targeting known local room original BEFORE DB write!
    const localDbRows: Message[] = [
      {
        id: 1,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: "本地房间原文",
        msgId: "known-room-orig-1",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        channel: "room",
        endpointId: ep2.id,
        createdAt: 5000,
      },
    ];
    const writtenImportRows: Array<Omit<Message, "id">> = [];
    const dummyBundle = await buildSignedBundle(
      { pgpPublic: bobId.publicKey, pgpFpr: myFpr, keyring: createKeyring() },
      (payload) => pgp.signDetachedWithPrivateKeyB64(payload, bobId.privateKey, ""),
    );
    const dummyRelayClient: HistorySyncRelayClient = {
      status: "online",
      getConnectionGen: () => 1,
      syncSend: () => true,
      ack: () => {},
    };
    let outSt: unknown = null;
    const importCtrl = createHistorySyncController({
      session: {
        getIdentity: () => ({ myFpr, myDeviceId: "dev_new_r34", myDeviceName: "NewDev", startEpoch: 1, writeToken: 1, wsEpoch: "ws-1" }),
        getRelay: () => ({ client: dummyRelayClient, deviceSyncEnabled: true }),
        isCryptoReady: () => true,
        getPadSealedMessages: () => false,
        getMyBundle: async () => dummyBundle,
        sealAndSplit: async ({ payload }) => [JSON.stringify(payload)],
        inspectPgpPublicKey: async (armor) => pgp.inspectPublicKey(armor).catch(() => null),
        encryptMessageBody: async (t) => t,
        decryptMessageRows: async (rows) =>
          Promise.all(
            rows.map(async (r) => ({
              ...r,
              body: r.body.startsWith(LOCAL_ENC_PREFIX)
                ? await pqSession.decryptLocalStringWithSession(null, r.body, "msg", { allowLegacyPlaintext: false })
                : r.body,
            })),
          ),
      },
      storage: {
        contactsList: async () => [bob],
        groupsList: async () => [],
        groupUpsert: async (g) => g,
        messagesList: async () => localDbRows,
        messagesListByGroup: async () => [],
        contactAdd: async () => bob,
        contactUpdate: async () => bob,
        messageAddIfAbsent: async (msg) => {
          writtenImportRows.push(msg);
          return { message: { ...msg, id: writtenImportRows.length + 10 }, inserted: true };
        },
        settingsSet: async () => undefined,
        withContactFprLock: async (_f, fn) => fn(),
        withContactClockWriteLock: async (fn) => fn(),
        getContactClockMap: () => new Map(),
        setContactClockMap: () => {},
        getContactClockVersion: () => 0,
        buildEncryptedContactClockEntry: async () => ({ key: "k", value: "v" }),
        isRoomBoundDmFpr: () => false,
        isRoomBoundGroupId: () => false,
        getReadWatermarks: () => ({}),
        commitReadWatermarks: () => {},
      },
      ui: {
        getContacts: () => [bob],
        setContacts: () => {},
        getGroups: () => [],
        setGroups: () => {},
        syncUnverifiedGroupIds: () => {},
        ensureMessageBucket: () => {},
        insertMessageSorted: () => {},
        markHistorySyncedMessageId: () => {},
        setIncomingState: () => {},
        setOutgoingState: (u) => { outSt = typeof u === "function" ? u(outSt as never) : u; },
        drainPendingForContact: () => {},
        toast: () => {},
      },
    });
    const reqP = importCtrl.requestSync("dev_old_r34", "OldDev");
    await waitFor(() => expect(outSt).toBeTruthy());
    const activeSid = (outSt as { sessionId: string }).sessionId;
    const recvCtx = { boundClient: dummyRelayClient, startConnGen: 1, startEpoch: 1, writeToken: 1, isCurrent: () => true };
    await importCtrl.handlePayload(
      {
        v: 1,
        kind: "pigeon-history-accept",
        sessionId: activeSid,
        fromDeviceId: "dev_old_r34",
        toDeviceId: "dev_new_r34",
        totalBatches: 1,
        totalContacts: 0,
        totalGroups: 0,
        totalMessages: 2,
      },
      "dev_old_r34",
      undefined,
      recvCtx,
    );
    await importCtrl.handlePayload(
      {
        v: 1,
        kind: "pigeon-history-batch",
        sessionId: activeSid,
        fromDeviceId: "dev_old_r34",
        toDeviceId: "dev_new_r34",
        batchIdx: 0,
        totalBatches: 1,
        messages: [
          {
            targetType: "dm",
            peerFpr: bobFpr,
            direction: "out",
            msgId: "cross-relay-recall-on-room",
            body: encodeMessageAction({ type: "recall", targetMsgId: "known-room-orig-1", targetSender: myFpr }),
            signatureOk: true,
            status: "sent",
            senderFpr: myFpr,
            createdAt: 6000,
            channel: "relay",
          },
          {
            targetType: "dm",
            peerFpr: bobFpr,
            direction: "out",
            msgId: "legit-relay-msg",
            body: "合法中继消息",
            signatureOk: true,
            status: "sent",
            senderFpr: myFpr,
            createdAt: 6001,
            channel: "relay",
          },
        ],
      } as HistorySyncPayload,
      "dev_old_r34",
      undefined,
      recvCtx,
    );
    await reqP;
    // Explicit relay recall targeting known local room original MUST NOT be written to DB!
    expect(writtenImportRows.some((m) => m.msgId === "cross-relay-recall-on-room")).toBe(false);
    expect(writtenImportRows.some((m) => m.msgId === "legit-relay-msg")).toBe(true);
  });

  it("R3-5 & R3-6: empty string / non-string prefs treated as fail-closed corrupted AND bidirectional concurrent pin/hide vs retryLoad preserves both domains", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });
    await act(async () => {
      await getStore().sendMessage(bob, "需要隐藏的绝密消息");
      await getStore().sendMessage(bob, "普通可见消息");
    });
    const secretMsg = getStore().messages[String(bob.id)].find((m) => m.body === "需要隐藏的绝密消息")!;
    await act(async () => {
      await getStore().hideLocalMessage(secretMsg);
    });
    const validHiddenCipher = mock.db.settings.get("pigeon_hidden_messages_v1")!;
    expect(validHiddenCipher).toBeTruthy();

    // R3-5 (a): stored empty string "" on pigeon_hidden_messages_v1 MUST be treated as CORRUPTED (fail-closed), NOT empty!
    mock.db.settings.set("pigeon_hidden_messages_v1", "");
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(getStore().hiddenPrefsCorrupted).toBe(true);
    expect(getStore().messages[String(bob.id)] ?? []).toHaveLength(0);
    // Pinning must NOT overwrite "" in pigeon_hidden_messages_v1
    await act(async () => {
      await getStore().setConversationPreference("pinned", `chat:${bob.id}`, true);
    });
    expect(mock.db.settings.get("pigeon_hidden_messages_v1")).toBe("");
    const validSortCipherWithPin = mock.db.settings.get("pigeon_conversation_prefs_v1")!;

    // R3-5 (b): encrypted array containing non-string member [123] MUST be treated as corrupted!
    const badMemberCipher = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({ hidden: [123] }),
      "pigeon_hidden_messages_v1",
    );
    mock.db.settings.set("pigeon_hidden_messages_v1", badMemberCipher);
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(getStore().hiddenPrefsCorrupted).toBe(true);
    expect(mock.db.settings.get("pigeon_hidden_messages_v1")).toBe(badMemberCipher);

    // R3-5 (c): stored empty string "" on legacy combined key (no hidden key) -> BOTH sort & hidden corrupted!
    mock.db.settings.delete("pigeon_hidden_messages_v1");
    mock.db.settings.set("pigeon_conversation_prefs_v1", "");
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(getStore().sortPrefsCorrupted).toBe(true);
    expect(getStore().hiddenPrefsCorrupted).toBe(true);

    // R3-6 Order A: hidden corrupted -> start pin write & suspend settings_set -> restore hidden ciphertext & call retryLoad concurrently -> resume pin write!
    mock.db.settings.set("pigeon_conversation_prefs_v1", validSortCipherWithPin);
    mock.db.settings.set("pigeon_hidden_messages_v1", "");
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(getStore().hiddenPrefsCorrupted).toBe(true);
    expect(getStore().sortPrefsCorrupted).toBe(false);

    let releasePinWrite!: () => void;
    let pinWriteStartedResolve!: () => void;
    const pinWriteStarted = new Promise<void>((r) => { pinWriteStartedResolve = r; });
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "settings_set" && args?.key === "pigeon_conversation_prefs_v1") {
        pinWriteStartedResolve();
        await new Promise<void>((r) => { releasePinWrite = r; });
      }
      return next();
    };
    const pinPromise = getStore().setConversationPreference("pinned", `chat:${bob.id}`, false);
    await pinWriteStarted;
    // Restore valid hidden ciphertext and enqueue retryLoad concurrently while pin write is suspended
    mock.db.settings.set("pigeon_hidden_messages_v1", validHiddenCipher);
    const retryOrderAPromise = getStore().retryLoadConversationPreferences();
    releasePinWrite();
    await act(async () => {
      await Promise.all([pinPromise, retryOrderAPromise]);
    });
    invokeInterceptor = null;
    // Recovered hidden set MUST remain intact, pin update MUST be preserved, secretMsg MUST stay hidden!
    expect(getStore().hiddenPrefsCorrupted).toBe(false);
    expect(getStore().conversationPreferences.hidden.has(localMessageKey(secretMsg))).toBe(true);
    expect(getStore().conversationPreferences.pinned.has(`chat:${bob.id}`)).toBe(false);
    expect(getStore().messages[String(bob.id)].some((m) => m.body === "需要隐藏的绝密消息")).toBe(false);
    expect(getStore().messages[String(bob.id)].some((m) => m.body === "普通可见消息")).toBe(true);

    // R3-6 Order B: sort corrupted -> start hideLocalMessage & suspend settings_set -> restore sort ciphertext (with pin) & call retryLoad concurrently -> resume hide write!
    const normalMsg = getStore().messages[String(bob.id)].find((m) => m.body === "普通可见消息")!;
    mock.db.settings.set("pigeon_conversation_prefs_v1", "");
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(getStore().sortPrefsCorrupted).toBe(true);
    expect(getStore().hiddenPrefsCorrupted).toBe(false);

    let releaseHideWrite!: () => void;
    let hideWriteStartedResolve!: () => void;
    const hideWriteStarted = new Promise<void>((r) => { hideWriteStartedResolve = r; });
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "settings_set" && args?.key === "pigeon_hidden_messages_v1") {
        hideWriteStartedResolve();
        await new Promise<void>((r) => { releaseHideWrite = r; });
      }
      return next();
    };
    const hidePromise = getStore().hideLocalMessage(normalMsg);
    await hideWriteStarted;
    mock.db.settings.set("pigeon_conversation_prefs_v1", validSortCipherWithPin);
    const retryOrderBPromise = getStore().retryLoadConversationPreferences();
    releaseHideWrite();
    await act(async () => {
      await Promise.all([hidePromise, retryOrderBPromise]);
    });
    invokeInterceptor = null;
    // BOTH new hidden message AND recovered pin MUST be preserved!
    expect(getStore().sortPrefsCorrupted).toBe(false);
    expect(getStore().conversationPreferences.hidden.has(localMessageKey(normalMsg))).toBe(true);
    expect(getStore().conversationPreferences.pinned.has(`chat:${bob.id}`)).toBe(true);
  });

  it("R3-7: post-commit contactAdd cancel reconciles same-session memory/clock without navigation/sync AND explicit disconnectRelay terminates InvitationStep loading", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const bobFpr = normalizeFpr(bobId.fingerprint);
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });

    act(() => getStore().connectRelay("wss://relay.example.test"));
    const ws = FakeRelaySocket.last();
    await authenticateRelaySocket(ws);
    await waitFor(() => expect(getStore().relayStatus).toBe("online"));

    // Part 1: Pause contact_add right AFTER DB commit, cancel invite task, then resolve!
    let releaseContactAdd!: () => void;
    let contactAddCommittedResolve!: () => void;
    const contactAddCommitted = new Promise<void>((r) => { contactAddCommittedResolve = r; });
    invokeInterceptor = async (cmd, args, next) => {
      const res = await next();
      if (cmd === "contact_add") {
        contactAddCommittedResolve();
        await new Promise<void>((r) => { releaseContactAdd = r; });
      }
      return res;
    };

    const onResult = vi.fn();
    ws.sent = [];
    const taskId = getStore().verifyRelayInviter({
      url: "wss://relay.example.test",
      inviterFpr: bobFpr,
      onInviteResult: onResult,
    })!;
    expect(taskId).toBeTruthy();
    await waitFor(() => expect(ws.sent.some((f) => f.type === "key_lookup")).toBe(true));
    act(() => {
      ws.emit({ type: "key", fingerprint: bobFpr, public_key: bobId.publicKey });
    });
    await contactAddCommitted;
    // DB already committed Bob! Now cancel invite task BEFORE contact_add returns to JS!
    act(() => {
      getStore().cancelInviteVerification(taskId);
    });
    releaseContactAdd();
    await waitFor(() => expect(getStore().contacts.some((c) => normalizeFpr(c.fingerprint) === bobFpr)).toBe(true));
    invokeInterceptor = null;
    // Same-session memory & clock reconciled (zero ghost contact), yet NO invite navigation/callback and NO sync_send on cancelled task!
    expect(onResult).not.toHaveBeenCalled();
    expect(ws.sent.filter((f) => f.type === "sync_send")).toHaveLength(0);
    // Section 5 gap (R3-7): directly assert persisted pigeon_contact_sync_clock_v1 contains reconciled entry for Bob!
    const clockEncAfterCancel = mock.db.settings.get("pigeon_contact_sync_clock_v1");
    expect(clockEncAfterCancel).toBeTruthy();
    const clockPlainAfterCancel = await pqSession.decryptLocalStringWithSession(
      null,
      clockEncAfterCancel!,
      "contact-sync-clock",
      { allowLegacyPlaintext: false },
    );
    const parsedClock = JSON.parse(clockPlainAfterCancel) as Record<string, { lastUpdatedAt: number }>;
    expect(parsedClock[bobFpr]?.lastUpdatedAt).toBeGreaterThan(0);

    // Positive control: uncancelled verifyRelayInviter DOES invoke onResult AND syncs contact when second device online!
    const eveId = await pgp.generateIdentity({ name: "Eve", email: "eve@example.test", passphrase: "" });
    const eveFpr = normalizeFpr(eveId.fingerprint);
    const posResult = vi.fn();
    ws.sent = [];
    getStore().verifyRelayInviter({
      url: "wss://relay.example.test",
      inviterFpr: eveFpr,
      onInviteResult: posResult,
    });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "key_lookup" && f.fingerprint === eveFpr)).toBe(true));
    act(() => {
      ws.emit({ type: "key", fingerprint: eveFpr, public_key: eveId.publicKey });
    });
    await waitFor(() => expect(posResult).toHaveBeenCalledTimes(1));
    expect(posResult.mock.calls[0][0]).toMatchObject({ contact: expect.objectContaining({ fingerprint: eveFpr }) });

    // Part 1b: Lock across contact_add commit MUST STILL strictly refuse memory backfill!
    const daveId = await pgp.generateIdentity({ name: "Dave", email: "dave@example.test", passphrase: "" });
    const daveFpr = normalizeFpr(daveId.fingerprint);
    let releaseDaveAdd!: () => void;
    let daveCommittedResolve!: () => void;
    const daveCommitted = new Promise<void>((r) => { daveCommittedResolve = r; });
    invokeInterceptor = async (cmd, args, next) => {
      const res = await next();
      if (cmd === "contact_add") {
        daveCommittedResolve();
        await new Promise<void>((r) => { releaseDaveAdd = r; });
      }
      return res;
    };
    const daveAddP = getStore().addContactFromKey(daveId.publicKey, "Dave").catch((e) => e as Error);
    await daveCommitted;
    act(() => getStore().lock());
    releaseDaveAdd();
    const daveErr = await daveAddP;
    invokeInterceptor = null;
    expect(daveErr).toBeInstanceOf(Error);
    expect(getStore().contacts).toHaveLength(0);
    expect(mock.db.contacts.some((c) => normalizeFpr(c.fingerprint) === daveFpr)).toBe(true);
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const ws2 = await connectAndAuthRelay(getStore);

    // Part 2 (Section 5 gap R3-7): Keep ONE mounted InvitationStep continuously across disconnectRelay() (NO remount!)
    const carolId = await pgp.generateIdentity({ name: "Carol", email: "carol@example.test", passphrase: "" });
    const carolFpr = normalizeFpr(carolId.fingerprint);
    let triggerDisconnectVerify!: () => void;
    function LiveInviteHarness() {
      const st = useStore();
      const [res, setRes] = React.useState<InviteResult | null>(null);
      triggerDisconnectVerify = () => {
        st.verifyRelayInviter({
          url: "wss://relay.example.test",
          inviterFpr: carolFpr,
          onInviteResult: (r) => setRes(r),
        });
      };
      return (
        <InvitationStep
          result={res}
          onBack={vi.fn()}
          onClose={vi.fn()}
          onRetry={vi.fn()}
          suspended={false}
        />
      );
    }
    cleanup();
    let liveStore!: ReturnType<typeof useStore>;
    function StoreProbe2() {
      liveStore = useStore();
      return null;
    }
    render(
      <StoreProvider allowInsecureRoomUrls>
        <StoreProbe2 />
        <LiveInviteHarness />
      </StoreProvider>,
    );
    await waitFor(() => expect(liveStore.ready).toBe(true));
    await act(async () => {
      await liveStore.unlock(PASS);
    });
    const wsLive = await connectAndAuthRelay(() => liveStore);
    wsLive.sent = [];
    // Initially loading (result === null)
    expect(screen.queryByRole("alert")).toBeNull();
    act(() => triggerDisconnectVerify());
    await waitFor(() => expect(wsLive.sent.some((f) => f.type === "key_lookup" && f.fingerprint === carolFpr)).toBe(true));
    // Explicit disconnectRelay() transitions the SAME mounted InvitationStep out of loading into retryable error!
    act(() => {
      liveStore.disconnectRelay();
    });
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("中继连接已断开"));
    expect(screen.getByRole("button", { name: "重试核验" })).toBeTruthy();

    // Section 5 gap (I-7 minor): lock between contact_update commit and outer withContactClockWriteLock continuation refuses memory backfill!
    const eveContact = liveStore.contacts.find((c) => normalizeFpr(c.fingerprint) === eveFpr)!;
    let releaseVerifyUpdate!: () => void;
    let verifyUpdateCommittedResolve!: () => void;
    const verifyUpdateCommitted = new Promise<void>((r) => { verifyUpdateCommittedResolve = r; });
    invokeInterceptor = async (cmd, args, next) => {
      const res = await next();
      if (cmd === "contact_update") {
        verifyUpdateCommittedResolve();
        await new Promise<void>((r) => { releaseVerifyUpdate = r; });
      }
      return res;
    };
    const verifyP = liveStore.setContactVerified(eveContact.id, true).catch((e) => e as Error);
    await verifyUpdateCommitted;
    act(() => liveStore.lock());
    releaseVerifyUpdate();
    const verifyOut = await verifyP;
    invokeInterceptor = null;
    expect(verifyOut).toBeInstanceOf(Error);
    expect(liveStore.contacts).toHaveLength(0);
    // Notice ws2 unused lint prevention
    expect(ws2).toBeTruthy();
  });

  it("R3-8 & Minor M-7: mid-encryption read receipt hide/recall re-encrypts remaining IDs, aborts on view/visibility/corruption change, verifies multi-chunk, and shares Carol's existing hidden bucket", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const carolId = await pgp.generateIdentity({ name: "Carol", email: "carol@example.test", passphrase: "" });
    const bobFpr = normalizeFpr(bobId.fingerprint);
    const carolFpr = normalizeFpr(carolId.fingerprint);
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    let carol!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
      carol = await getStore().addContactFromKey(carolId.publicKey, "Carol");
    });

    // Seed 70 inbound messages in Bob's chat (spans 2 chunks since MAX_READ_RECEIPT_IDS=64: 64 + 6) and 2 messages in Carol's chat
    const baseTs = Date.now() - 300_000;
    for (let idx = 1; idx <= 70; idx++) {
      mock.db.messages.push({
        id: mock.db.nextMsgId++,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: `入站消息-${idx}`,
        msgId: `rr-msg-${idx}`,
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "relay",
        createdAt: baseTs + idx,
      });
    }
    mock.db.messages.push(
      {
        id: mock.db.nextMsgId++,
        contactId: carol.id,
        groupId: null,
        direction: "in",
        body: "Carol要隐藏的行",
        msgId: "carol-hide-1",
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: carolFpr,
        channel: "relay",
        createdAt: baseTs + 1,
      },
      {
        id: mock.db.nextMsgId++,
        contactId: carol.id,
        groupId: null,
        direction: "in",
        body: "Carol保留的行",
        msgId: "carol-keep-2",
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: carolFpr,
        channel: "relay",
        createdAt: baseTs + 2,
      },
    );
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });

    // Minor M-7: Carol ALREADY has a hidden row; hiding a message in Bob's chat must NOT invalidate Carol's projected array reference!
    const carolHideTarget = getStore().messages[String(carol.id)].find((m) => m.msgId === "carol-hide-1")!;
    await act(async () => {
      await getStore().hideLocalMessage(carolHideTarget);
    });
    const carolRefWithExistingHidden = getStore().messages[String(carol.id)];
    expect(carolRefWithExistingHidden).toHaveLength(1);
    const bobMsg1 = getStore().messages[String(bob.id)].find((m) => m.msgId === "rr-msg-1")!;
    await act(async () => {
      await getStore().hideLocalMessage(bobMsg1);
    });
    expect(getStore().messages[String(carol.id)]).toBe(carolRefWithExistingHidden);

    // R3-8: Connect relay and intercept pgp.encryptFor during read-receipt encryption:
    // On chunk 1 first encrypt, hide rr-msg-2 (inside chunk 1!) AND rr-msg-68 (inside chunk 2!) ->
    // chunk 1 MUST discard old packet, re-encrypt WITHOUT rr-msg-2, and chunk 2 MUST exclude rr-msg-68!
    const ws = await connectAndAuthRelay(getStore);
    ws.sent = [];

    const bobMsg2 = getStore().messages[String(bob.id)].find((m) => m.msgId === "rr-msg-2")!;
    const bobMsg68 = getStore().messages[String(bob.id)].find((m) => m.msgId === "rr-msg-68")!;
    const origEncrypt = pgp.encryptFor;
    let injectedMidEncrypt = false;
    const encryptedPayloads: string[] = [];
    const encSpy = vi.spyOn(pgp, "encryptFor").mockImplementation(async (encoded, pub) => {
      const decoded = pgp.decodePgpContext(encoded);
      encryptedPayloads.push(decoded.text);
      if (!injectedMidEncrypt && decoded.text.includes("rr-msg-2")) {
        injectedMidEncrypt = true;
        // Hide rr-msg-2 (chunk 1) and rr-msg-68 (chunk 2) WHILE chunk 1 encryption awaits!
        await getStore().hideLocalMessage(bobMsg2);
        await getStore().hideLocalMessage(bobMsg68);
      }
      return origEncrypt(encoded, pub);
    });

    Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
    act(() => {
      getStore().setView({ type: "chat", contactId: bob.id });
    });

    // Wait for BOTH chunks to be transmitted (at least 2 send frames covering chunk 1 & chunk 2)
    await waitFor(() => expect(ws.sent.filter((f) => f.type === "send").length).toBeGreaterThanOrEqual(2), { timeout: 4000 });
    encSpy.mockRestore();

    // First encrypt included rr-msg-2, so it MUST have been discarded and re-encrypted!
    expect(encryptedPayloads.length).toBeGreaterThanOrEqual(3);

    // Decrypt ALL transmitted frames with Bob's private key to prove rr-msg-1, rr-msg-2, rr-msg-68 were NEVER sent!
    const alicePub = getStore().identity!.publicKey;
    const { parseBlocks, assemble } = await import("../lib/envelope");
    await pgp.unlockIdentity(bobId.privateKey, "");
    const sentFrames = ws.sent.filter((f) => f.type === "send");
    const allTransmittedIds: string[] = [];
    for (const frame of sentFrames) {
      const parsed = parseBlocks((frame.blocks as string[]).join("\n\n"));
      const asm = assemble(parsed.blocks);
      expect(asm.complete && asm.binary).toBeTruthy();
      const dec = await pgp.decryptFrom(asm.binary!, alicePub);
      const txt = pgp.decodePgpContext(dec.text).text;
      const json = JSON.parse(txt.slice(txt.indexOf("{"))) as { msgIds: string[] };
      allTransmittedIds.push(...json.msgIds);
    }
    const expected67Ids = Array.from({ length: 70 }, (_, idx) => `rr-msg-${idx + 1}`).filter(
      (id) => id !== "rr-msg-1" && id !== "rr-msg-2" && id !== "rr-msg-68",
    );
    expect([...allTransmittedIds].sort()).toEqual([...expected67Ids].sort());
    expect(allTransmittedIds).toHaveLength(67);

    // Part (b): Visibility flip to "hidden" mid-encryption -> ZERO packets sent!
    await pgp.unlockIdentity(getStore().identity!.privateKey, PASS);
    act(() => getStore().setView(null));
    mock.db.messages.push({
      id: mock.db.nextMsgId++,
      contactId: carol.id,
      groupId: null,
      direction: "in",
      body: "Carol新入站",
      msgId: "carol-vis-abort-1",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: carolFpr,
      channel: "relay",
      createdAt: Date.now(),
    });
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const wsVis = await connectAndAuthRelay(getStore);
    wsVis.sent = [];

    let encFinishedResolve!: () => void;
    const encFinished = new Promise<void>((r) => { encFinishedResolve = r; });
    const visSpy = vi.spyOn(pgp, "encryptFor").mockImplementation(async (encoded, pub) => {
      Object.defineProperty(document, "visibilityState", { configurable: true, value: "hidden" });
      const res = await origEncrypt(encoded, pub);
      encFinishedResolve();
      return res;
    });
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
    act(() => {
      getStore().setView({ type: "chat", contactId: carol.id });
    });
    await encFinished;
    // Wait deterministically for post-await microtasks & finally settlement (no fixed 150ms sleep!)
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    visSpy.mockRestore();
    expect(wsVis.sent.filter((f) => f.type === "send")).toHaveLength(0);
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
  });
});

describe("Round-5 Fault-Injection & Quality Gate Regressions (R4-1..R4-9 & Section 5 Gaps)", () => {
  it("R4-1 & Polish #2: local regeneration (status=local, channel=null) on DM & Group emits 0 network frames and 0 mirrors even with online relay; invalid reply text returns structured rejected", async () => {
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
    const grp = {
      id: "g_r4_1_local",
      name: "本地测试群",
      creator: myFpr,
      members: [myFpr, bobFpr],
      membershipUnverified: false,
      createdAt: 1000,
    };
    mock.db.groups.push(grp);
    // Imported / legacy outbound rows with status="local" and channel=null (both DM and Group!)
    mock.db.messages.push(
      {
        id: 901,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: "历史导入本地DM原文A",
        msgId: "imp-local-dm-901",
        blocks: ["OLD_DM_BLK"],
        signatureOk: true,
        status: "local",
        senderFpr: myFpr,
        channel: null,
        endpointId: null,
        createdAt: 2000,
      },
      {
        id: 902,
        contactId: null,
        groupId: grp.id,
        direction: "out",
        body: "历史导入本地群原文A",
        msgId: "imp-local-grp-902",
        blocks: ["OLD_GRP_BLK"],
        signatureOk: true,
        status: "local",
        senderFpr: myFpr,
        channel: null,
        endpointId: null,
        createdAt: 2001,
      },
      {
        id: 903,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: encodeMessageAction({ type: "reply", targetMsgId: "imp-local-dm-901", targetSender: myFpr, text: "旧回复" }),
        msgId: "imp-local-reply-903",
        blocks: ["OLD_REP_BLK"],
        signatureOk: true,
        status: "local",
        senderFpr: myFpr,
        channel: "offline",
        endpointId: null,
        createdAt: 2002,
      },
    );
    mock.db.nextMsgId = 950;
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const ws = await connectAndAuthRelay(getStore);
    ws.sent = [];

    // 1) DM local+channel=null regenerate -> MUST stay offline_only (0 send frames, 0 sync_send mirrors!)
    const dmLocal = getStore().messages[String(bob.id)].find((m) => m.id === 901)!;
    let dmRes!: Awaited<ReturnType<ReturnType<typeof useStore>["replaceUndeliveredMessage"]>>;
    await act(async () => {
      dmRes = await getStore().replaceUndeliveredMessage(dmLocal, "新本机密文DM-B", undefined, { deliveryIntent: "offline_only" });
    });
    expect(dmRes.outcome).toBe("replaced_offline");
    expect(ws.sent.filter((f) => f.type === "send" || f.type === "sync_send")).toHaveLength(0);
    const dmNewRow = mock.db.messages.find((m) => m.id === (dmRes.outcome === "replaced_offline" ? dmRes.newId : -1))!;
    expect(dmNewRow.status).toBe("local");
    expect(dmNewRow.channel).toBe("offline");

    // 2) Group local+channel=null regenerate -> MUST stay offline_only (0 send frames, 0 sync_send mirrors!)
    const grpLocal = getStore().messages[grp.id].find((m) => m.id === 902)!;
    let grpRes!: Awaited<ReturnType<ReturnType<typeof useStore>["replaceUndeliveredMessage"]>>;
    await act(async () => {
      grpRes = await getStore().replaceUndeliveredMessage(grpLocal, "新本机密文群-B", undefined, { deliveryIntent: "offline_only" });
    });
    expect(grpRes.outcome).toBe("replaced_offline");
    expect(ws.sent.filter((f) => f.type === "send" || f.type === "sync_send")).toHaveLength(0);
    const grpNewRow = mock.db.messages.find((m) => m.id === (grpRes.outcome === "replaced_offline" ? grpRes.newId : -1))!;
    expect(grpNewRow.status).toBe("local");
    expect(grpNewRow.channel).toBe("offline");

    // 3) Calling online_only on local+offline row MUST fail-closed (rejected, 0 frames)
    const dmAgain = getStore().messages[String(bob.id)].find((m) => m.id === dmNewRow.id)!;
    const onlineReject = await getStore().replaceUndeliveredMessage(dmAgain, "企图联网发送本地消息", undefined, {
      deliveryIntent: "online_only",
    });
    expect(onlineReject.outcome).toBe("rejected");
    expect(ws.sent.filter((f) => f.type === "send")).toHaveLength(0);

    // 4) Polish #2: Invalid reply text (e.g. control char \u0007) returns structured rejected instead of throwing uncaught!
    const failedReply903 = getStore().messages[String(bob.id)].find((m) => m.id === 903)!;
    const invalidReplyRes = await getStore().replaceUndeliveredMessage(failedReply903, "非法控制字符\u0007正文", undefined, {
      deliveryIntent: "offline_only",
    });
    expect(invalidReplyRes.outcome).toBe("rejected");
  });

  it("R4-2 & R4-3: attachment persists endpointId and refuses cross-channel/cross-endpoint retry with 0 uploads/frames; tighten-only endpoint params & cross-channel reply fail-closed", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const bobFpr = normalizeFpr(bobId.fingerprint);

    const roomSocketsByHost = new Map<string, FakeRelaySocket[]>();
    let blobUploadAttempts = 0;
    const roomSocketFactory = (wsUrl: string) => {
      const s = new FakeRelaySocket(wsUrl);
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
    const roomFetch: typeof fetch = async (input) => {
      const u = new URL(typeof input === "string" ? input : input.toString());
      if (u.pathname.includes("/blobs")) {
        blobUploadAttempts += 1;
        return new Response(JSON.stringify({ ok: false }), { status: 500 });
      }
      if (u.pathname === "/health") {
        return new Response(
          JSON.stringify({ ok: true, kind: "pigeon-room", mode: "dm", room_name: u.host, requires_secret: false, transport: ["ws"] }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (u.pathname === "/api/challenge") {
        return new Response(JSON.stringify({ nonce: `ch-${u.host}` }), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      if (u.pathname === "/api/join") {
        return new Response(
          JSON.stringify({
            ok: true,
            status: "approved",
            token: `tok-${u.host}`,
            mode: "dm",
            room_name: u.host,
            members: [{ fpr: bobFpr, name: "Bob", pubkey: bobId.publicKey, role: "owner" }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "Content-Type": "application/json" } });
    };

    const { getStore } = await mountStore(undefined, { roomFetch, roomSocketFactory });
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);

    const bringRoomOnline = async (host: string, autoAck = false) => {
      await waitFor(() => expect((roomSocketsByHost.get(host) ?? []).length).toBeGreaterThan(0));
      const socks = roomSocketsByHost.get(host)!;
      const ws = socks[socks.length - 1];
      if (autoAck) {
        const origSend = ws.send.bind(ws);
        ws.send = (data: string) => {
          origSend(data);
          const f = JSON.parse(data) as Record<string, unknown>;
          if (f.type === "send" && typeof f.msg_id === "string") {
            queueMicrotask(() => ws.emit({ type: "sent_ack", msg_id: f.msg_id, delivered: 1, queued: 0 }));
          }
        };
      }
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
              { fingerprint: myFpr, public_key: getStore().identity!.publicKey, role: "member", online: true },
              { fingerprint: bobFpr, public_key: bobId.publicKey, role: "owner", online: true },
            ],
          },
          online: [myFpr, bobFpr],
        });
      });
      return ws;
    };

    await act(async () => {
      await getStore().joinRoomEndpoint({ url: "https://e1.example.test", secret: "", alias: "E1", expectedPeerFpr: bobFpr });
      await getStore().joinRoomEndpoint({ url: "https://e2.example.test", secret: "", alias: "E2", expectedPeerFpr: bobFpr });
    });
    await bringRoomOnline("e1.example.test", true);
    const wsE2 = await bringRoomOnline("e2.example.test", true);
    const ep1 = getStore().roomEndpoints.find((e) => e.url.includes("e1.example.test"))!;
    const ep2 = getStore().roomEndpoints.find((e) => e.url.includes("e2.example.test"))!;
    await waitFor(() => expect(getStore().roomRuntimes[ep1.id]?.status).toBe("online"));
    await waitFor(() => expect(getStore().roomRuntimes[ep2.id]?.status).toBe("online"));

    // R4-2: Send an attachment explicitly over E1 -> verify persisted endpointId === ep1.id!
    let sendFileRes!: Awaited<ReturnType<ReturnType<typeof useStore>["sendFile"]>>;
    await act(async () => {
      sendFileRes = await getStore().sendFile(
        { contact: bob, preferredEndpointId: ep1.id },
        { name: "secret.txt", type: "text/plain", data: new TextEncoder().encode("e1-attachment-body") },
      );
    });
    const attSid = sendFileRes.storageId!;
    const attDbRow = mock.db.messages.find((m) => m.contactId === bob.id && m.endpointId === ep1.id)!;
    expect(attDbRow).toBeTruthy();
    expect(attDbRow.channel).toBe("room");
    expect(attDbRow.endpointId).toBe(ep1.id);
    expect(mock.db.attVerified.has(attSid)).toBe(true);

    // Seed: mark attachment row as failed, plus seed R4-3 test rows:
    // (a) legacy room msg without endpointId, (b) relay msg, (c) E1 original + E2 forged same-author edit
    attDbRow.status = "failed";
    mock.db.messages.push(
      {
        id: 1001,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: "遗留无端点房间消息",
        msgId: "r43-legacy-no-ep",
        blocks: ["B1"],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        channel: "room",
        endpointId: null,
        createdAt: 5000,
      },
      {
        id: 1002,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: "中继原文1002",
        msgId: "r43-relay-orig",
        blocks: ["B2"],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        channel: "relay",
        endpointId: null,
        createdAt: 5001,
      },
      {
        id: 1003,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: "E1原文1003",
        msgId: "r43-e1-orig",
        blocks: ["B3"],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        channel: "room",
        endpointId: ep1.id,
        createdAt: 5002,
      },
      {
        id: 1004,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: encodeMessageAction({ type: "edit", targetMsgId: "r43-e1-orig", targetSender: myFpr, text: "E2越权篡改" }),
        msgId: "r43-e2-cross-edit",
        blocks: ["B4"],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        channel: "room",
        endpointId: ep2.id,
        createdAt: 5003,
      },
    );
    mock.db.nextMsgId = 1050;

    // Reload leaving E1 OFFLINE while E2 and Relay are BOTH ONLINE!
    roomSocketsByHost.clear();
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const wsE2After = await bringRoomOnline("e2.example.test", true);
    await waitFor(() => expect(getStore().roomRuntimes[ep2.id]?.status).toBe("online"));
    const wsRelay = await connectAndAuthRelay(getStore);
    expect(getStore().roomRuntimes[ep1.id]?.status).not.toBe("online");
    wsE2After.sent = [];
    wsRelay.sent = [];
    blobUploadAttempts = 0;
    let messageDeletes = 0;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_delete" || cmd === "message_delete_conditional") messageDeletes += 1;
      return next();
    };

    // R4-2: Retry failed E1 attachment while E1 is offline and E2+Relay are online -> REJECTED with 0 uploads, 0 frames, 0 deletes!
    const failedAttMsg = getStore().messages[String(bob.id)].find((m) => m.id === attDbRow.id)!;
    await expect(getStore().retryMessage(failedAttMsg)).rejects.toThrow(/独立房间.*未连接|禁止改经私人中继/);
    // Also test partial status on the same E1 attachment
    mock.db.messages.find((m) => m.id === attDbRow.id)!.status = "partial";
    await expect(getStore().retryMessage({ ...failedAttMsg, status: "partial" })).rejects.toThrow(/独立房间.*未连接|禁止改经私人中继/);
    invokeInterceptor = null;
    expect(blobUploadAttempts).toBe(0);
    expect(wsE2After.sent.filter((f) => f.type === "send")).toHaveLength(0);
    expect(wsRelay.sent.filter((f) => f.type === "send")).toHaveLength(0);
    expect(messageDeletes).toBe(0);
    expect(mock.db.messages.some((m) => m.id === attDbRow.id)).toBe(true);
    expect(mock.db.attVerified.has(attSid)).toBe(true);

    // R4-3 (a): Legacy room original without endpointId + caller passing requiredEndpointId: ep2.id MUST BE REJECTED (no backfill!)
    await expect(
      getStore().sendMessage(
        bob,
        encodeMessageAction({ type: "edit", targetMsgId: "r43-legacy-no-ep", targetSender: myFpr, text: "补位篡改" }),
        ep2.id,
        { requiredChannel: "room", requiredEndpointId: ep2.id },
      ),
    ).rejects.toThrow(/多个独立房间端点|拒绝猜测/);

    // R4-3 (b): Relay original + conflicting requiredEndpointId MUST BE REJECTED (NOT silently cleared!)
    await expect(
      getStore().sendMessage(
        bob,
        encodeMessageAction({ type: "edit", targetMsgId: "r43-relay-orig", targetSender: myFpr, text: "带冲突端点" }),
        undefined,
        { requiredChannel: "relay", requiredEndpointId: ep2.id },
      ),
    ).rejects.toThrow(/非独立房间通道禁止指定独立房间端点|冲突/);

    // R4-3 (c): E2 same-author edit MUST NOT mutate E1 original projection!
    const projectedE1 = getStore().messages[String(bob.id)].find((m) => m.id === 1003)!;
    expect(projectedE1.body).toBe("E1原文1003");
    expect(projectedE1.actions?.edited).toBeUndefined();

    // R4-3 (d): Cross-channel new reply targeting offline E1 original while E2 & Relay are online MUST fail-closed (0 frames)!
    wsE2After.sent = [];
    wsRelay.sent = [];
    await expect(
      getStore().sendMessage(
        bob,
        encodeMessageAction({ type: "reply", targetMsgId: "r43-e1-orig", targetSender: myFpr, text: "跨线回复" }),
        ep2.id,
      ),
    ).rejects.toThrow(/原消息来自独立房间|未连接/);
    expect(wsE2After.sent.filter((f) => f.type === "send")).toHaveLength(0);
    expect(wsRelay.sent.filter((f) => f.type === "send")).toHaveLength(0);
    expect(wsE2).toBeTruthy();
  });

  it("R4-4: forced online send()===false, DB message_set_status(failed) failure reconciles without split, and ACK message_set_status(sent) failure survives unlock as sent", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });
    const ws = await connectAndAuthRelay(getStore);

    // Send A and fail it via server error
    await act(async () => {
      await getStore().sendMessage(bob, "R4-4初版A");
    });
    const msgIdA = String(ws.sent.find((f) => f.type === "send")!.msg_id);
    await act(async () => {
      ws.emit({ type: "error", code: "rate_limited", message: "限流", op: "send", msg_id: msgIdA });
    });
    await waitFor(() => expect(getStore().messages[String(bob.id)][0]?.status).toBe("failed"));
    const failedA = getStore().messages[String(bob.id)][0];

    // 1) Forced online RelayClient.prototype.send() === false (while relay stays ONLINE / socket OPEN!)
    //    AND inject message_set_status(failed) failure -> returns replaced_status_pending, DB & memory BOTH stay "sending"!
    const sendFalseSpy = vi.spyOn(RelayClient.prototype, "send").mockReturnValueOnce(false);
    let failStatusWrites = true;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.status === "failed" && failStatusWrites) {
        throw new Error("模拟磁盘写入失败");
      }
      return next();
    };
    let pendingOut!: Awaited<ReturnType<ReturnType<typeof useStore>["replaceUndeliveredMessage"]>>;
    await act(async () => {
      pendingOut = await getStore().replaceUndeliveredMessage(failedA, "R4-4替换B-状态写失败");
    });
    sendFalseSpy.mockRestore();
    expect(getStore().relayStatus).toBe("online"); // socket stayed open!
    expect(pendingOut.outcome).toBe("replaced_status_pending");
    const newBId = pendingOut.outcome === "replaced_status_pending" ? pendingOut.newId : -1;
    // DB AND memory BOTH stay "sending" (zero split!)
    expect(mock.db.messages.find((m) => m.id === newBId)?.status).toBe("sending");
    expect(getStore().messages[String(bob.id)].find((m) => m.id === newBId)?.status).toBe("sending");

    // Clear DB fault -> bounded same-session deferred retry flips BOTH DB & memory to "failed" cleanly!
    failStatusWrites = false;
    invokeInterceptor = null;
    await waitFor(
      () => {
        expect(mock.db.messages.find((m) => m.id === newBId)?.status).toBe("failed");
        expect(getStore().messages[String(bob.id)].find((m) => m.id === newBId)?.status).toBe("failed");
      },
      { timeout: 3000 },
    );

    // 2) Forced online send() === false with healthy DB -> returns replaced_failed directly!
    const failedB = getStore().messages[String(bob.id)].find((m) => m.id === newBId)!;
    const sendFalseSpy2 = vi.spyOn(RelayClient.prototype, "send").mockReturnValueOnce(false);
    let repFailedOut!: Awaited<ReturnType<ReturnType<typeof useStore>["replaceUndeliveredMessage"]>>;
    await act(async () => {
      repFailedOut = await getStore().replaceUndeliveredMessage(failedB, "R4-4替换C-在线发包返回false");
    });
    sendFalseSpy2.mockRestore();
    expect(repFailedOut.outcome).toBe("replaced_failed");
    const newCId = repFailedOut.outcome === "replaced_failed" ? repFailedOut.newId : -1;
    expect(mock.db.messages.find((m) => m.id === newCId)?.status).toBe("failed");
    expect(getStore().messages[String(bob.id)].find((m) => m.id === newCId)?.status).toBe("failed");

    // 3) ACK sending -> sent DB write failure -> persists completion evidence -> lock & unlock promotes to "sent" (NEVER downgrades to "failed"!)
    ws.sent = [];
    await act(async () => {
      await getStore().sendMessage(bob, "R4-4已ACK消息D");
    });
    const sentDFrame = ws.sent.find((f) => f.type === "send")!;
    const msgIdD = String(sentDFrame.msg_id);
    const rowD = mock.db.messages.find((m) => m.msgId === msgIdD)!;
    expect(rowD.status).toBe("sending");

    let persistEvidenceSeenResolve!: () => void;
    const persistEvidenceSeen = new Promise<void>((r) => { persistEvidenceSeenResolve = r; });
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && args?.id === rowD.id && args?.status === "sent") {
        throw new Error("模拟 ACK sent 落盘失败");
      }
      const res = await next();
      if (cmd === "settings_set" && args?.key === "pigeon_pending_sent_commits_v1") {
        persistEvidenceSeenResolve();
      }
      return res;
    };
    act(() => {
      ws.emit({ type: "sent_ack", msg_id: msgIdD, to: bob.fingerprint, queued: false });
    });
    await persistEvidenceSeen;
    // DB still says "sending", but completion evidence is persisted in pigeon_pending_sent_commits_v1!
    expect(mock.db.messages.find((m) => m.id === rowD.id)?.status).toBe("sending");
    expect(mock.db.settings.get("pigeon_pending_sent_commits_v1")).toBeTruthy();

    // Clear fault, lock & unlock -> unlock MUST promote D to "sent" (NEVER downgrade to "failed"!)
    invokeInterceptor = null;
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(mock.db.messages.find((m) => m.id === rowD.id)?.status).toBe("sent");
    expect(getStore().messages[String(bob.id)].find((m) => m.id === rowD.id)?.status).toBe("sent");
  });

  it("R4-6: group partial recall keeps recoverable pendingAction & excluded from history sync; mid-encryption superseding recall aborts retry with 0 DB writes and 0 frames", async () => {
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
    const grp = {
      id: "g_r4_6_partial",
      name: "部分送达撤回群",
      creator: myFpr,
      members: [myFpr, bobFpr],
      membershipUnverified: false,
      createdAt: 1000,
    };
    mock.db.groups.push(grp);
    mock.db.messages.push(
      {
        id: 1101,
        contactId: null,
        groupId: grp.id,
        direction: "out",
        body: "群原文1101",
        msgId: "gm-1101",
        blocks: ["BG_1101"],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        channel: "relay",
        createdAt: 1000,
      },
      {
        id: 1102,
        contactId: null,
        groupId: grp.id,
        direction: "out",
        body: encodeMessageAction({ type: "recall", targetMsgId: "gm-1101", targetSender: myFpr }),
        msgId: "gm-1102-partial-recall",
        blocks: ["BG_REC_1102"],
        signatureOk: true,
        status: "partial",
        senderFpr: myFpr,
        channel: "relay",
        createdAt: 1001,
      },
      // DM target + failed edit C for mid-encryption expiry test
      {
        id: 1110,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: "私聊原文1110",
        msgId: "dm-1110",
        blocks: ["B1110"],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        channel: "relay",
        createdAt: 2000,
      },
      {
        id: 1111,
        contactId: bob.id,
        groupId: null,
        direction: "out",
        body: encodeMessageAction({ type: "edit", targetMsgId: "dm-1110", targetSender: myFpr, text: "旧失败编辑C" }),
        msgId: "dm-1111-fail-edit",
        blocks: ["B1111"],
        signatureOk: true,
        status: "failed",
        senderFpr: myFpr,
        channel: "relay",
        createdAt: 2001,
      },
    );
    mock.db.nextMsgId = 1150;
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const ws = await connectAndAuthRelay(getStore);

    // 1) Partial recall keeps original text, blocks, and recoverable pendingAction
    const grpVisible = getStore().messages[grp.id].find((m) => m.id === 1101)!;
    expect(grpVisible.body).toBe("群原文1101");
    expect(grpVisible.blocks).toEqual(["BG_1101"]);
    expect(grpVisible.actions?.recalled).toBeUndefined();
    expect(grpVisible.actions?.pendingActions).toEqual([
      { id: 1102, blocks: ["BG_REC_1102"], status: "partial", actionType: "recall" },
    ]);

    // History sync export MUST exclude partial outbound recall!
    const dummyBundle = await buildSignedBundle(
      { pgpPublic: bobId.publicKey, pgpFpr: myFpr, keyring: createKeyring() },
      (payload) => pgp.signDetachedWithPrivateKeyB64(payload, bobId.privateKey, ""),
    );
    const stubRelayClient = { status: "online" as const, getConnectionGen: () => 1, syncSend: () => true, ack: () => {} };
    const exportCtrl = createHistorySyncController({
      session: {
        getIdentity: () => ({ myFpr, myDeviceId: "dev_exporter_01", myDeviceName: "Exp", startEpoch: 1, writeToken: 1, wsEpoch: "ws-1" }),
        getRelay: () => ({
          client: stubRelayClient,
          deviceSyncEnabled: true,
        }),
        isCryptoReady: () => true,
        getPadSealedMessages: () => false,
        getMyBundle: async () => dummyBundle,
        sealAndSplit: async ({ payload }) => [JSON.stringify(payload)],
        inspectPgpPublicKey: async (a) => pgp.inspectPublicKey(a).catch(() => null),
        encryptMessageBody: async (t) => t,
        decryptMessageRows: async (rows) =>
          Promise.all(
            rows.map(async (r) => ({
              ...r,
              body: r.body.startsWith(LOCAL_ENC_PREFIX)
                ? await pqSession.decryptLocalStringWithSession(null, r.body, "msg", { allowLegacyPlaintext: false })
                : r.body,
            })),
          ),
      },
      storage: {
        contactsList: async () => [],
        groupsList: async () => [grp],
        groupUpsert: async (g) => g,
        messagesList: async () => [],
        messagesListByGroup: async () => mock.db.messages.filter((m) => m.groupId === grp.id),
        contactAdd: async () => bob,
        contactUpdate: async () => bob,
        messageAddIfAbsent: async (m) => ({ message: { ...m, id: 1 }, inserted: true }),
        settingsSet: async () => undefined,
        withContactFprLock: async (_f, fn) => fn(),
        withContactClockWriteLock: async (fn) => fn(),
        getContactClockMap: () => new Map(),
        setContactClockMap: () => {},
        getContactClockVersion: () => 0,
        buildEncryptedContactClockEntry: async () => ({ key: "k", value: "v" }),
        isRoomBoundDmFpr: () => false,
        isRoomBoundGroupId: () => false,
        getReadWatermarks: () => ({}),
        commitReadWatermarks: () => {},
      },
      ui: {
        getContacts: () => [],
        setContacts: () => {},
        getGroups: () => [grp],
        setGroups: () => {},
        syncUnverifiedGroupIds: () => {},
        ensureMessageBucket: () => {},
        insertMessageSorted: () => {},
        markHistorySyncedMessageId: () => {},
        setIncomingState: () => {},
        setOutgoingState: () => {},
        drainPendingForContact: () => {},
        toast: () => {},
      },
    });
    const expSid = "a".repeat(32);
    const snap = await exportCtrl.buildSnapshot(expSid, "dev_requester_01", "dev_exporter_01", () => true);
    expect(snap).toBeTruthy();
    const exportedMsgs = snap!.batches.flatMap((b) => b.messages ?? []);
    expect(exportedMsgs.some((m) => m.msgId === "gm-1101")).toBe(true);
    expect(exportedMsgs.some((m) => m.msgId === "gm-1102-partial-recall")).toBe(false);

    // 2) Mid-encryption qualification expiry: retry failed edit C pauses in pgp.encryptFor ->
    //    meanwhile a confirmed recall arrives for dm-1110 -> resume -> 0 message_replace writes & 0 WS send frames!
    ws.sent = [];
    let replaceCalls = 0;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_replace") replaceCalls += 1;
      return next();
    };
    let releaseRetryEnc!: () => void;
    let enteredRetryEncResolve!: () => void;
    const enteredRetryEnc = new Promise<void>((r) => { enteredRetryEncResolve = r; });
    const origEnc = pgp.encryptFor;
    const encSpy = vi.spyOn(pgp, "encryptFor").mockImplementationOnce(async (encoded, pub) => {
      enteredRetryEncResolve();
      await new Promise<void>((r) => { releaseRetryEnc = r; });
      return origEnc(encoded, pub);
    });

    const dmOrig1110 = getStore().messages[String(bob.id)].find((m) => m.id === 1110)!;
    const retryP = getStore().retryAction(dmOrig1110, 1111).catch((e) => e as Error);
    await enteredRetryEnc;

    // While retry C is paused in encryption, Alice sends and confirms a recall on dm-1110!
    await act(async () => {
      await getStore().sendMessage(bob, encodeMessageAction({ type: "recall", targetMsgId: "dm-1110", targetSender: myFpr }));
    });
    const recallFrame = ws.sent.find((f) => f.type === "send")!;
    const recallMsgId = String(recallFrame.msg_id);
    await act(async () => {
      ws.emit({ type: "sent_ack", msg_id: recallMsgId, to: bobFpr, queued: false });
    });
    await waitFor(() => expect(getStore().messages[String(bob.id)].find((m) => m.id === 1110)?.actions?.recalled).toBe(true));

    // Reset sent frames and resume paused retry C -> MUST abort BEFORE message_replace and BEFORE ws.send!
    ws.sent = [];
    replaceCalls = 0;
    releaseRetryEnc();
    const retryErr = await retryP;
    encSpy.mockRestore();
    invokeInterceptor = null;
    expect(retryErr).toBeInstanceOf(Error);
    expect((retryErr as Error).message).toMatch(/已撤回|已失效/);
    expect(replaceCalls).toBe(0);
    expect(ws.sent.filter((f) => f.type === "send")).toHaveLength(0);
  });

  it("R4-7 & Polish #3: corrupted independent hidden key preserves legacy combined hidden backup on sort writes, and queued resetCorruptedPreferences does not wipe freshly recovered hidden prefs", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });
    await act(async () => {
      await getStore().sendMessage(bob, "重要隐藏消息R47");
    });
    const secretRow = getStore().messages[String(bob.id)][0];
    const canonicalKey = localMessageKey(secretRow);
    const spacedKey = canonicalKey.replace(/,/g, " , ");

    // Seed legacy CONVERSATION_PREFS containing valid spaced hidden tuple + CORRUPTED HIDDEN_MESSAGES_PREFS ("not-a-message-key")
    const legacyCombinedEnc = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({ pinned: [], archived: [], hidden: [spacedKey] }),
      "pigeon_conversation_prefs_v1",
    );
    const badHiddenEnc = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({ hidden: ["not-a-message-key"] }),
      "pigeon_hidden_messages_v1",
    );
    const validHiddenEnc = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({ hidden: [spacedKey] }),
      "pigeon_hidden_messages_v1",
    );
    mock.db.settings.set("pigeon_conversation_prefs_v1", legacyCombinedEnc);
    mock.db.settings.set("pigeon_hidden_messages_v1", badHiddenEnc);

    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(getStore().hiddenPrefsCorrupted).toBe(true);
    expect(getStore().sortPrefsCorrupted).toBe(false);
    expect(getStore().messages[String(bob.id)] ?? []).toHaveLength(0);

    // Sort write (pin) while hidden is corrupted MUST preserve legacy hidden backup inside pigeon_conversation_prefs_v1 AND NOT touch badHiddenEnc!
    await act(async () => {
      await getStore().setConversationPreference("pinned", `chat:${bob.id}`, true);
    });
    expect(mock.db.settings.get("pigeon_hidden_messages_v1")).toBe(badHiddenEnc);
    const updatedSortPlain = await pqSession.decryptLocalStringWithSession(
      null,
      mock.db.settings.get("pigeon_conversation_prefs_v1")!,
      "pigeon_conversation_prefs_v1",
      { allowLegacyPlaintext: false },
    );
    const updatedSortJson = JSON.parse(updatedSortPlain) as { pinned: string[]; hidden?: string[] };
    expect(updatedSortJson.pinned).toContain(`chat:${bob.id}`);
    expect(updatedSortJson.hidden).toEqual([canonicalKey]);

    // Polish #3: Recover valid hidden key and enqueue retryLoad followed immediately by queued resetCorruptedPreferences("hidden") ->
    // reset MUST re-check hiddenPrefsCorruptedRef inside queue and REFUSE to wipe freshly recovered hidden set!
    mock.db.settings.set("pigeon_hidden_messages_v1", validHiddenEnc);
    await act(async () => {
      const p1 = getStore().retryLoadConversationPreferences();
      const p2 = getStore().resetCorruptedPreferences("hidden");
      await Promise.all([p1, p2]);
    });
    expect(getStore().hiddenPrefsCorrupted).toBe(false);
    expect(getStore().conversationPreferences.hidden.has(canonicalKey)).toBe(true);
    expect(getStore().messages[String(bob.id)] ?? []).toHaveLength(0); // secretRow stays hidden!
  });

  it("R4-8: bidirectional mutual exclusion between hideLocalMessage and slow retryMessage/replaceUndeliveredMessage prevents hidden content from reappearing", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.test", passphrase: PASS, curve: "curve25519" });
    });
    let bob!: Contact;
    await act(async () => {
      bob = await getStore().addContactFromKey(bobId.publicKey, "Bob");
    });
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    mock.db.messages.push({
      id: 1201,
      contactId: bob.id,
      groupId: null,
      direction: "out",
      body: "并发隐藏冲突消息A",
      msgId: "r48-msg-1201",
      blocks: ["B1201"],
      signatureOk: true,
      status: "failed",
      senderFpr: myFpr,
      channel: "relay",
      createdAt: 1000,
    });
    mock.db.nextMsgId = 1250;
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    await connectAndAuthRelay(getStore);

    // Direction A: slow retry paused in pgp.encryptFor -> hideLocalMessage MUST be rejected by shared row lock!
    const origEnc = pgp.encryptFor;
    let releaseRetry!: () => void;
    let retryPausedResolve!: () => void;
    const retryPaused = new Promise<void>((r) => { retryPausedResolve = r; });
    const encSpy = vi.spyOn(pgp, "encryptFor").mockImplementationOnce(async (encoded, pub) => {
      retryPausedResolve();
      await new Promise<void>((r) => { releaseRetry = r; });
      return origEnc(encoded, pub);
    });
    const msg1201 = getStore().messages[String(bob.id)].find((m) => m.id === 1201)!;
    const retryP = getStore().retryMessage(msg1201);
    await retryPaused;
    expect(getStore().busyMessageIds?.has(1201)).toBe(true);
    await expect(getStore().hideLocalMessage(msg1201)).rejects.toThrow(/正在重试或替换中/);
    releaseRetry();
    await act(async () => {
      await retryP;
    });
    encSpy.mockRestore();

    // Direction B: hideLocalMessage paused in settings_set -> BOTH retryMessage AND replaceUndeliveredMessage MUST be rejected!
    // Mark the newly replaced message failed first
    const curRow = getStore().messages[String(bob.id)][0];
    mock.db.messages.find((m) => m.id === curRow.id)!.status = "failed";
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    await connectAndAuthRelay(getStore);
    const failedRow = getStore().messages[String(bob.id)][0];

    let releaseHide!: () => void;
    let hidePausedResolve!: () => void;
    const hidePaused = new Promise<void>((r) => { hidePausedResolve = r; });
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "settings_set" && args?.key === "pigeon_hidden_messages_v1") {
        hidePausedResolve();
        await new Promise<void>((r) => { releaseHide = r; });
      }
      return next();
    };
    const hideP = getStore().hideLocalMessage(failedRow);
    await hidePaused;
    await expect(getStore().retryMessage(failedRow)).rejects.toThrow(/正在重试中|替换|删除/);
    const repDuringHide = await getStore().replaceUndeliveredMessage(failedRow, "替换试图复活B");
    expect(repDuringHide.outcome).toBe("rejected");
    releaseHide();
    await act(async () => {
      await hideP;
    });
    invokeInterceptor = null;

    // Reload -> hidden message NEVER reappears!
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    expect(getStore().messages[String(bob.id)]).toHaveLength(0);
  });

  it("R4-9a: strict per-(channel,endpointId) bucketing and mid-encrypt room endpoint version check", async () => {
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.test", passphrase: "" });
    const bobFpr = normalizeFpr(bobId.fingerprint);

    const roomSocketsByHost = new Map<string, FakeRelaySocket[]>();
    const roomSocketFactory = (wsUrl: string) => {
      const s = new FakeRelaySocket(wsUrl);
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
    const roomFetch: typeof fetch = async (input) => {
      const u = new URL(typeof input === "string" ? input : input.toString());
      if (u.pathname === "/health") {
        return new Response(
          JSON.stringify({ ok: true, kind: "pigeon-room", mode: "dm", room_name: u.host, requires_secret: false, transport: ["ws"] }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (u.pathname === "/api/challenge") {
        return new Response(JSON.stringify({ nonce: `ch-${u.host}` }), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      if (u.pathname === "/api/join") {
        return new Response(
          JSON.stringify({
            ok: true,
            status: "approved",
            token: `tok-${u.host}`,
            mode: "dm",
            room_name: u.host,
            members: [{ fpr: bobFpr, name: "Bob", pubkey: bobId.publicKey, role: "owner" }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "Content-Type": "application/json" } });
    };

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
    const { parseBlocks, assemble } = await import("../lib/envelope");

    const decodeReceiptIdsFromFrames = async (frames: Array<Record<string, unknown>>): Promise<string[]> => {
      await pgp.unlockIdentity(bobId.privateKey, "");
      const out: string[] = [];
      for (const f of frames) {
        const parsed = parseBlocks((f.blocks as string[]).join("\n\n"));
        const asm = assemble(parsed.blocks);
        expect(asm.complete && asm.binary).toBeTruthy();
        const dec = await pgp.decryptFrom(asm.binary!, alicePub);
        const txt = pgp.decodePgpContext(dec.text).text;
        const json = JSON.parse(txt.slice(txt.indexOf("{"))) as { msgIds: string[] };
        out.push(...json.msgIds);
      }
      await pgp.unlockIdentity(getStore().identity!.privateKey, PASS);
      return out;
    };

    const bringRoomOnline = async (host: string) => {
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
              { fingerprint: bobFpr, public_key: bobId.publicKey, role: "owner", online: true },
            ],
          },
          online: [myFpr, bobFpr],
        });
      });
      return ws;
    };

    // Join E1 room for Bob
    await act(async () => {
      await getStore().joinRoomEndpoint({ url: "https://rcpt-e1.example.test", secret: "", alias: "RcptE1", expectedPeerFpr: bobFpr });
    });
    const ep1 = getStore().roomEndpoints.find((e) => e.url.includes("rcpt-e1.example.test"))!;
    await bringRoomOnline("rcpt-e1.example.test");
    await waitFor(() => expect(getStore().roomRuntimes[ep1.id]?.status).toBe("online"));

    // Part (a): Mixed E1 room + relay inbound messages, E1 offline while relay online -> ONLY relay IDs sent over relay!
    const baseTs = Date.now() - 100_000;
    mock.db.messages.push(
      {
        id: 2001,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: "E1入站1",
        msgId: "r49-e1-1",
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "room",
        endpointId: ep1.id,
        createdAt: baseTs + 1,
      },
      {
        id: 2002,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: "Relay入站1",
        msgId: "r49-relay-1",
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "relay",
        endpointId: null,
        createdAt: baseTs + 2,
      },
    );
    mock.db.nextMsgId = 2100;
    roomSocketsByHost.clear();
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const wsRelayA = await connectAndAuthRelay(getStore);
    wsRelayA.sent = [];
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
    act(() => getStore().setView({ type: "chat", contactId: bob.id }));

    await waitFor(() => expect(wsRelayA.sent.filter((f) => f.type === "send")).toHaveLength(1), { timeout: 2500 });
    const relaySentIdsA = await decodeReceiptIdsFromFrames(wsRelayA.sent.filter((f) => f.type === "send"));
    expect(relaySentIdsA).toEqual(["r49-relay-1"]);
    expect(relaySentIdsA).not.toContain("r49-e1-1");

    // Part (b): Bring E1 online and change endpoint config version (updateRoomEndpoint) mid-encryption -> 0 frames on E1!
    const origEnc = pgp.encryptFor;
    let epVersionChangedResolve!: () => void;
    const epVersionChanged = new Promise<void>((r) => { epVersionChangedResolve = r; });
    const epVerSpy = vi.spyOn(pgp, "encryptFor").mockImplementationOnce(async (encoded, pub) => {
      await getStore().updateRoomEndpoint(ep1.id, { url: ep1.url, secret: "new-secret-v2" });
      const res = await origEnc(encoded, pub);
      epVersionChangedResolve();
      return res;
    });
    const wsE1 = await bringRoomOnline("rcpt-e1.example.test");
    wsE1.sent = [];
    await epVersionChanged;
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    epVerSpy.mockRestore();
    expect(wsE1.sent.filter((f) => f.type === "send")).toHaveLength(0);
  }, 20000);

  it("R4-9b & Section 5 R3-8: continuous prefix watermark across failure/throw/4-round exhaustion and deterministic mid-encrypt abort barriers", async () => {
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
    const origEnc = pgp.encryptFor;
    const decodeReceiptIdsFromFrames = async (frames: Array<Record<string, unknown>>): Promise<string[]> => {
      await pgp.unlockIdentity(bobId.privateKey, "");
      const out: string[] = [];
      for (const f of frames) {
        const parsed = parseBlocks((f.blocks as string[]).join("\n\n"));
        const asm = assemble(parsed.blocks);
        expect(asm.complete && asm.binary).toBeTruthy();
        const dec = await pgp.decryptFrom(asm.binary!, alicePub);
        const txt = pgp.decodePgpContext(dec.text).text;
        const json = JSON.parse(txt.slice(txt.indexOf("{"))) as { msgIds: string[] };
        out.push(...json.msgIds);
      }
      await pgp.unlockIdentity(getStore().identity!.privateKey, PASS);
      return out;
    };
    const awaitBarrier = <T,>(p: Promise<T>, stage: string, ms = 5000): Promise<T> =>
      Promise.race([
        p,
        new Promise<never>((_, rej) => setTimeout(() => rej(new Error(`R4-9b barrier timeout at stage: ${stage}`)), ms)),
      ]);
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
    // Establish initial empty watermark baseline before new inbound messages arrive
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    await waitFor(() => expect(mock.db.settings.get("pigeon_read_receipt_watermarks_v1")).toBeTruthy());

    // Part (c1): Two ascending relay chunks (68 msgs: 64 + 4), Chunk 1 send() === false ->
    //            Chunk 2 MUST NOT send and watermark MUST NOT jump over Chunk 1!
    act(() => getStore().setView(null));
    const tsC = Date.now() + 10_000;
    for (let i = 1; i <= 68; i++) {
      mock.db.messages.push({
        id: mock.db.nextMsgId++,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: `分批消息-${i}`,
        msgId: `r49-c1-${i}`,
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "relay",
        endpointId: null,
        createdAt: tsC + i,
      });
    }
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const wsC1 = await connectAndAuthRelay(getStore);
    wsC1.sent = [];
    let c1SendAttemptedResolve!: () => void;
    const c1SendAttempted = new Promise<void>((r) => { c1SendAttemptedResolve = r; });
    const sendFailChunk1Spy = vi.spyOn(RelayClient.prototype, "send").mockImplementation(() => {
      c1SendAttemptedResolve();
      return false;
    });
    act(() => getStore().setView({ type: "chat", contactId: bob.id }));
    await awaitBarrier(c1SendAttempted, "c1SendAttempted");
    await act(async () => {
      await new Promise((r) => setTimeout(r, 30));
    });
    expect(sendFailChunk1Spy).toHaveBeenCalledTimes(1);
    sendFailChunk1Spy.mockRestore();
    expect(wsC1.sent.filter((f) => f.type === "send")).toHaveLength(0);

    // Reload -> Chunk 1 (r49-c1-1..64) MUST STILL be eligible! Now let Chunk 1 succeed and make Chunk 2 encryption throw!
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const wsC2 = await connectAndAuthRelay(getStore);
    wsC2.sent = [];
    let chunkEncCalls = 0;
    let c2WmSavedResolve!: () => void;
    const c2WmSaved = new Promise<void>((r) => { c2WmSavedResolve = r; });
    invokeInterceptor = async (cmd, args, next) => {
      const res = await next();
      if (cmd === "settings_set" && args?.key === "pigeon_read_receipt_watermarks_v1") {
        c2WmSavedResolve();
      }
      return res;
    };
    const throwChunk2Spy = vi.spyOn(pgp, "encryptFor").mockImplementation(async (encoded, pub) => {
      chunkEncCalls += 1;
      if (chunkEncCalls === 2) {
        throw new Error("模拟第2批加密失败");
      }
      return origEnc(encoded, pub);
    });
    act(() => getStore().setView({ type: "chat", contactId: bob.id }));
    await awaitBarrier(c2WmSaved, "c2WmSaved");
    throwChunk2Spy.mockRestore();
    invokeInterceptor = null;
    // Chunk 1 sent (64 IDs), Chunk 2 threw -> finally STILL persisted Chunk 1 contiguous prefix watermark!
    expect(wsC2.sent.filter((f) => f.type === "send")).toHaveLength(1);
    const c2FirstIds = await decodeReceiptIdsFromFrames(wsC2.sent.filter((f) => f.type === "send"));
    expect(c2FirstIds).toHaveLength(64);
    expect(c2FirstIds[0]).toBe("r49-c1-1");
    expect(c2FirstIds[63]).toBe("r49-c1-64");

    // Reload again -> Chunk 1 (1..64) NOT resent; ONLY Chunk 2 (65..68) is sent!
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const wsC3 = await connectAndAuthRelay(getStore);
    wsC3.sent = [];
    act(() => getStore().setView({ type: "chat", contactId: bob.id }));
    await waitFor(() => expect(wsC3.sent.filter((f) => f.type === "send")).toHaveLength(1), { timeout: 2500 });
    const c3OnlyChunk2Ids = await decodeReceiptIdsFromFrames(wsC3.sent.filter((f) => f.type === "send"));
    expect(c3OnlyChunk2Ids).toEqual(["r49-c1-65", "r49-c1-66", "r49-c1-67", "r49-c1-68"]);

    // Part (c3): 4-round shrink exhaustion with remaining eligible IDs -> 0 packets sent, watermark NOT advanced!
    act(() => getStore().setView(null));
    const tsEx = Date.now() + 50_000;
    for (let i = 1; i <= 6; i++) {
      mock.db.messages.push({
        id: mock.db.nextMsgId++,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: `耗尽测试-${i}`,
        msgId: `r49-ex-${i}`,
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "relay",
        endpointId: null,
        createdAt: tsEx + i,
      });
    }
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const wsEx = await connectAndAuthRelay(getStore);
    wsEx.sent = [];
    let exRound = 0;
    let exSettledResolve!: () => void;
    const exSettled = new Promise<void>((r) => { exSettledResolve = r; });
    const exSpy = vi.spyOn(pgp, "encryptFor").mockImplementation(async (encoded, pub) => {
      exRound += 1;
      const toHide = getStore().messages[String(bob.id)].find((m) => m.msgId === `r49-ex-${exRound}`);
      if (toHide) {
        await getStore().hideLocalMessage(toHide);
      }
      const res = await origEnc(encoded, pub);
      if (exRound === 4) exSettledResolve();
      return res;
    });
    act(() => getStore().setView({ type: "chat", contactId: bob.id }));
    await awaitBarrier(exSettled, "exSettled");
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    exSpy.mockRestore();
    expect(exRound).toBe(4);
    expect(wsEx.sent.filter((f) => f.type === "send")).toHaveLength(0);

    // Part (d): Deterministic mid-encrypt abort barriers for view switch, toggle off, and contact revocation (0 frames!)
    const abortScenarios: Array<{ name: string; trigger: () => Promise<void> | void }> = [
      {
        name: "view-switch",
        trigger: () => {
          act(() => getStore().setView(null));
        },
      },
      {
        name: "read-receipts-off",
        trigger: async () => {
          await act(async () => {
            await getStore().setSetting("readReceipts", false);
          });
        },
      },
      {
        name: "hidden-prefs-corrupted",
        trigger: async () => {
          mock.db.settings.set("pigeon_hidden_messages_v1", "pgloc2:corrupted-mid-encrypt");
          await act(async () => {
            await getStore().retryLoadConversationPreferences();
          });
        },
      },
    ];
    for (const sc of abortScenarios) {
      if (sc.name !== "hidden-prefs-corrupted") {
        // Restore clean hidden prefs after corruption scenario if needed
      }
      await act(async () => {
        await getStore().setSetting("readReceipts", true);
      });
      act(() => getStore().setView(null));
      mock.db.messages.push({
        id: mock.db.nextMsgId++,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: `中止场景-${sc.name}`,
        msgId: `r49-abort-${sc.name}`,
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "relay",
        endpointId: null,
        createdAt: Date.now() + 100_000,
      });
      act(() => getStore().lock());
      await act(async () => {
        await getStore().unlock(PASS);
      });
      const wsAb = await connectAndAuthRelay(getStore);
      wsAb.sent = [];
      let doneBarrierResolve!: () => void;
      const doneBarrier = new Promise<void>((r) => { doneBarrierResolve = r; });
      const abSpy = vi.spyOn(pgp, "encryptFor").mockImplementationOnce(async (encoded, pub) => {
        await sc.trigger();
        const res = await origEnc(encoded, pub);
        doneBarrierResolve();
        return res;
      });
      act(() => getStore().setView({ type: "chat", contactId: bob.id }));
      await awaitBarrier(doneBarrier, `abort:${sc.name}`);
      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });
      abSpy.mockRestore();
      expect(wsAb.sent.filter((f) => f.type === "send"), sc.name).toHaveLength(0);
    }

    // Restore clean hidden prefs after hidden-prefs-corrupted scenario before d3 & d4
    mock.db.settings.delete("pigeon_hidden_messages_v1");

    // Part (d3): Mid-encryption inbound recall shrinks chunk -> old packet discarded, only surviving ID re-encrypted and sent!
    const { splitMessageForNetwork, DEFAULT_RELAY_BLOCK_LIMITS } = await import("../lib/envelope");
    const myFprR49 = normalizeFpr(getStore().identity!.fingerprint);
    await pgp.unlockIdentity(bobId.privateKey, "");
    const recallMsgId = "bob-mid-recall-act-1";
    const recallEncoded = pgp.encodePgpContext({
      text: encodeMessageAction({ type: "recall", targetMsgId: "r49-mid-rec-1", targetSender: bobFpr }),
      from: bobFpr,
      roomId: `relay-dm:${[bobFpr, myFprR49].sort().join(":")}`,
      msgId: recallMsgId,
      recipients: [myFprR49],
      ts: Date.now(),
    });
    const recallBin = await pgp.encryptFor(recallEncoded, alicePub);
    const recallBlocks = splitMessageForNetwork(recallBin, DEFAULT_RELAY_BLOCK_LIMITS, {
      preferredChunkSize: 800,
      msgId: recallMsgId,
    }).map((b) => b.text);
    await pgp.unlockIdentity(getStore().identity!.privateKey, PASS);

    const tsRec = Date.now() + 120_000;
    mock.db.messages.push(
      {
        id: mock.db.nextMsgId++,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: "中途将被撤回1",
        msgId: "r49-mid-rec-1",
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "relay",
        endpointId: null,
        createdAt: tsRec + 1,
      },
      {
        id: mock.db.nextMsgId++,
        contactId: bob.id,
        groupId: null,
        direction: "in",
        body: "中途保留2",
        msgId: "r49-mid-rec-2",
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bobFpr,
        channel: "relay",
        endpointId: null,
        createdAt: tsRec + 2,
      },
    );
    act(() => getStore().setView(null));
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const wsRec = await connectAndAuthRelay(getStore);
    wsRec.sent = [];
    let midRecallInjected = false;
    const recEncSpy = vi.spyOn(pgp, "encryptFor").mockImplementation(async (encoded, pub) => {
      if (!midRecallInjected && pgp.decodePgpContext(encoded).text.includes("r49-mid-rec-1")) {
        midRecallInjected = true;
        wsRec.emit({
          type: "message",
          queue_id: 99001,
          from: bobFpr,
          group_id: null,
          msg_id: recallMsgId,
          blocks: recallBlocks,
          created_at: Date.now(),
        });
        await waitFor(() =>
          expect(
            getStore().messages[String(bob.id)].find((m) => m.msgId === "r49-mid-rec-1")?.actions?.recalled,
          ).toBe(true),
        );
      }
      return origEnc(encoded, pub);
    });
    act(() => getStore().setView({ type: "chat", contactId: bob.id }));
    await waitFor(() => expect(wsRec.sent.filter((f) => f.type === "send")).toHaveLength(1), { timeout: 3000 });
    recEncSpy.mockRestore();
    const recSentIds = await decodeReceiptIdsFromFrames(wsRec.sent.filter((f) => f.type === "send"));
    expect(midRecallInjected).toBe(true);
    expect(recSentIds).toContain("r49-mid-rec-2");
    expect(recSentIds).not.toContain("r49-mid-rec-1");

    // Part (d4): Contact revocation mid-encrypt (bundle-v2 PQ seal path) -> 0 frames!
    await act(async () => {
      await getStore().setSetting("readReceipts", true);
    });
    const carolId = await pgp.generateIdentity({ name: "Carol", email: "carol@example.test", passphrase: "" });
    const carolFpr = normalizeFpr(carolId.fingerprint);
    const carolBundle = await buildSignedBundle(
      { pgpPublic: carolId.publicKey, pgpFpr: carolFpr, keyring: createKeyring() },
      (payload) => pgp.signDetachedWithPrivateKeyB64(payload, carolId.privateKey, ""),
    );
    let carol!: Contact;
    await act(async () => {
      carol = await getStore().addContactFromKey(JSON.stringify(carolBundle), "Carol");
      await getStore().createOrg("R49TestOrg");
      await getStore().issueCertTo(carol.id, "member");
    });
    act(() => getStore().setView(null));
    mock.db.messages.push({
      id: mock.db.nextMsgId++,
      contactId: carol.id,
      groupId: null,
      direction: "in",
      body: "中止场景-contact-revoked",
      msgId: "r49-abort-contact-revoked",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: carolFpr,
      channel: "relay",
      endpointId: null,
      createdAt: Date.now() + 150_000,
    });
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock(PASS);
    });
    const wsRev = await connectAndAuthRelay(getStore);
    wsRev.sent = [];
    const origSeal = pqSession.sealV2WithActive;
    let revBarrierResolve!: () => void;
    const revBarrier = new Promise<void>((r) => { revBarrierResolve = r; });
    const sealRevSpy = vi.spyOn(pqSession, "sealV2WithActive").mockImplementationOnce(async (...args) => {
      await act(async () => {
        await getStore().revokeContact(carol.id, "密钥泄露");
      });
      const res = await origSeal(...args);
      revBarrierResolve();
      return res;
    });
    act(() => getStore().setView({ type: "chat", contactId: carol.id }));
    await awaitBarrier(revBarrier, "abort:contact-revoked");
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    sealRevSpy.mockRestore();
    expect(getStore().contactSecurity(carol.id).revoked).toMatchObject({ reason: "密钥泄露" });
    expect(wsRev.sent.filter((f) => f.type === "send"), "contact-revoked").toHaveLength(0);
  }, 45000);
});
