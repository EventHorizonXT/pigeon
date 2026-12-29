import { afterEach, describe, expect, it, vi } from "vitest";
import { buildSignedBundle, createKeyring, normalizeFpr } from "../lib/bundle";
import type { ContactSyncClockEntry } from "../lib/deviceSync";
import { encodeAttachmentMessage, parseAttachmentMessage } from "../lib/fileTransfer";
import {
  HISTORY_SESSION_TTL_MS,
  generateHistorySessionId,
  type HistoryBatchPayload,
  type HistoryDonePayload,
  type HistorySyncPayload,
  type IncomingHistorySyncState,
  type OutgoingHistorySyncState,
} from "../lib/historySync";
import {
  createHistorySyncController,
  type HistorySyncIncomingContext,
  type HistorySyncRelayClient,
} from "../lib/historySyncController";
import { LOCAL_ENC_PREFIX } from "../lib/localCrypto";
import type { ReadWatermarkMap } from "../lib/messageOrdering";
import * as pgp from "../lib/pgp";
import type { Contact, Group, Message } from "../lib/types";

const MY_FPR = "1".repeat(40);
const PEER_A_FPR = "a".repeat(40);
const PEER_B_FPR = "b".repeat(40);
const PEER_C_FPR = "c".repeat(40);
const DEV_SELF = "dev_self_0001";
const DEV_PEER = "dev_peer_0002";

function makeMutex() {
  let chain: Promise<unknown> = Promise.resolve();
  return <T,>(fn: () => Promise<T>): Promise<T> => {
    const run = chain.then(fn, fn);
    chain = run.catch(() => {});
    return run;
  };
}

function makePerKeyLock() {
  const chains = new Map<string, Promise<unknown>>();
  return <T,>(key: string, fn: () => Promise<T>): Promise<T> => {
    const prev = chains.get(key) ?? Promise.resolve();
    const run = prev.then(fn, fn);
    const tail = run.then(
      () => undefined,
      () => undefined,
    );
    chains.set(key, tail);
    void tail.then(() => {
      if (chains.get(key) === tail) chains.delete(key);
    });
    return run;
  };
}

async function makeSignedBundle(name: string, kr = createKeyring(), gen?: number) {
  const id = await pgp.generateIdentity({ name, email: `${name}@example.test`, passphrase: "" });
  const bundle = await buildSignedBundle(
    {
      pgpPublic: id.publicKey,
      pgpFpr: id.fingerprint,
      keyring: kr,
      ...(gen !== undefined ? { gen } : {}),
    },
    (payload) => pgp.signDetachedWithPrivateKeyB64(payload, id.privateKey, ""),
  );
  return { fpr: normalizeFpr(id.fingerprint), armor: id.publicKey, privateKey: id.privateKey, kr, bundle, json: JSON.stringify(bundle) };
}

async function makePgpPeer(name: string): Promise<{ fpr: string; armor: string }> {
  const id = await pgp.generateIdentity({ name, email: `${name}@example.test`, passphrase: "" });
  return { fpr: normalizeFpr(id.fingerprint), armor: id.publicKey };
}

function makeRelayClient(opts?: {
  connGen?: number;
  autoAck?: boolean;
  onSyncSend?: (msgId: string, blocks: string[], targetDeviceId: string) => boolean;
  onAck?: (queueIds: number[]) => void;
}) {
  const sent: Array<{ msgId: string; payload: HistorySyncPayload; targetDeviceId: string }> = [];
  const ackedQueueIds: number[] = [];
  let connGen = opts?.connGen ?? 1;
  const client: HistorySyncRelayClient = {
    status: "online",
    getConnectionGen: () => connGen,
    syncSend: (msgId, blocks, targetDeviceId) => {
      const payload = JSON.parse(blocks[0]) as HistorySyncPayload;
      sent.push({ msgId, payload, targetDeviceId });
      if (opts?.onSyncSend) return opts.onSyncSend(msgId, blocks, targetDeviceId);
      return true;
    },
    ack: (queueIds) => {
      ackedQueueIds.push(...queueIds);
      opts?.onAck?.(queueIds);
    },
  };
  return {
    client,
    sent,
    ackedQueueIds,
    setConnGen: (next: number) => {
      connGen = next;
    },
  };
}

function setupHarness(relay = makeRelayClient()) {
  let epoch = 1;
  let writeToken: number | null = 1;
  let wsEpoch = "ws-1";
  let myFpr = MY_FPR;
  let myDeviceId = DEV_SELF;
  let cryptoReady = true;
  let deviceSyncEnabled = true;

  let contacts: Contact[] = [];
  let uiContacts: Contact[] = [];
  let groups: Group[] = [];
  let uiGroups: Group[] = [];
  let dbMessages: Message[] = [];
  let nextContactId = 1;
  let nextMsgId = 1;
  let clockMap = new Map<string, ContactSyncClockEntry>();
  let clockVersion = 0;
  let roomBoundDms = new Set<string>();
  let roomBoundGroups = new Set<string>();
  let watermarks: ReadWatermarkMap = {};
  const historySyncedIds = new Set<number>();
  const insertedUiMessages: Message[] = [];
  const drainedContacts: string[] = [];
  const events: string[] = [];
  const callLog: string[] = [];

  let incomingState: IncomingHistorySyncState | null = null;
  let outgoingState: OutgoingHistorySyncState | null = null;

  let messageAddHook: ((msg: Omit<Message, "id">) => Promise<{ inserted: boolean; message?: Message }> | null) | null =
    null;
  let contactsListHook: (() => Promise<Contact[]>) | null = null;
  let sealHook: ((payload: HistorySyncPayload) => Promise<void>) | null = null;

  const ctrl = createHistorySyncController({
    session: {
      getIdentity: () => ({
        myFpr,
        myDeviceId,
        myDeviceName: "MyDevice",
        startEpoch: epoch,
        wsEpoch,
        writeToken,
      }),
      isCryptoReady: () => cryptoReady,
      getRelay: () => ({ client: relay.client, deviceSyncEnabled }),
      getPadSealedMessages: () => true,
      getMyBundle: async () => ({} as never),
      sealAndSplit: async ({ payload }) => {
        if (sealHook) await sealHook(payload);
        callLog.push(`emit:${payload.kind}`);
        return [JSON.stringify(payload)];
      },
      inspectPgpPublicKey: (armor) => pgp.inspectPublicKey(armor),
      encryptMessageBody: async (plain) => plain,
      decryptMessageRows: async (rows) => rows,
    },
    storage: {
      contactsList: async () => {
        if (contactsListHook) return contactsListHook();
        return [...contacts];
      },
      contactAdd: async (c) => {
        const created: Contact = { id: nextContactId++, ...c };
        contacts = [...contacts, created];
        return created;
      },
      contactUpdate: async (c) => {
        contacts = contacts.map((x) => (x.id === c.id ? c : x));
        return c;
      },
      groupsList: async () => [...groups],
      groupUpsert: async (g) => {
        groups = [...groups.filter((x) => x.id !== g.id), g];
        return g;
      },
      messagesList: async (contactId) => dbMessages.filter((m) => m.contactId === contactId),
      messagesListByGroup: async (groupId) => dbMessages.filter((m) => m.groupId === groupId),
      messageAddIfAbsent: async (msg) => {
        callLog.push(`db:add:${msg.msgId}`);
        if (messageAddHook) {
          const overridden = await messageAddHook(msg);
          if (overridden) {
            if (overridden.inserted && overridden.message) {
              dbMessages = [...dbMessages, overridden.message];
            }
            return {
              inserted: overridden.inserted,
              message: overridden.message ?? { id: 0, ...msg },
            };
          }
        }
        const existing = dbMessages.find(
          (x) => x.msgId === msg.msgId && x.contactId === msg.contactId && x.groupId === msg.groupId,
        );
        if (existing) return { inserted: false, message: existing };
        const created: Message = { id: nextMsgId++, ...msg };
        dbMessages = [...dbMessages, created];
        return { inserted: true, message: created };
      },
      settingsSet: async () => undefined,
      withContactFprLock: makePerKeyLock(),
      withContactClockWriteLock: makeMutex(),
      getContactClockMap: () => clockMap,
      setContactClockMap: (next) => {
        clockMap = next;
        clockVersion += 1;
      },
      getContactClockVersion: () => clockVersion,
      buildEncryptedContactClockEntry: async () => ({ key: "contact_sync_clock_v1", value: "enc" }),
      isRoomBoundDmFpr: (fpr) => roomBoundDms.has(normalizeFpr(fpr)),
      isRoomBoundGroupId: (gid) => roomBoundGroups.has(gid.toLowerCase()),
      getReadWatermarks: () => watermarks,
      commitReadWatermarks: (next) => {
        watermarks = next;
      },
    },
    ui: {
      getContacts: () => uiContacts,
      setContacts: (next) => {
        uiContacts = next;
      },
      getGroups: () => uiGroups,
      setGroups: (next) => {
        uiGroups = next;
      },
      syncUnverifiedGroupIds: () => {},
      ensureMessageBucket: () => {},
      insertMessageSorted: (_k, msg) => {
        insertedUiMessages.push(msg);
      },
      markHistorySyncedMessageId: (id) => {
        historySyncedIds.add(id);
      },
      setIncomingState: (updater) => {
        incomingState = typeof updater === "function" ? updater(incomingState) : updater;
      },
      setOutgoingState: (updater) => {
        outgoingState = typeof updater === "function" ? updater(outgoingState) : updater;
      },
      drainPendingForContact: (fpr) => {
        drainedContacts.push(fpr);
      },
      toast: (text) => {
        events.push(text);
      },
    },
    timers: {
      batchPacingMs: 0,
      relayAckTimeoutMs: 500,
      batchAckTimeoutMs: 500,
    },
  });

  const makeCtx = (overrides?: Partial<HistorySyncIncomingContext>): HistorySyncIncomingContext => ({
    boundClient: relay.client,
    startConnGen: relay.client.getConnectionGen(),
    startEpoch: epoch,
    writeToken,
    isCurrent: () => relay.client.status === "online" && relay.client.getConnectionGen() === (overrides?.startConnGen ?? 1),
    ...overrides,
  });

  async function flushBatchQueue() {
    await vi.waitFor(
      () => new Promise<void>((r) => setTimeout(r, 15)),
      { timeout: 2000 },
    );
  }
  async function waitUntil(pred: () => boolean, timeoutMs = 3000) {
    const start = Date.now();
    while (!pred()) {
      if (Date.now() - start > timeoutMs) {
        throw new Error("Timed out waiting for condition");
      }
      await new Promise((r) => setTimeout(r, 10));
    }
  }

  return {
    ctrl,
    relay,
    callLog,
    historySyncedIds,
    insertedUiMessages,
    drainedContacts,
    events,
    makeCtx,
    flushBatchQueue,
    waitUntil,
    getIncomingState: () => incomingState,
    getOutgoingState: () => outgoingState,
    getContacts: () => uiContacts,
    setContacts: (v: Contact[]) => {
      contacts = [...v];
      uiContacts = [...v];
    },
    getGroups: () => uiGroups,
    setGroups: (v: Group[]) => {
      groups = [...v];
      uiGroups = [...v];
    },
    getDbMessages: () => dbMessages,
    setDbMessages: (v: Message[]) => {
      dbMessages = v;
    },
    getWatermarks: () => watermarks,
    setClockMap: (m: Map<string, ContactSyncClockEntry>) => {
      clockMap = m;
      clockVersion += 1;
    },
    bumpClockVersion: () => {
      clockVersion += 1;
    },
    setRoomBoundDms: (s: Set<string>) => {
      roomBoundDms = s;
    },
    setRoomBoundGroups: (s: Set<string>) => {
      roomBoundGroups = s;
    },
    setEpoch: (e: number) => {
      epoch = e;
    },
    setWriteToken: (t: number | null) => {
      writeToken = t;
    },
    setDeviceSyncEnabled: (v: boolean) => {
      deviceSyncEnabled = v;
    },
    setCryptoReady: (v: boolean) => {
      cryptoReady = v;
    },
    setMessageAddHook: (fn: typeof messageAddHook) => {
      messageAddHook = fn;
    },
    setContactsListHook: (fn: typeof contactsListHook) => {
      contactsListHook = fn;
    },
    setSealHook: (fn: typeof sealHook) => {
      sealHook = fn;
    },
    setMyFpr: (fpr: string) => {
      myFpr = fpr;
    },
  };
}

afterEach(() => {
  vi.useRealTimers();
});

describe("historySyncController — 快照构建、跨身份与墓碑隔离", () => {
  it("旧弹窗操作不能批准、拒绝、取消或关闭另一设备的新同步请求", async () => {
    const h = setupHarness();
    const old = generateHistorySessionId();
    const current = generateHistorySessionId();
    const request = (sessionId: string) => h.ctrl.handlePayload({
      v: 1, kind: "pigeon-history-req", sessionId, fromDeviceId: DEV_PEER, toDeviceId: DEV_SELF,
      requesterName: "NewDevice", createdAt: Date.now(), expiresAt: Date.now() + HISTORY_SESSION_TTL_MS,
    }, DEV_PEER, 1, h.makeCtx());
    await request(old);
    await h.ctrl.rejectSync("denied", old);
    expect(h.getIncomingState()?.phase).toBe("rejected");
    const building = request(current);
    h.ctrl.dismissModal("responder", old);
    await building;
    await h.ctrl.approveSync(old);
    await h.ctrl.rejectSync("denied", old);
    await h.ctrl.cancelSync("responder", old);
    h.ctrl.dismissModal("responder", old);
    expect(h.getIncomingState()).toMatchObject({ sessionId: current, phase: "awaiting_approval" });
    await h.ctrl.cancelSync("responder", current);
    expect(h.getIncomingState()?.phase).toBe("cancelled");
    h.ctrl.dismissModal("responder", current);
    expect(h.getIncomingState()).toBeNull();
  });

  it("excludes self, deleted contacts, room groups/messages, ambiguous room-bound DM messages, and undecrypted rows", async () => {
    const h = setupHarness();
    h.setContacts([
      { id: 1, name: "Self", fingerprint: MY_FPR, publicKey: "pub", verified: true, createdAt: 1 },
      { id: 2, name: "Deleted", fingerprint: PEER_A_FPR, publicKey: "pub", verified: true, createdAt: 1 },
      { id: 3, name: "Alive", fingerprint: PEER_B_FPR, publicKey: "pub", verified: true, createdAt: 100 },
    ]);
    h.setClockMap(
      new Map([
        [PEER_A_FPR, { lastUpdatedAt: 100, deletedAt: 200 }],
        [PEER_B_FPR, { lastUpdatedAt: 500 }],
      ]),
    );
    h.setRoomBoundDms(new Set([PEER_B_FPR]));
    h.setRoomBoundGroups(new Set(["g_room1"]));
    h.setGroups([
      { id: "g_room1", name: "Room", creator: MY_FPR, members: [MY_FPR], createdAt: 1 },
      { id: "g_relay1", name: "Relay", creator: MY_FPR, members: [MY_FPR, PEER_B_FPR], createdAt: 2 },
    ]);
    const attBody = encodeAttachmentMessage({
      fileId: "aabbccddeeff0011",
      name: "f.png",
      mime: "image/png",
      size: 12,
      sha256: "0".repeat(64),
      totalChunks: 1,
    });
    h.setDbMessages([
      { id: 1, contactId: 3, groupId: null, direction: "out", body: "room msg", msgId: "m-room", blocks: [], signatureOk: true, status: "sent", senderFpr: MY_FPR, channel: "room", createdAt: 10 },
      { id: 2, contactId: 3, groupId: null, direction: "out", body: "ambiguous", msgId: "m-null", blocks: [], signatureOk: true, status: "sent", senderFpr: MY_FPR, channel: null, createdAt: 11 },
      { id: 3, contactId: 3, groupId: null, direction: "out", body: `${LOCAL_ENC_PREFIX}abc`, msgId: "m-enc", blocks: [], signatureOk: true, status: "sent", senderFpr: MY_FPR, channel: "relay", createdAt: 12 },
      { id: 4, contactId: 3, groupId: null, direction: "out", body: attBody, msgId: "m-relay", blocks: [], signatureOk: true, status: "sent", senderFpr: MY_FPR, channel: "relay", createdAt: 13 },
      { id: 5, contactId: null, groupId: "g_relay1", direction: "in", body: "group ok", msgId: "m-grp", blocks: [], signatureOk: true, status: "sent", senderFpr: PEER_B_FPR, channel: "relay", createdAt: 14 },
    ]);

    const snap = await h.ctrl.buildSnapshot(generateHistorySessionId(), DEV_PEER, DEV_SELF, () => true);
    expect(snap).not.toBeNull();
    expect(snap!.totalContacts).toBe(1);
    expect(snap!.totalGroups).toBe(1);
    expect(snap!.totalMessages).toBe(2);
    const msgs = snap!.batches.flatMap((b) => b.messages ?? []);
    expect(msgs.map((m) => m.msgId)).toEqual(["m-relay", "m-grp"]);
  });

  it("retries snapshot contact+clock capture when clock version changes and falls back to locked capture", async () => {
    const h = setupHarness();
    h.setContacts([{ id: 1, name: "Peer", fingerprint: PEER_B_FPR, publicKey: "pub", verified: true, createdAt: 10 }]);
    let reads = 0;
    h.setContactsListHook(async () => {
      reads += 1;
      if (reads <= 5) {
        h.bumpClockVersion();
      }
      return h.getContacts();
    });
    const snap = await h.ctrl.buildSnapshot(generateHistorySessionId(), DEV_PEER, DEV_SELF, () => true);
    expect(snap).not.toBeNull();
    expect(reads).toBe(6);
    expect(snap!.totalContacts).toBe(1);
  });

  it("aborts emitPayload if session is cancelled/switched while sealing (P1-08)", async () => {
    const h = setupHarness();
    h.setSealHook(async () => {
      h.setEpoch(99);
    });
    const res = await h.ctrl.emitPayload(DEV_PEER, generateHistorySessionId(), {
      v: 1,
      kind: "pigeon-history-cancel",
      sessionId: generateHistorySessionId(),
      fromDeviceId: DEV_SELF,
      toDeviceId: DEV_PEER,
    });
    expect(res.ok).toBe(false);
    expect(h.relay.sent.length).toBe(0);
  });
});

describe("historySyncController — 统计、syncedMessageIds、重复、墓碑与 ACK 顺序", () => {
  it("tracks skippedGroups, failedContacts, failedMessages, and writes syncedMessageIds only on done", async () => {
    const peerOk = await makePgpPeer("peerok");
    const peerBad = await makePgpPeer("peerbad");
    const relay = makeRelayClient({
      onSyncSend: (msgId, blocks) => {
        const p = JSON.parse(blocks[0]) as HistorySyncPayload;
        if (p.kind === "pigeon-history-req") {
          queueMicrotask(() => h.ctrl.handleSyncAck(relay.client, msgId, 1, 0));
        }
        return true;
      },
    });
    const h = setupHarness(relay);
    h.setMyFpr(MY_FPR);
    h.setGroups([{ id: "g_exist", name: "Existing", creator: MY_FPR, members: [MY_FPR], createdAt: 1 }]);
    h.setRoomBoundGroups(new Set(["g_room"]));
    h.setClockMap(new Map([[PEER_C_FPR, { lastUpdatedAt: 100, deletedAt: 500 }]]));

    expect(await h.ctrl.requestSync(DEV_PEER, "OldDevice")).toBe(true);
    const sid = h.getOutgoingState()!.sessionId;
    const ctx = h.makeCtx();

    await h.ctrl.handlePayload(
      {
        v: 1,
        kind: "pigeon-history-accept",
        sessionId: sid,
        fromDeviceId: DEV_PEER,
        toDeviceId: DEV_SELF,
        totalBatches: 2,
        totalContacts: 4,
        totalGroups: 3,
        totalMessages: 5,
      },
      DEV_PEER,
      1,
      ctx,
    );

    const batch0: HistoryBatchPayload = {
      v: 1,
      kind: "pigeon-history-batch",
      sessionId: sid,
      fromDeviceId: DEV_PEER,
      toDeviceId: DEV_SELF,
      batchIdx: 0,
      totalBatches: 2,
      contacts: [
        // Self ignored -> skipped only
        { fingerprint: MY_FPR, name: "Self", publicKey: peerOk.armor, verified: true, createdAt: 1 },
        // Corrupt/empty key -> skipped + failed
        { fingerprint: PEER_A_FPR, name: "Bad", publicKey: "not-a-key", verified: false, createdAt: 1 },
        // PGP key fingerprint mismatch -> skipped + failed
        { fingerprint: PEER_B_FPR, name: "Mismatch", publicKey: peerBad.armor, verified: false, createdAt: 1 },
        // Deleted tombstone with older updatedAt -> skipped only (not resurrected)
        { fingerprint: PEER_C_FPR, name: "Tombstoned", publicKey: peerBad.armor, verified: false, createdAt: 1, updatedAt: 400 },
        // Valid new contact -> imported
        { fingerprint: peerOk.fpr, name: "Ok", publicKey: peerOk.armor, verified: true, createdAt: 10 },
      ],
      groups: [
        { id: "g_exist", name: "Existing", creator: MY_FPR, members: [MY_FPR, peerOk.fpr], createdAt: 1 },
        { id: "g_room", name: "Room", creator: MY_FPR, members: [MY_FPR], createdAt: 2 },
        { id: "g_new1", name: "New", creator: MY_FPR, members: [MY_FPR, peerOk.fpr], createdAt: 3 },
      ],
      messages: [
        { targetType: "dm", peerFpr: peerOk.fpr, direction: "in", msgId: "ok-1", body: "hello", signatureOk: true, status: "sent", senderFpr: peerOk.fpr, createdAt: 100, channel: "relay" },
        { targetType: "dm", peerFpr: peerOk.fpr, direction: "in", msgId: "room-skip", body: "r", signatureOk: true, status: "sent", senderFpr: peerOk.fpr, createdAt: 101, channel: "room" },
        { targetType: "dm", peerFpr: "9".repeat(40), direction: "in", msgId: "missing-peer", body: "x", signatureOk: true, status: "sent", senderFpr: "9".repeat(40), createdAt: 102, channel: "relay" },
        { targetType: "group", groupId: "g_missing", direction: "in", msgId: "missing-grp", body: "y", signatureOk: true, status: "sent", senderFpr: peerOk.fpr, createdAt: 103, channel: "relay" },
      ],
    };

    // Note: PEER_C_FPR has peerBad.armor which fails fingerprint check before tombstone; add a valid-key tombstone check too
    await h.ctrl.handlePayload(batch0, DEV_PEER, 10, ctx);
    await h.waitUntil(() => relay.ackedQueueIds.includes(10));

    const midState = h.getOutgoingState()!;
    expect(midState.phase).toBe("receiving");
    expect(midState.syncedMessageIds).toBeUndefined();
    expect(midState.importedContacts).toBe(1);
    expect(midState.skippedContacts).toBe(4);
    expect(midState.failedContacts).toBe(3); // Bad + Mismatch + Tombstoned(mismatched armor fails verify first)
    expect(midState.importedGroups).toBe(1);
    expect(midState.skippedGroups).toBe(2);
    expect(midState.failedGroups).toBe(0);
    expect(midState.importedMessages).toBe(1);
    expect(midState.skippedMessages).toBe(3);
    expect(midState.failedMessages).toBe(2);

    // Duplicate batch 0 must not re-import or double-count, and must re-emit batch-ack and ACK queueId
    const addsBeforeDup = h.getDbMessages().length;
    await h.ctrl.handlePayload(batch0, DEV_PEER, 11, ctx);
    await h.waitUntil(() => relay.ackedQueueIds.includes(11));
    expect(h.getDbMessages().length).toBe(addsBeforeDup);
    expect(h.getOutgoingState()!.importedMessages).toBe(1);
    expect(relay.ackedQueueIds).toContain(11);

    // Send done before batch 1 -> still receiving, syncedMessageIds still absent
    const doneFrame: HistoryDonePayload = {
      v: 1,
      kind: "pigeon-history-done",
      sessionId: sid,
      fromDeviceId: DEV_PEER,
      toDeviceId: DEV_SELF,
      totalBatches: 2,
      totalContacts: 5,
      totalGroups: 3,
      totalMessages: 6,
    };
    await h.ctrl.handlePayload(doneFrame, DEV_PEER, 12, ctx);
    await h.waitUntil(() => relay.ackedQueueIds.includes(12));
    expect(h.getOutgoingState()!.phase).toBe("receiving");
    expect(h.getOutgoingState()!.syncedMessageIds).toBeUndefined();

    // Clear callLog to verify strict DB -> batch-ack -> done-ack -> relay ack order on final batch
    h.callLog.length = 0;
    const ackOrderAtCall: string[] = [];
    const origAck = relay.client.ack;
    relay.client.ack = (ids) => {
      ackOrderAtCall.push(`relayAck:${ids.join(",")}`);
      origAck(ids);
    };

    const batch1: HistoryBatchPayload = {
      v: 1,
      kind: "pigeon-history-batch",
      sessionId: sid,
      fromDeviceId: DEV_PEER,
      toDeviceId: DEV_SELF,
      batchIdx: 1,
      totalBatches: 2,
      messages: [
        // Duplicate of ok-1 -> skippedMessages += 1, NOT in syncedMessageIds
        { targetType: "dm", peerFpr: peerOk.fpr, direction: "in", msgId: "ok-1", body: "hello", signatureOk: true, status: "sent", senderFpr: peerOk.fpr, createdAt: 100, channel: "relay" },
        // Brand new message -> imported and recorded in syncedMessageIds
        { targetType: "group", groupId: "g_new1", direction: "in", msgId: "ok-2", body: "world", signatureOk: true, status: "sent", senderFpr: peerOk.fpr, createdAt: 104, channel: "relay" },
      ],
    };
    await h.ctrl.handlePayload(batch1, DEV_PEER, 13, ctx);
    await h.waitUntil(() => relay.ackedQueueIds.includes(13));

    const finalState = h.getOutgoingState()!;
    expect(finalState.phase).toBe("done");
    expect(finalState.importedMessages).toBe(2);
    expect(finalState.skippedMessages).toBe(4);
    expect(finalState.failedMessages).toBe(2);
    expect(finalState.syncedMessageIds).toEqual([1, 2]);
    expect(h.callLog).toEqual([
      "db:add:ok-1",
      "db:add:ok-2",
      "emit:pigeon-history-batch-ack",
      "emit:pigeon-history-done-ack",
    ]);
    expect(ackOrderAtCall).toEqual(["relayAck:13"]);
    expect(h.getWatermarks()[`chat:${h.getContacts()[0].id}`]?.lastReadMsgId).toBe(1);
    expect(h.getWatermarks()["group:g_new1"]?.lastReadMsgId).toBe(2);
  });

  it("does not resurrect a tombstoned contact when valid PGP key arrives with older updatedAt", async () => {
    const peerDel = await makePgpPeer("peerdel");
    const relay = makeRelayClient({
      onSyncSend: (msgId, blocks) => {
        const p = JSON.parse(blocks[0]) as HistorySyncPayload;
        if (p.kind === "pigeon-history-req") {
          queueMicrotask(() => h.ctrl.handleSyncAck(relay.client, msgId, 1, 0));
        }
        return true;
      },
    });
    const h = setupHarness(relay);
    h.setClockMap(new Map([[peerDel.fpr, { lastUpdatedAt: 100, deletedAt: 500 }]]));

    await h.ctrl.requestSync(DEV_PEER, "Old");
    const sid = h.getOutgoingState()!.sessionId;
    await h.ctrl.handlePayload(
      {
        v: 1,
        kind: "pigeon-history-batch",
        sessionId: sid,
        fromDeviceId: DEV_PEER,
        toDeviceId: DEV_SELF,
        batchIdx: 0,
        totalBatches: 1,
        contacts: [{ fingerprint: peerDel.fpr, name: "Ghost", publicKey: peerDel.armor, verified: true, createdAt: 1, updatedAt: 400 }],
      },
      DEV_PEER,
      20,
      h.makeCtx(),
    );
    await h.flushBatchQueue();

    expect(h.getContacts().length).toBe(0);
    expect(h.getOutgoingState()!.skippedContacts).toBe(1);
    expect(h.getOutgoingState()!.failedContacts).toBe(0);
  });

  it("never sends batch-ack or relay ack on DB write failure so the batch can be retried", async () => {
    const peer = await makePgpPeer("retryPeer");
    const relay = makeRelayClient({
      onSyncSend: (msgId, blocks) => {
        const p = JSON.parse(blocks[0]) as HistorySyncPayload;
        if (p.kind === "pigeon-history-req") {
          queueMicrotask(() => h.ctrl.handleSyncAck(relay.client, msgId, 1, 0));
        }
        return true;
      },
    });
    const h = setupHarness(relay);
    h.setContacts([{ id: 1, name: "P", fingerprint: peer.fpr, publicKey: peer.armor, verified: true, createdAt: 1 }]);
    h.setMessageAddHook(async () => {
      throw new Error("sqlite busy");
    });

    await h.ctrl.requestSync(DEV_PEER, "Old");
    const sid = h.getOutgoingState()!.sessionId;
    relay.sent.length = 0;
    relay.ackedQueueIds.length = 0;

    await h.ctrl.handlePayload(
      {
        v: 1,
        kind: "pigeon-history-batch",
        sessionId: sid,
        fromDeviceId: DEV_PEER,
        toDeviceId: DEV_SELF,
        batchIdx: 0,
        totalBatches: 1,
        messages: [{ targetType: "dm", peerFpr: peer.fpr, direction: "in", msgId: "retry-1", body: "x", signatureOk: true, status: "sent", senderFpr: peer.fpr, createdAt: 1, channel: "relay" }],
      },
      DEV_PEER,
      77,
      h.makeCtx(),
    );
    await h.flushBatchQueue();

    expect(h.getOutgoingState()!.phase).toBe("error");
    expect(relay.sent.filter((s) => s.payload.kind === "pigeon-history-batch-ack")).toEqual([]);
    expect(relay.ackedQueueIds).toEqual([]);
  });

  it("handles out-of-order done-ack before relay sync_ack and ignores stale msgId/connGen errors", async () => {
    let doneMsgId = "";
    let h!: ReturnType<typeof setupHarness>;
    const relay = makeRelayClient({
      onSyncSend: (msgId, blocks) => {
        const p = JSON.parse(blocks[0]) as HistorySyncPayload;
        if (p.kind === "pigeon-history-accept") {
          queueMicrotask(() => h.ctrl.handleSyncAck(relay.client, msgId, 1, 0));
        } else if (p.kind === "pigeon-history-done") {
          doneMsgId = msgId;
          // Deliver receiver done-ack BEFORE relay sync_ack!
          queueMicrotask(async () => {
            // Wrong totalBatches must be ignored
            await h.ctrl.handlePayload(
              {
                v: 1,
                kind: "pigeon-history-done-ack",
                sessionId: p.sessionId,
                fromDeviceId: DEV_PEER,
                toDeviceId: DEV_SELF,
                totalBatches: 99,
              },
              DEV_PEER,
              2,
              h.makeCtx(),
            );
            // Valid done-ack arrives early
            await h.ctrl.handlePayload(
              {
                v: 1,
                kind: "pigeon-history-done-ack",
                sessionId: p.sessionId,
                fromDeviceId: DEV_PEER,
                toDeviceId: DEV_SELF,
                totalBatches: 0,
              },
              DEV_PEER,
              3,
              h.makeCtx(),
            );
            // Now stale error with wrong msgId must NOT kill session
            h.ctrl.handleSyncError(relay.client, "unknown_device", undefined, { op: "sync_send", msgId: "stale-id" });
            // Now relay sync_ack arrives
            h.ctrl.handleSyncAck(relay.client, doneMsgId, 1, 0);
          });
        }
        return true;
      },
    });
    h = setupHarness(relay);

    const sid = generateHistorySessionId();
    const now = Date.now();
    await h.ctrl.handlePayload(
      {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: sid,
        fromDeviceId: DEV_PEER,
        toDeviceId: DEV_SELF,
        requesterName: "NewDevice",
        createdAt: now,
        expiresAt: now + HISTORY_SESSION_TTL_MS,
      },
      DEV_PEER,
      1,
      h.makeCtx(),
    );

    // Duplicate req with same sessionId ACKs cleanly without busy reject
    await h.ctrl.handlePayload(
      {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: sid,
        fromDeviceId: DEV_PEER,
        toDeviceId: DEV_SELF,
        requesterName: "NewDevice",
        createdAt: now,
        expiresAt: now + HISTORY_SESSION_TTL_MS,
      },
      DEV_PEER,
      4,
      h.makeCtx(),
    );
    expect(relay.ackedQueueIds).toContain(4);
    expect(relay.sent.filter((s) => s.payload.kind === "pigeon-history-reject")).toEqual([]);

    await h.ctrl.approveSync();
    expect(h.getIncomingState()!.phase).toBe("done");
    expect(h.getIncomingState()!.deliveryState).toBe("receiver_confirmed");
  });

  it("rejects BundleV2 downgrade and mismatched PQ anchor as failedContacts, while upgrading higher gen with same anchor", async () => {
    const peer1 = await makeSignedBundle("anchor1");
    const peer1OtherKr = await buildSignedBundle(
      { pgpPublic: peer1.armor, pgpFpr: peer1.fpr, keyring: createKeyring(), gen: 2 },
      (payload) => pgp.signDetachedWithPrivateKeyB64(payload, peer1.privateKey, ""),
    );
    const peer1HigherGen = await buildSignedBundle(
      { pgpPublic: peer1.armor, pgpFpr: peer1.fpr, keyring: peer1.kr, gen: 3 },
      (payload) => pgp.signDetachedWithPrivateKeyB64(payload, peer1.privateKey, ""),
    );
    const relay = makeRelayClient({
      onSyncSend: (msgId, blocks) => {
        const p = JSON.parse(blocks[0]) as HistorySyncPayload;
        if (p.kind === "pigeon-history-req") {
          queueMicrotask(() => h.ctrl.handleSyncAck(relay.client, msgId, 1, 0));
        }
        return true;
      },
    });
    const h = setupHarness(relay);
    h.setContacts([{ id: 1, name: "A", fingerprint: peer1.fpr, publicKey: peer1.json, verified: true, createdAt: 1 }]);

    await h.ctrl.requestSync(DEV_PEER, "Old");
    const sid = h.getOutgoingState()!.sessionId;
    const ctx = h.makeCtx();

    // 1) Downgrade to classic PGP -> failed
    await h.ctrl.handlePayload(
      {
        v: 1,
        kind: "pigeon-history-batch",
        sessionId: sid,
        fromDeviceId: DEV_PEER,
        toDeviceId: DEV_SELF,
        batchIdx: 0,
        totalBatches: 3,
        contacts: [{ fingerprint: peer1.fpr, name: "A", publicKey: peer1.armor, verified: true, createdAt: 1, updatedAt: 100 }],
      },
      DEV_PEER,
      1,
      ctx,
    );
    // 2) Different PQ anchor -> failed
    await h.ctrl.handlePayload(
      {
        v: 1,
        kind: "pigeon-history-batch",
        sessionId: sid,
        fromDeviceId: DEV_PEER,
        toDeviceId: DEV_SELF,
        batchIdx: 1,
        totalBatches: 3,
        contacts: [{ fingerprint: peer1.fpr, name: "A", publicKey: JSON.stringify(peer1OtherKr), verified: true, createdAt: 1, updatedAt: 200 }],
      },
      DEV_PEER,
      2,
      ctx,
    );
    // 3) Same PQ anchor, higher gen -> upgraded
    await h.ctrl.handlePayload(
      {
        v: 1,
        kind: "pigeon-history-batch",
        sessionId: sid,
        fromDeviceId: DEV_PEER,
        toDeviceId: DEV_SELF,
        batchIdx: 2,
        totalBatches: 3,
        contacts: [{ fingerprint: peer1.fpr, name: "A-v3", publicKey: JSON.stringify(peer1HigherGen), verified: true, createdAt: 1, updatedAt: 300 }],
      },
      DEV_PEER,
      3,
      ctx,
    );
    await h.waitUntil(() => relay.ackedQueueIds.includes(3));

    const st = h.getOutgoingState()!;
    expect(st.importedContacts).toBe(1);
    expect(st.skippedContacts).toBe(2);
    expect(st.failedContacts).toBe(2);
    expect(JSON.parse(h.getContacts()[0].publicKey!).gen).toBe(3);
    expect(h.drainedContacts).toEqual([peer1.fpr]);
  });

  it("handles disconnect/abort and precise sync_send errors cleanly", async () => {
    const relay = makeRelayClient();
    const h = setupHarness(relay);
    const reqPromise = h.ctrl.requestSync(DEV_PEER, "Old");
    await h.waitUntil(() => relay.sent.some((s) => s.payload.kind === "pigeon-history-req"));
    const sentReq = relay.sent.find((s) => s.payload.kind === "pigeon-history-req")!;

    // Wrong connGen error is ignored
    h.ctrl.handleSyncError(
      { ...relay.client, getConnectionGen: () => 999 },
      "queue_full",
      undefined,
      { op: "sync_send", msgId: sentReq.msgId },
    );
    expect(h.ctrl.hasActiveOutgoing()).toBe(true);

    // Matching msgId error fails the session with friendly message
    h.ctrl.handleSyncError(relay.client, "queue_full", undefined, { op: "sync_send", msgId: sentReq.msgId });
    expect(await reqPromise).toBe(false);
    expect(h.getOutgoingState()!.phase).toBe("error");
    expect(h.getOutgoingState()!.error).toContain("离线队列已满");

    // abortAll clears active runtime and UI
    void h.ctrl.requestSync(DEV_PEER, "Old2");
    await Promise.resolve();
    expect(h.ctrl.hasActiveOutgoing()).toBe(true);
    h.ctrl.abortAll(true);
    expect(h.ctrl.hasActiveOutgoing()).toBe(false);
    expect(h.getOutgoingState()).toBeNull();
  });

  it("preserves att.cancelled from real buildSnapshot through import so cancelled attachments stay non-pending", async () => {
    const peer = await makePgpPeer("CancelledPeer");
    const sender = setupHarness();
    const receiver = setupHarness();
    const fileId = "0123456789abcdef0123456789abcdef";
    const sha = "a".repeat(64);
    const oldSlot = "fedcba9876543210fedcba9876543210";

    sender.setContacts([{ id: 1, name: "Peer", publicKey: peer.armor, fingerprint: peer.fpr, verified: true, createdAt: 100 }]);
    sender.setDbMessages([
      {
        id: 1,
        contactId: 1,
        groupId: null,
        direction: "out",
        body: encodeAttachmentMessage({
          fileId,
          storageId: oldSlot,
          name: "aborted.bin",
          mime: "application/octet-stream",
          size: 512,
          sha256: sha,
          totalChunks: 1,
          cancelled: true,
        }),
        msgId: "m-att-cancelled",
        blocks: [],
        signatureOk: true,
        status: "failed",
        senderFpr: MY_FPR,
        createdAt: 1000,
        channel: "relay",
      },
      {
        id: 2,
        contactId: 1,
        groupId: null,
        direction: "out",
        body: encodeAttachmentMessage({
          fileId: "1123456789abcdef0123456789abcdef",
          storageId: "1edcba9876543210fedcba9876543210",
          name: "normal.bin",
          mime: "application/octet-stream",
          size: 512,
          sha256: sha,
          totalChunks: 1,
        }),
        msgId: "m-att-normal",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: MY_FPR,
        createdAt: 1001,
        channel: "relay",
      },
    ]);

    const sid = generateHistorySessionId();
    const snap = await sender.ctrl.buildSnapshot(sid, DEV_SELF, DEV_PEER, () => true);
    const resolvedSnap = snap!;
    expect(resolvedSnap).not.toBeNull();
    expect(resolvedSnap.batches.length).toBeGreaterThan(0);

    // Prepare receiver session via real requestSync + accept
    const reqPromise = receiver.ctrl.requestSync(DEV_PEER, "Old");
    await receiver.waitUntil(() => receiver.relay.sent.some((s) => s.payload.kind === "pigeon-history-req"));
    const sentReq = receiver.relay.sent.find((s) => s.payload.kind === "pigeon-history-req")!;
    receiver.ctrl.handleSyncAck(receiver.relay.client, sentReq.msgId, 1, 0);
    await reqPromise;
    const reqSid = sentReq.payload.sessionId;
    const ctx = receiver.makeCtx();

    await receiver.ctrl.handlePayload(
      {
        v: 1,
        kind: "pigeon-history-accept",
        sessionId: reqSid,
        fromDeviceId: DEV_PEER,
        toDeviceId: DEV_SELF,
        totalBatches: resolvedSnap.batches.length,
        totalContacts: resolvedSnap.totalContacts,
        totalGroups: resolvedSnap.totalGroups,
        totalMessages: resolvedSnap.totalMessages,
      },
      DEV_PEER,
      1,
      ctx,
    );
    for (let i = 0; i < resolvedSnap.batches.length; i += 1) {
      await receiver.ctrl.handlePayload(
        { ...resolvedSnap.batches[i], sessionId: reqSid },
        DEV_PEER,
        10 + i,
        ctx,
      );
    }
    await receiver.waitUntil(() => receiver.getDbMessages().length === 2);

    const importedCancelled = receiver.getDbMessages().find((m) => m.msgId === "m-att-cancelled")!;
    const attCancelled = parseAttachmentMessage(importedCancelled.body)!;
    expect(attCancelled.cancelled).toBe(true);
    expect(attCancelled.syncedFromOtherDevice).toBe(true);
    expect(attCancelled.storageId).not.toBe(oldSlot);

    const importedNormal = receiver.getDbMessages().find((m) => m.msgId === "m-att-normal")!;
    const attNormal = parseAttachmentMessage(importedNormal.body)!;
    expect(attNormal.cancelled).toBeUndefined();
    expect(attNormal.syncedFromOtherDevice).toBe(true);
  });
});
