import { afterEach, describe, expect, it, vi } from "vitest";
import { encodeAttachmentMessage } from "../lib/fileTransfer";
import { LOCAL_ENC_PREFIX } from "../lib/localCrypto";
import {
  MAX_PERSISTED_PENDING_ATTACHMENT_DELIVERIES,
  PENDING_ATTACHMENT_DELETIONS_CHUNK_SIZE,
  PENDING_ATTACHMENT_DELETIONS_SETTING,
  PENDING_ATTACHMENT_DELIVERIES_SETTING,
  PENDING_ATTACHMENT_DELIVERY_TTL_MS,
  adjustRefCountMap,
  collectLiveReferencedStorageIdsFromMap,
  collectPendingDeletionItems,
  createAttachmentSlotCoordinator,
  createPendingAttachmentDeletionsController,
  createPendingAttachmentDeliveriesController,
  formatWalPendingDeletionEntry,
  hasUndecryptedMessagesInMap,
  isOwnerScopePreCommitted,
  isTombstoneKeyShared,
  isValidPendingDeletionEntry,
  isWalEntryPreCommitted,
  isWalOwnerStillAlive,
  loadPendingAttachmentDeletions,
  parsePendingAttachmentDeliveries,
  parsePendingDeletionIndex,
  parseWalPendingDeletionEntry,
  pendingDeletionChunkKey,
  selectEvictablePendingDeliverySid,
  serializePendingAttachmentDeliveries,
  type AttachmentSessionGuard,
  type PendingAttachmentDeliveryRecord,
} from "../lib/attachmentLifecycle";
import type { Contact, Group, Message, PersistedFileTransfer } from "../lib/types";

const HEX_A = "a1b2c3d4e5f60718";
const HEX_B = "b1b2c3d4e5f60718";
const HEX_C = "c1b2c3d4e5f60718";
const OOO_KEY = "ooo_deadbeef01";

function makeHex(idx: number): string {
  return idx.toString(16).padStart(16, "0");
}

function makeContact(id: number, createdAt = 1000, fingerprint = "AA BB CC"): Contact {
  return {
    id,
    name: `C${id}`,
    fingerprint,
    publicKey: "pub",
    verified: true,
    createdAt,
  };
}

function makeGroup(id: string, createdAt = 2000): Group {
  return {
    id,
    name: `G-${id}`,
    creator: "aabbcc",
    members: [],
    createdAt,
  };
}

function makeMessage(
  id: number,
  body: string,
  opts?: Partial<Pick<Message, "direction" | "status" | "createdAt" | "msgId" | "contactId" | "groupId">>,
): Message {
  return {
    id,
    contactId: opts?.contactId ?? 1,
    groupId: opts?.groupId ?? null,
    direction: opts?.direction ?? "out",
    body,
    blocks: [],
    signatureOk: true,
    senderFpr: null,
    channel: "relay",
    status: opts?.status ?? "sending",
    msgId: opts?.msgId ?? `msg-${id}`,
    createdAt: opts?.createdAt ?? 3000,
  };
}

function makeAttachmentBody(fileId: string, storageId?: string): string {
  return encodeAttachmentMessage({
    fileId,
    ...(storageId ? { storageId } : {}),
    name: "doc.bin",
    mime: "application/octet-stream",
    size: 100,
    totalChunks: 1,
    sha256: "0".repeat(64),
  });
}

function makeDeliveryRecord(overrides?: Partial<PendingAttachmentDeliveryRecord>): PendingAttachmentDeliveryRecord {
  const manifestMsgId = overrides?.manifestMsgId ?? "m-1";
  const remaining = overrides?.remainingQueuedMsgIds ?? new Set(["c-1"]);
  const tracked = overrides?.trackedPacketMsgIds ?? new Set([manifestMsgId, ...remaining]);
  return {
    targetKey: "1",
    msgRecordId: 1,
    manifestMsgId,
    relayUrl: "wss://relay-a.example",
    deliveryMode: "chunked",
    multiPacket: true,
    sending: false,
    receiptVersion: 1,
    persistedReceiptVersion: 1,
    baseTrackerPersisted: true,
    trackedPacketMsgIds: tracked,
    remainingQueuedMsgIds: remaining,
    deliveredMsgIds: new Set(),
    createdAt: Date.now(),
    ...overrides,
  };
}

afterEach(() => {
  vi.useRealTimers();
});

describe("attachmentLifecycle — WAL 解析、归属与校验", () => {
  it("formats and parses c/g/m WAL entries including encoded ids and instance timestamps", () => {
    const owners = [
      { kind: "c" as const, id: "42", createdAt: 123456 },
      { kind: "g" as const, id: "grp:alpha beta/中文", createdAt: 987654 },
      { kind: "m" as const, id: "77", createdAt: 555 },
    ];
    for (const owner of owners) {
      const formatted = formatWalPendingDeletionEntry(owner, OOO_KEY);
      expect(parseWalPendingDeletionEntry(formatted)).toEqual({ owner, entryId: OOO_KEY });
    }
    const zeroTs = formatWalPendingDeletionEntry({ kind: "c", id: "9", createdAt: -1 }, HEX_A);
    expect(zeroTs).toBe(`wal:c:9:t0:${HEX_A}`);
    expect(parseWalPendingDeletionEntry(zeroTs)).toEqual({
      owner: { kind: "c", id: "9", createdAt: 0 },
      entryId: HEX_A,
    });
  });

  it("parses legacy WAL entries without t<ts> and rejects malformed inputs", () => {
    expect(parseWalPendingDeletionEntry(`wal:g:room1:${HEX_A}`)).toEqual({
      owner: { kind: "g", id: "room1", createdAt: 0 },
      entryId: HEX_A,
    });
    expect(parseWalPendingDeletionEntry("plain-id")).toBeNull();
    expect(parseWalPendingDeletionEntry("wal:x:1:t1:abcd")).toBeNull();
    expect(parseWalPendingDeletionEntry("wal::1:t1:abcd")).toBeNull();
    expect(parseWalPendingDeletionEntry("wal:c::t1:abcd")).toBeNull();
    expect(parseWalPendingDeletionEntry("wal:c:1:")).toBeNull();
    expect(parseWalPendingDeletionEntry("wal:c:%E0%A4%A:t1:abcd")).toBeNull();
    expect(parseWalPendingDeletionEntry("wal:c:1")).toBeNull();
  });

  it("checks WAL owner liveness against exact instance timestamps", () => {
    const cs = [makeContact(1, 1000)];
    const gs = [makeGroup("g1", 2000)];
    const msgs: Record<string, Message[]> = { "1": [makeMessage(10, "hi", { createdAt: 3000 })] };

    expect(isWalOwnerStillAlive({ kind: "c", id: "1", createdAt: 1000 }, cs, gs, msgs)).toBe(true);
    expect(isWalOwnerStillAlive({ kind: "c", id: "1", createdAt: 0 }, cs, gs, msgs)).toBe(true);
    expect(isWalOwnerStillAlive({ kind: "c", id: "1", createdAt: 9999 }, cs, gs, msgs)).toBe(false);

    expect(isWalOwnerStillAlive({ kind: "g", id: "g1", createdAt: 2000 }, cs, gs, msgs)).toBe(true);
    expect(isWalOwnerStillAlive({ kind: "g", id: "g1", createdAt: 2001 }, cs, gs, msgs)).toBe(false);

    expect(isWalOwnerStillAlive({ kind: "m", id: "10", createdAt: 3000 }, cs, gs, msgs)).toBe(true);
    expect(isWalOwnerStillAlive({ kind: "m", id: "10", createdAt: 3001 }, cs, gs, msgs)).toBe(false);
    expect(isWalOwnerStillAlive({ kind: "m", id: "10", createdAt: 3000 }, cs, gs)).toBe(false);
    expect(isWalOwnerStillAlive({ kind: "m", id: "0", createdAt: 0 }, cs, gs, msgs)).toBe(false);
    expect(isWalOwnerStillAlive({ kind: "m", id: "1.5", createdAt: 0 }, cs, gs, msgs)).toBe(false);
  });

  it("validates entries, chunk keys, tombstone sharing, ref counts, and pre-committed scopes", () => {
    expect(isValidPendingDeletionEntry(HEX_A)).toBe(true);
    expect(isValidPendingDeletionEntry("A".repeat(64))).toBe(true);
    expect(isValidPendingDeletionEntry("a".repeat(15))).toBe(false);
    expect(isValidPendingDeletionEntry("g".repeat(16))).toBe(false);
    expect(isValidPendingDeletionEntry(OOO_KEY)).toBe(true);
    expect(isValidPendingDeletionEntry("ooo_123")).toBe(false);
    expect(isValidPendingDeletionEntry("ooo_has space")).toBe(false);

    expect(pendingDeletionChunkKey(0, 2)).toBe("pendingAttachmentDeletionsEnc_c2");
    expect(pendingDeletionChunkKey(4, 1)).toBe("pendingAttachmentDeletionsEnc_cg4_1");

    const refs = new Set([HEX_A, "file123"]);
    expect(isTombstoneKeyShared(HEX_A, refs)).toBe(true);
    expect(isTombstoneKeyShared("dev1:file123", refs)).toBe(true);
    expect(isTombstoneKeyShared("dev1:other", refs)).toBe(false);

    const counts = new Map<string, number>();
    expect(adjustRefCountMap(counts, "k", -1)).toBe(false);
    expect(adjustRefCountMap(counts, "k", 1)).toBe(false);
    expect(adjustRefCountMap(counts, "k", 1)).toBe(false);
    expect(counts.get("k")).toBe(2);
    expect(adjustRefCountMap(counts, "k", -1)).toBe(false);
    expect(counts.get("k")).toBe(1);
    expect(adjustRefCountMap(counts, "k", -1)).toBe(true);
    expect(counts.has("k")).toBe(false);

    const walMap = new Map([[formatWalPendingDeletionEntry({ kind: "c", id: "1", createdAt: 10 }, HEX_B), 1]]);
    expect(isWalEntryPreCommitted(walMap, HEX_B)).toBe(true);
    expect(isWalEntryPreCommitted(walMap, HEX_A)).toBe(false);

    const ownerMap = new Map([
      ["g:room1", 1],
      ["c:2", 1],
      ["fpr:aabbcc", 1],
    ]);
    expect(isOwnerScopePreCommitted(ownerMap, { groupId: "room1" })).toBe(true);
    expect(isOwnerScopePreCommitted(ownerMap, { groupId: "room2", senderFpr: "AA BB CC" })).toBe(false);
    expect(isOwnerScopePreCommitted(ownerMap, { contactId: 2 })).toBe(true);
    expect(isOwnerScopePreCommitted(ownerMap, { senderFpr: "AA BB CC", groupId: null })).toBe(true);
  });

  it("scans undecrypted messages and live referenced attachment storage IDs", () => {
    const file1 = "1111111111111111";
    const file2 = "2222222222222222";
    const msgs: Record<string, Message[]> = {
      "1": [makeMessage(1, makeAttachmentBody(file1, HEX_A))],
      "2": [makeMessage(2, `${LOCAL_ENC_PREFIX}cipher`), makeMessage(3, makeAttachmentBody(file2))],
    };
    expect(hasUndecryptedMessagesInMap(msgs, new Set())).toBe(true);
    expect(hasUndecryptedMessagesInMap(msgs, new Set(), "2")).toBe(false);
    expect(hasUndecryptedMessagesInMap(msgs, new Set([1]), "2")).toBe(true);

    expect(collectLiveReferencedStorageIdsFromMap(msgs)).toEqual(new Set([HEX_A, file1, file2]));
    expect(collectLiveReferencedStorageIdsFromMap(msgs, "1")).toEqual(new Set([file2]));
  });
});

describe("attachmentLifecycle — 待删索引解析与分片加载", () => {
  it("parses v1 and v2 indexes and rejects malformed shapes", () => {
    expect(parsePendingDeletionIndex([HEX_A])).toEqual({ kind: "v1", items: [HEX_A] });
    expect(parsePendingDeletionIndex({ v: 2, gen: 3, chunkCount: 2 })).toEqual({ kind: "v2", gen: 3, chunkCount: 2 });
    expect(parsePendingDeletionIndex({ v: 2, chunkCount: 1 })).toEqual({ kind: "v2", gen: 0, chunkCount: 1 });
    expect(parsePendingDeletionIndex({ v: 2, chunkCount: 0 })).toBeNull();
    expect(parsePendingDeletionIndex({ v: 1, chunkCount: 1 })).toBeNull();
    expect(parsePendingDeletionIndex("bad")).toBeNull();
  });

  it("collects committed entries and reconciles WAL ownership against live state", () => {
    const cs = [makeContact(1, 1000)];
    const gs = [makeGroup("g-alive", 2000)];
    const liveWal = formatWalPendingDeletionEntry({ kind: "c", id: "1", createdAt: 1000 }, HEX_A);
    const deadWal = formatWalPendingDeletionEntry({ kind: "g", id: "g-dead", createdAt: 2000 }, HEX_B);
    const deadOooWal = formatWalPendingDeletionEntry({ kind: "g", id: "g-dead", createdAt: 2000 }, OOO_KEY);
    const res = collectPendingDeletionItems(
      [123, "invalid", liveWal, deadWal, deadOooWal, HEX_C, OOO_KEY, "wal:c:1:t1000:bad"],
      {
        contacts: cs,
        groups: gs,
        messagesByConv: {},
        referencedStorageIds: new Set([HEX_C, OOO_KEY]),
      },
    );
    expect(res.needsPersist).toBe(true);
    expect(new Set(res.accepted)).toEqual(new Set([HEX_B, OOO_KEY]));
  });

  it("loads v2 chunks, marks missing/corrupt chunks incomplete, and rethrows cancellations", async () => {
    const store = new Map<string, string>([
      [pendingDeletionChunkKey(2, 0), `enc:${JSON.stringify([HEX_A])}`],
      [pendingDeletionChunkKey(2, 1), `enc:${JSON.stringify([OOO_KEY])}`],
    ]);
    const okLoaded = await loadPendingAttachmentDeletions({
      rawIndex: `enc:${JSON.stringify({ v: 2, gen: 2, chunkCount: 2 })}`,
      contacts: [],
      groups: [],
      referencedStorageIds: new Set(),
      settingsGet: async (k) => store.get(k) ?? null,
      decrypt: async (c) => c.slice(4),
      ensureStillActive: () => {},
    });
    expect(okLoaded.loadIncomplete).toBe(false);
    expect(okLoaded.loadedGen).toBe(2);
    expect(okLoaded.loadedChunkCount).toBe(2);
    expect(okLoaded.pendingDeletionToExecute).toEqual(new Set([HEX_A, OOO_KEY]));

    store.delete(pendingDeletionChunkKey(2, 1));
    const partial = await loadPendingAttachmentDeletions({
      rawIndex: `enc:${JSON.stringify({ v: 2, gen: 2, chunkCount: 2 })}`,
      contacts: [],
      groups: [],
      referencedStorageIds: new Set(),
      settingsGet: async (k) => store.get(k) ?? null,
      decrypt: async (c) => c.slice(4),
      ensureStillActive: () => {},
    });
    expect(partial.loadIncomplete).toBe(true);
    expect(partial.unloadedChunkKeys).toEqual(new Set([pendingDeletionChunkKey(2, 1)]));
    expect(partial.pendingDeletionToExecute).toEqual(new Set([HEX_A]));

    class CancelErr extends Error {}
    await expect(
      loadPendingAttachmentDeletions({
        rawIndex: `enc:${JSON.stringify({ v: 2, gen: 2, chunkCount: 1 })}`,
        contacts: [],
        groups: [],
        referencedStorageIds: new Set(),
        settingsGet: async () => {
          throw new CancelErr("locked");
        },
        decrypt: async (c) => c.slice(4),
        ensureStillActive: () => {},
        isCancellationError: (e) => e instanceof CancelErr,
      }),
    ).rejects.toBeInstanceOf(CancelErr);
  });
});

describe("attachmentLifecycle — 待送达跟踪记录序列化/恢复与配额淘汰", () => {
  it("preserves completed and finalizing records outside the 500-item quota and drops sending/expired", () => {
    const now = 10_000_000_000;
    const map = new Map<string, PendingAttachmentDeliveryRecord>();
    map.set("sending-1", makeDeliveryRecord({ sending: true, createdAt: now }));
    map.set("expired-1", makeDeliveryRecord({ createdAt: now - PENDING_ATTACHMENT_DELIVERY_TTL_MS - 1 }));
    map.set(
      "expired-protected",
      makeDeliveryRecord({ createdAt: now - PENDING_ATTACHMENT_DELIVERY_TTL_MS - 1 }),
    );
    map.set(
      "completed-1",
      makeDeliveryRecord({
        completedAwaitingSentCommit: true,
        remainingQueuedMsgIds: new Set(),
        createdAt: now - PENDING_ATTACHMENT_DELIVERY_TTL_MS - 1000,
      }),
    );
    map.set("finalizing-1", makeDeliveryRecord({ finalizing: true, createdAt: now - 999999 }));
    for (let i = 0; i < MAX_PERSISTED_PENDING_ATTACHMENT_DELIVERIES + 5; i += 1) {
      map.set(`p-${i}`, makeDeliveryRecord({ createdAt: now - 1000 + i }));
    }

    const { json, includedSids } = serializePendingAttachmentDeliveries(map, new Set(["expired-protected"]), now);
    const parsedArr = JSON.parse(json) as Array<{ sid: string; remainingQueuedMsgIds: string[]; completedAwaitingSentCommit?: boolean }>;
    expect(parsedArr[0].sid).toBe("completed-1");
    expect(parsedArr[0].completedAwaitingSentCommit).toBe(true);
    expect(parsedArr[0].remainingQueuedMsgIds).toEqual([]);
    // finalizingEntries are sorted ascending by createdAt at the tail of the snapshot
    expect(parsedArr[parsedArr.length - 2].sid).toBe("expired-protected");
    expect(parsedArr[parsedArr.length - 1].sid).toBe("finalizing-1");
    expect(includedSids.has("sending-1")).toBe(false);
    expect(includedSids.has("expired-1")).toBe(false);
    expect(includedSids.has("p-0")).toBe(false);
    expect(includedSids.has("p-4")).toBe(false);
    expect(includedSids.has("p-5")).toBe(true);
    expect(includedSids.has(`p-${MAX_PERSISTED_PENDING_ATTACHMENT_DELIVERIES + 4}`)).toBe(true);
    expect(parsedArr.length).toBe(MAX_PERSISTED_PENDING_ATTACHMENT_DELIVERIES + 3);
  });

  it("restores valid entries, infers deliveryMode, filters expired/corrupt rows, and resets receipt versions", () => {
    const now = 50_000_000_000;
    const raw = JSON.stringify([
      null,
      { sid: "bad", targetKey: "1", msgRecordId: 0, manifestMsgId: "m-0", remainingQueuedMsgIds: ["c-0"] },
      {
        sid: "expired",
        targetKey: "1",
        msgRecordId: 2,
        manifestMsgId: "m-2",
        remainingQueuedMsgIds: ["c-2"],
        createdAt: now - PENDING_ATTACHMENT_DELIVERY_TTL_MS - 5,
      },
      {
        sid: "done",
        targetKey: "1",
        msgRecordId: 3,
        manifestMsgId: "m-3",
        multiPacket: false,
        completedAwaitingSentCommit: true,
        remainingQueuedMsgIds: ["ignored"],
        createdAt: now - PENDING_ATTACHMENT_DELIVERY_TTL_MS - 5,
      },
      {
        sid: "live",
        targetKey: "g1",
        msgRecordId: 4,
        manifestMsgId: "m-4",
        relayUrl: "wss://r.example",
        multiPacket: true,
        remainingQueuedMsgIds: ["c-4a", " ", "c-4b"],
        createdAt: now - 1000,
      },
    ]);
    const restored = parsePendingAttachmentDeliveries(raw, now);
    expect(restored.size).toBe(2);
    const done = restored.get("done")!;
    expect(done.deliveryMode).toBe("blob");
    expect(done.remainingQueuedMsgIds.size).toBe(0);
    expect(done.trackedPacketMsgIds.size).toBe(0);
    expect(done.baseTrackerPersisted).toBe(true);
    const live = restored.get("live")!;
    expect(live.deliveryMode).toBe("chunked");
    expect(live.trackedPacketMsgIds).toEqual(new Set(["m-4", "c-4a", "c-4b"]));
    expect(live.receiptVersion).toBe(1);
    expect(live.persistedReceiptVersion).toBe(1);
    expect(parsePendingAttachmentDeliveries("{not-json", now).size).toBe(0);
  });

  it("evicts only the oldest eligible record at capacity and protects active/unpersisted/deferred items", () => {
    const map = new Map<string, PendingAttachmentDeliveryRecord>();
    expect(selectEvictablePendingDeliverySid(map, new Set())).toBeUndefined();
    for (let i = 0; i < MAX_PERSISTED_PENDING_ATTACHMENT_DELIVERIES; i += 1) {
      map.set(`s-${i}`, makeDeliveryRecord({ createdAt: 1000 + i }));
    }
    map.get("s-0")!.sending = true;
    map.get("s-1")!.finalizing = true;
    map.get("s-2")!.completedAwaitingSentCommit = true;
    map.get("s-3")!.baseTrackerPersisted = false;
    expect(selectEvictablePendingDeliverySid(map, new Set(["s-4"]))).toBe("s-5");
  });
});

describe("attachmentLifecycle — 槽位协调器与隔离", () => {
  it("serializes same-slot tasks even across failures, allows parallel distinct slots, and acquires multi-locks sorted", async () => {
    const coordA = createAttachmentSlotCoordinator();
    const coordB = createAttachmentSlotCoordinator();
    const trace: string[] = [];

    const p1 = coordA.withFileSlotLock("slot-1", async () => {
      trace.push("s1-a-start");
      await new Promise((r) => setTimeout(r, 15));
      trace.push("s1-a-end");
      throw new Error("boom");
    });
    const p2 = coordA.withFileSlotLock("slot-1", async () => {
      trace.push("s1-b-start");
      trace.push("s1-b-end");
    });
    const p3 = coordB.withFileSlotLock("slot-1", async () => {
      trace.push("b-s1");
    });

    await expect(p1).rejects.toThrow("boom");
    await Promise.all([p2, p3]);
    expect(trace.indexOf("s1-a-end")).toBeLessThan(trace.indexOf("s1-b-start"));
    expect(coordA.hasQueuedSlot("slot-1")).toBe(false);

    // Opposite request order should still acquire cleanly without deadlocking
    await Promise.all([
      coordA.withFileSlotLocks(["c", "a", "", "b", "a"], async () => {
        await new Promise((r) => setTimeout(r, 5));
      }),
      coordA.withFileSlotLocks(["b", "c", "a"], async () => {
        await new Promise((r) => setTimeout(r, 5));
      }),
    ]);
    expect(coordA.hasQueuedSlot("a")).toBe(false);
    expect(coordA.hasQueuedSlot("b")).toBe(false);
    expect(coordA.hasQueuedSlot("c")).toBe(false);
  });

  it("isolates in-flight deleting counts and monotonic delete gens across reset()", async () => {
    const coord = createAttachmentSlotCoordinator();
    let releaseOld!: () => void;
    const oldGate = new Promise<void>((resolve) => {
      releaseOld = resolve;
    });
    const oldRun = coord.withDeletingSlotInFlight(HEX_A, async () => {
      expect(coord.isDeletingInFlight(HEX_A)).toBe(true);
      expect(coord.getPhysicalDeleteGen(HEX_A)).toBe(1);
      await oldGate;
    });

    coord.reset();
    expect(coord.isDeletingInFlight(HEX_A)).toBe(false);
    expect(coord.getPhysicalDeleteGen(HEX_A)).toBe(0);

    let releaseNew!: () => void;
    const newGate = new Promise<void>((resolve) => {
      releaseNew = resolve;
    });
    const newRun = coord.withDeletingSlotInFlight(HEX_A, async () => {
      await newGate;
    });
    expect(coord.isDeletingInFlight(HEX_A)).toBe(true);
    expect(coord.getPhysicalDeleteGen(HEX_A)).toBe(1);

    // Old session finally must not touch new session counters or gens
    releaseOld();
    await oldRun;
    expect(coord.isDeletingInFlight(HEX_A)).toBe(true);
    expect(coord.getPhysicalDeleteGen(HEX_A)).toBe(1);

    releaseNew();
    await newRun;
    expect(coord.isDeletingInFlight(HEX_A)).toBe(false);
    expect(coord.getPhysicalDeleteGen(HEX_A)).toBe(2);
  });
});

describe("attachmentLifecycle — 待删队列控制器", () => {
  function setupDeletionsHarness() {
    const kv = new Map<string, string>();
    const writeOrder: string[] = [];
    const deletedAttachments: string[] = [];
    const deletedTransfers: string[] = [];
    const slotCoord = createAttachmentSlotCoordinator();
    let alive = true;
    let contacts: Contact[] = [makeContact(1, 1000, "AA BB CC")];
    let groups: Group[] = [makeGroup("g1", 2000)];
    let messages: Record<string, Message[]> = {};
    let undecryptedIds = new Set<number>();
    let persistedTransfers: PersistedFileTransfer[] = [];
    let deleteEvents: Array<{ ownerReleasedDuringEvent: boolean }> = [];
    let refreshVersions = 0;

    const ctrl = createPendingAttachmentDeletionsController({
      isPersistSessionValid: () => alive,
      isSessionAlive: () => alive,
      isLocalCryptoReady: () => true,
      resolveSameSessionWsEpoch: (_s, _t, ep) => ep,
      withSameSessionEpochRetry: async (_s, _t, ep, fn) => fn(ep),
      settingsGet: async (k) => kv.get(k) ?? null,
      settingsSet: async (k, v) => {
        writeOrder.push(k);
        kv.set(k, v);
      },
      fileTransferList: async () => persistedTransfers,
      attachmentDelete: async (sid) => {
        deletedAttachments.push(sid);
      },
      fileTransferDelete: async (id) => {
        deletedTransfers.push(id);
      },
      encrypt: async (plain) => `enc:${plain}`,
      decrypt: async (cipher) => {
        if (!cipher.startsWith("enc:")) throw new Error("bad cipher");
        return cipher.slice(4);
      },
      getContacts: () => contacts,
      getGroups: () => groups,
      getMessages: () => messages,
      getUndecryptedMessageIds: () => undecryptedIds,
      getPendingDeliveryEntries: () => [],
      getIncomingFiles: () => [],
      getIncomingSyncImages: () => [],
      getIncomingOutOfOrder: () => [],
      withFileSlotLock: (sid, fn) => slotCoord.withFileSlotLock(sid, fn),
      withDeletingSlotInFlight: (sid, fn) => slotCoord.withDeletingSlotInFlight(sid, fn),
      recordConversationDeletedEvent: (scope) => {
        deleteEvents.push({ ownerReleasedDuringEvent: !ctrl.isConversationPreCommitted(scope ?? {}) });
      },
      bumpRefreshStateVersion: () => {
        refreshVersions += 1;
      },
    });
    const guard: AttachmentSessionGuard = { startEpoch: 1, wsEpoch: "ep1", writeToken: 1 };
    return {
      kv,
      writeOrder,
      deletedAttachments,
      deletedTransfers,
      ctrl,
      guard,
      deleteEvents,
      getRefreshVersions: () => refreshVersions,
      setAlive: (v: boolean) => {
        alive = v;
      },
      setContacts: (v: Contact[]) => {
        contacts = v;
      },
      setGroups: (v: Group[]) => {
        groups = v;
      },
      setMessages: (v: Record<string, Message[]>) => {
        messages = v;
      },
      setUndecryptedIds: (v: Set<number>) => {
        undecryptedIds = v;
      },
      setPersistedTransfers: (v: PersistedFileTransfer[]) => {
        persistedTransfers = v;
      },
    };
  }

  it("switches to COW v2 chunks above 500 items, writes chunks before index, and cleans old gen chunks", async () => {
    const h = setupDeletionsHarness();
    const committed = h.ctrl.getCommitted();
    for (let i = 0; i < PENDING_ATTACHMENT_DELETIONS_CHUNK_SIZE + 3; i += 1) {
      committed.add(makeHex(i));
    }
    expect(await h.ctrl.persist(h.guard)).toBe(true);
    const indexIdx = h.writeOrder.indexOf(PENDING_ATTACHMENT_DELETIONS_SETTING);
    expect(h.writeOrder.indexOf(pendingDeletionChunkKey(1, 0))).toBeLessThan(indexIdx);
    expect(h.writeOrder.indexOf(pendingDeletionChunkKey(1, 1))).toBeLessThan(indexIdx);
    const indexObj = JSON.parse((h.kv.get(PENDING_ATTACHMENT_DELETIONS_SETTING) ?? "").slice(4)) as {
      v: number;
      gen: number;
      chunkCount: number;
    };
    expect(indexObj).toEqual({ v: 2, gen: 1, chunkCount: 2 });

    // Dropping back <= 500 writes v1 array and clears gen 1 chunks
    committed.clear();
    committed.add(HEX_A);
    h.writeOrder.length = 0;
    expect(await h.ctrl.persist(h.guard)).toBe(true);
    expect(JSON.parse((h.kv.get(PENDING_ATTACHMENT_DELETIONS_SETTING) ?? "").slice(4))).toEqual([HEX_A]);
    expect(h.kv.get(pendingDeletionChunkKey(1, 0))).toBe("");
    expect(h.kv.get(pendingDeletionChunkKey(1, 1))).toBe("");
  });

  it("fails closed when incomplete until full re-read succeeds", async () => {
    const h = setupDeletionsHarness();
    h.ctrl.applyLoadedState({
      gen: 1,
      chunkCount: 1,
      unloadedChunkKeys: [pendingDeletionChunkKey(1, 0)],
      incomplete: true,
      nextCommitted: [],
    });
    expect(h.ctrl.isIncomplete()).toBe(true);
    expect(await h.ctrl.persist(h.guard)).toBe(false);
    expect(h.writeOrder.length).toBe(0);

    h.kv.set(
      PENDING_ATTACHMENT_DELETIONS_SETTING,
      `enc:${JSON.stringify({ v: 2, gen: 1, chunkCount: 1 })}`,
    );
    h.kv.set(pendingDeletionChunkKey(1, 0), `enc:${JSON.stringify([HEX_B])}`);
    h.ctrl.getCommitted().add(HEX_A);
    expect(await h.ctrl.persist(h.guard)).toBe(true);
    expect(h.ctrl.isIncomplete()).toBe(false);
    expect(h.ctrl.getCommitted()).toEqual(new Set([HEX_A, HEX_B]));
  });

  it("pre-commits WAL, records delete event before releasing owner scope, promotes to committed, and aborts on undecrypted", async () => {
    const h = setupDeletionsHarness();
    const snap = [makeMessage(10, makeAttachmentBody("deadbeef00112233", HEX_A))];
    h.setPersistedTransfers([
      {
        storageId: OOO_KEY,
        fileId: "f-ooo",
        senderFpr: "aa bb cc",
        contactId: 1,
        groupId: null,
        direction: "in",
        status: "pending-ooo",
        verified: false,
        payload: "",
        updatedAt: 1,
      },
    ]);
    const handle = await h.ctrl.preCommitForConversation(snap, "1", h.guard, {
      contactId: 1,
      contactFpr: "AA BB CC",
    });
    expect(h.ctrl.isConversationPreCommitted({ contactId: 1 })).toBe(true);
    expect(h.ctrl.isEntryPreCommitted(HEX_A)).toBe(true);
    expect(h.ctrl.isEntryPreCommitted(OOO_KEY)).toBe(true);

    await handle.commit();
    expect(h.deleteEvents).toEqual([{ ownerReleasedDuringEvent: false }]);
    expect(h.ctrl.isConversationPreCommitted({ contactId: 1 })).toBe(false);
    expect(h.ctrl.isEntryPreCommitted(HEX_A)).toBe(false);
    expect(h.ctrl.getCommitted().has(HEX_A)).toBe(true);
    expect(h.ctrl.getCommitted().has(OOO_KEY)).toBe(true);

    // Undecrypted message fails closed and releases owner scope
    h.setUndecryptedIds(new Set([99]));
    await expect(
      h.ctrl.preCommitForConversation([makeMessage(99, "encrypted")], "1", h.guard, { contactId: 1 }),
    ).rejects.toThrow("未解密");
    expect(h.ctrl.isConversationPreCommitted({ contactId: 1 })).toBe(false);
  });

  it("retries deletions with backoff while skipping pre-committed entries and pruning live references", async () => {
    vi.useFakeTimers();
    const h = setupDeletionsHarness();
    h.setMessages({ "1": [makeMessage(1, makeAttachmentBody("3333333333333333", HEX_C))] });
    h.ctrl.getPreCommitted().set(formatWalPendingDeletionEntry({ kind: "c", id: "1", createdAt: 1000 }, HEX_B), 1);
    h.ctrl.getCommitted().add(HEX_A);
    h.ctrl.getCommitted().add(HEX_B);
    h.ctrl.getCommitted().add(HEX_C);
    h.ctrl.getCommitted().add(OOO_KEY);

    h.ctrl.scheduleRetry(h.guard);
    await vi.advanceTimersByTimeAsync(300);

    expect(h.deletedAttachments).toEqual([HEX_A]);
    expect(h.deletedTransfers).toEqual([HEX_A, OOO_KEY]);
    expect(h.ctrl.getCommitted()).toEqual(new Set([HEX_B]));
  });
});

describe("attachmentLifecycle — 待送达队列控制器", () => {
  function createGate() {
    let release!: () => void;
    const wait = new Promise<void>((resolve) => { release = resolve; });
    return { wait, release };
  }

  function setupDeliveriesHarness(hooks: {
    beforeEncrypt?: () => Promise<void>;
    beforeStatus?: () => Promise<void>;
  } = {}) {
    let alive = true;
    let writeToken: number | null = 1;
    let failSettingsOnce = 0;
    let failStatusCount = 0;
    const settingsWrites: string[] = [];
    const statusWrites: Array<{ id: number; status: Message["status"] }> = [];
    let messages: Record<string, Message[]> = {
      "1": [makeMessage(1, "att", { status: "sending" })],
    };
    const ctrl = createPendingAttachmentDeliveriesController({
      getCurrentGuard: () => ({ startEpoch: 1, wsEpoch: "ep1", writeToken }),
      isPersistSessionValid: (g) => alive && g.writeToken === writeToken,
      isSessionAliveWithToken: (g) => alive && g.writeToken !== null && g.writeToken === writeToken,
      withSameSessionEpochRetry: async (_s, _t, ep, fn) => fn(ep),
      settingsSet: async (k, v) => {
        if (k === PENDING_ATTACHMENT_DELIVERIES_SETTING && failSettingsOnce > 0) {
          failSettingsOnce -= 1;
          throw new Error("disk busy");
        }
        settingsWrites.push(v);
      },
      messageSetStatus: async (id, status) => {
        if (hooks.beforeStatus) await hooks.beforeStatus();
        if (failStatusCount > 0) {
          failStatusCount -= 1;
          throw new Error("status write failed");
        }
        statusWrites.push({ id, status });
      },
      encrypt: async (plain) => {
        if (hooks.beforeEncrypt) await hooks.beforeEncrypt();
        return `enc:${plain}`;
      },
      getMessages: () => messages,
      applyMessageStatusInMemory: (targetKey, msgRecordId, status) => {
        messages = {
          ...messages,
          [targetKey]: (messages[targetKey] ?? []).map((x) => (x.id === msgRecordId ? { ...x, status } : x)),
        };
      },
      setMessageStatusLocal: async (targetKey, msgRecordId, status) => {
        messages = {
          ...messages,
          [targetKey]: (messages[targetKey] ?? []).map((x) => (x.id === msgRecordId ? { ...x, status } : x)),
        };
        return true;
      },
    });
    const guard: AttachmentSessionGuard = { startEpoch: 1, wsEpoch: "ep1", writeToken: 1 };
    return {
      ctrl,
      guard,
      reopen: () => {
        ctrl.reset();
        writeToken = 2;
        return { ...guard, writeToken };
      },
      settingsWrites,
      statusWrites,
      getMessages: () => messages,
      setMessages: (m: Record<string, Message[]>) => {
        messages = m;
      },
      setFailSettings: (n: number) => {
        failSettingsOnce = n;
      },
      setFailStatus: (n: number) => {
        failStatusCount = n;
      },
      setAlive: (v: boolean) => {
        alive = v;
      },
    };
  }

  it("重开后新会话已提交的相同序号不能让旧会话误报持久化成功", async () => {
    const old = createGate();
    const h = setupDeliveriesHarness({ beforeEncrypt: vi.fn().mockReturnValueOnce(old.wait) });
    const stale = h.ctrl.persist(h.guard);
    const current = h.reopen();
    expect(await h.ctrl.persist(current)).toBe(true);
    old.release();
    expect(await stale).toBe(false);
    expect(h.settingsWrites).toHaveLength(1);
  });

  it("重开后旧会话的延迟写入结束，不得释放新会话同槽位的冲刷标记", async () => {
    vi.useFakeTimers();
    const old = createGate();
    const current = createGate();
    const beforeStatus = vi.fn().mockReturnValueOnce(old.wait).mockReturnValue(current.wait);
    const h = setupDeliveriesHarness({ beforeStatus });
    const flush = (guard: AttachmentSessionGuard) => {
      h.ctrl.getDeferredQueued().set(HEX_A, { ...guard, targetKey: "1", msgRecordId: 1, desiredStatus: "sent" });
      h.ctrl.flushDeferredQueuedStatuses();
    };
    flush(h.guard);
    flush(h.reopen());
    expect(beforeStatus).toHaveBeenCalledTimes(2);
    old.release();
    await vi.advanceTimersByTimeAsync(0);
    h.ctrl.flushDeferredQueuedStatuses();
    current.release();
    await vi.advanceTimersByTimeAsync(0);
    expect(beforeStatus).toHaveBeenCalledTimes(2);
    expect(h.getMessages()["1"][0].status).toBe("sent");
  });

  it("coalesces concurrent persist calls and preserves finalizing/completed during relay-switch clear", async () => {
    const h = setupDeliveriesHarness();
    h.ctrl.getRecords().set(HEX_A, makeDeliveryRecord({ baseTrackerPersisted: false, relayUrl: "wss://old" }));
    const p1 = h.ctrl.persist(h.guard);
    h.ctrl.getRecords().set(HEX_B, makeDeliveryRecord({ baseTrackerPersisted: false, relayUrl: "wss://new", finalizing: true }));
    const p2 = h.ctrl.persist(h.guard);
    const [r1, r2] = await Promise.all([p1, p2]);
    expect(r1).toBe(true);
    expect(r2).toBe(true);
    expect(h.ctrl.getRecords().get(HEX_A)!.baseTrackerPersisted).toBe(true);
    expect(h.ctrl.getRecords().get(HEX_B)!.baseTrackerPersisted).toBe(true);

    // Relay switch clears non-protected old relay entries but keeps finalizing/completed
    h.ctrl.getRecords().set(
      HEX_C,
      makeDeliveryRecord({ relayUrl: "wss://old", completedAwaitingSentCommit: true, remainingQueuedMsgIds: new Set() }),
    );
    await h.ctrl.clear(undefined, { onlyOtherRelayUrl: "wss://new" });
    expect(h.ctrl.getRecords().has(HEX_A)).toBe(false);
    expect(h.ctrl.getRecords().has(HEX_B)).toBe(true);
    expect(h.ctrl.getRecords().has(HEX_C)).toBe(true);
  });

  it("enforces positive tracker gate before queued commit, merges failures, and retries to sent", async () => {
    vi.useFakeTimers();
    const h = setupDeliveriesHarness();
    // Stale unpersisted tracker blocks queued commit and triggers persist
    h.ctrl.getRecords().set(
      HEX_A,
      makeDeliveryRecord({ baseTrackerPersisted: false, persistedReceiptVersion: 0, receiptVersion: 1 }),
    );
    expect(await h.ctrl.commitStatusDurable(HEX_A, "1", 1, "queued", h.guard)).toBe(false);
    expect(h.statusWrites).toEqual([]);

    // Once persisted, advance timers to let persist + flush transition to queued
    await vi.advanceTimersByTimeAsync(250);
    expect(h.statusWrites).toEqual([{ id: 1, status: "queued" }]);
    expect(h.getMessages()["1"][0].status).toBe("queued");

    // Failed sent commit merges into deferredQueued and retries on backoff
    h.setFailStatus(1);
    expect(await h.ctrl.commitStatusDurable(HEX_A, "1", 1, "sent", h.guard)).toBe(false);
    await vi.advanceTimersByTimeAsync(250);
    expect(h.statusWrites).toEqual([
      { id: 1, status: "queued" },
      { id: 1, status: "sent" },
    ]);
    expect(h.getMessages()["1"][0].status).toBe("sent");
  });

  it("skips packetToParent indexing for completedAwaitingSentCommit on load and serializes fallback writes", async () => {
    const h = setupDeliveriesHarness();
    h.ctrl.applyLoadedDeliveries(
      new Map([
        [
          HEX_A,
          makeDeliveryRecord({
            manifestMsgId: "m-done",
            completedAwaitingSentCommit: true,
            trackedPacketMsgIds: new Set(["m-done"]),
            remainingQueuedMsgIds: new Set(),
          }),
        ],
        [HEX_B, makeDeliveryRecord({ manifestMsgId: "m-live", remainingQueuedMsgIds: new Set(["c-live"]) })],
      ]),
    );
    expect(h.ctrl.getPacketToParent().has("m-done")).toBe(false);
    expect(h.ctrl.getPacketToParent().get("m-live")).toBe(HEX_B);
    expect(h.ctrl.getPacketToParent().get("c-live")).toBe(HEX_B);

    const order: string[] = [];
    h.ctrl.enqueueFallbackWrite(HEX_B, async () => {
      order.push("f1-start");
      await new Promise((r) => setTimeout(r, 10));
      order.push("f1-end");
      throw new Error("ignored");
    });
    h.ctrl.enqueueFallbackWrite(HEX_B, async () => {
      order.push("f2");
    });
    await new Promise((r) => setTimeout(r, 30));
    expect(order).toEqual(["f1-start", "f1-end", "f2"]);
  });

  it("reports false on repeated persist failure and resets cleanly on lock", async () => {
    vi.useFakeTimers();
    const h = setupDeliveriesHarness();
    h.ctrl.getRecords().set(HEX_A, makeDeliveryRecord({ baseTrackerPersisted: false }));
    h.setFailSettings(10);
    const p = h.ctrl.persist(h.guard);
    await vi.advanceTimersByTimeAsync(50);
    expect(await p).toBe(false);
    expect(h.ctrl.getRecords().get(HEX_A)!.baseTrackerPersisted).toBe(false);

    h.ctrl.reset();
    expect(h.ctrl.getRecords().size).toBe(0);
    expect(h.ctrl.getPacketToParent().size).toBe(0);
    expect(h.ctrl.getDeferredQueued().size).toBe(0);
  });
});
