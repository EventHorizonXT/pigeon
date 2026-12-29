import { describe, expect, it, vi } from "vitest";
import { sha256 } from "@noble/hashes/sha2.js";
import { b64, toHex, unb64, type BundleV2 } from "../lib/bundle";
import { bytesToBase64 } from "../lib/envelope";
import {
  FILE_CHUNK_SIZE,
  encodeAttachmentMessage,
  encryptFileChunk,
  totalChunksForSize,
} from "../lib/fileTransfer";
import {
  MAX_ATTACHMENT_FETCH_BYTES,
  MAX_ATTACHMENT_FETCH_CHUNKS,
  deriveAttachmentFetchPairCode,
  deriveHistoryPairCode,
  encodeAttachmentFetchPayload,
  generateHistorySessionId,
  parseAttachmentFetchPayload,
  parseHistorySyncPayload,
  stripAttachmentForHistory,
  type AttachmentFetchPayload,
  type AttachmentFetchReqPayload,
  type IncomingAttachmentFetchState,
  type OutgoingAttachmentFetchState,
} from "../lib/historySync";
import {
  createAttachmentFetchController,
  type AttachmentFetchController,
} from "../lib/attachmentFetchController";
import type {
  HistorySyncIncomingContext,
  HistorySyncRelayClient,
} from "../lib/historySyncController";
import { aeadDecrypt, aeadEncrypt, randomSeed } from "../lib/pq";
import type { AttachmentInfo, Contact, FileTransferState, Group, Message } from "../lib/types";

const MY_FPR = "1".repeat(40);
const PEER_FPR = "a".repeat(40);
const DEV_NEW = "dev_new_0001";
const DEV_OLD = "dev_old_0002";
const DEV_THIRD = "dev_third_003";
const FILE_ID = "0123456789abcdef0123456789abcdef";
const LOCAL_SLOT_OLD = "fedcba9876543210fedcba9876543210";
const LOCAL_SLOT_SECRET = "99999999999999999999999999999999";

const DUMMY_BUNDLE = {} as BundleV2;
const LOCAL_KEY = randomSeed(32);

function makeBytes(len: number, seed = 7): Uint8Array {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i += 1) {
    out[i] = (i * 31 + seed) & 0xff;
  }
  return out;
}

function makeFakePga2Frame(slot: string, idx: number, plain: Uint8Array, totalChunks: number): Uint8Array {
  const nonce = randomSeed(24);
  const aad = new TextEncoder().encode(`fake-pga2|${slot}|${idx}|${totalChunks}`);
  const ct = aeadEncrypt(LOCAL_KEY, nonce, plain, aad);
  const frame = new Uint8Array(4 + 24 + ct.byteLength);
  frame.set([0x50, 0x47, 0x41, 0x32], 0); // PGA2
  frame.set(nonce, 4);
  frame.set(ct, 28);
  return frame;
}

function openFakePga2Frame(
  slot: string,
  idx: number,
  frame: Uint8Array,
  totalChunks: number,
): { plain: Uint8Array; format: string; isFinal: boolean; totalChunks: number } {
  const nonce = frame.slice(4, 28);
  const ct = frame.slice(28);
  const aad = new TextEncoder().encode(`fake-pga2|${slot}|${idx}|${totalChunks}`);
  const plain = aeadDecrypt(LOCAL_KEY, nonce, ct, aad);
  return { plain, format: "pga2", isFinal: idx === totalChunks - 1, totalChunks };
}

function makeAttachmentDisk(slots?: Record<string, { plain: Uint8Array; sha?: string; verified?: boolean }>) {
  // Store encrypted frames per slot as length-prefixed concatenation so streamDecryptLocalAttachment works verbatim
  const framesBySlot = new Map<string, Uint8Array[]>();
  const metaBySlot = new Map<string, { plainSize: number | null; sha256: string | null; totalChunks: number | null; verified?: boolean }>();

  const seedPlain = (slot: string, plain: Uint8Array, opts?: { sha?: string | null; verified?: boolean; plainSize?: number | null; totalChunks?: number | null }) => {
    const totalChunks = totalChunksForSize(plain.byteLength);
    const frames: Uint8Array[] = [];
    if (plain.byteLength === 0) {
      frames.push(makeFakePga2Frame(slot, 0, new Uint8Array(0), 1));
    } else {
      for (let i = 0; i < totalChunks; i += 1) {
        frames.push(
          makeFakePga2Frame(
            slot,
            i,
            plain.slice(i * FILE_CHUNK_SIZE, Math.min(plain.byteLength, (i + 1) * FILE_CHUNK_SIZE)),
            totalChunks,
          ),
        );
      }
    }
    framesBySlot.set(slot, frames);
    metaBySlot.set(slot, {
      plainSize: opts?.plainSize !== undefined ? opts.plainSize : plain.byteLength,
      sha256: opts?.sha !== undefined ? opts.sha : toHex(sha256(plain)),
      totalChunks: opts?.totalChunks !== undefined ? opts.totalChunks : totalChunks,
      verified: opts && "verified" in opts ? opts.verified : true,
    });
  };

  if (slots) {
    for (const [sid, cfg] of Object.entries(slots)) {
      seedPlain(sid, cfg.plain, { sha: cfg.sha, verified: cfg.verified });
    }
  }

  const encodeSlotBytes = (slot: string): Uint8Array => {
    const frames = framesBySlot.get(slot) ?? [];
    // The test stream reader below expects length-prefixed synthetic frames.
    let total = 0;
    for (const f of frames) total += 4 + f.byteLength;
    const out = new Uint8Array(total);
    const dv = new DataView(out.buffer);
    let off = 0;
    for (const f of frames) {
      dv.setUint32(off, f.byteLength, false);
      off += 4;
      out.set(f, off);
      off += f.byteLength;
    }
    return out;
  };

  const putChunk = (slot: string, idx: number, dataB64: string) => {
    const arr = framesBySlot.get(slot) ?? [];
    arr[idx] = unb64(dataB64);
    framesBySlot.set(slot, arr);
  };

  const info = (slot: string): AttachmentInfo => {
    const meta = metaBySlot.get(slot);
    if (!meta) {
      // 对齐真实 webDb/Tauri 语义：仅 attachmentPutChunk 不会产生 metadata，必须经 attachmentAssemble 后 exists 才为 true
      return { exists: false, size: 0, verified: false, format: null, plainSize: null, sha256: null, totalChunks: null };
    }
    const frames = framesBySlot.get(slot) ?? [];
    const totalBytes = frames.reduce((s, f) => s + (f?.byteLength ?? 0), 0);
    return {
      exists: true,
      size: totalBytes,
      verified: meta.verified as boolean,
      format: "pga2",
      plainSize: meta.plainSize,
      sha256: meta.sha256,
      totalChunks: meta.totalChunks,
    };
  };

  const assemble = (slot: string, totalChunks: number) => {
    const frames = framesBySlot.get(slot) ?? [];
    for (let i = 0; i < totalChunks; i += 1) {
      if (!frames[i]) throw new Error(`missing_chunk_${i}`);
    }
    metaBySlot.set(slot, { plainSize: 0, sha256: "", totalChunks, verified: false });
  };

  const markVerified = (slot: string, m: { plainSize: number; sha256: string; totalChunks: number }) => {
    if (!metaBySlot.has(slot)) throw new Error("not_assembled");
    metaBySlot.set(slot, { ...m, verified: true });
  };

  const getRawFrames = (slot: string) => framesBySlot.get(slot) ?? [];
  const getReassembledPlain = (slot: string): Uint8Array => {
    const frames = framesBySlot.get(slot) ?? [];
    const totalChunks = frames.length;
    const parts = frames.map((f, idx) => openFakePga2Frame(slot, idx, f, totalChunks).plain);
    const len = parts.reduce((s, p) => s + p.byteLength, 0);
    const out = new Uint8Array(len);
    let off = 0;
    for (const p of parts) {
      out.set(p, off);
      off += p.byteLength;
    }
    return out;
  };

  const verifyIntegrity = (slot: string, expectedSize: number, expectedSha: string, expectedTotalChunks?: number) => {
    const meta = metaBySlot.get(slot);
    if (!meta) return false;
    const frames = framesBySlot.get(slot);
    if (!frames || frames.length === 0) return false;
    if (expectedTotalChunks !== undefined && frames.length !== expectedTotalChunks) return false;
    const plain = getReassembledPlain(slot);
    return plain.byteLength === expectedSize && toHex(sha256(plain)) === expectedSha.toLowerCase();
  };

  return { seedPlain, encodeSlotBytes, putChunk, assemble, info, markVerified, getRawFrames, getReassembledPlain, verifyIntegrity, framesBySlot, metaBySlot };
}

function makeHarness(opts: {
  deviceId: string;
  deviceName: string;
  contacts?: Contact[];
  groups?: Group[];
  messagesByConv?: Record<string, Message[]>;
  disk?: ReturnType<typeof makeAttachmentDisk>;
  sendHook?: (payload: AttachmentFetchPayload, msgId: string, targetDeviceId: string, client: HistorySyncRelayClient) => boolean;
  putChunkHook?: (storageId: string, idx: number, dataB64: string, epoch?: string) => Promise<void> | void;
  assembleHook?: (storageId: string, totalChunks: number) => Promise<void> | void;
  verifyHook?: (storageId: string, expectedSize: number, expectedSha: string, expectedTotalChunks?: number) => Promise<boolean> | boolean;
  markVerifiedHook?: (storageId: string) => Promise<void> | void;
  infoHook?: (storageId: string, next: () => AttachmentInfo) => Promise<AttachmentInfo> | AttachmentInfo;
  encryptChunkHook?: (storageId: string, idx: number) => Promise<void> | void;
  readChunkHook?: (storageId: string, offset: number, length: number) => Promise<void> | void;
  epochRetryHook?: <T>(fn: (wsEpoch?: string) => Promise<T>) => Promise<T>;
  sealHook?: (payload: AttachmentFetchPayload) => Promise<void> | void;
  decryptRowsHook?: (rows: Message[]) => Promise<Message[]> | Message[];
  failedIds?: number[];
  messagesListSpy?: (kind: "dm" | "group", key: number | string, messageId?: number) => void;
  onEmitPayload?: (msgId: string, payload: AttachmentFetchPayload, targetDeviceId: string) => void;
}) {
  const disk = opts.disk ?? makeAttachmentDisk();
  const contacts = opts.contacts ?? [{ id: 1, name: "Alice", publicKey: "pk", fingerprint: PEER_FPR, verified: true, createdAt: 1000 }];
  const groups = opts.groups ?? [];
  const messagesByConv = opts.messagesByConv ?? {};
  const fileTransfers: Record<string, FileTransferState> = {};
  const toasts: Array<{ text: string; kind?: string }> = [];
  const ackedQueueIds: number[] = [];
  const blockedSlots = new Set<string>();
  const deleteGens = new Map<string, number>();
  let convBlocked = false;
  let incomingState: IncomingAttachmentFetchState | null = null;
  let outgoingState: OutgoingAttachmentFetchState | null = null;
  let connGen = 1;
  let epoch = 1;
  let writeToken: number | null = 1;
  let cryptoReady = true;
  let deviceSyncEnabled = true;
  const callLog: string[] = [];

  const client: HistorySyncRelayClient = {
    status: "online",
    getConnectionGen: () => connGen,
    syncSend: (msgId, blocks, targetDeviceId) => {
      const payload = JSON.parse(blocks[0]) as AttachmentFetchPayload;
      if (opts.onEmitPayload) opts.onEmitPayload(msgId, payload, targetDeviceId);
      if (opts.sendHook) return opts.sendHook(payload, msgId, targetDeviceId, client);
      queueMicrotask(() => ctrl.handleSyncAck(client, msgId, 1, 0));
      return true;
    },
    ack: (ids) => ackedQueueIds.push(...ids),
  };

  let ctrl: AttachmentFetchController;
  const makeCtx = (overrides?: Partial<HistorySyncIncomingContext>): HistorySyncIncomingContext => ({
    boundClient: client,
    startConnGen: connGen,
    startEpoch: epoch,
    writeToken,
    isCurrent: () => cryptoReady && client.status === "online" && client.getConnectionGen() === connGen,
    ...overrides,
  });

  ctrl = createAttachmentFetchController({
    session: {
      getIdentity: () => ({
        myFpr: MY_FPR,
        myDeviceId: opts.deviceId,
        myDeviceName: opts.deviceName,
        startEpoch: epoch,
        wsEpoch: "ws-1",
        writeToken,
      }),
      isCryptoReady: () => cryptoReady,
      getRelay: () => ({ client, deviceSyncEnabled }),
      getPadSealedMessages: () => true,
      getMyBundle: async () => DUMMY_BUNDLE,
      sealAndSplit: async ({ payload }) => {
        if (opts.sealHook) await opts.sealHook(payload);
        return [encodeAttachmentFetchPayload(payload)];
      },
      decryptMessageRowsWithStatus: async (rows) => ({
        rows: opts.decryptRowsHook ? await opts.decryptRowsHook(rows) : rows,
        failedIds: opts.failedIds ?? [],
      }),
    },
    storage: {
      contactsList: async () => contacts,
      groupsList: async () => groups,
      messagesList: async (contactId, messageId) => {
        opts.messagesListSpy?.("dm", contactId, messageId);
        return messagesByConv[String(contactId)] ?? [];
      },
      messagesListByGroup: async (groupId, messageId) => {
        opts.messagesListSpy?.("group", groupId, messageId);
        return messagesByConv[groupId] ?? [];
      },
      attachmentInfo: async (sid) => {
        callLog.push(`info:${sid}`);
        if (opts.infoHook) return opts.infoHook(sid, () => disk.info(sid));
        return disk.info(sid);
      },
      attachmentReadChunk: async (sid, offset, length) => {
        callLog.push(`read:${sid}`);
        if (opts.readChunkHook) await opts.readChunkHook(sid, offset, length);
        const bytes = disk.encodeSlotBytes(sid);
        const slice = bytes.slice(offset, offset + length);
        return { dataB64: bytesToBase64(slice), totalSize: bytes.byteLength, eof: offset + slice.byteLength >= bytes.byteLength };
      },
      attachmentPutChunk: async (sid, idx, dataB64, epoch) => {
        callLog.push(`put:${sid}:${idx}`);
        if (opts.putChunkHook) await opts.putChunkHook(sid, idx, dataB64, epoch);
        disk.putChunk(sid, idx, dataB64);
      },
      attachmentAssemble: async (sid, totalChunks) => {
        callLog.push(`assemble:${sid}:${totalChunks}`);
        if (opts.assembleHook) await opts.assembleHook(sid, totalChunks);
        disk.assemble(sid, totalChunks);
      },
      encryptLocalAttachmentChunk: async (sid, idx, plain, totalChunks) => {
        if (opts.encryptChunkHook) await opts.encryptChunkHook(sid, idx);
        return makeFakePga2Frame(sid, idx, plain, totalChunks);
      },
      decryptLocalAttachmentChunk: async (sid, idx, frameBytes, dOpts) => {
        callLog.push(`decrypt:${sid}:${idx}`);
        const dec = openFakePga2Frame(sid, idx, frameBytes, dOpts?.expectedTotalChunks ?? 1);
        return { ...dec, format: "pga2" as const };
      },
      verifyAssembledFileIntegrity: async (sid, expectedSize, expectedSha, expectedTotalChunks) => {
        callLog.push(`verify:${sid}`);
        if (opts.verifyHook) return opts.verifyHook(sid, expectedSize, expectedSha, expectedTotalChunks);
        return disk.verifyIntegrity(sid, expectedSize, expectedSha, expectedTotalChunks);
      },
      attachmentMarkVerified: async (sid, meta) => {
        callLog.push(`markVerified:${sid}`);
        if (opts.markVerifiedHook) await opts.markVerifiedHook(sid);
        disk.markVerified(sid, meta);
      },
      withSameSessionEpochRetry: async (_s, _t, wsEpoch, fn) =>
        opts.epochRetryHook ? opts.epochRetryHook(fn) : fn(wsEpoch),
      withFileSlotLock: async (_sid, fn) => fn(),
      isSlotBlocked: (sid) => blockedSlots.has(sid),
      getPhysicalDeleteGen: (sid) => deleteGens.get(sid) ?? 0,
      isConversationBlocked: () => convBlocked,
      isRoomBoundDmFpr: (fpr) => fpr === "r".repeat(40),
      isRoomBoundGroupId: (gid) => gid === "g_room_only",
    },
    ui: {
      getMessages: () => messagesByConv,
      getContacts: () => contacts,
      getGroups: () => groups,
      updateFileTransfer: (sid, patch) => {
        const cur = fileTransfers[sid] ?? patch.initial;
        if (!cur) return;
        const { initial: _drop, ...rest } = patch;
        fileTransfers[sid] = { ...cur, ...rest };
        if (rest.status === "ready") callLog.push(`uiReady:${sid}`);
      },
      setIncomingState: (updater) => {
        incomingState = updater(incomingState);
      },
      setOutgoingState: (updater) => {
        outgoingState = updater(outgoingState);
      },
      toast: (text, kind) => toasts.push({ text, kind }),
    },
    timers: {
      sendPacingMs: 0,
      relayAckTimeoutMs: 2000,
      chunkAckTimeoutMs: 2000,
      idleTimeoutMs: 2000,
    },
  });

  return {
    get ctrl() {
      return ctrl;
    },
    disk,
    client,
    fileTransfers,
    toasts,
    ackedQueueIds,
    blockedSlots,
    deleteGens,
    callLog,
    messagesByConv,
    getIncoming: () => incomingState,
    getOutgoing: () => outgoingState,
    setConvBlocked: (v: boolean) => {
      convBlocked = v;
    },
    setCryptoReady: (v: boolean) => {
      cryptoReady = v;
    },
    setDeviceSyncEnabled: (v: boolean) => {
      deviceSyncEnabled = v;
    },
    setConnGen: (v: number) => {
      connGen = v;
    },
    setEpoch: (v: number, tok: number | null) => {
      epoch = v;
      writeToken = tok;
    },
    makeCtx,
  };
}

// Mock streamDecryptLocalAttachment so our synthetic test frames don't depend on Rust's internal header bytes,
// while still exercising exact controller chunking, SHA/size checking, encryption, and zeroization logic.
vi.mock("../lib/localCrypto", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/localCrypto")>();
  return {
    ...actual,
    streamDecryptLocalAttachment: async (
      storageId: string,
      _handle: unknown,
      readChunk: (offset: number, length: number) => Promise<{ bytes: Uint8Array; totalSize: number; eof: boolean }>,
      onPlain: (plain: Uint8Array) => Promise<void>,
      opts?: {
        signal?: AbortSignal;
        expectedPlainSize?: number;
        expectedSha256?: string;
        decryptFrame?: (s: string, i: number, b: Uint8Array, dOpts: { requireEncrypted: boolean; expectedTotalChunks?: number }) => Promise<{ plain: Uint8Array }>;
      },
    ) => {
      const first = await readChunk(0, 64 * 1024 * 1024);
      if (opts?.signal?.aborted) throw new Error("aborted");
      const buf = first.bytes;
      const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
      const frames: Uint8Array[] = [];
      let off = 0;
      while (off < buf.byteLength) {
        const len = dv.getUint32(off, false);
        off += 4;
        frames.push(buf.slice(off, off + len));
        off += len;
      }
      const parts: Uint8Array[] = [];
      for (let idx = 0; idx < frames.length; idx += 1) {
        const dec = await opts!.decryptFrame!(storageId, idx, frames[idx], {
          requireEncrypted: true,
          expectedTotalChunks: frames.length,
        });
        parts.push(dec.plain);
      }
      const total = parts.reduce((s, p) => s + p.byteLength, 0);
      const all = new Uint8Array(total);
      let w = 0;
      for (const p of parts) {
        all.set(p, w);
        w += p.byteLength;
      }
      if (opts?.expectedPlainSize !== undefined && all.byteLength !== opts.expectedPlainSize) {
        throw new Error("size_mismatch");
      }
      if (opts?.expectedSha256 && toHex(sha256(all)) !== opts.expectedSha256.toLowerCase()) {
        throw new Error("sha_mismatch");
      }
      for (const p of parts) await onPlain(p);
    },
  };
});

async function flushMicrotasks(rounds = 15) {
  for (let i = 0; i < rounds; i += 1) {
    await Promise.resolve();
  }
}

describe("attachmentFetch protocol codec", () => {
  it("validates round-trips, rejects malformed/oversized frames, and stays invisible to legacy parser", () => {
    const sid = generateHistorySessionId();
    const sha = toHex(sha256(new Uint8Array([1, 2, 3])));
    const req: AttachmentFetchReqPayload = {
      v: 1,
      kind: "pigeon-att-fetch-req",
      sessionId: sid,
      fromDeviceId: DEV_NEW,
      toDeviceId: DEV_OLD,
      requesterName: "NewPhone",
      createdAt: 1000,
      expiresAt: 61_000,
      targetType: "dm",
      peerFpr: PEER_FPR,
      msgId: "m-1",
      fileId: FILE_ID,
      name: "report.pdf",
      mime: "application/pdf",
      size: 3,
      sha256: sha,
      totalChunks: 1,
    };
    const encoded = encodeAttachmentFetchPayload(req);
    expect(parseHistorySyncPayload(encoded)).toBeNull();
    expect(parseAttachmentFetchPayload(encoded)).toEqual(req);

    // Injected storageId must be stripped by parser
    const injected = JSON.stringify({ ...req, storageId: LOCAL_SLOT_SECRET });
    const parsedInjected = parseAttachmentFetchPayload(injected) as Record<string, unknown> | null;
    expect(parsedInjected).not.toBeNull();
    expect("storageId" in parsedInjected!).toBe(false);

    // 0-byte attachment valid (totalChunks = 1)
    const zeroReq = { ...req, size: 0, sha256: toHex(sha256(new Uint8Array(0))), totalChunks: 1 };
    expect(parseAttachmentFetchPayload(JSON.stringify(zeroReq))).not.toBeNull();

    // Oversized size/chunks rejected
    expect(
      parseAttachmentFetchPayload(
        JSON.stringify({ ...req, size: MAX_ATTACHMENT_FETCH_BYTES + 1, totalChunks: MAX_ATTACHMENT_FETCH_CHUNKS + 1 }),
      ),
    ).toBeNull();
    // Mismatched totalChunks rejected
    expect(parseAttachmentFetchPayload(JSON.stringify({ ...req, totalChunks: 2 }))).toBeNull();
    // Mixed peerFpr and groupId rejected
    expect(parseAttachmentFetchPayload(JSON.stringify({ ...req, groupId: "g_abc123" }))).toBeNull();
    // Same device ID rejected
    expect(parseAttachmentFetchPayload(JSON.stringify({ ...req, toDeviceId: DEV_NEW }))).toBeNull();
    // Invalid base64 key length rejected
    expect(
      parseAttachmentFetchPayload(
        JSON.stringify({
          v: 1,
          kind: "pigeon-att-fetch-accept",
          sessionId: sid,
          fromDeviceId: DEV_OLD,
          toDeviceId: DEV_NEW,
          fileId: FILE_ID,
          size: 3,
          sha256: sha,
          totalChunks: 1,
          fileKeyB64: b64(new Uint8Array(16)),
        }),
      ),
    ).toBeNull();
    // Invalid nonce length rejected
    expect(
      parseAttachmentFetchPayload(
        JSON.stringify({
          v: 1,
          kind: "pigeon-att-fetch-chunk",
          sessionId: sid,
          fromDeviceId: DEV_OLD,
          toDeviceId: DEV_NEW,
          fileId: FILE_ID,
          idx: 0,
          totalChunks: 1,
          fileSha256: sha,
          nonceB64: b64(new Uint8Array(12)),
          ctB64: b64(new Uint8Array(32)),
        }),
      ),
    ).toBeNull();

    // Domain separation of pair codes
    expect(deriveAttachmentFetchPairCode(MY_FPR, sid, DEV_NEW, DEV_OLD)).not.toBe(
      deriveHistoryPairCode(MY_FPR, sid, DEV_NEW, DEV_OLD),
    );
  });

  it("preserves att.cancelled in stripAttachmentForHistory", () => {
    const body = encodeAttachmentMessage({
      fileId: FILE_ID,
      storageId: LOCAL_SLOT_OLD,
      name: "cancelled.bin",
      mime: "application/octet-stream",
      size: 128,
      sha256: toHex(sha256(new Uint8Array(128))),
      totalChunks: 1,
      cancelled: true,
    });
    const stripped = stripAttachmentForHistory(body);
    const parsed = JSON.parse(stripped.slice("__PIGEON_ATTACHMENT_V1__:".length));
    expect(parsed.cancelled).toBe(true);
    expect(parsed.syncedFromOtherDevice).toBe(true);
    expect(parsed.storageId).toBeUndefined();
  });
});

describe("attachmentFetchController end-to-end & security boundaries", () => {
  function wirePair(plainBytes: Uint8Array, opts?: {
    targetType?: "dm" | "group";
    messagesListSpy?: () => void;
    failedRequesterIds?: number[];
    failedResponderIds?: number[];
    putChunkHook?: (storageId: string, idx: number, dataB64: string) => Promise<void> | void;
    verifyHook?: (storageId: string, expectedSize: number, expectedSha: string, expectedTotalChunks?: number) => Promise<boolean> | boolean;
    markVerifiedHook?: (storageId: string) => Promise<void> | void;
    deferDoneRelayAck?: boolean;
  }) {
    const sha = toHex(sha256(plainBytes));
    const totalChunks = totalChunksForSize(plainBytes.byteLength);
    const targetType = opts?.targetType ?? "dm";
    const groupId = targetType === "group" ? "g_team_1234" : null;
    const convKey = targetType === "group" ? groupId! : "1";
    const groups: Group[] = targetType === "group" ? [{ id: groupId!, name: "Team", creator: MY_FPR, members: [MY_FPR, PEER_FPR], createdAt: 100 }] : [];

    const oldBody = encodeAttachmentMessage({
      fileId: FILE_ID,
      storageId: LOCAL_SLOT_OLD,
      name: "photo.png",
      mime: "image/png",
      size: plainBytes.byteLength,
      sha256: sha,
      totalChunks,
    });
    const newBody = encodeAttachmentMessage({
      fileId: FILE_ID,
      name: "photo.png",
      mime: "image/png",
      size: plainBytes.byteLength,
      sha256: sha,
      totalChunks,
      syncedFromOtherDevice: true,
    });
    const oldMsg: Message = {
      id: 10,
      contactId: targetType === "dm" ? 1 : null,
      groupId,
      direction: "in",
      body: oldBody,
      msgId: "msg-att-1",
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: PEER_FPR,
      createdAt: 5000,
      channel: "relay",
    };
    const newMsg: Message = { ...oldMsg, id: 20, body: newBody };

    const oldDisk = makeAttachmentDisk({
      [LOCAL_SLOT_OLD]: { plain: plainBytes, sha, verified: true },
      [LOCAL_SLOT_SECRET]: { plain: new TextEncoder().encode("TOP_SECRET"), verified: true },
    });
    const newDisk = makeAttachmentDisk();

    let queueSeq = 100;
    const oldWire: Array<AttachmentFetchPayload> = [];
    const newWire: Array<AttachmentFetchPayload> = [];
    let deferredDoneRelayAck: (() => void) | null = null;

    const requester = makeHarness({
      deviceId: DEV_NEW,
      deviceName: "NewDevice",
      groups,
      messagesByConv: { [convKey]: [newMsg] },
      disk: newDisk,
      failedIds: opts?.failedRequesterIds,
      messagesListSpy: opts?.messagesListSpy,
      putChunkHook: opts?.putChunkHook,
      verifyHook: opts?.verifyHook,
      markVerifiedHook: opts?.markVerifiedHook,
      sendHook: (payload, msgId, _target, client) => {
        newWire.push(payload);
        const qid = ++queueSeq;
        queueMicrotask(() => {
          requester.ctrl.handleSyncAck(client, msgId, 1, 0);
          void responder.ctrl.handlePayload(payload, DEV_NEW, qid, responder.makeCtx());
        });
        return true;
      },
    });

    const responder = makeHarness({
      deviceId: DEV_OLD,
      deviceName: "OldDevice",
      groups,
      messagesByConv: { [convKey]: [oldMsg] },
      disk: oldDisk,
      failedIds: opts?.failedResponderIds,
      sendHook: (payload, msgId, _target, client) => {
        oldWire.push(payload);
        const qid = ++queueSeq;
        if (opts?.deferDoneRelayAck && payload.kind === "pigeon-att-fetch-done") {
          deferredDoneRelayAck = () => responder.ctrl.handleSyncAck(client, msgId, 1, 0);
          queueMicrotask(() => {
            void requester.ctrl.handlePayload(payload, DEV_OLD, qid, requester.makeCtx());
          });
          return true;
        }
        queueMicrotask(() => {
          responder.ctrl.handleSyncAck(client, msgId, 1, 0);
          void requester.ctrl.handlePayload(payload, DEV_OLD, qid, requester.makeCtx());
        });
        return true;
      },
    });

    return {
      requester,
      responder,
      oldWire,
      newWire,
      convKey,
      newMsg,
      sha,
      totalChunks,
      fireDeferredDoneRelayAck: () => deferredDoneRelayAck?.(),
    };
  }

  it("transfers multi-chunk DM attachment after explicit approval, preserves order, and never duplicates messages", async () => {
    const plain = makeBytes(FILE_CHUNK_SIZE * 2 + 1234, 19);
    const pair = wirePair(plain, { deferDoneRelayAck: true });
    const reqOk = await pair.requester.ctrl.requestFetch({
      messageId: 20,
      conversationKey: pair.convKey,
      targetDeviceId: DEV_OLD,
      targetDeviceName: "OldDevice",
    });
    expect(reqOk).toBe(true);
    await flushMicrotasks(20);

    const inc = pair.responder.getIncoming();
    const out = pair.requester.getOutgoing();
    expect(inc?.phase).toBe("awaiting_approval");
    expect(out?.phase).toBe("awaiting_approval");
    expect(inc?.pairCode).toBe(out?.pairCode);
    // Before approval: zero disk reads, zero chunks sent, never ready
    expect(pair.responder.callLog.some((x) => x.startsWith("read:"))).toBe(false);
    expect(pair.oldWire.length).toBe(0);
    expect(pair.requester.fileTransfers[FILE_ID]?.status).not.toBe("ready");

    // Wrong expectedSessionId is ignored
    await pair.responder.ctrl.approveFetch("f".repeat(32));
    expect(pair.responder.getIncoming()?.phase).toBe("awaiting_approval");

    // Explicit approval triggers transfer
    const approvePromise = pair.responder.ctrl.approveFetch(inc!.sessionId);
    await flushMicrotasks(120);

    // Out-of-order done-ack arrives before responder's relay sync_ack for done
    expect(pair.requester.getOutgoing()?.phase).toBe("done");
    expect(pair.requester.fileTransfers[FILE_ID]?.status).toBe("ready");
    expect(pair.responder.getIncoming()?.deliveryState).toBe("receiver_confirmed");

    pair.fireDeferredDoneRelayAck();
    await approvePromise;

    expect(pair.responder.getIncoming()?.phase).toBe("done");
    expect(pair.responder.getIncoming()?.deliveryState).toBe("receiver_confirmed");
    // No duplicate messages inserted
    expect(pair.requester.messagesByConv[pair.convKey].length).toBe(1);
    // Byte-for-byte integrity
    expect(pair.requester.disk.getReassembledPlain(FILE_ID)).toEqual(plain);
    // Strict ordering: assemble -> verify -> markVerified -> uiReady
    const assembleIdx = pair.requester.callLog.indexOf(`assemble:${FILE_ID}:3`);
    const verifyIdx = pair.requester.callLog.indexOf(`verify:${FILE_ID}`);
    const markIdx = pair.requester.callLog.indexOf(`markVerified:${FILE_ID}`);
    const readyIdx = pair.requester.callLog.indexOf(`uiReady:${FILE_ID}`);
    expect(assembleIdx).toBeGreaterThan(-1);
    expect(verifyIdx).toBeGreaterThan(assembleIdx);
    expect(markIdx).toBeGreaterThan(verifyIdx);
    expect(readyIdx).toBeGreaterThan(markIdx);
  });

  it("transfers 300000-byte attachment across reject+retry, refuses storageId collision overwrite, and avoids unhandled rejection on cancel during emit", async () => {
    const plain = makeBytes(300_000, 41);
    const pair = wirePair(plain);
    // First attempt rejected by old device
    expect(
      await pair.requester.ctrl.requestFetch({
        messageId: 20,
        conversationKey: pair.convKey,
        targetDeviceId: DEV_OLD,
      }),
    ).toBe(true);
    await flushMicrotasks(20);
    await pair.responder.ctrl.rejectFetch("denied", pair.responder.getIncoming()!.sessionId);
    await flushMicrotasks(20);
    expect(pair.requester.getOutgoing()?.phase).toBe("rejected");
    expect(pair.requester.disk.info(FILE_ID).exists).toBe(false);

    // Retry succeeds: assemble -> verify -> markVerified -> ready
    expect(
      await pair.requester.ctrl.requestFetch({
        messageId: 20,
        conversationKey: pair.convKey,
        targetDeviceId: DEV_OLD,
      }),
    ).toBe(true);
    await flushMicrotasks(20);
    await pair.responder.ctrl.approveFetch(pair.responder.getIncoming()!.sessionId);
    await flushMicrotasks(100);
    expect(pair.requester.getOutgoing()?.phase).toBe("done");
    expect(pair.requester.disk.info(FILE_ID).verified).toBe(true);
    expect(pair.requester.disk.getReassembledPlain(FILE_ID)).toEqual(plain);

    // StorageId collision: existing DIFFERENT verified original MUST NOT be overwritten
    const collidingBytes = new TextEncoder().encode("EXISTING_OTHER_ORIGINAL");
    const colPair = wirePair(makeBytes(512, 9));
    colPair.requester.disk.seedPlain(FILE_ID, collidingBytes, { verified: true });
    expect(
      await colPair.requester.ctrl.requestFetch({
        messageId: 20,
        conversationKey: colPair.convKey,
        targetDeviceId: DEV_OLD,
      }),
    ).toBe(false);
    expect(colPair.requester.toasts.some((t) => t.text.includes("已存在其他或元数据不完整的原件"))).toBe(true);
    expect(colPair.requester.disk.getReassembledPlain(FILE_ID)).toEqual(collidingBytes);

    // Cancel responder while chunk emitPayload is suspended (ackPromise created before emitPayload returns)
    try {
      const slowPair = wirePair(makeBytes(256, 17));
      const origSyncSend = slowPair.responder.client.syncSend;
      let releaseChunkSend: (() => void) | null = null;
      slowPair.responder.client.syncSend = (msgId, blocks, target) => {
        const p = JSON.parse(blocks[0]) as AttachmentFetchPayload;
        if (p.kind === "pigeon-att-fetch-chunk") {
          releaseChunkSend = () => slowPair.responder.ctrl.handleSyncAck(slowPair.responder.client, msgId, 1, 0);
          return true; // hold sync_ack so emitPayload stays suspended
        }
        return origSyncSend(msgId, blocks, target);
      };
      await slowPair.requester.ctrl.requestFetch({ messageId: 20, conversationKey: slowPair.convKey, targetDeviceId: DEV_OLD });
      await flushMicrotasks(20);
      const sendTask = slowPair.responder.ctrl.approveFetch(slowPair.responder.getIncoming()!.sessionId);
      await flushMicrotasks(20);
      expect(releaseChunkSend).not.toBeNull();
      await slowPair.responder.ctrl.cancelFetch("responder");
      releaseChunkSend!();
      await sendTask;
      await flushMicrotasks(20);
      slowPair.requester.ctrl.abortAll(true);
    } finally {
    }
  });

  it("ignores forged storageId, rejects missing/cancelled/room-bound/oversized/busy requests", async () => {
    const plain = makeBytes(64);
    const pair = wirePair(plain);
    const nowMs = Date.now();
    const sid1 = generateHistorySessionId();
    const forgedReq = {
      v: 1,
      kind: "pigeon-att-fetch-req",
      sessionId: sid1,
      fromDeviceId: DEV_NEW,
      toDeviceId: DEV_OLD,
      requesterName: "Attacker",
      createdAt: nowMs,
      expiresAt: nowMs + 60_000,
      targetType: "dm",
      peerFpr: PEER_FPR,
      msgId: "msg-att-1",
      fileId: FILE_ID,
      storageId: LOCAL_SLOT_SECRET, // Attempt arbitrary slot read
      name: "secret.txt",
      mime: "text/plain",
      size: plain.byteLength,
      sha256: pair.sha,
      totalChunks: 1,
    };
    const parsed = parseAttachmentFetchPayload(JSON.stringify(forgedReq)) as AttachmentFetchReqPayload;
    await pair.responder.ctrl.handlePayload(parsed, DEV_NEW, 1, pair.responder.makeCtx());
    expect(pair.responder.getIncoming()?.phase).toBe("awaiting_approval");
    // Responder checked ONLY its own authorized slot, NEVER LOCAL_SLOT_SECRET
    expect(pair.responder.callLog.some((x) => x.includes(LOCAL_SLOT_SECRET))).toBe(false);
    expect(pair.responder.callLog.some((x) => x.includes(LOCAL_SLOT_OLD))).toBe(true);

    // Duplicate req with same sessionId ACKs silently without busy reject
    const prevRejectCount = pair.oldWire.filter((f) => f.kind === "pigeon-att-fetch-reject").length;
    await pair.responder.ctrl.handlePayload(parsed, DEV_NEW, 2, pair.responder.makeCtx());
    expect(pair.responder.ackedQueueIds).toContain(2);
    expect(pair.oldWire.filter((f) => f.kind === "pigeon-att-fetch-reject").length).toBe(prevRejectCount);

    // Different session while active gets busy reject
    const sid2 = generateHistorySessionId();
    await pair.responder.ctrl.handlePayload({ ...parsed, sessionId: sid2 }, DEV_THIRD, 3, pair.responder.makeCtx());
    await flushMicrotasks();
    expect(pair.oldWire.some((f) => f.kind === "pigeon-att-fetch-reject" && f.sessionId === sid2 && f.reason === "busy")).toBe(true);

    // Reject with wrong sessionId ignored
    await pair.responder.ctrl.rejectFetch("denied", "0".repeat(32));
    expect(pair.responder.getIncoming()?.phase).toBe("awaiting_approval");
    await pair.responder.ctrl.rejectFetch("denied", sid1);
    expect(pair.responder.getIncoming()?.phase).toBe("rejected");

    // Expired request rejected
    const sid3 = generateHistorySessionId();
    await pair.responder.ctrl.handlePayload(
      { ...parsed, sessionId: sid3, createdAt: nowMs - 120_000, expiresAt: nowMs - 60_000 },
      DEV_NEW,
      4,
      pair.responder.makeCtx(),
    );
    await flushMicrotasks();
    expect(pair.oldWire.some((f) => f.kind === "pigeon-att-fetch-reject" && f.sessionId === sid3 && f.reason === "expired")).toBe(true);

    // Missing local file rejected as not_found
    pair.responder.disk.framesBySlot.delete(LOCAL_SLOT_OLD);
    pair.responder.disk.metaBySlot.delete(LOCAL_SLOT_OLD);
    const sid4 = generateHistorySessionId();
    await pair.responder.ctrl.handlePayload({ ...parsed, sessionId: sid4 }, DEV_NEW, 5, pair.responder.makeCtx());
    await flushMicrotasks();
    expect(pair.oldWire.some((f) => f.kind === "pigeon-att-fetch-reject" && f.sessionId === sid4 && f.reason === "not_found")).toBe(true);

    // Room-bound DM rejected as not_found
    const sid5 = generateHistorySessionId();
    await pair.responder.ctrl.handlePayload(
      { ...parsed, sessionId: sid5, peerFpr: "r".repeat(40) },
      DEV_NEW,
      6,
      pair.responder.makeCtx(),
    );
    await flushMicrotasks();
    expect(pair.oldWire.some((f) => f.kind === "pigeon-att-fetch-reject" && f.sessionId === sid5 && f.reason === "not_found")).toBe(true);

    // Cancelled attachment blocked on requester side
    pair.requester.messagesByConv[pair.convKey][0] = {
      ...pair.newMsg,
      body: encodeAttachmentMessage({
        fileId: FILE_ID,
        name: "photo.png",
        mime: "image/png",
        size: plain.byteLength,
        sha256: pair.sha,
        totalChunks: 1,
        syncedFromOtherDevice: true,
        cancelled: true,
      }),
    };
    const cancelledOk = await pair.requester.ctrl.requestFetch({
      messageId: 20,
      conversationKey: pair.convKey,
      targetDeviceId: DEV_OLD,
    });
    expect(cancelledOk).toBe(false);
    expect(pair.requester.toasts.some((t) => t.text.includes("已取消"))).toBe(true);
  });

  it.each([
    ["dm", "read"], ["group", "read"], ["dm", "decode"], ["group", "decode"],
  ] as const)("distinguishes a %s point %s failure from deletion before writing a chunk", async (targetType, failure) => {
    const pair = wirePair(makeBytes(512), {
      targetType,
      messagesListSpy: () => { if (failure === "read") throw new Error("WORKSPACE_EPOCH_MISMATCH"); },
      failedRequesterIds: failure === "decode" ? [20] : [],
    });
    await pair.requester.ctrl.requestFetch({ messageId: 20, conversationKey: pair.convKey, targetDeviceId: DEV_OLD });
    await flushMicrotasks(20);
    const approval = pair.responder.ctrl.approveFetch(pair.responder.getIncoming()!.sessionId);
    await flushMicrotasks(60);
    pair.responder.ctrl.abortAll(false);
    await approval;
    expect(pair.requester.getOutgoing()?.phase).toBe("error");
    expect(pair.requester.getOutgoing()?.error).toContain("读取原消息失败");
    expect(pair.requester.callLog.some((op) => op.startsWith("put:"))).toBe(false);
    expect(pair.newWire.map((f) => f.kind)).toEqual(["pigeon-att-fetch-req"]);
  });

  it("returns a retryable error when the responder cannot decode the matching row", async () => {
    const pair = wirePair(makeBytes(512), { failedResponderIds: [10] });
    await pair.requester.ctrl.requestFetch({ messageId: 20, conversationKey: pair.convKey, targetDeviceId: DEV_OLD });
    await flushMicrotasks(40);
    expect(pair.responder.getIncoming()).toBeNull();
    expect(pair.oldWire).toMatchObject([{ kind: "pigeon-att-fetch-reject", reason: "error" }]);
    expect(pair.responder.callLog.some((op) => op.startsWith("read:"))).toBe(false);
  });

  it("handles denied, offline, integrity mismatch, markVerified failure, write failure, and allows retry", async () => {
    // 1) Integrity verification failure never sets ready or emits done-ack
    const plain = makeBytes(512, 3);
    const badVerifyPair = wirePair(plain, { verifyHook: () => false });
    await badVerifyPair.requester.ctrl.requestFetch({ messageId: 20, conversationKey: badVerifyPair.convKey, targetDeviceId: DEV_OLD });
    await flushMicrotasks(20);
    await badVerifyPair.responder.ctrl.approveFetch(badVerifyPair.responder.getIncoming()!.sessionId);
    await flushMicrotasks(40);
    expect(badVerifyPair.requester.getOutgoing()?.phase).toBe("error");
    expect(badVerifyPair.requester.getOutgoing()?.error).toContain("未标记为已保存");
    expect(badVerifyPair.requester.fileTransfers[FILE_ID]?.status).toBe("error");
    expect(badVerifyPair.requester.callLog.some((x) => x.startsWith("markVerified:"))).toBe(false);
    expect(badVerifyPair.newWire.some((f) => f.kind === "pigeon-att-fetch-done-ack")).toBe(false);

    // 2) attachmentMarkVerified failure never sets ready or emits done-ack
    const badMarkPair = wirePair(plain, {
      markVerifiedHook: () => {
        throw new Error("disk_full");
      },
    });
    await badMarkPair.requester.ctrl.requestFetch({ messageId: 20, conversationKey: badMarkPair.convKey, targetDeviceId: DEV_OLD });
    await flushMicrotasks(20);
    await badMarkPair.responder.ctrl.approveFetch(badMarkPair.responder.getIncoming()!.sessionId);
    await flushMicrotasks(40);
    expect(badMarkPair.requester.getOutgoing()?.phase).toBe("error");
    expect(badMarkPair.requester.fileTransfers[FILE_ID]?.status).toBe("error");
    expect(badMarkPair.newWire.some((f) => f.kind === "pigeon-att-fetch-done-ack")).toBe(false);

    // 3) Chunk write failure does NOT emit chunk-ack or mark ready
    const badPutPair = wirePair(plain, {
      putChunkHook: () => {
        throw new Error("quota_exceeded");
      },
    });
    await badPutPair.requester.ctrl.requestFetch({ messageId: 20, conversationKey: badPutPair.convKey, targetDeviceId: DEV_OLD });
    await flushMicrotasks(20);
    void badPutPair.responder.ctrl.approveFetch(badPutPair.responder.getIncoming()!.sessionId);
    await flushMicrotasks(40);
    expect(badPutPair.requester.getOutgoing()?.phase).toBe("error");
    expect(badPutPair.requester.fileTransfers[FILE_ID]?.status).toBe("error");
    expect(badPutPair.newWire.some((f) => f.kind === "pigeon-att-fetch-chunk-ack")).toBe(false);
    badPutPair.responder.ctrl.abortAll(false);

    // 4) Offline unknown_device error sets rejectReason="offline" and is retryable
    const offlinePair = wirePair(plain);
    const origSyncSend = offlinePair.requester.client.syncSend;
    let shouldFailOffline = true;
    offlinePair.requester.client.syncSend = (msgId, blocks, target) => {
      if (shouldFailOffline) {
        queueMicrotask(() =>
          offlinePair.requester.ctrl.handleSyncError(offlinePair.requester.client, "unknown_device", "offline", {
            op: "sync_send",
            msgId,
            targetDeviceId: target,
          }),
        );
        return true;
      }
      return origSyncSend(msgId, blocks, target);
    };
    const firstTry = await offlinePair.requester.ctrl.requestFetch({
      messageId: 20,
      conversationKey: offlinePair.convKey,
      targetDeviceId: DEV_OLD,
    });
    expect(firstTry).toBe(false);
    expect(offlinePair.requester.getOutgoing()?.rejectReason).toBe("offline");
    expect(offlinePair.requester.getOutgoing()?.error).toContain("离线");

    // Retry succeeds cleanly after coming back online
    shouldFailOffline = false;
    const secondTry = await offlinePair.requester.ctrl.requestFetch({
      messageId: 20,
      conversationKey: offlinePair.convKey,
      targetDeviceId: DEV_OLD,
    });
    expect(secondTry).toBe(true);
    await flushMicrotasks(20);
    await offlinePair.responder.ctrl.approveFetch(offlinePair.responder.getIncoming()!.sessionId);
    await flushMicrotasks(40);
    expect(offlinePair.requester.fileTransfers[FILE_ID]?.status).toBe("ready");
  });

  it("handles group attachments, cancel + abortAll, and blocks writes on tombstoned slots", async () => {
    const plain = makeBytes(300, 11);
    const pair = wirePair(plain, { targetType: "group" });
    await pair.requester.ctrl.requestFetch({ messageId: 20, conversationKey: pair.convKey, targetDeviceId: DEV_OLD });
    await flushMicrotasks(20);
    expect(pair.responder.getIncoming()?.targetType).toBe("group");

    // Block slot on requester right before approval/chunk write
    pair.requester.blockedSlots.add(FILE_ID);
    await pair.responder.ctrl.approveFetch(pair.responder.getIncoming()!.sessionId);
    await flushMicrotasks(40);
    expect(pair.requester.fileTransfers[FILE_ID]?.status).not.toBe("ready");
    expect(pair.requester.disk.getRawFrames(FILE_ID).length).toBe(0);
    expect(pair.requester.getOutgoing()?.phase).toBe("cancelled");

    // Duplicate chunk idempotency + abortAll cleanup
    const plain2 = makeBytes(256, 23);
    const pair2 = wirePair(plain2);
    await pair2.requester.ctrl.requestFetch({ messageId: 20, conversationKey: pair2.convKey, targetDeviceId: DEV_OLD });
    await flushMicrotasks(20);
    const sid = pair2.requester.getOutgoing()!.sessionId;
    const tempKey = randomSeed(32);
    await pair2.requester.ctrl.handlePayload(
      {
        v: 1,
        kind: "pigeon-att-fetch-accept",
        sessionId: sid,
        fromDeviceId: DEV_OLD,
        toDeviceId: DEV_NEW,
        fileId: FILE_ID,
        size: plain2.byteLength,
        sha256: pair2.sha,
        totalChunks: 1,
        fileKeyB64: b64(tempKey),
      },
      DEV_OLD,
      900,
      pair2.requester.makeCtx(),
    );
    pair2.requester.ctrl.abortAll(true);
    expect(pair2.requester.getOutgoing()).toBeNull();
    expect(pair2.requester.fileTransfers[FILE_ID]?.status).toBe("cancelled");
    pair2.responder.ctrl.abortAll(true);

    // Ensure dummy helper unused check satisfied
    expect(encryptFileChunk({ fileKey: tempKey, fileId: FILE_ID, idx: 0, totalChunks: 1, fileSha256: pair2.sha, plaintext: new Uint8Array([1]) }).ctB64.length).toBeGreaterThan(0);
  });

  it("re-assembles stale unverified slot (exists=true, verified=false) on retry and succeeds", async () => {
    const plain = makeBytes(300_000, 55);
    const sha = toHex(sha256(plain));
    const totalChunks = totalChunksForSize(plain.byteLength);
    // Simulate a separate assembled .bin snapshot that only updates when attachmentAssemble is invoked
    const reqDisk = makeAttachmentDisk();
    let assembledBinBytes = new Uint8Array(0);
    let assembledCount = 0;

    const reqMsg: Message = {
      id: 20,
      contactId: 1,
      groupId: null,
      direction: "in",
      body: encodeAttachmentMessage({
        fileId: FILE_ID,
        name: "retry.bin",
        mime: "application/octet-stream",
        size: plain.byteLength,
        sha256: sha,
        totalChunks,
        syncedFromOtherDevice: true,
      }),
      msgId: "msg-retry-bin",
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: PEER_FPR,
      createdAt: 5000,
      channel: "relay",
    };
    const oldMsg: Message = {
      ...reqMsg,
      id: 10,
      body: encodeAttachmentMessage({
        fileId: FILE_ID,
        storageId: LOCAL_SLOT_OLD,
        name: "retry.bin",
        mime: "application/octet-stream",
        size: plain.byteLength,
        sha256: sha,
        totalChunks,
      }),
    };
    const oldDisk = makeAttachmentDisk({ [LOCAL_SLOT_OLD]: { plain, sha, verified: true } });
    let qid = 1;
    const reqH = makeHarness({
      deviceId: DEV_NEW,
      deviceName: "New",
      messagesByConv: { "1": [reqMsg] },
      disk: reqDisk,
      assembleHook: () => {
        assembledCount += 1;
        // First assemble produces a stale corrupt .bin; retry assemble snapshots fresh chunks
        assembledBinBytes = assembledCount === 1 ? new Uint8Array([1, 2, 3]) : reqDisk.getReassembledPlain(FILE_ID);
      },
      verifyHook: (_sid, expectedSize, expectedSha) =>
        assembledBinBytes.byteLength === expectedSize && toHex(sha256(assembledBinBytes)) === expectedSha.toLowerCase(),
      sendHook: (payload, msgId, _target, client) => {
        const nextQ = ++qid;
        queueMicrotask(() => {
          reqH.ctrl.handleSyncAck(client, msgId, 1, 0);
          void oldH.ctrl.handlePayload(payload, DEV_NEW, nextQ, oldH.makeCtx());
        });
        return true;
      },
    });
    const oldH = makeHarness({
      deviceId: DEV_OLD,
      deviceName: "Old",
      messagesByConv: { "1": [oldMsg] },
      disk: oldDisk,
      sendHook: (payload, msgId, _target, client) => {
        const nextQ = ++qid;
        queueMicrotask(() => {
          oldH.ctrl.handleSyncAck(client, msgId, 1, 0);
          void reqH.ctrl.handlePayload(payload, DEV_OLD, nextQ, reqH.makeCtx());
        });
        return true;
      },
    });

    // Attempt 1: assemble creates exists=true, verified=false with stale .bin -> verify fails
    await reqH.ctrl.requestFetch({ messageId: 20, conversationKey: "1", targetDeviceId: DEV_OLD });
    await flushMicrotasks(20);
    await oldH.ctrl.approveFetch(oldH.getIncoming()!.sessionId);
    await flushMicrotasks(80);
    expect(assembledCount).toBe(1);
    expect(reqH.disk.info(FILE_ID).exists).toBe(true);
    expect(reqH.disk.info(FILE_ID).verified).toBe(false);
    expect(reqH.getOutgoing()?.phase).toBe("error");
    expect(reqH.fileTransfers[FILE_ID]?.status).not.toBe("ready");

    // Attempt 2: MUST re-assemble over exists=true verified=false and succeed
    await reqH.ctrl.requestFetch({ messageId: 20, conversationKey: "1", targetDeviceId: DEV_OLD });
    await flushMicrotasks(20);
    await oldH.ctrl.approveFetch(oldH.getIncoming()!.sessionId);
    await flushMicrotasks(80);
    expect(assembledCount).toBe(2);
    expect(reqH.getOutgoing()?.phase).toBe("done");
    expect(reqH.disk.info(FILE_ID).verified).toBe(true);
    expect(reqH.fileTransfers[FILE_ID]?.status).toBe("ready");
  });

  it("re-checks session/connGen/delete after requestFetch info await, rejects incomplete meta, and blocks putChunk overwrite", async () => {
    const plain = makeBytes(256, 7);
    const sha = toHex(sha256(plain));
    const msg: Message = {
      id: 20,
      contactId: 1,
      groupId: null,
      direction: "in",
      body: encodeAttachmentMessage({
        fileId: FILE_ID,
        name: "a.bin",
        mime: "application/octet-stream",
        size: plain.byteLength,
        sha256: sha,
        totalChunks: 1,
        syncedFromOtherDevice: true,
      }),
      msgId: "msg-guard-1",
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: PEER_FPR,
      createdAt: 1,
      channel: "relay",
    };

    // 1) Identity switch during await attachmentInfo must NOT update UI or toast
    let releaseInfo!: () => void;
    const disk = makeAttachmentDisk({ [FILE_ID]: { plain, sha, verified: true } });
    const reqH = makeHarness({
      deviceId: DEV_NEW,
      deviceName: "New",
      messagesByConv: { "1": [msg] },
      disk,
      infoHook: async (_sid, next) => {
        await new Promise<void>((r) => {
          releaseInfo = r;
        });
        return next();
      },
    });
    const p1 = reqH.ctrl.requestFetch({ messageId: 20, conversationKey: "1", targetDeviceId: DEV_OLD });
    await flushMicrotasks(5);
    reqH.setEpoch(2, 2);
    releaseInfo();
    expect(await p1).toBe(false);
    expect(reqH.fileTransfers[FILE_ID]).toBeUndefined();
    expect(reqH.toasts.length).toBe(0);

    // 2) verified=true with incomplete metadata or verified=undefined refuses overwrite and never reports ready
    const incompleteDisk = makeAttachmentDisk();
    incompleteDisk.seedPlain(FILE_ID, plain, { sha: null, verified: true });
    const incH = makeHarness({ deviceId: DEV_NEW, deviceName: "New", messagesByConv: { "1": [msg] }, disk: incompleteDisk });
    expect(await incH.ctrl.requestFetch({ messageId: 20, conversationKey: "1", targetDeviceId: DEV_OLD })).toBe(false);
    expect(incH.fileTransfers[FILE_ID]?.status).not.toBe("ready");
    expect(incH.toasts.some((t) => t.text.includes("元数据不完整"))).toBe(true);

    const legacyDisk = makeAttachmentDisk();
    legacyDisk.seedPlain(FILE_ID, plain, { verified: undefined });
    const legH = makeHarness({ deviceId: DEV_NEW, deviceName: "New", messagesByConv: { "1": [msg] }, disk: legacyDisk });
    expect(await legH.ctrl.requestFetch({ messageId: 20, conversationKey: "1", targetDeviceId: DEV_OLD })).toBe(false);
    expect(legH.fileTransfers[FILE_ID]?.status).not.toBe("ready");

    // 3) Verified original appearing between encryptLocalAttachmentChunk and attachmentPutChunk must NOT be overwritten
    const existingBytes = new TextEncoder().encode("PROTECTED_VERIFIED_ORIGINAL");
    const raceDisk = makeAttachmentDisk();
    const sentFrames: AttachmentFetchPayload[] = [];
    const raceH = makeHarness({
      deviceId: DEV_NEW,
      deviceName: "New",
      messagesByConv: { "1": [msg] },
      disk: raceDisk,
      encryptChunkHook: () => {
        raceDisk.seedPlain(FILE_ID, existingBytes, { verified: true });
      },
      onEmitPayload: (_id, p) => sentFrames.push(p),
    });
    expect(await raceH.ctrl.requestFetch({ messageId: 20, conversationKey: "1", targetDeviceId: DEV_OLD })).toBe(true);
    const sid = raceH.getOutgoing()!.sessionId;
    const tempKey = randomSeed(32);
    await raceH.ctrl.handlePayload(
      { v: 1, kind: "pigeon-att-fetch-accept", sessionId: sid, fromDeviceId: DEV_OLD, toDeviceId: DEV_NEW, fileId: FILE_ID, size: plain.byteLength, sha256: sha, totalChunks: 1, fileKeyB64: b64(tempKey) },
      DEV_OLD,
      1,
      raceH.makeCtx(),
    );
    const enc = encryptFileChunk({ fileKey: tempKey, fileId: FILE_ID, idx: 0, totalChunks: 1, fileSha256: sha, plaintext: plain });
    await raceH.ctrl.handlePayload(
      { v: 1, kind: "pigeon-att-fetch-chunk", sessionId: sid, fromDeviceId: DEV_OLD, toDeviceId: DEV_NEW, fileId: FILE_ID, idx: 0, totalChunks: 1, fileSha256: sha, nonceB64: enc.nonceB64, ctB64: enc.ctB64 },
      DEV_OLD,
      2,
      raceH.makeCtx(),
    );
    expect(raceH.callLog.some((x) => x.startsWith("put:"))).toBe(false);
    expect(raceDisk.getReassembledPlain(FILE_ID)).toEqual(existingBytes);
    expect(sentFrames.some((f) => f.kind === "pigeon-att-fetch-chunk-ack")).toBe(false);
    expect(raceH.ackedQueueIds).not.toContain(2);
  });

  it("matches exact message id+msgId in groups, filters before decrypt, and allows legacy responder totalChunks mismatch", async () => {
    const plain = makeBytes(FILE_CHUNK_SIZE + 50, 29);
    const sha = toHex(sha256(plain));
    const totalChunks = totalChunksForSize(plain.byteLength);
    const groupId = "g_dup_1234";
    const group: Group = { id: groupId, name: "DupGrp", creator: MY_FPR, members: [MY_FPR, PEER_FPR], createdAt: 1 };
    const sharedMsgId = "same-msg-id";
    const otherSenderMsg: Message = {
      id: 99,
      contactId: null,
      groupId,
      direction: "in",
      body: encodeAttachmentMessage({ fileId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", storageId: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", name: "other.bin", mime: "application/octet-stream", size: 10, sha256: "b".repeat(64), totalChunks: 1 }),
      msgId: sharedMsgId,
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: "c".repeat(40),
      createdAt: 10,
      channel: "relay",
    };
    const matchingOldMsg: Message = {
      id: 100,
      contactId: null,
      groupId,
      direction: "in",
      body: encodeAttachmentMessage({ fileId: FILE_ID, storageId: LOCAL_SLOT_OLD, name: "real.bin", mime: "application/octet-stream", size: plain.byteLength, sha256: sha, totalChunks }),
      msgId: sharedMsgId,
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: PEER_FPR,
      createdAt: 11,
      channel: "relay",
    };
    const unrelatedMsg: Message = { ...otherSenderMsg, id: 101, msgId: "unrelated-msg", body: "plain text" };
    const newMsg: Message = {
      ...matchingOldMsg,
      id: 200,
      body: encodeAttachmentMessage({ fileId: FILE_ID, name: "real.bin", mime: "application/octet-stream", size: plain.byteLength, sha256: sha, totalChunks, syncedFromOtherDevice: true }),
    };

    const oldDisk = makeAttachmentDisk();
    // Legacy responder metadata: verified=true, exact plainSize+sha256, different totalChunks (99 vs 2)
    oldDisk.seedPlain(LOCAL_SLOT_OLD, plain, { sha, verified: true, totalChunks: 99 });
    const reqDecryptCounts: number[] = [];
    const oldDecryptCounts: number[] = [];
    const reqQueryArgs: Array<number | undefined> = [];
    let qid = 1;
    const reqH = makeHarness({
      deviceId: DEV_NEW,
      deviceName: "New",
      groups: [group],
      messagesByConv: { [groupId]: [otherSenderMsg, unrelatedMsg, newMsg] },
      messagesListSpy: (_kind, _key, msgId) => reqQueryArgs.push(msgId),
      decryptRowsHook: (rows) => {
        reqDecryptCounts.push(rows.length);
        return rows;
      },
      sendHook: (payload, msgId, _target, client) => {
        const nextQ = ++qid;
        queueMicrotask(() => {
          reqH.ctrl.handleSyncAck(client, msgId, 1, 0);
          void oldH.ctrl.handlePayload(payload, DEV_NEW, nextQ, oldH.makeCtx());
        });
        return true;
      },
    });
    const oldH = makeHarness({
      deviceId: DEV_OLD,
      deviceName: "Old",
      groups: [group],
      messagesByConv: { [groupId]: [otherSenderMsg, unrelatedMsg, matchingOldMsg] },
      disk: oldDisk,
      decryptRowsHook: (rows) => {
        oldDecryptCounts.push(rows.length);
        return rows;
      },
      sendHook: (payload, msgId, _target, client) => {
        const nextQ = ++qid;
        queueMicrotask(() => {
          oldH.ctrl.handleSyncAck(client, msgId, 1, 0);
          void reqH.ctrl.handlePayload(payload, DEV_OLD, nextQ, reqH.makeCtx());
        });
        return true;
      },
    });

    await reqH.ctrl.requestFetch({ messageId: 200, conversationKey: groupId, targetDeviceId: DEV_OLD });
    await flushMicrotasks(20);
    // Responder picked second matching msg despite first row sharing msgId, and filtered out unrelatedMsg before decrypt
    expect(oldDecryptCounts).toEqual([2]);
    expect(oldH.getIncoming()?.fileName).toBe("real.bin");

    // Delete requester's own id=200 leaving otherSenderMsg with same msgId -> isLocalMessageStillPresent MUST return false
    reqH.messagesByConv[groupId] = [{ ...newMsg, id: 201 }]; // different local id, same msgId
    await oldH.ctrl.approveFetch(oldH.getIncoming()!.sessionId);
    await flushMicrotasks(40);
    expect(reqQueryArgs.every((id) => id === 200)).toBe(true);
    expect(reqDecryptCounts.every((n) => n === 0)).toBe(true);
    expect(reqH.getOutgoing()?.phase).toBe("cancelled");
    expect(reqH.fileTransfers[FILE_ID]?.status).not.toBe("ready");

    // Restore exact id=200 and verify legacy responder totalChunks=99 transfers cleanly after re-slicing
    reqH.messagesByConv[groupId] = [otherSenderMsg, unrelatedMsg, newMsg];
    await reqH.ctrl.requestFetch({ messageId: 200, conversationKey: groupId, targetDeviceId: DEV_OLD });
    await flushMicrotasks(20);
    await oldH.ctrl.approveFetch(oldH.getIncoming()!.sessionId);
    await flushMicrotasks(80);
    expect(reqH.getOutgoing()?.phase).toBe("done");
    expect(reqH.disk.getReassembledPlain(FILE_ID)).toEqual(plain);
    expect(reqDecryptCounts.every((n) => n <= 1)).toBe(true);
  });

  it("blocks chunk-ack (new + duplicate), done-ack, and responder chunk send when deleted/cancelled during suspended sealAndSplit", async () => {
    const plain = makeBytes(128, 37);
    const sha = toHex(sha256(plain));
    const msg: Message = {
      id: 20,
      contactId: 1,
      groupId: null,
      direction: "in",
      body: encodeAttachmentMessage({ fileId: FILE_ID, name: "s.bin", mime: "application/octet-stream", size: plain.byteLength, sha256: sha, totalChunks: 1, syncedFromOtherDevice: true }),
      msgId: "msg-seal",
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: PEER_FPR,
      createdAt: 1,
      channel: "relay",
    };

    const runSuspendedCase = async (targetKind: "pigeon-att-fetch-chunk-ack" | "pigeon-att-fetch-done-ack", duplicateChunk = false) => {
      let releaseSeal!: () => void;
      let sealedOnce = false;
      const emitted: AttachmentFetchPayload[] = [];
      const h = makeHarness({
        deviceId: DEV_NEW,
        deviceName: "New",
        messagesByConv: { "1": [msg] },
        sealHook: async (p) => {
          if (p.kind === targetKind && !sealedOnce && (!duplicateChunk || targetKind === "pigeon-att-fetch-chunk-ack")) {
            if (duplicateChunk && emitted.filter((e) => e.kind === "pigeon-att-fetch-chunk-ack").length === 0) return;
            sealedOnce = true;
            await new Promise<void>((r) => {
              releaseSeal = r;
            });
          }
        },
        onEmitPayload: (_id, p) => emitted.push(p),
      });
      await h.ctrl.requestFetch({ messageId: 20, conversationKey: "1", targetDeviceId: DEV_OLD });
      const sid = h.getOutgoing()!.sessionId;
      const key = randomSeed(32);
      await h.ctrl.handlePayload({ v: 1, kind: "pigeon-att-fetch-accept", sessionId: sid, fromDeviceId: DEV_OLD, toDeviceId: DEV_NEW, fileId: FILE_ID, size: plain.byteLength, sha256: sha, totalChunks: 1, fileKeyB64: b64(key) }, DEV_OLD, 1, h.makeCtx());
      const enc = encryptFileChunk({ fileKey: key, fileId: FILE_ID, idx: 0, totalChunks: 1, fileSha256: sha, plaintext: plain });
      const chunkFrame: AttachmentFetchPayload = { v: 1, kind: "pigeon-att-fetch-chunk", sessionId: sid, fromDeviceId: DEV_OLD, toDeviceId: DEV_NEW, fileId: FILE_ID, idx: 0, totalChunks: 1, fileSha256: sha, nonceB64: enc.nonceB64, ctB64: enc.ctB64 };

      let op: Promise<void>;
      if (targetKind === "pigeon-att-fetch-chunk-ack" && !duplicateChunk) {
        op = h.ctrl.handlePayload(chunkFrame, DEV_OLD, 10, h.makeCtx());
      } else if (duplicateChunk) {
        await h.ctrl.handlePayload(chunkFrame, DEV_OLD, 9, h.makeCtx());
        op = h.ctrl.handlePayload(chunkFrame, DEV_OLD, 10, h.makeCtx());
      } else {
        await h.ctrl.handlePayload(chunkFrame, DEV_OLD, 9, h.makeCtx());
        op = h.ctrl.handlePayload({ v: 1, kind: "pigeon-att-fetch-done", sessionId: sid, fromDeviceId: DEV_OLD, toDeviceId: DEV_NEW, fileId: FILE_ID, size: plain.byteLength, sha256: sha, totalChunks: 1 }, DEV_OLD, 10, h.makeCtx());
      }
      await flushMicrotasks(15);
      expect(sealedOnce).toBe(true);
      h.deleteGens.set(FILE_ID, 1);
      releaseSeal();
      await op;
      const countTarget = emitted.filter((e) => e.kind === targetKind).length;
      expect(countTarget).toBe(duplicateChunk ? 1 : 0);
      expect(h.ackedQueueIds).not.toContain(10);
      expect(h.fileTransfers[FILE_ID]?.status).not.toBe("ready");
    };

    await runSuspendedCase("pigeon-att-fetch-chunk-ack", false);
    await runSuspendedCase("pigeon-att-fetch-chunk-ack", true);
    await runSuspendedCase("pigeon-att-fetch-done-ack", false);

    // Responder chunk send suspended in sealAndSplit + slot deleted -> chunk MUST NOT be emitted
    let releaseOldSeal!: () => void;
    let oldChunkSealed = false;
    const oldEmitted: AttachmentFetchPayload[] = [];
    const oldMsg: Message = { ...msg, id: 10, body: encodeAttachmentMessage({ fileId: FILE_ID, storageId: LOCAL_SLOT_OLD, name: "s.bin", mime: "application/octet-stream", size: plain.byteLength, sha256: sha, totalChunks: 1 }) };
    const oldH = makeHarness({
      deviceId: DEV_OLD,
      deviceName: "Old",
      messagesByConv: { "1": [oldMsg] },
      disk: makeAttachmentDisk({ [LOCAL_SLOT_OLD]: { plain, sha, verified: true } }),
      sealHook: async (p) => {
        if (p.kind === "pigeon-att-fetch-chunk") {
          oldChunkSealed = true;
          await new Promise<void>((r) => {
            releaseOldSeal = r;
          });
        }
      },
      onEmitPayload: (_id, p) => oldEmitted.push(p),
    });
    const reqSid = generateHistorySessionId();
    const nowMs = Date.now();
    await oldH.ctrl.handlePayload({ v: 1, kind: "pigeon-att-fetch-req", sessionId: reqSid, fromDeviceId: DEV_NEW, toDeviceId: DEV_OLD, requesterName: "New", createdAt: nowMs, expiresAt: nowMs + 60_000, targetType: "dm", peerFpr: PEER_FPR, msgId: "msg-seal", fileId: FILE_ID, name: "s.bin", mime: "application/octet-stream", size: plain.byteLength, sha256: sha, totalChunks: 1 }, DEV_NEW, 1, oldH.makeCtx());
    const approveP = oldH.ctrl.approveFetch(reqSid);
    await flushMicrotasks(20);
    expect(oldChunkSealed).toBe(true);
    oldH.deleteGens.set(LOCAL_SLOT_OLD, 1);
    releaseOldSeal();
    await approveP;
    expect(oldEmitted.some((f) => f.kind === "pigeon-att-fetch-chunk")).toBe(false);
    expect(oldH.getIncoming()?.phase).toBe("cancelled");
  });

  it("reserves pending incoming lookup before first await for duplicate idempotency, busy reject, and cancel suppression", async () => {
    const plain = makeBytes(64, 51);
    const sha = toHex(sha256(plain));
    const oldMsg: Message = {
      id: 10,
      contactId: 1,
      groupId: null,
      direction: "in",
      body: encodeAttachmentMessage({ fileId: FILE_ID, storageId: LOCAL_SLOT_OLD, name: "pend.bin", mime: "application/octet-stream", size: plain.byteLength, sha256: sha, totalChunks: 1 }),
      msgId: "msg-pend",
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: PEER_FPR,
      createdAt: 1,
      channel: "relay",
    };
    let releaseLookup!: () => void;
    const oldEmitted: AttachmentFetchPayload[] = [];
    const oldH = makeHarness({
      deviceId: DEV_OLD,
      deviceName: "Old",
      messagesByConv: { "1": [oldMsg] },
      disk: makeAttachmentDisk({ [LOCAL_SLOT_OLD]: { plain, sha, verified: true } }),
      infoHook: async (_sid, next) => {
        await new Promise<void>((r) => {
          releaseLookup = r;
        });
        return next();
      },
      onEmitPayload: (_id, p) => oldEmitted.push(p),
    });

    const sid1 = generateHistorySessionId();
    const sid2 = generateHistorySessionId();
    const nowMs = Date.now();
    const baseReq: AttachmentFetchReqPayload = {
      v: 1,
      kind: "pigeon-att-fetch-req",
      sessionId: sid1,
      fromDeviceId: DEV_NEW,
      toDeviceId: DEV_OLD,
      requesterName: "New",
      createdAt: nowMs,
      expiresAt: nowMs + 60_000,
      targetType: "dm",
      peerFpr: PEER_FPR,
      msgId: "msg-pend",
      fileId: FILE_ID,
      name: "pend.bin",
      mime: "application/octet-stream",
      size: plain.byteLength,
      sha256: sha,
      totalChunks: 1,
    };

    const req1P = oldH.ctrl.handlePayload(baseReq, DEV_NEW, 1, oldH.makeCtx());
    await flushMicrotasks(10);
    // Duplicate req with same sessionId is idempotently ACKed, NOT busy
    await oldH.ctrl.handlePayload(baseReq, DEV_NEW, 2, oldH.makeCtx());
    expect(oldH.ackedQueueIds).toContain(2);
    expect(oldEmitted.some((f) => f.kind === "pigeon-att-fetch-reject" && f.sessionId === sid1)).toBe(false);

    // Distinct req during suspended lookup receives busy
    await oldH.ctrl.handlePayload({ ...baseReq, sessionId: sid2, fromDeviceId: DEV_THIRD }, DEV_THIRD, 3, oldH.makeCtx());
    await flushMicrotasks(5);
    expect(oldEmitted.some((f) => f.kind === "pigeon-att-fetch-reject" && f.sessionId === sid2 && f.reason === "busy")).toBe(true);

    // Cancel arriving during suspended lookup prevents modal from popping up and idempotently acks cancelled req queueId=1 once
    await oldH.ctrl.handlePayload({ v: 1, kind: "pigeon-att-fetch-cancel", sessionId: sid1, fromDeviceId: DEV_NEW, toDeviceId: DEV_OLD }, DEV_NEW, 4, oldH.makeCtx());
    releaseLookup();
    await req1P;
    expect(oldH.getIncoming()).toBeNull();
    expect(oldH.ackedQueueIds.filter((x) => x === 1).length).toBe(1);
    expect(oldH.ackedQueueIds).toContain(4);
    await oldH.ctrl.handlePayload(baseReq, DEV_NEW, 6, oldH.makeCtx());
    expect(oldH.ackedQueueIds).toContain(6);
    expect(oldH.getIncoming()).toBeNull();

    // PutChunk uses withSameSessionEpochRetry and retries with refreshed wsEpoch; teardownIncoming aborts active read
    const putEpochs: Array<string | undefined> = [];
    const retryPutH = makeHarness({
      deviceId: DEV_NEW,
      deviceName: "New",
      messagesByConv: { "1": [msgWithBytes(plain, sha)] },
      epochRetryHook: async (fn) => {
        try {
          return await fn("ws-stale");
        } catch {
          return fn("ws-refreshed");
        }
      },
      putChunkHook: async (_sid, _idx, _data, epoch) => {
        putEpochs.push(epoch);
        if (putEpochs.length === 1) throw new Error("epoch_mismatch");
      },
    });
    function msgWithBytes(p: Uint8Array, s: string): Message {
      return {
        id: 20,
        contactId: 1,
        groupId: null,
        direction: "in",
        body: encodeAttachmentMessage({ fileId: FILE_ID, name: "ep.bin", mime: "application/octet-stream", size: p.byteLength, sha256: s, totalChunks: 1, syncedFromOtherDevice: true }),
        msgId: "msg-ep",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: PEER_FPR,
        createdAt: 1,
        channel: "relay",
      };
    }
    await retryPutH.ctrl.requestFetch({ messageId: 20, conversationKey: "1", targetDeviceId: DEV_OLD });
    const epSid = retryPutH.getOutgoing()!.sessionId;
    const epKey = randomSeed(32);
    await retryPutH.ctrl.handlePayload({ v: 1, kind: "pigeon-att-fetch-accept", sessionId: epSid, fromDeviceId: DEV_OLD, toDeviceId: DEV_NEW, fileId: FILE_ID, size: plain.byteLength, sha256: sha, totalChunks: 1, fileKeyB64: b64(epKey) }, DEV_OLD, 1, retryPutH.makeCtx());
    const epEnc = encryptFileChunk({ fileKey: epKey, fileId: FILE_ID, idx: 0, totalChunks: 1, fileSha256: sha, plaintext: plain });
    await retryPutH.ctrl.handlePayload({ v: 1, kind: "pigeon-att-fetch-chunk", sessionId: epSid, fromDeviceId: DEV_OLD, toDeviceId: DEV_NEW, fileId: FILE_ID, idx: 0, totalChunks: 1, fileSha256: sha, nonceB64: epEnc.nonceB64, ctB64: epEnc.ctB64 }, DEV_OLD, 2, retryPutH.makeCtx());
    expect(putEpochs).toEqual(["ws-stale", "ws-refreshed"]);
    expect(retryPutH.getOutgoing()?.receivedChunks).toBe(1);

    let releaseRead!: () => void;
    const abortReadH = makeHarness({
      deviceId: DEV_OLD,
      deviceName: "Old",
      messagesByConv: { "1": [oldMsg] },
      disk: makeAttachmentDisk({ [LOCAL_SLOT_OLD]: { plain, sha, verified: true } }),
      readChunkHook: async () => {
        await new Promise<void>((r) => {
          releaseRead = r;
        });
      },
    });
    const rSid = generateHistorySessionId();
    const tNow = Date.now();
    await abortReadH.ctrl.handlePayload({ ...baseReq, sessionId: rSid, createdAt: tNow, expiresAt: tNow + 60_000 }, DEV_NEW, 5, abortReadH.makeCtx());
    const approveReadP = abortReadH.ctrl.approveFetch(rSid);
    await flushMicrotasks(10);
    await abortReadH.ctrl.cancelFetch("responder", rSid);
    releaseRead();
    await approveReadP;
    expect(abortReadH.getIncoming()?.phase).toBe("cancelled");
    expect(abortReadH.callLog).toContain(`read:${LOCAL_SLOT_OLD}`);
    expect(abortReadH.callLog.some((op) => op.startsWith("decrypt:"))).toBe(false);
  });
});
