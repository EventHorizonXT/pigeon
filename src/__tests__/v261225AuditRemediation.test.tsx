// @vitest-environment jsdom
// Pigeon v26.12.25 Astra 审计全量客户端与跨层回归测试（覆盖 P1-01..P1-17、P2-02..P2-07）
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
  b64,
  buildSignedBundle,
  bundleCanonicalHash,
  createKeyring,
  normalizeFpr,
  rotateKeyring,
  toHex,
  type BundleV2,
} from "../lib/bundle";
import { beginActiveWriteSession, endActiveWriteSession } from "../lib/sessionFence";
import { resetWebDbConnection, webDbInvoke } from "../lib/webDb";
import { mockInvoke } from "../lib/mock";
import { parseSeal, sealToBytes } from "../lib/km";
import { sealV2 } from "../lib/seal";
import {
  DEFAULT_RELAY_BLOCK_LIMITS,
  assemble,
  parseBlocks,
  randomMsgId,
  splitMessageForNetwork,
} from "../lib/envelope";
import {
  FILE_CHUNK_SIZE,
  NET_FILE_BLOCK_SIZE,
  deriveLocalStorageId,
  encodeAttachmentMessage,
  encryptFileChunk,
  generateFileId,
  generateFileKey,
} from "../lib/fileTransfer";
import { encodeSyncPayload, selfSyncRoomId, type SyncPayload } from "../lib/deviceSync";
import {
  HISTORY_SESSION_TTL_MS,
  encodeHistorySyncPayload,
  generateHistorySessionId,
  historySyncRoomId,
  packHistoryBatches,
  parseHistorySyncPayload,
  type HistorySyncPayload,
} from "../lib/historySync";
import { RelayClient, type WebSocketLike } from "../lib/relay";
import { sha256 } from "@noble/hashes/sha2.js";
import HistorySyncModal from "../components/HistorySyncModal";
import ServerModal from "../components/ServerModal";
import SettingsView from "../components/SettingsView";

const utf8 = new TextEncoder();

class FakeSocket implements WebSocketLike {
  sent: Array<Record<string, unknown>> = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;
  autoSyncAck = true;
  onSyncSend?: (frame: Record<string, unknown>) => boolean | void;

  send(data: string) {
    const frame = JSON.parse(data) as Record<string, unknown>;
    this.sent.push(frame);
    if (frame.type === "sync_send" && typeof frame.msg_id === "string") {
      if (this.onSyncSend) {
        const handled = this.onSyncSend(frame);
        if (handled === true) return;
      }
      if (this.autoSyncAck) {
        const msgId = frame.msg_id;
        queueMicrotask(() => {
          if (!this.closed) {
            this.emit({ type: "sync_ack", msg_id: msgId, delivered: 1, queued: 0 });
          }
        });
      }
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

async function renderStore(
  children?: React.ReactNode,
  opts?: { roomFetch?: typeof fetch },
) {
  let latest!: ReturnType<typeof useStore>;
  function Probe() {
    latest = useStore();
    return null;
  }
  const view = render(
    <StoreProvider roomFetch={opts?.roomFetch}>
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
    { pgpPublic: id.publicKey, pgpFpr: id.fingerprint, keyring: kr },
    (payload) => pgp.signDetachedWithPrivateKeyB64(payload, id.privateKey, ""),
  );
  return {
    id,
    kr,
    fpr: normalizeFpr(id.fingerprint),
    bundle,
    bundleJson: JSON.stringify(bundle),
  };
}

async function sealSyncBlocks(opts: { myFpr: string; myBundle: BundleV2; payload: SyncPayload; msgId?: string }) {
  const msgId = opts.msgId ?? randomMsgId();
  const seal = await pqSession.sealV2WithActive(
    encodeSyncPayload(opts.payload),
    opts.myFpr,
    [{ fpr: opts.myFpr, bundle: opts.myBundle }],
    {
      bundle: opts.myBundle,
      ctx: { roomId: selfSyncRoomId(opts.myFpr), msgId, recipients: [opts.myFpr] },
    },
  );
  const blocks = splitMessageForNetwork(sealToBytes(seal), DEFAULT_RELAY_BLOCK_LIMITS, {
    preferredChunkSize: NET_FILE_BLOCK_SIZE,
    msgId,
  }).map((b) => b.text);
  return { msgId, blocks };
}

async function sealHistoryBlocks(opts: { myFpr: string; myBundle: BundleV2; payload: HistorySyncPayload; msgId?: string }) {
  const msgId = opts.msgId ?? randomMsgId();
  const roomId = historySyncRoomId(
    opts.myFpr,
    opts.payload.sessionId,
    opts.payload.fromDeviceId,
    opts.payload.toDeviceId,
  );
  const seal = await pqSession.sealV2WithActive(
    encodeHistorySyncPayload(opts.payload),
    opts.myFpr,
    [{ fpr: opts.myFpr, bundle: opts.myBundle }],
    {
      bundle: opts.myBundle,
      ctx: { roomId, msgId, recipients: [opts.myFpr] },
    },
  );
  const blocks = splitMessageForNetwork(sealToBytes(seal), DEFAULT_RELAY_BLOCK_LIMITS, {
    preferredChunkSize: NET_FILE_BLOCK_SIZE,
    msgId,
  }).map((b) => b.text);
  return { msgId, blocks };
}

async function openSentHistoryFrame(
  frame: Record<string, unknown>,
  myFpr: string,
  myBundle: BundleV2,
): Promise<HistorySyncPayload> {
  const msgId = String(frame.msg_id ?? "");
  const blocks = frame.blocks as string[];
  const { blocks: parsed } = parseBlocks(blocks.join("\n\n"));
  const asm = assemble(parsed.filter((b) => b.ok && b.msgId === msgId));
  expect(asm.complete && asm.binary).toBeTruthy();
  const seal = parseSeal(asm.binary!);
  const opened = await pqSession.openSealV2WithActive(
    seal,
    myFpr,
    { edPk: myBundle.edPk, mldsaPk: myBundle.mldsaPk },
    { expectedFrom: myFpr, expectedMsgId: msgId, requireRecipients: true },
  );
  expect(opened.sigOk && opened.contextOk).toBe(true);
  const hp = parseHistorySyncPayload(opened.text);
  expect(hp).not.toBeNull();
  return hp!;
}

function getAckedQueueIds(ws: FakeSocket): number[] {
  return ws.sent.filter((f) => f.type === "ack").flatMap((f) => (f.ids as number[]) ?? []);
}

describe("Pigeon v26.12.25 Astra Audit Remediation Regressions", () => {
  const sockets: FakeSocket[] = [];
  const origWebSocket = globalThis.WebSocket;

  beforeEach(() => {
    sockets.length = 0;
    invokeInterceptor = null;
    mockDb.reset();
    pgp.lockIdentity();
    localStorage.clear();
    (globalThis as unknown as { WebSocket: unknown }).WebSocket = function MockWS() {
      const s = new FakeSocket();
      sockets.push(s);
      return s;
    };
  });

  afterEach(() => {
    cleanup();
    invokeInterceptor = null;
    pgp.lockIdentity();
    (globalThis as unknown as { WebSocket: unknown }).WebSocket = origWebSocket;
    vi.restoreAllMocks();
  });

  async function connectAndAuthRelay(
    getStore: () => ReturnType<typeof useStore>,
    opts?: {
      deviceCount?: number;
      discoverable?: boolean;
      bundleGen?: number;
      bundleHash?: string;
      url?: string;
      bundleRef?: BundleV2;
    },
  ) {
    const url = opts?.url ?? "wss://relay.example.com";
    const beforeCount = sockets.length;
    act(() => {
      getStore().connectRelay(url, "");
    });
    await waitFor(() => expect(sockets.length).toBeGreaterThan(beforeCount));
    const ws = sockets[sockets.length - 1];
    act(() => {
      ws.onopen?.();
      ws.emit({ type: "hello", nonce: "n-audit-1", server_name: "AuditRelay", requires_secret: false });
    });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true));
    const authFrame = ws.sent.find((f) => f.type === "auth" || f.type === "register" || f.type === "resume")!;
    const myDevId = String(authFrame.device_id);
    const bundle = opts?.bundleRef ?? (typeof authFrame.bundle === "string" ? (JSON.parse(authFrame.bundle) as BundleV2) : undefined)!;
    const myFpr = normalizeFpr(getStore().identity!.fingerprint);
    act(() => {
      ws.emit({
        type: "auth_ok",
        token: "tok-audit",
        discoverable: opts?.discoverable ?? true,
        directory_enabled: true,
        device_sync_enabled: true,
        device_id: myDevId,
        device_count: opts?.deviceCount ?? 2,
        ...(opts?.bundleGen !== undefined ? { bundle_gen: opts.bundleGen } : {}),
        ...(opts?.bundleHash !== undefined ? { bundle_hash: opts.bundleHash } : {}),
      });
    });
    await waitFor(() => expect(getStore().relayStatus).toBe("online"));
    return { ws, authFrame, myDevId, bundle, myFpr };
  }

  it("P1-01: Phase A text, Phase B history-req, max batch (65536 CJK), and 192 KiB inline image chunk ALL fit default Rust 8192 B / 128 blocks", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const { ws, bundle, myDevId, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });
    const bob = await makePeerWithBundle("Bob", "bob@example.com");
    await act(async () => {
      await getStore().addContactFromKey(bob.bundleJson, "Bob", { skipSync: true });
    });
    const bobContact = getStore().contacts.find((c) => normalizeFpr(c.fingerprint) === bob.fpr)!;
    ws.drain();

    // 1. Real client Phase A DM text mirror ("hi")
    await act(async () => {
      await getStore().sendMessage(bobContact, "hi");
    });
    const sendFrame = ws.sent.find((f) => f.type === "send")!;
    act(() => {
      ws.emit({ type: "sent_ack", msg_id: sendFrame.msg_id, to: bob.fpr, queued: false });
    });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "sync_send")).toBe(true));
    const phaseASync = ws.sent.find((f) => f.type === "sync_send")!;
    const phaseABlocks = phaseASync.blocks as string[];
    expect(phaseABlocks.length).toBeLessThanOrEqual(128);
    expect(Math.max(...phaseABlocks.map((b) => utf8.encode(b).byteLength))).toBeLessThanOrEqual(8192);
    ws.drain();

    // 2. Real client Phase B history-req
    await act(async () => {
      await getStore().requestHistorySync("old_rust_dev_001", "OldRust");
    });
    const reqSync = ws.sent.find((f) => f.type === "sync_send")!;
    const reqBlocks = reqSync.blocks as string[];
    expect(reqBlocks.length).toBeLessThanOrEqual(128);
    expect(Math.max(...reqBlocks.map((b) => utf8.encode(b).byteLength))).toBeLessThanOrEqual(8192);

    // 3. Maximal single-message batch (65,536 CJK chars = ~197 KiB JSON)
    const packed = packHistoryBatches(
      {
        contacts: [],
        groups: [],
        messages: [
          {
            targetType: "dm",
            peerFpr: bob.fpr,
            direction: "out",
            msgId: "MAX-CJK-1",
            body: "中".repeat(65_536),
            signatureOk: true,
            status: "sent",
            senderFpr: myFpr,
            createdAt: 1000,
          },
        ],
      },
      { sessionId: generateHistorySessionId(), fromDeviceId: myDevId, toDeviceId: "old_rust_dev_001" },
    );
    expect(packed.batches).toHaveLength(1);
    const maxBatchEnvelope = await sealHistoryBlocks({ myFpr, myBundle: bundle, payload: packed.batches[0] });
    expect(maxBatchEnvelope.blocks.length).toBeLessThanOrEqual(128);
    expect(Math.max(...maxBatchEnvelope.blocks.map((b) => utf8.encode(b).byteLength))).toBeLessThanOrEqual(8192);

    // 4. 192 KiB inline image chunk (largest single sync chunk)
    const imgBytes = new Uint8Array(FILE_CHUNK_SIZE).fill(0x5a);
    const imgSha = toHex(sha256(imgBytes));
    const fileId = generateFileId();
    const encChunk = encryptFileChunk({
      fileKey: generateFileKey(),
      fileId,
      idx: 0,
      totalChunks: 1,
      fileSha256: imgSha,
      plaintext: imgBytes,
    });
    const imgChunkEnvelope = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: myDevId,
        fileId,
        storageKey: deriveLocalStorageId(myFpr, fileId, { conversationKey: `c:${bobContact.id}` }),
        idx: 0,
        totalChunks: 1,
        fileSha256: imgSha,
        nonceB64: encChunk.nonceB64,
        ctB64: encChunk.ctB64,
      },
    });
    expect(imgChunkEnvelope.blocks.length).toBeLessThanOrEqual(128);
    expect(Math.max(...imgChunkEnvelope.blocks.map((b) => utf8.encode(b).byteLength))).toBeLessThanOrEqual(8192);
  });

  it("P1-02: room-bound DM provenance excludes room & ambiguous legacy messages across mixed, detached, and receiver-bound cases", async () => {
    const { getStore } = await renderStore(<HistorySyncModal />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const bob = await makePeerWithBundle("Bob", "bob@example.com");
    await act(async () => {
      await getStore().addContactFromKey(bob.bundleJson, "Bob", { skipSync: true });
    });
    const bobContact = getStore().contacts.find((c) => normalizeFpr(c.fingerprint) === bob.fpr)!;

    // Seed Bob with a DM room endpoint, then detach it -> historical room provenance must survive!
    await mockDb.invoke("settings_set", {
      key: "roomEndpoints",
      value: JSON.stringify([
        {
          id: "ep_dm_bob",
          url: "https://room-dm-bob.workers.dev",
          secret: "",
          mode: "dm",
          name: "Bob Room DM",
          transport: "ws",
          contactId: bobContact.id,
          groupId: null,
          expectedPeerFpr: bob.fpr,
          wasApproved: true,
          createdAt: 1000,
        },
      ]),
    });
    // Seed 3 messages for Bob: explicit room, explicit relay, and ambiguous legacy (channel=null)
    await mockDb.invoke("message_add", {
      message: {
        contactId: bobContact.id,
        groupId: null,
        direction: "out",
        body: "dm room secret",
        msgId: "BOB-ROOM-1",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: normalizeFpr(getStore().identity!.fingerprint),
        channel: "room",
        createdAt: 1001,
      },
    });
    await mockDb.invoke("message_add", {
      message: {
        contactId: bobContact.id,
        groupId: null,
        direction: "out",
        body: "dm relay hello",
        msgId: "BOB-RELAY-1",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: normalizeFpr(getStore().identity!.fingerprint),
        channel: "relay",
        createdAt: 1002,
      },
    });
    await mockDb.invoke("message_add", {
      message: {
        contactId: bobContact.id,
        groupId: null,
        direction: "in",
        body: "dm legacy ambiguous",
        msgId: "BOB-LEGACY-1",
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bob.fpr,
        createdAt: 1003,
      },
    });

    // Lock & unlock so prepareUnlockedWorkspace hydrates roomEndpoints + roomBoundDmFprs
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    // Now detach (remove) the room endpoint locally -> historical provenance MUST be preserved!
    await act(async () => {
      await getStore().removeRoomEndpoint("ep_dm_bob", { leaveServer: false, deleteHistory: false });
    });
    expect(getStore().roomEndpoints).toHaveLength(0);

    // Connect relay & test responder export (mixed + detached!)
    const { ws, bundle, myDevId, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });
    const reqSid = generateHistorySessionId();
    const now = Date.now();
    const reqBlocks = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: reqSid,
        fromDeviceId: "new_sib_001",
        toDeviceId: myDevId,
        requesterName: "NewSib",
        createdAt: now,
        expiresAt: now + HISTORY_SESSION_TTL_MS,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "new_sib_001", msg_id: reqBlocks.msgId, blocks: reqBlocks.blocks, queue_id: 1 });
    });
    await waitFor(() => expect(getStore().incomingHistorySync?.phase).toBe("awaiting_approval"));
    // Only the explicit relay message should be included (room + ambiguous legacy excluded!)
    expect(getStore().incomingHistorySync?.totalMessages).toBe(1);
    ws.drain();
    fireEvent.click(screen.getByRole("button", { name: /允许同步/ }));
    await waitFor(() => expect(ws.sent.filter((f) => f.type === "sync_send").length).toBeGreaterThanOrEqual(2));
    const batchFrame = ws.sent.filter((f) => f.type === "sync_send")[1];
    const batchHp = await openSentHistoryFrame(batchFrame, myFpr, bundle);
    expect(batchHp.kind).toBe("pigeon-history-batch");
    if (batchHp.kind === "pigeon-history-batch") {
      expect(batchHp.messages?.map((m) => m.msgId)).toEqual(["BOB-RELAY-1"]);
    }
    await act(async () => {
      await getStore().cancelHistorySync("responder");
    });
    act(() => getStore().dismissHistorySyncModal("responder"));
    ws.drain();

    // Receiver-already-bound import test: Bob is historically room-bound on receiver ->
    // incoming room & untagged legacy DMs must be skipped, while explicit channel:"relay" imports!
    await act(async () => {
      await getStore().requestHistorySync("old_sib_002", "OldSib");
    });
    const outReq = await openSentHistoryFrame(
      ws.sent.find((f) => f.type === "sync_send" && f.target_device_id === "old_sib_002")!,
      myFpr,
      bundle,
    );
    ws.drain();
    const importBatch = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-batch",
        sessionId: outReq.sessionId,
        fromDeviceId: "old_sib_002",
        toDeviceId: myDevId,
        batchIdx: 0,
        totalBatches: 1,
        messages: [
          { targetType: "dm", peerFpr: bob.fpr, direction: "in", msgId: "IMP-ROOM", body: "blocked room", signatureOk: true, status: "sent", senderFpr: bob.fpr, createdAt: 2001, channel: "room" },
          { targetType: "dm", peerFpr: bob.fpr, direction: "in", msgId: "IMP-LEGACY", body: "blocked legacy", signatureOk: true, status: "sent", senderFpr: bob.fpr, createdAt: 2002 },
          { targetType: "dm", peerFpr: bob.fpr, direction: "in", msgId: "IMP-RELAY", body: "allowed relay", signatureOk: true, status: "sent", senderFpr: bob.fpr, createdAt: 2003, channel: "relay" },
        ],
      },
    });
    const importDone = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-done",
        sessionId: outReq.sessionId,
        fromDeviceId: "old_sib_002",
        toDeviceId: myDevId,
        totalBatches: 1,
        totalContacts: 0,
        totalGroups: 0,
        totalMessages: 3,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "old_sib_002", msg_id: importBatch.msgId, blocks: importBatch.blocks, queue_id: 2 });
      ws.emit({ type: "sync_message", from_device_id: "old_sib_002", msg_id: importDone.msgId, blocks: importDone.blocks, queue_id: 3 });
    });
    await waitFor(() => expect(getStore().outgoingHistorySync?.phase).toBe("done"));
    const bobMsgs = getStore().messages[String(bobContact.id)] ?? [];
    expect(bobMsgs.some((m) => m.msgId === "IMP-RELAY")).toBe(true);
    expect(bobMsgs.some((m) => m.msgId === "IMP-ROOM")).toBe(false);
    expect(bobMsgs.some((m) => m.msgId === "IMP-LEGACY")).toBe(false);
  });

  it("P1-03: stale history NEVER restores departed Carol into SealV2 ctx.recipients; unverified imported group blocks text & file sends until live group_state", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const bob = await makePeerWithBundle("Bob", "bob@example.com");
    const carol = await makePeerWithBundle("Carol", "carol@example.com");
    await act(async () => {
      await getStore().addContactFromKey(bob.bundleJson, "Bob", { skipSync: true });
      await getStore().addContactFromKey(carol.bundleJson, "Carol", { skipSync: true });
    });
    const { ws, bundle, myDevId, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

    // Live authoritative group_state has ONLY [self, Bob] (Carol departed!)
    act(() => {
      ws.emit({ type: "group_state", group_id: "g_live01", name: "LiveTeam", creator: myFpr, members: [myFpr, bob.fpr] });
    });
    await waitFor(() => expect(getStore().groups.some((g) => g.id === "g_live01")).toBe(true));
    ws.drain();

    // Import stale history containing g_live01 with [self, Bob, Carol] AND a brand-new archived-only group g_arch01
    await act(async () => {
      await getStore().requestHistorySync("old_grp_001", "OldGrp");
    });
    const req = await openSentHistoryFrame(ws.sent.find((f) => f.type === "sync_send")!, myFpr, bundle);
    ws.drain();
    const batch = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-batch",
        sessionId: req.sessionId,
        fromDeviceId: "old_grp_001",
        toDeviceId: myDevId,
        batchIdx: 0,
        totalBatches: 1,
        groups: [
          { id: "g_live01", name: "LiveTeam", creator: myFpr, members: [myFpr, bob.fpr, carol.fpr], createdAt: 1000 },
          { id: "g_arch01", name: "ArchivedOnly", creator: myFpr, members: [myFpr, bob.fpr, carol.fpr], createdAt: 1000 },
        ],
      },
    });
    const done = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-done",
        sessionId: req.sessionId,
        fromDeviceId: "old_grp_001",
        toDeviceId: myDevId,
        totalBatches: 1,
        totalContacts: 0,
        totalGroups: 2,
        totalMessages: 0,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "old_grp_001", msg_id: batch.msgId, blocks: batch.blocks, queue_id: 10 });
      ws.emit({ type: "sync_message", from_device_id: "old_grp_001", msg_id: done.msgId, blocks: done.blocks, queue_id: 11 });
    });
    await waitFor(() => expect(getStore().outgoingHistorySync?.phase).toBe("done"));

    // 1. Live group MUST still have ONLY [myFpr, bob.fpr], NEVER Carol!
    const liveGrp = getStore().groups.find((g) => g.id === "g_live01")!;
    expect(liveGrp.members).toEqual([myFpr, bob.fpr]);

    // Verify real SealV2 recipients for text send on g_live01 exclude Carol
    const sealSpy = vi.spyOn(pqSession, "sealV2WithActive");
    ws.drain();
    await act(async () => {
      await getStore().sendGroupMessage(liveGrp, "secret for live team only");
    });
    const textSealCall = sealSpy.mock.calls.find((c) => c[0] === "secret for live team only");
    expect(textSealCall).toBeTruthy();
    expect(textSealCall![2].map((r) => r.fpr)).toEqual([bob.fpr]);
    expect(textSealCall![3]?.ctx?.recipients).toEqual([bob.fpr]);

    // 2. Unverified newly imported group g_arch01 MUST block BOTH sendGroupMessage and sendFile
    const archGrp = getStore().groups.find((g) => g.id === "g_arch01")!;
    expect(getStore().unverifiedImportedGroupIds).toContain("g_arch01");
    await expect(getStore().sendGroupMessage(archGrp, "must fail")).rejects.toThrow(/尚未收到私人中继的最新成员状态/);
    await expect(
      getStore().sendFile({ group: archGrp }, { name: "doc.txt", type: "text/plain", data: new Uint8Array([1, 2, 3]) }),
    ).rejects.toThrow(/尚未收到私人中继的最新成员状态/);

    // 3. Once live group_state arrives for g_arch01 with [self, bob] only -> unblocks and encrypts ONLY for Bob!
    act(() => {
      ws.emit({ type: "group_state", group_id: "g_arch01", name: "ArchivedOnly", creator: myFpr, members: [myFpr, bob.fpr] });
    });
    await waitFor(() => expect(getStore().unverifiedImportedGroupIds).not.toContain("g_arch01"));
    sealSpy.mockClear();
    const updatedArchGrp = getStore().groups.find((g) => g.id === "g_arch01")!;
    await act(async () => {
      await getStore().sendGroupMessage(updatedArchGrp, "now verified");
    });
    const verifiedCall = sealSpy.mock.calls.find((c) => c[0] === "now verified");
    expect(verifiedCall![3]?.ctx?.recipients).toEqual([bob.fpr]);
  });

  it("P1-04 & P1-05: untouched manual connect omits discoverable and adopts server discoverable:false; stale local bundle_gen suppresses update_bundle and shows guidance", async () => {
    const { getStore } = await renderStore(
      <>
        <ServerModal onClose={() => {}} />
        <SettingsView />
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

    // Manual connect via ServerModal WITHOUT touching the hide checkbox
    const urlInput = screen.getByPlaceholderText(/pigeon:\/\/relay/) as HTMLInputElement;
    fireEvent.change(urlInput, { target: { value: "wss://hidden-relay.example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "连接私人中继" }));
    await waitFor(() => expect(sockets.length).toBeGreaterThan(0));
    const ws = sockets[sockets.length - 1];
    act(() => {
      ws.onopen?.();
      ws.emit({ type: "hello", nonce: "n-p104", server_name: "HiddenRelay", requires_secret: false });
    });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "auth" || f.type === "register")).toBe(true));
    const authFrame = ws.sent.find((f) => f.type === "auth" || f.type === "register")!;
    // P1-04: Untouched fresh device MUST omit discoverable (never send discoverable: true!)
    expect("discoverable" in authFrame).toBe(false);

    // Server returns authoritative discoverable: false AND newer bundle_gen: 5 (P1-05)!
    ws.drain();
    act(() => {
      ws.emit({
        type: "auth_ok",
        token: "tok-h1",
        discoverable: false,
        directory_enabled: true,
        device_sync_enabled: true,
        device_id: authFrame.device_id,
        device_count: 2,
        bundle_gen: 5,
        bundle_hash: "f".repeat(64),
      });
    });
    await waitFor(() => expect(getStore().relayStatus).toBe("online"));
    // P1-04: Display & per-URL map updated from authoritative server discoverable: false
    expect(getStore().relayServerHidden).toBe(true);
    expect(getStore().relayHidden).toBe(true);
    expect(getStore().getRelayHiddenForUrl("wss://hidden-relay.example.com")).toBe(true);
    // P1-05: Stale local bundle (gen 1 < server gen 5) MUST NOT emit update_bundle and MUST surface guidance!
    expect(ws.sent.some((f) => f.type === "update_bundle")).toBe(false);
    expect(getStore().relayStaleBundleInfo).toEqual({ localGen: 1, serverGen: 5 });
    expect(screen.getByTestId("stale-bundle-guidance").textContent).toContain("#5");
  });

  it("P1-06: out-of-order contact events respect monotonic clock, reject classic downgrade whole-event, reject stale delete over newer message, and honor tombstones", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const { ws, bundle, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });
    const bob = await makePeerWithBundle("Bob", "bob@example.com");

    // 1. Upsert BundleV2 Bob at updatedAt=3000 with verified: false
    const upsertV2 = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sib_dev_002",
        action: "upsert",
        fingerprint: bob.fpr,
        name: "BobV2",
        publicKey: bob.bundleJson,
        verified: false,
        createdAt: 1000,
        updatedAt: 3000,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_dev_002", msg_id: upsertV2.msgId, blocks: upsertV2.blocks, queue_id: 1 });
    });
    await waitFor(() => expect(getStore().contacts.some((c) => normalizeFpr(c.fingerprint) === bob.fpr)).toBe(true));

    // 2. Delayed classic-only upsert at 2500 with verified:true AND newer classic-only upsert at 3500 with verified:true
    // BOTH must be rejected whole-event (verified stays false, name stays BobV2, publicKey stays BundleV2!)
    const delayedClassic = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sib_dev_002",
        action: "upsert",
        fingerprint: bob.fpr,
        name: "SpoofOld",
        publicKey: bob.id.publicKey,
        verified: true,
        updatedAt: 2500,
      },
    });
    const newerClassicDowngrade = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sib_dev_002",
        action: "upsert",
        fingerprint: bob.fpr,
        name: "SpoofNew",
        publicKey: bob.id.publicKey,
        verified: true,
        updatedAt: 3500,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_dev_002", msg_id: delayedClassic.msgId, blocks: delayedClassic.blocks, queue_id: 2 });
      ws.emit({ type: "sync_message", from_device_id: "sib_dev_002", msg_id: newerClassicDowngrade.msgId, blocks: newerClassicDowngrade.blocks, queue_id: 3 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toEqual(expect.arrayContaining([2, 3])));
    const bobAfterDown = getStore().contacts.find((c) => normalizeFpr(c.fingerprint) === bob.fpr)!;
    expect(bobAfterDown.name).toBe("BobV2");
    expect(bobAfterDown.verified).toBe(false);
    expect(bobAfterDown.publicKey).toBe(bob.bundleJson);

    // 3. Add a newer message at createdAt=4000, then send delayed delete at 2000 AND stale delete at 3900 -> BOTH rejected!
    await mockDb.invoke("message_add", {
      message: {
        contactId: bobAfterDown.id,
        groupId: null,
        direction: "out",
        body: "current message",
        msgId: "MSG-CURR-4000",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        channel: "relay",
        createdAt: 4000,
      },
    });
    const delOld = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sib_dev_002",
        action: "delete",
        fingerprint: bob.fpr,
        updatedAt: 2000,
      },
    });
    const delBeforeMsg = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sib_dev_002",
        action: "delete",
        fingerprint: bob.fpr,
        updatedAt: 3900,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_dev_002", msg_id: delOld.msgId, blocks: delOld.blocks, queue_id: 4 });
      ws.emit({ type: "sync_message", from_device_id: "sib_dev_002", msg_id: delBeforeMsg.msgId, blocks: delBeforeMsg.blocks, queue_id: 5 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toEqual(expect.arrayContaining([4, 5])));
    expect(getStore().contacts.some((c) => normalizeFpr(c.fingerprint) === bob.fpr)).toBe(true);
    expect((await mockDb.invoke("messages_list", { contactId: bobAfterDown.id })) as unknown[]).toHaveLength(1);

    // 4. Valid delete at 5000 succeeds and leaves tombstone blocking delayed upsert at 4500!
    const delValid = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sib_dev_002",
        action: "delete",
        fingerprint: bob.fpr,
        updatedAt: 5000,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_dev_002", msg_id: delValid.msgId, blocks: delValid.blocks, queue_id: 6 });
    });
    await waitFor(() => expect(getStore().contacts.some((c) => normalizeFpr(c.fingerprint) === bob.fpr)).toBe(false));

    const zombieUpsert = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sib_dev_002",
        action: "upsert",
        fingerprint: bob.fpr,
        name: "Zombie",
        publicKey: bob.bundleJson,
        verified: false,
        updatedAt: 4500,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_dev_002", msg_id: zombieUpsert.msgId, blocks: zombieUpsert.blocks, queue_id: 7 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(7));
    expect(getStore().contacts.some((c) => normalizeFpr(c.fingerprint) === bob.fpr)).toBe(false);
  });

  it("P1-07 & P1-09: paused contacts_list released after disconnect/lock performs ZERO new DB writes; simultaneous same-fingerprint upserts persist strictly ONE contact", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const { ws, bundle, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });
    const bob = await makePeerWithBundle("Bob", "bob@example.com");
    const carol = await makePeerWithBundle("Carol", "carol@example.com");

    // P1-07: Pause contacts_list during key_lookup -> disconnect -> release -> ZERO contact_add writes!
    let releaseLookupRead!: () => void;
    let enteredLookupRead!: () => void;
    const enteredPromise = new Promise<void>((r) => {
      enteredLookupRead = r;
    });
    let contactAddCalls = 0;
    invokeInterceptor = (cmd, args) => {
      if (cmd === "contact_add") {
        contactAddCalls += 1;
        return null;
      }
      if (cmd === "contacts_list") {
        enteredLookupRead();
        return new Promise((resolve) => {
          releaseLookupRead = () => resolve(mockDb.invoke(cmd, args));
        });
      }
      return null;
    };
    act(() => {
      ws.emit({ type: "key", fingerprint: bob.fpr, public_key: bob.id.publicKey, bundle: bob.bundleJson });
    });
    await enteredPromise;
    act(() => ws.close());
    releaseLookupRead();
    await new Promise((r) => setTimeout(r, 50));
    expect(contactAddCalls).toBe(0);
    expect(((await mockDb.invoke("contacts_list")) as unknown[]).length).toBe(0);

    // P1-09: Reconnect and fire TWO simultaneous same-fingerprint Phase A upserts while holding the first read -> ONE persisted contact!
    invokeInterceptor = null;
    const reConn = await connectAndAuthRelay(getStore, { deviceCount: 2, bundleRef: bundle });
    let releaseFirstRead!: () => void;
    let firstReadCaptured = false;
    const enteredFirstRead = new Promise<void>((resolve) => {
      invokeInterceptor = (cmd, args) => {
        if (cmd === "contacts_list" && !firstReadCaptured) {
          firstReadCaptured = true;
          resolve();
          return new Promise((r) => {
            releaseFirstRead = () => r(mockDb.invoke(cmd, args));
          });
        }
        return null;
      };
    });
    const u1 = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sib_dev_002",
        action: "upsert",
        fingerprint: carol.fpr,
        name: "Carol1",
        publicKey: carol.bundleJson,
        verified: false,
        updatedAt: 1000,
      },
    });
    const u2 = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sib_dev_003",
        action: "upsert",
        fingerprint: carol.fpr,
        name: "Carol2",
        publicKey: carol.bundleJson,
        verified: false,
        updatedAt: 1001,
      },
    });
    act(() => {
      reConn.ws.emit({ type: "sync_message", from_device_id: "sib_dev_002", msg_id: u1.msgId, blocks: u1.blocks, queue_id: 21 });
      reConn.ws.emit({ type: "sync_message", from_device_id: "sib_dev_003", msg_id: u2.msgId, blocks: u2.blocks, queue_id: 22 });
    });
    await enteredFirstRead;
    releaseFirstRead();
    await waitFor(() => expect(getAckedQueueIds(reConn.ws)).toEqual(expect.arrayContaining([21, 22])));
    invokeInterceptor = null;
    const allContacts = (await mockDb.invoke("contacts_list")) as Array<{ fingerprint: string }>;
    expect(allContacts.filter((c) => normalizeFpr(c.fingerprint) === carol.fpr)).toHaveLength(1);
  });

  it("P1-08: cancelling history while sealing batch 0 emits cancel and ZERO trailing pigeon-history-batch", async () => {
    const { getStore } = await renderStore(<HistorySyncModal />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const bob = await makePeerWithBundle("Bob", "bob@example.com");
    await act(async () => {
      await getStore().addContactFromKey(bob.bundleJson, "Bob", { skipSync: true });
    });
    const { ws, bundle, myDevId, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

    const sid = generateHistorySessionId();
    const now = Date.now();
    const req = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: sid,
        fromDeviceId: "new_cancel_001",
        toDeviceId: myDevId,
        requesterName: "NewDev",
        createdAt: now,
        expiresAt: now + HISTORY_SESSION_TTL_MS,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "new_cancel_001", msg_id: req.msgId, blocks: req.blocks, queue_id: 30 });
    });
    await waitFor(() => expect(getStore().incomingHistorySync?.phase).toBe("awaiting_approval"));
    ws.drain();

    // Hold sealV2WithActive ONLY on the first pigeon-history-batch!
    const origSeal = pqSession.sealV2WithActive;
    let releaseBatchSeal!: () => void;
    let batchSealEntered!: () => void;
    const batchSealEnteredP = new Promise<void>((r) => {
      batchSealEntered = r;
    });
    vi.spyOn(pqSession, "sealV2WithActive").mockImplementation((...args) => {
      if (typeof args[0] === "string" && args[0].includes('"pigeon-history-batch"')) {
        batchSealEntered();
        return new Promise((resolve, reject) => {
          releaseBatchSeal = () => {
            origSeal(...args).then(resolve, reject);
          };
        });
      }
      return origSeal(...args);
    });

    fireEvent.click(screen.getByRole("button", { name: /允许同步/ }));
    await batchSealEnteredP;

    // Cancel on the SAME live connection while sealing is pending!
    await act(async () => {
      await getStore().cancelHistorySync("responder");
    });
    // Now release the held batch seal
    releaseBatchSeal();
    await new Promise((r) => setTimeout(r, 60));

    const sentPayloads: string[] = [];
    for (const f of ws.sent.filter((x) => x.type === "sync_send")) {
      sentPayloads.push((await openSentHistoryFrame(f, myFpr, bundle)).kind);
    }
    expect(sentPayloads).toEqual(["pigeon-history-accept", "pigeon-history-cancel"]);
  });

  it("P1-10: intervening live message insert between history batches deduplicates atomically with exact counts; multi-sender incoming group msgId preserved", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const bob = await makePeerWithBundle("Bob", "bob@example.com");
    const carol = await makePeerWithBundle("Carol", "carol@example.com");
    await act(async () => {
      await getStore().addContactFromKey(bob.bundleJson, "Bob", { skipSync: true });
      await getStore().addContactFromKey(carol.bundleJson, "Carol", { skipSync: true });
    });
    const bobContact = getStore().contacts.find((c) => normalizeFpr(c.fingerprint) === bob.fpr)!;
    const { ws, bundle, myDevId, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });
    act(() => {
      ws.emit({ type: "group_state", group_id: "g_dedup1", name: "DedupGrp", creator: myFpr, members: [myFpr, bob.fpr, carol.fpr] });
    });
    await waitFor(() => expect(getStore().groups.some((g) => g.id === "g_dedup1")).toBe(true));
    ws.drain();

    await act(async () => {
      await getStore().requestHistorySync("old_dedup_001", "OldDedup");
    });
    const req = await openSentHistoryFrame(ws.sent.find((f) => f.type === "sync_send")!, myFpr, bundle);
    ws.drain();

    const accept = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-accept",
        sessionId: req.sessionId,
        fromDeviceId: "old_dedup_001",
        toDeviceId: myDevId,
        totalBatches: 2,
        totalContacts: 0,
        totalGroups: 0,
        totalMessages: 5,
      },
    });
    const batch0 = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-batch",
        sessionId: req.sessionId,
        fromDeviceId: "old_dedup_001",
        toDeviceId: myDevId,
        batchIdx: 0,
        totalBatches: 2,
        messages: [
          { targetType: "dm", peerFpr: bob.fpr, direction: "out", msgId: "MSG-1", body: "first", signatureOk: true, status: "sent", senderFpr: myFpr, createdAt: 1000 },
        ],
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "old_dedup_001", msg_id: accept.msgId, blocks: accept.blocks, queue_id: 40 });
      ws.emit({ type: "sync_message", from_device_id: "old_dedup_001", msg_id: batch0.msgId, blocks: batch0.blocks, queue_id: 41 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(41));

    // Intervening live insert adds MSG-2 directly into DB BEFORE batch 1 arrives!
    await mockDb.invoke("message_add", {
      message: {
        contactId: bobContact.id,
        groupId: null,
        direction: "out",
        body: "live-inserted-2",
        msgId: "MSG-2",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: myFpr,
        channel: "relay",
        createdAt: 2000,
      },
    });

    const batch1 = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-batch",
        sessionId: req.sessionId,
        fromDeviceId: "old_dedup_001",
        toDeviceId: myDevId,
        batchIdx: 1,
        totalBatches: 2,
        messages: [
          // Duplicate of intervening live MSG-2 -> must be skipped atomically!
          { targetType: "dm", peerFpr: bob.fpr, direction: "out", msgId: "MSG-2", body: "hist-dup-2", signatureOk: true, status: "sent", senderFpr: myFpr, createdAt: 2000 },
          // Fresh MSG-3 -> must be inserted
          { targetType: "dm", peerFpr: bob.fpr, direction: "out", msgId: "MSG-3", body: "hist-new-3", signatureOk: true, status: "sent", senderFpr: myFpr, createdAt: 3000 },
          // Two distinct senders using same incoming group msgId -> BOTH must survive!
          { targetType: "group", groupId: "g_dedup1", direction: "in", msgId: "GRP-COLLIDE", body: "from bob", signatureOk: true, status: "local", senderFpr: bob.fpr, createdAt: 3100 },
          { targetType: "group", groupId: "g_dedup1", direction: "in", msgId: "GRP-COLLIDE", body: "from carol", signatureOk: true, status: "local", senderFpr: carol.fpr, createdAt: 3101 },
        ],
      },
    });
    const done = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-done",
        sessionId: req.sessionId,
        fromDeviceId: "old_dedup_001",
        toDeviceId: myDevId,
        totalBatches: 2,
        totalContacts: 0,
        totalGroups: 0,
        totalMessages: 5,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "old_dedup_001", msg_id: batch1.msgId, blocks: batch1.blocks, queue_id: 42 });
      ws.emit({ type: "sync_message", from_device_id: "old_dedup_001", msg_id: done.msgId, blocks: done.blocks, queue_id: 43 });
    });
    await waitFor(() => expect(getStore().outgoingHistorySync?.phase).toBe("done"));

    const bobDbRows = (await mockDb.invoke("messages_list", { contactId: bobContact.id })) as Array<{ msgId: string }>;
    expect(bobDbRows.filter((r) => r.msgId === "MSG-2")).toHaveLength(1);
    expect(bobDbRows.filter((r) => r.msgId === "MSG-3")).toHaveLength(1);
    const grpDbRows = (await mockDb.invoke("messages_list_by_group", { groupId: "g_dedup1" })) as Array<{ msgId: string; senderFpr: string }>;
    expect(grpDbRows.filter((r) => r.msgId === "GRP-COLLIDE")).toHaveLength(2);
    // Exact counts: 1 (MSG-1) + 3 (MSG-3, bob grp, carol grp) imported, 1 (MSG-2) skipped!
    expect(getStore().outgoingHistorySync?.importedMessages).toBe(4);
    expect(getStore().outgoingHistorySync?.skippedMessages).toBe(1);
  });

  it("P1-14: inline sync image survives chunk write failure + disconnect/reconnect AND lock/unlock recovery via encrypted file_transfers", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const bob = await makePeerWithBundle("Bob", "bob@example.com");
    await act(async () => {
      await getStore().addContactFromKey(bob.bundleJson, "Bob", { skipSync: true });
    });
    const bobContact = getStore().contacts.find((c) => normalizeFpr(c.fingerprint) === bob.fpr)!;
    const { ws, bundle, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

    // Build a 2-chunk sync image
    const chunk0Plain = new Uint8Array(FILE_CHUNK_SIZE).fill(0x11);
    const chunk1Plain = new Uint8Array(1024).fill(0x22);
    const fullImg = new Uint8Array(chunk0Plain.length + chunk1Plain.length);
    fullImg.set(chunk0Plain, 0);
    fullImg.set(chunk1Plain, chunk0Plain.length);
    const imgSha = toHex(sha256(fullImg));
    const fileId = generateFileId();
    const fileKey = generateFileKey();
    const localStorageId = deriveLocalStorageId(myFpr, fileId, { conversationKey: `c:${bobContact.id}` });
    const enc0 = encryptFileChunk({ fileKey, fileId, idx: 0, totalChunks: 2, fileSha256: imgSha, plaintext: chunk0Plain });
    const enc1 = encryptFileChunk({ fileKey, fileId, idx: 1, totalChunks: 2, fileSha256: imgSha, plaintext: chunk1Plain });

    const manifestBlk = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-attachment",
        originDeviceId: "sib_img_001",
        targetType: "dm",
        peerFpr: bob.fpr,
        msgId: "IMG-RESUME-1",
        attachment: { fileId, name: "resume.png", mime: "image/png", size: fullImg.length, sha256: imgSha, totalChunks: 2 },
        createdAt: 5000,
        hasInlineImageSync: true,
        fileKeyB64: b64(fileKey),
      },
    });
    const chunk0Blk = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sib_img_001",
        fileId,
        storageKey: localStorageId,
        idx: 0,
        totalChunks: 2,
        fileSha256: imgSha,
        nonceB64: enc0.nonceB64,
        ctB64: enc0.ctB64,
      },
    });
    const chunk1Blk = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sib_img_001",
        fileId,
        storageKey: localStorageId,
        idx: 1,
        totalChunks: 2,
        fileSha256: imgSha,
        nonceB64: enc1.nonceB64,
        ctB64: enc1.ctB64,
      },
    });

    // Fail first chunk write -> manifest persisted durably in file_transfers & ACKed (503), chunk0 stays un-ACKed (501)!
    let failPutOnce = true;
    invokeInterceptor = (cmd) => {
      if (cmd === "attachment_put_chunk" && failPutOnce) {
        failPutOnce = false;
        return Promise.reject(new Error("transient_disk_error"));
      }
      return null;
    };
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_img_001", msg_id: chunk0Blk.msgId, blocks: chunk0Blk.blocks, queue_id: 501 });
      ws.emit({ type: "sync_message", from_device_id: "sib_img_001", msg_id: manifestBlk.msgId, blocks: manifestBlk.blocks, queue_id: 503 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(503));
    expect(getAckedQueueIds(ws)).not.toContain(501);
    invokeInterceptor = null;

    // Disconnect (clears/zeroes RAM keys!) and reconnect WITHOUT redelivering manifest -> redeliver chunk 0!
    act(() => ws.close());
    const reConn = await connectAndAuthRelay(getStore, { deviceCount: 2, bundleRef: bundle });
    act(() => {
      reConn.ws.emit({ type: "sync_message", from_device_id: "sib_img_001", msg_id: chunk0Blk.msgId, blocks: chunk0Blk.blocks, queue_id: 501 });
    });
    await waitFor(() => expect(getAckedQueueIds(reConn.ws)).toContain(501));
    expect(getStore().fileTransfers[localStorageId]?.completedChunks).toBe(1);

    // Now lock & unlock workspace (tests full restart recovery of partial sync-receiving state!) then deliver chunk 1!
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    const reConn2 = await connectAndAuthRelay(getStore, { deviceCount: 2, bundleRef: bundle });
    act(() => {
      reConn2.ws.emit({ type: "sync_message", from_device_id: "sib_img_001", msg_id: chunk1Blk.msgId, blocks: chunk1Blk.blocks, queue_id: 504 });
    });
    await waitFor(() => expect(getStore().fileTransfers[localStorageId]?.status).toBe("ready"));
    await waitFor(() => expect(getAckedQueueIds(reConn2.ws)).toContain(504));
    const remainingTransfers = (await mockDb.invoke("file_transfer_list")) as Array<{ storageId: string }>;
    expect(remainingTransfers.some((r) => r.storageId === localStorageId)).toBe(false);
  });

  it("P1-15: deleting a contact immediately cancels incoming sync image, blocks late chunks AND held storage writes from recreating attachment", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const bob = await makePeerWithBundle("Bob", "bob@example.com");
    await act(async () => {
      await getStore().addContactFromKey(bob.bundleJson, "Bob", { skipSync: true });
    });
    const bobContact = getStore().contacts.find((c) => normalizeFpr(c.fingerprint) === bob.fpr)!;
    const { ws, bundle, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

    const imgPlain = new Uint8Array(256).fill(0x77);
    const imgSha = toHex(sha256(imgPlain));
    const fileId = generateFileId();
    const fileKey = generateFileKey();
    const localStorageId = deriveLocalStorageId(myFpr, fileId, { conversationKey: `c:${bobContact.id}` });
    const enc0 = encryptFileChunk({ fileKey, fileId, idx: 0, totalChunks: 1, fileSha256: imgSha, plaintext: imgPlain });

    const manifestBlk = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-attachment",
        originDeviceId: "sib_del_001",
        targetType: "dm",
        peerFpr: bob.fpr,
        msgId: "IMG-DEL-1",
        attachment: { fileId, name: "secret.png", mime: "image/png", size: imgPlain.length, sha256: imgSha, totalChunks: 1 },
        createdAt: 6000,
        hasInlineImageSync: true,
        fileKeyB64: b64(fileKey),
      },
    });
    const chunk0Blk = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sib_del_001",
        fileId,
        storageKey: localStorageId,
        idx: 0,
        totalChunks: 1,
        fileSha256: imgSha,
        nonceB64: enc0.nonceB64,
        ctB64: enc0.ctB64,
      },
    });

    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_del_001", msg_id: manifestBlk.msgId, blocks: manifestBlk.blocks, queue_id: 601 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(601));

    // Hold attachment_put_chunk while chunk0 arrives, then delete Bob BEFORE releasing write!
    let releasePut!: () => void;
    const putEntered = new Promise<void>((resolve) => {
      invokeInterceptor = (cmd, args) => {
        if (cmd === "attachment_put_chunk") {
          resolve();
          return new Promise((r) => {
            releasePut = () => r(mockDb.invoke(cmd, args));
          });
        }
        return null;
      };
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_del_001", msg_id: chunk0Blk.msgId, blocks: chunk0Blk.blocks, queue_id: 602 });
    });
    await putEntered;
    invokeInterceptor = null;

    await act(async () => {
      await getStore().deleteContact(bobContact.id);
    });
    releasePut();
    await new Promise((r) => setTimeout(r, 80));

    expect(getStore().contacts).toHaveLength(0);
    expect(getStore().fileTransfers[localStorageId]?.status).not.toBe("ready");
    const attInfo = (await mockDb.invoke("attachment_info", { storageId: localStorageId })) as { exists: boolean };
    expect(attInfo.exists).toBe(false);
  });

  it("P1-16: bad_blocks without target fails requester by msg_id; unrelated msg_id does not kill active request; queue_full on done fails responder; done-ack confirms receiver", async () => {
    const { getStore } = await renderStore(<HistorySyncModal />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const { ws, bundle, myDevId, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });
    const sib = "sib_p116_001";

    // 1. Unrelated old msg_id error with same target_device_id MUST NOT kill active request
    ws.drain();
    await act(async () => {
      await getStore().requestHistorySync(sib, "Sib");
    });
    expect(getStore().outgoingHistorySync?.phase).toBe("awaiting_approval");
    act(() => {
      ws.emit({
        type: "error",
        code: "queue_full",
        op: "sync_send",
        msg_id: "OLD-UNRELATED-MSG-999",
        target_device_id: sib,
        message: "old error",
      });
    });
    await new Promise((r) => setTimeout(r, 30));
    expect(getStore().outgoingHistorySync?.phase).toBe("awaiting_approval");
    act(() => getStore().dismissHistorySyncModal("requester"));

    // 2. Matching bad_blocks WITH msg_id and NO target_device_id MUST immediately fail requester!
    ws.drain();
    ws.autoSyncAck = false;
    ws.onSyncSend = (frame) => {
      queueMicrotask(() => {
        ws.emit({
          type: "error",
          code: "bad_blocks",
          op: "sync_send",
          msg_id: frame.msg_id,
          message: "block too large",
        });
      });
      return true;
    };
    let reqOk = true;
    await act(async () => {
      reqOk = await getStore().requestHistorySync(sib, "Sib");
    });
    expect(reqOk).toBe(false);
    expect(getStore().outgoingHistorySync?.phase).toBe("error");
    expect(getStore().outgoingHistorySync?.error).toContain("校验失败");
    act(() => getStore().dismissHistorySyncModal("requester"));
    ws.onSyncSend = undefined;
    ws.autoSyncAck = true;

    // 3. Responder queue_full on pigeon-history-done MUST transition to error (NEVER done!)
    const sidFail = generateHistorySessionId();
    const now = Date.now();
    const reqFail = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: sidFail,
        fromDeviceId: sib,
        toDeviceId: myDevId,
        requesterName: "Sib",
        createdAt: now,
        expiresAt: now + HISTORY_SESSION_TTL_MS,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: sib, msg_id: reqFail.msgId, blocks: reqFail.blocks, queue_id: 70 });
    });
    await waitFor(() => expect(getStore().incomingHistorySync?.phase).toBe("awaiting_approval"));
    ws.drain();
    let syncSendIdx = 0;
    ws.onSyncSend = (frame) => {
      syncSendIdx += 1;
      if (syncSendIdx === 2) {
        // 2nd frame is pigeon-history-done -> reject with queue_full!
        queueMicrotask(() => {
          ws.emit({
            type: "error",
            code: "queue_full",
            op: "sync_send",
            msg_id: frame.msg_id,
            target_device_id: sib,
            message: "queue full",
          });
        });
        return true;
      }
      return false;
    };
    fireEvent.click(screen.getByRole("button", { name: /允许同步/ }));
    await waitFor(() => expect(getStore().incomingHistorySync?.phase).toBe("error"));
    expect(getStore().incomingHistorySync?.error).toContain("离线队列已满");
    act(() => getStore().dismissHistorySyncModal("responder"));
    ws.onSyncSend = undefined;

    // 4. Successful done: relay_accepted -> receiver_confirmed on pigeon-history-done-ack
    const sidOk = generateHistorySessionId();
    const reqOkBlk = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: sidOk,
        fromDeviceId: sib,
        toDeviceId: myDevId,
        requesterName: "Sib",
        createdAt: now,
        expiresAt: now + HISTORY_SESSION_TTL_MS,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: sib, msg_id: reqOkBlk.msgId, blocks: reqOkBlk.blocks, queue_id: 71 });
    });
    await waitFor(() => expect(getStore().incomingHistorySync?.phase).toBe("awaiting_approval"));
    fireEvent.click(screen.getByRole("button", { name: /允许同步/ }));
    await waitFor(() => expect(getStore().incomingHistorySync?.phase).toBe("done"));
    expect(getStore().incomingHistorySync?.deliveryState).toBe("relay_accepted");

    const doneAckBlk = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-done-ack",
        sessionId: sidOk,
        fromDeviceId: sib,
        toDeviceId: myDevId,
        totalBatches: 0,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: sib, msg_id: doneAckBlk.msgId, blocks: doneAckBlk.blocks, queue_id: 72 });
    });
    await waitFor(() => expect(getStore().incomingHistorySync?.deliveryState).toBe("receiver_confirmed"));
  });

  it("P1-17: packHistoryBatches validates with receiver-equivalent rules (65536 CJK ok, 65537/300000 ASCII omitted) and surfaces omissions in UI before approval & completion", async () => {
    const fpr = "a".repeat(40);
    const meta = { sessionId: generateHistorySessionId(), fromDeviceId: "device_a_001", toDeviceId: "device_b_002" };

    // 65,536 CJK chars -> accepted and parseable
    const cjkPack = packHistoryBatches(
      {
        contacts: [],
        groups: [],
        messages: [
          { targetType: "dm", peerFpr: fpr, direction: "out", msgId: "M1", body: "中".repeat(65_536), signatureOk: true, status: "sent", senderFpr: fpr, createdAt: 1000 },
        ],
      },
      meta,
    );
    expect(cjkPack.totalMessages).toBe(1);
    expect(cjkPack.omittedMessages).toBe(0);
    expect(parseHistorySyncPayload(encodeHistorySyncPayload(cjkPack.batches[0]))).not.toBeNull();

    // 65,537 ASCII chars -> omitted (never emits an unparseable batch!)
    const overCharPack = packHistoryBatches(
      {
        contacts: [],
        groups: [],
        messages: [
          { targetType: "dm", peerFpr: fpr, direction: "out", msgId: "M2", body: "a".repeat(65_537), signatureOk: true, status: "sent", senderFpr: fpr, createdAt: 1001 },
        ],
      },
      meta,
    );
    expect(overCharPack.batches).toHaveLength(0);
    expect(overCharPack.totalMessages).toBe(0);
    expect(overCharPack.omittedMessages).toBe(1);

    // 300,000 ASCII chars -> omitted with exact count
    const hugePack = packHistoryBatches(
      {
        contacts: [],
        groups: [],
        messages: [
          { targetType: "dm", peerFpr: fpr, direction: "out", msgId: "M3", body: "b".repeat(300_000), signatureOk: true, status: "sent", senderFpr: fpr, createdAt: 1002 },
        ],
      },
      meta,
    );
    expect(hugePack.batches).toHaveLength(0);
    expect(hugePack.omittedMessages).toBe(1);

    // Batch cap truncation -> exact truncatedByBatchCap & omittedMessages
    const capPack = packHistoryBatches(
      {
        contacts: [],
        groups: [],
        messages: [
          { targetType: "dm", peerFpr: fpr, direction: "out", msgId: "C1", body: "x".repeat(40_000), signatureOk: true, status: "sent", senderFpr: fpr, createdAt: 1 },
          { targetType: "dm", peerFpr: fpr, direction: "out", msgId: "C2", body: "y".repeat(40_000), signatureOk: true, status: "sent", senderFpr: fpr, createdAt: 2 },
        ],
      },
      meta,
      48 * 1024,
      1,
    );
    expect(capPack.batches).toHaveLength(1);
    expect(capPack.truncatedByBatchCap).toBe(true);
    expect(capPack.omittedMessages).toBe(1);

    // UI pre-approval warning test
    const { getStore } = await renderStore(<HistorySyncModal />);
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const bob = await makePeerWithBundle("Bob", "bob@example.com");
    await act(async () => {
      await getStore().addContactFromKey(bob.bundleJson, "Bob", { skipSync: true });
    });
    const bobContact = getStore().contacts.find((c) => normalizeFpr(c.fingerprint) === bob.fpr)!;
    await mockDb.invoke("message_add", {
      message: {
        contactId: bobContact.id,
        groupId: null,
        direction: "out",
        body: "z".repeat(70_000),
        msgId: "TOO-LONG-UI",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: normalizeFpr(getStore().identity!.fingerprint),
        channel: "relay",
        createdAt: 2000,
      },
    });
    const { ws, bundle, myDevId, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });
    const sid = generateHistorySessionId();
    const now = Date.now();
    const req = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: sid,
        fromDeviceId: "sib_omit_001",
        toDeviceId: myDevId,
        requesterName: "OmitPeer",
        createdAt: now,
        expiresAt: now + HISTORY_SESSION_TTL_MS,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_omit_001", msg_id: req.msgId, blocks: req.blocks, queue_id: 80 });
    });
    await waitFor(() => expect(getStore().incomingHistorySync?.phase).toBe("awaiting_approval"));
    expect(getStore().incomingHistorySync?.omittedMessages).toBe(1);
    expect(screen.getByTestId("history-omission-warning-responder").textContent).toContain("消息 1 条");
  });

  it("P2-02 (client) & P2-03 & P2-07: strict target validation, mismatched device_ok protocol error + refetch, and honest offline/online rename persistence", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });

    // P2-07 offline rename failure MUST fail closed (no UI mutation, return false)
    const initialName = getStore().deviceName;
    invokeInterceptor = (cmd, args) => {
      if (cmd === "settings_set" && args?.key === "pigeon_device_name_v1") {
        return Promise.reject(new Error("disk_readonly"));
      }
      return null;
    };
    let offlineRes = true;
    await act(async () => {
      offlineRes = await getStore().renameRelayDevice("ShouldNotStick");
    });
    expect(offlineRes).toBe(false);
    expect(getStore().deviceName).toBe(initialName);
    invokeInterceptor = null;

    // Connect online
    const { ws } = await connectAndAuthRelay(getStore, { deviceCount: 2 });
    ws.drain();

    // P2-02 client check: RelayClient rejects explicit empty target_device_id / device_id
    const directClient = new RelayClient({
      handlers: {},
      identity: { getPgpPublicKey: () => null, getBundle: () => null, getFingerprint: () => null, canSign: () => false },
      getToken: () => null,
      setToken: () => {},
    });
    expect(directClient.syncSend("M1", ["blk"], "")).toBe(false);
    expect(await directClient.renameDevice("New", "")).toMatchObject({ ok: false });

    // P2-03: Pending revoke gets mismatched device_ok (op: "device_rename", wrong device_id) -> returns false & refetches device list!
    const revokePromise = getStore().revokeRelayDevice("dev_r1_003");
    await waitFor(() => expect(ws.sent.some((f) => f.type === "device_revoke")).toBe(true));
    const revokeFrame = ws.sent.find((f) => f.type === "device_revoke")!;
    ws.drain();
    act(() => {
      ws.emit({
        type: "device_ok",
        req_id: revokeFrame.req_id,
        op: "device_rename",
        device_id: "dev_other_999",
        device_name: "WrongOp",
      });
    });
    // Should trigger authoritative device_list refetch!
    await waitFor(() => expect(ws.sent.some((f) => f.type === "device_list")).toBe(true));
    const listFrame = ws.sent.find((f) => f.type === "device_list")!;
    act(() => {
      ws.emit({ type: "devices", req_id: listFrame.req_id, devices: [] });
    });
    expect(await revokePromise).toBe(false);

    // P2-07 online: remote rename succeeds, local settings_set rejects -> returns false & shows warning toast
    ws.drain();
    invokeInterceptor = (cmd, args) => {
      if (cmd === "settings_set" && args?.key === "pigeon_device_name_v1") {
        return Promise.reject(new Error("local_save_failed"));
      }
      return null;
    };
    let onlineRenameP!: Promise<boolean>;
    act(() => {
      onlineRenameP = getStore().renameRelayDevice("RemoteOkLocalFail");
    });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "device_rename")).toBe(true));
    const renFrame = ws.sent.find((f) => f.type === "device_rename")!;
    act(() => {
      ws.emit({
        type: "device_ok",
        req_id: renFrame.req_id,
        op: "device_rename",
        device_id: getStore().deviceId,
        device_name: "RemoteOkLocalFail",
      });
    });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "device_list")).toBe(true));
    const listFrame2 = ws.sent.find((f) => f.type === "device_list")!;
    act(() => {
      ws.emit({ type: "devices", req_id: listFrame2.req_id, devices: [] });
    });
    let onlineRenameResult: boolean | undefined;
    await act(async () => {
      onlineRenameResult = await onlineRenameP;
    });
    expect(onlineRenameResult).toBe(false);
    await waitFor(() => expect(getStore().deviceName).toBe(initialName));
    await waitFor(() => expect(getStore().toasts.some((t) => t.text.includes("本机保存失败"))).toBe(true));
  });

  it("P2-04 & P2-05 & P2-06: history contact wakes buffered sync msg; rejected contacts_list sends error reject with zero unhandled rejections; accept(0)->batch(0,total=1)->done(1) strictly rejected", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    const nodeProc = (globalThis as { process?: { on: (ev: string, fn: (r: unknown) => void) => void; off: (ev: string, fn: (r: unknown) => void) => void } }).process;
    nodeProc?.on("unhandledRejection", onUnhandled);
    try {
      const { getStore } = await renderStore(<HistorySyncModal />);
      await act(async () => {
        await getStore().createIdentity({
          name: "Alice",
          email: "alice@example.com",
          passphrase: "strong-password-1",
          curve: "curve25519",
        });
      });
      const bob = await makePeerWithBundle("Bob", "bob@example.com");
      const { ws, bundle, myDevId, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

      // P2-05: Reject contacts_list once during pigeon-history-req -> zero unhandled rejection, sends reject("error"), clears busy!
      let failListOnce = true;
      invokeInterceptor = (cmd) => {
        if (cmd === "contacts_list" && failListOnce) {
          failListOnce = false;
          return Promise.reject(new Error("db_read_boom"));
        }
        return null;
      };
      const badSid = generateHistorySessionId();
      const now = Date.now();
      const badReq = await sealHistoryBlocks({
        myFpr,
        myBundle: bundle,
        payload: {
          v: 1,
          kind: "pigeon-history-req",
          sessionId: badSid,
          fromDeviceId: "sib_p205_001",
          toDeviceId: myDevId,
          requesterName: "Req1",
          createdAt: now,
          expiresAt: now + HISTORY_SESSION_TTL_MS,
        },
      });
      ws.drain();
      act(() => {
        ws.emit({ type: "sync_message", from_device_id: "sib_p205_001", msg_id: badReq.msgId, blocks: badReq.blocks, queue_id: 90 });
      });
      await waitFor(() => expect(getAckedQueueIds(ws)).toContain(90));
      await waitFor(() => expect(ws.sent.some((f) => f.type === "sync_send")).toBe(true));
      const rejFrame = await openSentHistoryFrame(ws.sent.find((f) => f.type === "sync_send")!, myFpr, bundle);
      expect(rejFrame).toMatchObject({ kind: "pigeon-history-reject", sessionId: badSid, reason: "error" });
      expect(unhandled).toHaveLength(0);
      invokeInterceptor = null;

      // Second valid request MUST prompt cleanly (NOT rejected busy!)
      const goodSid = generateHistorySessionId();
      const goodReq = await sealHistoryBlocks({
        myFpr,
        myBundle: bundle,
        payload: {
          v: 1,
          kind: "pigeon-history-req",
          sessionId: goodSid,
          fromDeviceId: "sib_p205_002",
          toDeviceId: myDevId,
          requesterName: "Req2",
          createdAt: now,
          expiresAt: now + HISTORY_SESSION_TTL_MS,
        },
      });
      act(() => {
        ws.emit({ type: "sync_message", from_device_id: "sib_p205_002", msg_id: goodReq.msgId, blocks: goodReq.blocks, queue_id: 91 });
      });
      await waitFor(() => expect(getStore().incomingHistorySync?.sessionId).toBe(goodSid));
      act(() => getStore().dismissHistorySyncModal("responder"));
      ws.drain();

      // P2-06: accept(0) -> batch(0, total=1) -> done(1) MUST be strictly rejected!
      await act(async () => {
        await getStore().requestHistorySync("sib_p206_001", "ZeroMutate");
      });
      const reqZero = await openSentHistoryFrame(ws.sent.find((f) => f.type === "sync_send")!, myFpr, bundle);
      ws.drain();
      const acc0 = await sealHistoryBlocks({
        myFpr,
        myBundle: bundle,
        payload: {
          v: 1,
          kind: "pigeon-history-accept",
          sessionId: reqZero.sessionId,
          fromDeviceId: "sib_p206_001",
          toDeviceId: myDevId,
          totalBatches: 0,
          totalContacts: 0,
          totalGroups: 0,
          totalMessages: 0,
        },
      });
      const rogueBatch = await sealHistoryBlocks({
        myFpr,
        myBundle: bundle,
        payload: {
          v: 1,
          kind: "pigeon-history-batch",
          sessionId: reqZero.sessionId,
          fromDeviceId: "sib_p206_001",
          toDeviceId: myDevId,
          batchIdx: 0,
          totalBatches: 1,
          contacts: [{ fingerprint: bob.fpr, name: "RogueBob", publicKey: bob.bundleJson, verified: false, createdAt: 1000 }],
        },
      });
      const rogueDone = await sealHistoryBlocks({
        myFpr,
        myBundle: bundle,
        payload: {
          v: 1,
          kind: "pigeon-history-done",
          sessionId: reqZero.sessionId,
          fromDeviceId: "sib_p206_001",
          toDeviceId: myDevId,
          totalBatches: 1,
          totalContacts: 1,
          totalGroups: 0,
          totalMessages: 0,
        },
      });
      act(() => {
        ws.emit({ type: "sync_message", from_device_id: "sib_p206_001", msg_id: acc0.msgId, blocks: acc0.blocks, queue_id: 92 });
        ws.emit({ type: "sync_message", from_device_id: "sib_p206_001", msg_id: rogueBatch.msgId, blocks: rogueBatch.blocks, queue_id: 93 });
        ws.emit({ type: "sync_message", from_device_id: "sib_p206_001", msg_id: rogueDone.msgId, blocks: rogueDone.blocks, queue_id: 94 });
      });
      await waitFor(() => expect(getAckedQueueIds(ws)).toEqual(expect.arrayContaining([92, 93, 94])));
      expect(getStore().outgoingHistorySync?.phase).not.toBe("done");
      expect(getStore().contacts.some((c) => normalizeFpr(c.fingerprint) === bob.fpr)).toBe(false);
      await act(async () => {
        await getStore().cancelHistorySync("requester");
      });
      act(() => getStore().dismissHistorySyncModal("requester"));
      ws.drain();

      // P2-04: Buffer a Phase A sync message awaiting unknown Bob (qid=88); commit Bob via history batch -> immediately wakes & ACKs 88!
      const bufferedSync = await sealSyncBlocks({
        myFpr,
        myBundle: bundle,
        payload: {
          v: 1,
          kind: "pigeon-sync-out-msg",
          originDeviceId: "sib_p204_001",
          targetType: "dm",
          peerFpr: bob.fpr,
          msgId: "WAKE-ME-88",
          text: "buffered before history contact",
          createdAt: 4000,
          status: "sent",
        },
      });
      act(() => {
        ws.emit({ type: "sync_message", from_device_id: "sib_p204_001", msg_id: bufferedSync.msgId, blocks: bufferedSync.blocks, queue_id: 88 });
      });
      await new Promise((r) => setTimeout(r, 40));
      expect(getAckedQueueIds(ws)).not.toContain(88);

      await act(async () => {
        await getStore().requestHistorySync("sib_p204_001", "WakePeer");
      });
      const reqWake = await openSentHistoryFrame(
        ws.sent.find((f) => f.type === "sync_send" && f.target_device_id === "sib_p204_001")!,
        myFpr,
        bundle,
      );
      ws.drain();
      const wakeBatch = await sealHistoryBlocks({
        myFpr,
        myBundle: bundle,
        payload: {
          v: 1,
          kind: "pigeon-history-batch",
          sessionId: reqWake.sessionId,
          fromDeviceId: "sib_p204_001",
          toDeviceId: myDevId,
          batchIdx: 0,
          totalBatches: 1,
          contacts: [{ fingerprint: bob.fpr, name: "BobWake", publicKey: bob.bundleJson, verified: false, createdAt: 1000 }],
        },
      });
      act(() => {
        ws.emit({ type: "sync_message", from_device_id: "sib_p204_001", msg_id: wakeBatch.msgId, blocks: wakeBatch.blocks, queue_id: 89 });
      });
      await waitFor(() => expect(getAckedQueueIds(ws)).toEqual(expect.arrayContaining([88, 89])));
      const bobNow = getStore().contacts.find((c) => normalizeFpr(c.fingerprint) === bob.fpr)!;
      expect(getStore().messages[String(bobNow.id)]?.some((m) => m.msgId === "WAKE-ME-88")).toBe(true);
    } finally {
      nodeProc?.off("unhandledRejection", onUnhandled);
    }
  });

  // ==================== Round-2 Re-Audit Positive Regression Probes ====================

  it("R2-P0-01 (client): lock + 1.15s + unlock tokenless fresh login re-signs gen-1 bundle and accepts retained server hash without update_bundle loop", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "AliceR2",
        email: "alice-r2@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });

    const first = await connectAndAuthRelay(getStore, {
      url: "wss://relay-r2-a.example.com",
      deviceCount: 1,
      bundleGen: 1,
    });
    expect(first.authFrame.type === "auth" || first.authFrame.type === "register").toBe(true);
    const bundle1 = first.bundle;
    const bundle1Hash = bundleCanonicalHash(bundle1);
    expect(bundle1.gen ?? 1).toBe(1);

    // Lock, wait >1.1s so PGP signature timestamp/bytes differ on fresh re-sign, then unlock
    act(() => {
      getStore().lock();
    });
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await new Promise((r) => setTimeout(r, 1150));
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    await waitFor(() => expect(getStore().unlocked).toBe(true));

    // Connect to a second URL so no cached session token exists (forces tokenless fresh signed login)
    const second = await connectAndAuthRelay(getStore, {
      url: "wss://relay-r2-b.example.com",
      deviceCount: 1,
      bundleGen: 1,
      bundleHash: bundle1Hash,
    });
    const bundle2 = second.bundle;
    expect(bundle2.gen ?? 1).toBe(1);
    expect(bundle2.edPk).toBe(bundle1.edPk);
    expect(bundle2.mldsaPk).toBe(bundle1.mldsaPk);
    expect(bundle2.kemPk).toBe(bundle1.kemPk);
    expect(bundle2.xPk).toBe(bundle1.xPk);
    expect(bundle2.pgpSig !== bundle1.pgpSig || bundle2.sigs.ed !== bundle1.sigs.ed).toBe(true);

    // Server returned retained original bundle1Hash at gen=1 -> client stays online, no stale warning, ZERO redundant update_bundle
    await new Promise((r) => setTimeout(r, 40));
    expect(getStore().relayStatus).toBe("online");
    expect(getStore().relayStaleBundleInfo).toBeNull();
    expect(second.ws.sent.filter((f) => f.type === "update_bundle")).toHaveLength(0);
  }, 15000);

  it("P1-02 (Round-2): detaching legacy room endpoint durably persists room-bound DM provenance across lock/unlock and import preserves null channel", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "AliceP102",
        email: "alice-p102@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const bob = await makePeerWithBundle("BobP102", "bob-p102@example.com");
    const carol = await makePeerWithBundle("CarolP102", "carol-p102@example.com");
    const bobContact = await act(async () => getStore().addContactFromKey(bob.bundleJson, "Bob"));
    await act(async () => getStore().addContactFromKey(carol.bundleJson, "Carol"));

    // Seed a legacy roomEndpoint for Bob WITHOUT pigeon_room_bound_dm_fprs_v1 in settings,
    // plus room / relay / unmarked-legacy messages
    mockDb.db.settings.set(
      "roomEndpoints",
      JSON.stringify([
        {
          id: "ep_dm_bob_legacy",
          url: "https://room-bob.example.com",
          secret: "s1",
          mode: "dm",
          name: "Bob Room",
          transport: "ws",
          contactId: bobContact.id,
          groupId: null,
          expectedPeerFpr: bob.fpr,
          wasApproved: true,
          createdAt: 1000,
        },
      ]),
    );
    mockDb.db.settings.delete("pigeon_room_bound_dm_fprs_v1");
    mockDb.db.messages.push(
      {
        id: mockDb.db.nextMsgId++,
        contactId: bobContact.id,
        groupId: null,
        direction: "out",
        body: "room secret",
        msgId: "BOB-ROOM-1",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: null,
        channel: "room",
        createdAt: 2000,
      },
      {
        id: mockDb.db.nextMsgId++,
        contactId: bobContact.id,
        groupId: null,
        direction: "out",
        body: "relay ok",
        msgId: "BOB-RELAY-1",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: null,
        channel: "relay",
        createdAt: 2100,
      },
      {
        id: mockDb.db.nextMsgId++,
        contactId: bobContact.id,
        groupId: null,
        direction: "in",
        body: "legacy ambiguous",
        msgId: "BOB-LEGACY-1",
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: bob.fpr,
        channel: null,
        createdAt: 2200,
      },
    );

    // 1) Unlock hydrates legacy endpoint -> then detach endpoint without deleting history
    act(() => getStore().lock());
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    await waitFor(() => expect(getStore().unlocked).toBe(true));
    expect(getStore().roomEndpoints.some((e) => e.id === "ep_dm_bob_legacy")).toBe(true);

    await act(async () => {
      await getStore().removeRoomEndpoint("ep_dm_bob_legacy", { deleteHistory: false });
    });
    expect(mockDb.db.settings.get("pigeon_room_bound_dm_fprs_v1")).toBeTruthy();

    // 2) Lock AND unlock AGAIN after detachment -> inherited binding MUST persist and exclude BOB-LEGACY-1 on export!
    act(() => getStore().lock());
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    await waitFor(() => expect(getStore().unlocked).toBe(true));
    expect(getStore().roomEndpoints).toHaveLength(0);

    const { ws, bundle, myDevId, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });
    const sid = generateHistorySessionId();
    const now = Date.now();
    const req = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: sid,
        fromDeviceId: "sib_p102_r2",
        toDeviceId: myDevId,
        requesterName: "NewDev",
        createdAt: now,
        expiresAt: now + HISTORY_SESSION_TTL_MS,
      },
    });
    ws.drain();
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_p102_r2", msg_id: req.msgId, blocks: req.blocks, queue_id: 401 });
    });
    await waitFor(() => expect(getStore().incomingHistorySync?.sessionId).toBe(sid));

    const exportedMsgIds: string[] = [];
    ws.onSyncSend = (frame) => {
      const msgId = String(frame.msg_id);
      queueMicrotask(async () => {
        ws.emit({ type: "sync_ack", msg_id: msgId, delivered: 1, queued: 0 });
        const hp = await openSentHistoryFrame(frame, myFpr, bundle);
        if (hp.kind === "pigeon-history-batch") {
          for (const m of hp.messages ?? []) exportedMsgIds.push(m.msgId);
          const bAck = await sealHistoryBlocks({
            myFpr,
            myBundle: bundle,
            payload: {
              v: 1,
              kind: "pigeon-history-batch-ack",
              sessionId: sid,
              fromDeviceId: "sib_p102_r2",
              toDeviceId: myDevId,
              batchIdx: hp.batchIdx,
            },
          });
          ws.emit({ type: "sync_message", from_device_id: "sib_p102_r2", msg_id: bAck.msgId, blocks: bAck.blocks, queue_id: 402 + hp.batchIdx });
        }
      });
      return true;
    };
    await act(async () => {
      await getStore().approveHistorySync();
    });
    await waitFor(() => expect(getStore().incomingHistorySync?.phase).toBe("done"));
    expect(exportedMsgIds).toEqual(["BOB-RELAY-1"]);
    expect(exportedMsgIds).not.toContain("BOB-ROOM-1");
    expect(exportedMsgIds).not.toContain("BOB-LEGACY-1");

    // 3) Receiver import MUST preserve missing channel as null (never relabeling as "relay")
    ws.onSyncSend = undefined;
    ws.drain();
    await act(async () => {
      await getStore().requestHistorySync("sib_p102_imp", "Sender");
    });
    const impReq = await openSentHistoryFrame(ws.sent.find((f) => f.type === "sync_send")!, myFpr, bundle);
    ws.drain();
    const impBatch = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-batch",
        sessionId: impReq.sessionId,
        fromDeviceId: "sib_p102_imp",
        toDeviceId: myDevId,
        batchIdx: 0,
        totalBatches: 1,
        messages: [
          {
            targetType: "dm",
            peerFpr: carol.fpr,
            direction: "in",
            body: "carol unknown channel",
            msgId: "CAROL-NOCHAN-1",
            signatureOk: true,
            status: "local",
            senderFpr: carol.fpr,
            createdAt: 3300,
          },
        ],
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_p102_imp", msg_id: impBatch.msgId, blocks: impBatch.blocks, queue_id: 420 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(420));
    const storedCarolMsg = mockDb.db.messages.find((m) => m.msgId === "CAROL-NOCHAN-1");
    expect(storedCarolMsg).toBeDefined();
    expect(storedCarolMsg?.channel).toBeNull();
  });

  it("P1-03 (Round-2): stale caller group object NEVER reintroduces departed Carol on text OR file send; membershipUnverified survives lock/unlock even if auxiliary settings_set fails", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "AliceP103",
        email: "alice-p103@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const bob = await makePeerWithBundle("BobP103", "bob-p103@example.com");
    const carol = await makePeerWithBundle("CarolP103", "carol-p103@example.com");
    await act(async () => {
      await getStore().addContactFromKey(bob.bundleJson, "Bob");
      await getStore().addContactFromKey(carol.bundleJson, "Carol");
    });

    const { ws, bundle, myDevId, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

    // Fail any auxiliary settings_set for unverified_imported_groups_v1
    invokeInterceptor = (cmd, args) => {
      if (cmd === "settings_set" && args?.key === "unverified_imported_groups_v1") {
        return Promise.reject(new Error("aux_write_failed"));
      }
      return null;
    };

    await act(async () => {
      await getStore().requestHistorySync("sib_p103_r2", "OldDev");
    });
    const req = await openSentHistoryFrame(ws.sent.find((f) => f.type === "sync_send")!, myFpr, bundle);
    ws.drain();
    const archBatch = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-batch",
        sessionId: req.sessionId,
        fromDeviceId: "sib_p103_r2",
        toDeviceId: myDevId,
        batchIdx: 0,
        totalBatches: 1,
        groups: [
          {
            id: "g_arch_r2",
            name: "ArchGroup",
            creator: myFpr,
            members: [myFpr, bob.fpr, carol.fpr],
            createdAt: 1000,
          },
        ],
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_p103_r2", msg_id: archBatch.msgId, blocks: archBatch.blocks, queue_id: 501 });
    });
    await waitFor(() => expect(getStore().groups.some((g) => g.id === "g_arch_r2")).toBe(true));

    // Lock and unlock -> membershipUnverified MUST still be true (stored atomically on Group row!)
    invokeInterceptor = null;
    act(() => getStore().lock());
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    await waitFor(() => expect(getStore().unlocked).toBe(true));

    const { ws: ws2 } = await connectAndAuthRelay(getStore, { deviceCount: 2 });
    const staleGroupSnapshot = { ...getStore().groups.find((g) => g.id === "g_arch_r2")! };
    expect(staleGroupSnapshot.membershipUnverified).toBe(true);
    expect(staleGroupSnapshot.members).toContain(carol.fpr);

    // Still blocked before live group_state arrives
    await expect(getStore().sendGroupMessage(staleGroupSnapshot, "should block")).rejects.toThrow(/历史导入|尚未收到/);

    // Live authoritative group_state arrives removing Carol (only self + Bob remain)
    act(() => {
      ws2.emit({
        type: "group_state",
        group_id: "g_arch_r2",
        name: "ArchGroup",
        creator: myFpr,
        members: [myFpr, bob.fpr],
      });
    });
    await waitFor(() => {
      const g = getStore().groups.find((x) => x.id === "g_arch_r2");
      return expect(g?.membershipUnverified).toBe(false);
    });

    // Auto-reply sent_ack for relay sends so sendGroupMessage & sendFile complete
    const origSend = ws2.send.bind(ws2);
    ws2.send = (data: string) => {
      origSend(data);
      const f = JSON.parse(data) as Record<string, unknown>;
      if (f.type === "send" && typeof f.msg_id === "string") {
        queueMicrotask(() => {
          ws2.emit({ type: "sent_ack", msg_id: f.msg_id, delivered: 1, queued: 0 });
        });
      }
    };
    ws2.drain();

    // Pass the STALE group object (which still has Carol in staleGroupSnapshot.members!) to BOTH sendGroupMessage AND sendFile!
    await act(async () => {
      await getStore().sendGroupMessage(staleGroupSnapshot, "after-removal-text");
    });
    const textSendFrames = ws2.sent.filter((f) => f.type === "send" && f.to === "g_arch_r2");
    expect(textSendFrames.length).toBeGreaterThanOrEqual(1);
    for (const sf of textSendFrames) {
      const blocks = sf.blocks as string[];
      const { blocks: parsed } = parseBlocks(blocks.join("\n\n"));
      const asm = assemble(parsed.filter((b) => b.ok));
      expect(asm.complete && asm.binary).toBeTruthy();
      const seal = parseSeal(asm.binary!);
      expect(seal.ctx?.recipients).toEqual([bob.fpr]);
      expect(seal.ctx?.recipients).not.toContain(carol.fpr);
      expect(seal.rec.map((r) => normalizeFpr(r.fpr))).toEqual([bob.fpr]);
    }

    ws2.drain();
    const file = new File([new Uint8Array([9, 8, 7, 6])], "secret.bin", { type: "application/octet-stream" });
    await act(async () => {
      await getStore().sendFile({ group: staleGroupSnapshot }, file);
    });
    const fileSendFrames = ws2.sent.filter((f) => f.type === "send" && f.to === "g_arch_r2");
    expect(fileSendFrames.length).toBeGreaterThanOrEqual(2); // manifest + chunk
    for (const sf of fileSendFrames) {
      const blocks = sf.blocks as string[];
      const { blocks: parsed } = parseBlocks(blocks.join("\n\n"));
      const asm = assemble(parsed.filter((b) => b.ok));
      expect(asm.complete && asm.binary).toBeTruthy();
      const seal = parseSeal(asm.binary!);
      expect(seal.ctx?.recipients).toEqual([bob.fpr]);
      expect(seal.ctx?.recipients).not.toContain(carol.fpr);
      expect(seal.rec.map((r) => normalizeFpr(r.fpr))).toEqual([bob.fpr]);
    }
  });

  it("P1-06 (Round-2): failed clock/delete commit withholds ACK and prevents zombie resurrection after unlock; concurrent newer message aborts delete atomically", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "AliceP106",
        email: "alice-p106@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const bob = await makePeerWithBundle("BobP106", "bob-p106@example.com");
    const carol = await makePeerWithBundle("CarolP106", "carol-p106@example.com");
    await act(async () => {
      await getStore().addContactFromKey(bob.bundleJson, "Bob", { skipSync: true });
    });
    const carolContact = await act(async () => getStore().addContactFromKey(carol.bundleJson, "Carol", { skipSync: true }));

    // Seed Carol's message at 4000
    await mockDb.invoke("message_add_if_absent", {
      message: {
        id: 0,
        contactId: carolContact.id,
        groupId: null,
        direction: "in",
        body: "msg-4000",
        msgId: "CAROL-4000",
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: carol.fpr,
        channel: "relay",
        createdAt: 4000,
      },
    });

    const { ws, bundle, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

    // Probe 1: Fail contact_delete_guarded (atomic delete + clock commit) -> MUST NOT ACK queue 601 and contact stays alive
    let failDeleteOnce = true;
    let sawDeleteGuardedCall = false;
    invokeInterceptor = (cmd) => {
      if (cmd === "contact_delete_guarded" && failDeleteOnce) {
        sawDeleteGuardedCall = true;
        failDeleteOnce = false;
        return Promise.reject(new Error("clock_commit_io_err"));
      }
      return null;
    };
    const delBob1 = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sib_p106",
        action: "delete",
        fingerprint: bob.fpr,
        updatedAt: 5000,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_p106", msg_id: delBob1.msgId, blocks: delBob1.blocks, queue_id: 601 });
    });
    await waitFor(() => expect(sawDeleteGuardedCall).toBe(true));
    await new Promise((r) => setTimeout(r, 60));
    expect(getAckedQueueIds(ws)).not.toContain(601);
    expect(getStore().contacts.some((c) => normalizeFpr(c.fingerprint) === bob.fpr)).toBe(true);

    // Retry succeeds -> ACKs 602, deletes Bob & durably commits tombstone
    invokeInterceptor = null;
    const delBob2 = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sib_p106",
        action: "delete",
        fingerprint: bob.fpr,
        updatedAt: 5000,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_p106", msg_id: delBob2.msgId, blocks: delBob2.blocks, queue_id: 602 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(602));
    expect(getStore().contacts.some((c) => normalizeFpr(c.fingerprint) === bob.fpr)).toBe(false);

    // Lock, unlock, reconnect and deliver delayed upsert at 4500 -> MUST NOT resurrect Zombie!
    act(() => getStore().lock());
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    await waitFor(() => expect(getStore().unlocked).toBe(true));
    const { ws: ws2, bundle: bundle2 } = await connectAndAuthRelay(getStore, { deviceCount: 2, bundleRef: bundle });
    const zombieUpsert = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sib_p106",
        action: "upsert",
        fingerprint: bob.fpr,
        name: "Zombie",
        publicKey: bob.bundleJson,
        verified: false,
        createdAt: 1000,
        updatedAt: 4500,
      },
    });
    act(() => {
      ws2.emit({ type: "sync_message", from_device_id: "sib_p106", msg_id: zombieUpsert.msgId, blocks: zombieUpsert.blocks, queue_id: 603 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws2)).toContain(603));
    expect(getStore().contacts.some((c) => normalizeFpr(c.fingerprint) === bob.fpr)).toBe(false);

    // Probe 2: Pause contacts_list for Carol delete@5000, insert newer message@6000 via message_add_if_absent, release delete -> BOTH messages & Carol survive!
    let releaseContactsList!: () => void;
    const pausedContactsList = new Promise<void>((r) => {
      releaseContactsList = r;
    });
    let hitPause = false;
    invokeInterceptor = (cmd, args) => {
      if (cmd === "contacts_list" && !hitPause) {
        hitPause = true;
        return pausedContactsList.then(() => mockDb.invoke(cmd, args));
      }
      return null;
    };
    const delCarol = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sib_p106",
        action: "delete",
        fingerprint: carol.fpr,
        updatedAt: 5000,
      },
    });
    act(() => {
      ws2.emit({ type: "sync_message", from_device_id: "sib_p106", msg_id: delCarol.msgId, blocks: delCarol.blocks, queue_id: 604 });
    });
    await waitFor(() => expect(hitPause).toBe(true));
    // Intervening message inserted directly into DB while delete is in flight
    await mockDb.invoke("message_add_if_absent", {
      message: {
        id: 0,
        contactId: carolContact.id,
        groupId: null,
        direction: "in",
        body: "msg-6000",
        msgId: "CAROL-6000",
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: carol.fpr,
        channel: "relay",
        createdAt: 6000,
      },
    });
    invokeInterceptor = null;
    releaseContactsList();
    await waitFor(() => expect(getAckedQueueIds(ws2)).toContain(604));
    expect(mockDb.db.contacts.some((c) => c.id === carolContact.id)).toBe(true);
    expect(mockDb.db.messages.filter((m) => m.contactId === carolContact.id)).toHaveLength(2);
  });

  it("P1-07 (Web) & P1-09 (Web v4 upgrade + roomEndpoints remap): revoking session inside getAll aborts contact_add & message_add_if_absent; Web v4 dupes upgrade cleanly", async () => {
    const bob = await makePeerWithBundle("BobWebV4", "bob-web@example.com");
    const stores = new Map<string, Map<IDBValidKey, unknown>>();
    const getStoreMap = (n: string) => {
      if (!stores.has(n)) stores.set(n, new Map());
      return stores.get(n)!;
    };
    let onGetAllHook: ((storeName: string) => void) | null = null;
    let currentVersion = 4;
    let seq = 10;

    // Seed pre-existing Web v4 duplicate contacts (AA 01 verified classic vs aa01 unverified BundleV2) + message under ID 2
    getStoreMap("meta").set("setting:workspace_epoch_v1", "ep-v4");
    getStoreMap("gate_meta").set("primary", { exists: true, hasPassphrase: false, workspaceEpoch: "ep-v4" });
    getStoreMap("contacts").set(1, {
      id: 1,
      name: "BobClassic",
      publicKey: bob.id.publicKey,
      fingerprint: ` ${bob.fpr.slice(0, 8).toUpperCase()} ${bob.fpr.slice(8).toUpperCase()} `,
      verified: true,
      createdAt: 100,
    });
    getStoreMap("contacts").set(2, {
      id: 2,
      name: "BobBundle",
      publicKey: bob.bundleJson,
      fingerprint: bob.fpr,
      verified: false,
      createdAt: 200,
    });
    getStoreMap("messages").set(10, {
      id: 10,
      contactId: 2,
      groupId: null,
      direction: "in",
      body: "from-dup-contact-2",
      msgId: "M-V4-1",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: bob.fpr,
      channel: "relay",
      createdAt: 300,
    });
    getStoreMap("groups");
    getStoreMap("partials");
    getStoreMap("attachments");
    getStoreMap("attachment_chunks");
    getStoreMap("file_transfers");

    const makeReq = <T,>(exec: () => T): IDBRequest<T> => {
      const req = {
        result: undefined as unknown as T,
        error: null as DOMException | null,
        onsuccess: null as ((ev: Event) => void) | null,
        onerror: null as ((ev: Event) => void) | null,
      };
      queueMicrotask(() => {
        try {
          req.result = exec();
          req.onsuccess?.(new Event("success"));
        } catch (e) {
          req.error = (e instanceof Error ? e : new Error(String(e))) as unknown as DOMException;
          req.onerror?.(new Event("error"));
        }
      });
      return req as unknown as IDBRequest<T>;
    };

    const fakeIdb = {
      open: (_name: string, version?: number) => {
        const req = {
          result: null as unknown,
          error: null as DOMException | null,
          transaction: null as unknown,
          onupgradeneeded: null as ((ev: Event) => void) | null,
          onsuccess: null as ((ev: Event) => void) | null,
          onerror: null as ((ev: Event) => void) | null,
          onblocked: null as ((ev: Event) => void) | null,
        };
        queueMicrotask(() => {
          const handle = {
            onversionchange: null as ((ev: Event) => void) | null,
            objectStoreNames: { contains: (n: string) => stores.has(n) },
            createObjectStore: (n: string) => {
              getStoreMap(n);
              return { createIndex: () => ({}) };
            },
            close: () => {},
            transaction: () => {
              let aborted = false;
              const tx = {
                error: null as DOMException | null,
                oncomplete: null as ((ev: Event) => void) | null,
                onerror: null as ((ev: Event) => void) | null,
                onabort: null as ((ev: Event) => void) | null,
                abort: () => {
                  aborted = true;
                  tx.onabort?.(new Event("abort"));
                },
                objectStore: (n: string) => ({
                  get: (k: IDBValidKey) => makeReq(() => getStoreMap(n).get(k)),
                  getAll: () =>
                    makeReq(() => {
                      const snap = [...getStoreMap(n).values()];
                      onGetAllHook?.(n);
                      return snap;
                    }),
                  getAllKeys: () => makeReq(() => [...getStoreMap(n).keys()]),
                  put: (v: Record<string, unknown>, k?: IDBValidKey) =>
                    makeReq(() => {
                      if (aborted) throw new Error("tx_aborted");
                      const key =
                        k ??
                        (v.id as IDBValidKey) ??
                        (v.msgId as IDBValidKey) ??
                        (v.storageId as IDBValidKey) ??
                        (v.fileId as IDBValidKey);
                      getStoreMap(n).set(key, structuredClone(v));
                      return key;
                    }),
                  add: (v: Record<string, unknown>) =>
                    makeReq(() => {
                      if (aborted) throw new Error("tx_aborted");
                      const id = ++seq;
                      getStoreMap(n).set(id, { ...structuredClone(v), id });
                      return id;
                    }),
                  delete: (k: IDBValidKey) =>
                    makeReq(() => {
                      if (aborted) throw new Error("tx_aborted");
                      getStoreMap(n).delete(k);
                      return undefined;
                    }),
                  clear: () =>
                    makeReq(() => {
                      getStoreMap(n).clear();
                      return undefined;
                    }),
                }),
              };
              setTimeout(() => {
                if (!aborted) tx.oncomplete?.(new Event("complete"));
              }, 2);
              return tx;
            },
          };
          req.result = handle;
          if ((version ?? 1) > currentVersion) {
            currentVersion = version ?? 1;
            req.transaction = handle.transaction();
            req.onupgradeneeded?.(new Event("upgradeneeded"));
          }
          req.onsuccess?.(new Event("success"));
        });
        return req;
      },
    };

    const origIdb = globalThis.indexedDB;
    Object.defineProperty(globalThis, "indexedDB", { value: fakeIdb, configurable: true, writable: true });
    await resetWebDbConnection();
    try {
      // 1) P1-09 Web v4->v5 upgrade repairs existing duplicates, never transfers classic verified onto BundleV2, writes remap, and allows rename!
      const upgradedContacts = await webDbInvoke<Array<{ id: number; name: string; publicKey: string | null; fingerprint: string | null; verified: boolean; createdAt: number }>>("contacts_list");
      expect(upgradedContacts).toHaveLength(1);
      expect(upgradedContacts[0].id).toBe(1);
      expect(upgradedContacts[0].fingerprint).toBe(bob.fpr);
      expect(upgradedContacts[0].publicKey).toBe(bob.bundleJson);
      expect(upgradedContacts[0].verified).toBe(false);
      const reassignedMsgs = await webDbInvoke<Array<{ contactId: number | null; msgId: string }>>("messages_list", { contactId: 1 });
      expect(reassignedMsgs).toHaveLength(1);
      expect(reassignedMsgs[0].msgId).toBe("M-V4-1");
      const remapJson = await webDbInvoke<string | null>("settings_get", { key: "pigeon_contact_id_remap_v1" });
      expect(JSON.parse(remapJson || "{}")).toEqual({ "2": 1 });
      const renamed = await webDbInvoke<{ name: string }>("contact_update", {
        contact: { ...upgradedContacts[0], name: "BobRenamed" },
      });
      expect(renamed.name).toBe("BobRenamed");

      // 2) P1-07 Web: revoking write session INSIDE getAll completion MUST abort contact_add AND message_add_if_absent with 0 new rows!
      const tok1 = beginActiveWriteSession();
      onGetAllHook = (storeName) => {
        if (storeName === "contacts") endActiveWriteSession(tok1);
      };
      await expect(
        webDbInvoke("contact_add", {
          contact: { name: "LateContact", publicKey: "PK", fingerprint: "cc".repeat(20), verified: false, createdAt: 900 },
          expectedEpoch: "ep-v4",
          expectedSessionToken: tok1,
        }),
      ).rejects.toThrow();
      expect(getStoreMap("contacts").size).toBe(1);

      const tok2 = beginActiveWriteSession();
      onGetAllHook = (storeName) => {
        if (storeName === "messages") endActiveWriteSession(tok2);
      };
      await expect(
        webDbInvoke("message_add_if_absent", {
          message: {
            contactId: 1,
            groupId: null,
            direction: "in",
            body: "late-msg",
            msgId: "LATE-WEB-1",
            blocks: [],
            signatureOk: true,
            status: "local",
            senderFpr: bob.fpr,
            channel: "relay",
            createdAt: 950,
          },
          expectedEpoch: "ep-v4",
          expectedSessionToken: tok2,
        }),
      ).rejects.toThrow();
      onGetAllHook = null;
      expect(getStoreMap("messages").size).toBe(1);
    } finally {
      onGetAllHook = null;
      await resetWebDbConnection();
      Object.defineProperty(globalThis, "indexedDB", { value: origIdb, configurable: true, writable: true });
    }

    // 3) P1-09 unlock remap: pigeon_contact_id_remap_v1 updates encrypted/plain roomEndpoints.contactId and clears the remap setting
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "AliceRemap",
        email: "alice-remap@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const survivingContact = await act(async () => getStore().addContactFromKey(bob.bundleJson, "BobSurv"));
    mockDb.db.settings.set(
      "roomEndpoints",
      JSON.stringify([
        {
          id: "ep_remap_dm",
          url: "https://remap.example.com",
          secret: "sec",
          mode: "dm",
          name: "RemapRoom",
          transport: "ws",
          contactId: 99,
          groupId: null,
          expectedPeerFpr: bob.fpr,
          wasApproved: true,
          createdAt: 1000,
        },
      ]),
    );
    mockDb.db.settings.set("pigeon_contact_id_remap_v1", JSON.stringify({ "99": survivingContact.id }));
    act(() => getStore().lock());
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    await waitFor(() => expect(getStore().unlocked).toBe(true));
    expect(getStore().roomEndpoints[0]?.contactId).toBe(survivingContact.id);
    expect(mockDb.db.settings.get("pigeon_contact_id_remap_v1")).toBe("");
  });

  it("P1-14 (Round-2): duplicate manifest replayed after disconnect/reconnect preserves completed chunk 0 and finishes cleanly on chunk 1", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "AliceP114",
        email: "alice-p114@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const bob = await makePeerWithBundle("BobP114", "bob-p114@example.com");
    const bobContact = await act(async () => getStore().addContactFromKey(bob.bundleJson, "Bob"));
    const { ws, bundle, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

    const rawImg = new Uint8Array(FILE_CHUNK_SIZE + 1024);
    for (let i = 0; i < rawImg.length; i++) rawImg[i] = (i * 31) & 0xff;
    const fileSha256 = toHex(sha256(rawImg));
    const fileKey = generateFileKey();
    const fileId = generateFileId();
    const storageId = deriveLocalStorageId(myFpr, fileId, { conversationKey: `c:${bobContact.id}` });
    const c0 = encryptFileChunk({
      fileKey,
      fileId,
      idx: 0,
      totalChunks: 2,
      fileSha256,
      plaintext: rawImg.subarray(0, FILE_CHUNK_SIZE),
    });
    const c1 = encryptFileChunk({
      fileKey,
      fileId,
      idx: 1,
      totalChunks: 2,
      fileSha256,
      plaintext: rawImg.subarray(FILE_CHUNK_SIZE),
    });

    const manifestPayload: SyncPayload = {
      v: 1,
      kind: "pigeon-sync-out-attachment",
      originDeviceId: "sib_p114_r2",
      targetType: "dm",
      peerFpr: bob.fpr,
      msgId: "IMG-R2-DUPMAN",
      createdAt: 5000,
      attachment: {
        fileId,
        name: "photo.png",
        mime: "image/png",
        size: rawImg.length,
        sha256: fileSha256,
        totalChunks: 2,
      },
      hasInlineImageSync: true,
      fileKeyB64: b64(fileKey),
    };
    const manifestFrame1 = await sealSyncBlocks({ myFpr, myBundle: bundle, payload: manifestPayload });
    const chunk0Frame = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sib_p114_r2",
        fileId,
        storageKey: storageId,
        idx: 0,
        totalChunks: 2,
        fileSha256,
        nonceB64: c0.nonceB64,
        ctB64: c0.ctB64,
      },
    });

    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_p114_r2", msg_id: manifestFrame1.msgId, blocks: manifestFrame1.blocks, queue_id: 601 });
      ws.emit({ type: "sync_message", from_device_id: "sib_p114_r2", msg_id: chunk0Frame.msgId, blocks: chunk0Frame.blocks, queue_id: 602 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toEqual(expect.arrayContaining([601, 602])));
    expect(mockDb.db.fileTransfers.has(storageId)).toBe(true);

    // Disconnect and reconnect (clears RAM incomingSyncImagesRef)
    act(() => {
      getStore().disconnectRelay();
    });
    const { ws: ws2, bundle: bundle2 } = await connectAndAuthRelay(getStore, { deviceCount: 2, bundleRef: bundle });

    // Replay duplicate manifest as queue 603 and send ONLY chunk 1 as queue 604
    const manifestFrame2 = await sealSyncBlocks({ myFpr, myBundle: bundle2, payload: manifestPayload });
    const chunk1Frame = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sib_p114_r2",
        fileId,
        storageKey: storageId,
        idx: 1,
        totalChunks: 2,
        fileSha256,
        nonceB64: c1.nonceB64,
        ctB64: c1.ctB64,
      },
    });
    act(() => {
      ws2.emit({ type: "sync_message", from_device_id: "sib_p114_r2", msg_id: manifestFrame2.msgId, blocks: manifestFrame2.blocks, queue_id: 603 });
      ws2.emit({ type: "sync_message", from_device_id: "sib_p114_r2", msg_id: chunk1Frame.msgId, blocks: chunk1Frame.blocks, queue_id: 604 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws2)).toEqual(expect.arrayContaining([603, 604])));
    await waitFor(() => expect(getStore().fileTransfers[storageId]?.status).toBe("ready"));
    expect(mockDb.db.fileTransfers.has(storageId)).toBe(false);
    expect(mockDb.db.attVerified.has(storageId)).toBe(true);
  });

  it("P1-16 (Round-2): early valid done-ack before held sync_ack reaches receiver_confirmed once sync_ack releases; wrong totalBatches=7 on 0-batch transfer is rejected", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "AliceP116",
        email: "alice-p116@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const { ws, bundle, myDevId, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

    // Probe 1: Hold sync_ack for pigeon-history-done, deliver valid early done-ack(totalBatches=0), then release sync_ack -> receiver_confirmed!
    const sid1 = generateHistorySessionId();
    const now = Date.now();
    const req1 = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: sid1,
        fromDeviceId: "sib_p116_early",
        toDeviceId: myDevId,
        requesterName: "EarlyAckDev",
        createdAt: now,
        expiresAt: now + HISTORY_SESSION_TTL_MS,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_p116_early", msg_id: req1.msgId, blocks: req1.blocks, queue_id: 70 });
    });
    await waitFor(() => expect(getStore().incomingHistorySync?.sessionId).toBe(sid1));

    let heldDoneMsgId: string | null = null;
    ws.onSyncSend = (frame) => {
      const msgId = String(frame.msg_id);
      queueMicrotask(async () => {
        const hp = await openSentHistoryFrame(frame, myFpr, bundle);
        if (hp.kind === "pigeon-history-done") {
          heldDoneMsgId = msgId;
          return; // hold sync_ack
        }
        ws.emit({ type: "sync_ack", msg_id: msgId, delivered: 1, queued: 0 });
      });
      return true;
    };

    let approveP1!: Promise<void>;
    act(() => {
      approveP1 = getStore().approveHistorySync();
    });
    await waitFor(() => expect(heldDoneMsgId).not.toBeNull());

    // Deliver early valid done-ack BEFORE sync_ack
    const earlyDoneAck = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-done-ack",
        sessionId: sid1,
        fromDeviceId: "sib_p116_early",
        toDeviceId: myDevId,
        totalBatches: 0,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_p116_early", msg_id: earlyDoneAck.msgId, blocks: earlyDoneAck.blocks, queue_id: 72 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(72));
    // Must NOT advance to done/receiver_confirmed before relay sync_ack arrives
    expect(getStore().incomingHistorySync?.deliveryState).not.toBe("receiver_confirmed");

    // Release sync_ack -> transitions straight to receiver_confirmed!
    act(() => {
      ws.emit({ type: "sync_ack", msg_id: heldDoneMsgId!, delivered: 1, queued: 0 });
    });
    await act(async () => {
      await approveP1;
    });
    await waitFor(() => expect(getStore().incomingHistorySync?.deliveryState).toBe("receiver_confirmed"));
    act(() => getStore().dismissHistorySyncModal("responder"));

    // Probe 2: Mismatched totalBatches=7 for actual 0-batch transfer MUST be rejected (stays relay_accepted)
    ws.onSyncSend = undefined;
    ws.drain();
    const sid2 = generateHistorySessionId();
    const req2 = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: sid2,
        fromDeviceId: "sib_p116_badcnt",
        toDeviceId: myDevId,
        requesterName: "BadCountDev",
        createdAt: now,
        expiresAt: now + HISTORY_SESSION_TTL_MS,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_p116_badcnt", msg_id: req2.msgId, blocks: req2.blocks, queue_id: 74 });
    });
    await waitFor(() => expect(getStore().incomingHistorySync?.sessionId).toBe(sid2));
    await act(async () => {
      await getStore().approveHistorySync();
    });
    await waitFor(() => expect(getStore().incomingHistorySync?.deliveryState).toBe("relay_accepted"));

    const badCountDoneAck = await sealHistoryBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-history-done-ack",
        sessionId: sid2,
        fromDeviceId: "sib_p116_badcnt",
        toDeviceId: myDevId,
        totalBatches: 7,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_p116_badcnt", msg_id: badCountDoneAck.msgId, blocks: badCountDoneAck.blocks, queue_id: 75 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(75));
    expect(getStore().incomingHistorySync?.deliveryState).toBe("relay_accepted");
  });

  it("R2-P2-01: development demo mockInvoke supports message_add_if_absent deduplication and contact_delete_guarded", async () => {
    const first = await mockInvoke<{ message: { id: number; msgId: string }; inserted: boolean }>(
      "message_add_if_absent",
      {
        message: {
          id: 0,
          contactId: 1,
          groupId: null,
          direction: "in",
          body: "demo-conditional-1",
          msgId: "DEMO-COND-1",
          blocks: [],
          signatureOk: true,
          status: "local",
          senderFpr: "deadbeef",
          channel: "relay",
          createdAt: 9000,
        },
      },
    );
    expect(first.inserted).toBe(true);
    expect(first.message.msgId).toBe("DEMO-COND-1");

    const replay = await mockInvoke<{ message: { id: number; msgId: string }; inserted: boolean }>(
      "message_add_if_absent",
      {
        message: {
          id: 0,
          contactId: 1,
          groupId: null,
          direction: "in",
          body: "demo-conditional-dup",
          msgId: "DEMO-COND-1",
          blocks: [],
          signatureOk: true,
          status: "local",
          senderFpr: "deadbeef",
          channel: "relay",
          createdAt: 9001,
        },
      },
    );
    expect(replay.inserted).toBe(false);
    expect(replay.message.id).toBe(first.message.id);

    const blockedDel = await mockInvoke<{ deleted: boolean; reason?: string | null }>("contact_delete_guarded", {
      id: 1,
      maxMessageCreatedAt: 8999,
      clockEntry: { key: "pigeon_contact_sync_clock_v1", value: "demo-clock" },
    });
    expect(blockedDel).toEqual({ deleted: false, reason: "newer_message" });
  });

  it("R2-P1-02 (Web IndexedDB): lossless message migration preserves origContactId, promotes status/createdAt, survives reopens, and blocks older guarded delete", async () => {
    const bob = await makePeerWithBundle("BobWebR3", "bob-web-r3@example.com");
    const stores = new Map<string, Map<IDBValidKey, unknown>>();
    let currentVersion = 4;
    let seq = 200;
    const getStoreMap = (name: string) => {
      let m = stores.get(name);
      if (!m) {
        m = new Map();
        stores.set(name, m);
      }
      return m;
    };

    getStoreMap("meta").set("workspace_epoch", "ep-web-r3");
    getStoreMap("contacts").set(1, {
      id: 1,
      name: "Bob1",
      publicKey: bob.bundleJson,
      fingerprint: bob.fpr.toUpperCase(),
      verified: true,
      createdAt: 100,
    });
    getStoreMap("contacts").set(2, {
      id: 2,
      name: "Bob2",
      publicKey: bob.bundleJson,
      fingerprint: bob.fpr,
      verified: false,
      createdAt: 200,
    });
    // 4 distinct input variants + 1 strictly identical duplicate of #12 (origContactId=2)
    getStoreMap("messages").set(10, {
      id: 10,
      contactId: 1,
      groupId: null,
      direction: "out",
      body: "first",
      msgId: "SAME-WEB-R3",
      blocks: [],
      signatureOk: true,
      status: "queued",
      senderFpr: null,
      channel: "relay",
      createdAt: 4000,
    });
    getStoreMap("messages").set(11, {
      id: 11,
      contactId: 2,
      groupId: null,
      direction: "out",
      body: "other",
      msgId: "SAME-WEB-R3",
      blocks: [],
      signatureOk: true,
      status: "queued",
      senderFpr: null,
      channel: "relay",
      createdAt: 4000,
    });
    getStoreMap("messages").set(12, {
      id: 12,
      contactId: 2,
      groupId: null,
      direction: "out",
      body: "first",
      msgId: "SAME-WEB-R3",
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: null,
      channel: "relay",
      createdAt: 4000,
    });
    getStoreMap("messages").set(13, {
      id: 13,
      contactId: 2,
      groupId: null,
      direction: "out",
      body: "first",
      msgId: "SAME-WEB-R3",
      blocks: [],
      signatureOk: true,
      status: "queued",
      senderFpr: null,
      channel: "relay",
      createdAt: 6000,
    });
    getStoreMap("messages").set(14, {
      id: 14,
      contactId: 2,
      groupId: null,
      direction: "out",
      body: "first",
      msgId: "SAME-WEB-R3",
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: null,
      channel: "relay",
      createdAt: 4000,
    });
    // Reverse ID order single-body metadata progression: #20 sent@6000 vs #21 queued@4000
    getStoreMap("messages").set(20, {
      id: 20,
      contactId: 1,
      groupId: null,
      direction: "out",
      body: "prog-body",
      msgId: "PROG-REV-R3",
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: null,
      channel: "relay",
      createdAt: 6000,
    });
    getStoreMap("messages").set(21, {
      id: 21,
      contactId: 1,
      groupId: null,
      direction: "out",
      body: "prog-body",
      msgId: "PROG-REV-R3",
      blocks: [],
      signatureOk: true,
      status: "queued",
      senderFpr: null,
      channel: "relay",
      createdAt: 4000,
    });
    getStoreMap("groups");
    getStoreMap("partials");
    getStoreMap("attachments");
    getStoreMap("attachment_chunks");
    getStoreMap("file_transfers");

    const makeReq = <T,>(exec: () => T): IDBRequest<T> => {
      const req = {
        result: undefined as unknown as T,
        error: null as DOMException | null,
        onsuccess: null as ((ev: Event) => void) | null,
        onerror: null as ((ev: Event) => void) | null,
      };
      queueMicrotask(() => {
        try {
          req.result = exec();
          req.onsuccess?.(new Event("success"));
        } catch (e) {
          req.error = (e instanceof Error ? e : new Error(String(e))) as unknown as DOMException;
          req.onerror?.(new Event("error"));
        }
      });
      return req as unknown as IDBRequest<T>;
    };

    const fakeIdb = {
      open: (_name: string, version?: number) => {
        const req = {
          result: null as unknown,
          error: null as DOMException | null,
          transaction: null as unknown,
          onupgradeneeded: null as ((ev: Event) => void) | null,
          onsuccess: null as ((ev: Event) => void) | null,
          onerror: null as ((ev: Event) => void) | null,
          onblocked: null as ((ev: Event) => void) | null,
        };
        queueMicrotask(() => {
          const handle = {
            onversionchange: null as ((ev: Event) => void) | null,
            objectStoreNames: { contains: (n: string) => stores.has(n) },
            createObjectStore: (n: string) => {
              getStoreMap(n);
              return { createIndex: () => ({}) };
            },
            close: () => {},
            transaction: () => {
              let aborted = false;
              const tx = {
                error: null as DOMException | null,
                oncomplete: null as ((ev: Event) => void) | null,
                onerror: null as ((ev: Event) => void) | null,
                onabort: null as ((ev: Event) => void) | null,
                abort: () => {
                  aborted = true;
                  tx.onabort?.(new Event("abort"));
                },
                objectStore: (n: string) => ({
                  get: (k: IDBValidKey) => makeReq(() => getStoreMap(n).get(k)),
                  getAll: () => makeReq(() => [...getStoreMap(n).values()]),
                  getAllKeys: () => makeReq(() => [...getStoreMap(n).keys()]),
                  put: (v: Record<string, unknown>, k?: IDBValidKey) =>
                    makeReq(() => {
                      if (aborted) throw new Error("tx_aborted");
                      const key =
                        k ??
                        (v.id as IDBValidKey) ??
                        (v.msgId as IDBValidKey) ??
                        (v.storageId as IDBValidKey) ??
                        (v.fileId as IDBValidKey);
                      getStoreMap(n).set(key, structuredClone(v));
                      return key;
                    }),
                  add: (v: Record<string, unknown>) =>
                    makeReq(() => {
                      if (aborted) throw new Error("tx_aborted");
                      const id = ++seq;
                      getStoreMap(n).set(id, { ...structuredClone(v), id });
                      return id;
                    }),
                  delete: (k: IDBValidKey) =>
                    makeReq(() => {
                      if (aborted) throw new Error("tx_aborted");
                      getStoreMap(n).delete(k);
                      return undefined;
                    }),
                  clear: () =>
                    makeReq(() => {
                      getStoreMap(n).clear();
                      return undefined;
                    }),
                }),
              };
              setTimeout(() => {
                if (!aborted) tx.oncomplete?.(new Event("complete"));
              }, 2);
              return tx;
            },
          };
          req.result = handle;
          if ((version ?? 1) > currentVersion) {
            currentVersion = version ?? 1;
            req.transaction = handle.transaction();
            req.onupgradeneeded?.(new Event("upgradeneeded"));
          }
          req.onsuccess?.(new Event("success"));
        });
        return req;
      },
    };

    const origIdb = globalThis.indexedDB;
    Object.defineProperty(globalThis, "indexedDB", { value: fakeIdb, configurable: true, writable: true });
    await resetWebDbConnection();
    try {
      for (let reopen = 0; reopen < 3; reopen++) {
        if (reopen > 0) await resetWebDbConnection();
        const msgs = await webDbInvoke<
          Array<{ id: number; msgId: string; status: string; createdAt: number; body: string }>
        >("messages_list", { contactId: 1 });
        const sameActive = msgs.filter((m) => m.msgId === "SAME-WEB-R3");
        expect(sameActive).toHaveLength(1);
        expect(sameActive[0]).toMatchObject({ id: 12, status: "sent", createdAt: 4000, body: "first" });

        const progActive = msgs.filter((m) => m.msgId === "PROG-REV-R3");
        expect(progActive).toHaveLength(1);
        expect(progActive[0]).toMatchObject({ id: 20, status: "sent", createdAt: 6000, body: "prog-body" });

        const conflicts = (getStoreMap("meta").get("messages_migration_conflicts_v1") ?? []) as Array<{
          origId: number;
          origContactId: number | null;
          contactId: number | null;
          msgId: string;
          body: string;
          status: string;
          createdAt: number;
        }>;
        const sameConflicts = conflicts
          .filter((c) => c.msgId === "SAME-WEB-R3")
          .sort((a, b) => a.origId - b.origId);
        expect(sameConflicts.map((c) => [c.origId, c.origContactId, c.contactId, c.body, c.status, c.createdAt])).toEqual([
          [10, 1, 1, "first", "queued", 4000],
          [11, 2, 1, "other", "queued", 4000],
          [13, 2, 1, "first", "queued", 6000],
        ]);
        const progConflicts = conflicts.filter((c) => c.msgId === "PROG-REV-R3");
        expect(progConflicts).toHaveLength(1);
        expect(progConflicts[0]).toMatchObject({ origId: 21, origContactId: 1, status: "queued", createdAt: 4000 });
      }

      // Delete at 5000 (maxMessageCreatedAt=4999) MUST be blocked even if active row only had createdAt=4000 (conflict #13 has 6000)
      getStoreMap("messages").delete(20); // remove PROG-REV-R3 active@6000 so ONLY archived conflict #13@6000 remains > 4999!
      const delRes = await webDbInvoke<{ deleted: boolean; reason?: string | null }>("contact_delete_guarded", {
        id: 1,
        maxMessageCreatedAt: 4999,
        clockEntry: { key: "pigeon_contact_sync_clock_v1", value: "stale-del-clock" },
      });
      expect(delRes).toEqual({ deleted: false, reason: "newer_message" });
      expect(getStoreMap("contacts").has(1)).toBe(true);
    } finally {
      await resetWebDbConnection();
      Object.defineProperty(globalThis, "indexedDB", { value: origIdb, configurable: true, writable: true });
    }
  });

  it("P1-06 (Round-3): atomic contact+clock commit on local setContactVerified and incoming upsert rolls back cleanly on failure and blocks stale sibling replay after lock/unlock", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "AliceP106R3",
        email: "alice-p106-r3@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const bob = await makePeerWithBundle("BobVerifyR3", "bob-verify-r3@example.com");
    const carol = await makePeerWithBundle("CarolUpsertR3", "carol-upsert-r3@example.com");
    const bobContact = await act(async () => getStore().addContactFromKey(bob.bundleJson, "Bob", { skipSync: true }));
    // Start with verified=true
    await act(async () => {
      await getStore().setContactVerified(bobContact.id, true);
    });
    expect(getStore().contacts.find((c) => c.id === bobContact.id)?.verified).toBe(true);

    // Probe 1: Atomic commit failure on local setContactVerified(false) rejects cleanly and leaves DB + UI untouched
    let failUpdateOnce = true;
    let sawAtomicClockOnUpdate = false;
    invokeInterceptor = (cmd, args) => {
      if (cmd === "contact_update") {
        if (args?.clockEntry) sawAtomicClockOnUpdate = true;
        if (failUpdateOnce) {
          failUpdateOnce = false;
          return Promise.reject(new Error("atomic_contact_clock_write_failed"));
        }
      }
      return null;
    };
    let verifyErr: unknown = null;
    await act(async () => {
      try {
        await getStore().setContactVerified(bobContact.id, false);
      } catch (e) {
        verifyErr = e;
      }
    });
    expect(verifyErr).toBeInstanceOf(Error);
    expect((verifyErr as Error).message).toContain("atomic_contact_clock_write_failed");
    expect(sawAtomicClockOnUpdate).toBe(true);
    expect(getStore().contacts.find((c) => c.id === bobContact.id)?.verified).toBe(true);
    expect(mockDb.db.contacts.find((c) => c.id === bobContact.id)?.verified).toBe(true);

    // Also verify local renameContact fails closed with zero DB/UI mutation on atomic commit failure
    let failRenameOnce = true;
    let sawAtomicClockOnRename = false;
    invokeInterceptor = (cmd, args) => {
      if (cmd === "contact_update") {
        if (args?.clockEntry) sawAtomicClockOnRename = true;
        if (failRenameOnce) {
          failRenameOnce = false;
          return Promise.reject(new Error("atomic_rename_clock_write_failed"));
        }
      }
      return null;
    };
    let renameErr: unknown = null;
    await act(async () => {
      try {
        await getStore().renameContact(bobContact.id, "BobShouldRollback");
      } catch (e) {
        renameErr = e;
      }
    });
    expect(renameErr).toBeInstanceOf(Error);
    expect((renameErr as Error).message).toContain("atomic_rename_clock_write_failed");
    expect(sawAtomicClockOnRename).toBe(true);
    expect(getStore().contacts.find((c) => c.id === bobContact.id)?.name).toBe("Bob");
    expect(mockDb.db.contacts.find((c) => c.id === bobContact.id)?.name).toBe("Bob");

    // Retry succeeds atomically committing contact + encrypted clock
    invokeInterceptor = null;
    await act(async () => {
      await getStore().setContactVerified(bobContact.id, false);
    });
    expect(getStore().contacts.find((c) => c.id === bobContact.id)?.verified).toBe(false);

    // Lock & unlock -> delayed sibling event at 3500 MUST NOT flip verified back to true!
    act(() => getStore().lock());
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    await waitFor(() => expect(getStore().unlocked).toBe(true));
    const { ws, bundle, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

    const staleVerifyFlip = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sib_stale_verify",
        action: "upsert",
        fingerprint: bob.fpr,
        name: "Bob",
        publicKey: bob.bundleJson,
        verified: true,
        updatedAt: 3500,
      },
    });
    act(() => {
      ws.emit({
        type: "sync_message",
        from_device_id: "sib_stale_verify",
        msg_id: staleVerifyFlip.msgId,
        blocks: staleVerifyFlip.blocks,
        queue_id: 801,
      });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(801));
    expect(getStore().contacts.find((c) => c.id === bobContact.id)?.verified).toBe(false);
    expect(mockDb.db.contacts.find((c) => c.id === bobContact.id)?.verified).toBe(false);

    // Probe 2: Incoming CarolV2 upsert at 3000 fails atomically -> ZERO persisted contact & NO ACK; retry commits both atomically and blocks delayed 2500 after lock/unlock!
    let failAddOnce = true;
    let sawAtomicClockOnAdd = false;
    invokeInterceptor = (cmd, args) => {
      if (cmd === "contact_add") {
        if (args?.clockEntry) sawAtomicClockOnAdd = true;
        if (failAddOnce) {
          failAddOnce = false;
          return Promise.reject(new Error("atomic_upsert_commit_failed"));
        }
      }
      return null;
    };
    const carolUpsert3000 = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sib_upsert_r3",
        action: "upsert",
        fingerprint: carol.fpr,
        name: "CarolV2",
        publicKey: carol.bundleJson,
        verified: true,
        updatedAt: 3000,
      },
    });
    act(() => {
      ws.emit({
        type: "sync_message",
        from_device_id: "sib_upsert_r3",
        msg_id: carolUpsert3000.msgId,
        blocks: carolUpsert3000.blocks,
        queue_id: 802,
      });
    });
    await waitFor(() => expect(sawAtomicClockOnAdd).toBe(true));
    await new Promise((r) => setTimeout(r, 40));
    expect(getAckedQueueIds(ws)).not.toContain(802);
    expect(mockDb.db.contacts.some((c) => normalizeFpr(c.fingerprint) === carol.fpr)).toBe(false);
    expect(getStore().contacts.some((c) => normalizeFpr(c.fingerprint) === carol.fpr)).toBe(false);

    // Redeliver without fault -> commits CarolV2 + clock atomically and ACKs 803
    invokeInterceptor = null;
    act(() => {
      ws.emit({
        type: "sync_message",
        from_device_id: "sib_upsert_r3",
        msg_id: carolUpsert3000.msgId,
        blocks: carolUpsert3000.blocks,
        queue_id: 803,
      });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(803));
    expect(mockDb.db.contacts.find((c) => normalizeFpr(c.fingerprint) === carol.fpr)?.name).toBe("CarolV2");

    // Lock & unlock -> delayed 2500 rename MUST be ignored!
    act(() => getStore().lock());
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    await waitFor(() => expect(getStore().unlocked).toBe(true));
    const { ws: ws2, bundle: bundle2 } = await connectAndAuthRelay(getStore, { deviceCount: 2, bundleRef: bundle });
    const carolStale2500 = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sib_upsert_r3",
        action: "upsert",
        fingerprint: carol.fpr,
        name: "CarolStale2500",
        publicKey: carol.bundleJson,
        verified: false,
        updatedAt: 2500,
      },
    });
    act(() => {
      ws2.emit({
        type: "sync_message",
        from_device_id: "sib_upsert_r3",
        msg_id: carolStale2500.msgId,
        blocks: carolStale2500.blocks,
        queue_id: 804,
      });
    });
    await waitFor(() => expect(getAckedQueueIds(ws2)).toContain(804));
    expect(mockDb.db.contacts.find((c) => normalizeFpr(c.fingerprint) === carol.fpr)?.name).toBe("CarolV2");
    expect(mockDb.db.contacts.find((c) => normalizeFpr(c.fingerprint) === carol.fpr)?.verified).toBe(true);
  });

  it("R3-P2-01: late sync image chunk arriving after delete + lock/unlock is immediately ACKed and discarded while legitimate pre-manifest chunk for another contact still succeeds", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "AliceTombR3",
        email: "alice-tomb-r3@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const bob = await makePeerWithBundle("BobTombR3", "bob-tomb-r3@example.com");
    const carol = await makePeerWithBundle("CarolLiveR3", "carol-live-r3@example.com");
    const bobContact = await act(async () => getStore().addContactFromKey(bob.bundleJson, "Bob"));
    const carolContact = await act(async () => getStore().addContactFromKey(carol.bundleJson, "Carol"));
    const { ws, bundle, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

    // Deliver manifest for Bob (queue 601), then delete Bob, then lock & unlock!
    const bobBytes = new Uint8Array(2048);
    bobBytes.fill(0x5a);
    const bobSha = toHex(sha256(bobBytes));
    const bobFileKey = generateFileKey();
    const bobFileId = generateFileId();
    const bobStorageId = deriveLocalStorageId(myFpr, bobFileId, { conversationKey: `c:${bobContact.id}` });
    const bobChunk0 = encryptFileChunk({
      fileKey: bobFileKey,
      fileId: bobFileId,
      idx: 0,
      totalChunks: 1,
      fileSha256: bobSha,
      plaintext: bobBytes,
    });
    const bobManifest = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-attachment",
        originDeviceId: "sib_tomb_r3",
        targetType: "dm",
        peerFpr: bob.fpr,
        msgId: "IMG-TOMB-R3",
        createdAt: 5000,
        attachment: {
          fileId: bobFileId,
          name: "deleted.png",
          mime: "image/png",
          size: bobBytes.length,
          sha256: bobSha,
          totalChunks: 1,
        },
        hasInlineImageSync: true,
        fileKeyB64: b64(bobFileKey),
      },
    });
    act(() => {
      ws.emit({
        type: "sync_message",
        from_device_id: "sib_tomb_r3",
        msg_id: bobManifest.msgId,
        blocks: bobManifest.blocks,
        queue_id: 601,
      });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(601));
    expect(mockDb.db.fileTransfers.has(bobStorageId)).toBe(true);

    // Delete Bob -> tombstones persisted in encrypted settings
    await act(async () => {
      await getStore().deleteContact(bobContact.id);
    });
    expect(mockDb.db.fileTransfers.size).toBe(0);
    expect(mockDb.db.settings.get("pigeon_sync_img_tombstones_v1")).toBeTruthy();

    // Lock & unlock (clears all in-memory refs and reloads persisted tombstones)
    act(() => getStore().lock());
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    await waitFor(() => expect(getStore().unlocked).toBe(true));
    const { ws: ws2, bundle: bundle2 } = await connectAndAuthRelay(getStore, { deviceCount: 2, bundleRef: bundle });

    // Deliver late chunk 602 for Bob's deleted sync image -> MUST be ACKed immediately with 0 transfers & 0 attachments!
    const bobLateChunk = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sib_tomb_r3",
        fileId: bobFileId,
        storageKey: bobStorageId,
        idx: 0,
        totalChunks: 1,
        fileSha256: bobSha,
        nonceB64: bobChunk0.nonceB64,
        ctB64: bobChunk0.ctB64,
      },
    });
    act(() => {
      ws2.emit({
        type: "sync_message",
        from_device_id: "sib_tomb_r3",
        msg_id: bobLateChunk.msgId,
        blocks: bobLateChunk.blocks,
        queue_id: 602,
      });
    });
    await waitFor(() => expect(getAckedQueueIds(ws2)).toContain(602));
    expect(mockDb.db.fileTransfers.size).toBe(0);
    expect(mockDb.db.attVerified.size).toBe(0);

    // Legitimate pre-manifest chunk for non-deleted Carol (queue 603) still buffers and completes once manifest (queue 604) arrives!
    const carolBytes = new Uint8Array(1024);
    carolBytes.fill(0x3c);
    const carolSha = toHex(sha256(carolBytes));
    const carolFileKey = generateFileKey();
    const carolFileId = generateFileId();
    const carolStorageId = deriveLocalStorageId(myFpr, carolFileId, { conversationKey: `c:${carolContact.id}` });
    const carolChunk0 = encryptFileChunk({
      fileKey: carolFileKey,
      fileId: carolFileId,
      idx: 0,
      totalChunks: 1,
      fileSha256: carolSha,
      plaintext: carolBytes,
    });
    const carolChunkFrame = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sib_tomb_r3",
        fileId: carolFileId,
        storageKey: carolStorageId,
        idx: 0,
        totalChunks: 1,
        fileSha256: carolSha,
        nonceB64: carolChunk0.nonceB64,
        ctB64: carolChunk0.ctB64,
      },
    });
    act(() => {
      ws2.emit({
        type: "sync_message",
        from_device_id: "sib_tomb_r3",
        msg_id: carolChunkFrame.msgId,
        blocks: carolChunkFrame.blocks,
        queue_id: 603,
      });
    });
    await new Promise((r) => setTimeout(r, 40));
    expect(getAckedQueueIds(ws2)).not.toContain(603);

    const carolManifestFrame = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-attachment",
        originDeviceId: "sib_tomb_r3",
        targetType: "dm",
        peerFpr: carol.fpr,
        msgId: "IMG-CAROL-LIVE-R3",
        createdAt: 5500,
        attachment: {
          fileId: carolFileId,
          name: "carol.png",
          mime: "image/png",
          size: carolBytes.length,
          sha256: carolSha,
          totalChunks: 1,
        },
        hasInlineImageSync: true,
        fileKeyB64: b64(carolFileKey),
      },
    });
    act(() => {
      ws2.emit({
        type: "sync_message",
        from_device_id: "sib_tomb_r3",
        msg_id: carolManifestFrame.msgId,
        blocks: carolManifestFrame.blocks,
        queue_id: 604,
      });
    });
    await waitFor(() => expect(getAckedQueueIds(ws2)).toEqual(expect.arrayContaining([603, 604])));
    await waitFor(() => expect(getStore().fileTransfers[carolStorageId]?.status).toBe("ready"));
    expect(mockDb.db.attVerified.has(carolStorageId)).toBe(true);
  });

  it("P1-06 (Round-4): stale history batch honors local/sibling verification and deletion tombstones, commits atomic clockEntry for new contacts, and rolls back on write failure", async () => {
    // --- Interleaving 1: Live sibling edits between accept (210) and held batch (211) ---
    {
      const { getStore, unmount } = await renderStore();
      try {
        await act(async () => {
          await getStore().createIdentity({
            name: "AliceHistR4A",
            email: "alice-hist-r4a@example.com",
            passphrase: "strong-password-1",
            curve: "curve25519",
          });
        });
        const bob = await makePeerWithBundle("BobHistR4", "bob-hist-r4@example.com");
        const carol = await makePeerWithBundle("CarolHistR4", "carol-hist-r4@example.com");
        const dan = await makePeerWithBundle("DanHistR4", "dan-hist-r4@example.com");

        const bobContact = await act(async () => getStore().addContactFromKey(bob.bundleJson, "Bob"));
        await act(async () => getStore().setContactVerified(bobContact.id, true));
        await act(async () => getStore().addContactFromKey(carol.bundleJson, "Carol"));
        const { ws, bundle, myDevId, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 3 });

        // Request history from sib_hist_src
        ws.drain();
        await act(async () => {
          await getStore().requestHistorySync("sib_hist_src", "OldDevice");
        });
        const reqSent = ws.sent.find((f) => f.type === "sync_send")!;
        const reqHp = await openSentHistoryFrame(reqSent, myFpr, bundle);
        expect(reqHp.kind).toBe("pigeon-history-req");
        const sid = reqHp.sessionId;

        // Pre-seal 1-batch snapshot containing Bob(verified=true), Carol, and new contact Dan (legacy batch without updatedAt)
        const heldBatch = await sealHistoryBlocks({
          myFpr,
          myBundle: bundle,
          payload: {
            v: 1,
            kind: "pigeon-history-batch",
            sessionId: sid,
            fromDeviceId: "sib_hist_src",
            toDeviceId: myDevId,
            batchIdx: 0,
            totalBatches: 1,
            contacts: [
              { fingerprint: bob.fpr, name: "Bob", publicKey: bob.bundleJson, verified: true, createdAt: 1000 },
              { fingerprint: carol.fpr, name: "Carol", publicKey: carol.bundleJson, verified: false, createdAt: 1000 },
              { fingerprint: dan.fpr, name: "Dan", publicKey: dan.bundleJson, verified: false, createdAt: 1000 },
            ],
            groups: [],
            messages: [],
          },
        });
        const acceptFrame = await sealHistoryBlocks({
          myFpr,
          myBundle: bundle,
          payload: {
            v: 1,
            kind: "pigeon-history-accept",
            sessionId: sid,
            fromDeviceId: "sib_hist_src",
            toDeviceId: myDevId,
            totalBatches: 1,
            totalContacts: 3,
            totalGroups: 0,
            totalMessages: 0,
          },
        });
        act(() => {
          ws.emit({
            type: "sync_message",
            from_device_id: "sib_hist_src",
            msg_id: acceptFrame.msgId,
            blocks: acceptFrame.blocks,
            queue_id: 210,
          });
        });
        await waitFor(() => expect(getAckedQueueIds(ws)).toContain(210));

        // Before releasing held batch: deliver live sibling edit (Bob -> New Bob, verified=false) on 213 & Carol delete on 214
        const liveTs = Date.now() + 50_000;
        const bobLiveEdit = await sealSyncBlocks({
          myFpr,
          myBundle: bundle,
          payload: {
            v: 1,
            kind: "pigeon-sync-contact",
            originDeviceId: "sib_live_editor",
            action: "upsert",
            fingerprint: bob.fpr,
            name: "New Bob",
            publicKey: bob.bundleJson,
            verified: false,
            updatedAt: liveTs,
          },
        });
        const carolLiveDel = await sealSyncBlocks({
          myFpr,
          myBundle: bundle,
          payload: {
            v: 1,
            kind: "pigeon-sync-contact",
            originDeviceId: "sib_live_editor",
            action: "delete",
            fingerprint: carol.fpr,
            updatedAt: liveTs + 1,
          },
        });
        act(() => {
          ws.emit({
            type: "sync_message",
            from_device_id: "sib_live_editor",
            msg_id: bobLiveEdit.msgId,
            blocks: bobLiveEdit.blocks,
            queue_id: 213,
          });
          ws.emit({
            type: "sync_message",
            from_device_id: "sib_live_editor",
            msg_id: carolLiveDel.msgId,
            blocks: carolLiveDel.blocks,
            queue_id: 214,
          });
        });
        await waitFor(() => expect(getAckedQueueIds(ws)).toEqual(expect.arrayContaining([213, 214])));
        expect(mockDb.db.contacts.map((c) => [c.name, c.verified])).toEqual([["New Bob", false]]);

        // Release held batch on 211 and verify EVERY history contact write passes clockEntry!
        const writeLog: Array<[string, string, boolean]> = [];
        invokeInterceptor = (cmd, args) => {
          if (cmd === "contact_add" || cmd === "contact_update") {
            const c = args?.contact as { name?: string } | undefined;
            writeLog.push([cmd, String(c?.name ?? ""), Boolean(args?.clockEntry)]);
          }
          return null;
        };
        act(() => {
          ws.emit({
            type: "sync_message",
            from_device_id: "sib_hist_src",
            msg_id: heldBatch.msgId,
            blocks: heldBatch.blocks,
            queue_id: 211,
          });
        });
        await waitFor(() => expect(getAckedQueueIds(ws)).toContain(211));
        invokeInterceptor = null;

        // Only Dan should be written (with atomic clockEntry=true); Bob stays New Bob/false; Carol stays deleted!
        expect(writeLog).toEqual([["contact_add", "Dan", true]]);
        expect(mockDb.db.contacts.map((c) => [c.name, c.verified])).toEqual([
          ["New Bob", false],
          ["Dan", false],
        ]);
        const decClockRaw = await pqSession.decryptLocalStringWithSession(
          null,
          mockDb.db.settings.get("pigeon_contact_sync_clock_v1")!,
          "contact-sync-clock",
          { allowLegacyPlaintext: false },
        );
        const decClock = JSON.parse(decClockRaw) as Record<string, { lastUpdatedAt: number; deletedAt?: number }>;
        expect(decClock[carol.fpr]?.deletedAt).toBe(liveTs + 1);
        expect(decClock[bob.fpr]?.lastUpdatedAt).toBe(liveTs);
        expect(typeof decClock[dan.fpr]?.lastUpdatedAt).toBe("number");

        // Send done on 212, lock, unlock, reconnect, and replay exact newer Bob & Carol envelopes as 215/216
        const doneFrame = await sealHistoryBlocks({
          myFpr,
          myBundle: bundle,
          payload: {
            v: 1,
            kind: "pigeon-history-done",
            sessionId: sid,
            fromDeviceId: "sib_hist_src",
            toDeviceId: myDevId,
            totalBatches: 1,
            totalContacts: 3,
            totalGroups: 0,
            totalMessages: 0,
          },
        });
        act(() => {
          ws.emit({
            type: "sync_message",
            from_device_id: "sib_hist_src",
            msg_id: doneFrame.msgId,
            blocks: doneFrame.blocks,
            queue_id: 212,
          });
        });
        await waitFor(() => expect(getAckedQueueIds(ws)).toContain(212));

        act(() => getStore().lock());
        await waitFor(() => expect(getStore().unlocked).toBe(false));
        await act(async () => {
          await getStore().unlock("strong-password-1");
        });
        await waitFor(() => expect(getStore().unlocked).toBe(true));
        const { ws: ws2 } = await connectAndAuthRelay(getStore, { deviceCount: 3, bundleRef: bundle });
        act(() => {
          ws2.emit({
            type: "sync_message",
            from_device_id: "sib_live_editor",
            msg_id: bobLiveEdit.msgId,
            blocks: bobLiveEdit.blocks,
            queue_id: 215,
          });
          ws2.emit({
            type: "sync_message",
            from_device_id: "sib_live_editor",
            msg_id: carolLiveDel.msgId,
            blocks: carolLiveDel.blocks,
            queue_id: 216,
          });
        });
        await waitFor(() => expect(getAckedQueueIds(ws2)).toEqual(expect.arrayContaining([215, 216])));
        expect(getStore().contacts.map((c) => [c.name, c.verified])).toEqual([
          ["New Bob", false],
          ["Dan", false],
        ]);
        expect(mockDb.db.contacts.map((c) => [c.name, c.verified])).toEqual([
          ["New Bob", false],
          ["Dan", false],
        ]);
      } finally {
        unmount();
      }
    }

    // --- Interleaving 2: Local setContactVerified(false) + deleteContact between accept & batch + failed history write ---
    mockDb.reset();
    invokeInterceptor = null;
    {
      const { getStore, unmount } = await renderStore();
      try {
        await act(async () => {
          await getStore().createIdentity({
            name: "AliceHistR4B",
            email: "alice-hist-r4b@example.com",
            passphrase: "strong-password-1",
            curve: "curve25519",
          });
        });
        const bob = await makePeerWithBundle("BobLocalR4", "bob-local-r4@example.com");
        const carol = await makePeerWithBundle("CarolLocalR4", "carol-local-r4@example.com");
        const dan = await makePeerWithBundle("DanLocalR4", "dan-local-r4@example.com");

        const bobC = await act(async () => getStore().addContactFromKey(bob.bundleJson, "Bob"));
        await act(async () => getStore().setContactVerified(bobC.id, true));
        const carolC = await act(async () => getStore().addContactFromKey(carol.bundleJson, "Carol"));
        const { ws, bundle, myDevId, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

        ws.drain();
        await act(async () => {
          await getStore().requestHistorySync("sib_hist_local", "OldDevLocal");
        });
        const reqSent = ws.sent.find((f) => f.type === "sync_send")!;
        const sid = (await openSentHistoryFrame(reqSent, myFpr, bundle)).sessionId;

        const acceptFrame = await sealHistoryBlocks({
          myFpr,
          myBundle: bundle,
          payload: {
            v: 1,
            kind: "pigeon-history-accept",
            sessionId: sid,
            fromDeviceId: "sib_hist_local",
            toDeviceId: myDevId,
            totalBatches: 1,
            totalContacts: 3,
            totalGroups: 0,
            totalMessages: 0,
          },
        });
        act(() => {
          ws.emit({
            type: "sync_message",
            from_device_id: "sib_hist_local",
            msg_id: acceptFrame.msgId,
            blocks: acceptFrame.blocks,
            queue_id: 220,
          });
        });
        await waitFor(() => expect(getAckedQueueIds(ws)).toContain(220));

        // Local edits between accept and batch
        await act(async () => {
          await getStore().setContactVerified(bobC.id, false);
          await getStore().deleteContact(carolC.id);
        });
        expect(mockDb.db.contacts.map((c) => [c.name, c.verified])).toEqual([["Bob", false]]);

        // First try releasing batch with injected atomic contact_add failure -> ZERO Dan row, ZERO ACK 221!
        let sawDanClockOnFail = false;
        invokeInterceptor = (cmd, args) => {
          if (cmd === "contact_add") {
            if (args?.clockEntry) sawDanClockOnFail = true;
            return Promise.reject(new Error("hist_contact_atomic_fail"));
          }
          return null;
        };
        const heldBatch = await sealHistoryBlocks({
          myFpr,
          myBundle: bundle,
          payload: {
            v: 1,
            kind: "pigeon-history-batch",
            sessionId: sid,
            fromDeviceId: "sib_hist_local",
            toDeviceId: myDevId,
            batchIdx: 0,
            totalBatches: 1,
            contacts: [
              { fingerprint: bob.fpr, name: "Bob", publicKey: bob.bundleJson, verified: true, createdAt: 1000 },
              { fingerprint: carol.fpr, name: "Carol", publicKey: carol.bundleJson, verified: false, createdAt: 1000 },
              { fingerprint: dan.fpr, name: "Dan", publicKey: dan.bundleJson, verified: false, createdAt: 1000 },
            ],
            groups: [],
            messages: [],
          },
        });
        act(() => {
          ws.emit({
            type: "sync_message",
            from_device_id: "sib_hist_local",
            msg_id: heldBatch.msgId,
            blocks: heldBatch.blocks,
            queue_id: 221,
          });
        });
        await waitFor(() => expect(sawDanClockOnFail).toBe(true));
        await waitFor(() => expect(getStore().outgoingHistorySync?.phase).toBe("error"));
        expect(getAckedQueueIds(ws)).not.toContain(221);
        expect(mockDb.db.contacts.map((c) => [c.name, c.verified])).toEqual([["Bob", false]]);

        // Re-request and succeed cleanly without fault -> lock & unlock -> Bob stays false, Carol absent, Dan present!
        invokeInterceptor = null;
        act(() => getStore().dismissHistorySyncModal("requester"));
        ws.drain();
        await act(async () => {
          await getStore().requestHistorySync("sib_hist_local", "OldDevLocal");
        });
        const reqSent2 = ws.sent.find((f) => f.type === "sync_send")!;
        const sid2 = (await openSentHistoryFrame(reqSent2, myFpr, bundle)).sessionId;
        const accept2 = await sealHistoryBlocks({
          myFpr,
          myBundle: bundle,
          payload: {
            v: 1,
            kind: "pigeon-history-accept",
            sessionId: sid2,
            fromDeviceId: "sib_hist_local",
            toDeviceId: myDevId,
            totalBatches: 1,
            totalContacts: 3,
            totalGroups: 0,
            totalMessages: 0,
          },
        });
        const batch2 = await sealHistoryBlocks({
          myFpr,
          myBundle: bundle,
          payload: {
            v: 1,
            kind: "pigeon-history-batch",
            sessionId: sid2,
            fromDeviceId: "sib_hist_local",
            toDeviceId: myDevId,
            batchIdx: 0,
            totalBatches: 1,
            contacts: [
              { fingerprint: bob.fpr, name: "Bob", publicKey: bob.bundleJson, verified: true, createdAt: 1000 },
              { fingerprint: carol.fpr, name: "Carol", publicKey: carol.bundleJson, verified: false, createdAt: 1000 },
              { fingerprint: dan.fpr, name: "Dan", publicKey: dan.bundleJson, verified: false, createdAt: 1000 },
            ],
            groups: [],
            messages: [],
          },
        });
        act(() => {
          ws.emit({ type: "sync_message", from_device_id: "sib_hist_local", msg_id: accept2.msgId, blocks: accept2.blocks, queue_id: 222 });
          ws.emit({ type: "sync_message", from_device_id: "sib_hist_local", msg_id: batch2.msgId, blocks: batch2.blocks, queue_id: 223 });
        });
        await waitFor(() => expect(getAckedQueueIds(ws)).toEqual(expect.arrayContaining([222, 223])));

        act(() => getStore().lock());
        await waitFor(() => expect(getStore().unlocked).toBe(false));
        await act(async () => {
          await getStore().unlock("strong-password-1");
        });
        await waitFor(() => expect(getStore().unlocked).toBe(true));
        expect(getStore().contacts.map((c) => [c.name, c.verified])).toEqual([
          ["Bob", false],
          ["Dan", false],
        ]);
      } finally {
        unmount();
      }
    }
  });

  it("R3-P2-01 (Round-4): atomic tombstone commit with contact delete fails closed on marker write error for local, mirrored, and already-absent deletes", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "AliceTombR4",
        email: "alice-tomb-r4@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const bob = await makePeerWithBundle("BobTombR4", "bob-tomb-r4@example.com");
    const carol = await makePeerWithBundle("CarolTombR4", "carol-tomb-r4@example.com");
    const eve = await makePeerWithBundle("EveAbsentR4", "eve-absent-r4@example.com");
    const bobContact = await act(async () => getStore().addContactFromKey(bob.bundleJson, "Bob", { skipSync: true }));
    const carolContact = await act(async () => getStore().addContactFromKey(carol.bundleJson, "Carol", { skipSync: true }));
    const { ws, bundle, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

    // Deliver Bob manifest (ACK 601)
    const bobBytes = new Uint8Array(1536);
    bobBytes.fill(0x71);
    const bobSha = toHex(sha256(bobBytes));
    const bobFileKey = generateFileKey();
    const bobFileId = generateFileId();
    const bobStorageId = deriveLocalStorageId(myFpr, bobFileId, { conversationKey: `c:${bobContact.id}` });
    const bobChunk0 = encryptFileChunk({
      fileKey: bobFileKey,
      fileId: bobFileId,
      idx: 0,
      totalChunks: 1,
      fileSha256: bobSha,
      plaintext: bobBytes,
    });
    const bobManifest = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-attachment",
        originDeviceId: "sib_tomb_r4",
        targetType: "dm",
        peerFpr: bob.fpr,
        msgId: "IMG-TOMB-R4",
        createdAt: 5000,
        attachment: {
          fileId: bobFileId,
          name: "bob.png",
          mime: "image/png",
          size: bobBytes.length,
          sha256: bobSha,
          totalChunks: 1,
        },
        hasInlineImageSync: true,
        fileKeyB64: b64(bobFileKey),
      },
    });
    act(() => {
      ws.emit({
        type: "sync_message",
        from_device_id: "sib_tomb_r4",
        msg_id: bobManifest.msgId,
        blocks: bobManifest.blocks,
        queue_id: 601,
      });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(601));
    expect(mockDb.db.fileTransfers.has(bobStorageId)).toBe(true);

    // 1) Local deleteContact fault when committing atomic tombstoneEntry -> rejects cleanly, Bob & checkpoint survive!
    let sawLocalTombstoneEntry = false;
    invokeInterceptor = (cmd, args) => {
      if (cmd === "contact_delete_guarded") {
        const te = args?.tombstoneEntry as { key?: string } | undefined;
        if (te?.key === "pigeon_sync_img_tombstones_v1") {
          sawLocalTombstoneEntry = true;
          return Promise.reject(new Error("img_tombstone_atomic_fail_local"));
        }
      }
      return null;
    };
    let localDelErr: unknown = null;
    await act(async () => {
      try {
        await getStore().deleteContact(bobContact.id);
      } catch (e) {
        localDelErr = e;
      }
    });
    expect(localDelErr).toBeInstanceOf(Error);
    expect(sawLocalTombstoneEntry).toBe(true);
    expect(mockDb.db.contacts.some((c) => c.id === bobContact.id)).toBe(true);
    expect(mockDb.db.fileTransfers.has(bobStorageId)).toBe(true);
    expect(mockDb.db.settings.get("pigeon_sync_img_tombstones_v1")).toBeUndefined();

    // 2) Mirrored delete (queue 610) fault on atomic tombstoneEntry -> NO ACK 610, Bob & checkpoint survive!
    let sawMirrorTombstoneFail = false;
    invokeInterceptor = (cmd, args) => {
      if (cmd === "contact_delete_guarded") {
        const te = args?.tombstoneEntry as { key?: string } | undefined;
        if (te?.key === "pigeon_sync_img_tombstones_v1" && !sawMirrorTombstoneFail) {
          sawMirrorTombstoneFail = true;
          return Promise.reject(new Error("img_tombstone_atomic_fail_mirror"));
        }
      }
      return null;
    };
    const bobMirrorDel = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sib_tomb_r4",
        action: "delete",
        fingerprint: bob.fpr,
        updatedAt: Date.now() + 20_000,
      },
    });
    act(() => {
      ws.emit({
        type: "sync_message",
        from_device_id: "sib_tomb_r4",
        msg_id: bobMirrorDel.msgId,
        blocks: bobMirrorDel.blocks,
        queue_id: 610,
      });
    });
    await waitFor(() => expect(sawMirrorTombstoneFail).toBe(true));
    await new Promise((r) => setTimeout(r, 40));
    expect(getAckedQueueIds(ws)).not.toContain(610);
    expect(mockDb.db.contacts.some((c) => c.id === bobContact.id)).toBe(true);
    expect(mockDb.db.fileTransfers.has(bobStorageId)).toBe(true);

    // Retry mirrored delete (same queue 610) without fault -> commits Bob delete + clock + tombstone atomically & ACKs 610!
    invokeInterceptor = null;
    act(() => {
      ws.emit({
        type: "sync_message",
        from_device_id: "sib_tomb_r4",
        msg_id: bobMirrorDel.msgId,
        blocks: bobMirrorDel.blocks,
        queue_id: 610,
      });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(610));
    expect(mockDb.db.contacts.some((c) => c.id === bobContact.id)).toBe(false);
    expect(mockDb.db.fileTransfers.has(bobStorageId)).toBe(false);
    expect(mockDb.db.settings.get("pigeon_sync_img_tombstones_v1")).toBeTruthy();

    // 3) Already-absent contact Eve with lingering sync-receiving checkpoint: 1-shot tombstone batch failure withholds ACK 620, retry clears & ACKs!
    const eveFileId = generateFileId();
    const eveStorageId = deriveLocalStorageId(myFpr, eveFileId, { conversationKey: "c:999" });
    const eveMetaEnc = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({
        kind: "sync-image",
        originDeviceId: "sib_tomb_r4",
        fileId: eveFileId,
        localStorageId: eveStorageId,
        fileKeyB64: b64(generateFileKey()),
        meta: { fileId: eveFileId, name: "eve.png", mime: "image/png", size: 64, sha256: "a".repeat(64), totalChunks: 1 },
        receivedChunks: [],
        peerFpr: eve.fpr,
      }),
      "file-transfer",
    );
    mockDb.db.fileTransfers.set(eveStorageId, {
      storageId: eveStorageId,
      fileId: eveFileId,
      senderFpr: myFpr,
      direction: "out",
      contactId: 999,
      groupId: null,
      status: "sync-receiving",
      verified: false,
      payload: eveMetaEnc,
      updatedAt: Date.now(),
    });
    let failAbsentOnce = true;
    let sawAbsentTombstoneBatch = false;
    invokeInterceptor = (cmd, args) => {
      if (cmd === "settings_batch_set_guarded" || cmd === "settings_set") {
        const entries = (args?.entries as Array<{ key?: string }> | undefined) ?? [{ key: String(args?.key ?? "") }];
        if (entries.some((e) => e.key === "pigeon_sync_img_tombstones_v1")) {
          sawAbsentTombstoneBatch = true;
          if (failAbsentOnce) {
            failAbsentOnce = false;
            return Promise.reject(new Error("absent_tombstone_write_fail"));
          }
        }
      }
      return null;
    };
    const eveDel = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sib_tomb_r4",
        action: "delete",
        fingerprint: eve.fpr,
        updatedAt: Date.now() + 25_000,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_tomb_r4", msg_id: eveDel.msgId, blocks: eveDel.blocks, queue_id: 620 });
    });
    await waitFor(() => expect(sawAbsentTombstoneBatch).toBe(true));
    await new Promise((r) => setTimeout(r, 40));
    expect(getAckedQueueIds(ws)).not.toContain(620);
    expect(mockDb.db.fileTransfers.has(eveStorageId)).toBe(true);

    // Retry 620 -> persists Eve tombstone, deletes checkpoint, ACKs 620
    invokeInterceptor = null;
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_tomb_r4", msg_id: eveDel.msgId, blocks: eveDel.blocks, queue_id: 620 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(620));
    expect(mockDb.db.fileTransfers.has(eveStorageId)).toBe(false);

    // 4) Reload (lock/unlock/reconnect) -> repeat 602 / 603 / 604 control!
    act(() => getStore().lock());
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    await waitFor(() => expect(getStore().unlocked).toBe(true));
    const { ws: ws2, bundle: bundle2 } = await connectAndAuthRelay(getStore, { deviceCount: 2, bundleRef: bundle });

    const bobLateChunk = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sib_tomb_r4",
        fileId: bobFileId,
        storageKey: bobStorageId,
        idx: 0,
        totalChunks: 1,
        fileSha256: bobSha,
        nonceB64: bobChunk0.nonceB64,
        ctB64: bobChunk0.ctB64,
      },
    });
    const carolBytes = new Uint8Array(1024);
    carolBytes.fill(0x2a);
    const carolSha = toHex(sha256(carolBytes));
    const carolFileKey = generateFileKey();
    const carolFileId = generateFileId();
    const carolStorageId = deriveLocalStorageId(myFpr, carolFileId, { conversationKey: `c:${carolContact.id}` });
    const carolChunk0 = encryptFileChunk({
      fileKey: carolFileKey,
      fileId: carolFileId,
      idx: 0,
      totalChunks: 1,
      fileSha256: carolSha,
      plaintext: carolBytes,
    });
    const carolChunkFrame = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sib_tomb_r4",
        fileId: carolFileId,
        storageKey: carolStorageId,
        idx: 0,
        totalChunks: 1,
        fileSha256: carolSha,
        nonceB64: carolChunk0.nonceB64,
        ctB64: carolChunk0.ctB64,
      },
    });
    const carolManifestFrame = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-attachment",
        originDeviceId: "sib_tomb_r4",
        targetType: "dm",
        peerFpr: carol.fpr,
        msgId: "IMG-CAROL-R4",
        createdAt: 5500,
        attachment: {
          fileId: carolFileId,
          name: "carol.png",
          mime: "image/png",
          size: carolBytes.length,
          sha256: carolSha,
          totalChunks: 1,
        },
        hasInlineImageSync: true,
        fileKeyB64: b64(carolFileKey),
      },
    });
    act(() => {
      ws2.emit({ type: "sync_message", from_device_id: "sib_tomb_r4", msg_id: bobLateChunk.msgId, blocks: bobLateChunk.blocks, queue_id: 602 });
      ws2.emit({ type: "sync_message", from_device_id: "sib_tomb_r4", msg_id: carolChunkFrame.msgId, blocks: carolChunkFrame.blocks, queue_id: 603 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws2)).toContain(602));
    expect(getAckedQueueIds(ws2)).not.toContain(603);
    expect(mockDb.db.attVerified.has(bobStorageId)).toBe(false);

    act(() => {
      ws2.emit({ type: "sync_message", from_device_id: "sib_tomb_r4", msg_id: carolManifestFrame.msgId, blocks: carolManifestFrame.blocks, queue_id: 604 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws2)).toEqual(expect.arrayContaining([602, 603, 604])));
    await waitFor(() => expect(getStore().fileTransfers[carolStorageId]?.status).toBe("ready"));
    expect(mockDb.db.attVerified.has(carolStorageId)).toBe(true);
    expect(mockDb.db.attVerified.has(bobStorageId)).toBe(false);
    expect(mockDb.db.fileTransfers.has(bobStorageId)).toBe(false);
  });

  it("R5-P1-01: buildHistorySnapshot captures consistent (contacts, clockSnapshot) across paused contacts_list so stale rows never receive newer/deleted timestamps", async () => {
    const bob = await makePeerWithBundle("BobSnapR5", "bob-snap-r5@example.com");
    const carol = await makePeerWithBundle("CarolSnapR5", "carol-snap-r5@example.com");
    const dan = await makePeerWithBundle("DanSnapR5", "dan-snap-r5@example.com");

    let exportedContacts: Array<{
      fingerprint: string;
      name: string;
      publicKey: string;
      verified: boolean;
      createdAt: number;
      updatedAt?: number;
    }> = [];
    let bobLiveTs = 0;
    let carolDelTs = 0;

    // --- Responder (Device A): pause first contacts_list in buildHistorySnapshot while concurrent edits + delete commit ---
    {
      const { getStore, unmount } = await renderStore();
      try {
        await act(async () => {
          await getStore().createIdentity({
            name: "AliceSnapR5",
            email: "alice-snap-r5@example.com",
            passphrase: "strong-password-1",
            curve: "curve25519",
          });
        });
        const bobC = await act(async () => getStore().addContactFromKey(bob.bundleJson, "Bob"));
        await act(async () => getStore().setContactVerified(bobC.id, true));
        const carolC = await act(async () => getStore().addContactFromKey(carol.bundleJson, "Carol"));
        // Dan added with skipSync:true (no clock entry) -> must export updatedAt === undefined
        await act(async () => getStore().addContactFromKey(dan.bundleJson, "Dan", { skipSync: true }));
        const { ws, bundle, myDevId, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

        // Capture a stale contacts snapshot BEFORE concurrent mutations and pause the FIRST contacts_list inside buildHistorySnapshot
        const staleSnapshot = structuredClone(mockDb.db.contacts);
        let pauseNextContactsList = true;
        let hitPausedList!: () => void;
        const pausedListReached = new Promise<void>((r) => {
          hitPausedList = r;
        });
        let releasePausedList!: () => void;
        const pausedListGate = new Promise<void>((r) => {
          releasePausedList = r;
        });
        invokeInterceptor = (cmd) => {
          if (cmd === "contacts_list" && pauseNextContactsList) {
            pauseNextContactsList = false;
            hitPausedList();
            return pausedListGate.then(() => staleSnapshot);
          }
          return null;
        };

        const sid = generateHistorySessionId();
        const now = Date.now();
        const reqFrame = await sealHistoryBlocks({
          myFpr,
          myBundle: bundle,
          payload: {
            v: 1,
            kind: "pigeon-history-req",
            sessionId: sid,
            fromDeviceId: "sib_r5_recv",
            toDeviceId: myDevId,
            requesterName: "ReceiverR5",
            createdAt: now,
            expiresAt: now + HISTORY_SESSION_TTL_MS,
          },
        });
        ws.drain();
        act(() => {
          ws.emit({
            type: "sync_message",
            from_device_id: "sib_r5_recv",
            msg_id: reqFrame.msgId,
            blocks: reqFrame.blocks,
            queue_id: 501,
          });
        });
        await pausedListReached;

        // While buildHistorySnapshot is paused on contacts_list, commit rename + unverify Bob AND delete Carol!
        await act(async () => {
          await getStore().renameContact(bobC.id, "Edited");
          await getStore().setContactVerified(bobC.id, false);
          await getStore().deleteContact(carolC.id);
        });
        const decClockRaw = await pqSession.decryptLocalStringWithSession(
          null,
          mockDb.db.settings.get("pigeon_contact_sync_clock_v1")!,
          "contact-sync-clock",
          { allowLegacyPlaintext: false },
        );
        const decClock = JSON.parse(decClockRaw) as Record<string, { lastUpdatedAt: number; deletedAt?: number }>;
        bobLiveTs = decClock[bob.fpr].lastUpdatedAt;
        carolDelTs = decClock[carol.fpr].deletedAt!;
        expect(bobLiveTs).toBeGreaterThan(0);
        expect(carolDelTs).toBeGreaterThan(0);

        // Release paused stale contacts_list -> buildHistorySnapshot must detect version mismatch, retry, and export consistent state!
        invokeInterceptor = null;
        releasePausedList();
        await waitFor(() => expect(getStore().incomingHistorySync?.sessionId).toBe(sid));

        ws.drain();
        let approvePromise!: Promise<void>;
        act(() => {
          approvePromise = getStore().approveHistorySync();
        });
        await waitFor(() => expect(ws.sent.filter((f) => f.type === "sync_send").length).toBeGreaterThanOrEqual(2));
        const syncSends = ws.sent.filter((f) => f.type === "sync_send");
        let foundBatch = false;
        for (const frame of syncSends) {
          try {
            const hp = await openSentHistoryFrame(frame, myFpr, bundle);
            if (hp.kind === "pigeon-history-batch") {
              foundBatch = true;
              exportedContacts = hp.contacts ?? [];
            }
          } catch {
            // ignore non-history frames
          }
        }
        await act(async () => {
          await getStore().cancelHistorySync("responder");
          await approvePromise;
        });
        expect(foundBatch).toBe(true);
        const expBob = exportedContacts.find((c) => c.fingerprint === bob.fpr);
        const expCarol = exportedContacts.find((c) => c.fingerprint === carol.fpr);
        const expDan = exportedContacts.find((c) => c.fingerprint === dan.fpr);
        expect(expBob).toMatchObject({ name: "Edited", verified: false, updatedAt: bobLiveTs });
        expect(expCarol).toBeUndefined();
        expect(expDan).toMatchObject({ name: "Dan", verified: false });
        expect(expDan?.updatedAt).toBeUndefined();
      } finally {
        invokeInterceptor = null;
        unmount();
      }
    }

    // --- Receiver (Device B): had earlier Safe Bob(false) & deleted Carol, receives captured batch + live mirrors + lock/unlock ---
    mockDb.reset();
    {
      const { getStore, unmount } = await renderStore();
      try {
        await act(async () => {
          await getStore().createIdentity({
            name: "AliceSnapR5Recv",
            email: "alice-snap-r5-recv@example.com",
            passphrase: "strong-password-1",
            curve: "curve25519",
          });
        });
        const { ws, bundle, myDevId, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

        // Seed earlier Safe Bob(false) at bobLiveTs - 50 and earlier Carol delete at carolDelTs - 50 on Receiver
        const earlierBob = await sealSyncBlocks({
          myFpr,
          myBundle: bundle,
          payload: {
            v: 1,
            kind: "pigeon-sync-contact",
            originDeviceId: "sib_earlier",
            action: "upsert",
            fingerprint: bob.fpr,
            name: "Safe Bob",
            publicKey: bob.bundleJson,
            verified: false,
            updatedAt: bobLiveTs - 50,
          },
        });
        const earlierDel = await sealSyncBlocks({
          myFpr,
          myBundle: bundle,
          payload: {
            v: 1,
            kind: "pigeon-sync-contact",
            originDeviceId: "sib_earlier",
            action: "delete",
            fingerprint: carol.fpr,
            updatedAt: carolDelTs - 50,
          },
        });
        act(() => {
          ws.emit({ type: "sync_message", from_device_id: "sib_earlier", msg_id: earlierBob.msgId, blocks: earlierBob.blocks, queue_id: 509 });
          ws.emit({ type: "sync_message", from_device_id: "sib_earlier", msg_id: earlierDel.msgId, blocks: earlierDel.blocks, queue_id: 510 });
        });
        await waitFor(() => expect(getAckedQueueIds(ws)).toEqual(expect.arrayContaining([509, 510])));
        expect(getStore().contacts.map((c) => [c.name, c.verified])).toEqual([["Safe Bob", false]]);

        // Request history & deliver captured exportedContacts batch + done
        ws.drain();
        await act(async () => {
          await getStore().requestHistorySync("sib_r5_src", "SenderR5");
        });
        const reqSent = ws.sent.find((f) => f.type === "sync_send")!;
        const sid = (await openSentHistoryFrame(reqSent, myFpr, bundle)).sessionId;
        const acceptF = await sealHistoryBlocks({
          myFpr,
          myBundle: bundle,
          payload: {
            v: 1,
            kind: "pigeon-history-accept",
            sessionId: sid,
            fromDeviceId: "sib_r5_src",
            toDeviceId: myDevId,
            totalBatches: 1,
            totalContacts: exportedContacts.length,
            totalGroups: 0,
            totalMessages: 0,
          },
        });
        const batchF = await sealHistoryBlocks({
          myFpr,
          myBundle: bundle,
          payload: {
            v: 1,
            kind: "pigeon-history-batch",
            sessionId: sid,
            fromDeviceId: "sib_r5_src",
            toDeviceId: myDevId,
            batchIdx: 0,
            totalBatches: 1,
            contacts: exportedContacts,
            groups: [],
            messages: [],
          },
        });
        const doneF = await sealHistoryBlocks({
          myFpr,
          myBundle: bundle,
          payload: {
            v: 1,
            kind: "pigeon-history-done",
            sessionId: sid,
            fromDeviceId: "sib_r5_src",
            toDeviceId: myDevId,
            totalBatches: 1,
            totalContacts: exportedContacts.length,
            totalGroups: 0,
            totalMessages: 0,
          },
        });
        const liveBobMirror = await sealSyncBlocks({
          myFpr,
          myBundle: bundle,
          payload: {
            v: 1,
            kind: "pigeon-sync-contact",
            originDeviceId: "sib_r5_src",
            action: "upsert",
            fingerprint: bob.fpr,
            name: "Edited",
            publicKey: bob.bundleJson,
            verified: false,
            updatedAt: bobLiveTs,
          },
        });
        const liveCarolMirror = await sealSyncBlocks({
          myFpr,
          myBundle: bundle,
          payload: {
            v: 1,
            kind: "pigeon-sync-contact",
            originDeviceId: "sib_r5_src",
            action: "delete",
            fingerprint: carol.fpr,
            updatedAt: carolDelTs,
          },
        });
        act(() => {
          ws.emit({ type: "sync_message", from_device_id: "sib_r5_src", msg_id: acceptF.msgId, blocks: acceptF.blocks, queue_id: 511 });
          ws.emit({ type: "sync_message", from_device_id: "sib_r5_src", msg_id: batchF.msgId, blocks: batchF.blocks, queue_id: 512 });
          ws.emit({ type: "sync_message", from_device_id: "sib_r5_src", msg_id: doneF.msgId, blocks: doneF.blocks, queue_id: 513 });
          ws.emit({ type: "sync_message", from_device_id: "sib_r5_src", msg_id: liveBobMirror.msgId, blocks: liveBobMirror.blocks, queue_id: 514 });
          ws.emit({ type: "sync_message", from_device_id: "sib_r5_src", msg_id: liveCarolMirror.msgId, blocks: liveCarolMirror.blocks, queue_id: 515 });
        });
        await waitFor(() => expect(getAckedQueueIds(ws)).toEqual(expect.arrayContaining([511, 512, 513, 514, 515])));

        act(() => getStore().lock());
        await waitFor(() => expect(getStore().unlocked).toBe(false));
        await act(async () => {
          await getStore().unlock("strong-password-1");
        });
        await waitFor(() => expect(getStore().unlocked).toBe(true));
        expect(getStore().contacts.map((c) => [c.name, c.verified])).toEqual([
          ["Edited", false],
          ["Dan", false],
        ]);
      } finally {
        unmount();
      }
    }
  });

  it("R5-P2-01: in-flight sync image manifest arriving while deleteContact pauses on contact-sync-clock encryption is still captured in atomic tombstoneEntry and ACKs late chunk 602 after reload", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "AliceRaceR5",
        email: "alice-race-r5@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const bob = await makePeerWithBundle("BobRaceR5", "bob-race-r5@example.com");
    const carol = await makePeerWithBundle("CarolRaceR5", "carol-race-r5@example.com");
    const bobContact = await act(async () => getStore().addContactFromKey(bob.bundleJson, "Bob", { skipSync: true }));
    const carolContact = await act(async () => getStore().addContactFromKey(carol.bundleJson, "Carol", { skipSync: true }));
    const { ws, bundle, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

    // Prepare Bob sync-image manifest 601 & chunk 602
    const bobBytes = new Uint8Array(1024);
    bobBytes.fill(0x4b);
    const bobSha = toHex(sha256(bobBytes));
    const bobFileKey = generateFileKey();
    const bobFileId = generateFileId();
    const bobStorageId = deriveLocalStorageId(myFpr, bobFileId, { conversationKey: `c:${bobContact.id}` });
    const bobChunk0 = encryptFileChunk({
      fileKey: bobFileKey,
      fileId: bobFileId,
      idx: 0,
      totalChunks: 1,
      fileSha256: bobSha,
      plaintext: bobBytes,
    });
    const bobManifest = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-attachment",
        originDeviceId: "sib_race_r5",
        targetType: "dm",
        peerFpr: bob.fpr,
        msgId: "IMG-RACE-R5",
        createdAt: 5000,
        attachment: {
          fileId: bobFileId,
          name: "race.png",
          mime: "image/png",
          size: bobBytes.length,
          sha256: bobSha,
          totalChunks: 1,
        },
        hasInlineImageSync: true,
        fileKeyB64: b64(bobFileKey),
      },
    });

    // Pause encryptLocalStringWithSession("contact-sync-clock") inside deleteContact
    let hitClockEncrypt!: () => void;
    const clockEncryptReached = new Promise<void>((r) => {
      hitClockEncrypt = r;
    });
    let releaseClockEncrypt!: () => void;
    const clockEncryptGate = new Promise<void>((r) => {
      releaseClockEncrypt = r;
    });
    const origEncrypt = pqSession.encryptLocalStringWithSession;
    let pausedOnce = false;
    const encSpy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (handle, plain, aad) => {
      if (aad === "contact-sync-clock" && !pausedOnce) {
        pausedOnce = true;
        hitClockEncrypt();
        await clockEncryptGate;
      }
      return origEncrypt(handle, plain, aad);
    });

    let sawNonNullTombstoneEntry = false;
    invokeInterceptor = (cmd, args) => {
      if (cmd === "contact_delete_guarded") {
        const te = args?.tombstoneEntry as { key?: string; value?: string } | null | undefined;
        if (te?.key === "pigeon_sync_img_tombstones_v1" && te.value) {
          sawNonNullTombstoneEntry = true;
        }
      }
      return null;
    };

    try {
      let delPromise!: Promise<void>;
      act(() => {
        delPromise = getStore().deleteContact(bobContact.id);
      });
      await clockEncryptReached;

      // While deleteContact is paused on clock encryption, deliver Bob manifest 601 and wait for ACK 601!
      act(() => {
        ws.emit({
          type: "sync_message",
          from_device_id: "sib_race_r5",
          msg_id: bobManifest.msgId,
          blocks: bobManifest.blocks,
          queue_id: 601,
        });
      });
      await waitFor(() => expect(getAckedQueueIds(ws)).toContain(601));
      expect(mockDb.db.fileTransfers.has(bobStorageId)).toBe(true);

      // Release clock encryption and complete deleteContact
      releaseClockEncrypt();
      await act(async () => {
        await delPromise;
      });
    } finally {
      encSpy.mockRestore();
      invokeInterceptor = null;
    }

    expect(sawNonNullTombstoneEntry).toBe(true);
    expect(mockDb.db.settings.get("pigeon_sync_img_tombstones_v1")).toBeTruthy();
    expect(mockDb.db.fileTransfers.has(bobStorageId)).toBe(false);

    // Lock, unlock, reconnect -> late Bob chunk 602 immediately ACKed; Carol 603/604 reaches ready!
    act(() => getStore().lock());
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    await waitFor(() => expect(getStore().unlocked).toBe(true));
    const { ws: ws2, bundle: bundle2 } = await connectAndAuthRelay(getStore, { deviceCount: 2, bundleRef: bundle });

    const bobLateChunk = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sib_race_r5",
        fileId: bobFileId,
        storageKey: bobStorageId,
        idx: 0,
        totalChunks: 1,
        fileSha256: bobSha,
        nonceB64: bobChunk0.nonceB64,
        ctB64: bobChunk0.ctB64,
      },
    });
    const carolBytes = new Uint8Array(768);
    carolBytes.fill(0x2d);
    const carolSha = toHex(sha256(carolBytes));
    const carolFileKey = generateFileKey();
    const carolFileId = generateFileId();
    const carolStorageId = deriveLocalStorageId(myFpr, carolFileId, { conversationKey: `c:${carolContact.id}` });
    const carolChunk0 = encryptFileChunk({
      fileKey: carolFileKey,
      fileId: carolFileId,
      idx: 0,
      totalChunks: 1,
      fileSha256: carolSha,
      plaintext: carolBytes,
    });
    const carolChunkF = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sib_race_r5",
        fileId: carolFileId,
        storageKey: carolStorageId,
        idx: 0,
        totalChunks: 1,
        fileSha256: carolSha,
        nonceB64: carolChunk0.nonceB64,
        ctB64: carolChunk0.ctB64,
      },
    });
    const carolManifestF = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-attachment",
        originDeviceId: "sib_race_r5",
        targetType: "dm",
        peerFpr: carol.fpr,
        msgId: "IMG-CAROL-RACE-R5",
        createdAt: 5600,
        attachment: {
          fileId: carolFileId,
          name: "carol.png",
          mime: "image/png",
          size: carolBytes.length,
          sha256: carolSha,
          totalChunks: 1,
        },
        hasInlineImageSync: true,
        fileKeyB64: b64(carolFileKey),
      },
    });

    act(() => {
      ws2.emit({ type: "sync_message", from_device_id: "sib_race_r5", msg_id: bobLateChunk.msgId, blocks: bobLateChunk.blocks, queue_id: 602 });
      ws2.emit({ type: "sync_message", from_device_id: "sib_race_r5", msg_id: carolChunkF.msgId, blocks: carolChunkF.blocks, queue_id: 603 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws2)).toContain(602));
    expect(mockDb.db.fileTransfers.size).toBe(0);
    expect(mockDb.db.attVerified.size).toBe(0);

    act(() => {
      ws2.emit({ type: "sync_message", from_device_id: "sib_race_r5", msg_id: carolManifestF.msgId, blocks: carolManifestF.blocks, queue_id: 604 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws2)).toEqual(expect.arrayContaining([602, 603, 604])));
    await waitFor(() => expect(getStore().fileTransfers[carolStorageId]?.status).toBe("ready"));
    expect(mockDb.db.attVerified.has(carolStorageId)).toBe(true);
    expect(mockDb.db.attVerified.has(bobStorageId)).toBe(false);
  });

  it("R5-P2-02 & R5-P2-03: absent-contact delete fails closed on file_transfer_list read error AND on DOMException UnknownError from settings_batch_set_guarded with zero settings_set fallback", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "AliceAbsentR5",
        email: "alice-absent-r5@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const eve = await makePeerWithBundle("EveR5", "eve-r5@example.com");
    const { ws, bundle, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

    // Seed lingering sync-receiving checkpoint for absent contact Eve
    const eveBytes = new Uint8Array(512);
    eveBytes.fill(0x6e);
    const eveSha = toHex(sha256(eveBytes));
    const eveFileKey = generateFileKey();
    const eveFileId = generateFileId();
    const eveStorageId = deriveLocalStorageId(myFpr, eveFileId, { conversationKey: "c:888" });
    const eveChunk0 = encryptFileChunk({
      fileKey: eveFileKey,
      fileId: eveFileId,
      idx: 0,
      totalChunks: 1,
      fileSha256: eveSha,
      plaintext: eveBytes,
    });
    const eveMetaEnc = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({
        kind: "sync-image",
        originDeviceId: "sib_absent_r5",
        fileId: eveFileId,
        localStorageId: eveStorageId,
        fileKeyB64: b64(eveFileKey),
        meta: { fileId: eveFileId, name: "eve.png", mime: "image/png", size: eveBytes.length, sha256: eveSha, totalChunks: 1 },
        receivedChunks: [],
        peerFpr: eve.fpr,
      }),
      "file-transfer",
    );
    mockDb.db.fileTransfers.set(eveStorageId, {
      storageId: eveStorageId,
      fileId: eveFileId,
      senderFpr: myFpr,
      direction: "out",
      contactId: 888,
      groupId: null,
      status: "sync-receiving",
      verified: false,
      payload: eveMetaEnc,
      updatedAt: Date.now(),
    });

    const eveDel = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId: "sib_absent_r5",
        action: "delete",
        fingerprint: eve.fpr,
        updatedAt: Date.now() + 30_000,
      },
    });

    // 1) R5-P2-02: one-shot file_transfer_list read error -> MUST withhold ACK 620, write nothing, preserve eveStorageId!
    let sawListFault = false;
    invokeInterceptor = (cmd) => {
      if (cmd === "file_transfer_list" && !sawListFault) {
        sawListFault = true;
        return Promise.reject(new Error("file_transfer_list_read_error"));
      }
      return null;
    };
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_absent_r5", msg_id: eveDel.msgId, blocks: eveDel.blocks, queue_id: 620 });
    });
    await waitFor(() => expect(sawListFault).toBe(true));
    await new Promise((r) => setTimeout(r, 40));
    expect(getAckedQueueIds(ws)).not.toContain(620);
    expect(mockDb.db.settings.get("pigeon_contact_sync_clock_v1")).toBeUndefined();
    expect(mockDb.db.settings.get("pigeon_sync_img_tombstones_v1")).toBeUndefined();
    expect(mockDb.db.fileTransfers.has(eveStorageId)).toBe(true);

    // 2) R5-P2-03: DOMException("UnknownError") from settings_batch_set_guarded -> ZERO settings_set fallback calls, ZERO partial writes, NO ACK 620!
    let sawUnknownBatchErr = false;
    const fallbackSettingsSetKeys: string[] = [];
    invokeInterceptor = (cmd, args) => {
      if (cmd === "settings_batch_set_guarded") {
        sawUnknownBatchErr = true;
        return Promise.reject(new DOMException("UnknownError: IndexedDB transaction failed", "UnknownError"));
      }
      if (cmd === "settings_set") {
        fallbackSettingsSetKeys.push(String(args?.key ?? ""));
      }
      return null;
    };
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_absent_r5", msg_id: eveDel.msgId, blocks: eveDel.blocks, queue_id: 620 });
    });
    await waitFor(() => expect(sawUnknownBatchErr).toBe(true));
    await new Promise((r) => setTimeout(r, 40));
    expect(fallbackSettingsSetKeys).toEqual([]);
    expect(getAckedQueueIds(ws)).not.toContain(620);
    expect(mockDb.db.settings.get("pigeon_contact_sync_clock_v1")).toBeUndefined();
    expect(mockDb.db.settings.get("pigeon_sync_img_tombstones_v1")).toBeUndefined();
    expect(mockDb.db.fileTransfers.has(eveStorageId)).toBe(true);

    // 3) Retry 620 cleanly -> commits atomically via settings_batch_set_guarded, removes eveStorageId, ACKs 620!
    invokeInterceptor = null;
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_absent_r5", msg_id: eveDel.msgId, blocks: eveDel.blocks, queue_id: 620 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(620));
    expect(mockDb.db.fileTransfers.has(eveStorageId)).toBe(false);
    expect(mockDb.db.settings.get("pigeon_contact_sync_clock_v1")).toBeTruthy();
    expect(mockDb.db.settings.get("pigeon_sync_img_tombstones_v1")).toBeTruthy();

    // 4) Lock, unlock, reconnect -> late Eve chunk 621 is immediately ACKed with 0 transfers / 0 attachments!
    act(() => getStore().lock());
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    await waitFor(() => expect(getStore().unlocked).toBe(true));
    const { ws: ws2, bundle: bundle2 } = await connectAndAuthRelay(getStore, { deviceCount: 2, bundleRef: bundle });
    const eveLateChunk = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sib_absent_r5",
        fileId: eveFileId,
        storageKey: eveStorageId,
        idx: 0,
        totalChunks: 1,
        fileSha256: eveSha,
        nonceB64: eveChunk0.nonceB64,
        ctB64: eveChunk0.ctB64,
      },
    });
    act(() => {
      ws2.emit({ type: "sync_message", from_device_id: "sib_absent_r5", msg_id: eveLateChunk.msgId, blocks: eveLateChunk.blocks, queue_id: 621 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws2)).toContain(621));
    expect(mockDb.db.fileTransfers.size).toBe(0);
    expect(mockDb.db.attVerified.size).toBe(0);
  });

  it("R6-P1-01: peer BundleV2 rotation in openSealV2Message preserves concurrent rename/unverify edits and consistent history export", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "AliceRotR6",
        email: "alice-rot-r6@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const bob = await makePeerWithBundle("BobRotR6", "bob-rot-r6@example.com");
    const bobContact = await act(async () => getStore().addContactFromKey(bob.bundleJson, "Bob"));
    await act(async () => getStore().setContactVerified(bobContact.id, true));
    const { ws, bundle: aliceBundle, myDevId, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

    // Rotate Bob to gen 2 and seal a DM carrying Bob's gen 2 bundle
    const bobKr2 = rotateKeyring(bob.kr);
    const bobBundle2 = await buildSignedBundle(
      { pgpPublic: bob.id.publicKey, pgpFpr: bob.id.fingerprint, keyring: bobKr2 },
      (payload) => pgp.signDetachedWithPrivateKeyB64(payload, bob.id.privateKey, ""),
    );
    expect(bobBundle2.gen).toBe(2);

    const dmMsgId = randomMsgId();
    const [a, b] = [myFpr, bob.fpr].sort();
    const dmRoomId = `relay-dm:${a}:${b}`;
    const dmSeal = sealV2("hello-gen2", { fpr: bob.fpr, keyring: bobKr2 }, [{ fpr: myFpr, bundle: aliceBundle }], {
      bundle: bobBundle2,
      ctx: { roomId: dmRoomId, msgId: dmMsgId, recipients: [myFpr] },
    });
    const dmBlocks = splitMessageForNetwork(sealToBytes(dmSeal), DEFAULT_RELAY_BLOCK_LIMITS, {
      msgId: dmMsgId,
    }).map((x) => x.text);

    // Pause pqSession.openSealV2WithActive on Bob's rotated DM
    let hitOpenSeal!: () => void;
    const openSealReached = new Promise<void>((r) => {
      hitOpenSeal = r;
    });
    let releaseOpenSeal!: () => void;
    const openSealGate = new Promise<void>((r) => {
      releaseOpenSeal = r;
    });
    const origOpen = pqSession.openSealV2WithActive;
    let pausedOpenOnce = false;
    const openSpy = vi.spyOn(pqSession, "openSealV2WithActive").mockImplementation(async (seal, fpr, senderPub, opts) => {
      if (!pausedOpenOnce && normalizeFpr(seal.from) === bob.fpr) {
        pausedOpenOnce = true;
        hitOpenSeal();
        await openSealGate;
      }
      return origOpen(seal, fpr, senderPub, opts);
    });

    let revAfterEdits = 0;
    try {
      act(() => {
        ws.emit({ type: "message", from: bob.fpr, msg_id: dmMsgId, blocks: dmBlocks, queue_id: 750 });
      });
      await openSealReached;

      // While openSealV2WithActive is paused, rename Bob to "Edited" and set verified=false!
      await act(async () => {
        await getStore().renameContact(bobContact.id, "Edited");
        await getStore().setContactVerified(bobContact.id, false);
      });
      const decClockRaw = await pqSession.decryptLocalStringWithSession(
        null,
        mockDb.db.settings.get("pigeon_contact_sync_clock_v1")!,
        "contact-sync-clock",
        { allowLegacyPlaintext: false },
      );
      revAfterEdits = (JSON.parse(decClockRaw) as Record<string, { lastUpdatedAt: number }>)[bob.fpr].lastUpdatedAt;

      releaseOpenSeal();
      await waitFor(() => expect(getAckedQueueIds(ws)).toContain(750));
    } finally {
      openSpy.mockRestore();
    }

    // Export history batch and verify exported Bob has Edited, verified=false, gen=2, updatedAt=revAfterEdits!
    const sid = generateHistorySessionId();
    const now = Date.now();
    const reqF = await sealHistoryBlocks({
      myFpr,
      myBundle: aliceBundle,
      payload: {
        v: 1,
        kind: "pigeon-history-req",
        sessionId: sid,
        fromDeviceId: "sib_rot_r6",
        toDeviceId: myDevId,
        requesterName: "RotRecv",
        createdAt: now,
        expiresAt: now + HISTORY_SESSION_TTL_MS,
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_rot_r6", msg_id: reqF.msgId, blocks: reqF.blocks, queue_id: 751 });
    });
    await waitFor(() => expect(getStore().incomingHistorySync?.sessionId).toBe(sid));

    ws.drain();
    let approveP!: Promise<void>;
    act(() => {
      approveP = getStore().approveHistorySync();
    });
    await waitFor(() => expect(ws.sent.filter((f) => f.type === "sync_send").length).toBeGreaterThanOrEqual(2));
    let exportedBob: { name: string; verified: boolean; publicKey: string; updatedAt?: number } | undefined;
    for (const frame of ws.sent.filter((f) => f.type === "sync_send")) {
      try {
        const hp = await openSentHistoryFrame(frame, myFpr, aliceBundle);
        if (hp.kind === "pigeon-history-batch") {
          exportedBob = hp.contacts?.find((c) => c.fingerprint === bob.fpr);
        }
      } catch {
        // ignore non-history frames
      }
    }
    await act(async () => {
      await getStore().cancelHistorySync("responder");
      await approveP;
    });
    expect(exportedBob).toBeDefined();
    expect(exportedBob!.name).toBe("Edited");
    expect(exportedBob!.verified).toBe(false);
    expect(exportedBob!.updatedAt).toBe(revAfterEdits);
    expect((JSON.parse(exportedBob!.publicKey) as { gen: number }).gen).toBe(2);

    // Lock & unlock reload -> persisted Bob STILL has Edited, verified=false, gen=2!
    act(() => getStore().lock());
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    await waitFor(() => expect(getStore().unlocked).toBe(true));
    const reloadedBob = getStore().contacts.find((c) => normalizeFpr(c.fingerprint) === bob.fpr)!;
    expect(reloadedBob.name).toBe("Edited");
    expect(reloadedBob.verified).toBe(false);
    expect((JSON.parse(reloadedBob.publicKey!) as { gen: number }).gen).toBe(2);
  });

  it("R6-P2-01: reverse manifest ordering (manifest 601 paused on msg encryption while deleteContact finishes) writes ZERO orphan message, persists tombstones, and ACKs late chunk 602", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "AliceRevR6",
        email: "alice-rev-r6@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const bob = await makePeerWithBundle("BobRevR6", "bob-rev-r6@example.com");
    const carol = await makePeerWithBundle("CarolRevR6", "carol-rev-r6@example.com");
    const bobContact = await act(async () => getStore().addContactFromKey(bob.bundleJson, "Bob", { skipSync: true }));
    const carolContact = await act(async () => getStore().addContactFromKey(carol.bundleJson, "Carol", { skipSync: true }));
    const { ws, bundle, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

    const bobBytes = new Uint8Array(1024);
    bobBytes.fill(0x52);
    const bobSha = toHex(sha256(bobBytes));
    const bobFileKey = generateFileKey();
    const bobFileId = generateFileId();
    const bobStorageId = deriveLocalStorageId(myFpr, bobFileId, { conversationKey: `c:${bobContact.id}` });
    const bobChunk0 = encryptFileChunk({
      fileKey: bobFileKey,
      fileId: bobFileId,
      idx: 0,
      totalChunks: 1,
      fileSha256: bobSha,
      plaintext: bobBytes,
    });
    const bobManifest = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-attachment",
        originDeviceId: "sib_rev_r6",
        targetType: "dm",
        peerFpr: bob.fpr,
        msgId: "IMG-REV-R6",
        createdAt: 5000,
        attachment: {
          fileId: bobFileId,
          name: "rev.png",
          mime: "image/png",
          size: bobBytes.length,
          sha256: bobSha,
          totalChunks: 1,
        },
        hasInlineImageSync: true,
        fileKeyB64: b64(bobFileKey),
      },
    });

    // Pause encryptLocalStringWithSession(..., "msg") inside manifest 601
    let hitMsgEncrypt!: () => void;
    const msgEncryptReached = new Promise<void>((r) => {
      hitMsgEncrypt = r;
    });
    let releaseMsgEncrypt!: () => void;
    const msgEncryptGate = new Promise<void>((r) => {
      releaseMsgEncrypt = r;
    });
    const origEncrypt = pqSession.encryptLocalStringWithSession;
    let pausedMsgOnce = false;
    const encSpy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (handle, plain, aad) => {
      if (aad === "msg" && !pausedMsgOnce) {
        pausedMsgOnce = true;
        hitMsgEncrypt();
        await msgEncryptGate;
      }
      return origEncrypt(handle, plain, aad);
    });

    try {
      act(() => {
        ws.emit({ type: "sync_message", from_device_id: "sib_rev_r6", msg_id: bobManifest.msgId, blocks: bobManifest.blocks, queue_id: 601 });
      });
      await msgEncryptReached;

      // While 601 is paused on "msg" encryption, deleteContact(Bob) runs to completion!
      await act(async () => {
        await getStore().deleteContact(bobContact.id);
      });
      expect(mockDb.db.contacts.map((c) => c.name)).toEqual(["Carol"]);
      expect(mockDb.db.messages).toHaveLength(0);

      // Release "msg" encryption -> 601 MUST NOT insert orphan message, MUST persist tombstones, and ACK 601!
      releaseMsgEncrypt();
      await waitFor(() => expect(getAckedQueueIds(ws)).toContain(601));
    } finally {
      encSpy.mockRestore();
    }

    expect(mockDb.db.messages).toHaveLength(0);
    expect(mockDb.db.fileTransfers.size).toBe(0);
    const tombRaw = mockDb.db.settings.get("pigeon_sync_img_tombstones_v1");
    expect(tombRaw).toBeTruthy();
    const decTomb = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, tombRaw!, "sync-img-tombstones", { allowLegacyPlaintext: false }),
    ) as Record<string, number>;
    expect(decTomb[bobFileId]).toBeGreaterThan(Date.now());
    expect(decTomb[bobStorageId]).toBeGreaterThan(Date.now());

    // Lock, unlock, reconnect -> late Bob chunk 602 ACKs immediately; Carol 603/604 completes ready!
    act(() => getStore().lock());
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    await waitFor(() => expect(getStore().unlocked).toBe(true));
    const { ws: ws2, bundle: bundle2 } = await connectAndAuthRelay(getStore, { deviceCount: 2, bundleRef: bundle });

    const bobLateChunk = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sib_rev_r6",
        fileId: bobFileId,
        storageKey: bobStorageId,
        idx: 0,
        totalChunks: 1,
        fileSha256: bobSha,
        nonceB64: bobChunk0.nonceB64,
        ctB64: bobChunk0.ctB64,
      },
    });
    const carolBytes = new Uint8Array(640);
    carolBytes.fill(0x33);
    const carolSha = toHex(sha256(carolBytes));
    const carolFileKey = generateFileKey();
    const carolFileId = generateFileId();
    const carolStorageId = deriveLocalStorageId(myFpr, carolFileId, { conversationKey: `c:${carolContact.id}` });
    const carolChunk0 = encryptFileChunk({
      fileKey: carolFileKey,
      fileId: carolFileId,
      idx: 0,
      totalChunks: 1,
      fileSha256: carolSha,
      plaintext: carolBytes,
    });
    const carolChunkF = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sib_rev_r6",
        fileId: carolFileId,
        storageKey: carolStorageId,
        idx: 0,
        totalChunks: 1,
        fileSha256: carolSha,
        nonceB64: carolChunk0.nonceB64,
        ctB64: carolChunk0.ctB64,
      },
    });
    const carolManifestF = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-attachment",
        originDeviceId: "sib_rev_r6",
        targetType: "dm",
        peerFpr: carol.fpr,
        msgId: "IMG-CAROL-REV-R6",
        createdAt: 5500,
        attachment: {
          fileId: carolFileId,
          name: "carol.png",
          mime: "image/png",
          size: carolBytes.length,
          sha256: carolSha,
          totalChunks: 1,
        },
        hasInlineImageSync: true,
        fileKeyB64: b64(carolFileKey),
      },
    });
    act(() => {
      ws2.emit({ type: "sync_message", from_device_id: "sib_rev_r6", msg_id: bobLateChunk.msgId, blocks: bobLateChunk.blocks, queue_id: 602 });
      ws2.emit({ type: "sync_message", from_device_id: "sib_rev_r6", msg_id: carolChunkF.msgId, blocks: carolChunkF.blocks, queue_id: 603 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws2)).toContain(602));
    expect(mockDb.db.fileTransfers.size).toBe(0);
    expect(mockDb.db.attVerified.size).toBe(0);

    act(() => {
      ws2.emit({ type: "sync_message", from_device_id: "sib_rev_r6", msg_id: carolManifestF.msgId, blocks: carolManifestF.blocks, queue_id: 604 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws2)).toEqual(expect.arrayContaining([602, 603, 604])));
    await waitFor(() => expect(getStore().fileTransfers[carolStorageId]?.status).toBe("ready"));
    expect(mockDb.db.attVerified.has(carolStorageId)).toBe(true);
    expect(mockDb.db.attVerified.has(bobStorageId)).toBe(false);
    expect(mockDb.db.messages.some((m) => m.contactId === bobContact.id)).toBe(false);
  });

  it("R6-P2-02: interleaved sync-img-tombstones writes for two owners retain BOTH tombstones via version CAS retry so both late chunks 602 and 606 ACK after reload", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "AliceCasR6",
        email: "alice-cas-r6@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const bob = await makePeerWithBundle("BobCasR6", "bob-cas-r6@example.com");
    const carol = await makePeerWithBundle("CarolCasR6", "carol-cas-r6@example.com");
    const eve = await makePeerWithBundle("EveCasR6", "eve-cas-r6@example.com");
    const bobContact = await act(async () => getStore().addContactFromKey(bob.bundleJson, "Bob", { skipSync: true }));
    const carolContact = await act(async () => getStore().addContactFromKey(carol.bundleJson, "Carol", { skipSync: true }));
    const eveContact = await act(async () => getStore().addContactFromKey(eve.bundleJson, "Eve", { skipSync: true }));
    // Delete Eve first so Eve has a deletedAt clock entry
    await act(async () => getStore().deleteContact(eveContact.id));
    const { ws, bundle, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

    // Deliver Bob manifest 601
    const bobBytes = new Uint8Array(768);
    bobBytes.fill(0x1b);
    const bobSha = toHex(sha256(bobBytes));
    const bobFileKey = generateFileKey();
    const bobFileId = generateFileId();
    const bobStorageId = deriveLocalStorageId(myFpr, bobFileId, { conversationKey: `c:${bobContact.id}` });
    const bobChunk0 = encryptFileChunk({
      fileKey: bobFileKey,
      fileId: bobFileId,
      idx: 0,
      totalChunks: 1,
      fileSha256: bobSha,
      plaintext: bobBytes,
    });
    const bobManifest = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-attachment",
        originDeviceId: "sib_cas_r6",
        targetType: "dm",
        peerFpr: bob.fpr,
        msgId: "IMG-BOB-CAS-R6",
        createdAt: 5000,
        attachment: {
          fileId: bobFileId,
          name: "bob.png",
          mime: "image/png",
          size: bobBytes.length,
          sha256: bobSha,
          totalChunks: 1,
        },
        hasInlineImageSync: true,
        fileKeyB64: b64(bobFileKey),
      },
    });
    act(() => {
      ws.emit({ type: "sync_message", from_device_id: "sib_cas_r6", msg_id: bobManifest.msgId, blocks: bobManifest.blocks, queue_id: 601 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws)).toContain(601));

    // Prepare stale manifest 605 + late chunk 606 for already-deleted Eve
    const eveBytes = new Uint8Array(512);
    eveBytes.fill(0x2e);
    const eveSha = toHex(sha256(eveBytes));
    const eveFileKey = generateFileKey();
    const eveFileId = generateFileId();
    const eveStorageId = deriveLocalStorageId(myFpr, eveFileId, { conversationKey: `c:${eveContact.id}` });
    const eveChunk0 = encryptFileChunk({
      fileKey: eveFileKey,
      fileId: eveFileId,
      idx: 0,
      totalChunks: 1,
      fileSha256: eveSha,
      plaintext: eveBytes,
    });
    const eveStaleManifest = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-attachment",
        originDeviceId: "sib_cas_r6",
        targetType: "dm",
        peerFpr: eve.fpr,
        msgId: "IMG-EVE-CAS-R6",
        createdAt: 5100,
        attachment: {
          fileId: eveFileId,
          name: "eve.png",
          mime: "image/png",
          size: eveBytes.length,
          sha256: eveSha,
          totalChunks: 1,
        },
        hasInlineImageSync: true,
        fileKeyB64: b64(eveFileKey),
      },
    });

    // Pause ONLY the first encryptLocalStringWithSession("sync-img-tombstones") call (inside deleteContact(Bob))
    let hitTombEncrypt!: () => void;
    const tombEncryptReached = new Promise<void>((r) => {
      hitTombEncrypt = r;
    });
    let releaseTombEncrypt!: () => void;
    const tombEncryptGate = new Promise<void>((r) => {
      releaseTombEncrypt = r;
    });
    const origEncrypt = pqSession.encryptLocalStringWithSession;
    let pausedTombOnce = false;
    const encSpy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (handle, plain, aad) => {
      if (aad === "sync-img-tombstones" && !pausedTombOnce) {
        pausedTombOnce = true;
        hitTombEncrypt();
        await tombEncryptGate;
      }
      return origEncrypt(handle, plain, aad);
    });

    try {
      let delBobP!: Promise<void>;
      act(() => {
        delBobP = getStore().deleteContact(bobContact.id);
      });
      await tombEncryptReached;

      // While deleteContact(Bob) is paused on tombstone encryption, Eve's stale manifest 605 commits & ACKs!
      act(() => {
        ws.emit({ type: "sync_message", from_device_id: "sib_cas_r6", msg_id: eveStaleManifest.msgId, blocks: eveStaleManifest.blocks, queue_id: 605 });
      });
      await waitFor(() => expect(getAckedQueueIds(ws)).toContain(605));

      // Resume deleteContact(Bob) -> CAS version check retries & merges BOTH Bob and Eve tombstones!
      releaseTombEncrypt();
      await act(async () => {
        await delBobP;
      });
    } finally {
      encSpy.mockRestore();
    }

    const finalTombRaw = mockDb.db.settings.get("pigeon_sync_img_tombstones_v1");
    expect(finalTombRaw).toBeTruthy();
    const finalTomb = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, finalTombRaw!, "sync-img-tombstones", { allowLegacyPlaintext: false }),
    ) as Record<string, number>;
    expect(finalTomb[bobFileId]).toBeGreaterThan(Date.now());
    expect(finalTomb[eveFileId]).toBeGreaterThan(Date.now());

    // Lock, unlock, reconnect -> BOTH late Bob chunk 602 AND late Eve chunk 606 ACK immediately alongside Carol 603/604!
    act(() => getStore().lock());
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    await waitFor(() => expect(getStore().unlocked).toBe(true));
    const { ws: ws2, bundle: bundle2 } = await connectAndAuthRelay(getStore, { deviceCount: 2, bundleRef: bundle });

    const bobLateChunk = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sib_cas_r6",
        fileId: bobFileId,
        storageKey: bobStorageId,
        idx: 0,
        totalChunks: 1,
        fileSha256: bobSha,
        nonceB64: bobChunk0.nonceB64,
        ctB64: bobChunk0.ctB64,
      },
    });
    const eveLateChunk = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sib_cas_r6",
        fileId: eveFileId,
        storageKey: eveStorageId,
        idx: 0,
        totalChunks: 1,
        fileSha256: eveSha,
        nonceB64: eveChunk0.nonceB64,
        ctB64: eveChunk0.ctB64,
      },
    });
    const carolBytes = new Uint8Array(640);
    carolBytes.fill(0x44);
    const carolSha = toHex(sha256(carolBytes));
    const carolFileKey = generateFileKey();
    const carolFileId = generateFileId();
    const carolStorageId = deriveLocalStorageId(myFpr, carolFileId, { conversationKey: `c:${carolContact.id}` });
    const carolChunk0 = encryptFileChunk({
      fileKey: carolFileKey,
      fileId: carolFileId,
      idx: 0,
      totalChunks: 1,
      fileSha256: carolSha,
      plaintext: carolBytes,
    });
    const carolChunkF = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sib_cas_r6",
        fileId: carolFileId,
        storageKey: carolStorageId,
        idx: 0,
        totalChunks: 1,
        fileSha256: carolSha,
        nonceB64: carolChunk0.nonceB64,
        ctB64: carolChunk0.ctB64,
      },
    });
    const carolManifestF = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-attachment",
        originDeviceId: "sib_cas_r6",
        targetType: "dm",
        peerFpr: carol.fpr,
        msgId: "IMG-CAROL-CAS-R6",
        createdAt: 5700,
        attachment: {
          fileId: carolFileId,
          name: "carol.png",
          mime: "image/png",
          size: carolBytes.length,
          sha256: carolSha,
          totalChunks: 1,
        },
        hasInlineImageSync: true,
        fileKeyB64: b64(carolFileKey),
      },
    });

    act(() => {
      ws2.emit({ type: "sync_message", from_device_id: "sib_cas_r6", msg_id: bobLateChunk.msgId, blocks: bobLateChunk.blocks, queue_id: 602 });
      ws2.emit({ type: "sync_message", from_device_id: "sib_cas_r6", msg_id: eveLateChunk.msgId, blocks: eveLateChunk.blocks, queue_id: 606 });
      ws2.emit({ type: "sync_message", from_device_id: "sib_cas_r6", msg_id: carolChunkF.msgId, blocks: carolChunkF.blocks, queue_id: 603 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws2)).toEqual(expect.arrayContaining([602, 606])));
    expect(mockDb.db.fileTransfers.size).toBe(0);
    expect(mockDb.db.attVerified.size).toBe(0);

    act(() => {
      ws2.emit({ type: "sync_message", from_device_id: "sib_cas_r6", msg_id: carolManifestF.msgId, blocks: carolManifestF.blocks, queue_id: 604 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws2)).toEqual(expect.arrayContaining([602, 606, 603, 604])));
    await waitFor(() => expect(getStore().fileTransfers[carolStorageId]?.status).toBe("ready"));
    expect(mockDb.db.attVerified.has(carolStorageId)).toBe(true);
    expect(mockDb.db.attVerified.has(bobStorageId)).toBe(false);
    expect(mockDb.db.attVerified.has(eveStorageId)).toBe(false);
  });

  it("R7-P1-01: concurrent deleteContact during paused openSealV2WithActive, key_lookup verifyBundleIntegrity, and handleRoomStateRef Phase-1 causes ZERO resurrection, preserves all deletedAt tombstones, and emits ZERO upsert mirrors", async () => {
    const bob = await makePeerWithBundle("BobDelR7", "bob-del-r7@example.com");
    const carol = await makePeerWithBundle("CarolDelR7", "carol-del-r7@example.com");
    const dan = await makePeerWithBundle("DanDelR7", "dan-del-r7@example.com");

    // Rotate Bob & Dan to gen 2
    const bobKr2 = rotateKeyring(bob.kr);
    const bobBundle2 = await buildSignedBundle(
      { pgpPublic: bob.id.publicKey, pgpFpr: bob.id.fingerprint, keyring: bobKr2 },
      (payload) => pgp.signDetachedWithPrivateKeyB64(payload, bob.id.privateKey, ""),
    );
    const danKr2 = rotateKeyring(dan.kr);
    const danBundle2 = await buildSignedBundle(
      { pgpPublic: dan.id.publicKey, pgpFpr: dan.id.fingerprint, keyring: danKr2 },
      (payload) => pgp.signDetachedWithPrivateKeyB64(payload, dan.id.privateKey, ""),
    );
    const danBundle2Json = JSON.stringify(danBundle2);

    let aliceRoomFpr = "";
    let aliceRoomPub = "";
    const fakeRoomFetch: typeof fetch = (async (input) => {
      const url = new URL(String(input));
      const p = url.pathname.replace(/\/+$/, "");
      const json = (d: unknown, s = 200) =>
        new Response(JSON.stringify(d), { status: s, headers: { "Content-Type": "application/json" } });
      const roomPayload = {
        mode: "dm",
        room_name: "DanR7DM",
        members: [
          { fingerprint: aliceRoomFpr, public_key: aliceRoomPub, role: "member" },
          { fingerprint: dan.fpr, public_key: dan.id.publicKey, bundle: danBundle2Json, role: "member" },
        ],
      };
      if (p === "/health") {
        return json({
          ok: true,
          kind: "pigeon-room",
          protocol: 2,
          mode: "dm",
          room_name: "DanR7DM",
          transport: ["http"],
          storage_ready: true,
        });
      }
      if (p === "/api/challenge") {
        return json({ ok: true, nonce: "nonce_r7_dan_race", expires_at: Date.now() + 60_000 });
      }
      if (p === "/api/join" || p === "/api/auth") {
        return json({ ok: true, token: "tok_r7_dan", room: roomPayload, online: [aliceRoomFpr, dan.fpr], messages: [] });
      }
      if (p === "/api/sync") {
        return json({ ok: true, room: roomPayload, online: [aliceRoomFpr, dan.fpr], messages: [] });
      }
      return json({ error: { code: "not_found" } }, 404);
    }) as typeof fetch;

    const { getStore } = await renderStore(undefined, { roomFetch: fakeRoomFetch });
    await act(async () => {
      await getStore().createIdentity({
        name: "AliceDelR7",
        email: "alice-del-r7@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    aliceRoomFpr = normalizeFpr(getStore().identity!.fingerprint);
    aliceRoomPub = getStore().identity!.publicKey;

    const bobContact = await act(async () => getStore().addContactFromKey(bob.bundleJson, "Bob"));
    // Carol starts as classic PGP so key_lookup tries to upgrade her to BundleV2
    const carolContact = await act(async () => getStore().addContactFromKey(carol.id.publicKey, "Carol"));
    const danContact = await act(async () => getStore().addContactFromKey(dan.bundleJson, "Dan"));
    const { ws, bundle: aliceBundle, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

    // Build Bob's rotated gen-2 DM
    const dmMsgId = randomMsgId();
    const [a, b] = [myFpr, bob.fpr].sort();
    const dmSeal = sealV2("bob-gen2-r7", { fpr: bob.fpr, keyring: bobKr2 }, [{ fpr: myFpr, bundle: aliceBundle }], {
      bundle: bobBundle2,
      ctx: { roomId: `relay-dm:${a}:${b}`, msgId: dmMsgId, recipients: [myFpr] },
    });
    const dmBlocks = splitMessageForNetwork(sealToBytes(dmSeal), DEFAULT_RELAY_BLOCK_LIMITS, {
      msgId: dmMsgId,
    }).map((x) => x.text);

    // Prepare 3 deterministic pause gates for Bob (openSealV2WithActive), Carol (verifyDetachedB64), Dan (inspectPublicKey)
    let hitBob!: () => void;
    const bobReached = new Promise<void>((r) => {
      hitBob = r;
    });
    let releaseBob!: () => void;
    const bobGate = new Promise<void>((r) => {
      releaseBob = r;
    });
    const origOpen = pqSession.openSealV2WithActive;
    let pausedBob = false;
    const openSpy = vi.spyOn(pqSession, "openSealV2WithActive").mockImplementation(async (seal, fpr, senderPub, opts) => {
      if (!pausedBob && normalizeFpr(seal.from) === bob.fpr) {
        pausedBob = true;
        hitBob();
        await bobGate;
      }
      return origOpen(seal, fpr, senderPub, opts);
    });

    let hitCarol!: () => void;
    const carolReached = new Promise<void>((r) => {
      hitCarol = r;
    });
    let releaseCarol!: () => void;
    const carolGate = new Promise<void>((r) => {
      releaseCarol = r;
    });
    const origVerify = pgp.verifyDetachedB64;
    let pausedCarol = false;
    const verifySpy = vi.spyOn(pgp, "verifyDetachedB64").mockImplementation(async (payload, sigB64, pubArmor) => {
      if (!pausedCarol && pubArmor === carol.id.publicKey) {
        pausedCarol = true;
        hitCarol();
        await carolGate;
      }
      return origVerify(payload, sigB64, pubArmor);
    });

    let hitDan!: () => void;
    const danReached = new Promise<void>((r) => {
      hitDan = r;
    });
    let releaseDan!: () => void;
    const danGate = new Promise<void>((r) => {
      releaseDan = r;
    });
    const origInspect = pgp.inspectPublicKey;
    let pausedDan = false;
    const inspectSpy = vi.spyOn(pgp, "inspectPublicKey").mockImplementation(async (armored) => {
      if (!pausedDan && armored === dan.id.publicKey) {
        pausedDan = true;
        hitDan();
        await danGate;
      }
      return origInspect(armored);
    });

    let joinDanP!: Promise<unknown>;
    try {
      act(() => {
        ws.emit({ type: "message", from: bob.fpr, msg_id: dmMsgId, blocks: dmBlocks, queue_id: 760 });
        ws.emit({ type: "key", fingerprint: carol.fpr, public_key: carol.id.publicKey, bundle: carol.bundleJson });
        joinDanP = getStore().joinRoomEndpoint({ url: "https://dm-dan-r7.workers.dev" });
      });
      await Promise.all([bobReached, carolReached, danReached]);

      // Delete all 3 contacts concurrently while all 3 async key/room handlers are suspended!
      ws.drain();
      await act(async () => {
        await getStore().deleteContact(bobContact.id);
        await getStore().deleteContact(carolContact.id);
        await getStore().deleteContact(danContact.id);
      });
      expect(mockDb.db.contacts).toHaveLength(0);

      // Release all 3 paused handlers
      releaseBob();
      releaseCarol();
      releaseDan();
      await act(async () => {
        await joinDanP;
      });
      await new Promise((r) => setTimeout(r, 80));
    } finally {
      openSpy.mockRestore();
      verifySpy.mockRestore();
      inspectSpy.mockRestore();
    }

    // ZERO contacts resurrected!
    expect(mockDb.db.contacts).toHaveLength(0);
    expect(getStore().contacts).toHaveLength(0);

    // ALL THREE retain deletedAt tombstones in encrypted contact sync clock!
    const decClockRaw = await pqSession.decryptLocalStringWithSession(
      null,
      mockDb.db.settings.get("pigeon_contact_sync_clock_v1")!,
      "contact-sync-clock",
      { allowLegacyPlaintext: false },
    );
    const decClock = JSON.parse(decClockRaw) as Record<string, { lastUpdatedAt: number; deletedAt?: number }>;
    expect(decClock[bob.fpr]?.deletedAt).toBeGreaterThan(0);
    expect(decClock[carol.fpr]?.deletedAt).toBeGreaterThan(0);
    expect(decClock[dan.fpr]?.deletedAt).toBeGreaterThan(0);

    // ZERO trailing pigeon-sync-contact(upsert) frames emitted for Bob, Carol, or Dan!
    const upsertFprs: string[] = [];
    for (const frame of ws.sent.filter((f) => f.type === "sync_send")) {
      const msgId = String(frame.msg_id ?? "");
      const { blocks: parsed } = parseBlocks((frame.blocks as string[]).join("\n\n"));
      const asm = assemble(parsed.filter((b) => b.ok && b.msgId === msgId));
      expect(asm.complete && asm.binary).toBeTruthy();
      const seal = parseSeal(asm.binary!);
      const opened = await pqSession.openSealV2WithActive(
        seal,
        myFpr,
        { edPk: aliceBundle.edPk, mldsaPk: aliceBundle.mldsaPk },
        { expectedFrom: myFpr, expectedMsgId: msgId, expectedRoomId: selfSyncRoomId(myFpr), requireRecipients: true },
      );
      const sp = JSON.parse(opened.text) as { kind?: string; action?: string; fingerprint?: string };
      if (sp.kind === "pigeon-sync-contact" && sp.action === "upsert" && sp.fingerprint) {
        upsertFprs.push(normalizeFpr(sp.fingerprint));
      }
    }
    expect(upsertFprs).toEqual([]);

    // Reconnecting room endpoint after Dan is already tombstoned MUST ALSO NOT resurrect Dan!
    act(() => {
      getStore().reconnectRoomEndpoint(getStore().roomEndpoints[0].id);
    });
    await new Promise((r) => setTimeout(r, 80));
    expect(mockDb.db.contacts).toHaveLength(0);
    expect(getStore().contacts).toHaveLength(0);

    // Explicit manual re-add by user (without skipIfTombstoned) still succeeds!
    const manualDan = await act(async () => getStore().addContactFromKey(dan.bundleJson, "DanManual"));
    expect(normalizeFpr(manualDan.fingerprint)).toBe(dan.fpr);
    expect(getStore().contacts).toHaveLength(1);
  }, 15_000);

  it("R7-P2-01: group removal serialized under tombstone lock prevents orphan file_transfers during in-flight manifest 631 AND unlock persists tombstones for ownerless sync-receiving rows", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "AliceGrpR7",
        email: "alice-grp-r7@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });
    const bob = await makePeerWithBundle("BobGrpR7", "bob-grp-r7@example.com");
    const bobContact = await act(async () => getStore().addContactFromKey(bob.bundleJson, "Bob", { skipSync: true }));
    const { ws, bundle, myFpr } = await connectAndAuthRelay(getStore, { deviceCount: 2 });

    // Create live group g_r7_race
    act(() => {
      ws.emit({
        type: "group_state",
        group_id: "g_r7_race",
        name: "RaceGroup",
        creator: myFpr,
        members: [myFpr, bob.fpr],
      });
    });
    await waitFor(() => expect(getStore().groups.some((g) => g.id === "g_r7_race")).toBe(true));

    // Prepare inline group attachment manifest 631 + late chunk 632
    const grpBytes = new Uint8Array(768);
    grpBytes.fill(0x67);
    const grpSha = toHex(sha256(grpBytes));
    const grpFileKey = generateFileKey();
    const grpFileId = generateFileId();
    const grpStorageId = deriveLocalStorageId(myFpr, grpFileId, { conversationKey: "g:g_r7_race" });
    const grpChunk0 = encryptFileChunk({
      fileKey: grpFileKey,
      fileId: grpFileId,
      idx: 0,
      totalChunks: 1,
      fileSha256: grpSha,
      plaintext: grpBytes,
    });
    const grpManifest = await sealSyncBlocks({
      myFpr,
      myBundle: bundle,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-attachment",
        originDeviceId: "sib_grp_r7",
        targetType: "group",
        groupId: "g_r7_race",
        msgId: "IMG-GRP-RACE-R7",
        createdAt: 6100,
        attachment: {
          fileId: grpFileId,
          name: "grp.png",
          mime: "image/png",
          size: grpBytes.length,
          sha256: grpSha,
          totalChunks: 1,
        },
        hasInlineImageSync: true,
        fileKeyB64: b64(grpFileKey),
      },
    });

    // Pause manifest 631 on "msg" encryption AND pause handleGroupState removal on group_delete
    let hitMsgEnc!: () => void;
    const msgEncReached = new Promise<void>((r) => {
      hitMsgEnc = r;
    });
    let releaseMsgEnc!: () => void;
    const msgEncGate = new Promise<void>((r) => {
      releaseMsgEnc = r;
    });
    const origEncrypt = pqSession.encryptLocalStringWithSession;
    let pausedMsg = false;
    const encSpy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (handle, plain, aad) => {
      if (aad === "msg" && !pausedMsg) {
        pausedMsg = true;
        hitMsgEnc();
        await msgEncGate;
      }
      return origEncrypt(handle, plain, aad);
    });

    let hitGroupDel!: () => void;
    const groupDelReached = new Promise<void>((r) => {
      hitGroupDel = r;
    });
    let releaseGroupDel!: () => void;
    const groupDelGate = new Promise<void>((r) => {
      releaseGroupDel = r;
    });
    let pausedGroupDel = false;
    invokeInterceptor = (cmd, args) => {
      if (cmd === "group_delete" && args?.id === "g_r7_race" && !pausedGroupDel) {
        pausedGroupDel = true;
        hitGroupDel();
        return groupDelGate.then(() => mockDb.invoke(cmd, args));
      }
      return null;
    };

    try {
      act(() => {
        ws.emit({
          type: "sync_message",
          from_device_id: "sib_grp_r7",
          msg_id: grpManifest.msgId,
          blocks: grpManifest.blocks,
          queue_id: 631,
        });
      });
      await msgEncReached;

      // Trigger group removal while manifest 631 is paused on "msg" encryption
      act(() => {
        ws.emit({
          type: "group_state",
          group_id: "g_r7_race",
          name: "RaceGroup",
          creator: bob.fpr,
          members: [bob.fpr],
        });
      });
      await groupDelReached;

      // Release "msg" encryption WHILE group_delete is still in flight -> 631 MUST wait on withSyncImgTombstoneWriteLock!
      releaseMsgEnc();
      await new Promise((r) => setTimeout(r, 40));
      expect(mockDb.db.fileTransfers.size).toBe(0);
      expect(mockDb.db.messages.filter((m) => m.groupId === "g_r7_race")).toHaveLength(0);

      // Release group_delete -> group is removed, 631 sees !isOwnerStillAlive(), persists tombstones, writes 0 orphans, and ACKs 631!
      releaseGroupDel();
      await waitFor(() => expect(getStore().groups.some((g) => g.id === "g_r7_race")).toBe(false));
      await waitFor(() => expect(getAckedQueueIds(ws)).toContain(631));
    } finally {
      encSpy.mockRestore();
      invokeInterceptor = null;
    }

    expect(mockDb.db.fileTransfers.size).toBe(0);
    expect(mockDb.db.messages.filter((m) => m.groupId === "g_r7_race")).toHaveLength(0);
    const tombRaw1 = mockDb.db.settings.get("pigeon_sync_img_tombstones_v1");
    expect(tombRaw1).toBeTruthy();
    const tomb1 = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, tombRaw1!, "sync-img-tombstones", { allowLegacyPlaintext: false }),
    ) as Record<string, number>;
    expect(tomb1[grpFileId]).toBeGreaterThan(Date.now());
    expect(tomb1[grpStorageId]).toBeGreaterThan(Date.now());
    expect(tomb1[`sib_grp_r7:${grpFileId}`]).toBeGreaterThan(Date.now());

    // Also seed an ownerless sync-receiving checkpoint (missing group g_orphan_r7) to verify unlock persists its tombstones BEFORE deleting!
    const orphanFileId = generateFileId();
    const orphanStorageId = deriveLocalStorageId(myFpr, orphanFileId, { conversationKey: "g:g_orphan_r7" });
    const orphanKey = generateFileKey();
    const orphanBytes = new Uint8Array(256);
    orphanBytes.fill(0x7a);
    const orphanSha = toHex(sha256(orphanBytes));
    const orphanChunk0 = encryptFileChunk({
      fileKey: orphanKey,
      fileId: orphanFileId,
      idx: 0,
      totalChunks: 1,
      fileSha256: orphanSha,
      plaintext: orphanBytes,
    });
    const encOrphanPayload = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({
        kind: "sync-image",
        originDeviceId: "sib_orphan_r7",
        fileId: orphanFileId,
        localStorageId: orphanStorageId,
        fileKeyB64: b64(orphanKey),
        meta: {
          fileId: orphanFileId,
          name: "orphan.png",
          mime: "image/png",
          size: orphanBytes.length,
          sha256: orphanSha,
          totalChunks: 1,
        },
        receivedChunks: [],
        peerFpr: null,
      }),
      "file-transfer",
    );
    mockDb.db.fileTransfers.set(orphanStorageId, {
      storageId: orphanStorageId,
      fileId: orphanFileId,
      senderFpr: myFpr,
      direction: "out",
      contactId: null,
      groupId: "g_orphan_r7",
      status: "sync-receiving",
      verified: false,
      payload: encOrphanPayload,
      updatedAt: Date.now(),
    });

    // Lock, unlock, reconnect -> orphan checkpoint removed & tombstoned, AND late group chunk 632 + orphan chunk 639 + control 633 ALL ACK!
    act(() => getStore().lock());
    await waitFor(() => expect(getStore().unlocked).toBe(false));
    await act(async () => {
      await getStore().unlock("strong-password-1");
    });
    await waitFor(() => expect(getStore().unlocked).toBe(true));
    expect(mockDb.db.fileTransfers.has(orphanStorageId)).toBe(false);
    const tombRaw2 = mockDb.db.settings.get("pigeon_sync_img_tombstones_v1")!;
    const tomb2 = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, tombRaw2, "sync-img-tombstones", { allowLegacyPlaintext: false }),
    ) as Record<string, number>;
    expect(tomb2[orphanFileId]).toBeGreaterThan(Date.now());
    expect(tomb2[orphanStorageId]).toBeGreaterThan(Date.now());
    expect(tomb2[`sib_orphan_r7:${orphanFileId}`]).toBeGreaterThan(Date.now());

    const { ws: ws2, bundle: bundle2 } = await connectAndAuthRelay(getStore, { deviceCount: 2, bundleRef: bundle });
    const grpLateChunk = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sib_grp_r7",
        fileId: grpFileId,
        storageKey: grpStorageId,
        idx: 0,
        totalChunks: 1,
        fileSha256: grpSha,
        nonceB64: grpChunk0.nonceB64,
        ctB64: grpChunk0.ctB64,
      },
    });
    const orphanLateChunk = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "sib_orphan_r7",
        fileId: orphanFileId,
        storageKey: orphanStorageId,
        idx: 0,
        totalChunks: 1,
        fileSha256: orphanSha,
        nonceB64: orphanChunk0.nonceB64,
        ctB64: orphanChunk0.ctB64,
      },
    });
    const controlMsg = await sealSyncBlocks({
      myFpr,
      myBundle: bundle2,
      payload: {
        v: 1,
        kind: "pigeon-sync-out-msg",
        originDeviceId: "sib_grp_r7",
        targetType: "dm",
        peerFpr: bob.fpr,
        msgId: "CTRL-R7-633",
        text: "control-ok",
        status: "sent",
        createdAt: 6200,
      },
    });
    act(() => {
      ws2.emit({ type: "sync_message", from_device_id: "sib_grp_r7", msg_id: grpLateChunk.msgId, blocks: grpLateChunk.blocks, queue_id: 632 });
      ws2.emit({ type: "sync_message", from_device_id: "sib_orphan_r7", msg_id: orphanLateChunk.msgId, blocks: orphanLateChunk.blocks, queue_id: 639 });
      ws2.emit({ type: "sync_message", from_device_id: "sib_grp_r7", msg_id: controlMsg.msgId, blocks: controlMsg.blocks, queue_id: 633 });
    });
    await waitFor(() => expect(getAckedQueueIds(ws2)).toEqual(expect.arrayContaining([632, 639, 633])));
    expect(mockDb.db.fileTransfers.size).toBe(0);
    expect(mockDb.db.attVerified.size).toBe(0);
    expect(mockDb.db.messages.some((m) => m.contactId === bobContact.id && m.msgId === "CTRL-R7-633")).toBe(true);
  });
});
