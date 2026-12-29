// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { act, cleanup, render, waitFor } from "@testing-library/react";
import { createMockTauriDb } from "./mockTauriDb";
import { StoreProvider, useStore } from "../lib/store";
import * as pgp from "../lib/pgp";
import { splitMessage } from "../lib/envelope";
import type { WebSocketLike } from "../lib/relay";

let mock = createMockTauriDb();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => mock.invoke(cmd, args),
}));

const pass = "PresenceStore#2026";
let store: ReturnType<typeof useStore>;
function Probe() {
  store = useStore();
  return null;
}

class FakeRelaySocket implements WebSocketLike {
  static all: FakeRelaySocket[] = [];
  sent: Array<Record<string, unknown>> = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;
  constructor() {
    FakeRelaySocket.all.push(this);
  }
  send(data: string) {
    this.sent.push(JSON.parse(data));
  }
  close() {
    this.closed = true;
    this.onclose?.();
  }
  emit(frame: Record<string, unknown>) {
    this.onmessage?.({ data: JSON.stringify(frame) });
  }
  presenceFrames() {
    return this.sent.filter((f) => f.type === "presence");
  }
}

beforeEach(() => {
  mock = createMockTauriDb();
  localStorage.clear();
  sessionStorage.clear();
  FakeRelaySocket.all = [];
  vi.stubGlobal("WebSocket", FakeRelaySocket);
});

afterEach(async () => {
  cleanup();
  vi.useRealTimers();
  await pgp.lockIdentityAsync().catch(() => {});
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

async function waitUntil(pred: () => boolean, realSetTimeout: typeof setTimeout, timeoutMs = 10_000) {
  const start = performance.now();
  while (!pred()) {
    if (performance.now() - start > timeoutMs) {
      throw new Error("waitUntil timed out");
    }
    await new Promise<void>((resolve) => {
      realSetTimeout(resolve, 10);
    });
  }
}

async function buildSignedRelayMessage(params: {
  alicePub: string;
  aliceFpr: string;
  bobPriv: string;
  bobFpr: string;
  msgId: string;
  text: string;
  signedTs: number;
}) {
  const [a, b] = [params.aliceFpr.toLowerCase(), params.bobFpr.toLowerCase()].sort();
  const roomId = `relay-dm:${a}:${b}`;
  const encoded = pgp.encodePgpContext({
    text: params.text,
    from: params.bobFpr.toLowerCase(),
    roomId,
    msgId: params.msgId,
    recipients: [params.aliceFpr.toLowerCase()],
    ts: params.signedTs,
  });
  const ct = await pgp.encryptAndSignWithKey(encoded, params.alicePub, params.bobPriv, pass);
  return splitMessage(ct, { chunkSize: 1200, msgId: params.msgId }).map((blk) => blk.text);
}

it("rechecks presence quickly after reconnect, refreshes on live verified message only, ignores late/queued messages, enforces privacy, fences old sockets, and cleans timers on lock/disconnect", async () => {
  const bobKey = await pgp.generateIdentity({ name: "Bob", email: "b@example.org", passphrase: pass });
  const strangerKey = await pgp.generateIdentity({ name: "Stranger", email: "s@example.org", passphrase: pass });

  const view = render(<StoreProvider allowInsecureRoomUrls><Probe /></StoreProvider>);
  await waitFor(() => expect(store.ready).toBe(true));

  await act(async () => {
    await store.createIdentity({ name: "Alice", email: "a@example.org", passphrase: pass, curve: "curve25519" });
  });
  const alicePub = store.identity!.publicKey;
  const aliceFpr = store.identity!.fingerprint.toLowerCase();
  const bobFpr = bobKey.fingerprint.toLowerCase();
  const strangerFpr = strangerKey.fingerprint.toLowerCase();

  let bob!: Awaited<ReturnType<typeof store.addContactFromKey>>;
  await act(async () => {
    bob = await store.addContactFromKey(bobKey.publicKey, "Bob");
  });

  // Pre-encrypt messages before switching to fake timers so PGP crypto runs cleanly under real timers
  const baseTs = Date.now();
  const queuedBlocks = await buildSignedRelayMessage({
    alicePub,
    aliceFpr,
    bobPriv: bobKey.privateKey,
    bobFpr,
    msgId: "M_QUEUED_OLD",
    text: "queued before reconnect",
    signedTs: baseTs - 30_000,
  });
  const spoofedCreatedAtBlocks = await buildSignedRelayMessage({
    alicePub,
    aliceFpr,
    bobPriv: bobKey.privateKey,
    bobFpr,
    msgId: "M_SPOOFED_CREATED_AT",
    text: "old signed message with fresh server created_at",
    signedTs: baseTs - 20_000,
  });
  const liveMsg1Time = baseTs + 20_000;
  const liveBlocks1 = await buildSignedRelayMessage({
    alicePub,
    aliceFpr,
    bobPriv: bobKey.privateKey,
    bobFpr,
    msgId: "M_LIVE_1",
    text: "live message 1",
    signedTs: liveMsg1Time,
  });
  const liveBlocks2 = await buildSignedRelayMessage({
    alicePub,
    aliceFpr,
    bobPriv: bobKey.privateKey,
    bobFpr,
    msgId: "M_LIVE_2",
    text: "live message 2",
    signedTs: liveMsg1Time + 100,
  });
  const liveBlocks3 = await buildSignedRelayMessage({
    alicePub,
    aliceFpr,
    bobPriv: bobKey.privateKey,
    bobFpr,
    msgId: "M_LIVE_3",
    text: "live message 3 after online",
    signedTs: liveMsg1Time + 2_000,
  });

  // Use fake timers while keeping real async promises/microtasks functional
  const realSetTimeout = globalThis.setTimeout;
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval", "Date"] });
  vi.setSystemTime(baseTs);

  // Connect relay socket #1
  act(() => {
    store.connectRelay("wss://relay.example");
  });
  const ws1 = FakeRelaySocket.all[0];
  await act(async () => {
    ws1.emit({ type: "hello", server_name: "Relay1", nonce: "n1" });
    await waitUntil(() => ws1.sent.some((f) => f.type === "auth" || f.type === "register"), realSetTimeout);
    ws1.emit({ type: "register_ok", token: "tok1", queued: 0 });
  });
  expect(store.relayStatus).toBe("online");
  expect(ws1.presenceFrames()).toHaveLength(1);
  expect(ws1.presenceFrames()[0].fprs).toEqual([bobFpr]);

  // Privacy: onPresence filters out stranger and self fingerprints; query only includes known contacts
  act(() => {
    ws1.emit({ type: "presence", online: [strangerFpr, aliceFpr] });
  });
  expect(store.onlineFprs).toEqual([]);

  // Short reconnect burst recheck fires at t=1.5s, 4.5s, 10s (catching peer reconnecting shortly after us)
  await act(async () => {
    await vi.advanceTimersByTimeAsync(1_500);
  });
  expect(ws1.presenceFrames()).toHaveLength(2);

  await act(async () => {
    await vi.advanceTimersByTimeAsync(3_000);
  });
  expect(ws1.presenceFrames()).toHaveLength(3);
  act(() => {
    ws1.emit({ type: "presence", online: [bobFpr.toUpperCase(), strangerFpr, aliceFpr] });
  });
  expect(store.onlineFprs).toEqual([bobFpr]);
  expect(store.isOnline(bobFpr)).toBe(true);

  // Reconnect with socket #2; ws1 is now stale
  act(() => {
    store.connectRelay("wss://relay2.example");
  });
  const ws2 = FakeRelaySocket.all[1];
  expect(store.onlineFprs).toEqual([]);
  await act(async () => {
    ws2.emit({ type: "hello", server_name: "Relay2", nonce: "n2" });
    await waitUntil(() => ws2.sent.some((f) => f.type === "auth" || f.type === "register"), realSetTimeout);
    ws2.emit({ type: "register_ok", token: "tok2", queued: 0 });
  });
  expect(ws2.presenceFrames()).toHaveLength(1);

  // Late frame from old ws1 must not update onlineFprs
  act(() => {
    ws1.emit({ type: "presence", online: [bobFpr] });
  });
  expect(store.onlineFprs).toEqual([]);

  // Advance past ws2's reconnect burst (t=20s) with Bob offline
  await act(async () => {
    await vi.advanceTimersByTimeAsync(20_000);
  });
  const framesAfterBurst = ws2.presenceFrames().length;
  expect(framesAfterBurst).toBe(4);
  expect(store.onlineFprs).toEqual([]);

  // Queued old message (both created_at and signedTs old) -> NEVER marks Bob online, sends 0 extra presence frames
  await act(async () => {
    ws2.emit({
      type: "message",
      from: bobFpr,
      group_id: null,
      msg_id: "M_QUEUED_OLD",
      blocks: queuedBlocks,
      queue_id: 1,
      created_at: baseTs - 30_000,
    });
    await waitUntil(
      () => mock.db.messages.some((m) => m.msgId === "M_QUEUED_OLD"),
      realSetTimeout,
    );
  });
  expect(store.onlineFprs).toEqual([]);
  expect(ws2.presenceFrames()).toHaveLength(framesAfterBurst);

  // Old signed message with relay-spoofed fresh created_at -> still NOT treated as online evidence
  await act(async () => {
    ws2.emit({
      type: "message",
      from: bobFpr,
      group_id: null,
      msg_id: "M_SPOOFED_CREATED_AT",
      blocks: spoofedCreatedAtBlocks,
      queue_id: 2,
      created_at: Date.now(),
    });
    await waitUntil(
      () => mock.db.messages.some((m) => m.msgId === "M_SPOOFED_CREATED_AT"),
      realSetTimeout,
    );
  });
  expect(store.onlineFprs).toEqual([]);
  expect(ws2.presenceFrames()).toHaveLength(framesAfterBurst);

  // Live verified message while Bob is offline-marked -> triggers 1 throttled presence refresh, still does NOT fabricate onlineFprs
  await act(async () => {
    ws2.emit({
      type: "message",
      from: bobFpr,
      group_id: null,
      msg_id: "M_LIVE_1",
      blocks: liveBlocks1,
      queue_id: 3,
      created_at: liveMsg1Time,
    });
    await waitUntil(() => ws2.presenceFrames().length === framesAfterBurst + 1, realSetTimeout);
  });
  expect(store.onlineFprs).toEqual([]);

  // Rapid second live message is throttled (no immediate extra frame)
  vi.setSystemTime(liveMsg1Time + 100);
  await act(async () => {
    ws2.emit({
      type: "message",
      from: bobFpr,
      group_id: null,
      msg_id: "M_LIVE_2",
      blocks: liveBlocks2,
      queue_id: 4,
      created_at: liveMsg1Time + 100,
    });
    await waitUntil(
      () => mock.db.messages.some((m) => m.msgId === "M_LIVE_2"),
      realSetTimeout,
    );
  });
  expect(ws2.presenceFrames()).toHaveLength(framesAfterBurst + 1);

  // Relay confirms Bob is online -> cancels obsolete trailing refresh and updates UI state
  act(() => {
    ws2.emit({ type: "presence", online: [bobFpr] });
  });
  expect(store.onlineFprs).toEqual([bobFpr]);
  await act(async () => {
    await vi.advanceTimersByTimeAsync(2_000);
  });
  expect(ws2.presenceFrames()).toHaveLength(framesAfterBurst + 1);

  // Live message when Bob is already online sends 0 extra frames
  await act(async () => {
    ws2.emit({
      type: "message",
      from: bobFpr,
      group_id: null,
      msg_id: "M_LIVE_3",
      blocks: liveBlocks3,
      queue_id: 5,
      created_at: liveMsg1Time + 2_000,
    });
    await waitUntil(
      () => mock.db.messages.some((m) => m.msgId === "M_LIVE_3"),
      realSetTimeout,
    );
  });
  expect(ws2.presenceFrames()).toHaveLength(framesAfterBurst + 1);

  // Deleting contact immediately prunes Bob from onlineFprs
  await act(async () => {
    await store.deleteContact(bob.id);
  });
  expect(store.onlineFprs).toEqual([]);

  // Lock clears timers and state; advancing time emits zero frames
  act(() => {
    store.lock();
  });
  expect(store.onlineFprs).toEqual([]);
  const sentBeforeIdle = ws2.presenceFrames().length;
  await act(async () => {
    await vi.advanceTimersByTimeAsync(120_000);
  });
  expect(ws2.presenceFrames()).toHaveLength(sentBeforeIdle);

  view.unmount();
});
