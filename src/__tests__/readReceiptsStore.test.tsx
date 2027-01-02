// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { act, cleanup, render, waitFor } from "@testing-library/react";
import { createMockTauriDb } from "./mockTauriDb";
import { StoreProvider, useStore } from "../lib/store";
import * as pgp from "../lib/pgp";
import { encodeReadReceiptPayload } from "../lib/readReceipts";
import { splitMessage } from "../lib/envelope";
import type { WebSocketLike } from "../lib/relay";

let mock = createMockTauriDb();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => mock.invoke(cmd, args),
}));

const pass = "ReadReceipt#2026";
let store: ReturnType<typeof useStore>;
function Probe() {
  store = useStore();
  return null;
}

class FakeRelaySocket implements WebSocketLike {
  static last: FakeRelaySocket | null = null;
  sent: Array<Record<string, unknown>> = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  constructor() {
    FakeRelaySocket.last = this;
  }
  send(data: string) {
    this.sent.push(JSON.parse(data));
  }
  close() {
    this.onclose?.();
  }
  emit(frame: Record<string, unknown>) {
    this.onmessage?.({ data: JSON.stringify(frame) });
  }
}

beforeEach(() => {
  mock = createMockTauriDb();
  localStorage.clear();
  sessionStorage.clear();
  FakeRelaySocket.last = null;
  vi.stubGlobal("WebSocket", FakeRelaySocket);
});

afterEach(async () => {
  cleanup();
  await pgp.lockIdentityAsync().catch(() => {});
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

it("advances only matching contact queued/sent messages on verified read receipt, isolates other contacts, and obeys mutual opt-in", async () => {
  const bobKey = await pgp.generateIdentity({ name: "Bob", email: "b@example.org", passphrase: pass });
  const carolKey = await pgp.generateIdentity({ name: "Carol", email: "c@example.org", passphrase: pass });
  const bobPriv = bobKey.privateKey;
  const bobPub = bobKey.publicKey;
  const bobFpr = bobKey.fingerprint;

  render(<StoreProvider allowInsecureRoomUrls><Probe /></StoreProvider>);
  await waitFor(() => expect(store.ready).toBe(true));

  await act(async () => {
    await store.createIdentity({ name: "Alice", email: "a@example.org", passphrase: pass, curve: "curve25519" });
  });
  const alicePub = store.identity!.publicKey;
  const aliceFpr = store.identity!.fingerprint;

  let bob!: Awaited<ReturnType<typeof store.addContactFromKey>>;
  let carol!: Awaited<ReturnType<typeof store.addContactFromKey>>;
  await act(async () => {
    bob = await store.addContactFromKey(bobPub, "Bob");
    carol = await store.addContactFromKey(carolKey.publicKey, "Carol");
  });

  // Insert outgoing messages across statuses for Bob and Carol directly into mock DB before reload/unlock
  const insertOut = (contactId: number, msgId: string, status: "sent" | "queued" | "failed" | "partial" | "local") => {
    const id = mock.db.nextMsgId++;
    mock.db.messages.push({
      id,
      contactId,
      groupId: null,
      direction: "out",
      body: `body-${msgId}`,
      msgId,
      blocks: ["blk"],
      signatureOk: true,
      status,
      senderFpr: aliceFpr,
      channel: "relay",
      createdAt: 1700000000000 + id,
    });
    return id;
  };
  const idSent = insertOut(bob.id, "M_SENT", "sent");
  const idQueued = insertOut(bob.id, "M_QUEUED", "queued");
  const idFailed = insertOut(bob.id, "M_FAILED", "failed");
  const idPartial = insertOut(bob.id, "M_PARTIAL", "partial");
  const idLocal = insertOut(bob.id, "M_LOCAL", "local");
  const idCarol = insertOut(carol.id, "M_CAROL", "sent");

  // Re-unlock so Store loads those messages into React state cleanly
  act(() => store.lock());
  await act(async () => {
    await store.unlock(pass);
  });

  // Connect fake relay
  act(() => {
    store.connectRelay("wss://relay.example");
  });
  const ws = FakeRelaySocket.last!;
  await act(async () => {
    ws.emit({ type: "hello", server_name: "TestRelay", nonce: "n1" });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "auth")).toBe(true));
    ws.emit({ type: "auth_ok", token: "tok1", queued: 0, device_sync_enabled: true, push_wakeup_enabled: true, push_enabled: false });
  });
  await waitFor(() => expect(store.relayStatus).toBe("online"));

  // Build Bob's encrypted & signed pigeon-read-receipt frame containing ALL 6 msgIds
  const rcptJson = encodeReadReceiptPayload(["M_SENT", "M_QUEUED", "M_FAILED", "M_PARTIAL", "M_LOCAL", "M_CAROL"]);
  const rcptMsgId = "RCPT_FROM_BOB_1";
  const [a, b] = [aliceFpr.toLowerCase(), bobFpr.toLowerCase()].sort();
  const roomId = `relay-dm:${a}:${b}`;
  const encoded = pgp.encodePgpContext({
    text: rcptJson,
    from: bobFpr.toLowerCase(),
    roomId,
    msgId: rcptMsgId,
    recipients: [aliceFpr.toLowerCase()],
    ts: Date.now(),
  });
  const ct = await pgp.encryptAndSignWithKey(encoded, alicePub, bobPriv, pass);
  const blocks = splitMessage(ct, { chunkSize: 1200, msgId: rcptMsgId }).map((blk) => blk.text);

  const beforeBobCount = (store.messages[String(bob.id)] ?? []).length;
  const beforeUnknownCount = (store.messages["unknown"] ?? []).length;

  await act(async () => {
    const report = await store.receivePaste(blocks.join("\n\n"), bob.id);
    expect(report.addedCount).toBe(0);
  });

  const statusOf = (id: number) => mock.db.messages.find((m) => m.id === id)?.status;
  expect(statusOf(idSent)).toBe("read");
  expect(statusOf(idQueued)).toBe("read");
  expect(statusOf(idFailed)).toBe("failed");
  expect(statusOf(idPartial)).toBe("partial");
  expect(statusOf(idLocal)).toBe("local");
  expect(statusOf(idCarol)).toBe("sent");

  // Never inserted into chat or UnknownView
  expect((store.messages[String(bob.id)] ?? []).length).toBe(beforeBobCount);
  expect((store.messages["unknown"] ?? []).length).toBe(beforeUnknownCount);

  // Now verify outgoing read receipt mutual opt-in:
  // Bob sends a real verified relay message "hi alice" (offline paste channel="offline" must NOT leak network read receipts)
  const hiMsgId = "HI_ALICE_1";
  const hiEncoded = pgp.encodePgpContext({
    text: "hi alice",
    from: bobFpr.toLowerCase(),
    roomId,
    msgId: hiMsgId,
    recipients: [aliceFpr.toLowerCase()],
    ts: Date.now(),
  });
  const hiCt = await pgp.encryptAndSignWithKey(hiEncoded, alicePub, bobPriv, pass);
  const hiBlocks = splitMessage(hiCt, { chunkSize: 1200, msgId: hiMsgId }).map((blk) => blk.text);

  act(() => {
    ws.emit({
      type: "message",
      queue_id: 101,
      from: bobFpr.toLowerCase(),
      group_id: null,
      msg_id: hiMsgId,
      blocks: hiBlocks,
      created_at: Date.now(),
    });
  });
  await waitFor(() =>
    expect((store.messages[String(bob.id)] ?? []).some((m) => m.msgId === hiMsgId)).toBe(true),
  );

  // Disable readReceipts -> opening Bob's DM sends ZERO send frames
  ws.sent.length = 0;
  await act(async () => {
    await store.setSetting("readReceipts", false);
    store.setView({ type: "chat", contactId: bob.id });
  });
  await new Promise((r) => setTimeout(r, 800));
  expect(ws.sent.filter((f) => f.type === "send")).toHaveLength(0);

  // Enable readReceipts -> sends encrypted read receipt with ZERO visible outgoing message row added
  const bobCountBeforeSend = (store.messages[String(bob.id)] ?? []).length;
  await act(async () => {
    await store.setSetting("readReceipts", true);
  });
  await waitFor(() => expect(ws.sent.filter((f) => f.type === "send").length).toBe(1), { timeout: 2500 });
  expect((store.messages[String(bob.id)] ?? []).length).toBe(bobCountBeforeSend);

  // P1-5: Re-unlocking and reopening Bob's chat must NOT re-blast read receipts for already-receipted messages
  act(() => store.lock());
  await act(async () => {
    await store.unlock(pass);
  });
  act(() => {
    store.connectRelay("wss://relay.example");
  });
  const ws2 = FakeRelaySocket.last!;
  await act(async () => {
    ws2.emit({ type: "hello", server_name: "TestRelay", nonce: "n2" });
    await waitFor(() => expect(ws2.sent.some((f) => f.type === "auth" || f.type === "resume")).toBe(true));
    ws2.emit({ type: "auth_ok", token: "tok2", queued: 0, device_sync_enabled: true, push_wakeup_enabled: true, push_enabled: false });
  });
  await waitFor(() => expect(store.relayStatus).toBe("online"));
  ws2.sent.length = 0;
  act(() => {
    store.setView({ type: "chat", contactId: bob.id });
  });
  await new Promise((r) => setTimeout(r, 800));
  expect(ws2.sent.filter((f) => f.type === "send")).toHaveLength(0);
}, 30000);

it("P0-1 & P1-7: ACKs relay read receipts after DB persistence, rejects SSRF/failed push saves without poisoning, and syncs offline push clear on reconnect", async () => {
  const bobKey = await pgp.generateIdentity({ name: "Bob2", email: "b2@example.org", passphrase: pass });

  render(<StoreProvider allowInsecureRoomUrls><Probe /></StoreProvider>);
  await waitFor(() => expect(store.ready).toBe(true));

  await act(async () => {
    await store.createIdentity({ name: "Alice2", email: "a2@example.org", passphrase: pass, curve: "curve25519" });
  });
  const alicePub = store.identity!.publicKey;
  const aliceFpr = store.identity!.fingerprint;

  let bob!: Awaited<ReturnType<typeof store.addContactFromKey>>;
  await act(async () => {
    bob = await store.addContactFromKey(bobKey.publicKey, "Bob2");
  });

  const outId = mock.db.nextMsgId++;
  mock.db.messages.push({
    id: outId,
    contactId: bob.id,
    groupId: null,
    direction: "out",
    body: "hello-bob",
    msgId: "M_ACK_TEST",
    blocks: ["blk"],
    signatureOk: true,
    status: "sent",
    senderFpr: aliceFpr,
    channel: "relay",
    createdAt: 1700000005000,
  });

  act(() => store.lock());
  await act(async () => {
    await store.unlock(pass);
  });

  act(() => {
    store.connectRelay("wss://relay.example");
  });
  const ws = FakeRelaySocket.last!;
  await act(async () => {
    ws.emit({ type: "hello", server_name: "TestRelay", nonce: "n_ack_1" });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "auth")).toBe(true));
    ws.emit({ type: "auth_ok", token: "tok_ack_1", queued: 0, device_sync_enabled: true, push_wakeup_enabled: true, push_enabled: false });
  });
  await waitFor(() => expect(store.relayStatus).toBe("online"));

  // Deliver a read receipt OVER THE RELAY WS with queue_id = 42 and assert explicit ACK [42]
  const rcptJson = encodeReadReceiptPayload(["M_ACK_TEST"]);
  const rcptMsgId = "RCPT_RELAY_ACK_1";
  const [a, b] = [aliceFpr.toLowerCase(), bobKey.fingerprint.toLowerCase()].sort();
  const roomId = `relay-dm:${a}:${b}`;
  const encoded = pgp.encodePgpContext({
    text: rcptJson,
    from: bobKey.fingerprint.toLowerCase(),
    roomId,
    msgId: rcptMsgId,
    recipients: [aliceFpr.toLowerCase()],
    ts: Date.now(),
  });
  const ct = await pgp.encryptAndSignWithKey(encoded, alicePub, bobKey.privateKey, pass);
  const blocks = splitMessage(ct, { chunkSize: 1200, msgId: rcptMsgId }).map((blk) => blk.text);

  ws.sent.length = 0;
  await act(async () => {
    ws.emit({
      type: "message",
      from: bobKey.fingerprint.toLowerCase(),
      msg_id: rcptMsgId,
      blocks,
      queue_id: 42,
      queued_at: Date.now(),
    });
  });

  await waitFor(() => expect(mock.db.messages.find((m) => m.id === outId)?.status).toBe("read"));
  await waitFor(
    () =>
      expect(
        ws.sent.some((f) => f.type === "ack" && Array.isArray(f.ids) && (f.ids as number[]).includes(42)),
      ).toBe(true),
    { timeout: 3000 },
  );

  // P1-7a: Frontend blocks SSRF URLs immediately without writing DB or sending over WS
  ws.sent.length = 0;
  const ssrfRes1 = await store.savePushWebhook!("https://127.0.0.1/hook", "bark");
  expect(ssrfRes1.ok).toBe(false);
  const ssrfRes2 = await store.savePushWebhook!("https://[64:ff9b::127.0.0.1]/hook", "bark");
  expect(ssrfRes2.ok).toBe(false);
  expect(ws.sent.filter((f) => f.type === "set_push_webhook")).toHaveLength(0);
  expect(store.pushWebhookUrl).toBe("");

  // P1-7b: If online relay rejects a URL, local state & DB must NOT be poisoned
  const rejectPromise = store.savePushWebhook!("https://api.day.app/rejected-key", "bark");
  await waitFor(() => expect(ws.sent.some((f) => f.type === "set_push_webhook")).toBe(true));
  const rejectFrame = ws.sent.find((f) => f.type === "set_push_webhook")!;
  await act(async () => {
    ws.emit({
      type: "error",
      code: "bad_push_url",
      message: "server rejected",
      op: "set_push_webhook",
      req_id: rejectFrame.req_id,
    });
  });
  const rejRes = await rejectPromise;
  expect(rejRes.ok).toBe(false);
  expect(store.pushWebhookUrl).toBe("");
  expect(mock.db.settings.get("pushWebhookEnc")).toBeUndefined();

  // P1-7c: Offline deletion syncs set_push_webhook(null) on reconnect when server still reports push_enabled: true
  ws.sent.length = 0;
  const okPromise = store.savePushWebhook!("https://api.day.app/valid-key", "bark");
  await waitFor(() => expect(ws.sent.some((f) => f.type === "set_push_webhook")).toBe(true));
  const okFrame = ws.sent.find((f) => f.type === "set_push_webhook")!;
  await act(async () => {
    ws.emit({ type: "push_webhook_ok", req_id: okFrame.req_id, enabled: true, kind: "bark" });
  });
  expect((await okPromise).ok).toBe(true);
  expect(store.pushWebhookUrl).toBe("https://api.day.app/valid-key");

  // Disconnect -> clear offline -> reconnect to server that still has push_enabled: true
  act(() => {
    store.disconnectRelay();
  });
  await waitFor(() => expect(store.relayStatus).toBe("disconnected"));
  let clrOffline!: Awaited<ReturnType<NonNullable<typeof store.savePushWebhook>>>;
  await act(async () => {
    clrOffline = await store.savePushWebhook!(null, "bark");
  });
  expect(clrOffline.ok).toBe(true);
  expect(store.pushWebhookUrl).toBe("");

  act(() => {
    store.connectRelay("wss://relay.example");
  });
  const ws3 = FakeRelaySocket.last!;
  await act(async () => {
    ws3.emit({ type: "hello", server_name: "TestRelay", nonce: "n_ack_3" });
    await waitFor(() => expect(ws3.sent.some((f) => f.type === "auth" || f.type === "resume")).toBe(true));
    ws3.emit({
      type: "auth_ok",
      token: "tok_ack_3",
      queued: 0,
      device_sync_enabled: true,
      push_wakeup_enabled: true,
      push_enabled: true,
      push_kind: "bark",
    });
  });
  await waitFor(() =>
    expect(ws3.sent.some((f) => f.type === "set_push_webhook" && f.url === null)).toBe(true),
  );
}, 30000);
