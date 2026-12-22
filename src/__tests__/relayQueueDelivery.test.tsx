// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, waitFor } from "@testing-library/react";
import { createMockTauriDb } from "./mockTauriDb";

const mockDb = createMockTauriDb();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => mockDb.invoke(cmd, args),
}));

vi.mock("../lib/platform", () => ({
  copyText: vi.fn(),
  openExternalUrl: vi.fn(),
  pasteText: vi.fn(),
}));

import { StoreProvider, useStore } from "../lib/store";
import * as pgp from "../lib/pgp";
import { buildSignedBundle, createKeyring, normalizeFpr, type BundleV2 } from "../lib/bundle";
import { sealV2 } from "../lib/seal";
import { sealToBytes } from "../lib/km";
import { splitMessage } from "../lib/envelope";
import type { WebSocketLike } from "../lib/relay";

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

function makeSealedRelayBlocks(params: {
  sender: Awaited<ReturnType<typeof makePeerWithBundle>>;
  recipientFpr: string;
  recipientBundle: BundleV2;
  text: string;
  msgId: string;
  roomId: string;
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
    },
  );
  const bytes = sealToBytes(seal);
  return splitMessage(bytes, { msgId: params.msgId }).map((b) => b.text);
}

beforeEach(() => {
  mockDb.reset();
  pgp.lockIdentity();
  vi.clearAllMocks();
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("中继离线排队消息补钥/待群重放与送达回执", () => {
  it("接收方上线冲刷时本地缺发送者联系人：暂存并去重 key_lookup，回包后按 FIFO 自动重放解密并 ACK", async () => {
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
        name: "test",
        email: "test@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });

    await act(async () => {
      getStore().connectRelay("wss://demo-relay.workers.dev", "sec-1");
    });
    const ws = sockets[0];
    await act(async () => {
      ws.emit({ type: "hello", server_name: "密鸽私人中继", nonce: "n1" });
    });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "auth")).toBe(true));

    const testFpr = normalizeFpr(getStore().identity!.fingerprint);
    const authFrame = ws.sent.find((f) => f.type === "auth")!;
    const testBundle = JSON.parse(String(authFrame.bundle)) as BundleV2;
    const rId = dmRoomId(alice.fpr, testFpr);
    const blocks1 = makeSealedRelayBlocks({
      sender: alice,
      recipientFpr: testFpr,
      recipientBundle: testBundle,
      text: "第一条排队消息",
      msgId: "QUEUED01",
      roomId: rId,
    });
    const blocks2 = makeSealedRelayBlocks({
      sender: alice,
      recipientFpr: testFpr,
      recipientBundle: testBundle,
      text: "第二条排队消息",
      msgId: "QUEUED02",
      roomId: rId,
    });

    // 上线后中继同步下发 auth_ok + 两条离线排队消息（此时 test 本地尚未添加 Alice！）
    await act(async () => {
      ws.emit({ type: "auth_ok", token: "tok-1", queued: 2, discoverable: true, directory_enabled: true });
      ws.emit({ type: "message", from: alice.fpr, group_id: null, msg_id: "QUEUED01", blocks: blocks1, queue_id: 11 });
      ws.emit({ type: "message", from: alice.fpr, group_id: null, msg_id: "QUEUED02", blocks: blocks2, queue_id: 12 });
    });

    // 必须只发一次去重后的 key_lookup，且尚未提前 ACK
    await waitFor(() => {
      const lookups = ws.sent.filter((f) => f.type === "key_lookup" && f.fingerprint === alice.fpr);
      expect(lookups.length).toBe(1);
    });
    expect(ws.sent.some((f) => f.type === "ack")).toBe(false);

    // 服务端返回 Alice 公钥与 v2 密钥束 -> 自动加联系人 + 按 FIFO 重放解密两条消息 + ACK [11, 12]
    await act(async () => {
      ws.emit({ type: "key", fingerprint: alice.fpr, public_key: alice.id.publicKey, bundle: alice.bundleJson });
    });

    await waitFor(() => {
      const contact = getStore().contacts.find((c) => normalizeFpr(c.fingerprint) === alice.fpr);
      expect(contact).toBeDefined();
      const msgs = getStore().messages[String(contact!.id)] ?? [];
      expect(msgs.map((m) => m.body)).toEqual(["第一条排队消息", "第二条排队消息"]);
    });

    await waitFor(() => {
      const ackIds = ws.sent
        .filter((f) => f.type === "ack")
        .flatMap((f) => (f.ids as number[]) ?? []);
      expect(ackIds).toEqual(expect.arrayContaining([11, 12]));
    });
  }, 60000);

  it("接收方仅有旧版纯 PGP 联系人收到 SealV2 离线消息：自动补拉密钥束升级后立即重放解密并 ACK", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const alice = await makePeerWithBundle("AliceLegacy", "al@example.com");
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "test",
        email: "test@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
      // 仅添加 Alice 的纯 PGP 公钥（无 BundleV2）
      await getStore().addContactFromKey(alice.id.publicKey, "AliceLegacy");
    });

    await act(async () => {
      getStore().connectRelay("wss://demo-relay.workers.dev", "sec-1");
    });
    const ws = sockets[0];
    await act(async () => {
      ws.emit({ type: "hello", server_name: "密鸽私人中继", nonce: "n2" });
    });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "auth")).toBe(true));

    const testFpr = normalizeFpr(getStore().identity!.fingerprint);
    const authFrame = ws.sent.find((f) => f.type === "auth")!;
    const testBundle = JSON.parse(String(authFrame.bundle)) as BundleV2;
    const blocks = makeSealedRelayBlocks({
      sender: alice,
      recipientFpr: testFpr,
      recipientBundle: testBundle,
      text: "抗量子升级后可读的排队消息",
      msgId: "UPGRADE01",
      roomId: dmRoomId(alice.fpr, testFpr),
    });

    await act(async () => {
      ws.emit({ type: "auth_ok", token: "tok-2", queued: 1, discoverable: true, directory_enabled: true });
      ws.emit({ type: "message", from: alice.fpr, group_id: null, msg_id: "UPGRADE01", blocks, queue_id: 21 });
    });

    await waitFor(() => {
      expect(ws.sent.some((f) => f.type === "key_lookup" && f.fingerprint === alice.fpr)).toBe(true);
    });
    expect(ws.sent.some((f) => f.type === "ack")).toBe(false);

    await act(async () => {
      ws.emit({ type: "key", fingerprint: alice.fpr, public_key: alice.id.publicKey, bundle: alice.bundleJson });
    });

    await waitFor(() => {
      const contact = getStore().contacts.find((c) => normalizeFpr(c.fingerprint) === alice.fpr);
      const msgs = getStore().messages[String(contact!.id)] ?? [];
      expect(msgs.map((m) => m.body)).toEqual(["抗量子升级后可读的排队消息"]);
    });

    await waitFor(() => {
      const ackIds = ws.sent.filter((f) => f.type === "ack").flatMap((f) => (f.ids as number[]) ?? []);
      expect(ackIds).toContain(21);
    });
  }, 60000);

  it("群聊离线消息早于 group_state 落库与成员 key_lookup 到达：乱序到达自动重放解密并 ACK", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const alice = await makePeerWithBundle("AliceGroup", "ag@example.com");
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "test",
        email: "test@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });

    await act(async () => {
      getStore().connectRelay("wss://demo-relay.workers.dev", "sec-1");
    });
    const ws = sockets[0];
    await act(async () => {
      ws.emit({ type: "hello", server_name: "密鸽私人中继", nonce: "n3" });
    });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "auth")).toBe(true));

    const testFpr = normalizeFpr(getStore().identity!.fingerprint);
    const authFrame = ws.sent.find((f) => f.type === "auth")!;
    const testBundle = JSON.parse(String(authFrame.bundle)) as BundleV2;
    const gid = "g_race01";
    const blocks = makeSealedRelayBlocks({
      sender: alice,
      recipientFpr: testFpr,
      recipientBundle: testBundle,
      text: "群聊排队消息竞态恢复",
      msgId: "GRPRACE1",
      roomId: `relay-group:${gid}`,
    });

    // 先到 message（群与发送者均未落库），再到 key，最后才到 group_state
    await act(async () => {
      ws.emit({ type: "auth_ok", token: "tok-3", queued: 1, discoverable: true, directory_enabled: true });
      ws.emit({ type: "message", from: alice.fpr, group_id: gid, msg_id: "GRPRACE1", blocks, queue_id: 31 });
    });

    await waitFor(() => {
      expect(ws.sent.some((f) => f.type === "key_lookup" && f.fingerprint === alice.fpr)).toBe(true);
    });
    await act(async () => {
      ws.emit({ type: "key", fingerprint: alice.fpr, public_key: alice.id.publicKey, bundle: alice.bundleJson });
    });
    // key 先返回但 group_state 尚未到：仍未 ACK、不报错
    expect(ws.sent.some((f) => f.type === "ack")).toBe(false);

    await act(async () => {
      ws.emit({
        type: "group_state",
        group_id: gid,
        name: "竞态测试群",
        creator: alice.fpr,
        members: [alice.fpr, testFpr],
      });
    });

    await waitFor(() => {
      const msgs = getStore().messages[gid] ?? [];
      expect(msgs.map((m) => m.body)).toEqual(["群聊排队消息竞态恢复"]);
    });
    await waitFor(() => {
      const ackIds = ws.sent.filter((f) => f.type === "ack").flatMap((f) => (f.ids as number[]) ?? []);
      expect(ackIds).toContain(31);
    });
  }, 60000);

  it("安全隔离：断连/重连或查钥返回空时绝不跨连接重放/ACK，也不陷入无限查钥循环", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const alice = await makePeerWithBundle("AliceGhost", "ghost@example.com");
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "test",
        email: "test@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
    });

    await act(async () => {
      getStore().connectRelay("wss://demo-relay.workers.dev", "sec-1");
    });
    const ws1 = sockets[0];
    await act(async () => {
      ws1.emit({ type: "hello", server_name: "密鸽私人中继", nonce: "n4" });
    });
    await waitFor(() => expect(ws1.sent.some((f) => f.type === "auth")).toBe(true));

    const testFpr = normalizeFpr(getStore().identity!.fingerprint);
    const authFrame = ws1.sent.find((f) => f.type === "auth")!;
    const testBundle = JSON.parse(String(authFrame.bundle)) as BundleV2;
    const blocks = makeSealedRelayBlocks({
      sender: alice,
      recipientFpr: testFpr,
      recipientBundle: testBundle,
      text: "不应跨连接重放",
      msgId: "STALE001",
      roomId: dmRoomId(alice.fpr, testFpr),
    });

    // 1. key_lookup 返回 null：清理暂存、提示一次、零循环、不 ACK
    await act(async () => {
      ws1.emit({ type: "auth_ok", token: "tok-4", queued: 1, discoverable: true, directory_enabled: true });
      ws1.emit({ type: "message", from: alice.fpr, group_id: null, msg_id: "STALE001", blocks, queue_id: 41 });
    });
    await waitFor(() => expect(ws1.sent.filter((f) => f.type === "key_lookup").length).toBe(1));
    await act(async () => {
      ws1.emit({ type: "key", fingerprint: alice.fpr, public_key: null, bundle: null });
    });
    await waitFor(() => {
      expect(getStore().toasts.some((t) => t.kind === "error" && /未能获取有效|未获取到有效/.test(t.text))).toBe(true);
    });
    expect(ws1.sent.filter((f) => f.type === "key_lookup").length).toBe(1);
    expect(ws1.sent.some((f) => f.type === "ack")).toBe(false);

    // 2. 再次收到消息进入缓冲后立即断开并重连到 ws2：旧缓冲必须被清空，即使之后手动添加 Alice 也绝不能向 ws2 发送旧 queue_id=42 的 ACK！
    await act(async () => {
      ws1.emit({ type: "message", from: alice.fpr, group_id: null, msg_id: "STALE001", blocks, queue_id: 42 });
    });
    await act(async () => {
      getStore().disconnectRelay();
      getStore().connectRelay("wss://demo-relay.workers.dev", "sec-1");
    });
    const ws2 = sockets[1];
    await act(async () => {
      ws2.emit({ type: "hello", server_name: "密鸽私人中继", nonce: "n5" });
    });
    await waitFor(() => expect(ws2.sent.some((f) => f.type === "resume" || f.type === "auth")).toBe(true));
    await act(async () => {
      ws2.emit({ type: "auth_ok", token: "tok-4", queued: 0, discoverable: true, directory_enabled: true });
      await getStore().addContactFromKey(alice.bundleJson, "AliceGhost");
    });
    await new Promise((r) => setTimeout(r, 80));
    expect(ws2.sent.some((f) => f.type === "ack")).toBe(false);
    const ghostContact = getStore().contacts.find((c) => normalizeFpr(c.fingerprint) === alice.fpr)!;
    expect(getStore().messages[String(ghostContact.id)] ?? []).toHaveLength(0);
  }, 60000);

  it("发送方：queued 消息收到 delivered 回执后立刻变为 sent（且校验目标与原状态），send 明确报错立刻标 failed", async () => {
    const sockets: FakeSocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeSocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const bob = await makePeerWithBundle("BobPeer", "bob@example.com");
    const other = await makePeerWithBundle("OtherPeer", "other@example.com");
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "alice",
        email: "alice@example.com",
        passphrase: "strong-password-1",
        curve: "curve25519",
      });
      await getStore().addContactFromKey(bob.bundleJson, "BobPeer");
      await getStore().addContactFromKey(other.bundleJson, "OtherPeer");
    });

    await act(async () => {
      getStore().connectRelay("wss://demo-relay.workers.dev", "sec-1");
    });
    const ws = sockets[0];
    await act(async () => {
      ws.emit({ type: "hello", server_name: "密鸽私人中继", nonce: "n6" });
    });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "auth")).toBe(true));
    await act(async () => {
      ws.emit({ type: "auth_ok", token: "tok-6", queued: 0, discoverable: true, directory_enabled: true });
    });
    await waitFor(() => expect(getStore().relayStatus).toBe("online"));

    const bobContact = getStore().contacts.find((c) => normalizeFpr(c.fingerprint) === bob.fpr)!;
    await act(async () => {
      await getStore().sendMessage(bobContact, "先排队再送达");
    });

    const sentFrame = ws.sent.find((f) => f.type === "send" && f.to === bob.fpr)!;
    const msgId = String(sentFrame.msg_id);
    await act(async () => {
      ws.emit({ type: "sent_ack", msg_id: msgId, to: bob.fpr, queued: true });
    });
    await waitFor(() => {
      const m = (getStore().messages[String(bobContact.id)] ?? []).find((x) => x.msgId === msgId);
      expect(m?.status).toBe("queued");
    });

    // 目标不匹配的 delivered 回执不得误改 Bob 的消息状态
    await act(async () => {
      ws.emit({ type: "delivered", msg_id: msgId, to: other.fpr });
    });
    expect(
      (getStore().messages[String(bobContact.id)] ?? []).find((x) => x.msgId === msgId)?.status,
    ).toBe("queued");

    // 匹配目标的 delivered 回执将 queued 更新为 sent，并落库
    await act(async () => {
      ws.emit({ type: "delivered", msg_id: msgId, to: bob.fpr });
    });
    await waitFor(() => {
      const m = (getStore().messages[String(bobContact.id)] ?? []).find((x) => x.msgId === msgId);
      expect(m?.status).toBe("sent");
    });
    const dbRows = (await mockDb.invoke("messages_list", { contactId: bobContact.id })) as Array<{
      msgId: string;
      status: string;
    }>;
    expect(dbRows.find((r) => r.msgId === msgId)?.status).toBe("sent");

    // 发送到未注册账号返回 target_unknown_account 时必须立即标为 failed（不等 15 秒超时）
    const otherContact = getStore().contacts.find((c) => normalizeFpr(c.fingerprint) === other.fpr)!;
    await act(async () => {
      await getStore().sendMessage(otherContact, "未注册账号测试");
    });
    const sentErrFrame = ws.sent.find((f) => f.type === "send" && f.to === other.fpr)!;
    const errMsgId = String(sentErrFrame.msg_id);
    await act(async () => {
      ws.emit({
        type: "error",
        code: "target_unknown_account",
        message: "对方未在此中继注册",
        op: "send",
        msg_id: errMsgId,
        target: other.fpr,
      });
    });
    await waitFor(() => {
      const m = (getStore().messages[String(otherContact.id)] ?? []).find((x) => x.msgId === errMsgId);
      expect(m?.status).toBe("failed");
    });
  }, 60000);
});
