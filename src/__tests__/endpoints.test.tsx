// @vitest-environment jsdom
// 端到端多端点集成测试：StoreProvider + EndpointManager + Serverless RoomEngine（含 PQ BundleV2 自动同步与消息加解密）
import React from "react";
import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { act, cleanup, render, waitFor } from "@testing-library/react";
import { createMockTauriDb } from "./mockTauriDb";
import { MemoryRoomStore, RoomEngine, RoomError, authPayload, parseRoomConfig } from "../../pigeon-room/core/src/index";
import * as openpgp from "openpgp";
import { buildSignedBundle, createKeyring } from "../lib/bundle";
import { sealV2 } from "../lib/seal";
import { sealToBytes } from "../lib/km";
import { randomMsgId, splitMessage } from "../lib/envelope";
import * as pgp from "../lib/pgp";
import { tauri } from "../lib/db";

let activeMock = createMockTauriDb();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => activeMock.invoke(cmd, args),
}));

import { StoreProvider, useStore } from "../lib/store";

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function createFetchForEngines(routes: Record<string, RoomEngine>): typeof fetch {
  return (async (input, init) => {
    const url = new URL(String(input));
    const engine = routes[url.origin];
    if (!engine) return jsonResp({ error: { code: "not_found", message: "not found" } }, 404);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = (init?.method ?? "GET").toUpperCase();
    const headers = new Headers(init?.headers);
    const auth = headers.get("Authorization") ?? "";
    const token = auth.toLowerCase().startsWith("bearer ") ? auth.slice(7).trim() : "";
    const body = init?.body ? JSON.parse(String(init.body)) : {};

    try {
      if (method === "GET" && path === "/health") {
        return jsonResp(engine.health({ roomScope: url.origin, storageReady: true }));
      }
      if (path === "/api/challenge") return jsonResp(await engine.issueChallenge());
      if (path === "/api/join") {
        return jsonResp(await engine.join(body, { peekQueue: true, expectedScope: url.origin }));
      }
      if (path === "/api/auth") {
        return jsonResp(await engine.auth(body, { peekQueue: true, expectedScope: url.origin }));
      }
      if (path === "/api/send") {
        const fpr = await engine.authenticateToken(token);
        return jsonResp(await engine.send(fpr, body));
      }
      if (path === "/api/sync") {
        const fpr = await engine.authenticateToken(token);
        return jsonResp(await engine.sync(fpr, body));
      }
      if (path === "/api/ack") {
        const fpr = await engine.authenticateToken(token);
        return jsonResp(await engine.ack(fpr, body.queue_ids ?? []));
      }
      if (path === "/api/leave") {
        const fpr = await engine.authenticateToken(token);
        return jsonResp(await engine.leave(fpr));
      }
      return jsonResp({ error: { code: "not_found", message: "not found" } }, 404);
    } catch (e) {
      if (e instanceof RoomError) {
        return jsonResp({ error: { code: e.code, message: e.message } }, e.httpStatus);
      }
      return jsonResp({ error: { code: "internal", message: String(e) } }, 500);
    }
  }) as typeof fetch;
}

async function preRegisterPeer(engine: RoomEngine, name: string, secret: string, opts?: { legacyV1Only?: boolean }) {
  const { privateKey, publicKey } = await openpgp.generateKey({
    type: "curve25519",
    userIDs: [{ name, email: `${name}@test` }],
    format: "armored",
  });
  const priv = await openpgp.readPrivateKey({ armoredKey: privateKey });
  const pub = await openpgp.readKey({ armoredKey: publicKey });
  const fpr = pub.getFingerprint().toLowerCase();
  const keyring = createKeyring();
  const bundle = opts?.legacyV1Only
    ? null
    : await buildSignedBundle(
        { pgpPublic: publicKey, pgpFpr: fpr, keyring },
        (payload) => pgp.signDetachedWithPrivateKeyB64(payload, privateKey, ""),
      );
  const ch = await engine.issueChallenge();
  const sig = (await openpgp.sign({
    message: await openpgp.createMessage({ binary: authPayload("pigeon-room-join", fpr, ch.nonce) }),
    signingKeys: priv,
    detached: true,
    format: "binary",
  })) as Uint8Array;
  let bin = "";
  for (let i = 0; i < sig.length; i++) bin += String.fromCharCode(sig[i]);
  const res = await engine.join({
    fingerprint: fpr,
    public_key: publicKey,
    bundle: bundle ? JSON.stringify(bundle) : null,
    sig_b64: btoa(bin),
    nonce: ch.nonce,
    secret,
  });
  if ("status" in res) throw new Error("expected member join result");
  return { fpr, token: res.token, keyring, publicKey, privateKey, bundle };
}

describe("StoreProvider multi-endpoint serverless rooms", () => {
  beforeEach(() => {
    activeMock = createMockTauriDb();
    pgp.lockIdentity();
    localStorage.clear();
  });

  afterEach(() => {
    cleanup();
    pgp.lockIdentity();
  });

  it("joins both a DM room and a Group room simultaneously, auto-syncs PQ bundles, and routes E2EE messages per endpoint", async () => {
    const dmEngine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "dm", ROOM_NAME: "与苏映雪私聊", ROOM_SECRET: "dm-sec" }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });
    const grpEngine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "group", ROOM_NAME: "架构讨论群", ROOM_SECRET: "grp-sec" }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });

    const bob = await preRegisterPeer(dmEngine, "苏映雪", "dm-sec");
    const chen = await preRegisterPeer(grpEngine, "陈默", "grp-sec");

    const fakeFetch = createFetchForEngines({
      "https://dm-bob.vercel.app": dmEngine,
      "https://grp-arch.vercel.app": grpEngine,
    });

    let ctx!: ReturnType<typeof useStore>;
    function Harness() {
      ctx = useStore();
      return null;
    }

    const { unmount } = render(
      <StoreProvider roomFetch={fakeFetch}>
        <Harness />
      </StoreProvider>,
    );

    await waitFor(() => expect(ctx.ready).toBe(true));

    await act(async () => {
      await ctx.createIdentity({ name: "林川", email: "lc@test", passphrase: "", curve: "curve25519" });
    });

    // 1. 加入独立 DM 房间 -> 自动同步苏映雪的 PQ 密钥束并绑定 contactId
    await act(async () => {
      await ctx.joinRoomEndpoint({ url: "https://dm-bob.vercel.app", secret: "dm-sec" });
    });

    await waitFor(() => {
      expect(ctx.contacts.some((c) => c.fingerprint === bob.fpr)).toBe(true);
      expect(ctx.roomEndpoints[0]?.contactId).not.toBeNull();
    });

    const bobContact = ctx.contacts.find((c) => c.fingerprint === bob.fpr)!;
    expect(ctx.endpointForContact(bobContact.id)?.url).toBe("https://dm-bob.vercel.app");

    // 2. 向苏映雪发消息 -> 经独立 DM 端点加密投递到 dmEngine，苏映雪 sync 收到密文块
    await act(async () => {
      await ctx.sendMessage(bobContact, "这是经独立 Vercel 私聊节点发出的抗量子消息");
    });

    await waitFor(async () => {
      const count = await dmEngine.sync(bob.fpr);
      if (count.messages.length > 0) {
        expect(count.messages[0].blocks.length).toBeGreaterThan(0);
      }
      expect(count.messages.length).toBeGreaterThan(0);
    });

    // 3. 同时加入独立 Group 房间 -> 自动创建本地群并同步陈默公钥 -> 群发经 grpEngine 路由
    await act(async () => {
      await ctx.joinRoomEndpoint({ url: "https://grp-arch.vercel.app", secret: "grp-sec" });
    });

    await waitFor(() => {
      const ep = ctx.roomEndpoints.find((e) => e.url === "https://grp-arch.vercel.app");
      expect(ep?.groupId).toBeTruthy();
      const grp = ctx.groups.find((g) => g.id === ep?.groupId);
      expect(grp?.members).toContain(chen.fpr);
      expect(ctx.contacts.some((c) => c.fingerprint === chen.fpr)).toBe(true);
    });

    const grpEp = ctx.roomEndpoints.find((e) => e.url === "https://grp-arch.vercel.app")!;
    const grp = ctx.groups.find((g) => g.id === grpEp.groupId)!;

    await act(async () => {
      await ctx.sendGroupMessage(grp, "独立 Serverless 群聊消息测试");
    });

    await waitFor(async () => {
      const synced = await grpEngine.sync(chen.fpr);
      expect(synced.messages.length).toBeGreaterThan(0);
    });

    unmount();
  }, 30000);

  it("P0-5 & P0-3 & P1-11: 首条离线消息入房即达不丢失并 ACK；冒充/跨房重放拒绝；混合群 v2 成员 PGP 验签通过", async () => {
    const dmEngine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "dm", ROOM_NAME: "首条离线测试", ROOM_SECRET: "first-sec" }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });
    const dmRotatedEngine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "dm", ROOM_NAME: "首包测试改址", ROOM_SECRET: "rotated-sec" }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });
    const grpEngine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "group", ROOM_NAME: "混合群测试", ROOM_SECRET: "mix-sec" }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });
    const bob = await preRegisterPeer(dmEngine, "BobFirst", "first-sec");
    const v1Member = await preRegisterPeer(grpEngine, "LegacyV1", "mix-sec", { legacyV1Only: true });
    const v2Sender = await preRegisterPeer(grpEngine, "ModernV2", "mix-sec");

    const fakeFetch = createFetchForEngines({
      "https://dm-first.vercel.app": dmEngine,
      "https://dm-first-rotated.vercel.app": dmRotatedEngine,
      "https://grp-mix.vercel.app": grpEngine,
    });

    let ctx!: ReturnType<typeof useStore>;
    function Harness() {
      ctx = useStore();
      return null;
    }
    const { unmount } = render(
      <StoreProvider roomFetch={fakeFetch}>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(ctx.ready).toBe(true));
    await act(async () => {
      await ctx.createIdentity({ name: "AliceMain", email: "am@test", passphrase: "", curve: "curve25519" });
    });

    // 先让 Alice 加入 DM 房间一次再离开放入离线消息（或直接在 Bob 侧构造给 Alice 的离线消息）
    await act(async () => {
      await ctx.joinRoomEndpoint({ url: "https://dm-first.vercel.app", secret: "first-sec" });
    });
    await waitFor(() => expect(ctx.contacts.some((c) => c.fingerprint === bob.fpr)).toBe(true));
    const aliceMemberSnap = (await dmEngine.buildSnapshot()).room.members.find(
      (m) => m.fingerprint === ctx.identity!.fingerprint,
    )!;
    const aliceBundle = JSON.parse(aliceMemberSnap.bundle!);

    // 模拟重连新设备（清空本地 contacts，仅保留身份）验证 P0-5：同步快照 + 首条离线消息同批到达时不丢信！
    await act(async () => {
      await ctx.deleteContact(ctx.contacts.find((c) => c.fingerprint === bob.fpr)!.id);
      await ctx.removeRoomEndpoint(ctx.roomEndpoints[0].id, { leaveServer: false });
    });
    expect(ctx.contacts).toHaveLength(0);

    // Bob 在 Alice 离线时发一条合法上下文绑定消息
    const firstMsgId = randomMsgId();
    const firstSeal = sealV2(
      "这是首条离线消息，绝不能丢失！",
      { fpr: bob.fpr, keyring: bob.keyring },
      [{ fpr: ctx.identity!.fingerprint, bundle: aliceBundle }],
      {
        bundle: bob.bundle!,
        ctx: {
          roomId: "room:https://dm-first.vercel.app",
          msgId: firstMsgId,
          recipients: [ctx.identity!.fingerprint],
        },
      },
    );
    const firstBlocks = splitMessage(sealToBytes(firstSeal), { msgId: firstMsgId }).map((b) => b.text);
    await dmEngine.send(bob.fpr, { msg_id: firstMsgId, blocks: firstBlocks });

    // 同时投递一条跨房间重放的恶意消息（roomId 指向别的房间）→ 必须被拒绝，不进入正常会话（P0-3）
    const replayId = randomMsgId();
    const replaySeal = sealV2(
      "跨房间重放攻击消息",
      { fpr: bob.fpr, keyring: bob.keyring },
      [{ fpr: ctx.identity!.fingerprint, bundle: aliceBundle }],
      {
        bundle: bob.bundle!,
        ctx: {
          roomId: "room:https://evil-other-room.vercel.app",
          msgId: replayId,
          recipients: [ctx.identity!.fingerprint],
        },
      },
    );
    await dmEngine.send(bob.fpr, {
      msg_id: replayId,
      blocks: splitMessage(sealToBytes(replaySeal), { msgId: replayId }).map((b) => b.text),
    });

    // Alice 加入房间 → 顺序同步 Bob 联系人后再解封首条消息，首条合法消息成功入库且 ACK，重放消息被拒！
    await act(async () => {
      await ctx.joinRoomEndpoint({ url: "https://dm-first.vercel.app", secret: "first-sec" });
    });
    await waitFor(
      () => {
        const bobC = ctx.contacts.find((c) => c.fingerprint === bob.fpr);
        expect(bobC).toBeDefined();
        const msgs = ctx.messages[String(bobC!.id)] ?? [];
        expect(msgs.some((m) => m.body === "这是首条离线消息，绝不能丢失！" && m.signatureOk)).toBe(true);
      },
      { timeout: 6000 },
    );
    const bobC = ctx.contacts.find((c) => c.fingerprint === bob.fpr)!;
    const dmMsgs = ctx.messages[String(bobC.id)] ?? [];
    expect(dmMsgs.some((m) => m.body === "跨房间重放攻击消息")).toBe(false);
    // 确认合法首条消息已被客户端显式 ACK 删除出服务端队列
    await waitFor(async () => {
      const remaining = await dmEngine.sync(ctx.identity!.fingerprint);
      expect(remaining.messages.some((m) => m.msg_id === firstMsgId)).toBe(false);
    });

    // P1-11: 加入混合群（含 v1 成员 + v2 发送者）→ v2 发送者通过经典 PGP 降级群发，Alice 用提取后的 bundle.pgp 成功验签！
    await act(async () => {
      await ctx.joinRoomEndpoint({ url: "https://grp-mix.vercel.app", secret: "mix-sec" });
    });
    const mixEp = ctx.roomEndpoints.find((e) => e.url === "https://grp-mix.vercel.app")!;
    await waitFor(() => {
      const grp = ctx.groups.find((g) => g.id === mixEp.groupId);
      expect(grp?.members).toContain(v1Member.fpr);
      expect(grp?.members).toContain(v2Sender.fpr);
    });

    // v2Sender 用自己的 PGP 私钥签发带上下文的经典 PGP 群消息给 Alice + v1Member
    const mixMsgId = randomMsgId();
    const mixPayload = pgp.encodePgpContext({
      text: "混合群降级 PGP 验签测试成功",
      from: v2Sender.fpr,
      roomId: "room:https://grp-mix.vercel.app",
      msgId: mixMsgId,
      recipients: [ctx.identity!.fingerprint, v1Member.fpr],
    });
    const v2PrivKey = await openpgp.readPrivateKey({ armoredKey: v2Sender.privateKey });
    const alicePubObj = await openpgp.readKey({ armoredKey: ctx.identity!.publicKey });
    const v1PubObj = await openpgp.readKey({ armoredKey: v1Member.publicKey });
    const encBin = (await openpgp.encrypt({
      message: await openpgp.createMessage({ text: mixPayload }),
      encryptionKeys: [alicePubObj, v1PubObj],
      signingKeys: v2PrivKey,
      format: "binary",
    })) as Uint8Array;
    const mixBlocks = splitMessage(encBin, { msgId: mixMsgId }).map((b) => b.text);
    await grpEngine.send(v2Sender.fpr, { msg_id: mixMsgId, blocks: mixBlocks });

    await waitFor(
      () => {
        const gMsgs = ctx.messages[mixEp.groupId!] ?? [];
        expect(
          gMsgs.some((m) => m.body === "混合群降级 PGP 验签测试成功" && m.signatureOk && m.senderFpr === v2Sender.fpr),
        ).toBe(true);
      },
      { timeout: 6000 },
    );

    // Round-3 I-5: Online standalone room DM endpoint URL changes mid-messageAdd (after sealing with old roomContextId) ->
    // MUST abort sending over the new endpoint URL and mark failed rather than sending mismatched roomContextId or stamping new version!
    const dmEpLive = ctx.roomEndpoints.find((e) => e.url === "https://dm-first.vercel.app")!;
    await waitFor(() => expect(ctx.roomRuntimes[dmEpLive.id]?.status).toBe("online"));
    const sendSpyEngine = vi.spyOn(dmEngine, "send");
    const sendSpyRotated = vi.spyOn(dmRotatedEngine, "send");
    const origMsgAddI5 = tauri.messageAdd;
    const msgAddHook = vi.spyOn(tauri, "messageAdd").mockImplementationOnce(async (...args) => {
      const saved = await origMsgAddI5(...args);
      // Mutate endpoint URL & revision while messageAdd is returning (after sealing with dm-first.vercel.app)
      await ctx.updateRoomEndpoint(dmEpLive.id, { url: "https://dm-first-rotated.vercel.app", secret: "rotated-sec" });
      return saved;
    });
    await act(async () => {
      await ctx.sendMessage(bobC, "mid-seal-url-change-abort", dmEpLive.id);
    });
    msgAddHook.mockRestore();
    // Stale ciphertext sealed for dm-first MUST NOT have been sent over either old or mutated endpoint, and status MUST be "failed"
    expect(sendSpyEngine).not.toHaveBeenCalled();
    expect(sendSpyRotated).not.toHaveBeenCalled();
    await waitFor(() => {
      const m = (ctx.messages[String(bobC.id)] ?? []).find((x) => x.body === "mid-seal-url-change-abort");
      expect(m?.status).toBe("failed");
    });
    sendSpyEngine.mockRestore();
    sendSpyRotated.mockRestore();

    unmount();
  }, 60000);
});
