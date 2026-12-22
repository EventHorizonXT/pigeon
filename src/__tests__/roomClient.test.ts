import { describe, expect, it } from "vitest";
import * as pgp from "../lib/pgp";
import { RoomClient, probeRoomEndpoint } from "../lib/roomClient";
import type { WebSocketLike } from "../lib/relay";
import {
  MemoryRoomStore,
  RoomEngine,
  RoomError,
  parseRoomConfig,
  type RoomSnapshot,
  type WireMessage,
} from "../../pigeon-room/core/src/index";

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function createHttpRoomFetch(engine: RoomEngine): typeof fetch {
  return (async (input, init) => {
    const url = new URL(String(input));
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = (init?.method ?? "GET").toUpperCase();
    const headers = new Headers(init?.headers);
    const auth = headers.get("Authorization") ?? "";
    const token = auth.toLowerCase().startsWith("bearer ") ? auth.slice(7).trim() : "";
    const body = init?.body ? JSON.parse(String(init.body)) : {};

    try {
      if (method === "GET" && path === "/health") {
        return jsonRes(engine.health({ roomScope: url.origin, storageReady: true }));
      }
      if (path === "/api/challenge") {
        return jsonRes(await engine.issueChallenge());
      }
      if (path === "/api/join") {
        return jsonRes(await engine.join(body, { peekQueue: true, expectedScope: url.origin }));
      }
      if (path === "/api/auth") {
        return jsonRes(await engine.auth(body, { peekQueue: true, expectedScope: url.origin }));
      }
      if (path === "/api/send") {
        const fpr = await engine.authenticateToken(token);
        return jsonRes(await engine.send(fpr, body));
      }
      if (path === "/api/sync") {
        const fpr = await engine.authenticateToken(token);
        return jsonRes(await engine.sync(fpr, body));
      }
      if (path === "/api/ack") {
        const fpr = await engine.authenticateToken(token);
        return jsonRes(await engine.ack(fpr, body.queue_ids ?? []));
      }
      if (path === "/api/leave") {
        const fpr = await engine.authenticateToken(token);
        return jsonRes(await engine.leave(fpr));
      }
      return jsonRes({ error: { code: "not_found", message: "not found" } }, 404);
    } catch (e) {
      if (e instanceof RoomError) {
        return jsonRes({ error: { code: e.code, message: e.message } }, e.httpStatus);
      }
      return jsonRes({ error: { code: "internal", message: String(e) } }, 500);
    }
  }) as typeof fetch;
}

class FakeWsRoomHub {
  readonly engine: RoomEngine;
  private sockets = new Map<WebSocketLike, { nonce: string; fpr: string | null }>();

  constructor(secret = "") {
    this.engine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "dm", ROOM_NAME: "CF WS 房间", ROOM_SECRET: secret }),
      store: new MemoryRoomStore(),
      transports: ["ws", "http"],
      live: {
        deliverMessage: (recipientFpr: string, msg: WireMessage) => {
          let ok = false;
          for (const [ws, meta] of this.sockets.entries()) {
            if (meta.fpr === recipientFpr) {
              ws.onmessage?.({ data: JSON.stringify({ type: "message", ...msg }) });
              ok = true;
            }
          }
          return ok;
        },
        broadcastRoomState: (room: RoomSnapshot, online: string[], excludeFpr?: string) => {
          for (const [ws, meta] of this.sockets.entries()) {
            if (meta.fpr && meta.fpr !== excludeFpr) {
              ws.onmessage?.({ data: JSON.stringify({ type: "room_state", room, online }) });
            }
          }
        },
        listLiveOnlineFprs: () => {
          const out: string[] = [];
          for (const meta of this.sockets.values()) if (meta.fpr) out.push(meta.fpr);
          return out;
        },
      },
    });
  }

  createSocket(): WebSocketLike {
    const meta: { nonce: string; fpr: string | null } = { nonce: "", fpr: null };
    const ws: WebSocketLike = {
      onopen: null,
      onmessage: null,
      onclose: null,
      onerror: null,
      close: () => {
        this.sockets.delete(ws);
        ws.onclose?.();
      },
      send: (raw: string) => {
        const frame = JSON.parse(raw) as Record<string, unknown>;
        void (async () => {
          try {
            if (frame.type === "join") {
              const res = await this.engine.join(
                {
                  fingerprint: String(frame.fingerprint),
                  public_key: String(frame.public_key),
                  bundle: (frame.bundle as string | null) ?? null,
                  sig_b64: String(frame.sig_b64),
                  nonce: meta.nonce,
                  secret: (frame.secret as string | null) ?? null,
                  auth_v: frame.auth_v === 2 ? 2 : undefined,
                  room_scope: typeof frame.room_scope === "string" ? frame.room_scope : undefined,
                },
                { peekQueue: true, expectedScope: "https://dm.workers.dev" },
              );
              meta.fpr = res.fingerprint;
              if ("status" in res) {
                ws.onmessage?.({ data: JSON.stringify({ type: "join_pending", ...res }) });
                return;
              }
              ws.onmessage?.({
                data: JSON.stringify({ type: "join_ok", token: res.token, room: res.room, online: res.online, queued: res.queued }),
              });
              for (const m of res.messages ?? []) {
                ws.onmessage?.({ data: JSON.stringify({ type: "message", ...m }) });
              }
            } else if (frame.type === "auth") {
              const res = await this.engine.auth(
                {
                  fingerprint: String(frame.fingerprint),
                  bundle: (frame.bundle as string | null) ?? null,
                  sig_b64: String(frame.sig_b64),
                  nonce: meta.nonce,
                  auth_v: frame.auth_v === 2 ? 2 : undefined,
                  room_scope: typeof frame.room_scope === "string" ? frame.room_scope : undefined,
                },
                { peekQueue: true, expectedScope: "https://dm.workers.dev" },
              );
              meta.fpr = res.fingerprint;
              ws.onmessage?.({
                data: JSON.stringify({ type: "auth_ok", token: res.token, room: res.room, online: res.online, queued: res.queued }),
              });
            } else if (frame.type === "send" && meta.fpr) {
              const res = await this.engine.send(meta.fpr, {
                msg_id: String(frame.msg_id),
                blocks: frame.blocks as string[],
              });
              ws.onmessage?.({ data: JSON.stringify({ type: "sent_ack", ...res }) });
            } else if (frame.type === "ack" && meta.fpr) {
              const res = await this.engine.ack(meta.fpr, (frame.queue_ids as string[]) ?? []);
              ws.onmessage?.({ data: JSON.stringify({ type: "ack_ok", ...res }) });
            } else if (frame.type === "leave" && meta.fpr) {
              const res = await this.engine.leave(meta.fpr);
              meta.fpr = null;
              ws.onmessage?.({ data: JSON.stringify({ type: "left", room: res.room }) });
            }
          } catch (e) {
            if (e instanceof RoomError) {
              const nextCh = !meta.fpr ? await this.engine.issueChallenge() : null;
              if (nextCh) meta.nonce = nextCh.nonce;
              ws.onmessage?.({
                data: JSON.stringify({
                  type: "error",
                  code: e.code,
                  message: e.message,
                  ...(nextCh ? { nonce: nextCh.nonce } : {}),
                }),
              });
            }
          }
        })();
      },
    };
    this.sockets.set(ws, meta);
    queueMicrotask(async () => {
      const ch = await this.engine.issueChallenge();
      meta.nonce = ch.nonce;
      ws.onopen?.();
      ws.onmessage?.({
        data: JSON.stringify({
          type: "hello",
          room_name: "CF WS 房间",
          mode: "dm",
          requires_secret: this.engine.config.roomSecret !== null,
          nonce: ch.nonce,
        }),
      });
    });
    return ws;
  }
}

async function waitFor(pred: () => boolean, timeoutMs = 4000): Promise<void> {
  const start = Date.now();
  while (!pred()) {
    if (Date.now() - start > timeoutMs) throw new Error("waitFor timeout");
    await new Promise((r) => setTimeout(r, 15));
  }
}

describe("RoomClient (WS + HTTP transports)", () => {
  it("probes /health and communicates end-to-end over Vercel HTTP transport", async () => {
    const engine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "dm", ROOM_NAME: "Vercel 房间", ROOM_SECRET: "vc-123" }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });
    const fakeFetch = createHttpRoomFetch(engine);

    const health = await probeRoomEndpoint("https://dm.vercel.app", fakeFetch);
    expect(health.mode).toBe("dm");
    expect(health.transports).toEqual(["http"]);
    expect(health.requiresSecret).toBe(true);

    const alice = await pgp.generateIdentity({ name: "Alice", email: "a@test" });
    const bob = await pgp.generateIdentity({ name: "Bob", email: "b@test" });

    // Alice joins over HTTP
    await pgp.unlockIdentity(alice.privateKey, "");
    let aliceToken: string | null = null;
    let aliceStatus = "disconnected";
    let ackedMsg = "";
    const clientA = new RoomClient({
      url: "https://dm.vercel.app",
      secret: "vc-123",
      fetchImpl: fakeFetch,
      pollIntervalMs: 50,
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => null,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      getToken: () => aliceToken,
      setToken: (t) => {
        aliceToken = t || null;
      },
      handlers: {
        onStatus: (s) => {
          aliceStatus = s;
        },
        onSentAck: (msgId) => {
          ackedMsg = msgId;
        },
      },
    });

    clientA.connect();
    await waitFor(() => aliceStatus === "online");
    expect(aliceToken).toBeTruthy();
    clientA.disconnect();

    // Bob joins over HTTP
    await pgp.unlockIdentity(bob.privateKey, "");
    let bobToken: string | null = null;
    let bobStatus = "disconnected";
    const receivedByBob: Array<{ from: string; msgId: string; blocks: string[] }> = [];
    const clientB = new RoomClient({
      url: "https://dm.vercel.app",
      secret: "vc-123",
      fetchImpl: fakeFetch,
      pollIntervalMs: 40,
      identity: {
        getPgpPublicKey: () => bob.publicKey,
        getBundle: () => null,
        getFingerprint: () => bob.fingerprint,
        canSign: () => true,
      },
      getToken: () => bobToken,
      setToken: (t) => {
        bobToken = t || null;
      },
      handlers: {
        onStatus: (s) => {
          bobStatus = s;
        },
        onMessage: (from, msgId, blocks) => {
          receivedByBob.push({ from, msgId, blocks });
        },
      },
    });
    clientB.connect();
    await waitFor(() => bobStatus === "online");

    // Alice reconnects with cached token and sends a block
    await pgp.unlockIdentity(alice.privateKey, "");
    aliceStatus = "disconnected";
    clientA.connect();
    await waitFor(() => aliceStatus === "online");
    expect(clientA.send("M_HTTP_1", ["BLOCK_1"])).toBe(true);
    await waitFor(() => ackedMsg === "M_HTTP_1");
    await waitFor(() => receivedByBob.length === 1);
    expect(receivedByBob[0]).toEqual({ from: alice.fingerprint, msgId: "M_HTTP_1", blocks: ["BLOCK_1"] });

    clientA.disconnect();
    clientB.disconnect();
  });

  it("connects over Cloudflare WebSocket transport and halts on fatal bad_secret", async () => {
    const hub = new FakeWsRoomHub("ws-secret");
    const fakeFetch = createHttpRoomFetch(hub.engine);
    const alice = await pgp.generateIdentity({ name: "AliceWS", email: "aws@test" });
    await pgp.unlockIdentity(alice.privateKey, "");

    // Wrong secret triggers fatal error status
    let errCode = "";
    let status = "disconnected";
    const badClient = new RoomClient({
      url: "https://dm.workers.dev",
      secret: "wrong",
      fetchImpl: fakeFetch,
      socketFactory: () => hub.createSocket(),
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => null,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      getToken: () => null,
      setToken: () => {},
      handlers: {
        onStatus: (s) => {
          status = s;
        },
        onError: (code) => {
          errCode = code;
        },
      },
    });
    badClient.connect();
    await waitFor(() => errCode === "bad_secret");
    expect(status).toBe("error");
    badClient.disconnect();

    // Correct secret succeeds on WS
    let okStatus = "disconnected";
    let memberCount = 0;
    const goodClient = new RoomClient({
      url: "https://dm.workers.dev",
      secret: "ws-secret",
      fetchImpl: fakeFetch,
      socketFactory: () => hub.createSocket(),
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => null,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      getToken: () => null,
      setToken: () => {},
      handlers: {
        onStatus: (s) => {
          okStatus = s;
        },
        onRoomState: (st) => {
          memberCount = st.members.length;
        },
      },
    });
    goodClient.connect();
    await waitFor(() => okStatus === "online" && memberCount === 1);
    expect(goodClient.transport).toBe("ws");
    goodClient.disconnect();
  });

  it("P1-7, P1-8, P1-19: WS 连续异步失败自动降级 HTTP；disconnect 后晚到响应不复活；拒绝 HTML 200 假成功", async () => {
    const engine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "dm", ROOM_NAME: "Fallback 房间", ROOM_SECRET: "fb-sec" }),
      store: new MemoryRoomStore(),
      transports: ["ws", "http"],
    });
    const baseFetch = createHttpRoomFetch(engine);
    const alice = await pgp.generateIdentity({ name: "AliceFB", email: "afb@test" });
    await pgp.unlockIdentity(alice.privateKey, "");

    // 1. P1-7: WS 每次异步立即关闭 → 连续 2 次后自动切为 HTTP 上线
    let wsOpens = 0;
    let status = "disconnected";
    let token: string | null = null;
    const client = new RoomClient({
      url: "https://fb.workers.dev",
      secret: "fb-sec",
      fetchImpl: baseFetch,
      pollIntervalMs: 500,
      wsHandshakeTimeoutMs: 200,
      socketFactory: () => {
        wsOpens += 1;
        const ws: WebSocketLike = {
          onopen: null,
          onmessage: null,
          onclose: null,
          onerror: null,
          send: () => {},
          close: () => {},
        };
        setTimeout(() => ws.onclose?.(), 10);
        return ws;
      },
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => null,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      getToken: () => token,
      setToken: (t) => {
        token = t || null;
      },
      handlers: {
        onStatus: (s) => {
          status = s;
        },
      },
    });
    client.connect();
    await waitFor(() => status === "online", 5000);
    expect(wsOpens).toBe(2);
    expect(client.transport).toBe("http");

    // 2. P1-8: disconnect 后不再跳回 online
    client.disconnect();
    expect(client.status).toBe("disconnected");
    await new Promise((r) => setTimeout(r, 80));
    expect(client.status).toBe("disconnected");

    // 3. P1-19: 当 /api/send 被 SW 错误回落返回 200 text/html 时，必须触发 onSendError 而绝不视为成功
    let sendErrCode = "";
    let sentAckCalled = false;
    const htmlHijackFetch: typeof fetch = (async (input, init) => {
      if (String(input).endsWith("/api/send")) {
        return new Response("<!doctype html><html><body>cached shell</body></html>", {
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        });
      }
      return baseFetch(input, init);
    }) as typeof fetch;

    let st2 = "disconnected";
    const client2 = new RoomClient({
      url: "https://fb.workers.dev",
      secret: "fb-sec",
      fetchImpl: htmlHijackFetch,
      pollIntervalMs: 500,
      socketFactory: () => {
        throw new Error("force http");
      },
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => null,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      getToken: () => token,
      setToken: (t) => {
        token = t || null;
      },
      handlers: {
        onStatus: (s) => {
          st2 = s;
        },
        onSentAck: () => {
          sentAckCalled = true;
        },
        onSendError: (_id, code) => {
          sendErrCode = code;
        },
      },
    });
    client2.connect();
    await waitFor(() => st2 === "online");
    client2.send("M_HTML_1", ["B1"]);
    await waitFor(() => sendErrCode !== "");
    expect(sendErrCode).toBe("invalid_response");
    expect(sentAckCalled).toBe(false);
    client2.disconnect();
  });

  it("P1-2 & P1-9: 令牌失效时先走签名 auth（兼容口令轮换）；离线 leave 拒绝静默成功", async () => {
    const store = new MemoryRoomStore();
    const engineOldSecret = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "dm", ROOM_NAME: "轮换测试", ROOM_SECRET: "old-secret" }),
      store,
      transports: ["http"],
    });
    const alice = await pgp.generateIdentity({ name: "AliceAuth", email: "aa@test" });
    await pgp.unlockIdentity(alice.privateKey, "");

    // 先用 old-secret 加入
    let token: string | null = null;
    let status = "disconnected";
    const c1 = new RoomClient({
      url: "https://rot.vercel.app",
      secret: "old-secret",
      fetchImpl: createHttpRoomFetch(engineOldSecret),
      pollIntervalMs: 500,
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => null,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      getToken: () => token,
      setToken: (t) => {
        token = t || null;
      },
      handlers: {
        onStatus: (s) => {
          status = s;
        },
      },
    });
    c1.connect();
    await waitFor(() => status === "online");
    c1.disconnect();

    // 管理员轮换了 ROOM_SECRET 为 new-secret，且客户端旧 token 失效 -> 客户端应先走 auth 成功上线
    const engineRotatedSecret = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "dm", ROOM_NAME: "轮换测试", ROOM_SECRET: "new-secret" }),
      store,
      transports: ["http"],
    });
    token = "expired-invalid-token";
    status = "disconnected";
    const c2 = new RoomClient({
      url: "https://rot.vercel.app",
      secret: "old-secret", // 旧口令已失效
      fetchImpl: createHttpRoomFetch(engineRotatedSecret),
      pollIntervalMs: 500,
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => null,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      getToken: () => token,
      setToken: (t) => {
        token = t || null;
      },
      handlers: {
        onStatus: (s) => {
          status = s;
        },
      },
    });
    c2.connect();
    await waitFor(() => status === "online");
    expect(token).not.toBe("expired-invalid-token");
    c2.disconnect();

    // P1-9: 离线时 leave() 必须抛错而不静默清空令牌
    const offlineClient = new RoomClient({
      url: "https://rot.vercel.app",
      fetchImpl: (async () => {
        throw new Error("network down");
      }) as typeof fetch,
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => null,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      getToken: () => token,
      setToken: (t) => {
        token = t || null;
      },
      handlers: {},
    });
    await expect(offlineClient.leave(500)).rejects.toThrow();
    expect(token).toBeTruthy();
  });

  it("NEW5-P2-01: HTTP 后续分页携带 online_omitted=true 时保留缓存的在线成员数，真正的空 online 列表仍正常清空缓存", async () => {
    const alice = await pgp.generateIdentity({ name: "Alice", email: "a@p2.test" });
    await pgp.unlockIdentity(alice.privateKey, "");

    const allMembers = [
      { fingerprint: alice.fingerprint, public_key: alice.publicKey, bundle: null, joined_at: 1000, updated_at: 1000 },
      ...Array.from({ length: 127 }, (_, i) => ({
        fingerprint: (i + 1).toString(16).padStart(40, "a"),
        public_key: `PUB_${i}`,
        bundle: null,
        joined_at: 1000 + i,
        updated_at: 1000 + i,
      })),
    ];
    const allOnline = allMembers.map((m) => m.fingerprint);

    let syncCall = 0;
    const fakeFetch: typeof fetch = async (input) => {
      const url = new URL(typeof input === "string" ? input : input.toString());
      if (url.pathname === "/health") {
        return new Response(
          JSON.stringify({
            ok: true,
            kind: "pigeon-room",
            protocol: 2,
            mode: "group",
            room_name: "Presence Group",
            max_members: 128,
            transport: ["http"],
            requires_secret: false,
            storage_ready: true,
            room_scope: "https://presence.vercel.app",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.pathname === "/api/sync") {
        syncCall += 1;
        if (syncCall === 1) {
          // 首页返回全部 128 名在线成员 + has_more=true，触发 drainAdditionalHttpPages
          return new Response(
            JSON.stringify({
              room: { mode: "group", name: "Presence Group", max_members: 128, members: allMembers },
              online: allOnline,
              messages: [],
              has_more: true,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (syncCall === 2) {
          // 续页：紧贴预算启用 online_omitted=true + members_omitted=true + online=[]
          return new Response(
            JSON.stringify({
              room: { mode: "group", name: "Presence Group", max_members: 128, members: [] },
              online: [],
              online_omitted: true,
              members_omitted: true,
              messages: [
                {
                  queue_id: "q1",
                  from: allMembers[1].fingerprint,
                  msg_id: "M_TIGHT_PAGE",
                  blocks: ["BLK"],
                  created_at: 2000,
                },
              ],
              has_more: true,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        // 第三页：真正全员离线（online=[] 且无 online_omitted），必须清空缓存至 0！
        return new Response(
          JSON.stringify({
            room: { mode: "group", name: "Presence Group", max_members: 128, members: [] },
            online: [],
            members_omitted: true,
            messages: [
              {
                queue_id: "q2",
                from: allMembers[1].fingerprint,
                msg_id: "M_GENUINE_EMPTY",
                blocks: ["BLK2"],
                created_at: 2001,
              },
            ],
            has_more: false,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.pathname === "/api/ack") {
        return new Response(JSON.stringify({ acked: 1, remaining: 0 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ error: { code: "not_found", message: "404" } }), { status: 404 });
    };

    const observedOnlineCounts: number[] = [];
    const observedMemberOnlineCounts: number[] = [];
    const receivedMsgIds: string[] = [];
    let tok: string | null = "valid-http-token";
    const client = new RoomClient({
      url: "https://presence.vercel.app",
      fetchImpl: fakeFetch,
      pollIntervalMs: 60_000,
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => null,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      getToken: () => tok,
      setToken: (t) => {
        tok = t || null;
      },
      handlers: {
        onRoomState: (st) => {
          observedOnlineCounts.push(st.online.length);
          observedMemberOnlineCounts.push(st.members.filter((m) => m.online).length);
        },
        onMessage: (_from, msgId) => {
          receivedMsgIds.push(msgId);
        },
      },
    });

    client.connect();
    await waitFor(() => receivedMsgIds.length === 2);
    client.disconnect();

    expect(receivedMsgIds).toEqual(["M_TIGHT_PAGE", "M_GENUINE_EMPTY"]);
    // 第 1 页 128 在线 -> 第 2 页（online_omitted=true）仍保留 128 在线 -> 第 3 页（真正空 online）清空为 0！
    expect(observedOnlineCounts).toEqual([128, 128, 0]);
    expect(observedMemberOnlineCounts).toEqual([128, 128, 0]);
  });
});
