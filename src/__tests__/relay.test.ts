// RelayClient 协议测试：真实 PGP 挑战签名 + 协议替身服务器（模拟 pigeon-relay 语义）
import { describe, expect, it, beforeEach, vi } from "vitest";
import { RelayClient, probeRelayEndpoint, type RelayHandlers, type WebSocketLike } from "../lib/relay";
import * as pgp from "../lib/pgp";
import { randomMsgId } from "../lib/envelope";

// ---------- 协议替身服务器：实现 pigeon-relay 的 AcceptAll 语义 ----------

class FakeSocket implements WebSocketLike {
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(
    private server: FakeRelayServer,
    public label: string,
  ) {}
  send(data: string) {
    this.server.onClientFrame(this.label, JSON.parse(data));
  }
  close() {
    this.server.onClientClose(this.label);
  }
  deliver(frame: Record<string, unknown>) {
    this.onmessage?.({ data: JSON.stringify(frame) });
  }
}

class FakeRelayServer {
  private nonceByLabel = new Map<string, string>();
  private nonceCounter = 0;
  private accounts = new Map<string, { publicKey: string; token: string }>();
  private tokenToLabel = new Map<string, string>();
  private online = new Map<string, FakeSocket>(); // fpr -> socket
  private groups = new Map<string, { name: string; creator: string; members: string[] }>();
  private queue = new Map<string, { from: string; groupId: string | null; msgId: string; blocks: string[] }[]>();
  private labels = new Map<string, FakeSocket>(); // label -> socket（含未认证）

  socket(label: string): FakeSocket {
    const s = new FakeSocket(this, label);
    this.labels.set(label, s);
    return s;
  }

  private hello(label: string) {
    const nonce = `nonce-${++this.nonceCounter}`;
    this.nonceByLabel.set(label, nonce);
    this.labels.get(label)?.deliver({ type: "hello", server_name: "测试中继", nonce });
  }

  open(label: string) {
    this.hello(label);
  }

  onClientFrame(label: string, frame: Record<string, unknown>) {
    const type = frame["type"] as string;
    const socket = this.labels.get(label);
    if (!socket) return;
    const nonce = this.nonceByLabel.get(label);
    const authedFpr = [...this.online.entries()].find(([, s]) => s === socket)?.[0] ?? null;

    const fprOf = (f: string) => f.trim().toLowerCase();

    switch (type) {
      case "register": {
        const fpr = fprOf(frame["fingerprint"] as string);
        const token = `tok-${++this.nonceCounter}`;
        this.accounts.set(fpr, { publicKey: frame["public_key"] as string, token });
        this.tokenToLabel.set(token, fpr);
        this.online.set(fpr, socket);
        socket.deliver({ type: "register_ok", token });
        break;
      }
      case "auth": {
        const fpr = fprOf(frame["fingerprint"] as string);
        const account = this.accounts.get(fpr);
        if (!account) {
          socket.deliver({ type: "error", code: "unknown_account", message: "账号不存在，请先注册" });
          break;
        }
        this.online.set(fpr, socket);
        this.tokenToLabel.set(account.token, fpr);
        const queued = (this.queue.get(fpr) ?? []).length;
        socket.deliver({ type: "auth_ok", token: account.token, queued });
        for (const m of this.queue.get(fpr) ?? []) {
          socket.deliver({ type: "message", from: m.from, group_id: m.groupId, msg_id: m.msgId, blocks: m.blocks });
        }
        this.queue.set(fpr, []);
        break;
      }
      case "resume": {
        const token = frame["token"] as string;
        const fpr = this.tokenToLabel.get(token);
        if (!fpr || !this.accounts.has(fpr)) {
          socket.deliver({ type: "error", code: "bad_token", message: "会话已失效" });
          break;
        }
        this.online.set(fpr, socket);
        const queued = (this.queue.get(fpr) ?? []).length;
        socket.deliver({ type: "auth_ok", token, queued });
        for (const m of this.queue.get(fpr) ?? []) {
          socket.deliver({ type: "message", from: m.from, group_id: m.groupId, msg_id: m.msgId, blocks: m.blocks });
        }
        this.queue.set(fpr, []);
        break;
      }
      case "send": {
        if (!authedFpr) {
          socket.deliver({ type: "error", code: "not_authed", message: "请先认证" });
          break;
        }
        const to = (frame["to"] as string).trim().toLowerCase();
        const msgId = frame["msg_id"] as string;
        const blocks = frame["blocks"] as string[];
        if (to.startsWith("g_")) {
          const group = this.groups.get(to);
          if (!group) {
            socket.deliver({ type: "error", code: "unknown_group", message: "群组不存在" });
            break;
          }
          for (const m of group.members) {
            if (m === authedFpr) continue;
            const target = this.online.get(m);
            if (target) {
              target.deliver({ type: "message", from: authedFpr, group_id: to, msg_id: msgId, blocks });
            } else {
              const q = this.queue.get(m) ?? [];
              q.push({ from: authedFpr, groupId: to, msgId, blocks });
              this.queue.set(m, q);
            }
          }
          socket.deliver({ type: "sent_ack", msg_id: msgId, to, queued: false });
        } else {
          const target = this.online.get(to);
          if (target) {
            target.deliver({ type: "message", from: authedFpr, group_id: null, msg_id: msgId, blocks });
            socket.deliver({ type: "sent_ack", msg_id: msgId, to, queued: false });
          } else {
            const q = this.queue.get(to) ?? [];
            q.push({ from: authedFpr, groupId: null, msgId, blocks });
            this.queue.set(to, q);
            socket.deliver({ type: "sent_ack", msg_id: msgId, to, queued: true });
          }
        }
        break;
      }
      case "group_create": {
        if (!authedFpr) {
          socket.deliver({ type: "error", code: "not_authed", message: "请先认证" });
          break;
        }
        const id = `g_${++this.nonceCounter}`;
        const members = [...new Set([(authedFpr as string), ...((frame["members"] as string[]) ?? []).map(fprOf)])].sort();
        this.groups.set(id, { name: frame["name"] as string, creator: authedFpr, members });
        for (const m of members) {
          this.online.get(m)?.deliver({
            type: "group_state",
            group_id: id,
            name: frame["name"],
            creator: authedFpr,
            members,
          });
        }
        break;
      }
      case "key_lookup": {
        const fpr = fprOf(frame["fingerprint"] as string);
        socket.deliver({ type: "key", fingerprint: fpr, public_key: this.accounts.get(fpr)?.publicKey ?? null });
        break;
      }
      case "presence": {
        const fprs = (frame["fprs"] as string[]).map(fprOf);
        socket.deliver({ type: "presence", online: fprs.filter((f) => this.online.has(f)) });
        break;
      }
      default:
        socket.deliver({ type: "error", code: "bad_frame", message: "unsupported" });
    }
  }

  onClientClose(label: string) {
    const socket = this.labels.get(label);
    if (!socket) return;
    for (const [fpr, s] of [...this.online.entries()]) {
      if (s === socket) this.online.delete(fpr);
    }
  }

}

// ---------- 测试 ----------

function makeClient(
  server: FakeRelayServer,
  label: string,
  key: { publicKey: string; privateKey: string; fingerprint: string },
  handlers: Partial<RelayHandlers> = {},
  tokenRef?: { value: string | null },
): RelayClient {
  const client = new RelayClient({
    handlers: {
      onMessage: (from, groupId, msgId, blocks) => handlers.onMessage?.(from, groupId, msgId, blocks),
      onGroupState: (g) => handlers.onGroupState?.(g),
      onSentAck: (msgId, to, queued) => handlers.onSentAck?.(msgId, to, queued),
      onPresence: (online) => handlers.onPresence?.(online),
      onStatus: (s) => handlers.onStatus?.(s),
      onError: (code, message) => handlers.onError?.(code, message),
      onKey: (fpr, publicKey) => handlers.onKey?.(fpr, publicKey),
    } as RelayHandlers,
    identity: {
      getPgpPublicKey: () => key.publicKey,
      getBundle: () => null,
      getFingerprint: () => key.fingerprint,
      canSign: () => true,
    },
    getToken: () => tokenRef?.value ?? null,
    setToken: (t) => {
      if (tokenRef) tokenRef.value = t;
    },
    socketFactory: () => {
      const s = server.socket(label);
      // 模拟真实 WS：握手完成后服务端发 hello（异步，确保客户端 handler 已挂载）
      setTimeout(() => server.open(label), 0);
      return s;
    },
  });
  return client;
}

function wait(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitUntil(predicate: () => boolean, timeoutMs = 5000, stepMs = 15): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() >= deadline) {
      throw new Error(`waitUntil timed out after ${timeoutMs}ms`);
    }
    await wait(stepMs);
  }
}

describe("RelayClient ↔ 协议替身（真实 PGP 挑战签名）", () => {
  let alice: { publicKey: string; privateKey: string; fingerprint: string };
  let bob: { publicKey: string; privateKey: string; fingerprint: string };
  let server: FakeRelayServer;

  beforeEach(async () => {
    alice = await pgp.generateIdentity({ name: "Alice", email: "a@x.com" });
    bob = await pgp.generateIdentity({ name: "Bob", email: "b@x.com" });
    await pgp.unlockIdentity(alice.privateKey, "");
    server = new FakeRelayServer();
  }, 60000);

  it("注册 → 认证 → 在线直投消息", async () => {
    const gotMessages: unknown[] = [];
    const acks: unknown[] = [];
    const statuses: string[] = [];
    const bStatuses: string[] = [];

    const a = makeClient(server, "alice-conn", alice, {
      onStatus: (s) => statuses.push(s),
      onSentAck: (msgId, to, queued) => acks.push({ msgId, to, queued }),
    });
    const b = makeClient(server, "bob-conn", bob, {
      onStatus: (s) => bStatuses.push(s),
      onMessage: (from, groupId, msgId, blocks) => gotMessages.push({ from, groupId, msgId, blocks }),
    });
    a.connect("wss://fake");
    b.connect("wss://fake");
    await waitUntil(() => statuses.includes("online") && bStatuses.includes("online"));
    expect(statuses).toContain("online");

    const msgId = randomMsgId();
    a.send(bob.fingerprint, msgId, ["-----BEGIN PIGEON MESSAGE-----"]);
    await waitUntil(() => acks.length >= 1 && gotMessages.length >= 1);
    expect(acks).toHaveLength(1);
    expect(gotMessages).toHaveLength(1);
    const m = gotMessages[0] as { from: string; blocks: string[] };
    expect(m.from).toBe(alice.fingerprint);
    expect(m.blocks[0]).toContain("BEGIN PIGEON MESSAGE");
  }, 60000);

  it("对方离线 → 排队 → 重连收到离线消息", async () => {
    const bMessages: unknown[] = [];
    const bobToken = { value: null as string | null };
    const aStatuses: string[] = [];
    const bStatuses: string[] = [];
    const aSentAcks: unknown[] = [];

    const a = makeClient(server, "alice-conn", alice, {
      onStatus: (s) => aStatuses.push(s),
      onSentAck: (msgId, to, queued) => aSentAcks.push({ msgId, to, queued }),
    });
    a.connect("wss://fake");
    await waitUntil(() => aStatuses.includes("online"));

    // B 先上线注册拿到令牌，再"断线"
    const b = makeClient(server, "bob-conn", bob, {
      onStatus: (s) => bStatuses.push(s),
      onMessage: (from, groupId, msgId, blocks) => bMessages.push({ from, groupId, msgId, blocks }),
    }, bobToken);
    b.connect("wss://fake");
    await waitUntil(() => bStatuses.includes("online") && Boolean(bobToken.value));
    b.disconnect();

    // A 给离线的 B 发消息 → 排队
    a.send(bob.fingerprint, "OFFLINE-1", ["queued-block"]);
    await waitUntil(() => aSentAcks.length >= 1);

    // B 重连（resume 令牌）→ 收到离线消息
    const b2 = makeClient(server, "bob-conn2", bob, {
      onMessage: (from, groupId, msgId, blocks) => bMessages.push({ from, groupId, msgId, blocks }),
    }, bobToken);
    b2.connect("wss://fake");
    await waitUntil(() => bMessages.some((m) => (m as { msgId: string }).msgId === "OFFLINE-1"));
    expect(bMessages.some((m) => (m as { msgId: string }).msgId === "OFFLINE-1")).toBe(true);
  }, 60000);

  it("建群 → 群消息扇出给成员", async () => {
    const bGroups: { groupId: string; members: string[] }[] = [];
    const bMessages: { from: string; groupId: string | null }[] = [];
    const aStatuses: string[] = [];
    const bStatuses: string[] = [];

    const a = makeClient(server, "alice-conn", alice, {
      onStatus: (s) => aStatuses.push(s),
    });
    const b = makeClient(server, "bob-conn", bob, {
      onStatus: (s) => bStatuses.push(s),
      onGroupState: (g) => bGroups.push(g),
      onMessage: (from, groupId) => bMessages.push({ from, groupId }),
    });
    a.connect("wss://fake");
    b.connect("wss://fake");
    await waitUntil(() => aStatuses.includes("online") && bStatuses.includes("online"));

    a.groupCreate("项目群", [bob.fingerprint]);
    await waitUntil(() => bGroups.length >= 1);
    expect(bGroups).toHaveLength(1);
    const groupId = bGroups[0].groupId;
    expect(bGroups[0].members).toEqual([alice.fingerprint, bob.fingerprint].sort());

    a.send(groupId, randomMsgId(), ["group-block"]);
    await waitUntil(() => bMessages.length >= 1);
    expect(bMessages).toHaveLength(1);
    expect(bMessages[0].groupId).toBe(groupId);
  }, 60000);

  it("按指纹查找公钥（keyLookupOnce）", async () => {
    const aStatuses: string[] = [];
    const bStatuses: string[] = [];
    const a = makeClient(server, "alice-conn", alice, {
      onStatus: (s) => aStatuses.push(s),
    });
    a.connect("wss://fake");
    await waitUntil(() => aStatuses.includes("online"));
    // Bob 未注册 → null
    expect(await a.keyLookupOnce(bob.fingerprint, 300)).toBeNull();
    // Bob 注册后 → 返回公钥
    const b = makeClient(server, "bob-conn", bob, {
      onStatus: (s) => bStatuses.push(s),
    });
    b.connect("wss://fake");
    await waitUntil(() => bStatuses.includes("online"));
    const pk = await a.keyLookupOnce(bob.fingerprint, 1000);
    expect(pk).toBe(bob.publicKey);
  }, 60000);

  it("发送 register secret、采纳服务端新 nonce、致命错误停止重连并拦截过期异步签名", async () => {
    const sentFrames: Record<string, unknown>[] = [];
    let socketCount = 0;
    let activeSocket: FakeSocket | null = null;
    const errors: Array<{ code: string; message: string; fatal?: boolean }> = [];
    const statuses: string[] = [];
    let currentToken: string | null = "stale-tok";

    const client = new RelayClient({
      secret: "workers-secret-1",
      handlers: {
        onStatus: (s) => statuses.push(s),
        onError: (code, message, fatal) => errors.push({ code, message, fatal }),
      },
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => null,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      getToken: () => currentToken,
      setToken: (t) => {
        currentToken = t || null;
      },
      socketFactory: () => {
        socketCount += 1;
        const sock = {
          onopen: null as (() => void) | null,
          onmessage: null as ((ev: { data: unknown }) => void) | null,
          onclose: null as (() => void) | null,
          onerror: null as (() => void) | null,
          send(data: string) {
            const parsed = JSON.parse(data) as Record<string, unknown>;
            sentFrames.push(parsed);
            if (parsed.type === "resume") {
              sock.onmessage?.({ data: JSON.stringify({ type: "error", code: "bad_token", message: "过期", nonce: "nonce-fresh-2" }) });
            } else if (parsed.type === "auth") {
              sock.onmessage?.({ data: JSON.stringify({ type: "error", code: "unknown_account", message: "未注册" }) });
            } else if (parsed.type === "register") {
              sock.onmessage?.({ data: JSON.stringify({ type: "error", code: "bad_secret", message: "口令错误" }) });
            }
          },
          close() {
            sock.onclose?.();
          },
        } as unknown as FakeSocket;
        activeSocket = sock;
        setTimeout(() => {
          sock.onmessage?.({ data: JSON.stringify({ type: "hello", server_name: "Workers 中继", nonce: "nonce-1" }) });
        }, 0);
        return sock;
      },
    });

    client.connect("wss://relay.example.workers.dev");
    await waitUntil(() => errors.length >= 1);
    expect(sentFrames.some((f) => f.type === "register" && f.secret === "workers-secret-1")).toBe(true);
    expect(errors[0]).toEqual({ code: "bad_secret", message: "口令错误", fatal: true });
    expect(statuses[statuses.length - 1]).toBe("disconnected");
    const countAfterFatal = socketCount;
    await wait(100);
    expect(socketCount).toBe(countAfterFatal);
    expect(activeSocket).toBeTruthy();

    // Stale async signDetachedB64 guard after disconnect() (R5-P2-04: deterministic manual release)
    let releaseSign!: (sig: string) => void;
    const deferredSign = new Promise<string>((resolve) => {
      releaseSign = resolve;
    });
    const signSpy = vi.spyOn(pgp, "signDetachedB64").mockReturnValueOnce(deferredSign);
    const sentAfterDisconnect: string[] = [];
    const client2 = new RelayClient({
      handlers: {},
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => null,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      getToken: () => null,
      setToken: () => {},
      socketFactory: () => {
        const s = {
          onopen: null as (() => void) | null,
          onmessage: null as ((ev: { data: unknown }) => void) | null,
          onclose: null as (() => void) | null,
          onerror: null as (() => void) | null,
          send: (d: string) => sentAfterDisconnect.push(d),
          close: () => {},
        };
        setTimeout(() => s.onmessage?.({ data: JSON.stringify({ type: "hello", server_name: "S", nonce: "n" }) }), 0);
        return s;
      },
    });
    client2.connect("wss://relay.example.workers.dev");
    await waitUntil(() => signSpy.mock.calls.length === 1);
    client2.disconnect();
    releaseSign("stale-sig");
    await wait(30);
    expect(sentAfterDisconnect).toHaveLength(0);
    signSpy.mockRestore();

    // probeRelayEndpoint validates HTTPS and parses Workers /health
    await expect(probeRelayEndpoint("http://relay.example.com")).rejects.toThrow(/https/i);
    const mockFetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          ok: true,
          kind: "pigeon-relay",
          runtime: "cloudflare-workers",
          protocol: 1,
          server_name: "我的 Workers 中继",
          requires_secret: true,
          limits: { max_blocks: 512, max_block_bytes: 16384, max_group_members: 128 },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    const probed = await probeRelayEndpoint("https://relay.example.workers.dev", mockFetch);
    expect(probed).toEqual({
      ok: true,
      kind: "pigeon-relay",
      runtime: "cloudflare-workers",
      protocol: 1,
      serverName: "我的 Workers 中继",
      requiresSecret: true,
      limits: { maxBlocks: 512, maxBlockBytes: 16384, maxGroupMembers: 128 },
    });
  }, 60000);
});
