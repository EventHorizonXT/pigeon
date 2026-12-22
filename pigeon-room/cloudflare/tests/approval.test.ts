import { createRequire } from "node:module";
import * as openpgp from "openpgp";
import { beforeAll, describe, expect, it, vi } from "vitest";
import {
  RoomEngine,
  authPayload,
  isPendingJoinResponse,
  parseRoomConfig,
} from "../src/core/index";
import {
  DurableObjectSqliteStore,
  migrateRoomSchema,
  type SqlCursorLike,
  type SqlStorageLike,
  type SqlStorageValueLike,
} from "../src/sqlite-store";

vi.mock("cloudflare:workers", () => ({
  DurableObject: class {
    ctx: unknown;
    env: unknown;
    constructor(ctx: unknown, env: unknown) {
      this.ctx = ctx;
      this.env = env;
    }
  },
}));

const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as {
  DatabaseSync: new (path: string) => {
    exec(sql: string): void;
    prepare(sql: string): {
      all(...params: unknown[]): unknown[];
      iterate(...params: unknown[]): IterableIterator<unknown>;
      run(...params: unknown[]): void;
    };
  };
};

function createSqliteAdapter(): SqlStorageLike {
  const db = new DatabaseSync(":memory:");
  return {
    exec<T extends Record<string, SqlStorageValueLike> = Record<string, SqlStorageValueLike>>(
      query: string,
      ...bindings: unknown[]
    ): SqlCursorLike<T> {
      const trimmed = query.trim();
      const upper = trimmed.toUpperCase();
      if (bindings.length === 0 && (upper.startsWith("CREATE ") || upper.startsWith("ALTER ") || trimmed.includes(";\n"))) {
        db.exec(trimmed);
        return { toArray: () => [], one: () => ({}) as T, *[Symbol.iterator]() {} };
      }
      const stmt = db.prepare(trimmed);
      if (upper.startsWith("SELECT ")) {
        return {
          toArray: () => stmt.all(...(bindings as Array<string | number | null | Uint8Array>)) as T[],
          one: () => {
            const rows = stmt.all(...(bindings as Array<string | number | null | Uint8Array>)) as T[];
            if (rows.length === 0) throw new Error("Expected one row");
            return rows[0];
          },
          *[Symbol.iterator]() {
            for (const row of stmt.iterate(...(bindings as Array<string | number | null | Uint8Array>))) {
              yield row as T;
            }
          },
        };
      }
      stmt.run(...(bindings as Array<string | number | null | Uint8Array>));
      return { toArray: () => [], one: () => ({}) as T, *[Symbol.iterator]() {} };
    },
  };
}

interface User {
  fpr: string;
  pub: string;
  priv: openpgp.PrivateKey;
}

async function makeUser(name: string): Promise<User> {
  const { privateKey, publicKey } = await openpgp.generateKey({
    type: "curve25519",
    userIDs: [{ name, email: `${name}@example.com` }],
    format: "armored",
  });
  const priv = await openpgp.readPrivateKey({ armoredKey: privateKey });
  const pub = await openpgp.readKey({ armoredKey: publicKey });
  return { fpr: pub.getFingerprint().toLowerCase(), pub: publicKey, priv };
}

async function sign(user: User, kind: "pigeon-room-join" | "pigeon-room-auth", nonce: string): Promise<string> {
  const msg = await openpgp.createMessage({ binary: authPayload(kind, user.fpr, nonce) });
  const sig = (await openpgp.sign({
    message: msg,
    signingKeys: user.priv,
    detached: true,
    format: "binary",
  })) as Uint8Array;
  let bin = "";
  for (let i = 0; i < sig.length; i++) bin += String.fromCharCode(sig[i]);
  return btoa(bin);
}

class FakeWebSocket {
  attachment: unknown = null;
  sent: Array<Record<string, unknown>> = [];
  closed: { code?: number; reason?: string } | null = null;
  deserializeAttachment() {
    return this.attachment;
  }
  serializeAttachment(att: unknown) {
    this.attachment = att;
  }
  send(raw: string) {
    this.sent.push(JSON.parse(raw) as Record<string, unknown>);
  }
  close(code?: number, reason?: string) {
    this.closed = { code, reason };
  }
}

describe("Cloudflare DO SQLite v3 -> v4 migration & approval HTTP/WS", () => {
  let alice: User;
  let bob: User;
  let carol: User;

  beforeAll(async () => {
    [alice, bob, carol] = await Promise.all([makeUser("Alice"), makeUser("Bob"), makeUser("Carol")]);
  });

  it("migrates legacy schema v3 DB to v4 and promotes earliest member to owner", async () => {
    const sql = createSqliteAdapter();
    // 构造真实 v3 表结构与存量成员（无 role 列、无 pending_* 表）
    sql.exec(`
      CREATE TABLE _sql_schema_migrations (id INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL);
      CREATE TABLE nonces (nonce TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
      CREATE TABLE members (
        fingerprint TEXT PRIMARY KEY,
        public_key TEXT NOT NULL,
        bundle TEXT,
        joined_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        gen INTEGER NOT NULL DEFAULT 1
      );
      CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, created_at INTEGER NOT NULL);
      CREATE TABLE presence (fingerprint TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
      CREATE TABLE queue (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        to_fpr TEXT NOT NULL,
        from_fpr TEXT NOT NULL,
        msg_id TEXT NOT NULL,
        blocks TEXT NOT NULL,
        byte_size INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
    `);
    sql.exec("INSERT INTO _sql_schema_migrations (id, applied_at) VALUES (3, 1000)");
    sql.exec(
      "INSERT INTO members (fingerprint, public_key, bundle, joined_at, updated_at, gen) VALUES (?, ?, NULL, 100, 100, 1)",
      alice.fpr,
      alice.pub,
    );
    sql.exec(
      "INSERT INTO members (fingerprint, public_key, bundle, joined_at, updated_at, gen) VALUES (?, ?, NULL, 200, 200, 1)",
      bob.fpr,
      bob.pub,
    );

    migrateRoomSchema(sql);
    migrateRoomSchema(sql); // 幂等

    const store = new DurableObjectSqliteStore(sql);
    // P1-06: 仅结构化 DDL 迁移，绝不在 SQL 层无条件提升最早成员为永久 owner
    expect((await store.memberGet(alice.fpr))?.role).toBe("member");
    expect((await store.memberGet(bob.fpr))?.role).toBe("member");

    const engine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "group",
        ROOM_SECRET: "mig-sec",
        JOIN_APPROVAL: "true",
      }),
      store,
      transports: ["ws", "http"],
    });
    await engine.reconcileOwnersOnStart();
    expect((await store.memberGet(alice.fpr))?.role).toBe("owner");
    expect((await store.memberGet(bob.fpr))?.role).toBe("member");

    // Carol 加入进入待审批队列；迁移后的 owner Alice 可直接审批
    const ch = await engine.issueChallenge();
    const joinRes = await engine.join({
      fingerprint: carol.fpr,
      public_key: carol.pub,
      sig_b64: await sign(carol, "pigeon-room-join", ch.nonce),
      nonce: ch.nonce,
      secret: "mig-sec",
      note: "老群新成员",
    });
    expect(isPendingJoinResponse(joinRes)).toBe(true);
    if (!isPendingJoinResponse(joinRes)) return;
    expect((await engine.listPendingJoins(alice.fpr)).total).toBe(1);
    await expect(engine.listPendingJoins(bob.fpr)).rejects.toMatchObject({ code: "forbidden" });
    await engine.approveJoin(alice.fpr, carol.fpr, { expectedRequestedAt: joinRes.requested_at });
    expect((await store.memberGet(carol.fpr))?.role).toBe("member");

    // P1-06: ADMIN_FPRS 指定第 2 名成员时，自动将原存储 owner 降级为 member，避免双永久群主
    const rotatedEngine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "group",
        ROOM_SECRET: "mig-sec",
        ADMIN_FPRS: bob.fpr,
        JOIN_APPROVAL: "true",
      }),
      store,
      transports: ["ws", "http"],
    });
    const rotatedSnap = await rotatedEngine.buildSnapshot();
    expect(rotatedSnap.room.members.filter((m) => m.role === "owner").map((m) => m.fingerprint)).toEqual([bob.fpr]);
    await expect(rotatedEngine.listPendingJoins(alice.fpr)).rejects.toMatchObject({ code: "forbidden" });

    // P1-06: DM 模式同样不赋予 owner 角色
    const dmEngine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "dm", ROOM_SECRET: "dm-sec" }),
      store,
      transports: ["http"],
    });
    await dmEngine.reconcileOwnersOnStart();
    expect((await store.memberGet(bob.fpr))?.role).toBe("member");
  });

  it("P1-08/P1-09: SQLite enforces atomic actor authorization and preserves approved state on cancel", async () => {
    const sql = createSqliteAdapter();
    migrateRoomSchema(sql);
    const store = new DurableObjectSqliteStore(sql);
    const engine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "group", ROOM_SECRET: "s", JOIN_APPROVAL: "true" }),
      store,
      transports: ["http"],
    });
    const chA = await engine.issueChallenge();
    await engine.join({ fingerprint: alice.fpr, public_key: alice.pub, sig_b64: await sign(alice, "pigeon-room-join", chA.nonce), nonce: chA.nonce, secret: "s" });
    const chB = await engine.issueChallenge();
    const pendingB = await engine.join({ fingerprint: bob.fpr, public_key: bob.pub, sig_b64: await sign(bob, "pigeon-room-join", chB.nonce), nonce: chB.nonce, secret: "s" });
    expect(isPendingJoinResponse(pendingB)).toBe(true);
    if (!isPendingJoinResponse(pendingB)) return;
    await engine.approveJoin(alice.fpr, bob.fpr, { expectedRequestedAt: pendingB.requested_at });
    await engine.setMemberRole(alice.fpr, bob.fpr, "admin");

    const chC = await engine.issueChallenge();
    const pendingC = await engine.join({ fingerprint: carol.fpr, public_key: carol.pub, sig_b64: await sign(carol, "pigeon-room-join", chC.nonce), nonce: chC.nonce, secret: "s" });
    expect(isPendingJoinResponse(pendingC)).toBe(true);
    if (!isPendingJoinResponse(pendingC)) return;

    // Pause Bob's approval right before SQLite write, demote Bob, release -> must reject!
    let pauseHit!: () => void;
    let release!: () => void;
    const hitPromise = new Promise<void>((r) => { pauseHit = r; });
    const waitRelease = new Promise<void>((r) => { release = r; });
    const origApprove = store.pendingApproveAtomic.bind(store);
    store.pendingApproveAtomic = async (params) => {
      pauseHit();
      await waitRelease;
      return origApprove(params);
    };
    const delayedApprove = engine.approveJoin(bob.fpr, carol.fpr, { expectedRequestedAt: pendingC.requested_at });
    await hitPromise;
    await engine.setMemberRole(alice.fpr, bob.fpr, "member");
    release();
    await expect(delayedApprove).rejects.toMatchObject({ code: "forbidden" });
    expect(await store.memberGet(carol.fpr)).toBeNull();

    // P1-09: cancel after Alice approves Carol returns already_approved and keeps membership
    store.pendingApproveAtomic = origApprove;
    await engine.approveJoin(alice.fpr, carol.fpr, { expectedRequestedAt: pendingC.requested_at });
    await expect(engine.cancelJoin((pendingC as { pending_token: string }).pending_token)).rejects.toMatchObject({
      code: "already_approved",
    });
    expect(await store.memberGet(carol.fpr)).not.toBeNull();
  });

  it("handles DO HTTP 202 pending flow, isolated pending_token, WS pending_joins_updated push, and kicked WS close", async () => {
    const { PigeonRoomDO } = await import("../src/room-do");
    const sql = createSqliteAdapter();
    const sockets: FakeWebSocket[] = [];
    const waitUntilPromises: Promise<unknown>[] = [];
    let alarmAt: number | null = null;

    const ctx = {
      storage: {
        sql,
        getAlarm: async () => alarmAt,
        setAlarm: async (ts: number) => {
          alarmAt = ts;
        },
      },
      blockConcurrencyWhile: async (fn: () => Promise<void>) => await fn(),
      getWebSockets: () => sockets,
      acceptWebSocket: (ws: FakeWebSocket) => sockets.push(ws),
      waitUntil: (p: Promise<unknown>) => waitUntilPromises.push(p),
    };

    const doInstance = new PigeonRoomDO(ctx as never, {
      ROOM: {} as never,
      ROOM_MODE: "group",
      ROOM_NAME: "DO 审批群",
      ROOM_SECRET: "do-secret",
      JOIN_APPROVAL: "true",
    });

    const post = async (path: string, body: unknown, token?: string) =>
      doInstance.fetch(
        new Request(`https://do-room.workers.dev${path}`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(token ? { Authorization: `Bearer ${token}` } : {}),
          },
          body: JSON.stringify(body),
        }),
      );

    // 1. Alice 成为群主并建立已认证 WS
    const chA = (await (await post("/api/challenge", {})).json()) as { nonce: string };
    const joinARes = await post("/api/join", {
      fingerprint: alice.fpr,
      public_key: alice.pub,
      sig_b64: await sign(alice, "pigeon-room-join", chA.nonce),
      nonce: chA.nonce,
      secret: "do-secret",
    });
    expect(joinARes.status).toBe(200);
    const joinA = (await joinARes.json()) as { token: string; room: { members: Array<{ role?: string }> } };
    expect(joinA.room.members[0].role).toBe("owner");

    const wsAlice = new FakeWebSocket();
    wsAlice.serializeAttachment({ nonce: "", fpr: alice.fpr, pendingFpr: null, scope: "https://do-room.workers.dev" });
    sockets.push(wsAlice);

    // 2. Bob 通过 WS 提交入群申请 → 收到 join_pending，Alice 收到 pending_joins_updated，Bob 的 ws.fpr 保持 null
    const wsBob = new FakeWebSocket();
    const chB = (await (await post("/api/challenge", {})).json()) as { nonce: string };
    wsBob.serializeAttachment({ nonce: chB.nonce, fpr: null, pendingFpr: null, scope: "https://do-room.workers.dev" });
    sockets.push(wsBob);

    await doInstance.webSocketMessage(
      wsBob as never,
      JSON.stringify({
        type: "join",
        fingerprint: bob.fpr,
        public_key: bob.pub,
        sig_b64: await sign(bob, "pigeon-room-join", chB.nonce),
        secret: "do-secret",
        note: "WS 申请人",
      }),
    );
    await Promise.all(waitUntilPromises);

    const bobPendingFrame = wsBob.sent.find((f) => f.type === "join_pending")!;
    expect(bobPendingFrame).toBeTruthy();
    expect(bobPendingFrame.status).toBe("pending_approval");
    expect((wsBob.attachment as { fpr: string | null }).fpr).toBeNull();
    expect(wsAlice.sent.some((f) => f.type === "pending_joins_updated" && f.pending_join_count === 1)).toBe(true);

    // Bob 尝试在 pending 状态发送消息 → not_authed
    await doInstance.webSocketMessage(
      wsBob as never,
      JSON.stringify({ type: "send", msg_id: "sneak", blocks: ["nope"] }),
    );
    expect(wsBob.sent.some((f) => f.type === "error" && f.code === "not_authed")).toBe(true);

    // Bob pending_token 不能调用 HTTP /api/sync 或 /api/admin/pending
    const bobPendingToken = String(bobPendingFrame.pending_token);
    expect((await post("/api/sync", {}, bobPendingToken)).status).toBe(401);
    expect((await post("/api/admin/pending", {}, bobPendingToken)).status).toBe(401);

    // 3. Alice 通过 HTTP 批准 Bob → Bob 收到 WS join_decision: approved
    const pendingListBeforeApprove = (await (await post("/api/admin/pending", {}, joinA.token)).json()) as {
      pending: Array<{ fingerprint: string; requested_at: number }>;
    };
    const bobReqAt = pendingListBeforeApprove.pending.find((p) => p.fingerprint === bob.fpr)!.requested_at;
    expect((await post("/api/admin/approve", { fingerprint: bob.fpr }, joinA.token)).status).toBe(409);
    const approveRes = await post(
      "/api/admin/approve",
      { fingerprint: bob.fpr, expected_requested_at: bobReqAt },
      joinA.token,
    );
    expect(approveRes.status).toBe(200);
    await Promise.all(waitUntilPromises);
    expect(wsBob.sent.some((f) => f.type === "join_decision" && f.status === "approved")).toBe(true);

    // Bob 查询状态并 auth 入群
    expect(((await (await post("/api/join-status", {}, bobPendingToken)).json()) as { status: string }).status).toBe(
      "approved",
    );
    const chBAuth = (await (await post("/api/challenge", {})).json()) as { nonce: string };
    const authBRes = await post("/api/auth", {
      fingerprint: bob.fpr,
      sig_b64: await sign(bob, "pigeon-room-auth", chBAuth.nonce),
      nonce: chBAuth.nonce,
    });
    expect(authBRes.status).toBe(200);
    const authB = (await authBRes.json()) as { token: string };
    wsBob.serializeAttachment({ nonce: "", fpr: bob.fpr, pendingFpr: null, scope: "https://do-room.workers.dev" });

    // 4. Carol 通过 HTTP 申请返回 202 → Alice 收到 pending_joins_updated，普通成员 Bob 绝不收到！
    const chC = (await (await post("/api/challenge", {})).json()) as { nonce: string };
    const joinCRes = await post("/api/join", {
      fingerprint: carol.fpr,
      public_key: carol.pub,
      sig_b64: await sign(carol, "pigeon-room-join", chC.nonce),
      nonce: chC.nonce,
      secret: "do-secret",
      note: "HTTP 202 测试",
    });
    expect(joinCRes.status).toBe(202);
    await Promise.all(waitUntilPromises);
    expect(wsBob.sent.some((f) => f.type === "pending_joins_updated")).toBe(false);
    expect(wsAlice.sent.some((f) => f.type === "pending_joins_updated" && f.pending_join_count === 1)).toBe(true);

    // 5. Alice 通过 HTTP 移出 Bob → Bob 的 WS 立即收到 kicked 并被关闭，旧 token 与旧 pending_token 全部失效（AUDIT-P1-02）
    const kickRes = await post("/api/admin/kick", { fingerprint: bob.fpr }, joinA.token);
    expect(kickRes.status).toBe(200);
    expect(wsBob.sent.some((f) => f.type === "error" && f.code === "kicked")).toBe(true);
    expect(wsBob.closed?.code).toBe(4001);
    expect(wsBob.closed?.reason).toBe("kicked");
    expect((await post("/api/sync", {}, authB.token)).status).toBe(401);
    expect((await post("/api/join-status", {}, bobPendingToken)).status).toBe(401);

    // 6. P1-08: Cloudflare HTTP & WS stale expected_requested_at returns pending_conflict and leaves resubmission pending
    const carolList1 = (await (await post("/api/admin/pending", {}, joinA.token)).json()) as {
      pending: Array<{ fingerprint: string; requested_at: number }>;
    };
    const carolReq1 = carolList1.pending.find((p) => p.fingerprint === carol.fpr)!.requested_at;
    const chC2 = (await (await post("/api/challenge", {})).json()) as { nonce: string };
    const joinC2Res = await post("/api/join", {
      fingerprint: carol.fpr,
      public_key: carol.pub,
      sig_b64: await sign(carol, "pigeon-room-join", chC2.nonce),
      nonce: chC2.nonce,
      secret: "do-secret",
      note: "Replacement",
    });
    expect(joinC2Res.status).toBe(202);
    const joinC2 = (await joinC2Res.json()) as { requested_at: number; pending_token: string };
    expect(joinC2.requested_at).toBeGreaterThan(carolReq1);
    expect(
      (await post("/api/admin/approve", { fingerprint: carol.fpr, expected_requested_at: carolReq1 }, joinA.token)).status,
    ).toBe(409);
    expect(
      (await post("/api/admin/reject", { fingerprint: carol.fpr, reason: "old", expected_requested_at: carolReq1 }, joinA.token)).status,
    ).toBe(409);
    wsAlice.sent = [];
    await doInstance.webSocketMessage(
      wsAlice as never,
      JSON.stringify({ type: "admin_approve", fingerprint: carol.fpr, expected_requested_at: carolReq1 }),
    );
    expect(wsAlice.sent.some((f) => f.type === "error" && f.code === "pending_conflict")).toBe(true);
    await doInstance.webSocketMessage(
      wsAlice as never,
      JSON.stringify({ type: "admin_reject", fingerprint: carol.fpr, reason: "old", expected_requested_at: carolReq1 }),
    );
    expect(wsAlice.sent.filter((f) => f.type === "error" && f.code === "pending_conflict")).toHaveLength(2);
    expect(((await (await post("/api/join-status", {}, joinC2.pending_token)).json()) as { status: string }).status).toBe("pending");
    wsAlice.sent = [];
    await doInstance.webSocketMessage(
      wsAlice as never,
      JSON.stringify({ type: "admin_approve", fingerprint: carol.fpr, expected_requested_at: joinC2.requested_at }),
    );
    expect(wsAlice.sent.some((f) => f.type === "admin_approve_result" && f.approved === true)).toBe(true);
  });

  it("P1-06: SQLite normalizes duplicate stored owners when ADMIN_FPRS is empty", async () => {
    const sql = createSqliteAdapter();
    migrateRoomSchema(sql);
    const store = new DurableObjectSqliteStore(sql);
    await store.memberJoinAtomic({ fingerprint: bob.fpr, publicKey: bob.pub, bundle: null, joinedAt: 200, updatedAt: 200, role: "owner" }, 10);
    await store.memberJoinAtomic({ fingerprint: alice.fpr, publicKey: alice.pub, bundle: null, joinedAt: 100, updatedAt: 100, role: "owner" }, 10);
    await store.memberJoinAtomic({ fingerprint: carol.fpr, publicKey: carol.pub, bundle: null, joinedAt: 300, updatedAt: 300, role: "member" }, 10);
    const engine = new RoomEngine({
      config: { ...parseRoomConfig({ ROOM_MODE: "group", ROOM_SECRET: "s" }), adminFprs: new Set() },
      store,
      transports: ["http"],
    });
    const snap = await engine.buildSnapshot();
    expect(snap.room.members.find((m) => m.fingerprint === alice.fpr)?.role).toBe("owner");
    expect(snap.room.members.find((m) => m.fingerprint === bob.fpr)?.role).toBe("admin");
    expect(snap.room.members.find((m) => m.fingerprint === carol.fpr)?.role).toBe("member");
  });
});
