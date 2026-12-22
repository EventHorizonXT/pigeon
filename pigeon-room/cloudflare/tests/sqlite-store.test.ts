import { createRequire } from "node:module";
import * as openpgp from "openpgp";
import { beforeAll, describe, expect, it } from "vitest";
import { RoomEngine, authPayload, parseRoomConfig } from "../src/core/index";
import {
  DurableObjectSqliteStore,
  migrateRoomSchema,
  type SqlCursorLike,
  type SqlStorageLike,
  type SqlStorageValueLike,
} from "../src/sqlite-store";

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

/** 用 Node 22 内置 SQLite 驱动完整模拟 Cloudflare Durable Object SqlStorage 语义（含流式游标迭代与计数） */
function createSqliteAdapter(stats?: { toArrayCalls: number; rowsIterated: number }): SqlStorageLike {
  const db = new DatabaseSync(":memory:");
  return {
    exec<T extends Record<string, SqlStorageValueLike> = Record<string, SqlStorageValueLike>>(
      query: string,
      ...bindings: unknown[]
    ): SqlCursorLike<T> {
      const trimmed = query.trim();
      const upper = trimmed.toUpperCase();
      // 支持多语句 DDL（migrateRoomSchema）
      if (bindings.length === 0 && (upper.startsWith("CREATE ") || upper.startsWith("ALTER ") || trimmed.includes(";\n"))) {
        db.exec(trimmed);
        return {
          toArray: () => [],
          one: () => ({}) as T,
          *[Symbol.iterator]() {},
        };
      }
      const stmt = db.prepare(trimmed);
      const isQuery = upper.startsWith("SELECT ");
      if (isQuery) {
        return {
          toArray: () => {
            if (stats) stats.toArrayCalls += 1;
            return stmt.all(...(bindings as Array<string | number | null | Uint8Array>)) as T[];
          },
          one: () => {
            const rows = stmt.all(...(bindings as Array<string | number | null | Uint8Array>)) as T[];
            if (rows.length === 0) throw new Error("Expected one row");
            return rows[0];
          },
          *[Symbol.iterator]() {
            for (const row of stmt.iterate(...(bindings as Array<string | number | null | Uint8Array>))) {
              if (stats) stats.rowsIterated += 1;
              yield row as T;
            }
          },
        };
      }
      stmt.run(...(bindings as Array<string | number | null | Uint8Array>));
      return {
        toArray: () => [],
        one: () => ({}) as T,
        *[Symbol.iterator]() {},
      };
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

describe("Cloudflare DurableObjectSqliteStore + RoomEngine", () => {
  let alice: User;
  let bob: User;
  let charlie: User;

  beforeAll(async () => {
    [alice, bob, charlie] = await Promise.all([makeUser("alice"), makeUser("bob"), makeUser("charlie")]);
  });

  it("migrates schema idempotently and enforces DM 2-member lock + queue drain on real SQLite", async () => {
    const sql = createSqliteAdapter();
    migrateRoomSchema(sql);
    migrateRoomSchema(sql); // 幂等性校验

    const store = new DurableObjectSqliteStore(sql);
    const engine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "dm",
        ROOM_NAME: "CF DM 测试",
        ROOM_SECRET: "cf-secret-42",
      }),
      store,
      transports: ["ws", "http"],
    });

    const c1 = await engine.issueChallenge();
    const j1 = await engine.join({
      fingerprint: alice.fpr,
      public_key: alice.pub,
      bundle: '{"v":2,"owner":"alice"}',
      sig_b64: await sign(alice, "pigeon-room-join", c1.nonce),
      nonce: c1.nonce,
      secret: "cf-secret-42",
    });
    if ("status" in j1) throw new Error("expected member join result");

    const c2 = await engine.issueChallenge();
    const j2 = await engine.join({
      fingerprint: bob.fpr,
      public_key: bob.pub,
      bundle: '{"v":2,"owner":"bob"}',
      sig_b64: await sign(bob, "pigeon-room-join", c2.nonce),
      nonce: c2.nonce,
      secret: "cf-secret-42",
    });
    if ("status" in j2) throw new Error("expected member join result");

    // 第 3 人加入应返回 room_full
    const c3 = await engine.issueChallenge();
    await expect(
      engine.join({
        fingerprint: charlie.fpr,
        public_key: charlie.pub,
        sig_b64: await sign(charlie, "pigeon-room-join", c3.nonce),
        nonce: c3.nonce,
        secret: "cf-secret-42",
      }),
    ).rejects.toMatchObject({ code: "room_full" });

    // Alice 发送加密块 -> Bob 离线入队 -> Bob 通过 token 拉取，未 ACK 前保留，ACK 后清空（P0-5）
    const sendRes = await engine.send(alice.fpr, { msg_id: "CFMSG01", blocks: ["B1", "B2"] });
    expect(sendRes.queued).toBe(1);

    const bobFpr = await engine.authenticateToken(j2.token);
    expect(bobFpr).toBe(bob.fpr);
    const synced = await engine.sync(bobFpr);
    expect(synced.messages).toHaveLength(1);
    expect(synced.messages[0].blocks).toEqual(["B1", "B2"]);
    expect(synced.messages[0].queue_id).toBeTruthy();
    expect(synced.room.members).toHaveLength(2);

    // 未 ACK 前再次拉取仍在
    const syncedBeforeAck = await engine.sync(bobFpr);
    expect(syncedBeforeAck.messages).toHaveLength(1);

    // 显式 ACK 后清空
    const acked = await engine.ack(bobFpr, [synced.messages[0].queue_id!]);
    expect(acked.acked).toBe(1);
    expect(acked.remaining).toBe(0);

    const syncedAgain = await engine.sync(bobFpr);
    expect(syncedAgain.messages).toHaveLength(0);

    // 并发队列上限严格校验（P1-4：无 await 间隙，并发 20 条绝不超过上限 10）
    const now = Date.now();
    const pushes = await Promise.all(
      Array.from({ length: 20 }, (_, i) =>
        store.queuePush(
          {
            toFpr: bob.fpr,
            fromFpr: alice.fpr,
            msgId: `CONC_${i}`,
            blocks: ["x"],
            createdAt: now + i,
            expiresAt: now + 60_000,
          },
          10,
          now,
        ),
      ),
    );
    expect(pushes.filter((p) => p.ok).length).toBe(10);
    expect(await store.queueCount(bob.fpr, now)).toBe(10);

    // Alice 离房后会话与数据清理，且迟到的 memberUpdateIfExists 绝不复活（P1-3）
    await engine.leave(alice.fpr);
    await expect(engine.authenticateToken(j1.token)).rejects.toMatchObject({ code: "bad_token" });
    const resurrect = await store.memberUpdateIfExists(alice.fpr, { bundle: "ghost", updatedAt: Date.now() }, 1);
    expect(resurrect.status).toBe("not_found");
    expect(await store.memberGet(alice.fpr)).toBeNull();
  });

  it("P0-12: queuePeek 流式迭代绝不调用 toArray() 整表加载，并强制单收件人总字节配额", async () => {
    const stats = { toArrayCalls: 0, rowsIterated: 0 };
    const sql = createSqliteAdapter(stats);
    migrateRoomSchema(sql);
    const store = new DurableObjectSqliteStore(sql);
    const now = Date.now();

    // 每条 10KB，总字节上限 45KB → 最多压入 4 条，第 5 条应被字节上限拒绝
    for (let i = 0; i < 6; i++) {
      const r = await store.queuePush(
        {
          toFpr: bob.fpr,
          fromFpr: alice.fpr,
          msgId: `BIG_${i}`,
          blocks: ["B".repeat(10_000)],
          createdAt: now + i,
          expiresAt: now + 60_000,
        },
        500,
        now,
        45_000,
      );
      if (i < 4) expect(r.ok).toBe(true);
      else expect(r.ok).toBe(false);
    }

    // 重置统计后仅以 15KB 预算 peek：必须走流式游标且在读到第 2 条时提前停止，绝不调用 toArray()
    stats.toArrayCalls = 0;
    stats.rowsIterated = 0;
    const page = await store.queuePeek(bob.fpr, 15_000, now);
    expect(stats.toArrayCalls).toBe(0);
    expect(page.messages).toHaveLength(1);
    expect(page.hasMore).toBe(true);
    expect(stats.rowsIterated).toBeLessThanOrEqual(2);

    // P0-12 降级路径验证：即便运行时缺失 Symbol.iterator，也绝不整表 toArray 读取全量 blocks
    const nonIterableSql: SqlStorageLike = {
      exec<T extends Record<string, SqlStorageValueLike> = Record<string, SqlStorageValueLike>>(
        query: string,
        ...bindings: unknown[]
      ): SqlCursorLike<T> {
        const cur = sql.exec<T>(query, ...bindings);
        const upper = query.trim().toUpperCase();
        return {
          toArray: () => {
            // 若对含 blocks 且无按主键过滤的查询调用 toArray，直接判失败
            if (upper.includes("SELECT ") && upper.includes("BLOCKS") && !upper.includes("WHERE ID = ?")) {
              throw new Error("禁止对多行 blocks 游标调用 toArray()");
            }
            return cur.toArray();
          },
          one: () => cur.one(),
        };
      },
    };
    const fallbackStore = new DurableObjectSqliteStore(nonIterableSql);
    const fbPage = await fallbackStore.queuePeek(bob.fpr, 15_000, now);
    expect(fbPage.messages).toHaveLength(1);
    expect(fbPage.hasMore).toBe(true);
    const zeroBudget = await fallbackStore.queuePeek(bob.fpr, 0, now);
    expect(zeroBudget.messages).toHaveLength(0);
    expect(zeroBudget.hasMore).toBe(true);

    // P1-20: 首条消息本身超出预算时，严禁突破 maxBytes；tombstoneOversized=false 返回空+hasMore，true 返回紧凑墓碑
    const tinyNoTomb = await store.queuePeek(bob.fpr, 5_000, now, { tombstoneOversized: false });
    expect(tinyNoTomb.messages).toHaveLength(0);
    expect(tinyNoTomb.hasMore).toBe(true);
    const tinyTomb = await store.queuePeek(bob.fpr, 5_000, now, { tombstoneOversized: true });
    expect(tinyTomb.messages).toHaveLength(1);
    expect(tinyTomb.messages[0].oversized).toBe(true);
    expect(tinyTomb.messages[0].blocks).toEqual([]);
    expect(tinyTomb.hasMore).toBe(true);

    const fbTinyNoTomb = await fallbackStore.queuePeek(bob.fpr, 5_000, now, { tombstoneOversized: false });
    expect(fbTinyNoTomb.messages).toHaveLength(0);
    expect(fbTinyNoTomb.hasMore).toBe(true);
    const fbTinyTomb = await fallbackStore.queuePeek(bob.fpr, 5_000, now, { tombstoneOversized: true });
    expect(fbTinyTomb.messages).toHaveLength(1);
    expect(fbTinyTomb.messages[0].oversized).toBe(true);
    expect(fbTinyTomb.messages[0].blocks).toEqual([]);
  });

  it("NEW5-P0-02: DurableObjectSqliteStore 在 1,499,969/1,499,970/1,499,990/1,500,000 B 精确上限原样交付，1,500,001 B 才墓碑化", async () => {
    const enc = new TextEncoder();
    const fixedNow = 1_797_400_000_000;
    const targets = [1_499_969, 1_499_970, 1_499_990, 1_500_000, 1_500_001];

    for (const targetBytes of targets) {
      const sql = createSqliteAdapter();
      migrateRoomSchema(sql);
      const store = new DurableObjectSqliteStore(sql);
      const engine = new RoomEngine({
        config: parseRoomConfig({
          ROOM_MODE: "group",
          ROOM_NAME: "密鸽房间",
          MAX_MEMBERS: "2",
          ROOM_SECRET: "sq-edge",
          SYNC_MAX_BYTES: "1500000",
        }),
        store,
        transports: ["http", "ws"],
        now: () => fixedNow,
      });
      for (const u of [alice, bob]) {
        const ch = await engine.issueChallenge();
        await engine.join({
          fingerprint: u.fpr,
          public_key: u.pub,
          sig_b64: await sign(u, "pigeon-room-join", ch.nonce),
          nonce: ch.nonce,
          secret: "sq-edge",
        });
      }
      const baseBlocks = [...Array.from({ length: 93 }, () => "S".repeat(16_000)), ""];
      const probe = await store.queuePush(
        {
          toFpr: bob.fpr,
          fromFpr: alice.fpr,
          msgId: "edge",
          blocks: baseBlocks,
          createdAt: fixedNow,
          expiresAt: fixedNow + 60_000,
        },
        100,
        fixedNow,
      );
      const nextIdStr = String(Number(probe.id!) + 1);
      await store.queueAck(bob.fpr, [probe.id!]);
      const basePageBytes = enc.encode(
        JSON.stringify({
          room: { mode: "group", name: "密鸽房间", max_members: 2, members: [] },
          online: [],
          messages: [{ queue_id: nextIdStr, from: alice.fpr, msg_id: "edge", blocks: baseBlocks, created_at: fixedNow }],
          has_more: false,
          bundle_hash: null,
          members_omitted: true,
          online_omitted: true,
          members_total: 2,
        }),
      ).byteLength;

      const tailLen = targetBytes - basePageBytes;
      const exactBlocks = [...Array.from({ length: 93 }, () => "S".repeat(16_000)), "X".repeat(tailLen)];
      const pushed = await store.queuePush(
        {
          toFpr: bob.fpr,
          fromFpr: alice.fpr,
          msgId: "edge",
          blocks: exactBlocks,
          createdAt: fixedNow,
          expiresAt: fixedNow + 60_000,
        },
        100,
        fixedNow,
      );
      expect(pushed.ok).toBe(true);
      expect(pushed.id).toBe(nextIdStr);

      const page = await engine.sync(bob.fpr, { omitMembers: true });
      const actualBytes = enc.encode(JSON.stringify(page)).byteLength;
      expect(actualBytes).toBeLessThanOrEqual(1_500_000);
      expect(page.messages).toHaveLength(1);
      if (targetBytes <= 1_500_000) {
        expect(actualBytes).toBe(targetBytes);
        expect(page.messages[0].oversized).toBeUndefined();
        expect(page.messages[0].blocks).toEqual(exactBlocks);
      } else {
        expect(page.messages[0].oversized).toBe(true);
        expect(page.messages[0].blocks).toEqual([]);
      }
    }
  });

  it("NEW6-P1-01: 1,536,000 B 远超限遗留行在 65,536 / 1,499,999 / 1,500,000 B 同步全程零 blocks 投影、零 JSON 解析且至多 2 次 peek", async () => {
    const fixedNow = 1_797_400_000_000;
    for (const nonIterable of [false, true]) {
      const baseSql = createSqliteAdapter();
      migrateRoomSchema(baseSql);
      let blocksSelectCount = 0;
      const countingSql: SqlStorageLike = {
        exec<T extends Record<string, SqlStorageValueLike> = Record<string, SqlStorageValueLike>>(
          query: string,
          ...bindings: unknown[]
        ): SqlCursorLike<T> {
          const upper = query.trim().toUpperCase();
          if (upper.startsWith("SELECT ") && upper.includes("BLOCKS")) {
            blocksSelectCount += 1;
          }
          const cur = baseSql.exec<T>(query, ...bindings);
          if (nonIterable) {
            return { toArray: () => cur.toArray(), one: () => cur.one() };
          }
          return cur;
        },
      };
      const store = new DurableObjectSqliteStore(countingSql);
      let peekCalls = 0;
      const origPeek = store.queuePeek.bind(store);
      store.queuePeek = async (...args) => {
        peekCalls += 1;
        return origPeek(...args);
      };
      const engine = new RoomEngine({
        config: parseRoomConfig({
          ROOM_MODE: "group",
          ROOM_NAME: "密鸽房间",
          MAX_MEMBERS: "2",
          ROOM_SECRET: "sq-big",
          SYNC_MAX_BYTES: "1500000",
        }),
        store,
        transports: ["http", "ws"],
        now: () => fixedNow,
      });
      for (const u of [alice, bob]) {
        const ch = await engine.issueChallenge();
        await engine.join({
          fingerprint: u.fpr,
          public_key: u.pub,
          sig_b64: await sign(u, "pigeon-room-join", ch.nonce),
          nonce: ch.nonce,
          secret: "sq-big",
        });
      }
      const hugeBlocks = Array.from({ length: 96 }, () => "H".repeat(16_000));
      const pushed = await store.queuePush(
        {
          toFpr: bob.fpr,
          fromFpr: alice.fpr,
          msgId: "HUGE_1536K",
          blocks: hugeBlocks,
          createdAt: fixedNow,
          expiresAt: fixedNow + 60_000,
        },
        100,
        fixedNow,
      );
      expect(pushed.ok).toBe(true);

      for (const budget of [65_536, 1_499_999]) {
        blocksSelectCount = 0;
        peekCalls = 0;
        const page = await engine.sync(bob.fpr, { omitMembers: true, maxBytes: budget });
        expect(page.messages).toHaveLength(0);
        expect(page.has_more).toBe(true);
        expect(blocksSelectCount).toBe(0);
        expect(peekCalls).toBeLessThanOrEqual(2);
      }

      blocksSelectCount = 0;
      peekCalls = 0;
      const tombPage = await engine.sync(bob.fpr, { omitMembers: true, maxBytes: 1_500_000 });
      expect(tombPage.messages).toHaveLength(1);
      expect(tombPage.messages[0].oversized).toBe(true);
      expect(tombPage.messages[0].blocks).toEqual([]);
      expect(tombPage.messages[0].msg_id).toBe("HUGE_1536K");
      expect(blocksSelectCount).toBe(0);
      expect(peekCalls).toBeLessThanOrEqual(2);
    }
  });

  it("NEW7-P2-02: SQLite 流式路径在 SELECT blocks 发生瞬时存储异常时必须上抛错误而非静默跳过消息，真正缺失行仍正常跳过", async () => {
    const fixedNow = 1_797_400_000_000;
    const baseSql = createSqliteAdapter();
    migrateRoomSchema(baseSql);

    let failFirstBlocksRead = false;
    let deleteRowBeforeBodyRead: number | null = null;
    const faultSql: SqlStorageLike = {
      exec<T extends Record<string, SqlStorageValueLike> = Record<string, SqlStorageValueLike>>(
        query: string,
        ...bindings: unknown[]
      ): SqlCursorLike<T> {
        const upper = query.trim().toUpperCase();
        if (upper.startsWith("SELECT BLOCKS FROM QUEUE")) {
          if (failFirstBlocksRead) {
            failFirstBlocksRead = false;
            throw new Error("SQLITE_IOERR: simulated transient body read failure");
          }
          if (deleteRowBeforeBodyRead !== null && Number(bindings[0]) === deleteRowBeforeBodyRead) {
            const rid = deleteRowBeforeBodyRead;
            deleteRowBeforeBodyRead = null;
            baseSql.exec("DELETE FROM queue WHERE id = ?", rid);
          }
        }
        return baseSql.exec<T>(query, ...bindings);
      },
    };

    const store = new DurableObjectSqliteStore(faultSql);
    const p1 = await store.queuePush(
      { toFpr: bob.fpr, fromFpr: alice.fpr, msgId: "M1", blocks: ["BLK_1"], createdAt: fixedNow, expiresAt: fixedNow + 60_000 },
      100,
      fixedNow,
    );
    const p2 = await store.queuePush(
      { toFpr: bob.fpr, fromFpr: alice.fpr, msgId: "M2", blocks: ["BLK_2"], createdAt: fixedNow + 1, expiresAt: fixedNow + 60_000 },
      100,
      fixedNow,
    );
    expect(p1.ok && p2.ok).toBe(true);

    // 1. 瞬时存储异常必须直接抛出，绝不返回空页或跳过 M1 乱序下发 M2！
    failFirstBlocksRead = true;
    await expect(store.queuePeek(bob.fpr, 1_500_000, fixedNow)).rejects.toThrow(/SQLITE_IOERR/);

    // 2. 故障恢复后按原始顺序完整交付 [M1, M2]
    const intact = await store.queuePeek(bob.fpr, 1_500_000, fixedNow);
    expect(intact.messages.map((m) => m.msg_id)).toEqual(["M1", "M2"]);
    expect(intact.hasMore).toBe(false);

    // 3. 真正并发删除导致的缺失行（非存储异常）应安全跳过并继续交付 M2
    deleteRowBeforeBodyRead = Number(p1.id);
    const afterAbsent = await store.queuePeek(bob.fpr, 1_500_000, fixedNow);
    expect(afterAbsent.messages.map((m) => m.msg_id)).toEqual(["M2"]);
    expect(afterAbsent.hasMore).toBe(false);
  });
});
