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
      run(...params: unknown[]): void;
    };
  };
};

/** 用 Node 22 内置 SQLite 驱动完整模拟 Cloudflare Durable Object SqlStorage 语义 */
function createSqliteAdapter(): SqlStorageLike {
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
        };
      }
      const stmt = db.prepare(trimmed);
      const isQuery = upper.startsWith("SELECT ");
      if (isQuery) {
        const rows = stmt.all(...(bindings as Array<string | number | null | Uint8Array>)) as T[];
        return {
          toArray: () => rows,
          one: () => {
            if (rows.length === 0) throw new Error("Expected one row");
            return rows[0];
          },
        };
      }
      stmt.run(...(bindings as Array<string | number | null | Uint8Array>));
      return {
        toArray: () => [],
        one: () => ({}) as T,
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

    const c2 = await engine.issueChallenge();
    const j2 = await engine.join({
      fingerprint: bob.fpr,
      public_key: bob.pub,
      bundle: '{"v":2,"owner":"bob"}',
      sig_b64: await sign(bob, "pigeon-room-join", c2.nonce),
      nonce: c2.nonce,
      secret: "cf-secret-42",
    });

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
});
