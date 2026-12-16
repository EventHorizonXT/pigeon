import * as openpgp from "openpgp";
import { beforeAll, describe, expect, it } from "vitest";
import { MemoryRoomStore, authPayload } from "../src/core/index";
import { createVercelRoomHandler, resolveRedisKeyPrefix } from "../src/handler";
import { UpstashRedisStore } from "../src/redis-store";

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

/** 模拟 Upstash REST 端点的内存 Redis 实现（覆盖所有命令与新版原子 Lua 脚本） */
function createMockUpstashFetch(): typeof fetch {
  const strings = new Map<string, string>();
  const hashes = new Map<string, Map<string, string>>();
  const sets = new Map<string, Set<string>>();
  const zsets = new Map<string, Map<string, number>>();
  const counters = new Map<string, number>();

  const getHash = (k: string) => {
    if (!hashes.has(k)) hashes.set(k, new Map());
    return hashes.get(k)!;
  };
  const getZset = (k: string) => {
    if (!zsets.has(k)) zsets.set(k, new Map());
    return zsets.get(k)!;
  };
  const zrangeAsc = (k: string): string[] => {
    const map = zsets.get(k);
    if (!map) return [];
    return [...map.entries()].sort((a, b) => a[1] - b[1]).map(([m]) => m);
  };

  const exec = (cmd: Array<string | number>): unknown => {
    const op = String(cmd[0]).toUpperCase();
    switch (op) {
      case "SET":
        strings.set(String(cmd[1]), String(cmd[2]));
        return "OK";
      case "GET":
        return strings.get(String(cmd[1])) ?? null;
      case "DEL": {
        let count = 0;
        for (const k of cmd.slice(1).map(String)) {
          if (strings.delete(k) || hashes.delete(k) || sets.delete(k) || zsets.delete(k)) count++;
        }
        return count;
      }
      case "HGET":
        return hashes.get(String(cmd[1]))?.get(String(cmd[2])) ?? null;
      case "HSET": {
        getHash(String(cmd[1])).set(String(cmd[2]), String(cmd[3]));
        return 1;
      }
      case "HGETALL": {
        const map = hashes.get(String(cmd[1]));
        if (!map) return [];
        const flat: string[] = [];
        for (const [k, v] of map.entries()) flat.push(k, v);
        return flat;
      }
      case "HDEL":
        return hashes.get(String(cmd[1]))?.delete(String(cmd[2])) ? 1 : 0;
      case "SADD": {
        const key = String(cmd[1]);
        if (!sets.has(key)) sets.set(key, new Set());
        sets.get(key)!.add(String(cmd[2]));
        return 1;
      }
      case "SMEMBERS":
        return [...(sets.get(String(cmd[1])) ?? [])];
      case "EXPIRE":
        return 1;
      case "ZADD": {
        getZset(String(cmd[1])).set(String(cmd[3]), Number(cmd[2]));
        return 1;
      }
      case "ZREM":
        return zsets.get(String(cmd[1]))?.delete(String(cmd[2])) ? 1 : 0;
      case "ZREMRANGEBYSCORE": {
        const map = zsets.get(String(cmd[1]));
        if (!map) return 0;
        const max = Number(cmd[3]);
        let removed = 0;
        for (const [m, s] of map.entries()) {
          if (s <= max) {
            map.delete(m);
            removed++;
          }
        }
        return removed;
      }
      case "ZRANGEBYSCORE": {
        const map = zsets.get(String(cmd[1]));
        if (!map) return [];
        const min = Number(cmd[2]);
        const out: string[] = [];
        for (const [m, s] of map.entries()) {
          if (s >= min) out.push(m);
        }
        return out;
      }
      case "EVAL": {
        const script = String(cmd[1]);
        const numKeys = Number(cmd[2]);
        const keys = cmd.slice(3, 3 + numKeys).map(String);
        const argv = cmd.slice(3 + numKeys).map(String);

        if (script.includes("TAG:NONCE_CONSUME")) {
          const val = strings.get(keys[0]);
          if (!val) return 0;
          strings.delete(keys[0]);
          return Number(val) >= Number(argv[0]) ? 1 : 0;
        }
        if (script.includes("TAG:MEMBER_JOIN")) {
          const map = getHash(keys[0]);
          const fpr = argv[0];
          const incoming = JSON.parse(argv[1]) as Record<string, unknown>;
          const maxMembers = Number(argv[2]);
          const existingRaw = map.get(fpr);
          if (existingRaw) {
            const existing = JSON.parse(existingRaw) as Record<string, unknown>;
            existing.publicKey = incoming.publicKey;
            if (incoming.bundle !== null && incoming.bundle !== undefined) existing.bundle = incoming.bundle;
            existing.updatedAt = incoming.updatedAt;
            existing.gen = (Number(existing.gen) || 1) + 1;
            const encoded = JSON.stringify(existing);
            map.set(fpr, encoded);
            return ["updated", encoded];
          }
          if (map.size >= maxMembers) return ["room_full", ""];
          incoming.gen = 1;
          const encoded = JSON.stringify(incoming);
          map.set(fpr, encoded);
          return ["inserted", encoded];
        }
        if (script.includes("TAG:MEMBER_UPDATE")) {
          const map = getHash(keys[0]);
          const fpr = argv[0];
          const expectedGen = Number(argv[1]);
          const patch = JSON.parse(argv[2]) as {
            publicKey?: string | null;
            hasBundle?: boolean;
            bundle?: string | null;
            updatedAt: number;
          };
          const existingRaw = map.get(fpr);
          if (!existingRaw) return ["not_found", ""];
          const existing = JSON.parse(existingRaw) as Record<string, unknown>;
          const curGen = Number(existing.gen) || 1;
          if (expectedGen > 0 && curGen !== expectedGen) return ["conflict", existingRaw];
          if (patch.publicKey) existing.publicKey = patch.publicKey;
          if (patch.hasBundle) existing.bundle = patch.bundle ?? null;
          existing.updatedAt = patch.updatedAt;
          existing.gen = curGen + 1;
          const encoded = JSON.stringify(existing);
          map.set(fpr, encoded);
          return ["updated", encoded];
        }
        if (script.includes("TAG:MEMBER_DELETE")) {
          const fpr = argv[0];
          const sessionPrefix = argv[1];
          hashes.get(keys[0])?.delete(fpr);
          zsets.get(keys[1])?.delete(fpr);
          zsets.delete(keys[2]);
          hashes.delete(keys[3]);
          zsets.delete(keys[5]);
          hashes.delete(keys[6]);
          hashes.delete(keys[7]);
          const sess = sets.get(keys[4]);
          if (sess) {
            for (const h of sess) strings.delete(`${sessionPrefix}${h}`);
          }
          sets.delete(keys[4]);
          return 1;
        }
        if (script.includes("TAG:SESSION_PUT_IF_MEMBER")) {
          const existingRaw = hashes.get(keys[0])?.get(argv[0]);
          if (!existingRaw) return 0;
          const existing = JSON.parse(existingRaw) as { gen?: number };
          if ((Number(existing.gen) || 1) !== Number(argv[1])) return 0;
          strings.set(keys[1], argv[0]);
          if (!sets.has(keys[2])) sets.set(keys[2], new Set());
          sets.get(keys[2])!.add(argv[2]);
          return 1;
        }
        const pruneExpired = (
          ord: Map<string, number>,
          data: Map<string, string>,
          exp: Map<string, number>,
          dedup: Map<string, string>,
          meta: Map<string, string>,
          now: number,
          limit: number,
        ): number => {
          let curBytes = Number(meta.get("__bytes") ?? "0") || 0;
          const expired = [...exp.entries()]
            .filter(([, score]) => score < now)
            .sort((a, b) => a[1] - b[1])
            .slice(0, limit);
          for (const [eid] of expired) {
            ord.delete(eid);
            exp.delete(eid);
            data.delete(eid);
            const mval = meta.get(eid);
            if (mval) {
              const sep = mval.indexOf("|");
              if (sep >= 0) {
                const esz = Number(mval.slice(0, sep)) || 0;
                const ededup = mval.slice(sep + 1);
                curBytes = Math.max(0, curBytes - esz);
                if (ededup && dedup.get(ededup) === eid) dedup.delete(ededup);
              }
              meta.delete(eid);
            }
          }
          meta.set("__bytes", String(curBytes));
          return curBytes;
        };
        if (script.includes("TAG:QUEUE_PUSH")) {
          const ord = getZset(keys[0]);
          const data = getHash(keys[1]);
          const seqKey = keys[2];
          const exp = getZset(keys[3]);
          const dedup = getHash(keys[4]);
          const meta = getHash(keys[5]);

          const payloadRaw = argv[0];
          const dedupField = argv[1];
          const maxQueue = Number(argv[2]);
          const now = Number(argv[3]);
          const expiresAt = Number(argv[5]);
          const byteSize = Number(argv[6]);
          const maxQueueBytes = Number(argv[7]);

          let curBytes = pruneExpired(ord, data, exp, dedup, meta, now, 64);

          const existingId = dedup.get(dedupField);
          if (existingId) {
            const existingExp = exp.get(existingId) ?? 0;
            if (existingExp >= now && data.has(existingId)) {
              return ["dup", existingId];
            }
            dedup.delete(dedupField);
          }

          if (ord.size >= maxQueue || curBytes + byteSize > maxQueueBytes) {
            return ["full", ""];
          }

          const seq = (counters.get(seqKey) ?? 0) + 1;
          counters.set(seqKey, seq);
          const id = String(seq);
          curBytes += byteSize;
          ord.set(id, seq);
          exp.set(id, expiresAt);
          data.set(id, payloadRaw);
          dedup.set(dedupField, id);
          meta.set(id, `${byteSize}|${dedupField}`);
          meta.set("__bytes", String(curBytes));
          return ["ok", id];
        }
        if (script.includes("TAG:QUEUE_PEEK")) {
          const ord = getZset(keys[0]);
          const data = getHash(keys[1]);
          const exp = getZset(keys[2]);
          const dedup = getHash(keys[3]);
          const meta = getHash(keys[4]);
          const now = Number(argv[0]);
          const maxBytes = Number(argv[1]);

          pruneExpired(ord, data, exp, dedup, meta, now, 128);
          const ids = zrangeAsc(keys[0]).slice(0, 128);
          const out: string[] = [];
          let usedBytes = 0;
          let hasMore = "0";
          let included = 0;
          for (const id of ids) {
            const raw = data.get(id);
            if (!raw) {
              ord.delete(id);
              exp.delete(id);
              continue;
            }
            const sz = raw.length + id.length + 32;
            if (included > 0 && usedBytes + sz > maxBytes) {
              hasMore = "1";
              break;
            }
            out.push(id, raw);
            usedBytes += sz;
            included += 1;
          }
          if (hasMore === "0" && ord.size > included) hasMore = "1";
          return [hasMore, out];
        }
        if (script.includes("TAG:QUEUE_COUNT")) {
          const ord = getZset(keys[0]);
          const data = getHash(keys[1]);
          const exp = getZset(keys[2]);
          const dedup = getHash(keys[3]);
          const meta = getHash(keys[4]);
          const now = Number(argv[0]);
          pruneExpired(ord, data, exp, dedup, meta, now, 128);
          return ord.size;
        }
        if (script.includes("TAG:QUEUE_ACK")) {
          const ord = zsets.get(keys[0]);
          const data = hashes.get(keys[1]);
          const exp = zsets.get(keys[2]);
          const dedup = hashes.get(keys[3]);
          const meta = hashes.get(keys[4]);
          let curBytes = Number(meta?.get("__bytes") ?? "0") || 0;
          let removed = 0;
          for (const id of argv) {
            if (ord?.delete(id)) removed += 1;
            exp?.delete(id);
            data?.delete(id);
            const mval = meta?.get(id);
            if (mval) {
              const sep = mval.indexOf("|");
              if (sep >= 0) {
                const esz = Number(mval.slice(0, sep)) || 0;
                const ededup = mval.slice(sep + 1);
                curBytes = Math.max(0, curBytes - esz);
                if (ededup && dedup?.get(ededup) === id) dedup.delete(ededup);
              }
              meta?.delete(id);
            }
          }
          meta?.set("__bytes", String(curBytes));
          return removed;
        }
        throw new Error(`Unknown Lua script: ${script}`);
      }
      default:
        throw new Error(`Unsupported mock Redis cmd: ${op}`);
    }
  };

  return (async (_input, init) => {
    const args = JSON.parse(String(init?.body ?? "[]")) as Array<string | number>;
    const result = exec(args);
    return new Response(JSON.stringify({ result }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  }) as typeof fetch;
}

describe("Vercel Serverless Room Handler + UpstashRedisStore", () => {
  let alice: User;
  let bob: User;
  let charlie: User;

  beforeAll(async () => {
    [alice, bob, charlie] = await Promise.all([makeUser("alice"), makeUser("bob"), makeUser("charlie")]);
  });

  it("handles full HTTP lifecycle with UpstashRedisStore and Vercel rewrite query routing", async () => {
    const redisStore = new UpstashRedisStore({
      restUrl: "https://mock-upstash.example.com",
      restToken: "tok",
      keyPrefix: "pigeon:test:",
      fetchImpl: createMockUpstashFetch(),
    });
    const handler = createVercelRoomHandler({
      env: {
        ROOM_MODE: "dm",
        ROOM_NAME: "Vercel 私聊",
        ROOM_SECRET: "vc-pass-77",
      },
      store: redisStore,
    });

    // CORS preflight
    const pre = await handler(new Request("https://room.vercel.app/api/join", { method: "OPTIONS" }));
    expect(pre.status).toBe(204);
    expect(pre.headers.get("Access-Control-Allow-Origin")).toBe("*");

    // Health via rewrite (?r=health)
    const hRes = await handler(new Request("https://room.vercel.app/api/room?r=health", { method: "GET" }));
    expect(hRes.status).toBe(200);
    const health = await hRes.json();
    expect(health).toMatchObject({
      ok: true,
      kind: "pigeon-room",
      protocol: 2,
      mode: "dm",
      room_name: "Vercel 私聊",
      requires_secret: true,
      transport: ["http"],
    });

    const post = (route: string, body: unknown, token?: string) =>
      handler(
        new Request(`https://room.vercel.app/api/${route}`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(token ? { Authorization: `Bearer ${token}` } : {}),
          },
          body: JSON.stringify(body),
        }),
      );

    // Alice joins
    const c1 = (await (await post("challenge", {})).json()) as { nonce: string };
    const j1Res = await post("join", {
      fingerprint: alice.fpr,
      public_key: alice.pub,
      bundle: '{"v":2,"u":"alice"}',
      sig_b64: await sign(alice, "pigeon-room-join", c1.nonce),
      nonce: c1.nonce,
      secret: "vc-pass-77",
    });
    expect(j1Res.status).toBe(200);
    const j1 = (await j1Res.json()) as { token: string; room: { members: unknown[] } };
    expect(j1.room.members).toHaveLength(1);

    // Bob joins
    const c2 = (await (await post("challenge", {})).json()) as { nonce: string };
    const j2Res = await post("join", {
      fingerprint: bob.fpr,
      public_key: bob.pub,
      bundle: '{"v":2,"u":"bob"}',
      sig_b64: await sign(bob, "pigeon-room-join", c2.nonce),
      nonce: c2.nonce,
      secret: "vc-pass-77",
    });
    expect(j2Res.status).toBe(200);
    const j2 = (await j2Res.json()) as { token: string; room: { members: unknown[] } };
    expect(j2.room.members).toHaveLength(2);

    // Charlie blocked by DM 2-member lock
    const c3 = (await (await post("challenge", {})).json()) as { nonce: string };
    const j3Res = await post("join", {
      fingerprint: charlie.fpr,
      public_key: charlie.pub,
      sig_b64: await sign(charlie, "pigeon-room-join", c3.nonce),
      nonce: c3.nonce,
      secret: "vc-pass-77",
    });
    expect(j3Res.status).toBe(403);
    expect((await j3Res.json()).error.code).toBe("room_full");

    // Alice sends encrypted blocks -> Bob syncs and receives them
    const sRes = await post("send", { msg_id: "VC01", blocks: ["BLK-A"] }, j1.token);
    expect(sRes.status).toBe(200);
    expect((await sRes.json()).queued).toBe(1);

    const syncRes = await post("sync", {}, j2.token);
    expect(syncRes.status).toBe(200);
    const syncData = await syncRes.json();
    expect(syncData.messages).toHaveLength(1);
    expect(syncData.messages[0].msg_id).toBe("VC01");
    expect(syncData.messages[0].queue_id).toBeTruthy();
    expect(syncData.room.members).toHaveLength(2);

    // 未 ACK 前仍在队列中（P0-5）
    const syncBeforeAck = await post("sync", {}, j2.token);
    expect((await syncBeforeAck.json()).messages).toHaveLength(1);

    // 显式 POST /api/ack 后队列清空
    const ackRes = await post("ack", { queue_ids: [syncData.messages[0].queue_id] }, j2.token);
    expect(ackRes.status).toBe(200);
    expect((await ackRes.json()).acked).toBe(1);

    const syncRes2 = await post("sync", {}, j2.token);
    expect((await syncRes2.json()).messages).toHaveLength(0);

    // Leave revokes token
    const leaveRes = await post("leave", {}, j1.token);
    expect(leaveRes.status).toBe(200);
    const sendAfterLeave = await post("send", { msg_id: "VC02", blocks: ["NO"] }, j1.token);
    expect(sendAfterLeave.status).toBe(401);
  });

  it("P1-4: expired entries in Redis queue are pruned before capacity check", async () => {
    const store = new UpstashRedisStore({
      restUrl: "https://mock-upstash.example.com",
      restToken: "tok",
      keyPrefix: "pigeon:test:exp:",
      fetchImpl: createMockUpstashFetch(),
    });
    const t0 = 1_700_000_000_000;
    // 填满 2 条（maxQueue=2）
    expect((await store.queuePush({ toFpr: bob.fpr, fromFpr: alice.fpr, msgId: "M1", blocks: ["a"], createdAt: t0, expiresAt: t0 + 1000 }, 2, t0)).ok).toBe(true);
    expect((await store.queuePush({ toFpr: bob.fpr, fromFpr: alice.fpr, msgId: "M2", blocks: ["b"], createdAt: t0, expiresAt: t0 + 1000 }, 2, t0)).ok).toBe(true);
    expect((await store.queuePush({ toFpr: bob.fpr, fromFpr: alice.fpr, msgId: "M3", blocks: ["c"], createdAt: t0, expiresAt: t0 + 5000 }, 2, t0)).ok).toBe(false);
    // 过期后立刻腾出容量，不再被过期项永久卡死
    const t1 = t0 + 2000;
    expect((await store.queuePush({ toFpr: bob.fpr, fromFpr: alice.fpr, msgId: "M3", blocks: ["c"], createdAt: t1, expiresAt: t1 + 5000 }, 2, t1)).ok).toBe(true);
    expect(await store.queueCount(bob.fpr, t1)).toBe(1);
  });

  it("P1-16: isolates Preview vs Production Redis keyspace, blocks ALLOW_MEMORY_STORE in production, reports storage_ready", async () => {
    const prodPrefix = resolveRedisKeyPrefix({ VERCEL_ENV: "production", VERCEL_PROJECT_ID: "prj_123" });
    const prevPrefix = resolveRedisKeyPrefix({
      VERCEL_ENV: "preview",
      VERCEL_PROJECT_ID: "prj_123",
      VERCEL_GIT_COMMIT_REF: "feat-ui",
    });
    expect(prodPrefix).not.toBe(prevPrefix);
    expect(prodPrefix).toBe("pigeon:production:prj_123:");
    expect(prevPrefix).toBe("pigeon:preview:prj_123:feat-ui:");

    // 空/纯冒号前缀被拒
    expect(() => resolveRedisKeyPrefix({ REDIS_KEY_PREFIX: ":::" })).toThrow();

    // 生产环境禁止 ALLOW_MEMORY_STORE=1
    const prodMemHandler = createVercelRoomHandler({
      env: { ROOM_MODE: "group", ROOM_SECRET: "prod-sec", VERCEL_ENV: "production", ALLOW_MEMORY_STORE: "1" },
    });
    const healthRes = await prodMemHandler(new Request("https://room.vercel.app/health", { method: "GET" }));
    expect(healthRes.status).toBe(200);
    expect((await healthRes.json()).storage_ready).toBe(false);
    const chRes = await prodMemHandler(new Request("https://room.vercel.app/api/challenge", { method: "POST" }));
    expect(chRes.status).toBe(503);
    expect((await chRes.json()).error.code).toBe("storage_not_configured");
  });

  it("returns 503 storage_not_configured if Redis env vars are missing", async () => {
    const handler = createVercelRoomHandler({ env: { ROOM_MODE: "group", ROOM_SECRET: "vc-sec" } });
    const res = await handler(new Request("https://room.vercel.app/api/challenge", { method: "POST" }));
    expect(res.status).toBe(503);
    expect((await res.json()).error.code).toBe("storage_not_configured");
  });

  it("health works even without Redis env vars configured yet", async () => {
    const handler = createVercelRoomHandler({
      env: { ROOM_MODE: "group", ROOM_NAME: "预检群", ROOM_SECRET: "precheck-sec" },
      store: new MemoryRoomStore(),
    });
    const res = await handler(new Request("https://room.vercel.app/health", { method: "GET" }));
    expect(res.status).toBe(200);
    expect((await res.json()).room_name).toBe("预检群");
  });
});
