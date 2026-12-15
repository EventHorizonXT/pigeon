// Upstash Redis / Vercel KV REST API 存储适配（实现 @pigeon/room-core 的 RoomStore）
// 所有多步读写均在单次 Redis Lua 脚本内原子完成：
// - 成员加入/更新/删除/会话签发均在 Lua 内合并与校验 gen，杜绝先读后写竞态与离房复活
// - 队列使用有序集合 + 哈希在 Lua 内原子清理过期、去重、限流、分页读取与幂等 ACK
import type {
  MemberJoinResult,
  MemberUpdateResult,
  QueuedMessage,
  QueuePeekResult,
  QueuePushResult,
  RoomStore,
  StoredMember,
  WireMessage,
} from "./core/index.js";

export interface UpstashRedisConfig {
  restUrl: string;
  restToken: string;
  keyPrefix: string;
  fetchImpl?: typeof fetch;
}

interface UpstashReply<T = unknown> {
  result?: T;
  error?: string;
}

const LUA_NONCE_CONSUME = `
-- TAG:NONCE_CONSUME
local val = redis.call('GET', KEYS[1])
if not val then return 0 end
redis.call('DEL', KEYS[1])
return tonumber(val) >= tonumber(ARGV[1]) and 1 or 0
`;

// 在 Lua 内部直接合并既有成员字段并递增 gen，无外部 HGET 竞态
const LUA_MEMBER_JOIN = `
-- TAG:MEMBER_JOIN
local existingRaw = redis.call('HGET', KEYS[1], ARGV[1])
local incoming = cjson.decode(ARGV[2])
local maxMembers = tonumber(ARGV[3])
if existingRaw then
  local existing = cjson.decode(existingRaw)
  existing.publicKey = incoming.publicKey
  if incoming.bundle ~= cjson.null and incoming.bundle ~= nil then
    existing.bundle = incoming.bundle
  end
  existing.updatedAt = incoming.updatedAt
  existing.gen = (tonumber(existing.gen) or 1) + 1
  local encoded = cjson.encode(existing)
  redis.call('HSET', KEYS[1], ARGV[1], encoded)
  return {'updated', encoded}
end
local cnt = redis.call('HLEN', KEYS[1])
if cnt >= maxMembers then
  return {'room_full', ''}
end
incoming.gen = 1
local encoded = cjson.encode(incoming)
redis.call('HSET', KEYS[1], ARGV[1], encoded)
return {'inserted', encoded}
`;

// 仅更新既有成员，支持 expectedGen CAS，绝不复活已删除成员
const LUA_MEMBER_UPDATE = `
-- TAG:MEMBER_UPDATE
local existingRaw = redis.call('HGET', KEYS[1], ARGV[1])
if not existingRaw then
  return {'not_found', ''}
end
local existing = cjson.decode(existingRaw)
local expectedGen = tonumber(ARGV[2])
local curGen = tonumber(existing.gen) or 1
if expectedGen and expectedGen > 0 and curGen ~= expectedGen then
  return {'conflict', existingRaw}
end
local patch = cjson.decode(ARGV[3])
if patch.publicKey ~= nil and patch.publicKey ~= cjson.null then
  existing.publicKey = patch.publicKey
end
if patch.hasBundle == true then
  existing.bundle = patch.bundle
end
existing.updatedAt = patch.updatedAt
existing.gen = curGen + 1
local encoded = cjson.encode(existing)
redis.call('HSET', KEYS[1], ARGV[1], encoded)
return {'updated', encoded}
`;

// 原子删除成员、在线心跳、待收队列与该成员名下全部会话
const LUA_MEMBER_DELETE = `
-- TAG:MEMBER_DELETE
local fpr = ARGV[1]
local sessionPrefix = ARGV[2]
redis.call('HDEL', KEYS[1], fpr)
redis.call('ZREM', KEYS[2], fpr)
redis.call('DEL', KEYS[3], KEYS[4])
local hashes = redis.call('SMEMBERS', KEYS[5])
for i = 1, #hashes do
  redis.call('DEL', sessionPrefix .. hashes[i])
end
redis.call('DEL', KEYS[5])
return 1
`;

// 仅当成员存在且 gen 匹配时写入会话令牌
const LUA_SESSION_PUT_IF_MEMBER = `
-- TAG:SESSION_PUT_IF_MEMBER
local existingRaw = redis.call('HGET', KEYS[1], ARGV[1])
if not existingRaw then return 0 end
local existing = cjson.decode(existingRaw)
if (tonumber(existing.gen) or 1) ~= tonumber(ARGV[2]) then return 0 end
local ttl = tonumber(ARGV[4])
redis.call('SET', KEYS[2], ARGV[1], 'EX', ttl)
redis.call('SADD', KEYS[3], ARGV[3])
redis.call('EXPIRE', KEYS[3], ttl)
return 1
`;

// 单脚本内清理过期 → (from, msg_id) 去重 → 统计有效条数 → 写入，并保持不缩短 key TTL
const LUA_QUEUE_PUSH = `
-- TAG:QUEUE_PUSH
local ordKey = KEYS[1]
local dataKey = KEYS[2]
local seqKey = KEYS[3]
local payloadRaw = ARGV[1]
local fromFpr = ARGV[2]
local msgId = ARGV[3]
local maxQueue = tonumber(ARGV[4])
local now = tonumber(ARGV[5])
local ttlMs = tonumber(ARGV[6])

local ids = redis.call('ZRANGE', ordKey, 0, -1)
local validCount = 0
for i = 1, #ids do
  local id = ids[i]
  local raw = redis.call('HGET', dataKey, id)
  if not raw then
    redis.call('ZREM', ordKey, id)
  else
    local item = cjson.decode(raw)
    if (tonumber(item.expiresAt) or 0) < now then
      redis.call('ZREM', ordKey, id)
      redis.call('HDEL', dataKey, id)
    else
      validCount = validCount + 1
      if item.from == fromFpr and item.msg_id == msgId then
        return {'dup', id}
      end
    end
  end
end

if validCount >= maxQueue then
  return {'full', ''}
end

local seq = redis.call('INCR', seqKey)
local id = tostring(seq)
redis.call('ZADD', ordKey, seq, id)
redis.call('HSET', dataKey, id, payloadRaw)

local curPttl = redis.call('PTTL', ordKey)
if curPttl < ttlMs then
  redis.call('PEXPIRE', ordKey, ttlMs)
  redis.call('PEXPIRE', dataKey, ttlMs)
end
return {'ok', id}
`;

// 清理过期并按字节预算分页读取（不删除）
const LUA_QUEUE_PEEK = `
-- TAG:QUEUE_PEEK
local ordKey = KEYS[1]
local dataKey = KEYS[2]
local now = tonumber(ARGV[1])
local maxBytes = tonumber(ARGV[2])

local ids = redis.call('ZRANGE', ordKey, 0, -1)
local out = {}
local usedBytes = 0
local hasMore = '0'

for i = 1, #ids do
  local id = ids[i]
  local raw = redis.call('HGET', dataKey, id)
  if not raw then
    redis.call('ZREM', ordKey, id)
  else
    local item = cjson.decode(raw)
    if (tonumber(item.expiresAt) or 0) < now then
      redis.call('ZREM', ordKey, id)
      redis.call('HDEL', dataKey, id)
    else
      local sz = #raw + #id + 32
      if #out > 0 and (usedBytes + sz) > maxBytes then
        hasMore = '1'
        break
      end
      table.insert(out, id)
      table.insert(out, raw)
      usedBytes = usedBytes + sz
    end
  end
end

return {hasMore, out}
`;

// 统计未过期队列长度（顺带清理过期）
const LUA_QUEUE_COUNT = `
-- TAG:QUEUE_COUNT
local ordKey = KEYS[1]
local dataKey = KEYS[2]
local now = tonumber(ARGV[1])
local ids = redis.call('ZRANGE', ordKey, 0, -1)
local valid = 0
for i = 1, #ids do
  local id = ids[i]
  local raw = redis.call('HGET', dataKey, id)
  if not raw then
    redis.call('ZREM', ordKey, id)
  else
    local item = cjson.decode(raw)
    if (tonumber(item.expiresAt) or 0) < now then
      redis.call('ZREM', ordKey, id)
      redis.call('HDEL', dataKey, id)
    else
      valid = valid + 1
    end
  end
end
return valid
`;

// 幂等确认并删除指定 queue_ids
const LUA_QUEUE_ACK = `
-- TAG:QUEUE_ACK
local ordKey = KEYS[1]
local dataKey = KEYS[2]
local removed = 0
for i = 1, #ARGV do
  local id = ARGV[i]
  local r1 = redis.call('ZREM', ordKey, id)
  redis.call('HDEL', dataKey, id)
  if r1 > 0 then removed = removed + 1 end
end
return removed
`;

export class UpstashRedisStore implements RoomStore {
  private readonly url: string;
  private readonly token: string;
  private readonly prefix: string;
  private readonly fetchImpl: typeof fetch;

  constructor(cfg: UpstashRedisConfig) {
    this.url = cfg.restUrl.replace(/\/+$/, "");
    this.token = cfg.restToken;
    this.prefix = cfg.keyPrefix;
    this.fetchImpl = cfg.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
  }

  private k(suffix: string): string {
    return `${this.prefix}${suffix}`;
  }

  private async cmd<T = unknown>(args: Array<string | number>): Promise<T> {
    const res = await this.fetchImpl(this.url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(args),
    });
    if (!res.ok) {
      throw new Error(`Upstash REST 请求失败 (${res.status})`);
    }
    const data = (await res.json()) as UpstashReply<T>;
    if (data.error) {
      throw new Error(`Upstash Redis 错误: ${data.error}`);
    }
    return data.result as T;
  }

  async noncePut(nonce: string, expiresAt: number): Promise<void> {
    const ttlMs = Math.max(1000, expiresAt - Date.now());
    await this.cmd(["SET", this.k(`nonce:${nonce}`), String(expiresAt), "PX", ttlMs]);
  }

  async nonceConsume(nonce: string, now: number): Promise<boolean> {
    const ok = await this.cmd<number>([
      "EVAL",
      LUA_NONCE_CONSUME,
      1,
      this.k(`nonce:${nonce}`),
      String(now),
    ]);
    return Number(ok) === 1;
  }

  async memberGet(fpr: string): Promise<StoredMember | null> {
    const raw = await this.cmd<string | null>(["HGET", this.k("members"), fpr]);
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as StoredMember;
      return { ...parsed, gen: Number(parsed.gen ?? 1) };
    } catch {
      return null;
    }
  }

  async memberList(): Promise<StoredMember[]> {
    const flat = await this.cmd<string[] | Record<string, string>>(["HGETALL", this.k("members")]);
    const list: StoredMember[] = [];
    const pushRaw = (raw: string) => {
      try {
        const parsed = JSON.parse(raw) as StoredMember;
        list.push({ ...parsed, gen: Number(parsed.gen ?? 1) });
      } catch {
        // 忽略损坏记录
      }
    };
    if (Array.isArray(flat)) {
      for (let i = 1; i < flat.length; i += 2) pushRaw(flat[i]);
    } else if (flat && typeof flat === "object") {
      for (const v of Object.values(flat)) pushRaw(v);
    }
    return list.sort((a, b) => a.joinedAt - b.joinedAt);
  }

  async memberJoinAtomic(member: Omit<StoredMember, "gen">, maxMembers: number): Promise<MemberJoinResult> {
    const reply = await this.cmd<[string, string]>([
      "EVAL",
      LUA_MEMBER_JOIN,
      1,
      this.k("members"),
      member.fingerprint,
      JSON.stringify(member),
      String(maxMembers),
    ]);
    const status = Array.isArray(reply) ? reply[0] : "room_full";
    const raw = Array.isArray(reply) ? reply[1] : "";
    if (status === "inserted" || status === "updated") {
      const parsed = raw ? (JSON.parse(raw) as StoredMember) : { ...member, gen: 1 };
      return { status, member: { ...parsed, gen: Number(parsed.gen ?? 1) } };
    }
    return { status: "room_full" };
  }

  async memberUpdateIfExists(
    fpr: string,
    patch: { publicKey?: string; bundle?: string | null; updatedAt: number },
    expectedGen?: number,
  ): Promise<MemberUpdateResult> {
    const reply = await this.cmd<[string, string]>([
      "EVAL",
      LUA_MEMBER_UPDATE,
      1,
      this.k("members"),
      fpr,
      String(expectedGen ?? 0),
      JSON.stringify({
        publicKey: patch.publicKey ?? null,
        hasBundle: patch.bundle !== undefined,
        bundle: patch.bundle ?? null,
        updatedAt: patch.updatedAt,
      }),
    ]);
    const status = Array.isArray(reply) ? reply[0] : "not_found";
    const raw = Array.isArray(reply) ? reply[1] : "";
    if (status === "updated" || status === "conflict") {
      const parsed = raw ? (JSON.parse(raw) as StoredMember) : undefined;
      return { status, member: parsed ? { ...parsed, gen: Number(parsed.gen ?? 1) } : undefined };
    }
    return { status: "not_found" };
  }

  async memberDelete(fpr: string): Promise<void> {
    await this.cmd([
      "EVAL",
      LUA_MEMBER_DELETE,
      5,
      this.k("members"),
      this.k("presence"),
      this.k(`queue_ord:${fpr}`),
      this.k(`queue_data:${fpr}`),
      this.k(`user_sessions:${fpr}`),
      fpr,
      this.k("session:"),
    ]);
  }

  async sessionPutIfMember(tokenHash: string, fpr: string, expectedGen: number, _now: number): Promise<boolean> {
    const ttlSecs = 30 * 24 * 3600;
    const ok = await this.cmd<number>([
      "EVAL",
      LUA_SESSION_PUT_IF_MEMBER,
      3,
      this.k("members"),
      this.k(`session:${tokenHash}`),
      this.k(`user_sessions:${fpr}`),
      fpr,
      String(expectedGen),
      tokenHash,
      String(ttlSecs),
    ]);
    return Number(ok) === 1;
  }

  async sessionGetFpr(tokenHash: string): Promise<string | null> {
    const fpr = await this.cmd<string | null>(["GET", this.k(`session:${tokenHash}`)]);
    return fpr ?? null;
  }

  async presenceTouch(fpr: string, expiresAt: number): Promise<void> {
    await this.cmd(["ZADD", this.k("presence"), expiresAt, fpr]);
  }

  async presenceList(now: number): Promise<string[]> {
    await this.cmd(["ZREMRANGEBYSCORE", this.k("presence"), "-inf", String(now - 1)]);
    const members = await this.cmd<string[]>(["ZRANGEBYSCORE", this.k("presence"), String(now), "+inf"]);
    return Array.isArray(members) ? members : [];
  }

  async queueCount(toFpr: string, now: number): Promise<number> {
    const cnt = await this.cmd<number>([
      "EVAL",
      LUA_QUEUE_COUNT,
      2,
      this.k(`queue_ord:${toFpr}`),
      this.k(`queue_data:${toFpr}`),
      String(now),
    ]);
    return Number(cnt ?? 0);
  }

  async queuePush(msg: Omit<QueuedMessage, "id">, maxQueue: number, now: number): Promise<QueuePushResult> {
    const entry: StoredQueueEntry = {
      from: msg.fromFpr,
      msg_id: msg.msgId,
      blocks: msg.blocks,
      created_at: msg.createdAt,
      expiresAt: msg.expiresAt,
    };
    const ttlMs = Math.max(60_000, msg.expiresAt - now);
    const reply = await this.cmd<[string, string]>([
      "EVAL",
      LUA_QUEUE_PUSH,
      3,
      this.k(`queue_ord:${msg.toFpr}`),
      this.k(`queue_data:${msg.toFpr}`),
      this.k("queue_seq"),
      JSON.stringify(entry),
      msg.fromFpr,
      msg.msgId,
      String(maxQueue),
      String(now),
      String(ttlMs),
    ]);
    const status = Array.isArray(reply) ? reply[0] : "full";
    const id = Array.isArray(reply) ? reply[1] : "";
    if (status === "ok") return { ok: true, id };
    if (status === "dup") return { ok: true, id, duplicate: true };
    return { ok: false };
  }

  async queuePeek(toFpr: string, maxBytes: number, now: number): Promise<QueuePeekResult> {
    const reply = await this.cmd<[string, string[]]>([
      "EVAL",
      LUA_QUEUE_PEEK,
      2,
      this.k(`queue_ord:${toFpr}`),
      this.k(`queue_data:${toFpr}`),
      String(now),
      String(maxBytes),
    ]);
    const hasMore = Array.isArray(reply) && reply[0] === "1";
    const flat = Array.isArray(reply) && Array.isArray(reply[1]) ? reply[1] : [];
    const messages: WireMessage[] = [];
    for (let i = 0; i + 1 < flat.length; i += 2) {
      const id = flat[i];
      const raw = flat[i + 1];
      try {
        const parsed = JSON.parse(raw) as StoredQueueEntry;
        messages.push({
          queue_id: id,
          from: parsed.from,
          msg_id: parsed.msg_id,
          blocks: parsed.blocks,
          created_at: parsed.created_at,
        });
      } catch {
        // 忽略损坏条目
      }
    }
    return { messages, hasMore };
  }

  async queueAck(toFpr: string, queueIds: string[]): Promise<number> {
    if (queueIds.length === 0) return 0;
    const removed = await this.cmd<number>([
      "EVAL",
      LUA_QUEUE_ACK,
      2,
      this.k(`queue_ord:${toFpr}`),
      this.k(`queue_data:${toFpr}`),
      ...queueIds.map(String),
    ]);
    return Number(removed ?? 0);
  }

  async purgeExpired(now: number): Promise<void> {
    await this.cmd(["ZREMRANGEBYSCORE", this.k("presence"), "-inf", String(now - 1)]);
  }
}

interface StoredQueueEntry extends WireMessage {
  expiresAt: number;
}
