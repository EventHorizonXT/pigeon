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

// 原子删除成员、在线心跳、待收队列（含索引/去重/字节统计）与该成员名下全部会话
const LUA_MEMBER_DELETE = `
-- TAG:MEMBER_DELETE
local fpr = ARGV[1]
local sessionPrefix = ARGV[2]
redis.call('HDEL', KEYS[1], fpr)
redis.call('ZREM', KEYS[2], fpr)
redis.call('DEL', KEYS[3], KEYS[4], KEYS[6], KEYS[7], KEYS[8])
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

// NEW2-P0-02 & NEW-P1-03: 滚动升级期间兼容旧版 v1 与新版 v2 Redis 写端并发交叠：
// - 任何行缺失 expKey 索引时绝不视为过期删除，而是按 dataKey 正文即时回填 expKey / dedupKey / metaKey 与字节统计
// - 通过 ZCARD(ordKey) > ZCARD(expKey) 在 O(1) 快速路径检测旧实例新写入行并按需补索引，避免仅靠整队 __v='2' 漏计或删信
// - 统一对齐全部 5 个队列键（含 metaKey）的 PEXPIRE，空队时不残留永不过期（PTTL=-1）的 metaKey
const LUA_QUEUE_COMMON_HELPERS = `
local function syncQueueTtl(minTtlMs)
  local ordPttl = redis.call('PTTL', ordKey)
  local target = minTtlMs or 0
  if ordPttl and ordPttl > target then
    target = ordPttl
  end
  if target <= 0 then
    return
  end
  local keys = {ordKey, expKey, dataKey, dedupKey, metaKey}
  for i = 1, #keys do
    local k = keys[i]
    if redis.call('EXISTS', k) == 1 then
      local kp = redis.call('PTTL', k)
      if kp < 0 or kp < target then
        redis.call('PEXPIRE', k, target)
      end
    end
  end
end

local function cleanupIfEmpty()
  if redis.call('ZCARD', ordKey) == 0 then
    redis.call('DEL', ordKey, expKey, dataKey, dedupKey, metaKey)
    return true
  end
  return false
end

local function parseMetaValue(mval)
  if not mval then return nil, nil, nil end
  local sep1 = string.find(mval, '|', 1, true)
  if not sep1 then return nil, nil, nil end
  local sz = tonumber(string.sub(mval, 1, sep1 - 1))
  local rest = string.sub(mval, sep1 + 1)
  local sep2 = string.find(rest, '|', 1, true)
  if sep2 then
    local maybeCreated = tonumber(string.sub(rest, 1, sep2 - 1))
    if maybeCreated then
      return sz, string.sub(rest, sep2 + 1), maybeCreated
    end
  end
  return sz, rest, nil
end

local function removeQueueId(eid, curBytes)
  redis.call('ZREM', ordKey, eid)
  redis.call('ZREM', expKey, eid)
  local mval = redis.call('HGET', metaKey, eid)
  if mval then
    local esz, ededup = parseMetaValue(mval)
    curBytes = math.max(0, curBytes - (esz or 0))
    if ededup and ededup ~= '' and redis.call('HGET', dedupKey, ededup) == eid then
      redis.call('HDEL', dedupKey, ededup)
    end
    redis.call('HDEL', metaKey, eid)
    redis.call('HDEL', dataKey, eid)
  else
    local rawBefore = redis.call('HGET', dataKey, eid)
    redis.call('HDEL', dataKey, eid)
    if rawBefore then
      local okDec, parsed = pcall(cjson.decode, rawBefore)
      if okDec and type(parsed) == 'table' then
        local ededup = tostring(parsed.from or '') .. ':' .. tostring(parsed.msg_id or '')
        if ededup ~= ':' and redis.call('HGET', dedupKey, ededup) == eid then
          redis.call('HDEL', dedupKey, ededup)
        end
      end
    end
  end
  return curBytes
end

local function ensureRowIndexed(lid, nowOrNil, curBytes)
  local expScore = redis.call('ZSCORE', expKey, lid)
  if expScore then
    return tonumber(expScore) or 0, curBytes, true
  end
  local lraw = redis.call('HGET', dataKey, lid)
  if not lraw then
    redis.call('ZREM', ordKey, lid)
    redis.call('HDEL', metaKey, lid)
    return nil, curBytes, false
  end
  local okDec, parsed = pcall(cjson.decode, lraw)
  if not okDec or type(parsed) ~= 'table' then
    redis.call('ZREM', ordKey, lid)
    redis.call('HDEL', dataKey, lid)
    redis.call('HDEL', metaKey, lid)
    return nil, curBytes, false
  end
  local lexp = tonumber(parsed.expiresAt) or 0
  if nowOrNil ~= nil and lexp < nowOrNil then
    redis.call('ZREM', ordKey, lid)
    redis.call('HDEL', dataKey, lid)
    redis.call('HDEL', metaKey, lid)
    return nil, curBytes, false
  end
  local lsz = #lraw
  local lcreated = tonumber(parsed.created_at) or 0
  local ldedup = tostring(parsed.from or '') .. ':' .. tostring(parsed.msg_id or '')
  redis.call('ZADD', expKey, lexp, lid)
  if ldedup ~= ':' then
    redis.call('HSET', dedupKey, ldedup, lid)
  end
  if redis.call('HEXISTS', metaKey, lid) == 0 then
    curBytes = curBytes + lsz
  end
  redis.call('HSET', metaKey, lid, tostring(lsz) .. '|' .. tostring(lcreated) .. '|' .. ldedup)
  return lexp, curBytes, true
end

local function reconcileQueue(nowOrNil)
  local ordCard = redis.call('ZCARD', ordKey)
  if ordCard == 0 then
    cleanupIfEmpty()
    return 0
  end
  local isV2 = redis.call('HGET', metaKey, '__v') == '2'
  local expCard = redis.call('ZCARD', expKey)
  local dataCard = redis.call('HLEN', dataKey)
  local metaCard = redis.call('HLEN', metaKey)
  local curBytes = tonumber(redis.call('HGET', metaKey, '__bytes') or '0') or 0
  -- NEW2-P0-02: O(1) 多重不变量快路径：同时校验版本标记、四键基数一致以及首尾成员交叉存在；
  -- 即使旧 v1 实例先 ACK 删掉 1 条再压入 1 条导致 ZCARD(ordKey) == ZCARD(expKey)，尾元素校验也会立即发现漂移并全量自愈！
  if isV2 and ordCard == expCard and ordCard == dataCard and metaCard == (ordCard + 2) then
    local firstOrd = redis.call('ZRANGE', ordKey, 0, 0)[1]
    local lastOrd = redis.call('ZRANGE', ordKey, -1, -1)[1]
    local firstExp = redis.call('ZRANGE', expKey, 0, 0)[1]
    local lastExp = redis.call('ZRANGE', expKey, -1, -1)[1]
    if firstOrd and lastOrd and firstExp and lastExp
       and redis.call('ZSCORE', expKey, firstOrd)
       and redis.call('ZSCORE', expKey, lastOrd)
       and redis.call('ZSCORE', ordKey, firstExp)
       and redis.call('ZSCORE', ordKey, lastExp) then
      return curBytes
    end
  end

  -- 漂移/首迁自愈路径：
  -- 1) 清理 expKey 中已被 v1 删除（ordKey 或 dataKey 缺失）的陈旧索引与对应 meta/dedup 条目
  local expIds = redis.call('ZRANGE', expKey, 0, -1)
  for i = 1, #expIds do
    local eid = expIds[i]
    if (not redis.call('ZSCORE', ordKey, eid)) or redis.call('HEXISTS', dataKey, eid) == 0 then
      curBytes = removeQueueId(eid, curBytes)
    end
  end

  -- 2) 清理 dataKey、metaKey 与 dedupKey 中残留的孤立条目（NEW-P1-03）
  local dataKeys = redis.call('HKEYS', dataKey)
  for i = 1, #dataKeys do
    local dk = dataKeys[i]
    if not redis.call('ZSCORE', ordKey, dk) then
      redis.call('HDEL', dataKey, dk)
    end
  end
  local metaKeys = redis.call('HKEYS', metaKey)
  for i = 1, #metaKeys do
    local mk = metaKeys[i]
    if mk ~= '__bytes' and mk ~= '__v' and (not redis.call('ZSCORE', ordKey, mk)) then
      local mval = redis.call('HGET', metaKey, mk)
      if mval then
        local _, ededup = parseMetaValue(mval)
        if ededup and ededup ~= '' and redis.call('HGET', dedupKey, ededup) == mk then
          redis.call('HDEL', dedupKey, ededup)
        end
      end
      redis.call('HDEL', metaKey, mk)
    end
  end
  local dedupFields = redis.call('HKEYS', dedupKey)
  for i = 1, #dedupFields do
    local df = dedupFields[i]
    local targetId = redis.call('HGET', dedupKey, df)
    if (not targetId) or (not redis.call('ZSCORE', ordKey, targetId)) then
      redis.call('HDEL', dedupKey, df)
    end
  end

  -- 3) 按 ordKey + dataKey 权威正文重算精确 curBytes，并补齐全部缺失的 expKey / dedupKey / metaKey
  curBytes = 0
  local allIds = redis.call('ZRANGE', ordKey, 0, -1)
  for i = 1, #allIds do
    local lid = allIds[i]
    local lraw = redis.call('HGET', dataKey, lid)
    if not lraw then
      removeQueueId(lid, 0)
    else
      local okDec, parsed = pcall(cjson.decode, lraw)
      if not okDec or type(parsed) ~= 'table' then
        removeQueueId(lid, 0)
      else
        local lexp = tonumber(parsed.expiresAt) or 0
        if nowOrNil ~= nil and lexp < nowOrNil then
          removeQueueId(lid, 0)
        else
          local lsz = #lraw
          local lcreated = tonumber(parsed.created_at) or 0
          local ldedup = tostring(parsed.from or '') .. ':' .. tostring(parsed.msg_id or '')
          curBytes = curBytes + lsz
          redis.call('ZADD', expKey, lexp, lid)
          if ldedup ~= ':' then
            redis.call('HSET', dedupKey, ldedup, lid)
          end
          redis.call('HSET', metaKey, lid, tostring(lsz) .. '|' .. tostring(lcreated) .. '|' .. ldedup)
        end
      end
    end
  end

  if not cleanupIfEmpty() then
    redis.call('HSET', metaKey, '__bytes', tostring(curBytes), '__v', '2')
    syncQueueTtl(60000)
  else
    curBytes = 0
  end
  return curBytes
end
`;

// P2-07 & P0-12 & NEW-P1-03 & NEW2-P0-02: O(log n) 过期索引 + O(1) 去重哈希 + 滚动混部增量校准 + 全键 TTL 对齐
const LUA_QUEUE_PUSH = `
-- TAG:QUEUE_PUSH
local ordKey = KEYS[1]
local dataKey = KEYS[2]
local seqKey = KEYS[3]
local expKey = KEYS[4]
local dedupKey = KEYS[5]
local metaKey = KEYS[6]

local payloadRaw = ARGV[1]
local dedupField = ARGV[2]
local maxQueue = tonumber(ARGV[3])
local now = tonumber(ARGV[4])
local ttlMs = tonumber(ARGV[5])
local expiresAt = tonumber(ARGV[6])
local byteSize = tonumber(ARGV[7])
local maxQueueBytes = tonumber(ARGV[8])
local createdAt = tonumber(ARGV[9]) or 0

${LUA_QUEUE_COMMON_HELPERS}

local curBytes = reconcileQueue(now)

-- 1. 按过期索引清理已过期项；若仍触达容量或字节上限则继续清批，防止 >128 条过期项导致误报 full
for round = 1, 64 do
  local expired = redis.call('ZRANGEBYSCORE', expKey, '-inf', now - 1, 'LIMIT', 0, 128)
  if #expired == 0 then break end
  for i = 1, #expired do
    curBytes = removeQueueId(expired[i], curBytes)
  end
  if #expired < 128 then break end
  local curCnt = redis.call('ZCARD', ordKey)
  if curCnt < maxQueue and (curBytes + byteSize) <= maxQueueBytes then break end
end

-- 2. O(1) 幂等去重检查
local existingId = redis.call('HGET', dedupKey, dedupField)
if existingId then
  local existingExp, nextB, okRow = ensureRowIndexed(existingId, now, curBytes)
  curBytes = nextB
  if okRow and existingExp and existingExp >= now and redis.call('HEXISTS', dataKey, existingId) == 1 then
    redis.call('HSET', metaKey, '__bytes', tostring(curBytes), '__v', '2')
    syncQueueTtl(ttlMs)
    return {'dup', existingId}
  end
  redis.call('HDEL', dedupKey, dedupField)
end

-- 3. O(1) 条数与总字节预算检查
local validCount = redis.call('ZCARD', ordKey)
if validCount >= maxQueue or (curBytes + byteSize) > maxQueueBytes then
  if not cleanupIfEmpty() then
    redis.call('HSET', metaKey, '__bytes', tostring(curBytes), '__v', '2')
    syncQueueTtl(ttlMs)
  end
  return {'full', ''}
end

-- 4. 原子写入并对齐全部 5 个键的 TTL
local seq = redis.call('INCR', seqKey)
local id = tostring(seq)
curBytes = curBytes + byteSize
redis.call('ZADD', ordKey, seq, id)
redis.call('ZADD', expKey, expiresAt, id)
redis.call('HSET', dataKey, id, payloadRaw)
redis.call('HSET', dedupKey, dedupField, id)
redis.call('HSET', metaKey, id, tostring(byteSize) .. '|' .. tostring(createdAt) .. '|' .. dedupField, '__bytes', tostring(curBytes), '__v', '2')
syncQueueTtl(ttlMs)
return {'ok', id}
`;

// P2-07 & NEW-P1-03 & NEW2-P0-02 & P1-20: 混部行按正文补索引绝不误删 + 严格不突破 maxBytes（支持遗留超大行紧凑墓碑）
const LUA_QUEUE_PEEK = `
-- TAG:QUEUE_PEEK
local ordKey = KEYS[1]
local dataKey = KEYS[2]
local expKey = KEYS[3]
local dedupKey = KEYS[4]
local metaKey = KEYS[5]
local now = tonumber(ARGV[1])
local maxBytes = tonumber(ARGV[2])
local tombstoneOversized = ARGV[3] == '1'

${LUA_QUEUE_COMMON_HELPERS}

local curBytes = reconcileQueue(now)
if redis.call('ZCARD', ordKey) == 0 then
  return {'0', {}}
end

local expired = redis.call('ZRANGEBYSCORE', expKey, '-inf', now - 1, 'LIMIT', 0, 128)
for i = 1, #expired do
  curBytes = removeQueueId(expired[i], curBytes)
end

if maxBytes <= 0 then
  if not cleanupIfEmpty() then
    redis.call('HSET', metaKey, '__bytes', tostring(curBytes), '__v', '2')
    syncQueueTtl(60000)
  end
  local validRem = redis.call('ZCOUNT', expKey, now, '+inf')
  return {validRem > 0 and '1' or '0', {}}
end

local out = {}
local usedBytes = 0
local hasMore = '0'
local included = 0
local offset = 0

for round = 1, 100 do
  local ids = redis.call('ZRANGE', ordKey, offset, offset + 63)
  if #ids == 0 then break end
  local hitLimit = false
  for i = 1, #ids do
    local id = ids[i]
    local iexp, nextB, okRow = ensureRowIndexed(id, now, curBytes)
    curBytes = nextB
    if not okRow or not iexp or iexp < now then
      curBytes = removeQueueId(id, curBytes)
    else
      -- NEW6-P1-01: 先凭轻量 metaKey 评估字节预算，超预算（尤其历史超大行）直接跳过或用元数据拼装墓碑，
      -- 避免先 HGET dataKey 将 1.5MB+ 正文载入 Redis Lua 或 cjson.decode 全量分块！
      local mval = redis.call('HGET', metaKey, id)
      local msz, mdedup, mcreated = parseMetaValue(mval)
      local estWireSz = msz and math.max(0, msz + #id - 16) or nil
      if estWireSz and (usedBytes + estWireSz) > maxBytes then
        if included == 0 and tombstoneOversized then
          local tFrom, tMsgId = '', ''
          if mdedup then
            local col = string.find(mdedup, ':', 1, true)
            if col then
              tFrom = string.sub(mdedup, 1, col - 1)
              tMsgId = string.sub(mdedup, col + 1)
            end
          end
          if tFrom ~= '' and tMsgId ~= '' then
            local tomb = cjson.encode({
              from = tFrom,
              msg_id = tMsgId,
              created_at = mcreated or 0,
              expiresAt = iexp,
              oversized = true,
              byte_size = msz,
            })
            table.insert(out, id)
            table.insert(out, tomb)
            included = 1
            offset = offset + 1
            hitLimit = true
            break
          end
        else
          hasMore = '1'
          hitLimit = true
          break
        end
      end
      local raw = redis.call('HGET', dataKey, id)
      if not raw then
        curBytes = removeQueueId(id, curBytes)
      else
        local sz = math.max(0, #raw + #id - 16)
        if (usedBytes + sz) > maxBytes then
          if included == 0 and tombstoneOversized then
            local okDec, parsed = pcall(cjson.decode, raw)
            if okDec and type(parsed) == 'table' then
              local tomb = cjson.encode({
                from = parsed.from or '',
                msg_id = parsed.msg_id or '',
                created_at = parsed.created_at or 0,
                expiresAt = iexp,
                oversized = true,
                byte_size = #raw,
              })
              table.insert(out, id)
              table.insert(out, tomb)
              included = 1
              offset = offset + 1
            else
              curBytes = removeQueueId(id, curBytes)
            end
          else
            hasMore = '1'
          end
          hitLimit = true
          break
        end
        table.insert(out, id)
        table.insert(out, raw)
        usedBytes = usedBytes + sz
        included = included + 1
        offset = offset + 1
        if included >= 128 then
          hitLimit = true
          break
        end
      end
    end
  end
  if hitLimit then break end
end

if not cleanupIfEmpty() then
  redis.call('HSET', metaKey, '__bytes', tostring(curBytes), '__v', '2')
  syncQueueTtl(60000)
  if hasMore == '0' then
    local validTotal = redis.call('ZCOUNT', expKey, now, '+inf')
    if validTotal > included then
      hasMore = '1'
    end
  end
else
  hasMore = '0'
end

return {hasMore, out}
`;

// O(log n) 过期清理 + 滚动混部校准并按 expKey 返回精确未过期条数（空队不留 PTTL=-1 残留键）
const LUA_QUEUE_COUNT = `
-- TAG:QUEUE_COUNT
local ordKey = KEYS[1]
local dataKey = KEYS[2]
local expKey = KEYS[3]
local dedupKey = KEYS[4]
local metaKey = KEYS[5]
local now = tonumber(ARGV[1])

${LUA_QUEUE_COMMON_HELPERS}

local curBytes = reconcileQueue(now)
if redis.call('ZCARD', ordKey) == 0 then
  return 0
end
for round = 1, 64 do
  local expired = redis.call('ZRANGEBYSCORE', expKey, '-inf', now - 1, 'LIMIT', 0, 128)
  if #expired == 0 then break end
  for i = 1, #expired do
    curBytes = removeQueueId(expired[i], curBytes)
  end
  if #expired < 128 then break end
end
if cleanupIfEmpty() then
  return 0
end
redis.call('HSET', metaKey, '__bytes', tostring(curBytes), '__v', '2')
syncQueueTtl(60000)
return redis.call('ZCOUNT', expKey, now, '+inf')
`;

// 幂等确认并删除指定 queue_ids（兼容 v1/v2 滚动混部，空队自动清理元信息键）
const LUA_QUEUE_ACK = `
-- TAG:QUEUE_ACK
local ordKey = KEYS[1]
local dataKey = KEYS[2]
local expKey = KEYS[3]
local dedupKey = KEYS[4]
local metaKey = KEYS[5]

${LUA_QUEUE_COMMON_HELPERS}

local curBytes = reconcileQueue(nil)
if redis.call('ZCARD', ordKey) == 0 then
  return 0
end
local removed = 0
for i = 1, #ARGV do
  local id = ARGV[i]
  local existed = redis.call('ZSCORE', ordKey, id)
  curBytes = removeQueueId(id, curBytes)
  if existed then removed = removed + 1 end
end
if not cleanupIfEmpty() then
  redis.call('HSET', metaKey, '__bytes', tostring(curBytes), '__v', '2')
  syncQueueTtl(60000)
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
      8,
      this.k("members"),
      this.k("presence"),
      this.k(`queue_ord:${fpr}`),
      this.k(`queue_data:${fpr}`),
      this.k(`user_sessions:${fpr}`),
      this.k(`queue_exp:${fpr}`),
      this.k(`queue_dedup:${fpr}`),
      this.k(`queue_meta:${fpr}`),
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
      5,
      this.k(`queue_ord:${toFpr}`),
      this.k(`queue_data:${toFpr}`),
      this.k(`queue_exp:${toFpr}`),
      this.k(`queue_dedup:${toFpr}`),
      this.k(`queue_meta:${toFpr}`),
      String(now),
    ]);
    return Number(cnt ?? 0);
  }

  async queuePush(
    msg: Omit<QueuedMessage, "id">,
    maxQueue: number,
    now: number,
    maxQueueBytes = 16 * 1024 * 1024,
  ): Promise<QueuePushResult> {
    const entry: StoredQueueEntry = {
      from: msg.fromFpr,
      msg_id: msg.msgId,
      blocks: msg.blocks,
      created_at: msg.createdAt,
      expiresAt: msg.expiresAt,
    };
    const payloadRaw = JSON.stringify(entry);
    const byteSize = new TextEncoder().encode(payloadRaw).byteLength;
    const ttlMs = Math.max(60_000, msg.expiresAt - now);
    const dedupField = `${msg.fromFpr}:${msg.msgId}`;
    const reply = await this.cmd<[string, string]>([
      "EVAL",
      LUA_QUEUE_PUSH,
      6,
      this.k(`queue_ord:${msg.toFpr}`),
      this.k(`queue_data:${msg.toFpr}`),
      this.k("queue_seq"),
      this.k(`queue_exp:${msg.toFpr}`),
      this.k(`queue_dedup:${msg.toFpr}`),
      this.k(`queue_meta:${msg.toFpr}`),
      payloadRaw,
      dedupField,
      String(maxQueue),
      String(now),
      String(ttlMs),
      String(msg.expiresAt),
      String(byteSize),
      String(maxQueueBytes),
      String(msg.createdAt),
    ]);
    const status = Array.isArray(reply) ? reply[0] : "full";
    const id = Array.isArray(reply) ? reply[1] : "";
    if (status === "ok") return { ok: true, id };
    if (status === "dup") return { ok: true, id, duplicate: true };
    return { ok: false };
  }

  async queuePeek(
    toFpr: string,
    maxBytes: number,
    now: number,
    opts?: { tombstoneOversized?: boolean },
  ): Promise<QueuePeekResult> {
    const reply = await this.cmd<[string, string[]]>([
      "EVAL",
      LUA_QUEUE_PEEK,
      5,
      this.k(`queue_ord:${toFpr}`),
      this.k(`queue_data:${toFpr}`),
      this.k(`queue_exp:${toFpr}`),
      this.k(`queue_dedup:${toFpr}`),
      this.k(`queue_meta:${toFpr}`),
      String(now),
      String(maxBytes),
      opts?.tombstoneOversized ? "1" : "0",
    ]);
    const hasMore = Array.isArray(reply) && reply[0] === "1";
    const flat = Array.isArray(reply) && Array.isArray(reply[1]) ? reply[1] : [];
    const messages: WireMessage[] = [];
    for (let i = 0; i + 1 < flat.length; i += 2) {
      const id = flat[i];
      const raw = flat[i + 1];
      try {
        const parsed = JSON.parse(raw) as StoredQueueEntry;
        // 双重防线（NEW-P1-03）：客户端侧同样校验 expiresAt >= now，绝不返回已过期条目
        if (typeof parsed.expiresAt === "number" && parsed.expiresAt < now) {
          continue;
        }
        messages.push({
          queue_id: id,
          from: parsed.from,
          msg_id: parsed.msg_id,
          blocks: Array.isArray(parsed.blocks) ? parsed.blocks : [],
          created_at: parsed.created_at,
          ...(parsed.oversized ? { oversized: true, byte_size: parsed.byte_size } : {}),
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
      5,
      this.k(`queue_ord:${toFpr}`),
      this.k(`queue_data:${toFpr}`),
      this.k(`queue_exp:${toFpr}`),
      this.k(`queue_dedup:${toFpr}`),
      this.k(`queue_meta:${toFpr}`),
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
