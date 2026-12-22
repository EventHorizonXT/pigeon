// Upstash Redis / Vercel KV REST API 存储适配（实现 @pigeon/room-core 的 RoomStore）
// 所有多步读写均在单次 Redis Lua 脚本内原子完成：
// - 成员加入/更新/删除/会话签发均在 Lua 内合并与校验 gen，杜绝先读后写竞态与离房复活
// - 队列使用有序集合 + 哈希在 Lua 内原子清理过期、去重、限流、分页读取与幂等 ACK
import type {
  ApprovePendingResult,
  MemberJoinOrPendingParams,
  MemberJoinOrPendingResult,
  MemberJoinResult,
  MemberKickResult,
  MemberRole,
  MemberRoleUpdateResult,
  MemberUpdateResult,
  ModerationPolicy,
  PendingCancelAtomicResult,
  PendingDecisionRecord,
  PendingJoinRecord,
  QueuedMessage,
  QueuePeekResult,
  QueuePushResult,
  RejectPendingResult,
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

// 在 Lua 内部直接合并既有成员字段并递增 gen，保留既有角色，无外部 HGET 竞态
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
  if incoming.role == 'owner' then
    existing.role = 'owner'
  elseif not existing.role or existing.role == cjson.null then
    existing.role = 'member'
  end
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
if not incoming.role or incoming.role == cjson.null then
  incoming.role = 'member'
end
local encoded = cjson.encode(incoming)
redis.call('HSET', KEYS[1], ARGV[1], encoded)
return {'inserted', encoded}
`;

// 原子执行「直接入群 / 首个群主 / 入队待审批」判定（KEYS: members, pending_joins, pending_decisions, user_pending_sessions）
const LUA_MEMBER_JOIN_OR_PENDING = `
-- TAG:MEMBER_JOIN_OR_PENDING
local membersKey = KEYS[1]
local pendingKey = KEYS[2]
local decisionsKey = KEYS[3]
local userPendingKey = KEYS[4]
local fpr = ARGV[1]
local incoming = cjson.decode(ARGV[2])
local mode = ARGV[3]
local maxMembers = tonumber(ARGV[4])
local joinApproval = ARGV[5] == '1'
local isEnvOwner = ARGV[6] == '1'
local hasEnvAdmins = ARGV[7] == '1'
local pendingRaw = ARGV[8]
local pendingObj = cjson.decode(pendingRaw)
local maxPending = tonumber(ARGV[9])
local pendingTokenHash = ARGV[10]
local pendingTokenKey = ARGV[11]
local pendingSessionPrefix = ARGV[12]
local now = tonumber(ARGV[13])
local pendingTtlMs = tonumber(ARGV[14])

local function clearPendingFor(targetFpr)
  redis.call('HDEL', pendingKey, targetFpr)
  redis.call('HDEL', decisionsKey, targetFpr)
  local oldHashes = redis.call('SMEMBERS', pendingSessionPrefix .. 'u:' .. targetFpr)
  for i = 1, #oldHashes do
    redis.call('DEL', pendingSessionPrefix .. oldHashes[i])
  end
  redis.call('DEL', pendingSessionPrefix .. 'u:' .. targetFpr)
end

-- 先清理已过期 pending 与 pending_decisions 记录（写时有界清理，防止无 alarm 环境堆积）
local allPending = redis.call('HGETALL', pendingKey)
local validPendingCount = 0
for i = 1, #allPending, 2 do
  local pfpr = allPending[i]
  local okDec, pdec = pcall(cjson.decode, allPending[i + 1])
  if (not okDec) or type(pdec) ~= 'table' or (tonumber(pdec.expiresAt) or 0) < now then
    redis.call('HDEL', pendingKey, pfpr)
  else
    validPendingCount = validPendingCount + 1
  end
end
local allDecisions = redis.call('HGETALL', decisionsKey)
for i = 1, #allDecisions, 2 do
  local dfpr = allDecisions[i]
  local okDec, ddec = pcall(cjson.decode, allDecisions[i + 1])
  if (not okDec) or type(ddec) ~= 'table' or (tonumber(ddec.expiresAt) or 0) < now then
    redis.call('HDEL', decisionsKey, dfpr)
  end
end

local existingRaw = redis.call('HGET', membersKey, fpr)
if existingRaw then
  local existing = cjson.decode(existingRaw)
  existing.publicKey = incoming.publicKey
  if incoming.bundle ~= cjson.null and incoming.bundle ~= nil then
    existing.bundle = incoming.bundle
  end
  existing.updatedAt = incoming.updatedAt
  if isEnvOwner then
    existing.role = 'owner'
  elseif not existing.role or existing.role == cjson.null then
    existing.role = 'member'
  end
  existing.gen = (tonumber(existing.gen) or 1) + 1
  local encoded = cjson.encode(existing)
  redis.call('HSET', membersKey, fpr, encoded)
  clearPendingFor(fpr)
  return {'updated', encoded}
end

local cnt = redis.call('HLEN', membersKey)
if cnt >= maxMembers then
  return {'room_full', ''}
end

local isFoundingOwner = (mode == 'group') and (not hasEnvAdmins) and (cnt == 0)
if (not joinApproval) or isEnvOwner or isFoundingOwner then
  incoming.gen = 1
  if mode == 'group' and (isEnvOwner or isFoundingOwner) then
    incoming.role = 'owner'
  else
    incoming.role = 'member'
  end
  local encoded = cjson.encode(incoming)
  redis.call('HSET', membersKey, fpr, encoded)
  clearPendingFor(fpr)
  return {'inserted', encoded}
end

local prevPendingRaw = redis.call('HGET', pendingKey, fpr)
local alreadyPending = prevPendingRaw ~= false and prevPendingRaw ~= nil
if (not alreadyPending) and validPendingCount >= maxPending then
  return {'pending_full', ''}
end
if alreadyPending then
  local okPrev, prevObj = pcall(cjson.decode, prevPendingRaw)
  if okPrev and type(prevObj) == 'table' then
    local prevReq = tonumber(prevObj.requestedAt) or 0
    local nextReq = tonumber(pendingObj.requestedAt) or 0
    if nextReq <= prevReq then
      pendingObj.requestedAt = prevReq + 1
    end
  end
end

local encodedPending = cjson.encode(pendingObj)
redis.call('HSET', pendingKey, fpr, encodedPending)
redis.call('HDEL', decisionsKey, fpr)
local oldHashes = redis.call('SMEMBERS', userPendingKey)
for i = 1, #oldHashes do
  redis.call('DEL', pendingSessionPrefix .. oldHashes[i])
end
redis.call('DEL', userPendingKey)
local ttl = math.max(1000, pendingTtlMs)
redis.call('SET', pendingTokenKey, fpr, 'PX', ttl)
redis.call('SADD', userPendingKey, pendingTokenHash)
redis.call('PEXPIRE', userPendingKey, ttl)
return {'pending', encodedPending}
`;

const LUA_MODERATION_HELPERS = `
local function modHasValue(list, target)
  if type(list) ~= 'table' then return false end
  for i = 1, #list do
    if list[i] == target then return true end
  end
  return false
end

local function modIsActorAllowed(actorFpr, policy)
  if not policy.allowedFprs or policy.allowedFprs == cjson.null then return true end
  return modHasValue(policy.allowedFprs, actorFpr)
end

local function modEffectiveRole(member, policy)
  if policy.mode ~= 'group' then return 'member' end
  if policy.fixedOwners and policy.fixedOwners ~= cjson.null and #policy.fixedOwners > 0 then
    if modHasValue(policy.fixedOwners, member.fingerprint) then return 'owner' end
    if member.role == 'admin' then return 'admin' end
    return 'member'
  end
  if member.role == 'owner' or member.role == 'admin' then return member.role end
  return 'member'
end

local function modPickSuccessor(members)
  local hasOwner = false
  local bestAdmin = nil
  local bestAdminTs = nil
  local bestAdminFpr = nil
  local bestMember = nil
  local bestMemberTs = nil
  local bestMemberFpr = nil
  for i = 1, #members do
    local m = members[i]
    if m.role == 'owner' then
      hasOwner = true
      break
    end
    local ts = tonumber(m.joinedAt) or 0
    local fpr = tostring(m.fingerprint or '')
    if m.role == 'admin' then
      if (not bestAdmin) or ts < bestAdminTs or (ts == bestAdminTs and fpr < bestAdminFpr) then
        bestAdmin = m
        bestAdminTs = ts
        bestAdminFpr = fpr
      end
    else
      if (not bestMember) or ts < bestMemberTs or (ts == bestMemberTs and fpr < bestMemberFpr) then
        bestMember = m
        bestMemberTs = ts
        bestMemberFpr = fpr
      end
    end
  end
  if hasOwner then return nil end
  return bestAdmin or bestMember
end
`;

const LUA_MEMBER_SET_ROLE = `
-- TAG:MEMBER_SET_ROLE
local existingRaw = redis.call('HGET', KEYS[1], ARGV[1])
if not existingRaw then return {'not_found', ''} end
local existing = cjson.decode(existingRaw)
existing.role = ARGV[2]
local encoded = cjson.encode(existing)
redis.call('HSET', KEYS[1], ARGV[1], encoded)
return {'updated', encoded}
`;

const LUA_MEMBER_SET_ROLE_ATOMIC = `
-- TAG:MEMBER_SET_ROLE_ATOMIC
${LUA_MODERATION_HELPERS}
local membersKey = KEYS[1]
local actorFpr = ARGV[1]
local targetFpr = ARGV[2]
local nextRole = ARGV[3]
local policy = cjson.decode(ARGV[4])
if policy.mode ~= 'group' or (not modIsActorAllowed(actorFpr, policy)) then
  return {'forbidden', ''}
end
if nextRole ~= 'admin' and nextRole ~= 'member' then
  return {'bad_role', ''}
end
if actorFpr == targetFpr then
  return {'cannot_change_self_role', ''}
end
local actorRaw = redis.call('HGET', membersKey, actorFpr)
if not actorRaw then return {'not_member', ''} end
local actor = cjson.decode(actorRaw)
if modEffectiveRole(actor, policy) ~= 'owner' then
  return {'forbidden', ''}
end
local targetRaw = redis.call('HGET', membersKey, targetFpr)
if not targetRaw then return {'unknown_member', ''} end
local target = cjson.decode(targetRaw)
if policy.fixedOwners and policy.fixedOwners ~= cjson.null and modHasValue(policy.fixedOwners, targetFpr) then
  return {'cannot_demote_env_owner', ''}
end
if modEffectiveRole(target, policy) == 'owner' then
  return {'forbidden', ''}
end
target.role = nextRole
local encoded = cjson.encode(target)
redis.call('HSET', membersKey, targetFpr, encoded)
return {'updated', encoded}
`;

const LUA_RECONCILE_OWNERS = `
-- TAG:RECONCILE_OWNERS
${LUA_MODERATION_HELPERS}
local membersKey = KEYS[1]
local policy = cjson.decode(ARGV[1])
local all = redis.call('HGETALL', membersKey)
local decoded = {}
for i = 1, #all, 2 do
  local okDec, m = pcall(cjson.decode, all[i + 1])
  if okDec and type(m) == 'table' then
    if not m.role or m.role == cjson.null then m.role = 'member' end
    if not m.fingerprint or m.fingerprint == cjson.null then m.fingerprint = all[i] end
    table.insert(decoded, m)
  end
end
if policy.mode ~= 'group' then
  for i = 1, #decoded do
    if decoded[i].role ~= 'member' then
      decoded[i].role = 'member'
      redis.call('HSET', membersKey, decoded[i].fingerprint, cjson.encode(decoded[i]))
    end
  end
elseif policy.fixedOwners and policy.fixedOwners ~= cjson.null and #policy.fixedOwners > 0 then
  for i = 1, #decoded do
    local m = decoded[i]
    if modHasValue(policy.fixedOwners, m.fingerprint) then
      if m.role ~= 'owner' then
        m.role = 'owner'
        redis.call('HSET', membersKey, m.fingerprint, cjson.encode(m))
      end
    elseif m.role == 'owner' then
      m.role = 'member'
      redis.call('HSET', membersKey, m.fingerprint, cjson.encode(m))
    end
  end
else
  local owners = {}
  for i = 1, #decoded do
    if decoded[i].role == 'owner' then
      table.insert(owners, decoded[i])
    end
  end
  if #owners > 1 then
    table.sort(owners, function(a, b)
      local ta = tonumber(a.joinedAt) or 0
      local tb = tonumber(b.joinedAt) or 0
      if ta ~= tb then return ta < tb end
      return tostring(a.fingerprint or '') < tostring(b.fingerprint or '')
    end)
    for i = 2, #owners do
      owners[i].role = 'admin'
      redis.call('HSET', membersKey, owners[i].fingerprint, cjson.encode(owners[i]))
    end
  elseif #owners == 0 then
    local pick = modPickSuccessor(decoded)
    if pick then
      pick.role = 'owner'
      redis.call('HSET', membersKey, pick.fingerprint, cjson.encode(pick))
    end
  end
end
local out = {}
for i = 1, #decoded do
  table.insert(out, cjson.encode(decoded[i]))
end
return out
`;

const LUA_MEMBER_KICK_ATOMIC = `
-- TAG:MEMBER_KICK_ATOMIC
${LUA_MODERATION_HELPERS}
local membersKey = KEYS[1]
local actorFpr = ARGV[1]
local targetFpr = ARGV[2]
local policy = cjson.decode(ARGV[3])
local sessionPrefix = ARGV[4]
local pendingSessionPrefix = ARGV[5]
if policy.mode ~= 'group' or (not modIsActorAllowed(actorFpr, policy)) then
  return 'forbidden'
end
if actorFpr == targetFpr then
  return 'cannot_kick_self'
end
local actorRaw = redis.call('HGET', membersKey, actorFpr)
if not actorRaw then return 'not_member' end
local actor = cjson.decode(actorRaw)
local actorRole = modEffectiveRole(actor, policy)
if actorRole ~= 'owner' and actorRole ~= 'admin' then
  return 'forbidden'
end
local targetRaw = redis.call('HGET', membersKey, targetFpr)
if not targetRaw then return 'unknown_member' end
local target = cjson.decode(targetRaw)
if policy.fixedOwners and policy.fixedOwners ~= cjson.null and modHasValue(policy.fixedOwners, targetFpr) then
  return 'cannot_kick_env_owner'
end
local targetRole = modEffectiveRole(target, policy)
if actorRole == 'admin' and targetRole ~= 'member' then
  return 'forbidden'
end
if actorRole == 'owner' and targetRole == 'owner' then
  return 'forbidden'
end
redis.call('HDEL', membersKey, targetFpr)
redis.call('ZREM', KEYS[2], targetFpr)
redis.call('DEL', KEYS[3], KEYS[4], KEYS[6], KEYS[7], KEYS[8])
local hashes = redis.call('SMEMBERS', KEYS[5])
for i = 1, #hashes do
  redis.call('DEL', sessionPrefix .. hashes[i])
end
redis.call('DEL', KEYS[5])
if KEYS[9] then redis.call('HDEL', KEYS[9], targetFpr) end
if KEYS[10] then redis.call('HDEL', KEYS[10], targetFpr) end
if KEYS[11] and pendingSessionPrefix then
  local pHashes = redis.call('SMEMBERS', KEYS[11])
  for i = 1, #pHashes do
    redis.call('DEL', pendingSessionPrefix .. pHashes[i])
  end
  redis.call('DEL', KEYS[11])
end
if policy.mode == 'group' and (not policy.fixedOwners or policy.fixedOwners == cjson.null) then
  local all = redis.call('HGETALL', membersKey)
  local decoded = {}
  for i = 1, #all, 2 do
    local okDec, m = pcall(cjson.decode, all[i + 1])
    if okDec and type(m) == 'table' then
      if not m.fingerprint or m.fingerprint == cjson.null then m.fingerprint = all[i] end
      table.insert(decoded, m)
    end
  end
  local pick = modPickSuccessor(decoded)
  if pick then
    pick.role = 'owner'
    redis.call('HSET', membersKey, pick.fingerprint, cjson.encode(pick))
  end
end
return 'kicked'
`;

const LUA_PENDING_APPROVE = `
-- TAG:PENDING_APPROVE
${LUA_MODERATION_HELPERS}
local membersKey = KEYS[1]
local pendingKey = KEYS[2]
local decisionsKey = KEYS[3]
local userPendingKey = KEYS[4]
local targetFpr = ARGV[1]
local maxMembers = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local decisionExpiresAt = tonumber(ARGV[4])
local pendingSessionPrefix = ARGV[5]
local actorFpr = ARGV[6]
local policy = cjson.decode(ARGV[7])
local expectedRequestedAt = tonumber(ARGV[8])

if policy.mode ~= 'group' or (not modIsActorAllowed(actorFpr, policy)) then
  return {'forbidden', ''}
end
local actorRaw = redis.call('HGET', membersKey, actorFpr)
if not actorRaw then return {'not_member', ''} end
local actor = cjson.decode(actorRaw)
local actorRole = modEffectiveRole(actor, policy)
if actorRole ~= 'owner' and actorRole ~= 'admin' then
  return {'forbidden', ''}
end

local allDecisions = redis.call('HGETALL', decisionsKey)
for i = 1, #allDecisions, 2 do
  local dfpr = allDecisions[i]
  local okD, ddec = pcall(cjson.decode, allDecisions[i + 1])
  if (not okD) or type(ddec) ~= 'table' or (tonumber(ddec.expiresAt) or 0) < now then
    redis.call('HDEL', decisionsKey, dfpr)
  end
end
local raw = redis.call('HGET', pendingKey, targetFpr)
if not raw then return {'not_found', ''} end
local okDec, pending = pcall(cjson.decode, raw)
if (not okDec) or type(pending) ~= 'table' or (tonumber(pending.expiresAt) or 0) < now then
  redis.call('HDEL', pendingKey, targetFpr)
  return {'not_found', ''}
end
if expectedRequestedAt and expectedRequestedAt >= 0 and (tonumber(pending.requestedAt) or 0) ~= expectedRequestedAt then
  return {'conflict', ''}
end

local existingRaw = redis.call('HGET', membersKey, targetFpr)
local encodedMember = ''
if existingRaw then
  local existing = cjson.decode(existingRaw)
  existing.publicKey = pending.publicKey
  if pending.bundle ~= cjson.null and pending.bundle ~= nil then
    existing.bundle = pending.bundle
  end
  existing.updatedAt = now
  existing.gen = (tonumber(existing.gen) or 1) + 1
  if not existing.role or existing.role == cjson.null then
    existing.role = 'member'
  end
  encodedMember = cjson.encode(existing)
else
  local cnt = redis.call('HLEN', membersKey)
  if cnt >= maxMembers then
    return {'room_full', ''}
  end
  local member = {
    fingerprint = pending.fingerprint,
    publicKey = pending.publicKey,
    bundle = pending.bundle,
    joinedAt = now,
    updatedAt = now,
    gen = 1,
    role = 'member',
  }
  encodedMember = cjson.encode(member)
end
redis.call('HSET', membersKey, targetFpr, encodedMember)
redis.call('HDEL', pendingKey, targetFpr)
local decision = cjson.encode({
  fingerprint = targetFpr,
  status = 'approved',
  reason = '',
  decidedAt = now,
  expiresAt = decisionExpiresAt,
})
redis.call('HSET', decisionsKey, targetFpr, decision)
local ttl = math.max(1000, decisionExpiresAt - now)
local hashes = redis.call('SMEMBERS', userPendingKey)
for i = 1, #hashes do
  if redis.call('EXISTS', pendingSessionPrefix .. hashes[i]) == 1 then
    redis.call('PEXPIRE', pendingSessionPrefix .. hashes[i], ttl)
  end
end
if #hashes > 0 then
  redis.call('PEXPIRE', userPendingKey, ttl)
end
return {'approved', encodedMember}
`;

const LUA_PENDING_REJECT = `
-- TAG:PENDING_REJECT
${LUA_MODERATION_HELPERS}
local membersKey = KEYS[1]
local pendingKey = KEYS[2]
local decisionsKey = KEYS[3]
local userPendingKey = KEYS[4]
local targetFpr = ARGV[1]
local reason = ARGV[2]
local now = tonumber(ARGV[3])
local decisionExpiresAt = tonumber(ARGV[4])
local pendingSessionPrefix = ARGV[5]
local actorFpr = ARGV[6]
local policy = cjson.decode(ARGV[7])
local expectedRequestedAt = tonumber(ARGV[8])

if policy.mode ~= 'group' or (not modIsActorAllowed(actorFpr, policy)) then
  return 'forbidden'
end
local actorRaw = redis.call('HGET', membersKey, actorFpr)
if not actorRaw then return 'not_member' end
local actor = cjson.decode(actorRaw)
local actorRole = modEffectiveRole(actor, policy)
if actorRole ~= 'owner' and actorRole ~= 'admin' then
  return 'forbidden'
end

local allDecisions = redis.call('HGETALL', decisionsKey)
for i = 1, #allDecisions, 2 do
  local dfpr = allDecisions[i]
  local okD, ddec = pcall(cjson.decode, allDecisions[i + 1])
  if (not okD) or type(ddec) ~= 'table' or (tonumber(ddec.expiresAt) or 0) < now then
    redis.call('HDEL', decisionsKey, dfpr)
  end
end
local raw = redis.call('HGET', pendingKey, targetFpr)
if not raw then
  return 'not_found'
end
local okDec, pending = pcall(cjson.decode, raw)
if (not okDec) or type(pending) ~= 'table' or (tonumber(pending.expiresAt) or 0) < now then
  redis.call('HDEL', pendingKey, targetFpr)
  return 'not_found'
end
if expectedRequestedAt and expectedRequestedAt >= 0 and (tonumber(pending.requestedAt) or 0) ~= expectedRequestedAt then
  return 'conflict'
end
redis.call('HDEL', pendingKey, targetFpr)
local decision = cjson.encode({
  fingerprint = targetFpr,
  status = 'rejected',
  reason = reason,
  decidedAt = now,
  expiresAt = decisionExpiresAt,
})
redis.call('HSET', decisionsKey, targetFpr, decision)
local ttl = math.max(1000, decisionExpiresAt - now)
local hashes = redis.call('SMEMBERS', userPendingKey)
for i = 1, #hashes do
  if redis.call('EXISTS', pendingSessionPrefix .. hashes[i]) == 1 then
    redis.call('PEXPIRE', pendingSessionPrefix .. hashes[i], ttl)
  end
end
if #hashes > 0 then
  redis.call('PEXPIRE', userPendingKey, ttl)
end
return 'rejected'
`;

const LUA_PENDING_CANCEL = `
-- TAG:PENDING_CANCEL
local pendingTokenKey = KEYS[1]
local membersKey = KEYS[2]
local pendingKey = KEYS[3]
local decisionsKey = KEYS[4]
local pendingSessionPrefix = ARGV[1]
local now = tonumber(ARGV[2])

local targetFpr = redis.call('GET', pendingTokenKey)
if not targetFpr then
  return {'bad_token', '', ''}
end
local raw = redis.call('HGET', pendingKey, targetFpr)
if raw then
  local okDec, pending = pcall(cjson.decode, raw)
  if okDec and type(pending) == 'table' and (tonumber(pending.expiresAt) or 0) >= now then
    redis.call('HDEL', pendingKey, targetFpr)
    redis.call('HDEL', decisionsKey, targetFpr)
    local userPendingKey = pendingSessionPrefix .. 'u:' .. targetFpr
    local hashes = redis.call('SMEMBERS', userPendingKey)
    for i = 1, #hashes do
      redis.call('DEL', pendingSessionPrefix .. hashes[i])
    end
    redis.call('DEL', userPendingKey)
    return {'cancelled', targetFpr, ''}
  else
    redis.call('HDEL', pendingKey, targetFpr)
  end
end
local decRaw = redis.call('HGET', decisionsKey, targetFpr)
if decRaw then
  local okDec, dec = pcall(cjson.decode, decRaw)
  if okDec and type(dec) == 'table' and (tonumber(dec.expiresAt) or 0) >= now then
    if dec.status == 'approved' then
      return {'already_approved', targetFpr, ''}
    end
    return {'already_rejected', targetFpr, tostring(dec.reason or '')}
  end
end
if redis.call('HEXISTS', membersKey, targetFpr) == 1 then
  return {'already_approved', targetFpr, ''}
end
return {'not_found', targetFpr, ''}
`;

const LUA_HASH_DEL_IF_EXPIRED = `
-- TAG:HASH_DEL_IF_EXPIRED
local key = KEYS[1]
local now = tonumber(ARGV[1])
local removed = 0
for i = 2, #ARGV, 2 do
  local field = ARGV[i]
  local expectedRaw = ARGV[i + 1]
  local curRaw = redis.call('HGET', key, field)
  if curRaw and curRaw == expectedRaw then
    local okDec, dec = pcall(cjson.decode, curRaw)
    if (not okDec) or type(dec) ~= 'table' or (tonumber(dec.expiresAt) or 0) < now then
      removed = removed + redis.call('HDEL', key, field)
    end
  end
end
return removed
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

// 原子删除成员、在线心跳、待收队列（含索引/去重/字节统计）、该成员名下全部会话及待审批/审批回执/待审令牌；可选原子继任群主
const LUA_MEMBER_DELETE = `
-- TAG:MEMBER_DELETE
local fpr = ARGV[1]
local sessionPrefix = ARGV[2]
local promoteSuccessor = ARGV[3] == '1'
local pendingSessionPrefix = ARGV[4]
redis.call('HDEL', KEYS[1], fpr)
redis.call('ZREM', KEYS[2], fpr)
redis.call('DEL', KEYS[3], KEYS[4], KEYS[6], KEYS[7], KEYS[8])
local hashes = redis.call('SMEMBERS', KEYS[5])
for i = 1, #hashes do
  redis.call('DEL', sessionPrefix .. hashes[i])
end
redis.call('DEL', KEYS[5])
if KEYS[9] then redis.call('HDEL', KEYS[9], fpr) end
if KEYS[10] then redis.call('HDEL', KEYS[10], fpr) end
if KEYS[11] and pendingSessionPrefix then
  local pHashes = redis.call('SMEMBERS', KEYS[11])
  for i = 1, #pHashes do
    redis.call('DEL', pendingSessionPrefix .. pHashes[i])
  end
  redis.call('DEL', KEYS[11])
end
if promoteSuccessor then
  local all = redis.call('HGETALL', KEYS[1])
  local hasOwner = false
  local bestAdmin = nil
  local bestAdminTs = nil
  local bestAdminFpr = nil
  local bestMember = nil
  local bestMemberTs = nil
  local bestMemberFpr = nil
  for i = 1, #all, 2 do
    local mfpr = all[i]
    local okDec, m = pcall(cjson.decode, all[i + 1])
    if okDec and type(m) == 'table' then
      if m.role == 'owner' then
        hasOwner = true
        break
      end
      local ts = tonumber(m.joinedAt) or 0
      local curFpr = tostring(m.fingerprint or mfpr)
      if m.role == 'admin' then
        if (not bestAdmin) or ts < bestAdminTs or (ts == bestAdminTs and curFpr < bestAdminFpr) then
          bestAdmin = m
          bestAdminTs = ts
          bestAdminFpr = curFpr
        end
      else
        if (not bestMember) or ts < bestMemberTs or (ts == bestMemberTs and curFpr < bestMemberFpr) then
          bestMember = m
          bestMemberTs = ts
          bestMemberFpr = curFpr
        end
      end
    end
  end
  if not hasOwner then
    local pick = bestAdmin or bestMember
    if pick then
      pick.role = 'owner'
      redis.call('HSET', KEYS[1], pick.fingerprint, cjson.encode(pick))
    end
  end
end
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
      return {
        ...parsed,
        gen: Number(parsed.gen ?? 1),
        role: parsed.role === "owner" || parsed.role === "admin" ? parsed.role : "member",
      };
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
        list.push({
          ...parsed,
          gen: Number(parsed.gen ?? 1),
          role: parsed.role === "owner" || parsed.role === "admin" ? parsed.role : "member",
        });
      } catch {
        // 忽略损坏记录
      }
    };
    if (Array.isArray(flat)) {
      for (let i = 1; i < flat.length; i += 2) pushRaw(flat[i]);
    } else if (flat && typeof flat === "object") {
      for (const v of Object.values(flat)) pushRaw(v);
    }
    return list.sort((a, b) => {
      if (a.joinedAt !== b.joinedAt) return a.joinedAt - b.joinedAt;
      return a.fingerprint < b.fingerprint ? -1 : a.fingerprint > b.fingerprint ? 1 : 0;
    });
  }

  async memberJoinAtomic(
    member: Omit<StoredMember, "gen" | "role"> & { role?: MemberRole },
    maxMembers: number,
  ): Promise<MemberJoinResult> {
    const reply = await this.cmd<[string, string]>([
      "EVAL",
      LUA_MEMBER_JOIN,
      1,
      this.k("members"),
      member.fingerprint,
      JSON.stringify({ ...member, role: member.role ?? "member" }),
      String(maxMembers),
    ]);
    const status = Array.isArray(reply) ? reply[0] : "room_full";
    const raw = Array.isArray(reply) ? reply[1] : "";
    if (status === "inserted" || status === "updated") {
      const parsed = raw ? (JSON.parse(raw) as StoredMember) : { ...member, gen: 1, role: member.role ?? "member" };
      return {
        status,
        member: {
          ...parsed,
          gen: Number(parsed.gen ?? 1),
          role: parsed.role === "owner" || parsed.role === "admin" ? parsed.role : "member",
        },
      };
    }
    return { status: "room_full" };
  }

  async memberJoinOrPendingAtomic(params: MemberJoinOrPendingParams): Promise<MemberJoinOrPendingResult> {
    const pendingObj: PendingJoinRecord = {
      fingerprint: params.member.fingerprint,
      publicKey: params.member.publicKey,
      bundle: params.member.bundle,
      displayName: params.pendingMeta.displayName,
      note: params.pendingMeta.note,
      requestedAt: params.pendingMeta.requestedAt,
      expiresAt: params.pendingMeta.expiresAt,
    };
    const pendingTtlMs = Math.max(1000, params.pendingMeta.expiresAt - params.now);
    const reply = await this.cmd<[string, string]>([
      "EVAL",
      LUA_MEMBER_JOIN_OR_PENDING,
      4,
      this.k("members"),
      this.k("pending_joins"),
      this.k("pending_decisions"),
      this.k(`pending_session:u:${params.member.fingerprint}`),
      params.member.fingerprint,
      JSON.stringify(params.member),
      params.mode,
      String(params.maxMembers),
      params.joinApproval ? "1" : "0",
      params.isEnvOwner ? "1" : "0",
      params.hasEnvAdmins ? "1" : "0",
      JSON.stringify(pendingObj),
      String(params.maxPending),
      params.pendingTokenHash,
      this.k(`pending_session:${params.pendingTokenHash}`),
      this.k("pending_session:"),
      String(params.now),
      String(pendingTtlMs),
    ]);
    const status = Array.isArray(reply) ? reply[0] : "room_full";
    const raw = Array.isArray(reply) ? reply[1] : "";
    if (status === "inserted" || status === "updated") {
      const parsed = JSON.parse(raw) as StoredMember;
      return {
        status,
        member: {
          ...parsed,
          gen: Number(parsed.gen ?? 1),
          role: parsed.role === "owner" || parsed.role === "admin" ? parsed.role : "member",
        },
      };
    }
    if (status === "pending") {
      return { status: "pending", pending: raw ? (JSON.parse(raw) as PendingJoinRecord) : pendingObj };
    }
    if (status === "pending_full") return { status: "pending_full" };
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
      return {
        status,
        member: parsed
          ? {
              ...parsed,
              gen: Number(parsed.gen ?? 1),
              role: parsed.role === "owner" || parsed.role === "admin" ? parsed.role : "member",
            }
          : undefined,
      };
    }
    return { status: "not_found" };
  }

  async memberSetRole(fpr: string, role: MemberRole): Promise<MemberUpdateResult> {
    const reply = await this.cmd<[string, string]>([
      "EVAL",
      LUA_MEMBER_SET_ROLE,
      1,
      this.k("members"),
      fpr,
      role,
    ]);
    const status = Array.isArray(reply) ? reply[0] : "not_found";
    const raw = Array.isArray(reply) ? reply[1] : "";
    if (status === "updated" && raw) {
      const parsed = JSON.parse(raw) as StoredMember;
      return {
        status: "updated",
        member: {
          ...parsed,
          gen: Number(parsed.gen ?? 1),
          role: parsed.role === "owner" || parsed.role === "admin" ? parsed.role : "member",
        },
      };
    }
    return { status: "not_found" };
  }

  async memberSetRoleAtomic(params: {
    actorFpr: string;
    policy: ModerationPolicy;
    targetFpr: string;
    nextRole: "admin" | "member";
  }): Promise<MemberRoleUpdateResult> {
    const reply = await this.cmd<[string, string]>([
      "EVAL",
      LUA_MEMBER_SET_ROLE_ATOMIC,
      1,
      this.k("members"),
      params.actorFpr,
      params.targetFpr,
      params.nextRole,
      JSON.stringify(params.policy),
    ]);
    const status = Array.isArray(reply) ? reply[0] : "not_found";
    const raw = Array.isArray(reply) ? reply[1] : "";
    if (status === "updated" && raw) {
      const parsed = JSON.parse(raw) as StoredMember;
      return {
        status: "updated",
        member: {
          ...parsed,
          gen: Number(parsed.gen ?? 1),
          role: parsed.role === "owner" || parsed.role === "admin" ? parsed.role : "member",
        },
      };
    }
    if (
      status === "not_member" ||
      status === "forbidden" ||
      status === "bad_role" ||
      status === "cannot_change_self_role" ||
      status === "unknown_member" ||
      status === "cannot_demote_env_owner"
    ) {
      return { status };
    }
    return { status: "not_found" };
  }

  async memberKickAtomic(params: {
    actorFpr: string;
    policy: ModerationPolicy;
    targetFpr: string;
    now: number;
  }): Promise<MemberKickResult> {
    const reply = await this.cmd<string>([
      "EVAL",
      LUA_MEMBER_KICK_ATOMIC,
      11,
      this.k("members"),
      this.k("presence"),
      this.k(`queue_ord:${params.targetFpr}`),
      this.k(`queue_data:${params.targetFpr}`),
      this.k(`user_sessions:${params.targetFpr}`),
      this.k(`queue_exp:${params.targetFpr}`),
      this.k(`queue_dedup:${params.targetFpr}`),
      this.k(`queue_meta:${params.targetFpr}`),
      this.k("pending_joins"),
      this.k("pending_decisions"),
      this.k(`pending_session:u:${params.targetFpr}`),
      params.actorFpr,
      params.targetFpr,
      JSON.stringify(params.policy),
      this.k("session:"),
      this.k("pending_session:"),
    ]);
    if (
      reply === "kicked" ||
      reply === "not_member" ||
      reply === "forbidden" ||
      reply === "cannot_kick_self" ||
      reply === "unknown_member" ||
      reply === "cannot_kick_env_owner"
    ) {
      return { status: reply };
    }
    return { status: "forbidden" };
  }

  async reconcileOwners(policy: ModerationPolicy): Promise<StoredMember[]> {
    const rows = await this.cmd<string[]>([
      "EVAL",
      LUA_RECONCILE_OWNERS,
      1,
      this.k("members"),
      JSON.stringify(policy),
    ]);
    const list: StoredMember[] = [];
    if (Array.isArray(rows)) {
      for (const raw of rows) {
        try {
          const parsed = JSON.parse(raw) as StoredMember;
          list.push({
            ...parsed,
            gen: Number(parsed.gen ?? 1),
            role: parsed.role === "owner" || parsed.role === "admin" ? parsed.role : "member",
          });
        } catch {
          // 忽略损坏记录
        }
      }
    }
    return list.sort((a, b) => {
      if (a.joinedAt !== b.joinedAt) return a.joinedAt - b.joinedAt;
      return a.fingerprint < b.fingerprint ? -1 : a.fingerprint > b.fingerprint ? 1 : 0;
    });
  }

  async memberDelete(fpr: string, opts?: { promoteSuccessor?: boolean; fixedOwners?: string[] | null }): Promise<void> {
    await this.cmd([
      "EVAL",
      LUA_MEMBER_DELETE,
      11,
      this.k("members"),
      this.k("presence"),
      this.k(`queue_ord:${fpr}`),
      this.k(`queue_data:${fpr}`),
      this.k(`user_sessions:${fpr}`),
      this.k(`queue_exp:${fpr}`),
      this.k(`queue_dedup:${fpr}`),
      this.k(`queue_meta:${fpr}`),
      this.k("pending_joins"),
      this.k("pending_decisions"),
      this.k(`pending_session:u:${fpr}`),
      fpr,
      this.k("session:"),
      opts?.promoteSuccessor && !opts.fixedOwners ? "1" : "0",
      this.k("pending_session:"),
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

  async pendingCount(now: number): Promise<number> {
    return (await this.pendingList(now)).length;
  }

  async pendingList(now: number): Promise<PendingJoinRecord[]> {
    const flat = await this.cmd<string[] | Record<string, string>>(["HGETALL", this.k("pending_joins")]);
    const list: PendingJoinRecord[] = [];
    const expiredEntries: string[] = [];
    const handle = (fpr: string, raw: string) => {
      try {
        const parsed = JSON.parse(raw) as PendingJoinRecord;
        if (Number(parsed.expiresAt ?? 0) < now) {
          expiredEntries.push(fpr, raw);
        } else {
          list.push(parsed);
        }
      } catch {
        expiredEntries.push(fpr, raw);
      }
    };
    if (Array.isArray(flat)) {
      for (let i = 0; i + 1 < flat.length; i += 2) handle(flat[i], flat[i + 1]);
    } else if (flat && typeof flat === "object") {
      for (const [k, v] of Object.entries(flat)) handle(k, v);
    }
    if (expiredEntries.length > 0) {
      await this.cmd(["EVAL", LUA_HASH_DEL_IF_EXPIRED, 1, this.k("pending_joins"), String(now), ...expiredEntries]);
    }
    return list.sort((a, b) => a.requestedAt - b.requestedAt);
  }

  async pendingGet(fpr: string, now: number): Promise<PendingJoinRecord | null> {
    const raw = await this.cmd<string | null>(["HGET", this.k("pending_joins"), fpr]);
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as PendingJoinRecord;
      if (Number(parsed.expiresAt ?? 0) < now) {
        await this.cmd(["EVAL", LUA_HASH_DEL_IF_EXPIRED, 1, this.k("pending_joins"), String(now), fpr, raw]);
        return null;
      }
      return parsed;
    } catch {
      return null;
    }
  }

  async pendingTokenGetFpr(tokenHash: string, _now: number): Promise<string | null> {
    const fpr = await this.cmd<string | null>(["GET", this.k(`pending_session:${tokenHash}`)]);
    return fpr ?? null;
  }

  async pendingDecisionGet(fpr: string, now: number): Promise<PendingDecisionRecord | null> {
    const raw = await this.cmd<string | null>(["HGET", this.k("pending_decisions"), fpr]);
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as PendingDecisionRecord;
      if (Number(parsed.expiresAt ?? 0) < now) {
        await this.cmd(["EVAL", LUA_HASH_DEL_IF_EXPIRED, 1, this.k("pending_decisions"), String(now), fpr, raw]);
        return null;
      }
      return parsed;
    } catch {
      return null;
    }
  }

  async pendingApproveAtomic(params: {
    actorFpr: string;
    policy: ModerationPolicy;
    targetFpr: string;
    expectedRequestedAt?: number;
    maxMembers: number;
    now: number;
    decisionExpiresAt: number;
  }): Promise<ApprovePendingResult> {
    const reply = await this.cmd<[string, string]>([
      "EVAL",
      LUA_PENDING_APPROVE,
      4,
      this.k("members"),
      this.k("pending_joins"),
      this.k("pending_decisions"),
      this.k(`pending_session:u:${params.targetFpr}`),
      params.targetFpr,
      String(params.maxMembers),
      String(params.now),
      String(params.decisionExpiresAt),
      this.k("pending_session:"),
      params.actorFpr,
      JSON.stringify(params.policy),
      String(params.expectedRequestedAt ?? -1),
    ]);
    const status = Array.isArray(reply) ? reply[0] : "not_found";
    const raw = Array.isArray(reply) ? reply[1] : "";
    if (status === "approved" && raw) {
      const parsed = JSON.parse(raw) as StoredMember;
      return {
        status: "approved",
        member: {
          ...parsed,
          gen: Number(parsed.gen ?? 1),
          role: parsed.role === "owner" || parsed.role === "admin" ? parsed.role : "member",
        },
      };
    }
    if (
      status === "not_member" ||
      status === "forbidden" ||
      status === "conflict" ||
      status === "room_full"
    ) {
      return { status };
    }
    return { status: "not_found" };
  }

  async pendingRejectAtomic(params: {
    actorFpr: string;
    policy: ModerationPolicy;
    targetFpr: string;
    expectedRequestedAt?: number;
    reason: string;
    now: number;
    decisionExpiresAt: number;
  }): Promise<RejectPendingResult> {
    const status = await this.cmd<string>([
      "EVAL",
      LUA_PENDING_REJECT,
      4,
      this.k("members"),
      this.k("pending_joins"),
      this.k("pending_decisions"),
      this.k(`pending_session:u:${params.targetFpr}`),
      params.targetFpr,
      params.reason,
      String(params.now),
      String(params.decisionExpiresAt),
      this.k("pending_session:"),
      params.actorFpr,
      JSON.stringify(params.policy),
      String(params.expectedRequestedAt ?? -1),
    ]);
    if (
      status === "rejected" ||
      status === "not_member" ||
      status === "forbidden" ||
      status === "conflict"
    ) {
      return { status };
    }
    return { status: "not_found" };
  }

  async pendingCancelAtomic(params: { tokenHash: string; now: number }): Promise<PendingCancelAtomicResult> {
    const reply = await this.cmd<[string, string, string]>([
      "EVAL",
      LUA_PENDING_CANCEL,
      4,
      this.k(`pending_session:${params.tokenHash}`),
      this.k("members"),
      this.k("pending_joins"),
      this.k("pending_decisions"),
      this.k("pending_session:"),
      String(params.now),
    ]);
    const status = Array.isArray(reply) ? reply[0] : "not_found";
    const fpr = Array.isArray(reply) ? String(reply[1] ?? "") : "";
    const reason = Array.isArray(reply) ? String(reply[2] ?? "") : "";
    if (status === "cancelled" && fpr) return { status: "cancelled", fingerprint: fpr };
    if (status === "already_approved" && fpr) return { status: "already_approved", fingerprint: fpr };
    if (status === "already_rejected" && fpr) {
      return { status: "already_rejected", fingerprint: fpr, reason: reason || undefined };
    }
    if (status === "bad_token") return { status: "bad_token" };
    return { status: "not_found" };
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
    await this.pendingList(now);
    const flatDec = await this.cmd<string[] | Record<string, string>>(["HGETALL", this.k("pending_decisions")]);
    const expiredDec: string[] = [];
    const checkDec = (k: string, raw: string) => {
      try {
        const parsed = JSON.parse(raw) as PendingDecisionRecord;
        if (Number(parsed.expiresAt ?? 0) < now) expiredDec.push(k, raw);
      } catch {
        expiredDec.push(k, raw);
      }
    };
    if (Array.isArray(flatDec)) {
      for (let i = 0; i + 1 < flatDec.length; i += 2) checkDec(flatDec[i], flatDec[i + 1]);
    } else if (flatDec && typeof flatDec === "object") {
      for (const [k, v] of Object.entries(flatDec)) checkDec(k, v);
    }
    if (expiredDec.length > 0) {
      await this.cmd(["EVAL", LUA_HASH_DEL_IF_EXPIRED, 1, this.k("pending_decisions"), String(now), ...expiredDec]);
    }
  }
}

interface StoredQueueEntry extends WireMessage {
  expiresAt: number;
}
