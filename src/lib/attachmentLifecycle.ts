// 附件状态与生命周期领域模块：
// - 待删附件 WAL 条目格式化/解析、所属会话/消息存活性判定与分片索引解析/加载
// - 待送达附件追踪记录的序列化/恢复、容量配额淘汰与 TTL 过滤
// - 按附件槽位串行化与在途物理删除计数/代次隔离（每个 StoreProvider 独立实例，无跨用户/会话共享）
// - 待删队列持久化/WAL 预提交收敛/退避重试控制器，以及待送达追踪持久化/状态落盘/延迟冲刷控制器
import { normalizeFpr } from "./bundle";
import { parseAttachmentMessage } from "./fileTransfer";
import { isLocalEncryptedString } from "./localCrypto";
import type { Contact, Group, Message, PersistedFileTransfer } from "./types";

export const PENDING_ATTACHMENT_DELIVERIES_SETTING = "pendingAttachmentDeliveriesEnc";
export const PENDING_ATTACHMENT_DELETIONS_SETTING = "pendingAttachmentDeletionsEnc";
export const PENDING_ATTACHMENT_DELETIONS_CHUNK_PREFIX = "pendingAttachmentDeletionsEnc_c";
export const PENDING_ATTACHMENT_DELETIONS_CHUNK_SIZE = 500;

export const MAX_PERSISTED_PENDING_ATTACHMENT_DELIVERIES = 500;
export const PENDING_ATTACHMENT_DELIVERY_TTL_MS = 8 * 86_400_000;

export const PENDING_ATTACHMENT_DELETION_RETRY_BACKOFFS_MS = [300, 1000, 3000, 5000] as const;
export const MAX_PENDING_ATTACHMENT_DELETION_RETRIES = 8;
export const PENDING_ATTACHMENT_PERSIST_RETRY_BACKOFFS_MS = [200, 500, 1500, 5000] as const;
export const PENDING_ATTACHMENT_DEFERRED_RETRY_BACKOFFS_MS = [200, 500, 1500, 5000] as const;
export const MAX_PRECOMMIT_CONVERGENCE_PASSES = 5;

export type PendingDeletionOwner =
  | { kind: "c"; id: string; createdAt: number }
  | { kind: "g"; id: string; createdAt: number }
  | { kind: "m"; id: string; createdAt: number };

export interface AttachmentSessionGuard {
  startEpoch: number;
  wsEpoch: string;
  writeToken: number | null;
}

export interface ConversationScope {
  contactId?: number | null;
  senderFpr?: string | null;
  groupId?: string | null;
}

export interface PendingAttachmentDeliveryRecord {
  targetKey: string;
  msgRecordId: number;
  manifestMsgId: string;
  relayUrl: string | null;
  deliveryMode: "blob" | "chunked";
  multiPacket: boolean;
  sending: boolean;
  /** Round-6 Important A & Minor 4: 显式标记全部子包回执已收齐但尚待 SQLite 提交 sent，提交成功前始终保留于快照防止交错写入丢弃 */
  completedAwaitingSentCommit?: boolean;
  /** Round-6 Important B: 回执剩余集合单调版本号，与 persistedReceiptVersion 配合禁止旧快照提前落定 queued */
  receiptVersion: number;
  persistedReceiptVersion: number;
  /** Round-7 Important B: 该附件的基础路由追踪记录是否至少成功落盘至主快照 pendingAttachmentDeliveriesEnc 一次（未落盘基础路由前严禁提交 queued） */
  baseTrackerPersisted: boolean;
  /** Round-8 Important: 末包已获 ACK 但父消息尚未落定 queued/sent 前的保护标志，禁止被 500 项容量淘汰或截断 */
  finalizing?: boolean;
  trackedPacketMsgIds: Set<string>;
  remainingQueuedMsgIds: Set<string>;
  deliveredMsgIds: Set<string>;
  createdAt: number;
}

export interface SerializedPendingAttachmentDelivery {
  sid: string;
  targetKey: string;
  msgRecordId: number;
  manifestMsgId: string;
  relayUrl: string | null;
  deliveryMode?: "blob" | "chunked";
  multiPacket: boolean;
  completedAwaitingSentCommit?: boolean;
  remainingQueuedMsgIds: string[];
  createdAt: number;
}

export interface DeferredAttachmentStatusEntry {
  targetKey: string;
  msgRecordId: number;
  startEpoch: number;
  wsEpoch: string;
  writeToken: number | null;
  desiredStatus: "queued" | "sent" | "failed" | "partial";
  requiresTrackerPersisted?: boolean;
}

export type ParsedPendingDeletionIndex =
  | { kind: "v1"; items: unknown[] }
  | { kind: "v2"; gen: number; chunkCount: number }
  | null;

export interface LoadedPendingAttachmentDeletions {
  pendingDeletionToExecute: Set<string>;
  loadedGen: number;
  loadedChunkCount: number;
  unloadedChunkKeys: Set<string>;
  loadIncomplete: boolean;
  needsPersist: boolean;
}

// ---------- 待删 WAL 条目解析、归属判断与分片索引 ----------

/** Round-16/20 Critical: 区分已提交待删条目与未提交 WAL 意图条目（带联系人/群聊/消息归属与创建时间实例标记），
 *  确保删库前中断锁屏时，解锁通过校验所属联系人/群聊/消息实例是否仍存活精确撤销 WAL，绝不误删存活会话的 ooo_ 预清单分片，
 *  且即使同名群/同号联系人/同号消息被删后重建新实例也不会误撤销已提交的旧删除！ */
export function formatWalPendingDeletionEntry(owner: PendingDeletionOwner, entryId: string): string {
  const safeTs = Number.isSafeInteger(owner.createdAt) && owner.createdAt > 0 ? owner.createdAt : 0;
  return `wal:${owner.kind}:${encodeURIComponent(owner.id)}:t${safeTs}:${entryId}`;
}

export function parseWalPendingDeletionEntry(raw: string): { owner: PendingDeletionOwner; entryId: string } | null {
  if (!raw.startsWith("wal:")) return null;
  const firstColon = raw.indexOf(":", 4);
  if (firstColon <= 4) return null;
  const kind = raw.slice(4, firstColon);
  if (kind !== "c" && kind !== "g" && kind !== "m") return null;
  const secondColon = raw.indexOf(":", firstColon + 1);
  if (secondColon <= firstColon + 1) return null;
  let ownerId: string;
  try {
    ownerId = decodeURIComponent(raw.slice(firstColon + 1, secondColon));
  } catch {
    return null;
  }
  const rest = raw.slice(secondColon + 1);
  let createdAt = 0;
  let entryId = rest;
  const thirdColon = rest.indexOf(":");
  if (thirdColon > 1 && rest.startsWith("t")) {
    const tsPart = rest.slice(1, thirdColon);
    if (/^\d+$/.test(tsPart)) {
      const parsedTs = Number(tsPart);
      if (Number.isSafeInteger(parsedTs) && parsedTs >= 0) {
        createdAt = parsedTs;
        entryId = rest.slice(thirdColon + 1);
      }
    }
  }
  if (!ownerId || !entryId) return null;
  return { owner: { kind, id: ownerId, createdAt }, entryId };
}

export function isWalOwnerStillAlive(
  owner: PendingDeletionOwner,
  cs: Contact[],
  gs: Group[],
  msgsByConv?: Record<string, Message[]>,
): boolean {
  if (owner.kind === "c") {
    return cs.some((c) => String(c.id) === owner.id && (owner.createdAt <= 0 || c.createdAt === owner.createdAt));
  }
  if (owner.kind === "g") {
    return gs.some((g) => g.id === owner.id && (owner.createdAt <= 0 || g.createdAt === owner.createdAt));
  }
  const msgNumId = Number(owner.id);
  if (!Number.isSafeInteger(msgNumId) || msgNumId <= 0 || !msgsByConv) return false;
  for (const list of Object.values(msgsByConv)) {
    if (list.some((m) => m.id === msgNumId && (owner.createdAt <= 0 || m.createdAt === owner.createdAt))) {
      return true;
    }
  }
  return false;
}

/** Round-14/15: 校验待删队列条目——支持普通附件十六进制槽位（双删）及 ooo_ 预清单检查点（仅删检查点） */
export function isValidPendingDeletionEntry(id: string): boolean {
  return /^[0-9a-f]{16,64}$/i.test(id) || /^ooo_\S{4,256}$/.test(id);
}

export function pendingDeletionChunkKey(gen: number, index: number): string {
  return gen > 0
    ? `${PENDING_ATTACHMENT_DELETIONS_CHUNK_PREFIX}g${gen}_${index}`
    : `${PENDING_ATTACHMENT_DELETIONS_CHUNK_PREFIX}${index}`;
}

/** Round-14 Critical: 判断全局墓碑键（含 storageId / fileId / originDeviceId:fileId）是否与存活会话共享引用冲突 */
export function isTombstoneKeyShared(key: string, referenced: Set<string>): boolean {
  if (referenced.has(key)) return true;
  const colonIdx = key.indexOf(":");
  if (colonIdx > 0 && referenced.has(key.slice(colonIdx + 1))) return true;
  return false;
}

/** Round-14/16 Critical: 实时检查除 excludeTargetKey 外是否仍有解码失败或仍为密文串的存活消息 */
export function hasUndecryptedMessagesInMap(
  messagesByConv: Record<string, Message[]>,
  undecryptedIds: Set<number>,
  excludeTargetKey?: string,
): boolean {
  for (const [k, list] of Object.entries(messagesByConv)) {
    if (excludeTargetKey !== undefined && k === excludeTargetKey) continue;
    for (const m of list) {
      if (undecryptedIds.has(m.id) || isLocalEncryptedString(m.body)) return true;
    }
  }
  return false;
}

/** Round-13 Critical: 统一收集当前存活会话中仍被引用的全部附件 storageId/fileId（可排除即将删除的 targetKey） */
export function collectLiveReferencedStorageIdsFromMap(
  messagesByConv: Record<string, Message[]>,
  excludeTargetKey?: string,
): Set<string> {
  const referenced = new Set<string>();
  for (const [k, list] of Object.entries(messagesByConv)) {
    if (excludeTargetKey !== undefined && k === excludeTargetKey) continue;
    for (const m of list) {
      const att = parseAttachmentMessage(m.body);
      if (att) {
        referenced.add(att.storageId ?? att.fileId);
        referenced.add(att.fileId);
      }
    }
  }
  return referenced;
}

/** Round-16 Critical: 判断某待删条目（十六进制槽位或 ooo_ 检查点）当前是否处于未提交 WAL 预写池中 */
export function isWalEntryPreCommitted(preCommittedMap: Map<string, number>, entryId: string): boolean {
  for (const walKey of preCommittedMap.keys()) {
    const parsed = parseWalPendingDeletionEntry(walKey);
    if (parsed && parsed.entryId === entryId) return true;
  }
  return false;
}

/** Round-19 Important 4: 判断指定联系人/群聊会话当前是否正处于删库前 WAL 预写/删库窗口 */
export function isOwnerScopePreCommitted(deletingOwnersMap: Map<string, number>, scope: ConversationScope): boolean {
  if (scope.groupId != null && (deletingOwnersMap.get(`g:${scope.groupId}`) ?? 0) > 0) {
    return true;
  }
  if (scope.contactId != null && (deletingOwnersMap.get(`c:${scope.contactId}`) ?? 0) > 0) {
    return true;
  }
  const normFpr = scope.senderFpr ? normalizeFpr(scope.senderFpr) : "";
  if (normFpr && !scope.groupId && (deletingOwnersMap.get(`fpr:${normFpr}`) ?? 0) > 0) {
    return true;
  }
  return false;
}

/** 引用计数表原子增减：减至 0 或以下时删除键并返回 true，否则返回 false */
export function adjustRefCountMap(map: Map<string, number>, key: string, delta: 1 | -1): boolean {
  if (delta === 1) {
    map.set(key, (map.get(key) ?? 0) + 1);
    return false;
  }
  const cur = map.get(key);
  if (cur === undefined) return false;
  if (cur <= 1) {
    map.delete(key);
    return true;
  }
  map.set(key, cur - 1);
  return false;
}

export function parsePendingDeletionIndex(parsed: unknown): ParsedPendingDeletionIndex {
  if (Array.isArray(parsed)) {
    return { kind: "v1", items: parsed };
  }
  if (
    parsed &&
    typeof parsed === "object" &&
    !Array.isArray(parsed) &&
    (parsed as { v?: unknown }).v === 2 &&
    typeof (parsed as { chunkCount?: unknown }).chunkCount === "number" &&
    Number.isSafeInteger((parsed as { chunkCount: number }).chunkCount) &&
    (parsed as { chunkCount: number }).chunkCount > 0
  ) {
    const rawGen = (parsed as { gen?: unknown }).gen;
    const gen = typeof rawGen === "number" && Number.isSafeInteger(rawGen) && rawGen > 0 ? rawGen : 0;
    const chunkCount = (parsed as { chunkCount: number }).chunkCount;
    return { kind: "v2", gen, chunkCount };
  }
  return null;
}

export function collectPendingDeletionItems(
  arr: unknown[],
  opts: {
    contacts: Contact[];
    groups: Group[];
    messagesByConv?: Record<string, Message[]>;
    referencedStorageIds: Set<string>;
  },
): { accepted: string[]; needsPersist: boolean } {
  const accepted: string[] = [];
  let needsPersist = false;
  for (const item of arr) {
    if (typeof item !== "string") {
      needsPersist = true;
      continue;
    }
    const parsedWal = parseWalPendingDeletionEntry(item);
    if (parsedWal) {
      if (!isValidPendingDeletionEntry(parsedWal.entryId)) {
        needsPersist = true;
        continue;
      }
      // Round-16/20 Critical: 校验未提交 WAL 意图所属联系人/群聊/消息实例是否仍存活于 SQLite：
      // 仍存活 => 删库从未提交，撤销该 WAL 意图（绝不误删存活会话的 ooo_ 预清单分片或阻断其恢复）；
      // 已消失 => 删库已提交，转为待执行删除！
      const ownerAlive = isWalOwnerStillAlive(parsedWal.owner, opts.contacts, opts.groups, opts.messagesByConv);
      needsPersist = true;
      if (ownerAlive) {
        continue;
      }
      if (!parsedWal.entryId.startsWith("ooo_") && opts.referencedStorageIds.has(parsedWal.entryId)) {
        continue;
      }
      accepted.push(parsedWal.entryId);
      continue;
    }
    if (!isValidPendingDeletionEntry(item)) {
      needsPersist = true;
      continue;
    }
    if (!item.startsWith("ooo_") && opts.referencedStorageIds.has(item)) {
      needsPersist = true;
      continue;
    }
    accepted.push(item);
  }
  return { accepted, needsPersist };
}

/** Round-13/14 Important 2, 3 & 4: 加载完整分片待删物理槽位集合；
 *  索引或任一分片缺失/读错/解密失败均标为 loadIncomplete=true，严格禁止覆写索引及恢复未知传输检查点 */
export async function loadPendingAttachmentDeletions(params: {
  rawIndex: string | null;
  contacts: Contact[];
  groups: Group[];
  messagesByConv?: Record<string, Message[]>;
  referencedStorageIds: Set<string>;
  settingsGet: (key: string) => Promise<string | null>;
  decrypt: (cipher: string, aadScope: string, opts: { allowLegacyPlaintext: boolean }) => Promise<string>;
  ensureStillActive: () => void;
  isCancellationError?: (err: unknown) => boolean;
}): Promise<LoadedPendingAttachmentDeletions> {
  const pendingDeletionToExecute = new Set<string>();
  let loadedGen = 0;
  let loadedChunkCount = 0;
  const unloadedChunkKeys = new Set<string>();
  let loadIncomplete = false;
  let needsPersist = false;
  const isCancel = params.isCancellationError ?? (() => false);

  if (!params.rawIndex) {
    return {
      pendingDeletionToExecute,
      loadedGen,
      loadedChunkCount,
      unloadedChunkKeys,
      loadIncomplete,
      needsPersist,
    };
  }

  try {
    const plainDels = await params.decrypt(params.rawIndex, "pending-att-deletions", { allowLegacyPlaintext: false });
    params.ensureStillActive();
    const parsedIndex = parsePendingDeletionIndex(JSON.parse(plainDels) as unknown);
    const applyArr = (arr: unknown[]) => {
      const res = collectPendingDeletionItems(arr, {
        contacts: params.contacts,
        groups: params.groups,
        messagesByConv: params.messagesByConv,
        referencedStorageIds: params.referencedStorageIds,
      });
      if (res.needsPersist) needsPersist = true;
      for (const sid of res.accepted) pendingDeletionToExecute.add(sid);
    };
    if (parsedIndex?.kind === "v1") {
      applyArr(parsedIndex.items);
    } else if (parsedIndex?.kind === "v2") {
      loadedGen = parsedIndex.gen;
      loadedChunkCount = parsedIndex.chunkCount;
      for (let i = 0; i < parsedIndex.chunkCount; i += 1) {
        params.ensureStillActive();
        const chunkKey = pendingDeletionChunkKey(parsedIndex.gen, i);
        let chunkRaw: string | null;
        try {
          chunkRaw = await params.settingsGet(chunkKey);
        } catch (chunkErr) {
          if (isCancel(chunkErr)) throw chunkErr;
          loadIncomplete = true;
          unloadedChunkKeys.add(chunkKey);
          continue;
        }
        params.ensureStillActive();
        if (!chunkRaw) {
          loadIncomplete = true;
          unloadedChunkKeys.add(chunkKey);
          continue;
        }
        try {
          const plainChunk = await params.decrypt(chunkRaw, "pending-att-deletions", { allowLegacyPlaintext: false });
          params.ensureStillActive();
          const parsedChunk = JSON.parse(plainChunk) as unknown;
          if (Array.isArray(parsedChunk)) {
            applyArr(parsedChunk);
          } else {
            loadIncomplete = true;
            unloadedChunkKeys.add(chunkKey);
          }
        } catch (decryptErr) {
          if (isCancel(decryptErr)) throw decryptErr;
          loadIncomplete = true;
          unloadedChunkKeys.add(chunkKey);
        }
      }
    } else {
      loadIncomplete = true;
    }
  } catch (err) {
    if (isCancel(err)) throw err;
    loadIncomplete = true;
  }

  return {
    pendingDeletionToExecute,
    loadedGen,
    loadedChunkCount,
    unloadedChunkKeys,
    loadIncomplete,
    needsPersist,
  };
}

// ---------- 待送达跟踪记录序列化/恢复与配额淘汰 ----------

export function serializePendingAttachmentDeliveries(
  map: Map<string, PendingAttachmentDeliveryRecord>,
  protectedSids?: Set<string>,
  now = Date.now(),
): { json: string; includedSids: Set<string> } {
  const completedEntries: SerializedPendingAttachmentDelivery[] = [];
  const finalizingEntries: SerializedPendingAttachmentDelivery[] = [];
  const pendingEntries: SerializedPendingAttachmentDelivery[] = [];
  for (const [sid, rec] of map.entries()) {
    if (rec.sending) continue;
    const isCompletedPendingCommit = rec.completedAwaitingSentCommit === true;
    const isProtectedPending = !isCompletedPendingCommit && (rec.finalizing === true || protectedSids?.has(sid) === true);
    if (!isCompletedPendingCommit && rec.remainingQueuedMsgIds.size === 0) continue;
    if (!isCompletedPendingCommit && !isProtectedPending && now - rec.createdAt > PENDING_ATTACHMENT_DELIVERY_TTL_MS) continue;
    const item: SerializedPendingAttachmentDelivery = {
      sid,
      targetKey: rec.targetKey,
      msgRecordId: rec.msgRecordId,
      manifestMsgId: rec.manifestMsgId,
      relayUrl: rec.relayUrl,
      deliveryMode: rec.deliveryMode,
      multiPacket: rec.multiPacket,
      ...(isCompletedPendingCommit ? { completedAwaitingSentCommit: true } : {}),
      remainingQueuedMsgIds: isCompletedPendingCommit ? [] : [...rec.remainingQueuedMsgIds],
      createdAt: rec.createdAt,
    };
    if (isCompletedPendingCommit) completedEntries.push(item);
    else if (isProtectedPending) finalizingEntries.push(item);
    else pendingEntries.push(item);
  }
  // Round-8/9 Important: 瞬态待提交 sent 与尚在落定父状态的保护记录独立完整保留，不挤占已落定 queued 记录的 500 项配额；
  // 已落定记录按 createdAt 升序保留最新 500 条，且 finalizingEntries 置于末尾避免解锁后最新附件排在最前被优先淘汰；仅将实际入选的 sid 纳入 includedSids
  pendingEntries.sort((a, b) => a.createdAt - b.createdAt);
  finalizingEntries.sort((a, b) => a.createdAt - b.createdAt);
  const boundedPending =
    pendingEntries.length > MAX_PERSISTED_PENDING_ATTACHMENT_DELIVERIES
      ? pendingEntries.slice(pendingEntries.length - MAX_PERSISTED_PENDING_ATTACHMENT_DELIVERIES)
      : pendingEntries;
  const finalEntries = [...completedEntries, ...boundedPending, ...finalizingEntries];
  const includedSids = new Set<string>(finalEntries.map((e) => e.sid));
  return { json: JSON.stringify(finalEntries), includedSids };
}

export function parsePendingAttachmentDeliveries(
  raw: string,
  now = Date.now(),
): Map<string, PendingAttachmentDeliveryRecord> {
  const out = new Map<string, PendingAttachmentDeliveryRecord>();
  try {
    const arr = JSON.parse(raw) as unknown;
    if (!Array.isArray(arr)) return out;
    for (const item of arr) {
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      const r = item as Record<string, unknown>;
      const sid = typeof r.sid === "string" ? r.sid.trim() : "";
      const targetKey = typeof r.targetKey === "string" ? r.targetKey.trim() : "";
      const msgRecordId =
        typeof r.msgRecordId === "number" && Number.isSafeInteger(r.msgRecordId) && r.msgRecordId > 0
          ? r.msgRecordId
          : 0;
      const manifestMsgId = typeof r.manifestMsgId === "string" ? r.manifestMsgId.trim() : "";
      const relayUrl = typeof r.relayUrl === "string" && r.relayUrl.trim() ? r.relayUrl.trim() : null;
      const multiPacket = r.multiPacket === true;
      const completedAwaitingSentCommit = r.completedAwaitingSentCommit === true;
      const deliveryMode: "blob" | "chunked" =
        r.deliveryMode === "blob" || r.deliveryMode === "chunked"
          ? r.deliveryMode
          : multiPacket
            ? "chunked"
            : "blob";
      const createdAt =
        typeof r.createdAt === "number" && Number.isFinite(r.createdAt) && r.createdAt > 0
          ? Math.floor(r.createdAt)
          : now;
      const remRaw = Array.isArray(r.remainingQueuedMsgIds)
        ? r.remainingQueuedMsgIds.filter((x): x is string => typeof x === "string" && x.trim().length > 0)
        : [];
      if (!sid || !targetKey || !msgRecordId || !manifestMsgId) continue;
      if (!completedAwaitingSentCommit && remRaw.length === 0) continue;
      if (!completedAwaitingSentCommit && now - createdAt > PENDING_ATTACHMENT_DELIVERY_TTL_MS) continue;
      const remainingSet = completedAwaitingSentCommit ? new Set<string>() : new Set(remRaw);
      const trackedSet = completedAwaitingSentCommit
        ? new Set<string>()
        : new Set<string>([manifestMsgId, ...remainingSet]);
      out.set(sid, {
        targetKey,
        msgRecordId,
        manifestMsgId,
        relayUrl,
        deliveryMode,
        multiPacket: deliveryMode === "chunked" || multiPacket,
        sending: false,
        ...(completedAwaitingSentCommit ? { completedAwaitingSentCommit: true } : {}),
        receiptVersion: 1,
        persistedReceiptVersion: 1,
        baseTrackerPersisted: true,
        trackedPacketMsgIds: trackedSet,
        remainingQueuedMsgIds: remainingSet,
        deliveredMsgIds: new Set(),
        createdAt,
      });
    }
  } catch {
    return new Map();
  }
  return out;
}

/** 满额淘汰时严格保护在途、待落定父状态（finalizing / 未落盘基础路由 / 延迟队列中）及待提交 sent 条目 */
export function selectEvictablePendingDeliverySid(
  map: Map<string, PendingAttachmentDeliveryRecord>,
  deferredQueued: { has: (sid: string) => boolean },
): string | undefined {
  if (map.size < MAX_PERSISTED_PENDING_ATTACHMENT_DELIVERIES) return undefined;
  let evictSid: string | undefined;
  let evictCreatedAt = Infinity;
  for (const [candSid, candRec] of map.entries()) {
    if (
      !candRec.sending &&
      !candRec.finalizing &&
      !candRec.completedAwaitingSentCommit &&
      candRec.baseTrackerPersisted &&
      !deferredQueued.has(candSid) &&
      candRec.createdAt < evictCreatedAt
    ) {
      evictSid = candSid;
      evictCreatedAt = candRec.createdAt;
    }
  }
  return evictSid;
}

// ---------- 按附件槽位串行化与物理删除代次协调器（每 StoreProvider 独立实例） ----------

export interface AttachmentSlotCoordinator {
  withDeletingSlotInFlight: <T>(sid: string, fn: () => Promise<T>) => Promise<T>;
  withFileSlotLock: <T>(storageId: string, fn: () => Promise<T>) => Promise<T>;
  withFileSlotLocks: <T>(storageIds: string[], fn: () => Promise<T>) => Promise<T>;
  hasQueuedSlot: (storageId: string) => boolean;
  isDeletingInFlight: (sid: string) => boolean;
  getPhysicalDeleteGen: (sid: string) => number;
  bumpPhysicalDeleteGen: (sid: string) => number;
  reset: () => void;
}

export function createAttachmentSlotCoordinator(): AttachmentSlotCoordinator {
  /** 按 storageId 串行化入站分片落盘与最终校验，杜绝同槽并发分片乱序覆盖进度与 ready 状态（P0-10） */
  let fileSlotQueue = new Map<string, Promise<unknown>>();
  /** Round-31/32 Critical & Important: 正在执行物理删除的槽位引用计数与单调物理删除代次（reset 时整体替换 Map 实例以按会话彻底隔离，防止旧 finally 扣减新会话同槽计数） */
  let deletingSlotsInFlight = new Map<string, number>();
  let slotPhysicalDeleteGen = new Map<string, number>();

  const withDeletingSlotInFlight = async <T,>(sid: string, fn: () => Promise<T>): Promise<T> => {
    const inflightMap = deletingSlotsInFlight;
    const genMap = slotPhysicalDeleteGen;
    inflightMap.set(sid, (inflightMap.get(sid) ?? 0) + 1);
    genMap.set(sid, (genMap.get(sid) ?? 0) + 1);
    try {
      return await fn();
    } finally {
      genMap.set(sid, (genMap.get(sid) ?? 0) + 1);
      const next = (inflightMap.get(sid) ?? 1) - 1;
      if (next <= 0) inflightMap.delete(sid);
      else inflightMap.set(sid, next);
    }
  };

  const withFileSlotLock = async <T,>(storageId: string, fn: () => Promise<T>): Promise<T> => {
    const queueMap = fileSlotQueue;
    const prev = queueMap.get(storageId) ?? Promise.resolve();
    const run = prev.catch(() => undefined).then(fn);
    const tail = run.then(
      () => undefined,
      () => undefined,
    );
    queueMap.set(storageId, tail);
    try {
      return await run;
    } finally {
      if (queueMap.get(storageId) === tail) {
        queueMap.delete(storageId);
      }
    }
  };

  /** Round-27/30 Critical: 按字典序同时获取多个槽锁（如现代 storageId、历史 legacyStorageId 与 fileId），
   *  彻底杜绝跨槽回滚/回收与清单重投并发读写同一父行/槽位，同时保证全序加锁零死锁 */
  const withFileSlotLocks = async <T,>(storageIds: string[], fn: () => Promise<T>): Promise<T> => {
    const uniqueSorted = [...new Set(storageIds.filter(Boolean))].sort();
    const acquire = (idx: number): Promise<T> => {
      if (idx >= uniqueSorted.length) return fn();
      return withFileSlotLock(uniqueSorted[idx], () => acquire(idx + 1));
    };
    return acquire(0);
  };

  return {
    withDeletingSlotInFlight,
    withFileSlotLock,
    withFileSlotLocks,
    hasQueuedSlot: (storageId) => fileSlotQueue.has(storageId),
    isDeletingInFlight: (sid) => deletingSlotsInFlight.has(sid),
    getPhysicalDeleteGen: (sid) => slotPhysicalDeleteGen.get(sid) ?? 0,
    bumpPhysicalDeleteGen: (sid) => {
      const next = (slotPhysicalDeleteGen.get(sid) ?? 0) + 1;
      slotPhysicalDeleteGen.set(sid, next);
      return next;
    },
    reset: () => {
      fileSlotQueue = new Map();
      deletingSlotsInFlight = new Map();
      slotPhysicalDeleteGen = new Map();
    },
  };
}

// ---------- 待删附件队列与 WAL 预提交控制器 ----------

export interface PendingAttachmentDeletionsDeps {
  isPersistSessionValid: (opts: AttachmentSessionGuard) => boolean;
  isSessionAlive: (opts: AttachmentSessionGuard) => boolean;
  isLocalCryptoReady: () => boolean;
  resolveSameSessionWsEpoch: (startEpoch: number, writeToken: number | null, fallbackWsEpoch: string) => string;
  withSameSessionEpochRetry: <T>(
    startEpoch: number,
    writeToken: number | null,
    fallbackWsEpoch: string,
    fn: (wsEpoch?: string) => Promise<T>,
    beforeAttempt?: () => boolean | Promise<boolean>,
  ) => Promise<T>;
  settingsGet: (key: string) => Promise<string | null>;
  settingsSet: (key: string, value: string, wsEpoch?: string, writeToken?: number) => Promise<unknown>;
  fileTransferList: () => Promise<PersistedFileTransfer[]>;
  attachmentDelete: (sid: string, wsEpoch?: string, writeToken?: number) => Promise<unknown>;
  fileTransferDelete: (id: string, wsEpoch?: string, writeToken?: number) => Promise<unknown>;
  encrypt: (plain: string, aadScope: string) => Promise<string>;
  decrypt: (cipher: string, aadScope: string, opts: { allowLegacyPlaintext: boolean }) => Promise<string>;
  getContacts: () => Contact[];
  getGroups: () => Group[];
  getMessages: () => Record<string, Message[]>;
  getUndecryptedMessageIds: () => Set<number>;
  getPendingDeliveryEntries: () => Iterable<[string, { targetKey: string }]>;
  getIncomingFiles: () => Iterable<[string, { contactId: number | null; groupId: string | null; manifest: { fileId: string } }]>;
  getIncomingSyncImages: () => Iterable<{
    contactId: number | null;
    groupId: string | null;
    peerFpr: string | null;
    localStorageId: string;
    fileId: string;
  }>;
  getIncomingOutOfOrder: () => Iterable<
    [
      string,
      {
        contactId: number | null;
        groupId: string | null;
        senderFpr: string;
        chunks: Map<string, { storageId: string }>;
      },
    ]
  >;
  withFileSlotLock: <T>(storageId: string, fn: () => Promise<T>) => Promise<T>;
  withDeletingSlotInFlight: <T>(sid: string, fn: () => Promise<T>) => Promise<T>;
  recordConversationDeletedEvent: (convScope?: {
    contactId?: number | null;
    contactFpr?: string | null;
    groupId?: string | null;
  }) => void;
  bumpRefreshStateVersion: () => void;
  getCommitted?: () => Set<string>;
  setCommitted?: (next: Set<string>) => void;
  getPreCommitted?: () => Map<string, number>;
  getDeletingOwners?: () => Map<string, number>;
}

export interface PendingAttachmentDeletionsController {
  getCommitted: () => Set<string>;
  getPreCommitted: () => Map<string, number>;
  getDeletingOwners: () => Map<string, number>;
  isIncomplete: () => boolean;
  isLoadIncomplete: () => boolean;
  isEntryPreCommitted: (entryId: string) => boolean;
  isConversationPreCommitted: (scope: ConversationScope) => boolean;
  deleteSlotAndTransferBoth: (sid: string, wsEpoch?: string, writeToken?: number) => Promise<void>;
  deletePendingDeletionEntry: (entry: string, wsEpoch?: string, writeToken?: number) => Promise<void>;
  persist: (opts: AttachmentSessionGuard) => Promise<boolean>;
  preCommitForConversation: (
    snapMsgs: Message[],
    targetKey: string,
    guard: AttachmentSessionGuard,
    convScope?: { contactId?: number; groupId?: string; contactFpr?: string; extraCandidateIds?: Iterable<string> },
  ) => Promise<{ commit: () => Promise<void>; rollback: () => Promise<void>; ensureConverged: () => Promise<void> }>;
  scheduleRetry: (opts: AttachmentSessionGuard) => void;
  resetRetryCount: () => void;
  applyLoadedState: (loaded: {
    gen: number;
    chunkCount: number;
    unloadedChunkKeys: Iterable<string>;
    incomplete: boolean;
    nextCommitted: Iterable<string>;
  }) => void;
  reset: () => void;
}

export function createPendingAttachmentDeletionsController(
  deps: PendingAttachmentDeletionsDeps,
): PendingAttachmentDeletionsController {
  let ownedCommitted = new Set<string>();
  const ownedPreCommitted = new Map<string, number>();
  const ownedDeletingOwners = new Map<string, number>();

  const getCommitted = () => (deps.getCommitted ? deps.getCommitted() : ownedCommitted);
  const setCommitted = (next: Set<string>) => {
    if (deps.setCommitted) deps.setCommitted(next);
    else ownedCommitted = next;
  };
  const getPreCommitted = () => (deps.getPreCommitted ? deps.getPreCommitted() : ownedPreCommitted);
  const getDeletingOwners = () => (deps.getDeletingOwners ? deps.getDeletingOwners() : ownedDeletingOwners);

  let gen = 0;
  let chunkCount = 0;
  let unloadedChunkKeys = new Set<string>();
  let incomplete = false;
  let chain: Promise<void> = Promise.resolve();
  let retryTimer: ReturnType<typeof setTimeout> | null = null;
  let retryCount = 0;

  const hasUndecryptedMessagesOutside = (excludeTargetKey?: string) =>
    hasUndecryptedMessagesInMap(deps.getMessages(), deps.getUndecryptedMessageIds(), excludeTargetKey);

  const collectLiveReferencedStorageIds = (excludeTargetKey?: string) =>
    collectLiveReferencedStorageIdsFromMap(deps.getMessages(), excludeTargetKey);

  const isEntryPreCommitted = (entryId: string) => isWalEntryPreCommitted(getPreCommitted(), entryId);

  const isConversationPreCommitted = (scope: ConversationScope) =>
    isOwnerScopePreCommitted(getDeletingOwners(), scope);

  /** Round-13/14/31/32 Important 3 & 4 & Critical: 严格要求 attachmentDelete 与 fileTransferDelete 两类清理均成功；
   *  严禁吞掉含 unknown/未知 等任意真实删除异常，并在按会话隔离的 deletingSlotsInFlight 与 slotPhysicalDeleteGen 保护下执行 */
  const deleteSlotAndTransferBoth = async (sid: string, wsEpoch?: string, writeToken?: number): Promise<void> => {
    await deps.withDeletingSlotInFlight(sid, async () => {
      await deps.attachmentDelete(sid, wsEpoch, writeToken);
      await deps.fileTransferDelete(sid, wsEpoch, writeToken);
    });
  };

  /** Round-15 Important 4: 统一执行待删条目清理——ooo_ 仅删 file_transfers 检查点，普通槽位要求删盘与删检查点均成功 */
  const deletePendingDeletionEntry = async (entry: string, wsEpoch?: string, writeToken?: number): Promise<void> => {
    if (entry.startsWith("ooo_")) {
      await deps.fileTransferDelete(entry, wsEpoch, writeToken);
    } else {
      await deleteSlotAndTransferBoth(entry, wsEpoch, writeToken);
    }
  };

  const persist = (opts: AttachmentSessionGuard): Promise<boolean> => {
    const isValid = () => deps.isPersistSessionValid(opts);
    if (!isValid()) return Promise.resolve(false);
    let ok = false;
    const next = chain
      .catch(() => {})
      .then(async () => {
        if (!isValid()) return;
        // Round-14/15 Important 3: 索引或任一分片此前未完整读出（I/O 错误、分片缺失或解密失败）时，
        // 必须先从磁盘完整重读并成功解密全部索引与全部分片后方可覆写；重读返回空索引或任一步骤仍不完整一律 fail-closed 拒写！
        if (incomplete || unloadedChunkKeys.size > 0) {
          const liveRef = collectLiveReferencedStorageIds();
          let rawIndex: string | null;
          try {
            rawIndex = await deps.settingsGet(PENDING_ATTACHMENT_DELETIONS_SETTING);
          } catch {
            ok = false;
            return;
          }
          if (!isValid()) return;
          if (!rawIndex) {
            ok = false;
            return;
          }
          let parsedIndex: ParsedPendingDeletionIndex;
          try {
            const plainIndex = await deps.decrypt(rawIndex, "pending-att-deletions", { allowLegacyPlaintext: false });
            if (!isValid()) return;
            parsedIndex = parsePendingDeletionIndex(JSON.parse(plainIndex) as unknown);
          } catch {
            ok = false;
            return;
          }
          const hydratedItems = new Set<string>();
          const applyHydratedArr = (arr: unknown[]) => {
            const res = collectPendingDeletionItems(arr, {
              contacts: deps.getContacts(),
              groups: deps.getGroups(),
              messagesByConv: deps.getMessages(),
              referencedStorageIds: liveRef,
            });
            for (const sid of res.accepted) hydratedItems.add(sid);
          };
          if (parsedIndex?.kind === "v1") {
            applyHydratedArr(parsedIndex.items);
            chunkCount = 0;
          } else if (parsedIndex?.kind === "v2") {
            const loadedGen = parsedIndex.gen;
            const loadedCount = parsedIndex.chunkCount;
            for (let i = 0; i < loadedCount; i += 1) {
              if (!isValid()) return;
              const chunkKey = pendingDeletionChunkKey(loadedGen, i);
              let rawChunk: string | null;
              try {
                rawChunk = await deps.settingsGet(chunkKey);
              } catch {
                ok = false;
                return;
              }
              if (!isValid()) return;
              if (!rawChunk) {
                ok = false;
                return;
              }
              try {
                const plainChunk = await deps.decrypt(rawChunk, "pending-att-deletions", {
                  allowLegacyPlaintext: false,
                });
                if (!isValid()) return;
                const parsedChunk = JSON.parse(plainChunk) as unknown;
                if (!Array.isArray(parsedChunk)) {
                  ok = false;
                  return;
                }
                applyHydratedArr(parsedChunk);
              } catch {
                ok = false;
                return;
              }
            }
            gen = Math.max(gen, loadedGen);
            chunkCount = loadedCount;
          } else {
            ok = false;
            return;
          }
          const committed = getCommitted();
          for (const sid of hydratedItems) {
            committed.add(sid);
          }
          unloadedChunkKeys.clear();
          incomplete = false;
        }
        if (!isValid()) return;
        // Round-14/15/16 Critical & Important 2/4: 持久区分已提交条目（裸 ID）与未提交 WAL 意图（wal:<kind>:<ownerId>:<id>），
        // 确保删库前中断锁屏时解锁可按所属会话存活性精确撤销未提交 WAL，绝不误删存活会话已 ACK 的 ooo_ 预清单分片！
        const unionSet = new Set<string>();
        for (const sid of getCommitted()) {
          if (isValidPendingDeletionEntry(sid)) unionSet.add(sid);
        }
        for (const walKey of getPreCommitted().keys()) {
          const parsedWal = parseWalPendingDeletionEntry(walKey);
          if (parsedWal && isValidPendingDeletionEntry(parsedWal.entryId)) {
            unionSet.add(walKey);
          }
        }
        const items = [...unionSet];
        const prevGen = gen;
        const prevChunkCount = chunkCount;
        try {
          if (items.length <= PENDING_ATTACHMENT_DELETIONS_CHUNK_SIZE) {
            const enc = await deps.encrypt(JSON.stringify(items), "pending-att-deletions");
            if (!isValid()) return;
            await deps.withSameSessionEpochRetry(opts.startEpoch, opts.writeToken, opts.wsEpoch, (ep) =>
              deps.settingsSet(PENDING_ATTACHMENT_DELETIONS_SETTING, enc, ep, opts.writeToken ?? undefined),
            );
            if (!isValid()) return;
            chunkCount = 0;
            ok = true;
            for (let i = 0; i < prevChunkCount; i += 1) {
              if (!isValid()) return;
              await deps
                .withSameSessionEpochRetry(opts.startEpoch, opts.writeToken, opts.wsEpoch, (ep) =>
                  deps.settingsSet(pendingDeletionChunkKey(prevGen, i), "", ep, opts.writeToken ?? undefined),
                )
                .catch(() => {});
            }
          } else {
            // Round-13 Important 2: 超过 500 项时采用写时复制代次分片（v2 索引 + 新代次分片键），
            // 先完整写入全部新代次分片再原子切换索引，最后回收旧代次分片，严禁原地覆写导致半写损毁或静默截断！
            const nextGen = prevGen + 1;
            const nextChunkCount = Math.ceil(items.length / PENDING_ATTACHMENT_DELETIONS_CHUNK_SIZE);
            for (let i = 0; i < nextChunkCount; i += 1) {
              const slice = items.slice(
                i * PENDING_ATTACHMENT_DELETIONS_CHUNK_SIZE,
                (i + 1) * PENDING_ATTACHMENT_DELETIONS_CHUNK_SIZE,
              );
              const encChunk = await deps.encrypt(JSON.stringify(slice), "pending-att-deletions");
              if (!isValid()) return;
              await deps.withSameSessionEpochRetry(opts.startEpoch, opts.writeToken, opts.wsEpoch, (ep) =>
                deps.settingsSet(pendingDeletionChunkKey(nextGen, i), encChunk, ep, opts.writeToken ?? undefined),
              );
              if (!isValid()) return;
            }
            const encIndex = await deps.encrypt(
              JSON.stringify({ v: 2, gen: nextGen, chunkCount: nextChunkCount }),
              "pending-att-deletions",
            );
            if (!isValid()) return;
            await deps.withSameSessionEpochRetry(opts.startEpoch, opts.writeToken, opts.wsEpoch, (ep) =>
              deps.settingsSet(PENDING_ATTACHMENT_DELETIONS_SETTING, encIndex, ep, opts.writeToken ?? undefined),
            );
            if (!isValid()) return;
            gen = nextGen;
            chunkCount = nextChunkCount;
            ok = true;
            for (let i = 0; i < prevChunkCount; i += 1) {
              if (!isValid()) return;
              await deps
                .withSameSessionEpochRetry(opts.startEpoch, opts.writeToken, opts.wsEpoch, (ep) =>
                  deps.settingsSet(pendingDeletionChunkKey(prevGen, i), "", ep, opts.writeToken ?? undefined),
                )
                .catch(() => {});
            }
          }
        } catch {
          ok = false;
        }
      });
    chain = next;
    return next.then(() => ok);
  };

  /** Round-13/14/15 Important 1, 2 & 4: 在数据库提交联系人/群聊删除之前预写待删意图日志（WAL，含普通槽位及 ooo_ 检查点）；
   *  若删除目标会话自身存在未解密消息，直接 fail-closed 拒绝删除以防空 WAL 删库残留副本；
   *  将未提交意图隔离在 preCommitted（引用计数），暴露 ensureConverged() 供群删在写入墓碑后再次收口，
   *  5 轮后强制校验收敛，失败或未收敛时完整回滚全部轮次并 fail-closed；删库成功后调用 commit() 转入已提交队列 */
  const preCommitForConversation = async (
    snapMsgs: Message[],
    targetKey: string,
    guard: AttachmentSessionGuard,
    convScope?: { contactId?: number; groupId?: string; contactFpr?: string; extraCandidateIds?: Iterable<string> },
  ): Promise<{ commit: () => Promise<void>; rollback: () => Promise<void>; ensureConverged: () => Promise<void> }> => {
    const isGuardAlive = () => deps.isSessionAlive(guard);
    if (!isGuardAlive()) {
      throw new Error("会话已锁定或已切换，已取消删除");
    }
    const persistedInThisCall = new Set<string>();
    const addedByThisCall = new Set<string>();
    const normContactFpr = convScope?.contactFpr ? normalizeFpr(convScope.contactFpr) : "";
    const walOwner: PendingDeletionOwner =
      convScope?.groupId != null
        ? {
            kind: "g",
            id: convScope.groupId,
            createdAt: deps.getGroups().find((g) => g.id === convScope.groupId)?.createdAt ?? 0,
          }
        : {
            kind: "c",
            id: convScope?.contactId != null ? String(convScope.contactId) : targetKey,
            createdAt:
              deps
                .getContacts()
                .find((c) => String(c.id) === (convScope?.contactId != null ? String(convScope.contactId) : targetKey))
                ?.createdAt ?? 0,
          };
    const ownerScopeKeys: string[] = [];
    if (walOwner.kind === "g") {
      ownerScopeKeys.push(`g:${walOwner.id}`);
    } else {
      ownerScopeKeys.push(`c:${walOwner.id}`);
      if (normContactFpr) ownerScopeKeys.push(`fpr:${normContactFpr}`);
    }
    const deletingOwners = getDeletingOwners();
    for (const sk of ownerScopeKeys) {
      adjustRefCountMap(deletingOwners, sk, 1);
    }
    let settled = false;

    const targetHasUndecryptedMsgs = (): boolean => {
      const undecryptedIds = deps.getUndecryptedMessageIds();
      const hasUndecryptedInList = (list: Message[]) =>
        list.some((m) => undecryptedIds.has(m.id) || isLocalEncryptedString(m.body));
      return hasUndecryptedInList(snapMsgs) || hasUndecryptedInList(deps.getMessages()[targetKey] ?? []);
    };

    const releasePreCommitted = async (promoteToCommitted: boolean) => {
      if (settled) return;
      settled = true;
      // Round-20 Important (I4): 释放计数与推进版本前必须先验原会话，严禁旧会话回调扣减新会话 deletingOwners！
      if (!isGuardAlive()) return;
      try {
        if (promoteToCommitted) {
          // Round-20 Important (I4): 在释放 deletingOwners 之前同步登记删除代次与会话事件，
          // 彻底消除 commit() 等待 WAL 落盘期间至 cleanupAttachmentsFromMessages 之间的首个在途 OOO 漏放窗口！
          deps.recordConversationDeletedEvent({
            contactId: convScope?.contactId ?? null,
            contactFpr: normContactFpr || null,
            groupId: convScope?.groupId ?? null,
          });
        } else {
          deps.bumpRefreshStateVersion();
        }
        if (addedByThisCall.size === 0) return;
        const preCommitted = getPreCommitted();
        const committed = getCommitted();
        let removedAny = false;
        for (const sid of addedByThisCall) {
          const walKey = formatWalPendingDeletionEntry(walOwner, sid);
          if (adjustRefCountMap(preCommitted, walKey, -1)) {
            removedAny = true;
          }
          if (promoteToCommitted) {
            committed.add(sid);
          }
        }
        // Round-16: 无论是回滚撤销还是删库后转正，只要移除了 WAL 键均立即刷盘，确保磁盘从 "wal:..." 切换为已提交裸 ID 或彻底清除
        if (removedAny || promoteToCommitted) {
          await persist(guard).catch(() => {});
        }
      } finally {
        if (isGuardAlive()) {
          const curOwners = getDeletingOwners();
          for (const sk of ownerScopeKeys) {
            adjustRefCountMap(curOwners, sk, -1);
          }
        }
      }
    };

    const collectCandidatesNow = (): Set<string> => {
      const referencedElsewhere = collectLiveReferencedStorageIds(targetKey);
      const candidates = new Set<string>();
      const tryAdd = (sid: string | undefined | null) => {
        if (!sid || !isValidPendingDeletionEntry(sid)) return;
        if (!sid.startsWith("ooo_") && referencedElsewhere.has(sid)) return;
        candidates.add(sid);
      };
      const collectFromList = (list: Message[]) => {
        for (const m of list) {
          const att = parseAttachmentMessage(m.body);
          if (!att) continue;
          tryAdd(att.storageId ?? att.fileId);
          if (att.storageId) tryAdd(att.fileId);
        }
      };
      collectFromList(snapMsgs);
      collectFromList(deps.getMessages()[targetKey] ?? []);
      for (const [pendSid, pendRec] of deps.getPendingDeliveryEntries()) {
        if (pendRec.targetKey === targetKey) tryAdd(pendSid);
      }
      for (const [sid, st] of deps.getIncomingFiles()) {
        const matchContact = convScope?.contactId != null && st.contactId === convScope.contactId;
        const matchGroup = convScope?.groupId != null && st.groupId === convScope.groupId;
        if (matchContact || matchGroup) {
          tryAdd(sid);
          tryAdd(st.manifest.fileId);
        }
      }
      for (const st of deps.getIncomingSyncImages()) {
        const matchContact =
          convScope?.contactId != null &&
          (st.contactId === convScope.contactId ||
            (normContactFpr !== "" &&
              st.peerFpr !== null &&
              normalizeFpr(st.peerFpr) === normContactFpr &&
              st.groupId === null));
        const matchGroup = convScope?.groupId != null && st.groupId === convScope.groupId;
        if (matchContact || matchGroup) {
          tryAdd(st.localStorageId);
          tryAdd(st.fileId);
        }
      }
      for (const [oooKey, entry] of deps.getIncomingOutOfOrder()) {
        const matchContact =
          convScope?.contactId != null &&
          (entry.contactId === convScope.contactId ||
            (normContactFpr !== "" && entry.senderFpr === normContactFpr && entry.groupId === null));
        const matchGroup = convScope?.groupId != null && entry.groupId === convScope.groupId;
        if (matchContact || matchGroup) {
          tryAdd(`ooo_${oooKey}`);
          for (const item of entry.chunks.values()) {
            tryAdd(item.storageId);
          }
        }
      }
      if (convScope?.extraCandidateIds) {
        for (const sid of convScope.extraCandidateIds) {
          // Round-17 Critical B: ooo_ 仅按真实会话归属收集，绝不接受按裸 fileId 汇总的跨会话候选
          if (!sid.startsWith("ooo_")) tryAdd(sid);
        }
      }
      return candidates;
    };

    const collectCandidatesAsync = async (): Promise<Set<string>> => {
      const persistedRaw: Array<{ sid: string; isOoo: boolean }> = [];
      if (convScope && (convScope.contactId != null || normContactFpr !== "" || convScope.groupId != null)) {
        const persisted = await deps.fileTransferList();
        for (const rec of persisted) {
          let syncPeerFpr = "";
          if (rec.status === "sync-receiving" && rec.payload && deps.isLocalCryptoReady()) {
            try {
              const plain = await deps.decrypt(rec.payload, "file-transfer", { allowLegacyPlaintext: false });
              const parsed = JSON.parse(plain) as { peerFpr?: string | null };
              if (typeof parsed.peerFpr === "string") syncPeerFpr = normalizeFpr(parsed.peerFpr);
            } catch {
              // 无法解密扩展元数据时仍按表字段匹配
            }
          }
          const matchContact =
            (convScope.contactId != null && rec.contactId === convScope.contactId) ||
            (normContactFpr !== "" &&
              rec.groupId === null &&
              (normalizeFpr(rec.senderFpr) === normContactFpr || syncPeerFpr === normContactFpr));
          const matchGroup = convScope.groupId != null && rec.groupId === convScope.groupId;
          if (matchContact || matchGroup) {
            const isOoo = rec.storageId.startsWith("ooo_") || rec.status === "pending-ooo";
            persistedRaw.push({ sid: rec.storageId, isOoo });
            if (!isOoo && rec.fileId) {
              persistedRaw.push({ sid: rec.fileId, isOoo: false });
            }
          }
        }
      }
      // Round-17 Critical B: 全部异步磁盘扫描完成后再同步采样最新内存状态，消除最后一次扫描期间并发新发附件漏记窗口！
      const candidates = collectCandidatesNow();
      const referencedElsewhere = collectLiveReferencedStorageIds(targetKey);
      for (const item of persistedRaw) {
        if (!item.sid || !isValidPendingDeletionEntry(item.sid)) continue;
        if (!item.isOoo && referencedElsewhere.has(item.sid)) continue;
        candidates.add(item.sid);
      }
      return candidates;
    };

    const ensureConverged = async () => {
      let converged = false;
      for (let pass = 0; pass < MAX_PRECOMMIT_CONVERGENCE_PASSES; pass += 1) {
        if (!isGuardAlive()) {
          await releasePreCommitted(false);
          throw new Error("会话已锁定或已切换，已取消删除");
        }
        if (targetHasUndecryptedMsgs()) {
          await releasePreCommitted(false);
          throw new Error("该会话存在未解密消息，无法安全收集待删附件，已中止删除以防副本残留");
        }
        let candidates: Set<string>;
        try {
          candidates = await collectCandidatesAsync();
        } catch (err) {
          await releasePreCommitted(false);
          throw err;
        }
        if (!isGuardAlive()) {
          await releasePreCommitted(false);
          throw new Error("会话已锁定或已切换，已取消删除");
        }
        if (targetHasUndecryptedMsgs()) {
          await releasePreCommitted(false);
          throw new Error("该会话存在未解密消息，无法安全收集待删附件，已中止删除以防副本残留");
        }
        const toPersist = [...candidates].filter((sid) => !persistedInThisCall.has(sid));
        if (toPersist.length === 0) {
          converged = true;
          break;
        }
        const preCommitted = getPreCommitted();
        for (const sid of toPersist) {
          if (!addedByThisCall.has(sid)) {
            const walKey = formatWalPendingDeletionEntry(walOwner, sid);
            adjustRefCountMap(preCommitted, walKey, 1);
            addedByThisCall.add(sid);
            deps.bumpRefreshStateVersion();
          }
        }
        const ok = await persist(guard);
        if (!ok || !isGuardAlive()) {
          await releasePreCommitted(false);
          throw new Error("无法持久化待删附件队列，已中止删除以避免副本残留");
        }
        for (const sid of toPersist) persistedInThisCall.add(sid);
      }

      if (!converged) {
        if (!isGuardAlive()) {
          await releasePreCommitted(false);
          throw new Error("会话已锁定或已切换，已取消删除");
        }
        if (targetHasUndecryptedMsgs()) {
          await releasePreCommitted(false);
          throw new Error("该会话存在未解密消息，无法安全收集待删附件，已中止删除以防副本残留");
        }
        let finalCandidates: Set<string>;
        try {
          finalCandidates = await collectCandidatesAsync();
        } catch (err) {
          await releasePreCommitted(false);
          throw err;
        }
        if (!isGuardAlive()) {
          await releasePreCommitted(false);
          throw new Error("会话已锁定或已切换，已取消删除");
        }
        if (targetHasUndecryptedMsgs()) {
          await releasePreCommitted(false);
          throw new Error("该会话存在未解密消息，无法安全收集待删附件，已中止删除以防副本残留");
        }
        const remaining = [...finalCandidates].filter((sid) => !persistedInThisCall.has(sid));
        if (remaining.length > 0) {
          await releasePreCommitted(false);
          throw new Error("并发新增附件过多，待删意图队列未收敛，已中止删除以便重试");
        }
      }
    };

    await ensureConverged();

    return {
      commit: () => releasePreCommitted(true),
      rollback: () => releasePreCommitted(false),
      ensureConverged,
    };
  };

  const scheduleRetry = (opts: AttachmentSessionGuard) => {
    if (getCommitted().size === 0 && unloadedChunkKeys.size === 0 && !incomplete) {
      return;
    }
    if (retryTimer) return;
    const isValid = () => deps.isSessionAlive(opts);
    if (!isValid()) return;
    if (retryCount >= MAX_PENDING_ATTACHMENT_DELETION_RETRIES) return;
    const delay =
      PENDING_ATTACHMENT_DELETION_RETRY_BACKOFFS_MS[
        Math.min(retryCount, PENDING_ATTACHMENT_DELETION_RETRY_BACKOFFS_MS.length - 1)
      ];
    retryCount += 1;
    retryTimer = setTimeout(() => {
      retryTimer = null;
      if (!isValid() || (getCommitted().size === 0 && unloadedChunkKeys.size === 0 && !incomplete)) {
        return;
      }
      void (async () => {
        let changed = false;
        let hadErr = false;
        if (incomplete || unloadedChunkKeys.size > 0) {
          const hydratedOk = await persist(opts);
          if (!isValid()) return;
          if (!hydratedOk) hadErr = true;
        }
        // Round-14/17/31 Critical: 逐项在 withFileSlotLock(sid) 内串行执行并实时复核解密完整性、预写保护与活引用，
        // 杜绝跨槽改绑或并发清单与后台待删回收竞态删盘！
        let stopDueToUndecrypted = false;
        for (const sid of [...getCommitted()]) {
          if (!isValid() || stopDueToUndecrypted) break;
          await deps.withFileSlotLock(sid, async () => {
            if (!isValid()) return;
            const committed = getCommitted();
            if (!committed.has(sid)) return;
            if (hasUndecryptedMessagesOutside()) {
              stopDueToUndecrypted = true;
              return;
            }
            // Round-14/16 Important 2: 正处于删库前 WAL 保护期的槽位严禁被旧后台重试误删或误清！
            if (isEntryPreCommitted(sid)) return;
            if (!sid.startsWith("ooo_") && collectLiveReferencedStorageIds().has(sid)) {
              committed.delete(sid);
              changed = true;
              return;
            }
            const curEp = deps.resolveSameSessionWsEpoch(opts.startEpoch, opts.writeToken, opts.wsEpoch) || undefined;
            try {
              await deletePendingDeletionEntry(sid, curEp, opts.writeToken ?? undefined);
              if (!isValid()) return;
              getCommitted().delete(sid);
              changed = true;
            } catch {
              hadErr = true;
            }
          });
        }
        if (!isValid()) return;
        if (changed) {
          retryCount = 0;
          const persisted = await persist(opts);
          if (!persisted && (getCommitted().size > 0 || unloadedChunkKeys.size > 0 || incomplete)) {
            hadErr = true;
          }
        }
        if (hadErr && (getCommitted().size > 0 || unloadedChunkKeys.size > 0 || incomplete)) {
          scheduleRetry(opts);
        }
      })();
    }, delay);
  };

  return {
    getCommitted,
    getPreCommitted,
    getDeletingOwners,
    isIncomplete: () => incomplete || unloadedChunkKeys.size > 0,
    isLoadIncomplete: () => incomplete,
    isEntryPreCommitted,
    isConversationPreCommitted,
    deleteSlotAndTransferBoth,
    deletePendingDeletionEntry,
    persist,
    preCommitForConversation,
    scheduleRetry,
    resetRetryCount: () => {
      retryCount = 0;
    },
    applyLoadedState: (loaded) => {
      gen = loaded.gen;
      chunkCount = loaded.chunkCount;
      unloadedChunkKeys = new Set(loaded.unloadedChunkKeys);
      incomplete = loaded.incomplete;
      getDeletingOwners().clear();
      getPreCommitted().clear();
      setCommitted(new Set(loaded.nextCommitted));
    },
    reset: () => {
      if (retryTimer) {
        clearTimeout(retryTimer);
        retryTimer = null;
      }
      retryCount = 0;
      gen = 0;
      chunkCount = 0;
      unloadedChunkKeys.clear();
      incomplete = false;
      getDeletingOwners().clear();
      getPreCommitted().clear();
      getCommitted().clear();
      // Round-13 Minor: 锁屏时断开按会话串行链（旧会话已被 sessionEpoch/writeToken 栅栏阻断），避免新会话阻塞在旧会话挂起的 I/O Promise 后方
      chain = Promise.resolve();
    },
  };
}

// ---------- 待送达附件追踪、持久化、状态落盘与延迟冲刷控制器 ----------

export interface PendingAttachmentDeliveriesDeps {
  getCurrentGuard: () => AttachmentSessionGuard;
  isPersistSessionValid: (opts: AttachmentSessionGuard) => boolean;
  isSessionAliveWithToken: (opts: AttachmentSessionGuard) => boolean;
  withSameSessionEpochRetry: <T>(
    startEpoch: number,
    writeToken: number | null,
    fallbackWsEpoch: string,
    fn: (wsEpoch?: string) => Promise<T>,
    beforeAttempt?: () => boolean | Promise<boolean>,
  ) => Promise<T>;
  settingsSet: (key: string, value: string, wsEpoch?: string, writeToken?: number) => Promise<unknown>;
  messageSetStatus: (
    msgRecordId: number,
    status: Message["status"],
    wsEpoch?: string,
    writeToken?: number,
  ) => Promise<unknown>;
  encrypt: (plain: string, aadScope: string) => Promise<string>;
  getMessages: () => Record<string, Message[]>;
  applyMessageStatusInMemory: (targetKey: string, msgRecordId: number, status: Message["status"]) => void;
  setMessageStatusLocal: (
    targetKey: string,
    msgRecordId: number,
    status: Message["status"],
    guard: AttachmentSessionGuard,
  ) => Promise<boolean>;
  getRecords?: () => Map<string, PendingAttachmentDeliveryRecord>;
  getPacketToParent?: () => Map<string, string>;
  getDeferredQueued?: () => Map<string, DeferredAttachmentStatusEntry>;
}

export interface PendingAttachmentDeliveriesController {
  getRecords: () => Map<string, PendingAttachmentDeliveryRecord>;
  getPacketToParent: () => Map<string, string>;
  getDeferredQueued: () => Map<string, DeferredAttachmentStatusEntry>;
  hasPersistRunning: () => boolean;
  persist: (opts?: Partial<AttachmentSessionGuard>) => Promise<boolean>;
  clear: (
    storageId?: string,
    opts?: {
      persist?: boolean;
      onlyOtherRelayUrl?: string | null;
      onlySending?: boolean;
      startEpoch?: number;
      wsEpoch?: string;
      writeToken?: number | null;
    },
  ) => Promise<boolean>;
  evictOldestIfAtCapacity: () => string | undefined;
  scheduleDeferredStatusRetry: () => void;
  commitStatusDurable: (
    storageId: string,
    targetKey: string,
    msgRecordId: number,
    desiredStatus: Message["status"],
    guard: AttachmentSessionGuard,
  ) => Promise<boolean>;
  flushDeferredQueuedStatuses: () => void;
  applyLoadedDeliveries: (nextMap: Map<string, PendingAttachmentDeliveryRecord>) => void;
  enqueueFallbackWrite: (sid: string, task: () => Promise<void>) => void;
  reset: () => void;
}

export function createPendingAttachmentDeliveriesController(
  deps: PendingAttachmentDeliveriesDeps,
): PendingAttachmentDeliveriesController {
  const ownedRecords = new Map<string, PendingAttachmentDeliveryRecord>();
  const ownedPacketToParent = new Map<string, string>();
  const ownedDeferredQueued = new Map<string, DeferredAttachmentStatusEntry>();

  const getRecords = () => (deps.getRecords ? deps.getRecords() : ownedRecords);
  const getPacketToParent = () => (deps.getPacketToParent ? deps.getPacketToParent() : ownedPacketToParent);
  const getDeferredQueued = () => (deps.getDeferredQueued ? deps.getDeferredQueued() : ownedDeferredQueued);

  let persistSeq = 0;
  let persistCommittedSeq = 0;
  let persistRunning: Promise<void> | null = null;
  let persistRetryTimer: ReturnType<typeof setTimeout> | null = null;
  let persistRetryCount = 0;
  let deferredFlushing = new Set<string>();
  let deferredRetryTimer: ReturnType<typeof setTimeout> | null = null;
  let deferredRetryCount = 0;
  const fallbackWriteChain = new Map<string, Promise<void>>();

  let flushDeferredQueuedStatusesRef: (() => void) | null = null;

  const persist = (opts?: Partial<AttachmentSessionGuard>): Promise<boolean> => {
    const curGuard = deps.getCurrentGuard();
    const startEpoch = opts?.startEpoch ?? curGuard.startEpoch;
    const writeToken = opts?.writeToken !== undefined ? opts.writeToken : curGuard.writeToken;
    const fallbackWsEpoch = opts?.wsEpoch ?? curGuard.wsEpoch;
    const guard: AttachmentSessionGuard = { startEpoch, wsEpoch: fallbackWsEpoch, writeToken };
    const isPersistSessionValid = () => deps.isPersistSessionValid(guard);
    if (!isPersistSessionValid()) {
      return Promise.resolve(false);
    }
    const targetSeq = ++persistSeq;
    const scheduleRetry = () => {
      if (!isPersistSessionValid()) return;
      if (persistCommittedSeq >= persistSeq) return;
      if (persistRetryTimer) return;
      const delay =
        PENDING_ATTACHMENT_PERSIST_RETRY_BACKOFFS_MS[
          Math.min(persistRetryCount, PENDING_ATTACHMENT_PERSIST_RETRY_BACKOFFS_MS.length - 1)
        ];
      persistRetryCount += 1;
      persistRetryTimer = setTimeout(() => {
        persistRetryTimer = null;
        if (!isPersistSessionValid()) return;
        if (persistCommittedSeq < persistSeq) {
          void persist(guard);
        }
      }, delay);
    };
    // I-6: 串行冲刷循环保证任意调用方（如快照 A）在被更新快照 B 覆盖时，必须等待包含 A+B 全部变更的最新快照确实提交至 SQLite 后才返回 true；
    // 若落盘失败则不推进 committedSeq，并自动挂载后台指数退避重试直至提交成功
    const runFlushLoop = async (): Promise<void> => {
      while (persistCommittedSeq < persistSeq) {
        if (!isPersistSessionValid()) return;
        const snapshotSeq = persistSeq;
        const records = getRecords();
        const protectedDeferredSids = new Set<string>(getDeferredQueued().keys());
        const { json: serialized, includedSids } = serializePendingAttachmentDeliveries(records, protectedDeferredSids);
        // Round-7 Important B: 仅记录实际入选 serialized 的记录版本，避免被容量截断或 TTL 过滤的项被误记为已落盘
        const snapshotVersions = new Map<string, number>();
        for (const sidKey of includedSids) {
          const recItem = records.get(sidKey);
          if (recItem) {
            snapshotVersions.set(sidKey, recItem.receiptVersion);
          }
        }
        let wrote = false;
        for (let attempt = 0; attempt < 2 && !wrote; attempt += 1) {
          try {
            const enc = await deps.encrypt(serialized, "pending-att-delivery");
            if (!isPersistSessionValid()) return;
            // 若加密期间已有更新快照进入，跳过本次旧快照写入并立刻进入下一轮加密写入最新快照（调用方仍持续等待直至新快照真正落盘）
            if (persistSeq !== snapshotSeq) {
              wrote = true;
              break;
            }
            await deps.withSameSessionEpochRetry(startEpoch, writeToken, fallbackWsEpoch, (ep) =>
              deps.settingsSet(PENDING_ATTACHMENT_DELIVERIES_SETTING, enc, ep, writeToken ?? undefined),
            );
            if (!isPersistSessionValid()) return;
            const liveRecords = getRecords();
            for (const [sidKey, snapVer] of snapshotVersions.entries()) {
              const liveItem = liveRecords.get(sidKey);
              if (liveItem) {
                liveItem.baseTrackerPersisted = true;
                liveItem.persistedReceiptVersion = Math.max(liveItem.persistedReceiptVersion, snapVer);
              }
            }
            persistCommittedSeq = Math.max(persistCommittedSeq, snapshotSeq);
            persistRetryCount = 0;
            if (persistRetryTimer) {
              clearTimeout(persistRetryTimer);
              persistRetryTimer = null;
            }
            wrote = true;
            flushDeferredQueuedStatusesRef?.();
          } catch {
            if (!isPersistSessionValid()) return;
            if (attempt === 0) {
              await new Promise((r) => setTimeout(r, 25));
            }
          }
        }
        if (!wrote) {
          scheduleRetry();
          return;
        }
      }
      if (persistCommittedSeq >= persistSeq) {
        flushDeferredQueuedStatusesRef?.();
      }
    };

    const startLoopIfIdle = (): Promise<void> => {
      if (!persistRunning) {
        const p = runFlushLoop().finally(() => {
          if (persistRunning === p) {
            persistRunning = null;
          }
        });
        persistRunning = p;
      }
      return persistRunning;
    };

    return (async (): Promise<boolean> => {
      while (persistCommittedSeq < Math.max(targetSeq, persistSeq)) {
        if (!isPersistSessionValid()) return false;
        const prevCommitted = persistCommittedSeq;
        await startLoopIfIdle();
        // 锁屏重开会重置序号，不能用新会话的提交进度确认旧快照。
        if (!isPersistSessionValid()) return false;
        const requiredSeq = Math.max(targetSeq, persistSeq);
        if (persistCommittedSeq >= requiredSeq) {
          return true;
        }
        if (persistCommittedSeq <= prevCommitted) {
          // 最新快照（含并发到达的快照 B）落盘失败未推进已提交序号：挂好后台重试并返回 false，绝不谎报成功
          scheduleRetry();
          return false;
        }
      }
      return true;
    })();
  };

  const clear = (
    storageId?: string,
    opts?: {
      persist?: boolean;
      onlyOtherRelayUrl?: string | null;
      onlySending?: boolean;
      startEpoch?: number;
      wsEpoch?: string;
      writeToken?: number | null;
    },
  ): Promise<boolean> => {
    const records = getRecords();
    const packetToParent = getPacketToParent();
    const deferredQueued = getDeferredQueued();
    let changed = false;
    if (storageId !== undefined) {
      deferredQueued.delete(storageId);
      const rec = records.get(storageId);
      if (rec) {
        for (const pid of rec.trackedPacketMsgIds) {
          if (packetToParent.get(pid) === storageId) {
            packetToParent.delete(pid);
          }
        }
        records.delete(storageId);
        changed = true;
      }
    } else if (opts?.onlySending) {
      for (const [sid, rec] of [...records.entries()]) {
        if (rec.sending) {
          deferredQueued.delete(sid);
          for (const pid of rec.trackedPacketMsgIds) {
            if (packetToParent.get(pid) === sid) {
              packetToParent.delete(pid);
            }
          }
          records.delete(sid);
          changed = true;
        }
      }
    } else if (opts?.onlyOtherRelayUrl) {
      const keepUrl = opts.onlyOtherRelayUrl;
      for (const [sid, rec] of [...records.entries()]) {
        // 切线清理时绝不删除已完成等待本地提交 sent 或尚在落定父状态的记录
        if (rec.completedAwaitingSentCommit || rec.finalizing) continue;
        if (rec.sending || (rec.relayUrl && rec.relayUrl !== keepUrl)) {
          deferredQueued.delete(sid);
          for (const pid of rec.trackedPacketMsgIds) {
            if (packetToParent.get(pid) === sid) {
              packetToParent.delete(pid);
            }
          }
          records.delete(sid);
          changed = true;
        }
      }
    } else {
      changed = records.size > 0;
      deferredQueued.clear();
      records.clear();
      packetToParent.clear();
    }
    if (changed && opts?.persist) {
      return persist({
        startEpoch: opts.startEpoch,
        wsEpoch: opts.wsEpoch,
        writeToken: opts.writeToken,
      });
    }
    return Promise.resolve(true);
  };

  const evictOldestIfAtCapacity = (): string | undefined => {
    const evictSid = selectEvictablePendingDeliverySid(getRecords(), getDeferredQueued());
    if (evictSid !== undefined) {
      void clear(evictSid);
    }
    return evictSid;
  };

  const scheduleDeferredStatusRetry = () => {
    if (getDeferredQueued().size === 0) return;
    if (deferredRetryTimer) return;
    const delay =
      PENDING_ATTACHMENT_DEFERRED_RETRY_BACKOFFS_MS[
        Math.min(deferredRetryCount, PENDING_ATTACHMENT_DEFERRED_RETRY_BACKOFFS_MS.length - 1)
      ];
    deferredRetryCount += 1;
    deferredRetryTimer = setTimeout(() => {
      deferredRetryTimer = null;
      flushDeferredQueuedStatusesRef?.();
    }, delay);
  };

  /** Minor 1 & I-6: 严格以 SQLite messageSetStatus 落盘成功为准提交附件最终投递状态；
   *  写入失败保留延迟队列并指数退避重试，杜绝界面提前显示 queued/sent 而库内仍停在 sending/queued */
  const commitStatusDurable = async (
    storageId: string,
    targetKey: string,
    msgRecordId: number,
    desiredStatus: Message["status"],
    guard: AttachmentSessionGuard,
  ): Promise<boolean> => {
    const isGuardAlive = () => deps.isSessionAliveWithToken(guard);
    if (!isGuardAlive()) return false;
    const deferredQueued = getDeferredQueued();
    const records = getRecords();
    const curBefore = (deps.getMessages()[targetKey] ?? []).find((x) => x.id === msgRecordId);
    if (!curBefore || curBefore.direction !== "out") {
      deferredQueued.delete(storageId);
      const liveOrphan = records.get(storageId);
      if (liveOrphan && liveOrphan.msgRecordId === msgRecordId) {
        void clear(storageId, {
          persist: true,
          startEpoch: guard.startEpoch,
          wsEpoch: guard.wsEpoch,
          writeToken: guard.writeToken,
        });
      }
      return true;
    }
    if (
      (curBefore.status === "read" && desiredStatus !== "read") ||
      (curBefore.status === "sent" && (desiredStatus === "sending" || desiredStatus === "queued"))
    ) {
      deferredQueued.delete(storageId);
      return true;
    }
    if (curBefore.status === desiredStatus) {
      deferredQueued.delete(storageId);
      return true;
    }
    if (desiredStatus === "failed" || desiredStatus === "partial") {
      if (curBefore.status !== "sending") {
        deferredQueued.delete(storageId);
        return true;
      }
    } else if (desiredStatus !== "queued" && desiredStatus !== "sent") {
      return deps.setMessageStatusLocal(targetKey, msgRecordId, desiredStatus, guard);
    }
    // Round-6/7/8/9 Important B + Important 2:
    // 正向证据门禁——首次尝试及同会话代次刷新后的每一次重试执行 messageSetStatus("queued") 前，
    // 均严格重验同一父消息的活跃追踪器存在、基础路由已落盘（baseTrackerPersisted）且最新回执版本已持久化！
    const checkQueuedTrackerState = (): "ready" | "upgrade_sent" | "missing" | "stale_persist" => {
      const liveRec = getRecords().get(storageId);
      if (liveRec && liveRec.msgRecordId === msgRecordId && liveRec.completedAwaitingSentCommit) {
        return "upgrade_sent";
      }
      if (!liveRec || liveRec.msgRecordId !== msgRecordId || liveRec.targetKey !== targetKey) {
        return "missing";
      }
      if (!liveRec.baseTrackerPersisted || liveRec.persistedReceiptVersion < liveRec.receiptVersion) {
        return "stale_persist";
      }
      return "ready";
    };
    const handleQueuedTrackerNotReady = (state: "upgrade_sent" | "missing" | "stale_persist"): Promise<boolean> => {
      if (state === "upgrade_sent") {
        // Round-10 Minor 1: 递归提交 sent 成功后同步清理待提交追踪器，避免外层仍按 queued 跳过清理
        return commitStatusDurable(storageId, targetKey, msgRecordId, "sent", guard).then((upgraded) => {
          if (!isGuardAlive()) return false;
          if (upgraded) {
            void clear(storageId, {
              persist: true,
              startEpoch: guard.startEpoch,
              wsEpoch: guard.wsEpoch,
              writeToken: guard.writeToken,
            });
          }
          return upgraded;
        });
      }
      if (state === "missing") {
        getDeferredQueued().delete(storageId);
        return Promise.resolve(false);
      }
      const prev = getDeferredQueued().get(storageId);
      getDeferredQueued().set(storageId, {
        targetKey,
        msgRecordId,
        startEpoch: guard.startEpoch,
        wsEpoch: guard.wsEpoch,
        writeToken: guard.writeToken,
        desiredStatus: prev?.desiredStatus === "sent" ? "sent" : "queued",
        requiresTrackerPersisted: true,
      });
      if (!persistRunning) {
        void persist(guard);
      }
      scheduleDeferredStatusRetry();
      return Promise.resolve(false);
    };
    if (desiredStatus === "queued") {
      const stBefore = checkQueuedTrackerState();
      if (stBefore !== "ready") {
        return handleQueuedTrackerNotReady(stBefore);
      }
    }
    let blockedQueuedState: "upgrade_sent" | "missing" | "stale_persist" | null = null;
    try {
      await deps.withSameSessionEpochRetry(guard.startEpoch, guard.writeToken, guard.wsEpoch, (ep) => {
        if (desiredStatus === "queued") {
          const stAttempt = checkQueuedTrackerState();
          if (stAttempt !== "ready") {
            blockedQueuedState = stAttempt;
            throw new Error("queued_tracker_not_ready");
          }
        }
        return deps.messageSetStatus(msgRecordId, desiredStatus, ep || undefined, guard.writeToken ?? undefined);
      });
      if (!isGuardAlive()) return false;
      getDeferredQueued().delete(storageId);
      deferredRetryCount = 0;
      const curAfter = (deps.getMessages()[targetKey] ?? []).find((x) => x.id === msgRecordId);
      if (!curAfter || curAfter.status === "read") return true;
      if (curAfter.status === "sent" && desiredStatus === "queued") return true;
      if (desiredStatus === "failed" && curAfter.status !== "sending") return true;
      const liveRecNow = getRecords().get(storageId);
      if (desiredStatus === "queued" && liveRecNow && liveRecNow.msgRecordId === msgRecordId) {
        liveRecNow.finalizing = false;
      }
      const shouldUpgradeToSent =
        desiredStatus === "queued" &&
        liveRecNow !== undefined &&
        liveRecNow.msgRecordId === msgRecordId &&
        (liveRecNow.completedAwaitingSentCommit === true ||
          (!liveRecNow.sending && liveRecNow.remainingQueuedMsgIds.size === 0));
      deps.applyMessageStatusInMemory(targetKey, msgRecordId, desiredStatus);
      if (shouldUpgradeToSent) {
        const upgraded = await commitStatusDurable(storageId, targetKey, msgRecordId, "sent", guard);
        if (!isGuardAlive()) return false;
        if (upgraded) {
          void clear(storageId, {
            persist: true,
            startEpoch: guard.startEpoch,
            wsEpoch: guard.wsEpoch,
            writeToken: guard.writeToken,
          });
        }
        return upgraded;
      }
      return true;
    } catch {
      if (!isGuardAlive()) return false;
      if (blockedQueuedState !== null) {
        return handleQueuedTrackerNotReady(blockedQueuedState);
      }
      const prev = getDeferredQueued().get(storageId);
      const mergedDesired: "queued" | "sent" | "failed" =
        desiredStatus === "failed"
          ? "failed"
          : prev?.desiredStatus === "sent" || desiredStatus === "sent"
            ? "sent"
            : "queued";
      getDeferredQueued().set(storageId, {
        targetKey,
        msgRecordId,
        startEpoch: guard.startEpoch,
        wsEpoch: guard.wsEpoch,
        writeToken: guard.writeToken,
        desiredStatus: mergedDesired,
        requiresTrackerPersisted: mergedDesired === "queued",
      });
      scheduleDeferredStatusRetry();
      return false;
    }
  };

  const flushDeferredQueuedStatuses = () => {
    const deferredQueued = getDeferredQueued();
    const records = getRecords();
    // finally 只释放发起任务时所属会话的标记。
    const flushing = deferredFlushing;
    for (const [sid, deferred] of [...deferredQueued.entries()]) {
      if (flushing.has(sid)) continue;
      const guard: AttachmentSessionGuard = {
        startEpoch: deferred.startEpoch,
        wsEpoch: deferred.wsEpoch,
        writeToken: deferred.writeToken,
      };
      if (!deps.isSessionAliveWithToken(guard)) {
        deferredQueued.delete(sid);
        continue;
      }
      const liveRec = records.get(sid);
      const curMsg = (deps.getMessages()[deferred.targetKey] ?? []).find((x) => x.id === deferred.msgRecordId);
      if (!curMsg || curMsg.direction !== "out" || curMsg.status === "sent" || curMsg.status === "read") {
        deferredQueued.delete(sid);
        // Round-9 Minor 1: 父消息被删（!curMsg）或已终结时同步清理失去父消息的 finalizing/completed 追踪项
        if (
          liveRec &&
          liveRec.msgRecordId === deferred.msgRecordId &&
          (!curMsg || liveRec.completedAwaitingSentCommit || liveRec.finalizing)
        ) {
          void clear(sid, {
            persist: true,
            startEpoch: deferred.startEpoch,
            wsEpoch: deferred.wsEpoch,
            writeToken: deferred.writeToken,
          });
        }
        continue;
      }
      let targetStatus: "queued" | "sent" | "failed" | null;
      if (deferred.desiredStatus === "failed") {
        if (curMsg.status !== "sending") {
          deferredQueued.delete(sid);
          continue;
        }
        targetStatus = "failed";
      } else {
        const hasSameTracker = liveRec !== undefined && liveRec.msgRecordId === deferred.msgRecordId;
        targetStatus =
          deferred.desiredStatus === "sent" ||
          (hasSameTracker &&
            (liveRec.completedAwaitingSentCommit === true ||
              (!liveRec.sending && liveRec.remainingQueuedMsgIds.size === 0)))
            ? "sent"
            : hasSameTracker && !liveRec.sending
              ? "queued"
              : null;
        if (!targetStatus) {
          if (!hasSameTracker) {
            // 无有效追踪器时不得继续保留无效 queued 延迟项
            deferredQueued.delete(sid);
          }
          continue;
        }
        if (targetStatus === "queued" && curMsg.status !== "sending") {
          deferredQueued.delete(sid);
          continue;
        }
        if (targetStatus === "sent" && curMsg.status !== "sending" && curMsg.status !== "queued") {
          deferredQueued.delete(sid);
          continue;
        }
        // Round-6/7/8 Important B: 任何 queued 重试都必须确认同一父消息的有效追踪器存在、基础路由已落盘且最新回执版本已持久化
        if (
          targetStatus === "queued" &&
          (!hasSameTracker || !liveRec.baseTrackerPersisted || liveRec.persistedReceiptVersion < liveRec.receiptVersion)
        ) {
          if (hasSameTracker && !persistRunning) {
            void persist(guard);
          }
          continue;
        }
      }
      flushing.add(sid);
      void (async () => {
        try {
          const ok = await commitStatusDurable(sid, deferred.targetKey, deferred.msgRecordId, targetStatus, guard);
          if (ok && targetStatus === "sent" && deps.isSessionAliveWithToken(guard)) {
            void clear(sid, {
              persist: true,
              startEpoch: deferred.startEpoch,
              wsEpoch: deferred.wsEpoch,
              writeToken: deferred.writeToken,
            });
          }
        } finally {
          flushing.delete(sid);
        }
      })();
    }
  };

  flushDeferredQueuedStatusesRef = flushDeferredQueuedStatuses;

  const applyLoadedDeliveries = (nextMap: Map<string, PendingAttachmentDeliveryRecord>) => {
    const records = getRecords();
    const packetToParent = getPacketToParent();
    records.clear();
    packetToParent.clear();
    for (const [sid, rec] of nextMap.entries()) {
      records.set(sid, rec);
      if (!rec.completedAwaitingSentCommit) {
        for (const pid of rec.trackedPacketMsgIds) {
          packetToParent.set(pid, sid);
        }
      }
    }
  };

  const enqueueFallbackWrite = (sid: string, task: () => Promise<void>) => {
    const prevChain = fallbackWriteChain.get(sid) ?? Promise.resolve();
    const nextChain = prevChain.catch(() => undefined).then(task);
    fallbackWriteChain.set(sid, nextChain);
    const cleanup = () => {
      if (fallbackWriteChain.get(sid) === nextChain) {
        fallbackWriteChain.delete(sid);
      }
    };
    void nextChain.then(cleanup, cleanup);
  };

  return {
    getRecords,
    getPacketToParent,
    getDeferredQueued,
    hasPersistRunning: () => persistRunning !== null,
    persist,
    clear,
    evictOldestIfAtCapacity,
    scheduleDeferredStatusRetry,
    commitStatusDurable,
    flushDeferredQueuedStatuses,
    applyLoadedDeliveries,
    enqueueFallbackWrite,
    reset: () => {
      persistSeq = 0;
      persistCommittedSeq = 0;
      persistRunning = null;
      persistRetryCount = 0;
      if (persistRetryTimer) {
        clearTimeout(persistRetryTimer);
        persistRetryTimer = null;
      }
      if (deferredRetryTimer) {
        clearTimeout(deferredRetryTimer);
        deferredRetryTimer = null;
      }
      deferredRetryCount = 0;
      deferredFlushing = new Set();
      fallbackWriteChain.clear();
      getDeferredQueued().clear();
      getRecords().clear();
      getPacketToParent().clear();
    },
  };
}
