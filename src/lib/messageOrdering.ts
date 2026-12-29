// 消息时间解析、确定性时间顺序排列与会话已读水位纯函数模块
import type { Message } from "./types";

/** 2000-01-01T00:00:00.000Z — 早于该时刻的时间戳视作无效或未初始化 */
export const MIN_VALID_MSG_TS = 946_684_800_000;
/** 允许的最大未来时钟偏差（60 秒） */
export const MAX_FUTURE_CLOCK_SKEW_MS = 60_000;
/** 网络通道允许的最大历史滞后窗口（30 天，与中继队列最大 TTL 对齐） */
export const MAX_NETWORK_SEND_LAG_MS = 30 * 24 * 3600_000;
/** 单个会话持久化的乱序回填未读 ID 数量上限 */
export const MAX_BACKFILLED_UNREAD_IDS_PER_CONV = 200;

function toValidSafeTimestamp(value: number | null | undefined): number | null {
  if (typeof value !== "number" || !Number.isFinite(value) || !Number.isSafeInteger(value)) {
    return null;
  }
  return value >= MIN_VALID_MSG_TS ? value : null;
}

/** 规范化服务端传来的可选毫秒时间戳（严格要求 >= MIN_VALID_MSG_TS 的安全整数，拒绝秒级猜测） */
export function normalizeServerTimestampMs(raw: unknown): number | undefined {
  if (typeof raw !== "number" || !Number.isFinite(raw) || !Number.isSafeInteger(raw)) {
    return undefined;
  }
  return raw >= MIN_VALID_MSG_TS ? raw : undefined;
}

/**
 * 解析入站消息的真实发送时间戳（防不可信中继倒推 + 防远古/未来时间戳伪造）：
 * - 不可信服务端的 `serverQueuedAt` 严格受限于接收窗口 `[receivedAt - 30d, receivedAt + 60s]`
 *   （过旧直接丢弃为 null，超前则夹紧至 `receivedAt`），且仅用作回退参考，永不倒推已验签的 `signedTs`；
 * - 具备密码学验签的 `signedTs`：
 *   - 网络消息：若 `< receivedAt - 30d` 视作远古伪造并回退至 `validServerQueuedAt ?? receivedAt`；
 *     否则仅相对本机受信时钟夹紧上限 `Math.min(signedTs, receivedAt + 60s)`；
 *   - 离线粘贴/导入：保留更早历史签名时间，仅相对本机时钟夹紧上限 `receivedAt + 60s`；
 * - 缺失或无效 `signedTs` 时依次回退 `validServerQueuedAt` -> `receivedAt`。
 */
export function resolveInboundMessageTimestamp(params: {
  signedTs?: number | null;
  serverQueuedAt?: number | null;
  receivedAt?: number;
  isNetwork: boolean;
}): number {
  const receivedAt = toValidSafeTimestamp(params.receivedAt) ?? Date.now();
  const minNetworkTs = receivedAt - MAX_NETWORK_SEND_LAG_MS;

  const rawServer = toValidSafeTimestamp(params.serverQueuedAt);
  const validServerQueuedAt =
    rawServer !== null && rawServer >= minNetworkTs
      ? rawServer > receivedAt + MAX_FUTURE_CLOCK_SKEW_MS
        ? receivedAt
        : rawServer
      : null;

  const validSignedTs = toValidSafeTimestamp(params.signedTs);

  if (validSignedTs !== null) {
    if (params.isNetwork) {
      if (validSignedTs < minNetworkTs) {
        return validServerQueuedAt ?? receivedAt;
      }
      return Math.min(validSignedTs, receivedAt + MAX_FUTURE_CLOCK_SKEW_MS);
    }
    return Math.min(validSignedTs, receivedAt + MAX_FUTURE_CLOCK_SKEW_MS);
  }

  if (validServerQueuedAt !== null) {
    return validServerQueuedAt;
  }

  return receivedAt;
}

/** 确定性消息时间顺序比较器：(createdAt ASC, id ASC) */
export function compareMessagesChronologically(
  a: Pick<Message, "createdAt" | "id">,
  b: Pick<Message, "createdAt" | "id">,
): number {
  return a.createdAt - b.createdAt || a.id - b.id;
}

/** 返回按 (createdAt ASC, id ASC) 排序的新数组 */
export function sortMessagesChronologically(list: readonly Message[]): Message[] {
  if (list.length <= 1) return [...list];
  return [...list].sort(compareMessagesChronologically);
}

/**
 * 将单条消息按 (createdAt ASC, id ASC) 幂等写入或更新至已排序列表：
 * - 若同 id 已存在则就地更新并维持有序；
 * - 快路径：已大于等于末尾元素时直接 O(1) 追加拷贝；
 * - 否则按二分查找精确插入；若输入本身无序则自动整理有序。
 */
export function upsertSortedMessage(list: readonly Message[], msg: Message): Message[] {
  if (list.length === 0) return [msg];
  let existingIdx = -1;
  let sorted = true;
  for (let i = 0; i < list.length; i++) {
    if (list[i].id === msg.id) existingIdx = i;
    if (i > 0 && compareMessagesChronologically(list[i - 1], list[i]) > 0) {
      sorted = false;
    }
  }
  if (!sorted) {
    const next = existingIdx !== -1 ? list.map((m, i) => (i === existingIdx ? msg : m)) : [...list, msg];
    return next.sort(compareMessagesChronologically);
  }
  if (existingIdx !== -1) {
    const next = list.slice();
    next[existingIdx] = msg;
    const prevOk = existingIdx === 0 || compareMessagesChronologically(next[existingIdx - 1], msg) <= 0;
    const nextOk = existingIdx === next.length - 1 || compareMessagesChronologically(msg, next[existingIdx + 1]) <= 0;
    return prevOk && nextOk ? next : next.sort(compareMessagesChronologically);
  }
  if (compareMessagesChronologically(list[list.length - 1], msg) <= 0) {
    return [...list, msg];
  }
  let lo = 0;
  let hi = list.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (compareMessagesChronologically(list[mid], msg) <= 0) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  const next = list.slice();
  next.splice(lo, 0, msg);
  return next;
}

/** 从消息列表中取按时间顺序最新的消息 */
export function latestChronologicalMessage(list: readonly Message[]): Message | undefined {
  if (list.length === 0) return undefined;
  let latest = list[0];
  for (let i = 1; i < list.length; i++) {
    if (compareMessagesChronologically(list[i], latest) > 0) {
      latest = list[i];
    }
  }
  return latest;
}

// ---------- 会话已读水位与未读锚点 ----------

export interface ReadWatermark {
  lastReadCreatedAt: number;
  lastReadMsgId: number;
  /** 乱序到达且早于既有已读水位的入站未读消息 ID（去重、升序、有界持久化） */
  backfilledUnreadIds?: number[];
}

export type ReadWatermarkMap = Record<string, ReadWatermark>;

export interface UnreadAnchor {
  convKey: string;
  firstUnreadMsgId: number;
  unreadCount: number;
}

export const ZERO_READ_WATERMARK: Readonly<ReadWatermark> = {
  lastReadCreatedAt: 0,
  lastReadMsgId: 0,
};

export function isValidConvKey(key: string): boolean {
  return /^chat:\d+$/.test(key) || (key.startsWith("group:") && key.length > 6);
}

export function normalizeBackfilledUnreadIds(raw: unknown): number[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const set = new Set<number>();
  for (const item of raw) {
    if (typeof item === "number" && Number.isSafeInteger(item) && item > 0) {
      set.add(item);
    }
  }
  if (set.size === 0) return undefined;
  const sorted = [...set].sort((a, b) => a - b);
  return sorted.length > MAX_BACKFILLED_UNREAD_IDS_PER_CONV
    ? sorted.slice(sorted.length - MAX_BACKFILLED_UNREAD_IDS_PER_CONV)
    : sorted;
}

export function isMessageAfterWatermark(
  msg: Pick<Message, "createdAt" | "id">,
  wm: ReadWatermark,
): boolean {
  return (
    msg.createdAt > wm.lastReadCreatedAt ||
    (msg.createdAt === wm.lastReadCreatedAt && msg.id > wm.lastReadMsgId)
  );
}

export function watermarkForMessages(list: readonly Message[]): ReadWatermark {
  const latest = latestChronologicalMessage(list);
  if (!latest) return { lastReadCreatedAt: 0, lastReadMsgId: 0 };
  return { lastReadCreatedAt: latest.createdAt, lastReadMsgId: latest.id };
}

/** 合并水位并默认清除回填未读 ID（用于标为已读）；可通过 preserveBackfilled 保留已有回填未读（用于历史同步基线推进） */
export function maxWatermark(
  a: ReadWatermark | undefined,
  b: ReadWatermark,
  opts?: { preserveBackfilled?: boolean },
): ReadWatermark {
  const preserve = opts?.preserveBackfilled === true;
  const keptBackfilled = preserve ? normalizeBackfilledUnreadIds(a?.backfilledUnreadIds) : undefined;
  if (!a) {
    return {
      lastReadCreatedAt: b.lastReadCreatedAt,
      lastReadMsgId: b.lastReadMsgId,
      ...(keptBackfilled ? { backfilledUnreadIds: keptBackfilled } : {}),
    };
  }
  const bNewer =
    b.lastReadCreatedAt > a.lastReadCreatedAt ||
    (b.lastReadCreatedAt === a.lastReadCreatedAt && b.lastReadMsgId > a.lastReadMsgId);
  return {
    lastReadCreatedAt: bNewer ? b.lastReadCreatedAt : a.lastReadCreatedAt,
    lastReadMsgId: bNewer ? b.lastReadMsgId : a.lastReadMsgId,
    ...(keptBackfilled ? { backfilledUnreadIds: keptBackfilled } : {}),
  };
}

export function mergeBackfilledUnreadWatermark(
  prev: ReadWatermark | undefined,
  addedIds: readonly number[],
): ReadWatermark {
  const baseTs = prev?.lastReadCreatedAt ?? 0;
  const baseId = prev?.lastReadMsgId ?? 0;
  const merged = normalizeBackfilledUnreadIds([...(prev?.backfilledUnreadIds ?? []), ...addedIds]);
  return {
    lastReadCreatedAt: baseTs,
    lastReadMsgId: baseId,
    ...(merged ? { backfilledUnreadIds: merged } : {}),
  };
}

export function watermarksEqual(a: ReadWatermark | undefined, b: ReadWatermark | undefined): boolean {
  if (!a || !b) return a === b;
  if (a.lastReadCreatedAt !== b.lastReadCreatedAt || a.lastReadMsgId !== b.lastReadMsgId) return false;
  const aIds = a.backfilledUnreadIds ?? [];
  const bIds = b.backfilledUnreadIds ?? [];
  if (aIds.length !== bIds.length) return false;
  for (let i = 0; i < aIds.length; i++) {
    if (aIds[i] !== bIds[i]) return false;
  }
  return true;
}

/** Store 以不可变数组更新消息。单条追加或回填只需比较首尾，重排时仅为变动区间建临时集合。 */
export function addedInboundMessages(
  previous: readonly Message[],
  current: readonly Message[],
  isSynced?: (id: number) => boolean,
): Message[] {
  if (previous === current || current.length === 0) return [];
  let start = 0;
  let oldEnd = previous.length;
  let end = current.length;
  while (start < oldEnd && start < end && previous[start].id === current[start].id) start++;
  while (start < oldEnd && start < end && previous[oldEnd - 1].id === current[end - 1].id) {
    oldEnd--;
    end--;
  }
  if (start === end) return [];
  const existing = new Set<number>();
  for (let i = start; i < oldEnd; ++i) existing.add(previous[i].id);
  const added: Message[] = [];
  for (let i = start; i < end; ++i) {
    const m = current[i];
    if (m.direction === "in" && !existing.has(m.id) && !isSynced?.(m.id)) added.push(m);
  }
  return added;
}

/** 侧栏只需要数量，避免为所有非当前会话分配未读 ID 数组。 */
export function countUnreadMessages(
  list: readonly Message[],
  wm: ReadWatermark | undefined,
  extraUnreadIds?: ReadonlySet<number>,
  collectIds?: number[],
): number {
  const baseline = wm ?? ZERO_READ_WATERMARK;
  const persistedBackfilled =
    wm?.backfilledUnreadIds && wm.backfilledUnreadIds.length > 0 ? new Set(wm.backfilledUnreadIds) : null;
  let count = 0;
  for (const m of list) {
    if (m.direction !== "in") continue;
    if (
      isMessageAfterWatermark(m, baseline) ||
      persistedBackfilled?.has(m.id) ||
      extraUnreadIds?.has(m.id)
    ) {
      count++;
      collectIds?.push(m.id);
    }
  }
  return count;
}

export function computeUnreadForConversation(
  list: readonly Message[],
  wm: ReadWatermark | undefined,
  extraUnreadIds?: ReadonlySet<number>,
): { unreadCount: number; firstUnreadMsgId: number | null; unreadIds: number[] } {
  const unreadIds: number[] = [];
  const unreadCount = countUnreadMessages(list, wm, extraUnreadIds, unreadIds);
  return { unreadCount, firstUnreadMsgId: unreadIds[0] ?? null, unreadIds };
}

export function serializeReadWatermarks(map: ReadWatermarkMap): string {
  return JSON.stringify({ v: 1, watermarks: map });
}

export function parseReadWatermarks(raw: string): ReadWatermarkMap {
  const out: ReadWatermarkMap = {};
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return out;
    const obj = parsed as Record<string, unknown>;
    const source =
      obj.v === 1 && obj.watermarks && typeof obj.watermarks === "object" && !Array.isArray(obj.watermarks)
        ? (obj.watermarks as Record<string, unknown>)
        : obj;
    for (const [k, v] of Object.entries(source)) {
      if (!isValidConvKey(k)) continue;
      if (!v || typeof v !== "object" || Array.isArray(v)) continue;
      const entry = v as Record<string, unknown>;
      const ts = entry.lastReadCreatedAt;
      const id = entry.lastReadMsgId;
      if (
        typeof ts === "number" &&
        Number.isSafeInteger(ts) &&
        ts >= 0 &&
        typeof id === "number" &&
        Number.isSafeInteger(id) &&
        id >= 0
      ) {
        const backfilled = normalizeBackfilledUnreadIds(entry.backfilledUnreadIds);
        out[k] = {
          lastReadCreatedAt: ts,
          lastReadMsgId: id,
          ...(backfilled ? { backfilledUnreadIds: backfilled } : {}),
        };
      }
    }
  } catch {
    // 损坏记录安全回退为空表
  }
  return out;
}
