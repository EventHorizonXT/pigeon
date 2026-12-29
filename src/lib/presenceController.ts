// 私人中继在线状态（presence）控制器与纯辅助函数
// - 每个 StoreProvider 独立创建实例，无模块级可变共享状态
// - 严禁修改通信协议：仅复用现有 { type: "presence", fprs } / { type: "presence", online } 语义
// - 严格遵守隐私（仅查询活跃联系人/非归档/非 room 绑定/已验证中继群成员，排除自身与未知发送者）
// - 严格绑定会话代次、写令牌、RelayClient 实例、连接代次与在线状态代次，杜绝旧连接迟到污染
// - 绝不把迟到/排队/重放/缺时间戳消息当作在线证据（既不乐观置在线，也不误触发刷新）
import { normalizeFpr } from "./bundle";
import { MIN_VALID_MSG_TS } from "./messageOrdering";
import type { Contact, Group } from "./types";

export const MAX_PRESENCE_FPRS = 256;
export const PRESENCE_PERIODIC_INTERVAL_MS = 30_000;
export const PRESENCE_RECONNECT_RECHECK_DELAYS_MS = [1_500, 4_500, 10_000] as const;
export const PRESENCE_MIN_INTERVAL_MS = 1_500;
export const PRESENCE_RATE_WINDOW_MS = 30_000;
export const PRESENCE_MAX_REQUESTS_PER_WINDOW = 8;
export const PRESENCE_RECONNECT_BURST_LIMIT = 4;
export const PRESENCE_IN_FLIGHT_TIMEOUT_MS = 30_000;

export const LIVE_MESSAGE_MAX_AGE_MS = 15_000;
export const LIVE_MESSAGE_CLOCK_SKEW_MS = 2_000;
export const LIVE_MESSAGE_MAX_FUTURE_SKEW_MS = 5_000;

const VALID_PRESENCE_FPR_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

export type PresenceRefreshReason = "online" | "reconnect-recheck" | "periodic" | "message" | "membership" | "manual";

export interface PresenceBinding<TClient> {
  client: TClient;
  connGen: number;
  sessionEpoch: number;
  writeToken: number | null;
}

interface ActivePresenceSession<TClient> extends PresenceBinding<TClient> {
  presenceGen: number;
  connectedAt: number;
  initialQuerySent: boolean;
}

export interface PresenceVerifiedMessageEvent<TClient> extends PresenceBinding<TClient> {
  senderFpr: string;
  groupId: string | null;
  queuedAt?: number | null;
  signedAt?: number | null;
  receivedAt: number;
  attempt?: number;
}

export interface PresenceControllerOptions {
  periodicIntervalMs?: number;
  reconnectRecheckDelaysMs?: readonly number[];
  minIntervalMs?: number;
  rateWindowMs?: number;
  maxRequestsPerWindow?: number;
  reconnectBurstLimit?: number;
  liveMessageMaxAgeMs?: number;
  liveMessagePastSkewMs?: number;
  liveMessageFutureSkewMs?: number;
}

export interface PresenceControllerDeps<TClient> {
  now?: () => number;
  isBindingCurrent: (binding: PresenceBinding<TClient>) => boolean;
  getAllowedFprs: () => string[];
  isSenderAllowedForMessage?: (senderFpr: string, groupId: string | null) => boolean;
  sendPresence: (client: TClient, fprs: string[]) => boolean | void;
  setOnlineFprs: (online: string[]) => void;
  options?: PresenceControllerOptions;
}

export interface PresenceController<TClient> {
  startOnline: (binding: PresenceBinding<TClient>) => void;
  stop: () => void;
  reset: () => void;
  requestRefresh: (reason?: PresenceRefreshReason) => boolean;
  notifyVerifiedMessage: (event: PresenceVerifiedMessageEvent<TClient>) => boolean;
  handlePresenceResponse: (client: TClient, connGen: number, online: readonly string[]) => boolean;
  syncAllowedFprs: () => void;
}

function isValidSafeTimestamp(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isFinite(value) &&
    Number.isSafeInteger(value) &&
    value >= MIN_VALID_MSG_TS
  );
}

export function isValidPresenceFpr(fpr: string): boolean {
  return VALID_PRESENCE_FPR_RE.test(fpr);
}

export function isRelayGroupEligibleForPresence(
  group: Pick<Group, "id" | "membershipUnverified">,
  roomBoundGroupIds?: ReadonlySet<string>,
): boolean {
  if (!group.id || group.id.startsWith("sr_")) return false;
  if (group.membershipUnverified) return false;
  if (roomBoundGroupIds?.has(group.id)) return false;
  return true;
}

/** 收集完整的允许经当前私人中继查询的规范化指纹集合（不截断 256；每帧 256 上限由控制器轮转分批执行） */
export function collectAllowedPresenceFprs(params: {
  myFpr: string | null | undefined;
  contacts: readonly Pick<Contact, "fingerprint">[];
  groups: readonly Pick<Group, "id" | "members" | "membershipUnverified">[];
  roomBoundGroupIds?: ReadonlySet<string>;
}): string[] {
  const myNorm = normalizeFpr(params.myFpr);
  const allowed = new Set<string>();
  for (const c of params.contacts) {
    const fpr = normalizeFpr(c.fingerprint);
    if (!fpr || fpr === myNorm || !isValidPresenceFpr(fpr)) continue;
    allowed.add(fpr);
  }
  for (const g of params.groups) {
    if (!isRelayGroupEligibleForPresence(g, params.roomBoundGroupIds)) continue;
    for (const raw of g.members) {
      const fpr = normalizeFpr(raw);
      if (!fpr || fpr === myNorm || !isValidPresenceFpr(fpr)) continue;
      allowed.add(fpr);
    }
  }
  return [...allowed].sort();
}

/** 严格过滤服务端返回的 online 列表，确保不接受未订阅/已删除/自身/重复/非规范化指纹 */
export function filterPresenceResponse(
  online: readonly unknown[],
  allowedFprs: readonly string[],
): string[] {
  if (!Array.isArray(online) || online.length === 0 || allowedFprs.length === 0) return [];
  const allowedSet = new Set(allowedFprs);
  const filtered = new Set<string>();
  for (const item of online) {
    if (typeof item !== "string") continue;
    const norm = normalizeFpr(item);
    if (norm && allowedSet.has(norm)) {
      filtered.add(norm);
    }
  }
  return [...filtered].sort();
}

/**
 * 判断已验签入站中继消息是否可视为「当前连接内的实时新鲜消息」（仅用于触发按需 presence 复查，绝不直接置在线）：
 * - 重放消息（attempt > 0）一律拒绝；
 * - queuedAt 与 signedAt 均缺失/无效时 fail-closed 拒绝；
 * - 任一存在的时间戳若早于 connectedAt - pastSkewMs、晚于 receivedAt + futureSkewMs 或距 receivedAt 超过 maxAgeMs，一律拒绝。
 */
export function isFreshLiveRelayMessage(params: {
  connectedAt: number;
  receivedAt: number;
  queuedAt?: number | null;
  signedAt?: number | null;
  attempt?: number;
  maxAgeMs?: number;
  pastSkewMs?: number;
  futureSkewMs?: number;
}): boolean {
  if ((params.attempt ?? 0) > 0) return false;
  if (!isValidSafeTimestamp(params.connectedAt) || !isValidSafeTimestamp(params.receivedAt)) {
    return false;
  }
  const maxAgeMs = params.maxAgeMs ?? LIVE_MESSAGE_MAX_AGE_MS;
  const pastSkewMs = params.pastSkewMs ?? LIVE_MESSAGE_CLOCK_SKEW_MS;
  const futureSkewMs = params.futureSkewMs ?? LIVE_MESSAGE_MAX_FUTURE_SKEW_MS;

  const timestamps: number[] = [];
  if (params.queuedAt !== undefined && params.queuedAt !== null) {
    if (!isValidSafeTimestamp(params.queuedAt)) return false;
    timestamps.push(params.queuedAt);
  }
  if (params.signedAt !== undefined && params.signedAt !== null) {
    if (!isValidSafeTimestamp(params.signedAt)) return false;
    timestamps.push(params.signedAt);
  }
  if (timestamps.length === 0) return false;

  for (const ts of timestamps) {
    if (ts < params.connectedAt - pastSkewMs) return false;
    if (ts > params.receivedAt + futureSkewMs) return false;
    if (params.receivedAt - ts > maxAgeMs) return false;
  }
  return true;
}

function sameStringArray(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function isSameBinding<TClient>(a: PresenceBinding<TClient>, b: PresenceBinding<TClient>): boolean {
  return (
    a.client === b.client &&
    a.connGen === b.connGen &&
    a.sessionEpoch === b.sessionEpoch &&
    a.writeToken === b.writeToken
  );
}

export function createPresenceController<TClient>(
  deps: PresenceControllerDeps<TClient>,
): PresenceController<TClient> {
  const now = deps.now ?? (() => Date.now());
  const periodicIntervalMs = deps.options?.periodicIntervalMs ?? PRESENCE_PERIODIC_INTERVAL_MS;
  const reconnectRecheckDelaysMs =
    deps.options?.reconnectRecheckDelaysMs ?? PRESENCE_RECONNECT_RECHECK_DELAYS_MS;
  const minIntervalMs = deps.options?.minIntervalMs ?? PRESENCE_MIN_INTERVAL_MS;
  const rateWindowMs = deps.options?.rateWindowMs ?? PRESENCE_RATE_WINDOW_MS;
  const maxRequestsPerWindow = deps.options?.maxRequestsPerWindow ?? PRESENCE_MAX_REQUESTS_PER_WINDOW;
  const reconnectBurstLimit = deps.options?.reconnectBurstLimit ?? PRESENCE_RECONNECT_BURST_LIMIT;
  const liveMessageMaxAgeMs = deps.options?.liveMessageMaxAgeMs ?? LIVE_MESSAGE_MAX_AGE_MS;
  const liveMessagePastSkewMs = deps.options?.liveMessagePastSkewMs ?? LIVE_MESSAGE_CLOCK_SKEW_MS;
  const liveMessageFutureSkewMs = deps.options?.liveMessageFutureSkewMs ?? LIVE_MESSAGE_MAX_FUTURE_SKEW_MS;

  let active: ActivePresenceSession<TClient> | null = null;
  let presenceSeq = 0;
  let currentOnlineFprs: string[] = [];
  let lastSentAt: number | null = null;
  let lastObservedNow: number | null = null;
  let sentTimestamps: number[] = [];
  let recentOnlineTimestamps: number[] = [];

  const onlineObservedAt = new Map<string, number>();
  const knownAllowed = new Set<string>();
  const roundPending = new Set<string>();
  const priorityFprs = new Set<string>();
  let inFlightBatches: Array<{ fprs: Set<string>; isFullSnapshot: boolean; sentAt: number }> = [];

  const burstTimers = new Set<ReturnType<typeof setTimeout>>();
  let trailingTimer: ReturnType<typeof setTimeout> | null = null;
  let trailingDueAt: number | null = null;
  let periodicTimer: ReturnType<typeof setInterval> | null = null;
  let pendingTrailingReason: "online" | "membership" | "manual" | "message" | null = null;
  const pendingMessageSenders = new Set<string>();

  const computeOnlineStaleTtlMs = (allowedCount: number): number => {
    const batches = Math.max(1, Math.ceil(allowedCount / MAX_PRESENCE_FPRS));
    return Math.max(3 * periodicIntervalMs, (batches + 1) * periodicIntervalMs);
  };

  const pruneInFlightBatches = (ts: number) => {
    inFlightBatches = inFlightBatches.filter(
      (entry) => ts - entry.sentAt < PRESENCE_IN_FLIGHT_TIMEOUT_MS && entry.sentAt <= ts + liveMessageFutureSkewMs,
    );
  };

  const handleClockRollback = (ts: number) => {
    const rolledBack =
      (lastObservedNow !== null && ts < lastObservedNow - liveMessageFutureSkewMs) ||
      (lastSentAt !== null && ts < lastSentAt - liveMessageFutureSkewMs);
    if (rolledBack) {
      lastSentAt = null;
      sentTimestamps = sentTimestamps.filter((entry) => entry <= ts);
      recentOnlineTimestamps = recentOnlineTimestamps.filter((entry) => entry <= ts);
      inFlightBatches = inFlightBatches.filter((entry) => entry.sentAt <= ts);
      if (active && active.connectedAt > ts) {
        active.connectedAt = ts;
      }
      for (const [fpr, observedAt] of [...onlineObservedAt.entries()]) {
        if (observedAt > ts) {
          onlineObservedAt.set(fpr, ts);
        }
      }
      if (trailingTimer !== null && trailingDueAt !== null && trailingDueAt > ts + rateWindowMs) {
        clearTrailingTimer();
      }
    }
    lastObservedNow = ts;
  };

  const isFprInFlight = (fpr: string, ts: number): boolean => {
    pruneInFlightBatches(ts);
    return inFlightBatches.some((entry) => entry.fprs.has(fpr));
  };

  const commitOnlineFprs = (next: string[], force = false) => {
    if (!force && sameStringArray(currentOnlineFprs, next)) return;
    currentOnlineFprs = next;
    deps.setOnlineFprs(next);
  };

  const syncOnlineFromMap = (allowedSet: ReadonlySet<string>, ts: number, applyStaleTtl: boolean) => {
    const staleTtlMs = applyStaleTtl ? computeOnlineStaleTtlMs(allowedSet.size) : Number.POSITIVE_INFINITY;
    for (const [fpr, observedAt] of [...onlineObservedAt.entries()]) {
      if (!allowedSet.has(fpr) || (applyStaleTtl && ts - observedAt > staleTtlMs)) {
        onlineObservedAt.delete(fpr);
      }
    }
    commitOnlineFprs([...onlineObservedAt.keys()].sort());
  };

  const syncMembershipSets = (allowed: readonly string[]): Set<string> => {
    const allowedSet = new Set(allowed);
    const hadKnown = knownAllowed.size > 0;
    for (const fpr of [...knownAllowed]) {
      if (!allowedSet.has(fpr)) {
        knownAllowed.delete(fpr);
        roundPending.delete(fpr);
        priorityFprs.delete(fpr);
        onlineObservedAt.delete(fpr);
        pendingMessageSenders.delete(fpr);
      }
    }
    for (const fpr of allowed) {
      if (!knownAllowed.has(fpr)) {
        knownAllowed.add(fpr);
        roundPending.add(fpr);
        if (hadKnown && allowed.length > MAX_PRESENCE_FPRS) {
          priorityFprs.add(fpr);
        }
      }
    }
    return allowedSet;
  };

  const selectNextBatch = (
    allowed: readonly string[],
    allowedSet: ReadonlySet<string>,
    ts: number,
  ): { batch: string[]; isFullSnapshot: boolean } => {
    if (allowed.length <= MAX_PRESENCE_FPRS) {
      return { batch: [...allowed], isFullSnapshot: true };
    }
    pruneInFlightBatches(ts);
    const inFlightSet = new Set<string>();
    for (const entry of inFlightBatches) {
      for (const fpr of entry.fprs) inFlightSet.add(fpr);
    }
    if (roundPending.size === 0) {
      for (const fpr of allowed) roundPending.add(fpr);
    }
    const batch: string[] = [];
    const chosen = new Set<string>();
    const prioritySorted = [...priorityFprs].filter((fpr) => allowedSet.has(fpr)).sort();
    for (const fpr of prioritySorted) {
      if (batch.length >= MAX_PRESENCE_FPRS) break;
      if (inFlightSet.has(fpr) || chosen.has(fpr)) continue;
      chosen.add(fpr);
      batch.push(fpr);
    }
    if (batch.length < MAX_PRESENCE_FPRS) {
      const pendingSorted = [...roundPending].filter((fpr) => allowedSet.has(fpr)).sort();
      for (const fpr of pendingSorted) {
        if (batch.length >= MAX_PRESENCE_FPRS) break;
        if (inFlightSet.has(fpr) || chosen.has(fpr)) continue;
        chosen.add(fpr);
        batch.push(fpr);
      }
    }
    // 若当前轮次剩余成员均已在途，则从最早未在途的完整许可集合补位（仅限存在未在途成员时），绝不重复并发查询已在途指纹
    if (batch.length === 0) {
      for (const fpr of allowed) {
        if (batch.length >= MAX_PRESENCE_FPRS) break;
        if (inFlightSet.has(fpr)) continue;
        batch.push(fpr);
      }
    }
    return { batch, isFullSnapshot: batch.length === allowed.length };
  };

  const clearTrailingTimer = () => {
    if (trailingTimer !== null) {
      clearTimeout(trailingTimer);
      trailingTimer = null;
    }
    trailingDueAt = null;
    pendingTrailingReason = null;
    pendingMessageSenders.clear();
  };

  const clearAllTimers = () => {
    for (const timer of burstTimers) {
      clearTimeout(timer);
    }
    burstTimers.clear();
    clearTrailingTimer();
    if (periodicTimer !== null) {
      clearInterval(periodicTimer);
      periodicTimer = null;
    }
  };

  const isSessionCurrent = (session: ActivePresenceSession<TClient> | null): session is ActivePresenceSession<TClient> => {
    if (!session || active !== session || active.presenceGen !== session.presenceGen) return false;
    return deps.isBindingCurrent(session);
  };

  const pruneWindow = (list: number[], ts: number): number[] =>
    list.filter((entry) => ts - entry < rateWindowMs && entry <= ts + liveMessageFutureSkewMs);

  const stop = () => {
    clearAllTimers();
    active = null;
    presenceSeq += 1;
    inFlightBatches = [];
    onlineObservedAt.clear();
    knownAllowed.clear();
    roundPending.clear();
    priorityFprs.clear();
    commitOnlineFprs([], currentOnlineFprs.length > 0);
  };

  const reset = () => {
    stop();
    lastSentAt = null;
    lastObservedNow = null;
    sentTimestamps = [];
    recentOnlineTimestamps = [];
  };

  const computeSendDelayMs = (_session: ActivePresenceSession<TClient>, ts: number, isInitialHandshake: boolean): number => {
    handleClockRollback(ts);
    sentTimestamps = pruneWindow(sentTimestamps, ts);
    recentOnlineTimestamps = pruneWindow(recentOnlineTimestamps, ts);

    const windowWait =
      sentTimestamps.length >= maxRequestsPerWindow
        ? Math.max(0, rateWindowMs - Math.max(0, ts - sentTimestamps[0]))
        : 0;
    if (isInitialHandshake) {
      const handshakeWait =
        recentOnlineTimestamps.length >= reconnectBurstLimit
          ? Math.max(minIntervalMs, Math.max(0, rateWindowMs - Math.max(0, ts - recentOnlineTimestamps[0])))
          : 0;
      return Math.max(windowWait, handshakeWait);
    }

    const cooldownWait =
      lastSentAt === null
        ? 0
        : Math.min(minIntervalMs, Math.max(0, minIntervalMs - (ts - lastSentAt)));
    return Math.max(cooldownWait, windowWait);
  };

  const dispatchNow = (
    session: ActivePresenceSession<TClient>,
    reason: PresenceRefreshReason,
    allowed: string[],
  ): boolean => {
    if (!isSessionCurrent(session)) return false;
    const ts = now();
    handleClockRollback(ts);
    if (allowed.length === 0) {
      clearTrailingTimer();
      onlineObservedAt.clear();
      knownAllowed.clear();
      roundPending.clear();
      priorityFprs.clear();
      commitOnlineFprs([]);
      return false;
    }
    const allowedSet = syncMembershipSets(allowed);
    if (allowed.length > MAX_PRESENCE_FPRS) {
      syncOnlineFromMap(allowedSet, ts, true);
    }
    const { batch, isFullSnapshot } = selectNextBatch(allowed, allowedSet, ts);
    if (batch.length === 0) {
      return false;
    }
    const sent = deps.sendPresence(session.client, batch);
    if (sent === false) return false;
    clearTrailingTimer();
    lastSentAt = ts;
    sentTimestamps = [...pruneWindow(sentTimestamps, ts), ts];
    if (reason === "online") {
      session.initialQuerySent = true;
      recentOnlineTimestamps = [...pruneWindow(recentOnlineTimestamps, ts), ts];
    }
    if (isFullSnapshot) {
      roundPending.clear();
      priorityFprs.clear();
    } else {
      for (const fpr of batch) {
        roundPending.delete(fpr);
        priorityFprs.delete(fpr);
      }
    }
    pruneInFlightBatches(ts);
    inFlightBatches.push({ fprs: new Set(batch), isFullSnapshot, sentAt: ts });
    return true;
  };

  const scheduleTrailing = (
    session: ActivePresenceSession<TClient>,
    reason: "online" | "membership" | "manual" | "message",
    delayMs: number,
    messageSender?: string,
  ) => {
    if (messageSender) {
      pendingMessageSenders.add(messageSender);
    }
    if (reason !== "message" || pendingTrailingReason === null) {
      pendingTrailingReason = reason;
    }
    const targetDueAt = now() + Math.max(1, Math.ceil(delayMs));
    if (trailingTimer !== null && trailingDueAt !== null && trailingDueAt <= targetDueAt) {
      return;
    }
    if (trailingTimer !== null) {
      clearTimeout(trailingTimer);
      trailingTimer = null;
    }
    trailingDueAt = targetDueAt;
    trailingTimer = setTimeout(() => {
      const dueReason = pendingTrailingReason ?? reason;
      const senders = [...pendingMessageSenders];
      trailingTimer = null;
      trailingDueAt = null;
      pendingTrailingReason = null;
      pendingMessageSenders.clear();

      if (!isSessionCurrent(session)) {
        stop();
        return;
      }
      const allowed = deps.getAllowedFprs();
      const tsNow = now();
      if (allowed.length === 0) {
        onlineObservedAt.clear();
        knownAllowed.clear();
        roundPending.clear();
        priorityFprs.clear();
        commitOnlineFprs([]);
        return;
      }
      const allowedSet = syncMembershipSets(allowed);
      if (dueReason === "message") {
        const onlineSet = new Set(currentOnlineFprs);
        const stillNeeded = senders.some(
          (fpr) => allowedSet.has(fpr) && !onlineSet.has(fpr) && !isFprInFlight(fpr, tsNow),
        );
        if (!stillNeeded) return;
      }
      const nextDelay = computeSendDelayMs(session, tsNow, dueReason === "online");
      if (nextDelay > 0) {
        if (dueReason === "message") {
          for (const fpr of senders) pendingMessageSenders.add(fpr);
        }
        scheduleTrailing(session, dueReason, nextDelay);
        return;
      }
      dispatchNow(session, dueReason, allowed);
    }, Math.max(1, Math.ceil(delayMs)));
  };

  const requestRefreshInternal = (
    reason: PresenceRefreshReason,
    messageSender?: string,
  ): boolean => {
    const session = active;
    if (!isSessionCurrent(session)) {
      if (session) stop();
      return false;
    }
    const allowed = deps.getAllowedFprs();
    if (allowed.length === 0) {
      clearTrailingTimer();
      onlineObservedAt.clear();
      knownAllowed.clear();
      roundPending.clear();
      priorityFprs.clear();
      commitOnlineFprs([]);
      return false;
    }
    syncMembershipSets(allowed);
    const ts = now();
    handleClockRollback(ts);
    if (allowed.length > MAX_PRESENCE_FPRS && messageSender && isFprInFlight(messageSender, ts)) {
      return false;
    }
    if (messageSender) {
      priorityFprs.add(messageSender);
    }
    if (
      reason === "reconnect-recheck" &&
      !session.initialQuerySent &&
      pruneWindow(recentOnlineTimestamps, ts).length >= reconnectBurstLimit
    ) {
      return false;
    }
    const isInitialHandshake = reason === "online";
    const delayMs = computeSendDelayMs(session, ts, isInitialHandshake);
    if (delayMs === 0) {
      return dispatchNow(session, reason, allowed);
    }
    if (reason === "reconnect-recheck" || reason === "periodic") {
      return false;
    }
    scheduleTrailing(session, reason, delayMs, messageSender);
    return false;
  };

  const startOnline = (binding: PresenceBinding<TClient>) => {
    if (!deps.isBindingCurrent(binding)) {
      if (active && isSameBinding(active, binding)) {
        stop();
      }
      return;
    }
    if (active && isSameBinding(active, binding) && isSessionCurrent(active)) {
      return;
    }
    stop();
    const session: ActivePresenceSession<TClient> = {
      ...binding,
      presenceGen: ++presenceSeq,
      connectedAt: now(),
      initialQuerySent: false,
    };
    active = session;

    requestRefreshInternal("online");

    for (const delayMs of reconnectRecheckDelaysMs) {
      if (!Number.isFinite(delayMs) || delayMs <= 0) continue;
      const timer = setTimeout(() => {
        burstTimers.delete(timer);
        if (!isSessionCurrent(session)) return;
        requestRefreshInternal("reconnect-recheck");
      }, delayMs);
      burstTimers.add(timer);
    }

    if (periodicIntervalMs > 0) {
      periodicTimer = setInterval(() => {
        if (!isSessionCurrent(session)) {
          stop();
          return;
        }
        requestRefreshInternal("periodic");
      }, periodicIntervalMs);
    }
  };

  const notifyVerifiedMessage = (event: PresenceVerifiedMessageEvent<TClient>): boolean => {
    const session = active;
    if (!isSessionCurrent(session) || !isSameBinding(session, event)) {
      return false;
    }
    handleClockRollback(now());
    if (
      !isFreshLiveRelayMessage({
        connectedAt: session.connectedAt,
        receivedAt: event.receivedAt,
        queuedAt: event.queuedAt,
        signedAt: event.signedAt,
        attempt: event.attempt,
        maxAgeMs: liveMessageMaxAgeMs,
        pastSkewMs: liveMessagePastSkewMs,
        futureSkewMs: liveMessageFutureSkewMs,
      })
    ) {
      return false;
    }
    const normSender = normalizeFpr(event.senderFpr);
    if (!normSender || !isValidPresenceFpr(normSender)) return false;

    const allowed = deps.getAllowedFprs();
    if (!allowed.includes(normSender)) return false;
    if (deps.isSenderAllowedForMessage && !deps.isSenderAllowedForMessage(normSender, event.groupId)) {
      return false;
    }
    if (currentOnlineFprs.includes(normSender)) return false;

    return requestRefreshInternal("message", normSender);
  };

  const handlePresenceResponse = (
    client: TClient,
    connGen: number,
    online: readonly string[],
  ): boolean => {
    const session = active;
    if (!isSessionCurrent(session) || session.client !== client || session.connGen !== connGen) {
      return false;
    }
    const ts = now();
    handleClockRollback(ts);
    pruneInFlightBatches(ts);
    const allowed = deps.getAllowedFprs();
    const allowedSet = syncMembershipSets(allowed);
    const filtered = filterPresenceResponse(online, allowed);

    if (inFlightBatches.length === 0) {
      if (allowed.length > MAX_PRESENCE_FPRS) {
        syncOnlineFromMap(allowedSet, ts, true);
        return false;
      }
      onlineObservedAt.clear();
      for (const fpr of filtered) onlineObservedAt.set(fpr, ts);
      commitOnlineFprs(filtered);
    } else {
      if (
        filtered.length === 0 &&
        inFlightBatches.length > 1 &&
        !(allowed.length <= MAX_PRESENCE_FPRS && inFlightBatches[0].isFullSnapshot)
      ) {
        syncOnlineFromMap(allowedSet, ts, allowed.length > MAX_PRESENCE_FPRS);
        return false;
      }
      let matchIdx = -1;
      if (allowed.length <= MAX_PRESENCE_FPRS && inFlightBatches[0].isFullSnapshot) {
        matchIdx = 0;
      } else {
        for (let i = 0; i < inFlightBatches.length; i += 1) {
          const candidate = inFlightBatches[i];
          if (candidate.isFullSnapshot || filtered.every((fpr) => candidate.fprs.has(fpr))) {
            matchIdx = i;
            break;
          }
        }
      }
      if (matchIdx === -1) {
        syncOnlineFromMap(allowedSet, ts, allowed.length > MAX_PRESENCE_FPRS);
        return false;
      }
      const [matched] = inFlightBatches.splice(matchIdx, 1);
      if (matched.isFullSnapshot && allowed.length <= MAX_PRESENCE_FPRS) {
        onlineObservedAt.clear();
        for (const fpr of filtered) onlineObservedAt.set(fpr, ts);
        commitOnlineFprs(filtered);
      } else {
        const responseSet = new Set(filtered);
        for (const fpr of matched.fprs) {
          if (allowedSet.has(fpr) && responseSet.has(fpr)) {
            onlineObservedAt.set(fpr, ts);
          } else {
            onlineObservedAt.delete(fpr);
          }
        }
        syncOnlineFromMap(allowedSet, ts, allowed.length > MAX_PRESENCE_FPRS);
      }
    }

    if (pendingMessageSenders.size > 0) {
      const onlineSet = new Set(currentOnlineFprs);
      for (const fpr of [...pendingMessageSenders]) {
        if (onlineSet.has(fpr)) pendingMessageSenders.delete(fpr);
      }
      if (pendingTrailingReason === "message" && pendingMessageSenders.size === 0) {
        clearTrailingTimer();
      }
    }
    return true;
  };

  const syncAllowedFprs = () => {
    const ts = now();
    handleClockRollback(ts);
    const allowed = deps.getAllowedFprs();
    const allowedSet = syncMembershipSets(allowed);
    if (onlineObservedAt.size > 0 || currentOnlineFprs.length > 0) {
      syncOnlineFromMap(allowedSet, ts, allowed.length > MAX_PRESENCE_FPRS);
    }
    if (pendingMessageSenders.size > 0) {
      for (const fpr of [...pendingMessageSenders]) {
        if (!allowedSet.has(fpr)) pendingMessageSenders.delete(fpr);
      }
      if (pendingTrailingReason === "message" && pendingMessageSenders.size === 0) {
        clearTrailingTimer();
      }
    }
  };

  return {
    startOnline,
    stop,
    reset,
    requestRefresh: (reason = "manual") => requestRefreshInternal(reason),
    notifyVerifiedMessage,
    handlePresenceResponse,
    syncAllowedFprs,
  };
}
