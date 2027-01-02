// 多端历史同步运行时编排控制器：
// - 每个 StoreProvider 独立实例化，无跨用户/会话共享状态
// - 依赖按 session / storage / ui / timers 分组，避免扁平大参数对象
// - 严格保持既有跨身份校验、写入锁序（指纹锁 -> 时钟锁）、墓碑保护、P1-08 取消复核、P1-16 双向确认及先落盘后 ACK 次序
import { normalizeFpr, pqIdentityAnchor, verifyBundleIntegrity, type BundleV2 } from "./bundle";
import { defaultDeviceName, isValidDeviceId, sanitizeDeviceName, type ContactSyncClockEntry } from "./deviceSync";
import { randomMsgId } from "./envelope";
import { deriveLocalStorageId, encodeAttachmentMessage, parseAttachmentMessage } from "./fileTransfer";
import {
  HISTORY_BATCH_ACK_TIMEOUT_MS,
  HISTORY_RECEIVE_IDLE_TIMEOUT_MS,
  HISTORY_SEND_PACING_MS,
  HISTORY_SESSION_TTL_MS,
  deriveHistoryPairCode,
  generateHistorySessionId,
  historySyncRoomId,
  packHistoryBatches,
  stripAttachmentForHistory,
  validateHistoryReqFreshness,
  type HistoryBatchPayload,
  type HistoryDonePayload,
  type HistoryRejectReason,
  type HistorySyncContact,
  type HistorySyncGroup,
  type HistorySyncMessage,
  type HistorySyncPayload,
  type IncomingHistorySyncState,
  type OutgoingHistorySyncState,
} from "./historySync";
import { inspectKeyMaterial } from "./km";
import { isLocalEncryptedString } from "./localCrypto";
import { isControlMessage, isUnconfirmedOutboundControl, parseMessageAction } from "./messageActions";
import { validateMessageAddContract } from "./messageDbContract";
import { maxWatermark, watermarkForMessages, watermarksEqual, type ReadWatermarkMap } from "./messageOrdering";
import type { Contact, Group, Message, MessageInsertResult } from "./types";

export const HISTORY_RELAY_ACK_TIMEOUT_MS = 15_000;

const HEX_FPR_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

export interface HistorySyncRelayClient {
  status: string;
  getConnectionGen: () => number;
  syncSend: (msgId: string, blocks: string[], targetDeviceId: string) => boolean;
  ack: (queueIds: number[]) => void;
}

export interface HistorySyncSendBinding {
  client: HistorySyncRelayClient;
  connGen: number;
  startEpoch: number;
  writeToken: number | null;
  /** P1-08: 数据帧必须传入单会话取消谓词，封装完成后发送前再次复核 */
  isStillValid?: () => boolean;
  /** P1-16: 需要等待中继 sync_ack 或精准 error 回包 */
  awaitRelayAck?: { role: "responder" | "requester"; timeoutMs?: number };
}

export interface HistorySyncIncomingContext {
  boundClient: HistorySyncRelayClient;
  startConnGen: number;
  startEpoch: number;
  writeToken: number | null;
  isCurrent: () => boolean;
}

export interface HistorySyncRelayErrorContext {
  op?: string;
  msgId?: string;
  targetDeviceId?: string;
}

export interface HistorySnapshotResult {
  batches: HistoryBatchPayload[];
  totalContacts: number;
  totalGroups: number;
  totalMessages: number;
  omittedContacts: number;
  omittedGroups: number;
  omittedMessages: number;
  truncatedByBatchCap: boolean;
}

interface PendingHistorySendEntry {
  sessionId: string;
  role: "responder" | "requester";
  frameKind: HistorySyncPayload["kind"];
  targetDeviceId: string;
  client: HistorySyncRelayClient;
  connGen: number;
  resolve: (res: { delivered: number; queued: number }) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface AwaitingDoneAckResponder {
  sessionId: string;
  requesterDeviceId: string;
  expectedTotalBatches: number;
  relayDoneAccepted: boolean;
  receiverDoneConfirmed: boolean;
  client: HistorySyncRelayClient;
  connGen: number;
  timer: ReturnType<typeof setTimeout> | null;
}

interface IncomingHistoryRuntime {
  sessionId: string;
  requesterDeviceId: string;
  requesterName: string;
  pairCode: string;
  expiresAt: number;
  phase: IncomingHistorySyncState["phase"];
  batches: HistoryBatchPayload[];
  totalContacts: number;
  totalGroups: number;
  totalMessages: number;
  omittedContacts: number;
  omittedGroups: number;
  omittedMessages: number;
  truncatedByBatchCap: boolean;
  sentBatches: number;
  expiryTimer: ReturnType<typeof setTimeout> | null;
  ackWaiters: Map<
    number,
    { resolve: () => void; reject: (err: Error) => void; timer: ReturnType<typeof setTimeout> }
  >;
  cancelled: boolean;
  client: HistorySyncRelayClient;
  connGen: number;
  startEpoch: number;
  writeToken: number | null;
}

interface OutgoingHistoryRuntime {
  sessionId: string;
  targetDeviceId: string;
  targetDeviceName: string;
  pairCode: string;
  expiresAt: number;
  phase: OutgoingHistorySyncState["phase"];
  /** P2-06: null 表示尚未获悉总批数，与显式 0 批严格区分 */
  totalBatches: number | null;
  receivedBatchIdxs: Set<number>;
  donePayload: HistoryDonePayload | null;
  importedContacts: number;
  skippedContacts: number;
  importedGroups: number;
  skippedGroups: number;
  importedMessages: number;
  skippedMessages: number;
  skippedIncompatibleMessages: number;
  failedContacts: number;
  failedGroups: number;
  failedMessages: number;
  /** 仅在运行时就地 push；仅于同步完成（phase === "done"）时一次性写入 OutgoingHistorySyncState */
  syncedMessageIds: number[];
  totalContacts: number;
  totalGroups: number;
  totalMessages: number;
  omittedContacts: number;
  omittedGroups: number;
  omittedMessages: number;
  truncatedByBatchCap: boolean;
  expiryTimer: ReturnType<typeof setTimeout> | null;
  batchQueue: Promise<void>;
  cancelled: boolean;
  client: HistorySyncRelayClient;
  connGen: number;
  startEpoch: number;
  writeToken: number | null;
}

export interface HistorySyncSessionDeps {
  getIdentity: () => {
    myFpr: string;
    myDeviceId: string;
    myDeviceName: string;
    startEpoch: number;
    wsEpoch: string;
    writeToken: number | null;
  };
  isCryptoReady: () => boolean;
  getRelay: () => { client: HistorySyncRelayClient | null; deviceSyncEnabled: boolean };
  getPadSealedMessages: () => boolean;
  getMyBundle: () => Promise<BundleV2>;
  sealAndSplit: (opts: {
    payload: HistorySyncPayload;
    myFpr: string;
    bundle: BundleV2;
    roomId: string;
    msgId: string;
    padBucket: boolean;
  }) => Promise<string[]>;
  inspectPgpPublicKey: (armor: string) => Promise<{ fingerprint: string } | null>;
  encryptMessageBody: (plain: string) => Promise<string>;
  decryptMessageRows: (rows: Message[]) => Promise<Message[]>;
}

export interface HistorySyncStorageDeps {
  contactsList: () => Promise<Contact[]>;
  contactAdd: (
    contact: Omit<Contact, "id">,
    wsEpoch?: string,
    writeToken?: number,
    clockEntry?: { key: string; value: string },
  ) => Promise<Contact>;
  contactUpdate: (
    contact: Contact,
    wsEpoch?: string,
    writeToken?: number,
    clockEntry?: { key: string; value: string },
  ) => Promise<Contact>;
  groupsList: () => Promise<Group[]>;
  groupUpsert: (group: Group, wsEpoch?: string, writeToken?: number) => Promise<Group>;
  messagesList: (contactId: number) => Promise<Message[]>;
  messagesListByGroup: (groupId: string) => Promise<Message[]>;
  messageAddIfAbsent: (
    msg: Omit<Message, "id">,
    wsEpoch?: string,
    writeToken?: number,
  ) => Promise<MessageInsertResult>;
  settingsSet: (key: string, value: string, wsEpoch?: string, writeToken?: number) => Promise<unknown>;
  withContactFprLock: <T>(fpr: string, fn: () => Promise<T>) => Promise<T>;
  withContactClockWriteLock: <T>(fn: () => Promise<T>) => Promise<T>;
  getContactClockMap: () => Map<string, ContactSyncClockEntry>;
  setContactClockMap: (next: Map<string, ContactSyncClockEntry>) => void;
  getContactClockVersion: () => number;
  buildEncryptedContactClockEntry: (
    map: Map<string, ContactSyncClockEntry>,
    guard: { startEpoch: number; wsEpoch: string; writeToken: number | null },
  ) => Promise<{ key: string; value: string }>;
  isRoomBoundDmFpr: (fpr: string) => boolean;
  isRoomBoundGroupId: (groupId: string) => boolean;
  getReadWatermarks: () => ReadWatermarkMap;
  commitReadWatermarks: (
    next: ReadWatermarkMap,
    guard: { startEpoch: number; wsEpoch: string; writeToken: number | null },
  ) => void;
}

export interface HistorySyncUiDeps {
  getContacts: () => Contact[];
  setContacts: (next: Contact[]) => void;
  getGroups: () => Group[];
  setGroups: (next: Group[]) => void;
  syncUnverifiedGroupIds: (next: Group[]) => void;
  ensureMessageBucket: (msgKey: string) => void;
  insertMessageSorted: (msgKey: string, msg: Message) => void;
  markHistorySyncedMessageId: (msgId: number) => void;
  setIncomingState: (
    updater:
      | IncomingHistorySyncState
      | null
      | ((prev: IncomingHistorySyncState | null) => IncomingHistorySyncState | null),
  ) => void;
  setOutgoingState: (
    updater:
      | OutgoingHistorySyncState
      | null
      | ((prev: OutgoingHistorySyncState | null) => OutgoingHistorySyncState | null),
  ) => void;
  drainPendingForContact: (fpr: string) => void;
  toast: (text: string, kind?: "info" | "success" | "error") => void;
}

export interface HistorySyncTimersOptions {
  now?: () => number;
  batchAckTimeoutMs?: number;
  receiveIdleTimeoutMs?: number;
  sessionTtlMs?: number;
  relayAckTimeoutMs?: number;
  batchPacingMs?: number;
}

export interface HistorySyncControllerDeps {
  session: HistorySyncSessionDeps;
  storage: HistorySyncStorageDeps;
  ui: HistorySyncUiDeps;
  timers?: HistorySyncTimersOptions;
}

export interface HistorySyncController {
  clearPendingSends: (
    filter?: { sessionId?: string; role?: "responder" | "requester"; targetDeviceId?: string },
    reason?: string,
  ) => void;
  clearAwaitingDoneAckResponder: (expected?: unknown) => void;
  abortAll: (clearUi?: boolean) => void;
  handleSyncAck: (client: HistorySyncRelayClient, msgId: string, delivered: number, queued: number) => void;
  handleSyncError: (
    client: HistorySyncRelayClient,
    code: string,
    message: string | undefined,
    ctx: HistorySyncRelayErrorContext | undefined,
  ) => void;
  emitPayload: (
    targetDeviceId: string,
    sessionId: string,
    payload: HistorySyncPayload,
    binding?: HistorySyncSendBinding,
  ) => Promise<{ ok: boolean; error?: string; delivered?: number; queued?: number }>;
  buildSnapshot: (
    sessionId: string,
    requesterDeviceId: string,
    myDeviceId: string,
    isCurrent: () => boolean,
  ) => Promise<HistorySnapshotResult | null>;
  handlePayload: (
    hp: HistorySyncPayload,
    fromDeviceId: string,
    queueId: number | undefined,
    ctx: HistorySyncIncomingContext,
  ) => Promise<void>;
  requestSync: (targetDeviceId: string, targetDeviceName?: string) => Promise<boolean>;
  rejectSync: (reason?: HistoryRejectReason, sessionId?: string) => Promise<void>;
  approveSync: (sessionId?: string) => Promise<void>;
  cancelSync: (role: "responder" | "requester", sessionId?: string) => Promise<void>;
  dismissModal: (role: "responder" | "requester", sessionId?: string) => void;
  hasActiveIncoming: () => boolean;
  hasActiveOutgoing: () => boolean;
}

function hasExactBatchIndexSet(received: Set<number>, total: number): boolean {
  if (total < 0 || received.size !== total) return false;
  for (let idx = 0; idx < total; idx += 1) {
    if (!received.has(idx)) return false;
  }
  return true;
}

function formatSyncErrorMessage(code: string, message: string | undefined): string {
  if (code === "unknown_device") {
    return "目标设备已离线或已被移除，历史同步已中止";
  }
  if (code === "queue_full") {
    return "目标设备离线队列已满，历史同步已中止";
  }
  if (code === "bad_blocks") {
    return "历史同步数据块校验失败";
  }
  if (code === "device_required") {
    return "当前连接未绑定设备 ID，无法执行历史同步";
  }
  return message || code;
}

export function createHistorySyncController(deps: HistorySyncControllerDeps): HistorySyncController {
  const { session, storage, ui } = deps;
  const now = deps.timers?.now ?? (() => Date.now());
  const batchAckTimeoutMs = deps.timers?.batchAckTimeoutMs ?? HISTORY_BATCH_ACK_TIMEOUT_MS;
  const receiveIdleTimeoutMs = deps.timers?.receiveIdleTimeoutMs ?? HISTORY_RECEIVE_IDLE_TIMEOUT_MS;
  const sessionTtlMs = deps.timers?.sessionTtlMs ?? HISTORY_SESSION_TTL_MS;
  const relayAckTimeoutMs = deps.timers?.relayAckTimeoutMs ?? HISTORY_RELAY_ACK_TIMEOUT_MS;
  const batchPacingMs = deps.timers?.batchPacingMs ?? HISTORY_SEND_PACING_MS;

  /** P1-16: 按外层 msgId 追踪所有在途历史同步 sync_send，绑定会话/角色/帧类型/目标/连接代次 */
  const pendingSends = new Map<string, PendingHistorySendEntry>();
  /** P1-16: 在派发 pigeon-history-done 前即绑定预期批次数、会话/连接与双向独立确认状态，消除乱序竞态 */
  let awaitingDoneAckResponder: AwaitingDoneAckResponder | null = null;
  let incomingRuntime: IncomingHistoryRuntime | null = null;
  let outgoingRuntime: OutgoingHistoryRuntime | null = null;

  const clearAwaitingDoneAckResponder = (expected?: unknown) => {
    const cur = awaitingDoneAckResponder;
    if (!cur) return;
    if (expected !== undefined && cur !== expected) return;
    if (cur.timer) {
      clearTimeout(cur.timer);
      cur.timer = null;
    }
    awaitingDoneAckResponder = null;
  };

  const clearPendingSends = (
    filter?: { sessionId?: string; role?: "responder" | "requester"; targetDeviceId?: string },
    reason = "history_sync_aborted",
  ) => {
    for (const [msgId, entry] of [...pendingSends.entries()]) {
      if (filter?.sessionId && entry.sessionId !== filter.sessionId) continue;
      if (filter?.role && entry.role !== filter.role) continue;
      if (filter?.targetDeviceId && entry.targetDeviceId !== filter.targetDeviceId) continue;
      clearTimeout(entry.timer);
      pendingSends.delete(msgId);
      entry.reject(new Error(reason));
    }
  };

  const teardownIncoming = (rt: IncomingHistoryRuntime, reason?: string) => {
    rt.cancelled = true;
    if (rt.expiryTimer) {
      clearTimeout(rt.expiryTimer);
      rt.expiryTimer = null;
    }
    for (const w of rt.ackWaiters.values()) {
      clearTimeout(w.timer);
      if (reason !== undefined) w.reject(new Error(reason));
    }
    rt.ackWaiters.clear();
    if (incomingRuntime === rt) incomingRuntime = null;
  };

  const teardownOutgoing = (rt: OutgoingHistoryRuntime) => {
    rt.cancelled = true;
    if (rt.expiryTimer) {
      clearTimeout(rt.expiryTimer);
      rt.expiryTimer = null;
    }
    if (outgoingRuntime === rt) outgoingRuntime = null;
  };

  const abortAll = (clearUi = true) => {
    clearPendingSends(undefined, "history_sync_aborted");
    clearAwaitingDoneAckResponder();
    if (incomingRuntime) teardownIncoming(incomingRuntime, "history_sync_aborted");
    if (outgoingRuntime) teardownOutgoing(outgoingRuntime);
    if (clearUi) {
      ui.setIncomingState(null);
      ui.setOutgoingState(null);
    }
  };

  const handleSyncAck = (client: HistorySyncRelayClient, msgId: string, delivered: number, queued: number) => {
    if (!msgId) return;
    const pending = pendingSends.get(msgId);
    if (pending && pending.client === client && pending.connGen === client.getConnectionGen()) {
      clearTimeout(pending.timer);
      pendingSends.delete(msgId);
      pending.resolve({ delivered, queued });
    }
  };

  const failResponderSession = (sessionId: string, errorMsg: string) => {
    const inc = incomingRuntime;
    if (!inc || inc.sessionId !== sessionId) return;
    clearPendingSends({ sessionId: inc.sessionId, role: "responder" }, errorMsg);
    teardownIncoming(inc, errorMsg);
    ui.setIncomingState((prev) =>
      prev && prev.sessionId === inc.sessionId ? { ...prev, phase: "error", error: errorMsg } : prev,
    );
  };

  const failRequesterSession = (sessionId: string, errorMsg: string) => {
    const out = outgoingRuntime;
    if (!out || out.sessionId !== sessionId) return;
    clearPendingSends({ sessionId: out.sessionId, role: "requester" }, errorMsg);
    teardownOutgoing(out);
    ui.setOutgoingState((prev) =>
      prev && prev.sessionId === out.sessionId ? { ...prev, phase: "error", error: errorMsg } : prev,
    );
  };

  const handleSyncError = (
    client: HistorySyncRelayClient,
    code: string,
    message: string | undefined,
    ctx: HistorySyncRelayErrorContext | undefined,
  ) => {
    const friendlySyncErr = formatSyncErrorMessage(code, message);
    // P1-16: 优先按 ctx.msgId 精确匹配在途历史帧（即使无 targetDeviceId 如 bad_blocks 也能精准定位，
    // 且无关旧 msgId 绝不误杀当前活跃会话！）
    if (ctx?.msgId) {
      const tracked = pendingSends.get(ctx.msgId);
      if (tracked && tracked.client === client && tracked.connGen === client.getConnectionGen()) {
        clearTimeout(tracked.timer);
        pendingSends.delete(ctx.msgId);
        tracked.reject(new Error(friendlySyncErr));
        if (tracked.role === "responder") failResponderSession(tracked.sessionId, friendlySyncErr);
        else failRequesterSession(tracked.sessionId, friendlySyncErr);
      }
      return;
    }
    if (ctx?.targetDeviceId) {
      const inc = incomingRuntime;
      if (inc && inc.requesterDeviceId === ctx.targetDeviceId && inc.connGen === client.getConnectionGen()) {
        failResponderSession(inc.sessionId, friendlySyncErr);
      }
      const out = outgoingRuntime;
      if (out && out.targetDeviceId === ctx.targetDeviceId && out.connGen === client.getConnectionGen()) {
        failRequesterSession(out.sessionId, friendlySyncErr);
      }
    }
  };

  const emitPayload = async (
    targetDeviceId: string,
    sessionId: string,
    payload: HistorySyncPayload,
    binding?: HistorySyncSendBinding,
  ): Promise<{ ok: boolean; error?: string; delivered?: number; queued?: number }> => {
    const relay = session.getRelay();
    const ident = session.getIdentity();
    const client = binding?.client ?? relay.client;
    const startEpoch = binding?.startEpoch ?? ident.startEpoch;
    const writeToken = binding?.writeToken !== undefined ? binding.writeToken : ident.writeToken;
    const startConnGen = binding?.connGen ?? client?.getConnectionGen() ?? -1;
    const checkEnvAndRuntime = () => {
      const liveRelay = session.getRelay();
      const liveIdent = session.getIdentity();
      return (
        Boolean(client) &&
        liveRelay.client === client &&
        client!.status === "online" &&
        client!.getConnectionGen() === startConnGen &&
        liveRelay.deviceSyncEnabled &&
        liveIdent.startEpoch === startEpoch &&
        liveIdent.writeToken === writeToken &&
        (binding?.isStillValid ? binding.isStillValid() : true)
      );
    };
    const myFpr = normalizeFpr(ident.myFpr);
    if (
      !checkEnvAndRuntime() ||
      !myFpr ||
      !session.isCryptoReady() ||
      !ident.myDeviceId ||
      !targetDeviceId ||
      targetDeviceId === ident.myDeviceId
    ) {
      return { ok: false, error: "历史同步会话已中止或连接不可用" };
    }
    try {
      const myBundle = await session.getMyBundle();
      if (!checkEnvAndRuntime()) {
        return { ok: false, error: "历史同步会话已中止或连接已变化" };
      }
      const msgId = randomMsgId();
      const roomId = historySyncRoomId(myFpr, sessionId, ident.myDeviceId, targetDeviceId);
      const blocks = await session.sealAndSplit({
        payload,
        myFpr,
        bundle: myBundle,
        roomId,
        msgId,
        padBucket: session.getPadSealedMessages(),
      });
      // P1-08: 封装完成后发送前再次核对单会话取消信号，杜绝取消后仍发送在途 batch
      if (!checkEnvAndRuntime()) {
        return { ok: false, error: "历史同步已在封装期间取消" };
      }
      if (binding?.awaitRelayAck) {
        const timeoutMs = binding.awaitRelayAck.timeoutMs ?? relayAckTimeoutMs;
        const ackPromise = new Promise<{ delivered: number; queued: number }>((resolve, reject) => {
          const timer = setTimeout(() => {
            pendingSends.delete(msgId);
            reject(new Error("等待中继接收历史同步帧超时"));
          }, timeoutMs);
          pendingSends.set(msgId, {
            sessionId,
            role: binding.awaitRelayAck!.role,
            frameKind: payload.kind,
            targetDeviceId,
            client: client!,
            connGen: startConnGen,
            resolve,
            reject,
            timer,
          });
        });
        const sent = client!.syncSend(msgId, blocks, targetDeviceId);
        if (!sent) {
          const pending = pendingSends.get(msgId);
          if (pending) {
            clearTimeout(pending.timer);
            pendingSends.delete(msgId);
          }
          ackPromise.catch(() => {});
          return { ok: false, error: "发送历史同步帧失败，请确认连接正常" };
        }
        const ack = await ackPromise;
        return { ok: true, delivered: ack.delivered, queued: ack.queued };
      }
      const sent = client!.syncSend(msgId, blocks, targetDeviceId);
      return sent ? { ok: true } : { ok: false, error: "发送历史同步帧失败" };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : "历史同步帧发送失败" };
    }
  };

  const buildSnapshot = async (
    sessionId: string,
    requesterDeviceId: string,
    myDeviceId: string,
    isCurrent: () => boolean,
  ): Promise<HistorySnapshotResult | null> => {
    const myFpr = normalizeFpr(session.getIdentity().myFpr);
    if (!myFpr) return null;
    // R5-P1-01: 捕获与数据库行严格一致的点时间 (allContacts, clockSnapshot) 对，
    // 乐观重试避免在慢/挂起 contactsList 上持锁死锁，且绝不用后续变化后的实时时钟污染旧联系人行
    let allContacts: Contact[] = [];
    let clockSnapshot = new Map<string, ContactSyncClockEntry>();
    let capturedConsistent = false;
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const vBefore = storage.getContactClockVersion();
      const candidateContacts = await storage.contactsList();
      if (!isCurrent()) return null;
      const ok = await storage.withContactClockWriteLock(async () => {
        if (!isCurrent()) return false;
        if (storage.getContactClockVersion() !== vBefore) return false;
        const snap = new Map<string, ContactSyncClockEntry>();
        for (const [k, v] of storage.getContactClockMap().entries()) {
          snap.set(k, { ...v });
        }
        allContacts = candidateContacts;
        clockSnapshot = snap;
        return true;
      });
      if (!isCurrent()) return null;
      if (ok) {
        capturedConsistent = true;
        break;
      }
    }
    if (!capturedConsistent) {
      await storage.withContactClockWriteLock(async () => {
        if (!isCurrent()) return;
        allContacts = await storage.contactsList();
        if (!isCurrent()) return;
        const snap = new Map<string, ContactSyncClockEntry>();
        for (const [k, v] of storage.getContactClockMap().entries()) {
          snap.set(k, { ...v });
        }
        clockSnapshot = snap;
      });
      if (!isCurrent()) return null;
    }

    const snapshotContacts: HistorySyncContact[] = [];
    const exportContacts: Contact[] = [];
    for (const c of allContacts) {
      const fpr = normalizeFpr(c.fingerprint);
      if (fpr === myFpr) continue;
      const clockRec = clockSnapshot.get(fpr);
      // 防御性守卫：绝不导出时钟已处于删除态的联系人，也绝不将 deletedAt 误标为编辑修订时间 updatedAt
      if (clockRec?.deletedAt && (!clockRec.lastUpdatedAt || clockRec.lastUpdatedAt <= clockRec.deletedAt)) {
        continue;
      }
      exportContacts.push(c);
      if (!HEX_FPR_RE.test(fpr) || !c.publicKey?.trim()) continue;
      const revTs =
        clockRec &&
        Number.isSafeInteger(clockRec.lastUpdatedAt) &&
        clockRec.lastUpdatedAt > 0 &&
        (!clockRec.deletedAt || clockRec.lastUpdatedAt > clockRec.deletedAt)
          ? clockRec.lastUpdatedAt
          : undefined;
      snapshotContacts.push({
        fingerprint: fpr,
        name: c.name,
        publicKey: c.publicKey,
        verified: Boolean(c.verified),
        createdAt: c.createdAt > 0 ? c.createdAt : now(),
        ...(revTs !== undefined ? { updatedAt: revTs } : {}),
      });
    }

    // P1-02: 严格排除当前或历史上绑定过 pigeon-room 端点的群组（含已移除端点后保留的历史），绝不混入独立房间历史
    const allGroups = await storage.groupsList();
    if (!isCurrent()) return null;
    const snapshotGroups: HistorySyncGroup[] = [];
    const exportGroups = allGroups.filter((g) => !storage.isRoomBoundGroupId(g.id));
    for (const g of exportGroups) {
      const creator = normalizeFpr(g.creator);
      const members = Array.from(new Set(g.members.map((m) => normalizeFpr(m)).filter((m) => HEX_FPR_RE.test(m))));
      if (!HEX_FPR_RE.test(creator) || members.length === 0) continue;
      snapshotGroups.push({
        id: g.id.toLowerCase(),
        name: g.name,
        creator,
        members,
        createdAt: g.createdAt > 0 ? g.createdAt : now(),
      });
    }

    const snapshotMessages: HistorySyncMessage[] = [];
    let omittedIncompatibleMessages = 0;
    for (const c of exportContacts) {
      const peerFpr = normalizeFpr(c.fingerprint);
      if (!HEX_FPR_RE.test(peerFpr)) continue;
      const dmRoomBound = storage.isRoomBoundDmFpr(peerFpr);
      const rows = await storage.messagesList(c.id);
      if (!isCurrent()) return null;
      const decRows = await session.decryptMessageRows(rows);
      if (!isCurrent()) return null;
      // I-3: 收集独立房间原消息索引，避免将指向独立房间消息的跨线路控制动作导出到私人中继历史
      const roomOriginKeys = new Set<string>();
      for (const m of decRows) {
        if (m.channel === "room" && m.msgId) {
          const sender = normalizeFpr(m.senderFpr || (m.direction === "out" ? myFpr : peerFpr));
          if (HEX_FPR_RE.test(sender)) roomOriginKeys.add(`${sender}/${m.msgId}`);
        }
      }
      for (const m of decRows) {
        if (!m.msgId || !m.msgId.trim() || isLocalEncryptedString(m.body)) continue;
        // R3-1: 正在发送中（sending）的出站消息尚未确认交付，严禁进入跨设备历史快照，防止替换/重发窗口内 A+B 并存同步
        if (m.direction === "out" && m.status === "sending") continue;
        // P1-02: 绝不导出独立房间消息；对于当前或历史上绑定过独立房间私聊的联系人，保守排除来源不明的旧版未标记消息
        if (m.channel === "room") continue;
        if (dmRoomBound && m.channel !== "relay") continue;
        // I-4: 过滤尚未确认交付的出站控制动作（local / sending / failed），绝不将其导入新机伪装为已生效事实；
        // 正常入站消息（含 status === "local" 的入站原文与已收控制动作）完整保留。
        if (isUnconfirmedOutboundControl(m)) continue;
        if (isControlMessage(m.body)) {
          const act = parseMessageAction(m.body);
          if (act && roomOriginKeys.has(`${act.targetSender.toLowerCase()}/${act.targetMsgId}`)) continue;
        }
        // R8-4: 过滤无法满足严格写入契约的遗留未确认空通道行（如旧库升级遗留的 out+queued+channel=null），
        // 绝不猜测为 relay、绝不伪装为 sent，并如实计入快照未包含消息计数
        const addContract = validateMessageAddContract({
          direction: m.direction,
          channel: m.channel ?? null,
          status: m.status,
          endpointId: null,
        });
        if (!addContract.ok) {
          omittedIncompatibleMessages += 1;
          continue;
        }
        const senderFpr = normalizeFpr(m.senderFpr || (m.direction === "out" ? myFpr : peerFpr));
        if (!HEX_FPR_RE.test(senderFpr)) continue;
        snapshotMessages.push({
          targetType: "dm",
          peerFpr,
          direction: m.direction,
          msgId: m.msgId,
          body: stripAttachmentForHistory(m.body),
          signatureOk: Boolean(m.signatureOk),
          status: m.status,
          senderFpr,
          createdAt: m.createdAt > 0 ? m.createdAt : now(),
          ...(m.channel ? { channel: m.channel } : {}),
        });
      }
    }
    for (const g of exportGroups) {
      const gid = g.id.toLowerCase();
      const rows = await storage.messagesListByGroup(g.id);
      if (!isCurrent()) return null;
      const decRows = await session.decryptMessageRows(rows);
      if (!isCurrent()) return null;
      for (const m of decRows) {
        if (!m.msgId || !m.msgId.trim() || isLocalEncryptedString(m.body)) continue;
        // R3-1: 群聊同样跳过在途 sending 出站消息
        if (m.direction === "out" && m.status === "sending") continue;
        if (m.channel === "room") continue;
        // I-4: 同样过滤群聊中尚未确认交付的出站控制动作
        if (isUnconfirmedOutboundControl(m)) continue;
        // R8-4: 群聊同样跳过不符合严格写入契约的遗留未确认空通道行（如 out+queued+channel=null），不猜 relay 不伪装 sent
        const grpAddContract = validateMessageAddContract({
          direction: m.direction,
          channel: m.channel ?? null,
          status: m.status,
          endpointId: null,
        });
        if (!grpAddContract.ok) {
          omittedIncompatibleMessages += 1;
          continue;
        }
        const senderFpr = normalizeFpr(m.senderFpr || (m.direction === "out" ? myFpr : ""));
        if (!HEX_FPR_RE.test(senderFpr)) continue;
        snapshotMessages.push({
          targetType: "group",
          groupId: gid,
          direction: m.direction,
          msgId: m.msgId,
          body: stripAttachmentForHistory(m.body),
          signatureOk: Boolean(m.signatureOk),
          status: m.status,
          senderFpr,
          createdAt: m.createdAt > 0 ? m.createdAt : now(),
          ...(m.channel ? { channel: m.channel } : {}),
        });
      }
    }

    const packed = packHistoryBatches(
      {
        contacts: snapshotContacts,
        groups: snapshotGroups,
        messages: snapshotMessages,
      },
      {
        sessionId,
        fromDeviceId: myDeviceId,
        toDeviceId: requesterDeviceId,
      },
    );
    return omittedIncompatibleMessages > 0
      ? { ...packed, omittedMessages: packed.omittedMessages + omittedIncompatibleMessages }
      : packed;
  };

  const armReceiveIdleTimer = (rt: OutgoingHistoryRuntime) => {
    if (rt.expiryTimer) {
      clearTimeout(rt.expiryTimer);
      rt.expiryTimer = null;
    }
    rt.expiryTimer = setTimeout(() => {
      if (outgoingRuntime !== rt || rt.cancelled || rt.phase !== "receiving") return;
      rt.cancelled = true;
      rt.expiryTimer = null;
      clearPendingSends({ sessionId: rt.sessionId, role: "requester" }, "history_sync_timeout");
      outgoingRuntime = null;
      ui.setOutgoingState((prev) =>
        prev && prev.sessionId === rt.sessionId
          ? { ...prev, phase: "error", error: "等待对方设备下一批数据超时，请重试" }
          : prev,
      );
    }, receiveIdleTimeoutMs);
  };

  const handlePayload = async (
    hp: HistorySyncPayload,
    fromDeviceId: string,
    queueId: number | undefined,
    ctx: HistorySyncIncomingContext,
  ): Promise<void> => {
    const { boundClient, startConnGen, startEpoch, writeToken, isCurrent } = ctx;
    const ident = session.getIdentity();
    const myFpr = normalizeFpr(ident.myFpr);
    const myDeviceId = ident.myDeviceId;
    const wsEpoch = ident.wsEpoch;
    if (!myFpr || !myDeviceId || !isCurrent()) return;
    const sendBinding: HistorySyncSendBinding = { client: boundClient, connGen: startConnGen, startEpoch, writeToken };

    if (hp.kind === "pigeon-history-done-ack") {
      // P1-16: 严格校验会话、请求设备、连接代次与 totalBatches；支持 done-ack 早于中继 sync_ack 到达，仅当双方均确认后推进至 receiver_confirmed
      const pendingDone = awaitingDoneAckResponder;
      if (
        pendingDone &&
        pendingDone.sessionId === hp.sessionId &&
        pendingDone.requesterDeviceId === fromDeviceId &&
        pendingDone.client === boundClient &&
        pendingDone.connGen === startConnGen &&
        hp.totalBatches === pendingDone.expectedTotalBatches
      ) {
        pendingDone.receiverDoneConfirmed = true;
        if (pendingDone.relayDoneAccepted) {
          clearAwaitingDoneAckResponder(pendingDone);
          ui.setIncomingState((prev) =>
            prev && prev.sessionId === hp.sessionId && prev.phase === "done"
              ? { ...prev, deliveryState: "receiver_confirmed" }
              : prev,
          );
        }
      }
      if (typeof queueId === "number") boundClient.ack([queueId]);
      return;
    }

    if (hp.kind === "pigeon-history-req") {
      const freshness = validateHistoryReqFreshness(hp);
      if (!freshness.ok) {
        void emitPayload(
          fromDeviceId,
          hp.sessionId,
          {
            v: 1,
            kind: "pigeon-history-reject",
            sessionId: hp.sessionId,
            fromDeviceId: myDeviceId,
            toDeviceId: fromDeviceId,
            reason: freshness.reason === "expired" ? "expired" : "error",
            message: freshness.reason === "expired" ? "历史同步请求已过期" : "历史同步请求时间戳无效",
          },
          sendBinding,
        );
        if (typeof queueId === "number") boundClient.ack([queueId]);
        return;
      }
      if (incomingRuntime) {
        if (incomingRuntime.sessionId === hp.sessionId && incomingRuntime.requesterDeviceId === fromDeviceId) {
          if (typeof queueId === "number") boundClient.ack([queueId]);
          return;
        }
        void emitPayload(
          fromDeviceId,
          hp.sessionId,
          {
            v: 1,
            kind: "pigeon-history-reject",
            sessionId: hp.sessionId,
            fromDeviceId: myDeviceId,
            toDeviceId: fromDeviceId,
            reason: "busy",
            message: "对方设备正在处理另一项历史同步请求",
          },
          sendBinding,
        );
        if (typeof queueId === "number") boundClient.ack([queueId]);
        return;
      }

      const pairCode = deriveHistoryPairCode(myFpr, hp.sessionId, fromDeviceId, myDeviceId);
      // 先占位 runtime 并在占位时即启动到期计时器（P2-05），防止快照异常遗留隐形 busy 占位
      const placeholderRt: IncomingHistoryRuntime = {
        sessionId: hp.sessionId,
        requesterDeviceId: fromDeviceId,
        requesterName: hp.requesterName,
        pairCode,
        expiresAt: hp.expiresAt,
        phase: "awaiting_approval",
        batches: [],
        totalContacts: 0,
        totalGroups: 0,
        totalMessages: 0,
        omittedContacts: 0,
        omittedGroups: 0,
        omittedMessages: 0,
        truncatedByBatchCap: false,
        sentBatches: 0,
        expiryTimer: null,
        ackWaiters: new Map(),
        cancelled: false,
        client: boundClient,
        connGen: startConnGen,
        startEpoch,
        writeToken,
      };
      const remainMs = Math.max(0, hp.expiresAt - now());
      placeholderRt.expiryTimer = setTimeout(() => {
        if (incomingRuntime !== placeholderRt || placeholderRt.phase !== "awaiting_approval") return;
        teardownIncoming(placeholderRt);
        ui.setIncomingState((prev) =>
          prev && prev.sessionId === placeholderRt.sessionId ? { ...prev, phase: "error", error: "同步请求已过期" } : prev,
        );
        void emitPayload(
          placeholderRt.requesterDeviceId,
          placeholderRt.sessionId,
          {
            v: 1,
            kind: "pigeon-history-reject",
            sessionId: placeholderRt.sessionId,
            fromDeviceId: myDeviceId,
            toDeviceId: placeholderRt.requesterDeviceId,
            reason: "expired",
            message: "确认超时，同步请求已过期",
          },
          sendBinding,
        );
      }, remainMs);
      incomingRuntime = placeholderRt;

      let snap: HistorySnapshotResult | null = null;
      let snapError = false;
      try {
        snap = await buildSnapshot(hp.sessionId, fromDeviceId, myDeviceId, () => {
          return isCurrent() && incomingRuntime === placeholderRt && !placeholderRt.cancelled;
        });
      } catch {
        snapError = true;
      }
      if (!isCurrent() || incomingRuntime !== placeholderRt || placeholderRt.cancelled) {
        if (placeholderRt.expiryTimer) {
          clearTimeout(placeholderRt.expiryTimer);
          placeholderRt.expiryTimer = null;
        }
        if (incomingRuntime === placeholderRt) {
          incomingRuntime = null;
        }
        return;
      }
      if (snapError || !snap) {
        teardownIncoming(placeholderRt);
        void emitPayload(
          fromDeviceId,
          hp.sessionId,
          {
            v: 1,
            kind: "pigeon-history-reject",
            sessionId: hp.sessionId,
            fromDeviceId: myDeviceId,
            toDeviceId: fromDeviceId,
            reason: "error",
            message: "读取本机历史快照失败",
          },
          sendBinding,
        );
        if (typeof queueId === "number") boundClient.ack([queueId]);
        return;
      }

      placeholderRt.batches = snap.batches;
      placeholderRt.totalContacts = snap.totalContacts;
      placeholderRt.totalGroups = snap.totalGroups;
      placeholderRt.totalMessages = snap.totalMessages;
      placeholderRt.omittedContacts = snap.omittedContacts;
      placeholderRt.omittedGroups = snap.omittedGroups;
      placeholderRt.omittedMessages = snap.omittedMessages;
      placeholderRt.truncatedByBatchCap = snap.truncatedByBatchCap;

      ui.setIncomingState({
        sessionId: hp.sessionId,
        requesterDeviceId: fromDeviceId,
        requesterName: hp.requesterName,
        pairCode,
        expiresAt: hp.expiresAt,
        phase: "awaiting_approval",
        totalBatches: snap.batches.length,
        sentBatches: 0,
        totalContacts: snap.totalContacts,
        totalGroups: snap.totalGroups,
        totalMessages: snap.totalMessages,
        omittedContacts: snap.omittedContacts,
        omittedGroups: snap.omittedGroups,
        omittedMessages: snap.omittedMessages,
        truncatedByBatchCap: snap.truncatedByBatchCap,
        deliveryState: "pending",
        error: null,
      });
      if (typeof queueId === "number") boundClient.ack([queueId]);
      return;
    }

    if (hp.kind === "pigeon-history-accept") {
      const rt = outgoingRuntime;
      if (!rt || rt.sessionId !== hp.sessionId || rt.targetDeviceId !== fromDeviceId || rt.phase !== "awaiting_approval") {
        if (typeof queueId === "number") boundClient.ack([queueId]);
        return;
      }
      if (rt.expiryTimer) {
        clearTimeout(rt.expiryTimer);
        rt.expiryTimer = null;
      }
      rt.phase = "receiving";
      // P2-06: 冻结首个已宣布总批数（含 0 批），后续任何 batch/done 若不一致一律拒绝
      rt.totalBatches = hp.totalBatches;
      rt.totalContacts = hp.totalContacts;
      rt.totalGroups = hp.totalGroups;
      rt.totalMessages = hp.totalMessages;
      rt.omittedContacts = hp.omittedContacts ?? 0;
      rt.omittedGroups = hp.omittedGroups ?? 0;
      rt.omittedMessages = hp.omittedMessages ?? 0;
      rt.truncatedByBatchCap = Boolean(hp.truncatedByBatchCap);
      armReceiveIdleTimer(rt);
      ui.setOutgoingState((prev) =>
        prev && prev.sessionId === rt.sessionId
          ? {
              ...prev,
              phase: "receiving",
              totalBatches: hp.totalBatches,
              totalContacts: hp.totalContacts,
              totalGroups: hp.totalGroups,
              totalMessages: hp.totalMessages,
              omittedContacts: rt.omittedContacts,
              omittedGroups: rt.omittedGroups,
              omittedMessages: rt.omittedMessages,
              truncatedByBatchCap: rt.truncatedByBatchCap,
              error: null,
            }
          : prev,
      );
      if (typeof queueId === "number") boundClient.ack([queueId]);
      return;
    }

    if (hp.kind === "pigeon-history-reject") {
      const rt = outgoingRuntime;
      if (!rt || rt.sessionId !== hp.sessionId || rt.targetDeviceId !== fromDeviceId) {
        if (typeof queueId === "number") boundClient.ack([queueId]);
        return;
      }
      clearPendingSends({ sessionId: rt.sessionId, role: "requester" }, "history_sync_rejected");
      teardownOutgoing(rt);
      const msgMap: Record<HistoryRejectReason, string> = {
        denied: "对方设备已拒绝历史同步请求",
        busy: "对方设备正在处理另一项历史同步请求",
        expired: "历史同步请求已过期",
        cancelled: "对方设备已取消历史同步",
        error: hp.message || "对方设备无法完成历史同步",
      };
      ui.setOutgoingState((prev) =>
        prev && prev.sessionId === rt.sessionId
          ? { ...prev, phase: "rejected", error: msgMap[hp.reason] || hp.message || "同步请求未获通过" }
          : prev,
      );
      if (typeof queueId === "number") boundClient.ack([queueId]);
      return;
    }

    if (hp.kind === "pigeon-history-cancel") {
      const inc = incomingRuntime;
      if (inc && inc.sessionId === hp.sessionId && inc.requesterDeviceId === fromDeviceId) {
        clearPendingSends({ sessionId: inc.sessionId, role: "responder" }, "history_sync_cancelled");
        teardownIncoming(inc, "history_sync_cancelled");
        ui.setIncomingState((prev) =>
          prev && prev.sessionId === inc.sessionId
            ? { ...prev, phase: "cancelled", error: hp.reason || "对方设备已取消同步" }
            : prev,
        );
      }
      const out = outgoingRuntime;
      if (out && out.sessionId === hp.sessionId && out.targetDeviceId === fromDeviceId) {
        clearPendingSends({ sessionId: out.sessionId, role: "requester" }, "history_sync_cancelled");
        teardownOutgoing(out);
        ui.setOutgoingState((prev) =>
          prev && prev.sessionId === out.sessionId
            ? { ...prev, phase: "cancelled", error: hp.reason || "对方设备已取消同步" }
            : prev,
        );
      }
      if (typeof queueId === "number") boundClient.ack([queueId]);
      return;
    }

    if (hp.kind === "pigeon-history-batch-ack") {
      const inc = incomingRuntime;
      if (inc && inc.sessionId === hp.sessionId && inc.requesterDeviceId === fromDeviceId) {
        const waiter = inc.ackWaiters.get(hp.batchIdx);
        if (waiter) {
          clearTimeout(waiter.timer);
          inc.ackWaiters.delete(hp.batchIdx);
          waiter.resolve();
        }
      }
      if (typeof queueId === "number") boundClient.ack([queueId]);
      return;
    }

    if (hp.kind === "pigeon-history-batch") {
      const rt = outgoingRuntime;
      if (
        !rt ||
        rt.sessionId !== hp.sessionId ||
        rt.targetDeviceId !== fromDeviceId ||
        (rt.phase !== "receiving" && rt.phase !== "awaiting_approval")
      ) {
        if (typeof queueId === "number") boundClient.ack([queueId]);
        return;
      }
      const isRtCurrent = () => isCurrent() && outgoingRuntime === rt && !rt.cancelled;

      rt.batchQueue = rt.batchQueue
        .then(async () => {
          if (!isRtCurrent()) return;
          if (rt.phase === "awaiting_approval") {
            rt.phase = "receiving";
          }
          // P2-06: 仅当 totalBatches 仍为 null 时冻结为首个合法批总数；一旦冻结（含 0）则严格拒绝不一致的批次
          if (rt.totalBatches === null) {
            rt.totalBatches = hp.totalBatches;
          } else if (hp.totalBatches !== rt.totalBatches) {
            if (typeof queueId === "number") boundClient.ack([queueId]);
            return;
          }
          if (hp.batchIdx < 0 || hp.batchIdx >= rt.totalBatches) {
            if (typeof queueId === "number") boundClient.ack([queueId]);
            return;
          }
          // 重复批次幂等处理：直接重发 batch-ack 与 ACK queueId，不重复落库
          if (rt.receivedBatchIdxs.has(hp.batchIdx)) {
            await emitPayload(
              fromDeviceId,
              rt.sessionId,
              {
                v: 1,
                kind: "pigeon-history-batch-ack",
                sessionId: rt.sessionId,
                fromDeviceId: myDeviceId,
                toDeviceId: fromDeviceId,
                batchIdx: hp.batchIdx,
              },
              { ...sendBinding, isStillValid: isRtCurrent },
            );
            if (isRtCurrent() && typeof queueId === "number") boundClient.ack([queueId]);
            return;
          }
          if (rt.expiryTimer) {
            clearTimeout(rt.expiryTimer);
            rt.expiryTimer = null;
          }

          let addedContacts = 0;
          let skippedContacts = 0;
          let failedContacts = 0;
          let addedGroups = 0;
          let skippedGroups = 0;
          let failedGroups = 0;
          let addedMessages = 0;
          let skippedMessages = 0;
          let skippedIncompatibleMessages = 0;
          let failedMessages = 0;
          const batchSyncedMessageIds: number[] = [];
          const touchedContactFprs = new Set<string>();

          try {
            // 1. P1-07 & P1-09: 按指纹共享互斥锁安全合并联系人（绝不降级 BundleV2 或覆盖 PQ 锚点，绝不降级 verified）
            for (const c of hp.contacts ?? []) {
              if (!isRtCurrent()) return;
              if (c.fingerprint === myFpr) {
                skippedContacts += 1;
                continue;
              }
              const insp = inspectKeyMaterial(c.publicKey);
              if (insp.kind === "empty" || insp.kind === "invalid") {
                skippedContacts += 1;
                failedContacts += 1;
                continue;
              }
              if (insp.kind === "bundle-v2") {
                const check = await verifyBundleIntegrity(insp.bundle, {
                  expectedFpr: c.fingerprint,
                  requirePgpSig: true,
                });
                if (!isRtCurrent()) return;
                if (!check.ok) {
                  skippedContacts += 1;
                  failedContacts += 1;
                  continue;
                }
              } else {
                const info = await session.inspectPgpPublicKey(insp.pgpArmor).catch(() => null);
                if (!isRtCurrent()) return;
                if (!info || normalizeFpr(info.fingerprint) !== c.fingerprint) {
                  skippedContacts += 1;
                  failedContacts += 1;
                  continue;
                }
              }

              await storage.withContactFprLock(c.fingerprint, async () => {
                if (!isRtCurrent()) return;
                let contactOutcome: {
                  kind: "added" | "updated" | "skipped" | "failed";
                  contact?: Contact;
                  keyUpgraded?: boolean;
                } = { kind: "skipped" };

                // P1-06: 与本机操作/实时镜像保持同一锁序（指纹锁 -> 时钟锁），尊重删除墓碑与较新核验决策，单事务原子提交联系人+时钟
                await storage.withContactClockWriteLock(async () => {
                  if (!isRtCurrent()) return;
                  const freshContacts = await storage.contactsList();
                  if (!isRtCurrent()) return;
                  const existing = freshContacts.find((x) => normalizeFpr(x.fingerprint) === c.fingerprint);
                  const clockMap = storage.getContactClockMap();
                  const clockRec = clockMap.get(c.fingerprint);
                  const localRev = clockRec ? Math.max(clockRec.lastUpdatedAt, clockRec.deletedAt ?? 0) : 0;

                  if (!existing) {
                    // P1-06: 尊重本地删除墓碑——缺少可比较修订时间或修订不晚于 deletedAt 的历史记录绝不复活已删联系人
                    if (clockRec?.deletedAt && (c.updatedAt === undefined || c.updatedAt <= clockRec.deletedAt)) {
                      contactOutcome = { kind: "skipped" };
                      return;
                    }
                    // 绝不以 createdAt 冒充编辑修订时间：有显式 updatedAt 时取 max(localRev, updatedAt)，旧版缺失时保留 localRev（新联系人记 0）
                    const nextClockTs = c.updatedAt !== undefined ? Math.max(localRev, c.updatedAt) : localRev;
                    const candidateClock = new Map(clockMap);
                    candidateClock.set(c.fingerprint, { lastUpdatedAt: nextClockTs });
                    const clockEntry = await storage.buildEncryptedContactClockEntry(candidateClock, {
                      startEpoch,
                      wsEpoch,
                      writeToken,
                    });
                    if (!isRtCurrent()) return;
                    const created = await storage.contactAdd(
                      {
                        name: c.name,
                        publicKey: c.publicKey,
                        fingerprint: c.fingerprint,
                        verified: c.verified,
                        createdAt: c.createdAt,
                      },
                      wsEpoch || undefined,
                      writeToken ?? undefined,
                      clockEntry,
                    );
                    if (!isRtCurrent()) return;
                    storage.setContactClockMap(candidateClock);
                    contactOutcome = { kind: "added", contact: created };
                    return;
                  }

                  const existingInsp = inspectKeyMaterial(existing.publicKey);
                  let nextPub = existing.publicKey;
                  let keyRejected = false;
                  let keyUpgraded = false;
                  if (existingInsp.kind === "bundle-v2") {
                    if (insp.kind !== "bundle-v2") {
                      // 绝不从 BundleV2 降级为经典 PGP
                      keyRejected = true;
                    } else {
                      const oldAnchor = pqIdentityAnchor(existingInsp.bundle);
                      const newAnchor = pqIdentityAnchor(insp.bundle);
                      if (oldAnchor !== newAnchor) {
                        // 绝不静默覆盖不一致的 PQ 身份锚
                        keyRejected = true;
                      } else if ((insp.bundle.gen ?? 1) > (existingInsp.bundle.gen ?? 1)) {
                        nextPub = c.publicKey;
                        keyUpgraded = true;
                      }
                    }
                  } else if (insp.kind === "bundle-v2") {
                    nextPub = c.publicKey;
                    keyUpgraded = true;
                  }
                  if (keyRejected) {
                    contactOutcome = { kind: "failed" };
                    return;
                  }

                  // P1-06: 仅当历史快照携带严格更新的修订时间（c.updatedAt > localRev）时，才应用历史中的 verified/name 变更；
                  // 缺失修订时间（旧版快照）或较旧修订（<= localRev）严禁以逻辑 OR 覆盖本地最新核验与备注决策！
                  const historyIsStrictlyNewer = c.updatedAt !== undefined && c.updatedAt > localRev;
                  const nextVerified = historyIsStrictlyNewer ? c.verified : existing.verified;
                  const nextName = historyIsStrictlyNewer && c.name.trim() ? c.name.trim() : existing.name;
                  const nextClockTs = historyIsStrictlyNewer ? c.updatedAt! : localRev;
                  const fieldsChanged =
                    nextPub !== existing.publicKey ||
                    nextVerified !== existing.verified ||
                    nextName !== existing.name;

                  if (fieldsChanged) {
                    const candidateClock = new Map(clockMap);
                    candidateClock.set(c.fingerprint, { lastUpdatedAt: nextClockTs });
                    const clockEntry = await storage.buildEncryptedContactClockEntry(candidateClock, {
                      startEpoch,
                      wsEpoch,
                      writeToken,
                    });
                    if (!isRtCurrent()) return;
                    const updated: Contact = {
                      ...existing,
                      name: nextName,
                      publicKey: nextPub,
                      verified: nextVerified,
                    };
                    const saved = await storage.contactUpdate(
                      updated,
                      wsEpoch || undefined,
                      writeToken ?? undefined,
                      clockEntry,
                    );
                    if (!isRtCurrent()) return;
                    storage.setContactClockMap(candidateClock);
                    contactOutcome = { kind: "updated", contact: saved, keyUpgraded };
                  } else if (historyIsStrictlyNewer && nextClockTs > localRev) {
                    const candidateClock = new Map(clockMap);
                    candidateClock.set(c.fingerprint, { lastUpdatedAt: nextClockTs });
                    const clockEntry = await storage.buildEncryptedContactClockEntry(candidateClock, {
                      startEpoch,
                      wsEpoch,
                      writeToken,
                    });
                    if (!isRtCurrent()) return;
                    await storage.settingsSet(
                      clockEntry.key,
                      clockEntry.value,
                      wsEpoch || undefined,
                      writeToken ?? undefined,
                    );
                    if (!isRtCurrent()) return;
                    storage.setContactClockMap(candidateClock);
                    contactOutcome = { kind: "skipped" };
                  } else {
                    contactOutcome = { kind: "skipped" };
                  }
                });

                if (!isRtCurrent()) return;
                if (contactOutcome.kind === "added" && contactOutcome.contact) {
                  const created = contactOutcome.contact;
                  const curContacts = ui.getContacts();
                  if (!curContacts.some((x) => x.id === created.id)) {
                    ui.setContacts([...curContacts, created]);
                    addedContacts += 1;
                  } else {
                    skippedContacts += 1;
                  }
                  ui.ensureMessageBucket(String(created.id));
                  touchedContactFprs.add(c.fingerprint);
                } else if (contactOutcome.kind === "updated" && contactOutcome.contact) {
                  const saved = contactOutcome.contact;
                  ui.setContacts(ui.getContacts().map((x) => (x.id === saved.id ? saved : x)));
                  addedContacts += 1;
                  if (contactOutcome.keyUpgraded) touchedContactFprs.add(c.fingerprint);
                } else if (contactOutcome.kind === "failed") {
                  skippedContacts += 1;
                  failedContacts += 1;
                } else {
                  skippedContacts += 1;
                }
              });
            }

            // 2. P1-02 & P1-03: 合并私人中继群组（排除 pigeon-room 群；绝不将历史成员并入已有实时群成员；
            //    历史新建群将 membershipUnverified=true 与群记录同事务原子写入 DB，待实时 group_state 到达前禁止群发）
            for (const g of hp.groups ?? []) {
              if (!isRtCurrent()) return;
              if (storage.isRoomBoundGroupId(g.id)) {
                skippedGroups += 1;
                continue;
              }
              const existing = ui.getGroups().find((x) => x.id.toLowerCase() === g.id.toLowerCase());
              if (!existing) {
                const created = await storage.groupUpsert(
                  {
                    id: g.id,
                    name: g.name,
                    creator: g.creator,
                    members: g.members,
                    membershipUnverified: true,
                    createdAt: g.createdAt,
                  },
                  wsEpoch || undefined,
                  writeToken ?? undefined,
                );
                if (!isRtCurrent()) return;
                const curGroups = ui.getGroups();
                if (!curGroups.some((x) => x.id.toLowerCase() === created.id.toLowerCase())) {
                  const nextGroups = [...curGroups, created];
                  ui.setGroups(nextGroups);
                  ui.syncUnverifiedGroupIds(nextGroups);
                }
                ui.ensureMessageBucket(created.id);
                addedGroups += 1;
              } else {
                skippedGroups += 1;
              }
              // P1-03: 已有群组保持当前权威 members 不变，严禁将历史快照里的已退群成员并回！
            }

            // 3. P1-02 & P1-10 & I-4 & R3-4: 排除独立房间消息、未确认交付出站控制动作、以及显式指向已知独立房间原文的跨通道控制行
            const importedByWmConvKey = new Map<string, Message[]>();
            const batchRoomOriginKeysByPeer = new Map<string, Set<string>>();
            const batchRoomOriginKeysByGroup = new Map<string, Set<string>>();
            for (const cand of hp.messages ?? []) {
              if (cand.channel !== "room" || !cand.msgId?.trim()) continue;
              if (cand.targetType === "dm" && cand.peerFpr) {
                const peerKey = normalizeFpr(cand.peerFpr);
                const sender = normalizeFpr(cand.senderFpr || (cand.direction === "out" ? myFpr : peerKey));
                if (HEX_FPR_RE.test(sender)) {
                  let set = batchRoomOriginKeysByPeer.get(peerKey);
                  if (!set) {
                    set = new Set();
                    batchRoomOriginKeysByPeer.set(peerKey, set);
                  }
                  set.add(`${sender}/${cand.msgId.trim()}`);
                }
              } else if (cand.targetType === "group" && cand.groupId) {
                const gidKey = cand.groupId.toLowerCase();
                const sender = normalizeFpr(cand.senderFpr || (cand.direction === "out" ? myFpr : ""));
                if (HEX_FPR_RE.test(sender)) {
                  let set = batchRoomOriginKeysByGroup.get(gidKey);
                  if (!set) {
                    set = new Set();
                    batchRoomOriginKeysByGroup.set(gidKey, set);
                  }
                  set.add(`${sender}/${cand.msgId.trim()}`);
                }
              }
            }
            const localRoomOriginKeysByContactId = new Map<number, Set<string>>();
            const localRoomOriginKeysByGroupId = new Map<string, Set<string>>();
            const getLocalRoomOriginKeysForContact = async (contactId: number, peerFprNorm: string): Promise<Set<string>> => {
              const cached = localRoomOriginKeysByContactId.get(contactId);
              if (cached) return cached;
              const set = new Set<string>();
              const existingRows = await storage.messagesList(contactId);
              for (const row of existingRows) {
                if (row.channel !== "room" || !row.msgId?.trim()) continue;
                const sender = normalizeFpr(row.senderFpr || (row.direction === "out" ? myFpr : peerFprNorm));
                if (HEX_FPR_RE.test(sender)) set.add(`${sender}/${row.msgId.trim()}`);
              }
              localRoomOriginKeysByContactId.set(contactId, set);
              return set;
            };
            const getLocalRoomOriginKeysForGroup = async (groupId: string): Promise<Set<string>> => {
              const cached = localRoomOriginKeysByGroupId.get(groupId);
              if (cached) return cached;
              const set = new Set<string>();
              const existingRows = await storage.messagesListByGroup(groupId);
              for (const row of existingRows) {
                if (row.channel !== "room" || !row.msgId?.trim()) continue;
                const sender = normalizeFpr(row.senderFpr || (row.direction === "out" ? myFpr : ""));
                if (HEX_FPR_RE.test(sender)) set.add(`${sender}/${row.msgId.trim()}`);
              }
              localRoomOriginKeysByGroupId.set(groupId, set);
              return set;
            };
            for (const m of hp.messages ?? []) {
              if (!isRtCurrent()) return;
              if (m.channel === "room") {
                skippedMessages += 1;
                continue;
              }
              if (m.direction === "out" && m.status === "sending") {
                skippedMessages += 1;
                continue;
              }
              if (isUnconfirmedOutboundControl({ direction: m.direction, status: m.status, body: m.body })) {
                skippedMessages += 1;
                continue;
              }
              // R8-4: 兼容未升级旧机发来的旧协议批次——按条以显式写入契约预检，
              // 遇到旧版 out+queued+channel=null 等非法遗留组合时按条安全跳过并准确计数，
              // 绝不猜测为 relay、绝不伪装为 sent、也绝不因单条记录阻断整批导入与 ACK！
              const incomingContract = validateMessageAddContract({
                direction: m.direction,
                channel: m.channel ?? null,
                status: m.status,
                endpointId: null,
              });
              if (!incomingContract.ok) {
                skippedMessages += 1;
                skippedIncompatibleMessages += 1;
                continue;
              }
              let targetContactId: number | null = null;
              let targetGroupId: string | null = null;
              let msgKey = "";
              let convKey = "";
              const incomingControlAct = isControlMessage(m.body) ? parseMessageAction(m.body) : null;
              if (m.targetType === "dm" && m.peerFpr) {
                // P1-02: 若接收端已将此联系人绑定独立房间私聊，则保守拒绝非显式 relay 渠道的模糊历史消息
                if (storage.isRoomBoundDmFpr(m.peerFpr) && m.channel !== "relay") {
                  skippedMessages += 1;
                  continue;
                }
                const peer = ui.getContacts().find((c) => normalizeFpr(c.fingerprint) === m.peerFpr);
                if (!peer) {
                  skippedMessages += 1;
                  failedMessages += 1;
                  continue;
                }
                // R3-4: 禁止将显式 relay 控制行（edit/recall/reaction）导入到本地已知独立房间原文（含本地 DB 与同批载荷）
                if (incomingControlAct && incomingControlAct.type !== "reply") {
                  const targetKey = `${incomingControlAct.targetSender.toLowerCase()}/${incomingControlAct.targetMsgId}`;
                  const batchSet = batchRoomOriginKeysByPeer.get(normalizeFpr(m.peerFpr));
                  const localSet = await getLocalRoomOriginKeysForContact(peer.id, normalizeFpr(m.peerFpr));
                  if (!isRtCurrent()) return;
                  if (batchSet?.has(targetKey) || localSet.has(targetKey)) {
                    skippedMessages += 1;
                    continue;
                  }
                }
                targetContactId = peer.id;
                msgKey = String(peer.id);
                convKey = `c:${peer.id}`;
              } else if (m.targetType === "group" && m.groupId) {
                if (storage.isRoomBoundGroupId(m.groupId)) {
                  skippedMessages += 1;
                  continue;
                }
                const grp = ui.getGroups().find((g) => g.id.toLowerCase() === m.groupId!.toLowerCase());
                if (!grp) {
                  skippedMessages += 1;
                  failedMessages += 1;
                  continue;
                }
                if (incomingControlAct && incomingControlAct.type !== "reply") {
                  const targetKey = `${incomingControlAct.targetSender.toLowerCase()}/${incomingControlAct.targetMsgId}`;
                  const batchSet = batchRoomOriginKeysByGroup.get(grp.id.toLowerCase());
                  const localSet = await getLocalRoomOriginKeysForGroup(grp.id);
                  if (!isRtCurrent()) return;
                  if (batchSet?.has(targetKey) || localSet.has(targetKey)) {
                    skippedMessages += 1;
                    continue;
                  }
                }
                targetGroupId = grp.id;
                msgKey = grp.id;
                convKey = `g:${grp.id}`;
              } else {
                skippedMessages += 1;
                failedMessages += 1;
                continue;
              }

              let plainBody = m.body;
              const att = parseAttachmentMessage(m.body);
              if (att) {
                const effectiveSenderFpr = m.direction === "out" ? myFpr : normalizeFpr(m.senderFpr);
                const localStorageId = deriveLocalStorageId(effectiveSenderFpr, att.fileId, {
                  conversationKey: convKey,
                });
                plainBody = encodeAttachmentMessage({
                  fileId: att.fileId,
                  name: att.name,
                  mime: att.mime,
                  size: att.size,
                  sha256: att.sha256,
                  totalChunks: att.totalChunks,
                  ...(att.caption ? { caption: att.caption } : {}),
                  ...(att.cancelled ? { cancelled: true } : {}),
                  storageId: localStorageId,
                  syncedFromOtherDevice: true,
                  ...(att.syncOriginDeviceId ? { syncOriginDeviceId: att.syncOriginDeviceId } : {}),
                });
              }

              const encBody = await session.encryptMessageBody(plainBody);
              if (!isRtCurrent()) return;
              const insertRes = await storage.messageAddIfAbsent(
                {
                  contactId: targetContactId,
                  groupId: targetGroupId,
                  direction: m.direction,
                  body: encBody,
                  msgId: m.msgId,
                  blocks: [],
                  signatureOk: m.signatureOk,
                  status: m.status,
                  senderFpr: m.senderFpr,
                  // P1-02: 保留缺失通道为 null，严禁将来源不明的遗留历史记录伪造标记为 "relay"
                  channel: m.channel ?? null,
                  createdAt: m.createdAt,
                },
                wsEpoch || undefined,
                writeToken ?? undefined,
              );
              if (!isRtCurrent()) return;
              if (insertRes.inserted) {
                const insertedMsg = { ...insertRes.message, body: plainBody };
                ui.markHistorySyncedMessageId(insertedMsg.id);
                const wmConvKey = targetGroupId
                  ? `group:${targetGroupId}`
                  : targetContactId !== null
                    ? `chat:${targetContactId}`
                    : null;
                if (wmConvKey) {
                  const bucket = importedByWmConvKey.get(wmConvKey) ?? [];
                  bucket.push(insertedMsg);
                  importedByWmConvKey.set(wmConvKey, bucket);
                }
                ui.insertMessageSorted(msgKey, insertedMsg);
                batchSyncedMessageIds.push(insertedMsg.id);
                addedMessages += 1;
              } else {
                skippedMessages += 1;
              }
            }

            // P2-03: 同步导入的历史批次单调推进基线已读水位（不倒退更高水位、不清除既有回填未读、不误吞更新的实时/排队未读）
            if (importedByWmConvKey.size > 0 && isRtCurrent()) {
              let wmChanged = false;
              const nextWmMap: ReadWatermarkMap = { ...storage.getReadWatermarks() };
              for (const [wmConvKey, importedMsgs] of importedByWmConvKey.entries()) {
                const batchMax = watermarkForMessages(importedMsgs);
                const prev = nextWmMap[wmConvKey];
                const merged = maxWatermark(prev, batchMax, { preserveBackfilled: true });
                if (!watermarksEqual(prev, merged)) {
                  nextWmMap[wmConvKey] = merged;
                  wmChanged = true;
                }
              }
              if (wmChanged) {
                storage.commitReadWatermarks(nextWmMap, { startEpoch, wsEpoch, writeToken });
              }
            }
          } catch (err) {
            // 落库失败绝不发送 batch-ack 或 ACK queueId，以免中继提前删除未落盘批次
            if (!isRtCurrent()) return;
            clearPendingSends({ sessionId: rt.sessionId, role: "requester" }, "history_batch_write_failed");
            teardownOutgoing(rt);
            const errMsg = err instanceof Error ? err.message : "写入历史记录失败";
            ui.setOutgoingState((prev) =>
              prev && prev.sessionId === rt.sessionId
                ? { ...prev, phase: "error", error: `导入第 ${hp.batchIdx + 1} 批失败：${errMsg}` }
                : prev,
            );
            return;
          }

          if (!isRtCurrent()) return;
          // P2-04: 历史导入新增或升级联系人后，立即唤醒暂存的待补钥中继/同步入站消息（绝不赋予历史群成员权威）
          for (const fpr of touchedContactFprs) {
            ui.drainPendingForContact(fpr);
          }

          rt.receivedBatchIdxs.add(hp.batchIdx);
          rt.importedContacts += addedContacts;
          rt.skippedContacts += skippedContacts;
          rt.failedContacts += failedContacts;
          rt.importedGroups += addedGroups;
          rt.skippedGroups += skippedGroups;
          rt.failedGroups += failedGroups;
          rt.importedMessages += addedMessages;
          rt.skippedMessages += skippedMessages;
          rt.skippedIncompatibleMessages += skippedIncompatibleMessages;
          rt.failedMessages += failedMessages;
          for (let idx = 0; idx < batchSyncedMessageIds.length; idx += 1) {
            rt.syncedMessageIds.push(batchSyncedMessageIds[idx]);
          }

          const isComplete =
            rt.donePayload !== null &&
            rt.totalBatches !== null &&
            rt.donePayload.totalBatches === rt.totalBatches &&
            hasExactBatchIndexSet(rt.receivedBatchIdxs, rt.totalBatches);
          const expectedTotal = rt.totalBatches ?? hp.totalBatches;
          if (isComplete) {
            teardownOutgoing(rt);
          } else {
            armReceiveIdleTimer(rt);
          }
          ui.setOutgoingState((prev) =>
            prev && prev.sessionId === rt.sessionId
              ? {
                  ...prev,
                  phase: isComplete ? "done" : "receiving",
                  receivedBatches: rt.receivedBatchIdxs.size,
                  totalBatches: expectedTotal,
                  importedContacts: rt.importedContacts,
                  skippedContacts: rt.skippedContacts,
                  failedContacts: rt.failedContacts,
                  importedGroups: rt.importedGroups,
                  skippedGroups: rt.skippedGroups,
                  failedGroups: rt.failedGroups,
                  importedMessages: rt.importedMessages,
                  skippedMessages: rt.skippedMessages,
                  skippedIncompatibleMessages: rt.skippedIncompatibleMessages,
                  failedMessages: rt.failedMessages,
                  ...(isComplete ? { syncedMessageIds: rt.syncedMessageIds } : {}),
                  error: null,
                }
              : prev,
          );

          await emitPayload(
            fromDeviceId,
            rt.sessionId,
            {
              v: 1,
              kind: "pigeon-history-batch-ack",
              sessionId: rt.sessionId,
              fromDeviceId: myDeviceId,
              toDeviceId: fromDeviceId,
              batchIdx: hp.batchIdx,
            },
            { ...sendBinding, isStillValid: isCurrent },
          );
          if (isComplete) {
            await emitPayload(
              fromDeviceId,
              rt.sessionId,
              {
                v: 1,
                kind: "pigeon-history-done-ack",
                sessionId: rt.sessionId,
                fromDeviceId: myDeviceId,
                toDeviceId: fromDeviceId,
                totalBatches: expectedTotal,
              },
              { ...sendBinding, isStillValid: isCurrent },
            );
          }
          // 严格在全部本地 DB 落盘成功后才向中继 ACK 以立即删除该批次
          if (isCurrent() && typeof queueId === "number") boundClient.ack([queueId]);
        })
        .catch(() => {});
      return;
    }

    if (hp.kind === "pigeon-history-done") {
      const rt = outgoingRuntime;
      if (!rt || rt.sessionId !== hp.sessionId || rt.targetDeviceId !== fromDeviceId) {
        if (typeof queueId === "number") boundClient.ack([queueId]);
        return;
      }
      const isRtCurrent = () => isCurrent() && outgoingRuntime === rt && !rt.cancelled;
      rt.batchQueue = rt.batchQueue
        .then(async () => {
          if (!isRtCurrent()) return;
          // P2-06: 一旦 accept 或 batch 已冻结总批数（含 0），严格拒绝任何不一致的 done.totalBatches
          if (rt.totalBatches !== null && hp.totalBatches !== rt.totalBatches) {
            if (typeof queueId === "number") boundClient.ack([queueId]);
            return;
          }
          rt.donePayload = hp;
          rt.totalBatches = hp.totalBatches;
          rt.totalContacts = hp.totalContacts;
          rt.totalGroups = hp.totalGroups;
          rt.totalMessages = hp.totalMessages;
          if (hp.omittedContacts !== undefined) rt.omittedContacts = hp.omittedContacts;
          if (hp.omittedGroups !== undefined) rt.omittedGroups = hp.omittedGroups;
          if (hp.omittedMessages !== undefined) rt.omittedMessages = hp.omittedMessages;
          if (hp.truncatedByBatchCap !== undefined) rt.truncatedByBatchCap = hp.truncatedByBatchCap;
          const isComplete = hasExactBatchIndexSet(rt.receivedBatchIdxs, hp.totalBatches);
          if (isComplete) {
            teardownOutgoing(rt);
          }
          ui.setOutgoingState((prev) =>
            prev && prev.sessionId === rt.sessionId
              ? {
                  ...prev,
                  phase: isComplete ? "done" : "receiving",
                  totalBatches: hp.totalBatches,
                  totalContacts: hp.totalContacts,
                  totalGroups: hp.totalGroups,
                  totalMessages: hp.totalMessages,
                  omittedContacts: rt.omittedContacts,
                  omittedGroups: rt.omittedGroups,
                  omittedMessages: rt.omittedMessages,
                  truncatedByBatchCap: rt.truncatedByBatchCap,
                  receivedBatches: rt.receivedBatchIdxs.size,
                  importedContacts: rt.importedContacts,
                  skippedContacts: rt.skippedContacts,
                  failedContacts: rt.failedContacts,
                  importedGroups: rt.importedGroups,
                  skippedGroups: rt.skippedGroups,
                  failedGroups: rt.failedGroups,
                  importedMessages: rt.importedMessages,
                  skippedMessages: rt.skippedMessages,
                  skippedIncompatibleMessages: rt.skippedIncompatibleMessages,
                  failedMessages: rt.failedMessages,
                  ...(isComplete ? { syncedMessageIds: rt.syncedMessageIds } : {}),
                  error: null,
                }
              : prev,
          );
          if (isComplete) {
            await emitPayload(
              fromDeviceId,
              rt.sessionId,
              {
                v: 1,
                kind: "pigeon-history-done-ack",
                sessionId: rt.sessionId,
                fromDeviceId: myDeviceId,
                toDeviceId: fromDeviceId,
                totalBatches: hp.totalBatches,
              },
              { ...sendBinding, isStillValid: isCurrent },
            );
          }
          if (isCurrent() && typeof queueId === "number") boundClient.ack([queueId]);
        })
        .catch(() => {});
    }
  };

  const requestSync = async (targetDeviceId: string, targetDeviceName?: string): Promise<boolean> => {
    const relay = session.getRelay();
    const ident = session.getIdentity();
    const myFpr = normalizeFpr(ident.myFpr);
    const client = relay.client;
    if (!client || client.status !== "online") {
      ui.toast("请先连接私人中继", "error");
      return false;
    }
    if (!relay.deviceSyncEnabled) {
      ui.toast("当前私人中继暂不支持多端历史同步", "error");
      return false;
    }
    if (!myFpr || !ident.myDeviceId || !isValidDeviceId(targetDeviceId) || targetDeviceId === ident.myDeviceId) {
      ui.toast("请选择其他在线设备发起同步", "error");
      return false;
    }
    if (outgoingRuntime) {
      ui.toast("已有正在进行的历史同步任务", "info");
      return false;
    }
    const startEpoch = ident.startEpoch;
    const writeToken = ident.writeToken;
    const startConnGen = client.getConnectionGen();
    const sessionId = generateHistorySessionId();
    const pairCode = deriveHistoryPairCode(myFpr, sessionId, ident.myDeviceId, targetDeviceId);
    const createdAt = now();
    const expiresAt = createdAt + sessionTtlMs;
    const label = sanitizeDeviceName(targetDeviceName) || targetDeviceId.slice(0, 8);

    const rt: OutgoingHistoryRuntime = {
      sessionId,
      targetDeviceId,
      targetDeviceName: label,
      pairCode,
      expiresAt,
      phase: "awaiting_approval",
      totalBatches: null,
      receivedBatchIdxs: new Set(),
      donePayload: null,
      importedContacts: 0,
      skippedContacts: 0,
      failedContacts: 0,
      importedGroups: 0,
      skippedGroups: 0,
      failedGroups: 0,
      importedMessages: 0,
      skippedMessages: 0,
      skippedIncompatibleMessages: 0,
      failedMessages: 0,
      syncedMessageIds: [],
      totalContacts: 0,
      totalGroups: 0,
      totalMessages: 0,
      omittedContacts: 0,
      omittedGroups: 0,
      omittedMessages: 0,
      truncatedByBatchCap: false,
      expiryTimer: null,
      batchQueue: Promise.resolve(),
      cancelled: false,
      client,
      connGen: startConnGen,
      startEpoch,
      writeToken,
    };
    outgoingRuntime = rt;
    rt.expiryTimer = setTimeout(() => {
      if (outgoingRuntime !== rt || rt.phase !== "awaiting_approval") return;
      clearPendingSends({ sessionId: rt.sessionId, role: "requester" }, "history_sync_timeout");
      teardownOutgoing(rt);
      ui.setOutgoingState((prev) =>
        prev && prev.sessionId === rt.sessionId
          ? { ...prev, phase: "error", error: "等待对方设备确认超时，请重试" }
          : prev,
      );
    }, sessionTtlMs);

    ui.setOutgoingState({
      sessionId,
      targetDeviceId,
      targetDeviceName: label,
      pairCode,
      expiresAt,
      phase: "awaiting_approval",
      totalBatches: 0,
      receivedBatches: 0,
      importedContacts: 0,
      skippedContacts: 0,
      failedContacts: 0,
      importedGroups: 0,
      skippedGroups: 0,
      failedGroups: 0,
      importedMessages: 0,
      skippedMessages: 0,
      skippedIncompatibleMessages: 0,
      failedMessages: 0,
      totalContacts: 0,
      totalGroups: 0,
      totalMessages: 0,
      omittedContacts: 0,
      omittedGroups: 0,
      omittedMessages: 0,
      truncatedByBatchCap: false,
      error: null,
    });

    const isReqCurrent = () => outgoingRuntime === rt && !rt.cancelled;
    const sendRes = await emitPayload(
      targetDeviceId,
      sessionId,
      {
        v: 1,
        kind: "pigeon-history-req",
        sessionId,
        fromDeviceId: ident.myDeviceId,
        toDeviceId: targetDeviceId,
        requesterName: ident.myDeviceName || defaultDeviceName(),
        createdAt,
        expiresAt,
      },
      {
        client,
        connGen: startConnGen,
        startEpoch,
        writeToken,
        isStillValid: isReqCurrent,
        awaitRelayAck: { role: "requester" },
      },
    );
    if (!sendRes.ok) {
      if (outgoingRuntime === rt) {
        clearPendingSends({ sessionId, role: "requester" }, sendRes.error || "history_req_failed");
        teardownOutgoing(rt);
        ui.setOutgoingState((prev) =>
          prev && prev.sessionId === sessionId
            ? { ...prev, phase: "error", error: sendRes.error || "发送历史同步请求失败，请确认连接正常" }
            : prev,
        );
      }
      return false;
    }
    return true;
  };

  const rejectSync = async (reason: HistoryRejectReason = "denied", sessionId?: string): Promise<void> => {
    const inc = incomingRuntime;
    const myDeviceId = session.getIdentity().myDeviceId;
    if (!inc || inc.phase !== "awaiting_approval" || (sessionId !== undefined && inc.sessionId !== sessionId)) return;
    clearPendingSends({ sessionId: inc.sessionId, role: "responder" }, "history_sync_rejected");
    teardownIncoming(inc, "history_sync_rejected");
    ui.setIncomingState((prev) =>
      prev && prev.sessionId === inc.sessionId ? { ...prev, phase: "rejected", error: null } : prev,
    );
    if (myDeviceId) {
      await emitPayload(
        inc.requesterDeviceId,
        inc.sessionId,
        {
          v: 1,
          kind: "pigeon-history-reject",
          sessionId: inc.sessionId,
          fromDeviceId: myDeviceId,
          toDeviceId: inc.requesterDeviceId,
          reason,
        },
        { client: inc.client, connGen: inc.connGen, startEpoch: inc.startEpoch, writeToken: inc.writeToken },
      );
    }
  };

  const approveSync = async (sessionId?: string): Promise<void> => {
    const inc = incomingRuntime;
    if (sessionId !== undefined && inc?.sessionId !== sessionId) return;
    const myDeviceId = session.getIdentity().myDeviceId;
    if (!inc || inc.phase !== "awaiting_approval" || inc.cancelled || !myDeviceId) return;
    if (now() > inc.expiresAt) {
      await rejectSync("expired");
      return;
    }
    const isIncCurrent = () => {
      const liveIdent = session.getIdentity();
      const liveRelay = session.getRelay();
      return (
        incomingRuntime === inc &&
        !inc.cancelled &&
        liveIdent.startEpoch === inc.startEpoch &&
        liveIdent.writeToken === inc.writeToken &&
        liveRelay.client === inc.client &&
        inc.client.status === "online" &&
        inc.client.getConnectionGen() === inc.connGen
      );
    };
    if (!isIncCurrent()) return;

    if (inc.expiryTimer) {
      clearTimeout(inc.expiryTimer);
      inc.expiryTimer = null;
    }
    inc.phase = "sending";
    ui.setIncomingState((prev) =>
      prev && prev.sessionId === inc.sessionId ? { ...prev, phase: "sending", sentBatches: 0, error: null } : prev,
    );

    const sendBinding: HistorySyncSendBinding = {
      client: inc.client,
      connGen: inc.connGen,
      startEpoch: inc.startEpoch,
      writeToken: inc.writeToken,
      isStillValid: isIncCurrent,
      awaitRelayAck: { role: "responder" },
    };

    try {
      const acceptRes = await emitPayload(
        inc.requesterDeviceId,
        inc.sessionId,
        {
          v: 1,
          kind: "pigeon-history-accept",
          sessionId: inc.sessionId,
          fromDeviceId: myDeviceId,
          toDeviceId: inc.requesterDeviceId,
          totalBatches: inc.batches.length,
          totalContacts: inc.totalContacts,
          totalGroups: inc.totalGroups,
          totalMessages: inc.totalMessages,
          ...(inc.omittedContacts > 0 ? { omittedContacts: inc.omittedContacts } : {}),
          ...(inc.omittedGroups > 0 ? { omittedGroups: inc.omittedGroups } : {}),
          ...(inc.omittedMessages > 0 ? { omittedMessages: inc.omittedMessages } : {}),
          ...(inc.truncatedByBatchCap ? { truncatedByBatchCap: true } : {}),
        },
        sendBinding,
      );
      if (!acceptRes.ok) throw new Error(acceptRes.error || "发送确认消息失败");
      if (!isIncCurrent()) return;

      for (let i = 0; i < inc.batches.length; i += 1) {
        if (!isIncCurrent()) return;
        const batch = inc.batches[i];
        const ackPromise = new Promise<void>((resolve, reject) => {
          const timer = setTimeout(() => {
            inc.ackWaiters.delete(batch.batchIdx);
            reject(new Error(`第 ${batch.batchIdx + 1} 批等待确认超时`));
          }, batchAckTimeoutMs);
          inc.ackWaiters.set(batch.batchIdx, { resolve, reject, timer });
        });
        // P1-08: 立即挂载拒绝兜底，防止在 emitPayload 封装期间取消会话时触发 unhandledRejection
        ackPromise.catch(() => {});
        const sentRes = await emitPayload(inc.requesterDeviceId, inc.sessionId, batch, sendBinding);
        if (!sentRes.ok) {
          const w = inc.ackWaiters.get(batch.batchIdx);
          if (w) {
            clearTimeout(w.timer);
            inc.ackWaiters.delete(batch.batchIdx);
          }
          throw new Error(sentRes.error || `发送第 ${batch.batchIdx + 1} 批失败`);
        }
        await ackPromise;
        if (!isIncCurrent()) return;
        inc.sentBatches = i + 1;
        ui.setIncomingState((prev) =>
          prev && prev.sessionId === inc.sessionId ? { ...prev, sentBatches: inc.sentBatches } : prev,
        );
        if (i + 1 < inc.batches.length && batchPacingMs > 0) {
          await new Promise<void>((r) => setTimeout(r, batchPacingMs));
        }
      }

      if (!isIncCurrent()) return;
      // P1-16: 在派发 pigeon-history-done 之前预先绑定预期批次数、会话/连接与双向独立确认状态，
      // 确保即使接收端 done-ack 早于中继 sync_ack 到达也不会丢失，并严格拦截 totalBatches 不一致的确认帧
      clearAwaitingDoneAckResponder();
      const doneTracker: AwaitingDoneAckResponder = {
        sessionId: inc.sessionId,
        requesterDeviceId: inc.requesterDeviceId,
        expectedTotalBatches: inc.batches.length,
        relayDoneAccepted: false,
        receiverDoneConfirmed: false,
        client: inc.client,
        connGen: inc.connGen,
        timer: null,
      };
      doneTracker.timer = setTimeout(() => {
        clearAwaitingDoneAckResponder(doneTracker);
      }, receiveIdleTimeoutMs);
      awaitingDoneAckResponder = doneTracker;

      const doneRes = await emitPayload(
        inc.requesterDeviceId,
        inc.sessionId,
        {
          v: 1,
          kind: "pigeon-history-done",
          sessionId: inc.sessionId,
          fromDeviceId: myDeviceId,
          toDeviceId: inc.requesterDeviceId,
          totalBatches: inc.batches.length,
          totalContacts: inc.totalContacts,
          totalGroups: inc.totalGroups,
          totalMessages: inc.totalMessages,
          ...(inc.omittedContacts > 0 ? { omittedContacts: inc.omittedContacts } : {}),
          ...(inc.omittedGroups > 0 ? { omittedGroups: inc.omittedGroups } : {}),
          ...(inc.omittedMessages > 0 ? { omittedMessages: inc.omittedMessages } : {}),
          ...(inc.truncatedByBatchCap ? { truncatedByBatchCap: true } : {}),
        },
        sendBinding,
      );
      if (!doneRes.ok) {
        clearAwaitingDoneAckResponder(doneTracker);
        throw new Error(doneRes.error || "发送完成通知失败");
      }
      if (!isIncCurrent()) {
        clearAwaitingDoneAckResponder(doneTracker);
        return;
      }
      doneTracker.relayDoneAccepted = true;
      const bothConfirmed = doneTracker.receiverDoneConfirmed;
      if (bothConfirmed) {
        clearAwaitingDoneAckResponder(doneTracker);
      }
      incomingRuntime = null;
      ui.setIncomingState((prev) =>
        prev && prev.sessionId === inc.sessionId
          ? {
              ...prev,
              phase: "done",
              sentBatches: inc.batches.length,
              deliveryState: bothConfirmed ? "receiver_confirmed" : "relay_accepted",
              error: null,
            }
          : prev,
      );
    } catch (err) {
      if (incomingRuntime !== inc || inc.cancelled) return;
      clearAwaitingDoneAckResponder();
      clearPendingSends({ sessionId: inc.sessionId, role: "responder" }, "history_send_failed");
      teardownIncoming(inc);
      const msg = err instanceof Error ? err.message : "历史记录发送失败";
      ui.setIncomingState((prev) =>
        prev && prev.sessionId === inc.sessionId ? { ...prev, phase: "error", error: msg } : prev,
      );
    }
  };

  const cancelSync = async (role: "responder" | "requester", sessionId?: string): Promise<void> => {
    const active = role === "responder" ? incomingRuntime : outgoingRuntime;
    if (sessionId !== undefined && active?.sessionId !== sessionId) return;
    const myDeviceId = session.getIdentity().myDeviceId;
    if (role === "responder") {
      clearAwaitingDoneAckResponder();
      const inc = incomingRuntime;
      if (!inc) return;
      clearPendingSends({ sessionId: inc.sessionId, role: "responder" }, "history_sync_cancelled");
      teardownIncoming(inc, "history_sync_cancelled");
      ui.setIncomingState((prev) =>
        prev && prev.sessionId === inc.sessionId ? { ...prev, phase: "cancelled", error: "已在本机取消同步" } : prev,
      );
      if (myDeviceId) {
        await emitPayload(
          inc.requesterDeviceId,
          inc.sessionId,
          {
            v: 1,
            kind: "pigeon-history-cancel",
            sessionId: inc.sessionId,
            fromDeviceId: myDeviceId,
            toDeviceId: inc.requesterDeviceId,
            reason: "对方设备已取消同步",
          },
          { client: inc.client, connGen: inc.connGen, startEpoch: inc.startEpoch, writeToken: inc.writeToken },
        );
      }
      return;
    }

    const out = outgoingRuntime;
    if (!out) return;
    clearPendingSends({ sessionId: out.sessionId, role: "requester" }, "history_sync_cancelled");
    teardownOutgoing(out);
    ui.setOutgoingState((prev) =>
      prev && prev.sessionId === out.sessionId ? { ...prev, phase: "cancelled", error: "已在本机取消同步" } : prev,
    );
    if (myDeviceId) {
      await emitPayload(
        out.targetDeviceId,
        out.sessionId,
        {
          v: 1,
          kind: "pigeon-history-cancel",
          sessionId: out.sessionId,
          fromDeviceId: myDeviceId,
          toDeviceId: out.targetDeviceId,
          reason: "对方设备已取消同步",
        },
        { client: out.client, connGen: out.connGen, startEpoch: out.startEpoch, writeToken: out.writeToken },
      );
    }
  };

  const dismissModal = (role: "responder" | "requester", sessionId?: string) => {
    // 新请求会先占用运行时再异步构建快照，旧结果弹窗只能关闭自己的 UI。
    if (sessionId !== undefined) {
      const active = role === "responder" ? incomingRuntime : outgoingRuntime;
      if (active?.sessionId === sessionId) return;
      if (role === "responder") ui.setIncomingState((prev) => prev?.sessionId === sessionId ? null : prev);
      else ui.setOutgoingState((prev) => prev?.sessionId === sessionId ? null : prev);
      return;
    }
    if (role === "responder") {
      if (incomingRuntime) void cancelSync("responder");
      ui.setIncomingState(null);
    } else {
      if (outgoingRuntime) void cancelSync("requester");
      ui.setOutgoingState(null);
    }
  };

  return {
    clearPendingSends,
    clearAwaitingDoneAckResponder,
    abortAll,
    handleSyncAck,
    handleSyncError,
    emitPayload,
    buildSnapshot,
    handlePayload,
    requestSync,
    rejectSync,
    approveSync,
    cancelSync,
    dismissModal,
    hasActiveIncoming: () => incomingRuntime !== null,
    hasActiveOutgoing: () => outgoingRuntime !== null,
  };
}
