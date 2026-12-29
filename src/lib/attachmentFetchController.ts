// 同身份旧设备确认后按需取回单附件控制器
// - 每个 StoreProvider 独立实例化，无跨用户/会话共享可变状态
// - 复用 relay-history-sync 域名域与同身份 PigeonSeal v2 定向单播通道
// - 发送端绝不信任远端 storageId：仅按已授权会话与消息主键查表，核验原件存在、未删未取消且完整性匹配，并等待用户显式确认后读取本机 PGA2 槽位
// - 接收端严禁重复插入聊天消息：仅更新占位卡片 fileTransfers 状态，且仅在 PGA2 落盘 + verifyAssembledFileIntegrity + attachmentMarkVerified 全部成功后才标 ready 并回传 done-ack
import { b64, normalizeFpr, unb64, type BundleV2 } from "./bundle";
import { defaultDeviceName, isValidDeviceId, sanitizeDeviceName } from "./deviceSync";
import { bytesToBase64, randomMsgId } from "./envelope";
import {
  FILE_CHUNK_SIZE,
  decryptFileChunk,
  encryptFileChunk,
  generateFileKey,
  parseAttachmentMessage,
  totalChunksForSize,
} from "./fileTransfer";
import {
  ATTACHMENT_FETCH_CHUNK_ACK_TIMEOUT_MS,
  ATTACHMENT_FETCH_IDLE_TIMEOUT_MS,
  ATTACHMENT_FETCH_SEND_PACING_MS,
  ATTACHMENT_FETCH_SESSION_TTL_MS,
  MAX_ATTACHMENT_FETCH_BYTES,
  MAX_ATTACHMENT_FETCH_CHUNKS,
  deriveAttachmentFetchPairCode,
  generateHistorySessionId,
  historySyncRoomId,
  validateAttachmentFetchReqFreshness,
  type AttachmentFetchDonePayload,
  type AttachmentFetchPayload,
  type AttachmentFetchRejectReason,
  type AttachmentFetchReqPayload,
  type IncomingAttachmentFetchState,
  type OutgoingAttachmentFetchState,
  type RequestAttachmentFetchParams,
} from "./historySync";
import {
  HISTORY_RELAY_ACK_TIMEOUT_MS,
  type HistorySyncIncomingContext,
  type HistorySyncRelayClient,
  type HistorySyncRelayErrorContext,
  type HistorySyncSendBinding,
} from "./historySyncController";
import {
  streamDecryptLocalAttachment,
  zeroizeBytes,
  type DecryptChunkOptions,
  type DecryptedChunkMeta,
} from "./localCrypto";
import type { AttachmentInfo, Contact, FileTransferState, Group, Message } from "./types";

interface PendingAttachmentSendEntry {
  sessionId: string;
  role: "responder" | "requester";
  frameKind: AttachmentFetchPayload["kind"];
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
  fileId: string;
  sha256: string;
  totalChunks: number;
  relayDoneAccepted: boolean;
  receiverDoneConfirmed: boolean;
  client: HistorySyncRelayClient;
  connGen: number;
  timer: ReturnType<typeof setTimeout> | null;
}

interface IncomingAttachmentFetchRuntime {
  sessionId: string;
  requesterDeviceId: string;
  requesterName: string;
  pairCode: string;
  expiresAt: number;
  phase: IncomingAttachmentFetchState["phase"];
  targetType: "dm" | "group";
  contactId: number | null;
  contactFpr: string | null;
  groupId: string | null;
  conversationLabel: string;
  msgId: string;
  localStorageId: string;
  fileId: string;
  fileName: string;
  mime: string;
  size: number;
  sha256: string;
  totalChunks: number;
  sentChunks: number;
  fileKey: Uint8Array | null;
  readAbortCtrl: AbortController | null;
  expiryTimer: ReturnType<typeof setTimeout> | null;
  ackWaiters: Map<
    number,
    { resolve: () => void; reject: (err: Error) => void; timer: ReturnType<typeof setTimeout> }
  >;
  cancelled: boolean;
  approving: boolean;
  client: HistorySyncRelayClient;
  connGen: number;
  startEpoch: number;
  writeToken: number | null;
}

interface OutgoingAttachmentFetchRuntime {
  sessionId: string;
  targetDeviceId: string;
  targetDeviceName: string;
  pairCode: string;
  expiresAt: number;
  phase: OutgoingAttachmentFetchState["phase"];
  messageId: number;
  conversationKey: string;
  targetType: "dm" | "group";
  contactId: number | null;
  contactFpr: string | null;
  groupId: string | null;
  msgId: string;
  fileId: string;
  storageId: string;
  fileName: string;
  mime: string;
  size: number;
  sha256: string;
  totalChunks: number;
  fileKey: Uint8Array | null;
  receivedChunkIdxs: Set<number>;
  donePayload: AttachmentFetchDonePayload | null;
  doneQueueId: number | null;
  finalizing: boolean;
  expiryTimer: ReturnType<typeof setTimeout> | null;
  chunkQueue: Promise<void>;
  cancelled: boolean;
  client: HistorySyncRelayClient;
  connGen: number;
  startEpoch: number;
  writeToken: number | null;
  wsEpoch: string;
}

export interface AttachmentFetchSessionDeps {
  getIdentity: () => {
    myFpr: string;
    myDeviceId: string;
    myDeviceName: string;
    startEpoch: number;
    wsEpoch: string;
    writeToken: number | null;
  };
  isCryptoReady: () => boolean;
  getRelay: () => {
    client: HistorySyncRelayClient | null;
    deviceSyncEnabled: boolean;
  };
  getPadSealedMessages: () => boolean;
  getMyBundle: () => Promise<BundleV2>;
  sealAndSplit: (params: {
    payload: AttachmentFetchPayload;
    myFpr: string;
    bundle: BundleV2;
    roomId: string;
    msgId: string;
    padBucket: boolean;
  }) => Promise<string[]>;
  decryptMessageRowsWithStatus: (rows: Message[]) => Promise<{ rows: Message[]; failedIds: number[] }>;
}

export interface AttachmentFetchStorageDeps {
  contactsList: () => Promise<Contact[]>;
  groupsList: () => Promise<Group[]>;
  messagesList: (contactId: number, messageId?: number) => Promise<Message[]>;
  messagesListByGroup: (groupId: string, messageId?: number) => Promise<Message[]>;
  attachmentInfo: (storageId: string) => Promise<AttachmentInfo>;
  attachmentReadChunk: (
    storageId: string,
    offset: number,
    length: number,
  ) => Promise<{ dataB64: string; totalSize: number; eof: boolean }>;
  attachmentPutChunk: (
    storageId: string,
    idx: number,
    dataB64: string,
    wsEpoch?: string,
    writeToken?: number,
  ) => Promise<void>;
  attachmentAssemble: (
    storageId: string,
    totalChunks: number,
    wsEpoch?: string,
    writeToken?: number,
  ) => Promise<void>;
  encryptLocalAttachmentChunk: (
    storageId: string,
    idx: number,
    plain: Uint8Array,
    totalChunks: number,
  ) => Promise<Uint8Array>;
  decryptLocalAttachmentChunk: (
    storageId: string,
    idx: number,
    frameBytes: Uint8Array,
    opts?: DecryptChunkOptions,
  ) => Promise<DecryptedChunkMeta>;
  verifyAssembledFileIntegrity: (
    storageId: string,
    expectedSize: number,
    expectedSha: string,
    expectedTotalChunks?: number,
  ) => Promise<boolean>;
  attachmentMarkVerified: (
    storageId: string,
    meta: { format: "pga2"; plainSize: number; sha256: string; totalChunks: number },
    wsEpoch?: string,
    writeToken?: number,
  ) => Promise<void>;
  withSameSessionEpochRetry: <T>(
    startEpoch: number,
    writeToken: number | null,
    fallbackWsEpoch: string,
    fn: (wsEpoch?: string) => Promise<T>,
  ) => Promise<T>;
  withFileSlotLock: <T>(storageId: string, fn: () => Promise<T>) => Promise<T>;
  isSlotBlocked: (storageId: string) => boolean;
  getPhysicalDeleteGen: (storageId: string) => number;
  isConversationBlocked: (scope: {
    contactId?: number | null;
    contactFpr?: string | null;
    groupId?: string | null;
  }) => boolean;
  isRoomBoundDmFpr: (fpr: string) => boolean;
  isRoomBoundGroupId: (gid: string) => boolean;
}

export interface AttachmentFetchUiDeps {
  getMessages: () => Record<string, Message[]>;
  getContacts: () => Contact[];
  getGroups: () => Group[];
  updateFileTransfer: (
    storageId: string,
    patch: Partial<FileTransferState> & { initial?: FileTransferState },
  ) => void;
  setIncomingState: (
    updater: (prev: IncomingAttachmentFetchState | null) => IncomingAttachmentFetchState | null,
  ) => void;
  setOutgoingState: (
    updater: (prev: OutgoingAttachmentFetchState | null) => OutgoingAttachmentFetchState | null,
  ) => void;
  toast: (text: string, kind?: "info" | "success" | "error") => void;
}

export interface AttachmentFetchTimerDeps {
  now?: () => number;
  sessionTtlMs?: number;
  chunkAckTimeoutMs?: number;
  idleTimeoutMs?: number;
  sendPacingMs?: number;
  relayAckTimeoutMs?: number;
}

export interface AttachmentFetchControllerDeps {
  session: AttachmentFetchSessionDeps;
  storage: AttachmentFetchStorageDeps;
  ui: AttachmentFetchUiDeps;
  timers?: AttachmentFetchTimerDeps;
}

export interface AttachmentFetchController {
  clearPendingSends: (filter?: { sessionId?: string; role?: "responder" | "requester" }, reason?: string) => void;
  clearAwaitingDoneAckResponder: (expected?: { sessionId: string; client: HistorySyncRelayClient; connGen: number }) => void;
  abortAll: (clearUi?: boolean) => void;
  handleSyncAck: (client: HistorySyncRelayClient, msgId: string, delivered: number, queued: number) => void;
  handleSyncError: (
    client: HistorySyncRelayClient,
    code: string,
    message: string | undefined,
    ctx: HistorySyncRelayErrorContext | undefined,
  ) => void;
  requestFetch: (params: RequestAttachmentFetchParams) => Promise<boolean>;
  approveFetch: (expectedSessionId?: string) => Promise<void>;
  rejectFetch: (reason?: AttachmentFetchRejectReason, expectedSessionId?: string) => Promise<void>;
  cancelFetch: (role: "responder" | "requester", expectedSessionId?: string) => Promise<void>;
  dismissModal: (role: "responder" | "requester", expectedSessionId?: string) => void;
  handlePayload: (
    payload: AttachmentFetchPayload,
    fromDeviceId: string,
    queueId: number | undefined,
    ctx: HistorySyncIncomingContext,
  ) => Promise<void>;
}

function rejectReasonToUserMessage(reason: AttachmentFetchRejectReason, custom?: string): string {
  if (custom && custom.trim()) return custom.trim();
  switch (reason) {
    case "denied":
      return "旧设备拒绝发送该附件，可重新发起取回请求";
    case "offline":
      return "旧设备已离线或不可达，请确认旧设备在线并连接同一中继后重试";
    case "not_found":
      return "旧设备上未找到该附件原件（可能已删除或尚未缓存完整）";
    case "too_large":
      return "该附件超过按需取回大小上限（16 MiB），请在旧设备本地导出后传输";
    case "busy":
      return "旧设备正在处理另一项附件取回请求，请稍后重试";
    case "expired":
      return "附件取回确认已超时，请重新发起请求";
    case "cancelled":
      return "附件取回已暂停或取消，可重新发起取回";
    default:
      return "附件取回失败，请稍后重试";
  }
}

function mapRelayErrorToFetchReason(
  code: string,
  message: string | undefined,
): { reason: AttachmentFetchRejectReason; text: string } {
  if (code === "unknown_device") {
    return {
      reason: "offline",
      text: "目标设备已离线或已被移除，附件取回已中止，请确认在线后重试",
    };
  }
  if (code === "queue_full") {
    return {
      reason: "busy",
      text: "目标设备离线队列已满，附件取回已中止，请稍后重试",
    };
  }
  if (code === "bad_blocks") {
    return {
      reason: "error",
      text: "附件取回数据块校验失败，请重试",
    };
  }
  if (code === "device_required") {
    return {
      reason: "offline",
      text: "当前连接未绑定设备 ID，无法取回附件",
    };
  }
  return {
    reason: "error",
    text: message || code || "附件取回失败，请重试",
  };
}

function hasCompleteMatchingMeta(
  info: AttachmentInfo,
  expected: { size: number; sha256: string; totalChunks: number },
): boolean {
  return Boolean(
    info.exists &&
      typeof info.plainSize === "number" &&
      info.plainSize === expected.size &&
      typeof info.sha256 === "string" &&
      info.sha256.length > 0 &&
      info.sha256.toLowerCase() === expected.sha256 &&
      typeof info.totalChunks === "number" &&
      info.totalChunks === expected.totalChunks,
  );
}

function isVerifiedMatchingOriginal(
  info: AttachmentInfo,
  expected: { size: number; sha256: string; totalChunks: number },
): boolean {
  return info.verified === true && hasCompleteMatchingMeta(info, expected);
}

function isProtectedExistingOriginal(info: AttachmentInfo): boolean {
  return Boolean(info.exists && info.verified !== false);
}

function isLocalFileMetaCompatible(
  info: AttachmentInfo,
  expected: { size: number; sha256: string; totalChunks: number },
): boolean {
  if (!info.exists || info.verified === false) return false;
  if (typeof info.plainSize === "number" && info.plainSize !== expected.size) return false;
  if (typeof info.sha256 === "string" && info.sha256 && info.sha256.toLowerCase() !== expected.sha256) {
    return false;
  }
  const exactSizeAndSha =
    typeof info.plainSize === "number" &&
    info.plainSize === expected.size &&
    typeof info.sha256 === "string" &&
    info.sha256.length > 0 &&
    info.sha256.toLowerCase() === expected.sha256;
  if (!exactSizeAndSha && typeof info.totalChunks === "number" && info.totalChunks !== expected.totalChunks) {
    return false;
  }
  return true;
}

function matchMessageAttachmentDescriptor(
  m: Message,
  expected: { fileId: string; size: number; sha256: string; totalChunks: number; storageId?: string },
): ReturnType<typeof parseAttachmentMessage> {
  if (m.channel === "room") return null;
  const att = parseAttachmentMessage(m.body);
  if (
    !att ||
    att.cancelled ||
    att.fileId !== expected.fileId ||
    att.size !== expected.size ||
    att.sha256.toLowerCase() !== expected.sha256 ||
    att.totalChunks !== expected.totalChunks ||
    (expected.storageId !== undefined && (att.storageId ?? att.fileId) !== expected.storageId)
  ) {
    return null;
  }
  return att;
}

export function createAttachmentFetchController(
  deps: AttachmentFetchControllerDeps,
): AttachmentFetchController {
  const { session, storage, ui } = deps;
  const now = deps.timers?.now ?? (() => Date.now());
  const sessionTtlMs = deps.timers?.sessionTtlMs ?? ATTACHMENT_FETCH_SESSION_TTL_MS;
  const chunkAckTimeoutMs = deps.timers?.chunkAckTimeoutMs ?? ATTACHMENT_FETCH_CHUNK_ACK_TIMEOUT_MS;
  const idleTimeoutMs = deps.timers?.idleTimeoutMs ?? ATTACHMENT_FETCH_IDLE_TIMEOUT_MS;
  const sendPacingMs = deps.timers?.sendPacingMs ?? ATTACHMENT_FETCH_SEND_PACING_MS;
  const relayAckTimeoutMs = deps.timers?.relayAckTimeoutMs ?? HISTORY_RELAY_ACK_TIMEOUT_MS;

  const pendingSends = new Map<string, PendingAttachmentSendEntry>();
  let awaitingDoneAckResponder: AwaitingDoneAckResponder | null = null;
  let incomingRuntime: IncomingAttachmentFetchRuntime | null = null;
  let pendingIncomingReq: {
    sessionId: string;
    requesterDeviceId: string;
    client: HistorySyncRelayClient;
    connGen: number;
    queueId: number | undefined;
    startEpoch: number;
    writeToken: number | null;
    cancelled: boolean;
  } | null = null;
  let outgoingRuntime: OutgoingAttachmentFetchRuntime | null = null;
  // 取消帧可能先于请求解密完成。仅在本次连接内短期记住已取消的请求，避免重投重新弹窗。
  const cancelledRequests = new Map<string, number>();

  const ackIfNeeded = (client: HistorySyncRelayClient, queueId: number | undefined) => {
    if (typeof queueId === "number") client.ack([queueId]);
  };

  const isIncomingAliveAndSafe = (rt: IncomingAttachmentFetchRuntime, delGenBefore?: number): boolean => {
    if (rt.cancelled || incomingRuntime !== rt || !session.isCryptoReady()) return false;
    const liveRelay = session.getRelay();
    const liveIdent = session.getIdentity();
    if (
      liveRelay.client !== rt.client ||
      rt.client.status !== "online" ||
      rt.client.getConnectionGen() !== rt.connGen ||
      !liveRelay.deviceSyncEnabled ||
      liveIdent.startEpoch !== rt.startEpoch ||
      liveIdent.writeToken !== rt.writeToken
    ) {
      return false;
    }
    if (
      storage.isSlotBlocked(rt.localStorageId) ||
      storage.isConversationBlocked({
        contactId: rt.contactId,
        contactFpr: rt.contactFpr,
        groupId: rt.groupId,
      })
    ) {
      return false;
    }
    if (delGenBefore !== undefined && storage.getPhysicalDeleteGen(rt.localStorageId) !== delGenBefore) {
      return false;
    }
    return true;
  };

  const isOutgoingAlive = (rt: OutgoingAttachmentFetchRuntime, ctx: HistorySyncIncomingContext): boolean => {
    if (
      rt.cancelled ||
      outgoingRuntime !== rt ||
      !ctx.isCurrent() ||
      rt.connGen !== ctx.startConnGen ||
      rt.client !== ctx.boundClient
    ) {
      return false;
    }
    const liveIdent = session.getIdentity();
    return liveIdent.startEpoch === rt.startEpoch && liveIdent.writeToken === rt.writeToken;
  };

  const isOutgoingBlocked = (rt: OutgoingAttachmentFetchRuntime, delGenBefore?: number): boolean =>
    storage.isSlotBlocked(rt.storageId) ||
    storage.isConversationBlocked({
      contactId: rt.contactId,
      contactFpr: rt.contactFpr,
      groupId: rt.groupId,
    }) ||
    (delGenBefore !== undefined && storage.getPhysicalDeleteGen(rt.storageId) !== delGenBefore);

  const clearAwaitingDoneAckResponder = (expected?: {
    sessionId: string;
    client: HistorySyncRelayClient;
    connGen: number;
  }) => {
    const cur = awaitingDoneAckResponder;
    if (!cur) return;
    if (
      expected &&
      (cur.sessionId !== expected.sessionId || cur.client !== expected.client || cur.connGen !== expected.connGen)
    ) {
      return;
    }
    if (cur.timer) {
      clearTimeout(cur.timer);
      cur.timer = null;
    }
    awaitingDoneAckResponder = null;
  };

  const clearPendingSends = (
    filter?: { sessionId?: string; role?: "responder" | "requester" },
    reason = "attachment_fetch_aborted",
  ) => {
    for (const [msgId, entry] of [...pendingSends.entries()]) {
      if (filter?.sessionId && entry.sessionId !== filter.sessionId) continue;
      if (filter?.role && entry.role !== filter.role) continue;
      clearTimeout(entry.timer);
      pendingSends.delete(msgId);
      entry.reject(new Error(reason));
    }
  };

  const teardownIncoming = (rt: IncomingAttachmentFetchRuntime, reason?: string) => {
    rt.cancelled = true;
    if (rt.readAbortCtrl) {
      rt.readAbortCtrl.abort();
      rt.readAbortCtrl = null;
    }
    if (rt.expiryTimer) {
      clearTimeout(rt.expiryTimer);
      rt.expiryTimer = null;
    }
    if (rt.fileKey) {
      zeroizeBytes(rt.fileKey);
      rt.fileKey = null;
    }
    for (const w of rt.ackWaiters.values()) {
      clearTimeout(w.timer);
      if (reason !== undefined) w.reject(new Error(reason));
    }
    rt.ackWaiters.clear();
    if (incomingRuntime === rt) incomingRuntime = null;
  };

  const teardownOutgoing = (rt: OutgoingAttachmentFetchRuntime) => {
    rt.cancelled = true;
    if (rt.expiryTimer) {
      clearTimeout(rt.expiryTimer);
      rt.expiryTimer = null;
    }
    if (rt.fileKey) {
      zeroizeBytes(rt.fileKey);
      rt.fileKey = null;
    }
    if (outgoingRuntime === rt) outgoingRuntime = null;
  };

  const makeTransferPatchForFailure = (
    rt: OutgoingAttachmentFetchRuntime,
    phase: "cancelled" | "error",
    errorText: string,
  ) => {
    ui.updateFileTransfer(rt.storageId, {
      initial: {
        fileId: rt.fileId,
        storageId: rt.storageId,
        contactId: rt.contactId,
        groupId: rt.groupId,
        name: rt.fileName,
        mime: rt.mime,
        size: rt.size,
        direction: "in",
        completedChunks: rt.receivedChunkIdxs.size,
        totalChunks: rt.totalChunks,
        stage: phase === "cancelled" ? "cancelled" : "error",
        status: phase === "cancelled" ? "cancelled" : "error",
        canRetryDownload: false,
        error: errorText,
      },
      completedChunks: rt.receivedChunkIdxs.size,
      totalChunks: rt.totalChunks,
      stage: phase === "cancelled" ? "cancelled" : "error",
      status: phase === "cancelled" ? "cancelled" : "error",
      canRetryDownload: false,
      error: errorText,
    });
  };

  const failResponderSession = (
    sessionId: string,
    reason: AttachmentFetchRejectReason,
    errorMsg: string,
  ) => {
    const inc = incomingRuntime;
    if (!inc || inc.sessionId !== sessionId) return;
    clearPendingSends({ sessionId: inc.sessionId, role: "responder" }, errorMsg);
    teardownIncoming(inc, errorMsg);
    ui.setIncomingState((prev) =>
      prev && prev.sessionId === inc.sessionId
        ? { ...prev, phase: "error", rejectReason: reason, error: errorMsg }
        : prev,
    );
  };

  const failRequesterSession = (
    sessionId: string,
    reason: AttachmentFetchRejectReason,
    errorMsg: string,
    uiPhase: "rejected" | "cancelled" | "error" = "error",
  ) => {
    const out = outgoingRuntime;
    if (!out || out.sessionId !== sessionId) return;
    clearPendingSends({ sessionId: out.sessionId, role: "requester" }, errorMsg);
    // 只有已进入接收/校验阶段时才将占位卡片 transfer 推进为 error/cancelled，且绝不标记 ready
    if (out.phase === "receiving" || out.phase === "verifying") {
      makeTransferPatchForFailure(out, uiPhase === "cancelled" ? "cancelled" : "error", errorMsg);
    }
    teardownOutgoing(out);
    ui.setOutgoingState((prev) =>
      prev && prev.sessionId === out.sessionId
        ? { ...prev, phase: uiPhase, rejectReason: reason, error: errorMsg }
        : prev,
    );
  };

  const abortAll = (clearUi = true) => {
    cancelledRequests.clear();
    clearPendingSends(undefined, "attachment_fetch_aborted");
    clearAwaitingDoneAckResponder();
    if (pendingIncomingReq) {
      pendingIncomingReq.cancelled = true;
      pendingIncomingReq = null;
    }
    if (incomingRuntime) teardownIncoming(incomingRuntime, "attachment_fetch_aborted");
    if (outgoingRuntime) {
      const out = outgoingRuntime;
      if (out.phase === "receiving" || out.phase === "verifying") {
        makeTransferPatchForFailure(out, "cancelled", "会话已锁定或连接断开，附件取回已中断，解锁/上线后可重试");
      }
      teardownOutgoing(out);
    }
    if (clearUi) {
      ui.setIncomingState(() => null);
      ui.setOutgoingState(() => null);
    }
  };

  const handleSyncAck = (
    client: HistorySyncRelayClient,
    msgId: string,
    delivered: number,
    queued: number,
  ) => {
    if (!msgId) return;
    const pending = pendingSends.get(msgId);
    if (pending && pending.client === client && pending.connGen === client.getConnectionGen()) {
      clearTimeout(pending.timer);
      pendingSends.delete(msgId);
      pending.resolve({ delivered, queued });
    }
  };

  const handleSyncError = (
    client: HistorySyncRelayClient,
    code: string,
    message: string | undefined,
    ctx: HistorySyncRelayErrorContext | undefined,
  ) => {
    const mapped = mapRelayErrorToFetchReason(code, message);
    if (ctx?.msgId) {
      const tracked = pendingSends.get(ctx.msgId);
      if (tracked && tracked.client === client && tracked.connGen === client.getConnectionGen()) {
        clearTimeout(tracked.timer);
        pendingSends.delete(ctx.msgId);
        tracked.reject(new Error(mapped.text));
        if (tracked.role === "responder") {
          failResponderSession(tracked.sessionId, mapped.reason, mapped.text);
        } else {
          failRequesterSession(tracked.sessionId, mapped.reason, mapped.text, "error");
        }
      }
      return;
    }
    if (ctx?.targetDeviceId) {
      const inc = incomingRuntime;
      if (inc && inc.requesterDeviceId === ctx.targetDeviceId && inc.connGen === client.getConnectionGen()) {
        failResponderSession(inc.sessionId, mapped.reason, mapped.text);
      }
      const out = outgoingRuntime;
      if (out && out.targetDeviceId === ctx.targetDeviceId && out.connGen === client.getConnectionGen()) {
        failRequesterSession(out.sessionId, mapped.reason, mapped.text, "error");
      }
    }
  };

  const emitPayload = async (
    targetDeviceId: string,
    sessionId: string,
    payload: AttachmentFetchPayload,
    binding?: HistorySyncSendBinding,
  ): Promise<{ ok: boolean; error?: string; reason?: AttachmentFetchRejectReason; delivered?: number; queued?: number }> => {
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
      return {
        ok: false,
        reason: "offline",
        error: "当前未连接私人中继或未开启多端同步，请上线后重试",
      };
    }

    try {
      const myBundle = await session.getMyBundle();
      if (!checkEnvAndRuntime()) {
        return { ok: false, reason: "cancelled", error: "附件取回会话已中止或连接已变化" };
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
      // P1-08: 封装完成后发送前再次核对单会话取消状态与连接代次
      if (!checkEnvAndRuntime()) {
        return { ok: false, reason: "cancelled", error: "附件取回已在封装期间取消" };
      }
      if (binding?.awaitRelayAck) {
        const timeoutMs = binding.awaitRelayAck.timeoutMs ?? relayAckTimeoutMs;
        const ackPromise = new Promise<{ delivered: number; queued: number }>((resolve, reject) => {
          const timer = setTimeout(() => {
            pendingSends.delete(msgId);
            reject(new Error("等待中继确认附件取回帧超时，请重试"));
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
          return { ok: false, reason: "offline", error: "发送附件取回帧失败，请确认连接正常后重试" };
        }
        const ack = await ackPromise;
        return { ok: true, delivered: ack.delivered, queued: ack.queued };
      }
      const sent = client!.syncSend(msgId, blocks, targetDeviceId);
      return sent
        ? { ok: true }
        : { ok: false, reason: "offline", error: "发送附件取回帧失败，请确认连接正常" };
    } catch (err) {
      const msg = err instanceof Error ? err.message : "附件取回帧发送失败";
      return { ok: false, reason: "error", error: msg };
    }
  };

  const armRequesterIdleTimer = (rt: OutgoingAttachmentFetchRuntime) => {
    if (rt.expiryTimer) clearTimeout(rt.expiryTimer);
    rt.expiryTimer = setTimeout(() => {
      if (outgoingRuntime !== rt || rt.cancelled) return;
      const errText = rejectReasonToUserMessage("expired", "等待旧设备发送附件分片超时，传输已中断，可重试取回");
      void emitPayload(
        rt.targetDeviceId,
        rt.sessionId,
        {
          v: 1,
          kind: "pigeon-att-fetch-cancel",
          sessionId: rt.sessionId,
          fromDeviceId: session.getIdentity().myDeviceId,
          toDeviceId: rt.targetDeviceId,
          reason: "idle_timeout",
        },
        {
          client: rt.client,
          connGen: rt.connGen,
          startEpoch: rt.startEpoch,
          writeToken: rt.writeToken,
        },
      );
      failRequesterSession(rt.sessionId, "expired", errText, "error");
    }, idleTimeoutMs);
  };

  const isLocalMessageStillPresent = async (rt: OutgoingAttachmentFetchRuntime): Promise<boolean> => {
    try {
      const rawRows =
        rt.targetType === "dm" && rt.contactId !== null
          ? await storage.messagesList(rt.contactId, rt.messageId)
          : rt.targetType === "group" && rt.groupId
            ? await storage.messagesListByGroup(rt.groupId, rt.messageId)
            : [];
      const rawCandidates = rawRows.filter((m) => {
        if (m.id !== rt.messageId || m.msgId !== rt.msgId || m.channel === "room") return false;
        if (rt.targetType === "dm") return m.contactId === rt.contactId && !m.groupId;
        return Boolean(m.groupId && m.groupId.trim().toLowerCase() === rt.groupId);
      });
      if (rawCandidates.length === 0) return false;
      const { rows, failedIds } = await session.decryptMessageRowsWithStatus(rawCandidates);
      // 批量解密降级时失败行保留原始密文，不能按描述符不匹配处理。
      if (failedIds.includes(rt.messageId)) throw new Error("原消息解密失败");
      const match = rows.find((m) => {
        if (m.id !== rt.messageId || m.msgId !== rt.msgId) return false;
        if (rt.targetType === "dm") return m.contactId === rt.contactId && !m.groupId;
        return Boolean(m.groupId && m.groupId.trim().toLowerCase() === rt.groupId);
      });
      if (!match) return false;
      return Boolean(matchMessageAttachmentDescriptor(match, rt));
    } catch {
      // 点查或解密失败不能证明记录已删除。交给调用方走可重试错误路径，不发送 target_deleted。
      throw new Error("读取原消息失败");
    }
  };

  const finalizeRequesterIfReady = async (rt: OutgoingAttachmentFetchRuntime, ctx: HistorySyncIncomingContext) => {
    if (rt.cancelled || rt.finalizing || outgoingRuntime !== rt) return;
    if (!rt.donePayload) return;
    if (rt.receivedChunkIdxs.size !== rt.totalChunks) return;
    for (let i = 0; i < rt.totalChunks; i += 1) {
      if (!rt.receivedChunkIdxs.has(i)) return;
    }
    rt.finalizing = true;
    if (rt.expiryTimer) {
      clearTimeout(rt.expiryTimer);
      rt.expiryTimer = null;
    }

    const doneQueueId = rt.doneQueueId;
    const isAlive = () => isOutgoingAlive(rt, ctx);

    try {
      await storage.withFileSlotLock(rt.storageId, async () => {
        if (!isAlive()) return;
        const delGenBefore = storage.getPhysicalDeleteGen(rt.storageId);
        const isFinalizeBlocked = () => isOutgoingBlocked(rt, delGenBefore);
        // 同会话推进工作区代次会重新调用写入函数。每次重试都重新检查取消和删除。
        const assertCanWrite = () => {
          if (!isAlive() || isFinalizeBlocked()) throw new Error("attachment_fetch_aborted");
        };
        if (isFinalizeBlocked()) {
          failRequesterSession(rt.sessionId, "cancelled", "该附件或所属会话正在删除，已停止保存", "cancelled");
          return;
        }
        const stillExists = await isLocalMessageStillPresent(rt);
        if (!isAlive()) return;
        if (isFinalizeBlocked()) {
          failRequesterSession(rt.sessionId, "cancelled", "该附件或所属会话正在删除，已停止保存", "cancelled");
          return;
        }
        if (!stillExists) {
          failRequesterSession(rt.sessionId, "cancelled", "原消息已被删除或变更，已放弃保存附件", "cancelled");
          return;
        }

        rt.phase = "verifying";
        ui.setOutgoingState((prev) =>
          prev && prev.sessionId === rt.sessionId
            ? { ...prev, phase: "verifying", receivedChunks: rt.totalChunks, error: null }
            : prev,
        );
        ui.updateFileTransfer(rt.storageId, {
          stage: "verifying",
          status: "receiving",
          completedChunks: rt.totalChunks,
          totalChunks: rt.totalChunks,
          canRetryDownload: false,
          error: null,
        });

        // 严格顺序：组装写入元数据（缺元数据或未验证槽均须重新组装） -> 校验完整性 -> 标记已校验 -> 回传 done-ack -> 标 ready
        // 同时核对存储槽位冲突，严禁覆盖本机已存在的已验证/旧版未标记原件
        let existingInfo: AttachmentInfo;
        try {
          existingInfo = await storage.attachmentInfo(rt.storageId);
        } catch (err) {
          if (!isAlive()) return;
          if (isFinalizeBlocked()) {
            failRequesterSession(rt.sessionId, "cancelled", "附件或所属会话正在删除，已停止保存", "cancelled");
            return;
          }
          const msg = err instanceof Error ? err.message : "读取本机附件状态失败";
          failRequesterSession(rt.sessionId, "error", `附件落盘校验失败（${msg}），未标记为已保存，可重试取回`);
          return;
        }
        if (!isAlive()) return;
        if (isFinalizeBlocked()) {
          failRequesterSession(rt.sessionId, "cancelled", "附件或所属会话正在删除，已停止保存", "cancelled");
          return;
        }
        if (isProtectedExistingOriginal(existingInfo) && !isVerifiedMatchingOriginal(existingInfo, rt)) {
          failRequesterSession(
            rt.sessionId,
            "error",
            "本机附件存储槽位已存在其他或元数据不完整的原件，已拒绝覆盖，未标记为已保存",
          );
          return;
        }
        // 关键修复：exists=true && verified=false 表示上次组装未通过校验，必须重新组装本次收齐的分片，严禁继续校验旧 .bin
        if (!existingInfo.exists || existingInfo.verified === false) {
          try {
            await storage.withSameSessionEpochRetry(
              rt.startEpoch,
              rt.writeToken,
              rt.wsEpoch,
              (ep) => {
                assertCanWrite();
                return storage.attachmentAssemble(
                  rt.storageId,
                  rt.totalChunks,
                  ep || undefined,
                  rt.writeToken ?? undefined,
                );
              },
            );
          } catch (err) {
            if (!isAlive()) return;
            if (isFinalizeBlocked()) {
              failRequesterSession(rt.sessionId, "cancelled", "附件在组装期间被删除，已停止保存", "cancelled");
              return;
            }
            const msg = err instanceof Error ? err.message : "附件分片组装失败";
            failRequesterSession(rt.sessionId, "error", `附件组装落盘失败（${msg}），未标记为已保存，可重试取回`);
            return;
          }
          if (!isAlive()) return;
          if (isFinalizeBlocked()) {
            failRequesterSession(rt.sessionId, "cancelled", "附件在组装期间被删除，已停止保存", "cancelled");
            return;
          }
        }

        let ok = false;
        try {
          ok = await storage.verifyAssembledFileIntegrity(
            rt.storageId,
            rt.size,
            rt.sha256,
            rt.totalChunks,
          );
        } catch (err) {
          if (!isAlive()) return;
          if (isFinalizeBlocked()) {
            failRequesterSession(rt.sessionId, "cancelled", "附件在校验期间被删除，已停止保存", "cancelled");
            return;
          }
          const msg = err instanceof Error ? err.message : "附件完整性校验异常";
          failRequesterSession(rt.sessionId, "error", `附件落盘校验失败（${msg}），未标记为已保存，可重试取回`);
          return;
        }
        if (!isAlive()) return;
        if (isFinalizeBlocked()) {
          failRequesterSession(rt.sessionId, "cancelled", "附件在校验期间被删除，已停止保存", "cancelled");
          return;
        }
        if (!ok) {
          failRequesterSession(
            rt.sessionId,
            "error",
            "附件完整性校验未通过（SHA-256 或大小不匹配），未标记为已保存，可重试取回",
          );
          return;
        }

        const stillPresentBeforeMark = await isLocalMessageStillPresent(rt);
        if (!isAlive()) return;
        if (isFinalizeBlocked() || !stillPresentBeforeMark) {
          failRequesterSession(rt.sessionId, "cancelled", "附件或原消息在落盘确认前被删除，已停止保存", "cancelled");
          return;
        }

        try {
          await storage.withSameSessionEpochRetry(
            rt.startEpoch,
            rt.writeToken,
            rt.wsEpoch,
            (ep) => {
              assertCanWrite();
              return storage.attachmentMarkVerified(
                rt.storageId,
                {
                  format: "pga2",
                  plainSize: rt.size,
                  sha256: rt.sha256,
                  totalChunks: rt.totalChunks,
                },
                ep || undefined,
                rt.writeToken ?? undefined,
              );
            },
          );
        } catch (err) {
          if (!isAlive()) return;
          if (isFinalizeBlocked()) {
            failRequesterSession(rt.sessionId, "cancelled", "附件在落盘确认期间被删除，已放弃标记为已保存", "cancelled");
            return;
          }
          const msg = err instanceof Error ? err.message : "写入已校验标记失败";
          failRequesterSession(rt.sessionId, "error", `附件落盘确认失败（${msg}），未标记为已保存，可重试取回`);
          return;
        }
        if (!isAlive()) return;
        if (isFinalizeBlocked()) {
          failRequesterSession(rt.sessionId, "cancelled", "附件在落盘确认期间被删除，已放弃标记为已保存", "cancelled");
          return;
        }

        // 严格顺序：仅在 PGA2 分片全部落盘 + 重新组装 + 完整性校验通过 + attachmentMarkVerified 成功后，才回传 done-ack 并标 ready
        // isStillValid 绑定 runtime、会话、会话删除与槽删除代次，防止 sealAndSplit 挂起期间取消/删除后仍发 done-ack
        const ident = session.getIdentity();
        const doneAckRes = await emitPayload(
          rt.targetDeviceId,
          rt.sessionId,
          {
            v: 1,
            kind: "pigeon-att-fetch-done-ack",
            sessionId: rt.sessionId,
            fromDeviceId: ident.myDeviceId,
            toDeviceId: rt.targetDeviceId,
            fileId: rt.fileId,
            sha256: rt.sha256,
            totalChunks: rt.totalChunks,
          },
          {
            client: ctx.boundClient,
            connGen: ctx.startConnGen,
            startEpoch: rt.startEpoch,
            writeToken: rt.writeToken,
            isStillValid: () => isAlive() && !isFinalizeBlocked(),
          },
        );
        if (!isAlive()) return;
        if (isFinalizeBlocked()) {
          failRequesterSession(rt.sessionId, "cancelled", "附件在完成确认期间被删除，已放弃标记为已保存", "cancelled");
          return;
        }
        if (!doneAckRes.ok && doneAckRes.reason === "cancelled") {
          return;
        }

        ui.updateFileTransfer(rt.storageId, {
          initial: {
            fileId: rt.fileId,
            storageId: rt.storageId,
            contactId: rt.contactId,
            groupId: rt.groupId,
            name: rt.fileName,
            mime: rt.mime,
            size: rt.size,
            direction: "in",
            completedChunks: rt.totalChunks,
            totalChunks: rt.totalChunks,
            stage: "ready",
            status: "ready",
            canRetryDownload: false,
            error: null,
          },
          completedChunks: rt.totalChunks,
          totalChunks: rt.totalChunks,
          stage: "ready",
          status: "ready",
          canRetryDownload: false,
          error: null,
        });

        const fileName = rt.fileName;
        teardownOutgoing(rt);
        ui.setOutgoingState((prev) =>
          prev && prev.sessionId === rt.sessionId
            ? { ...prev, phase: "done", receivedChunks: rt.totalChunks, error: null }
            : prev,
        );
        ackIfNeeded(ctx.boundClient, doneQueueId ?? undefined);
        ui.toast(`已取回并校验保存附件：${fileName}`, "success");
      });
    } catch (err) {
      if (outgoingRuntime === rt && !rt.cancelled) {
        const msg = err instanceof Error ? err.message : "附件落盘校验失败";
        failRequesterSession(rt.sessionId, "error", `${msg}，可重试取回`);
      }
    }
  };

  const requestFetch = async (params: RequestAttachmentFetchParams): Promise<boolean> => {
    const relay = session.getRelay();
    const ident = session.getIdentity();
    const client = relay.client;
    const myFpr = normalizeFpr(ident.myFpr);

    if (!myFpr || !session.isCryptoReady()) {
      ui.toast("请先解锁本地身份", "error");
      return false;
    }
    if (!client || client.status !== "online") {
      ui.toast("当前未连接私人中继，旧设备离线时无法取回附件，请上线后重试", "error");
      return false;
    }
    if (!relay.deviceSyncEnabled) {
      ui.toast("请先在设置中开启多端同步后再向旧设备取回附件", "error");
      return false;
    }
    if (!isValidDeviceId(params.targetDeviceId) || params.targetDeviceId === ident.myDeviceId) {
      ui.toast("请选择有效的其他同身份设备", "error");
      return false;
    }
    if (outgoingRuntime) {
      ui.toast("已有正在进行的附件取回请求，请等待完成或先取消", "info");
      return false;
    }

    const convKey = params.conversationKey;
    const convMsgs = ui.getMessages()[convKey] ?? [];
    const localMsg = convMsgs.find((m) => m.id === params.messageId);
    if (!localMsg) {
      ui.toast("未找到对应的本地消息，无法取回附件", "error");
      return false;
    }
    if (localMsg.channel === "room") {
      ui.toast("独立房间消息不支持跨设备按需取回附件", "error");
      return false;
    }
    const att = parseAttachmentMessage(localMsg.body);
    if (!att || !att.syncedFromOtherDevice) {
      ui.toast("该消息不是待取回的跨设备占位附件", "error");
      return false;
    }
    if (att.cancelled) {
      ui.toast("该附件已取消，无法取回", "error");
      return false;
    }
    if (att.size > MAX_ATTACHMENT_FETCH_BYTES || att.totalChunks > MAX_ATTACHMENT_FETCH_CHUNKS) {
      ui.toast("该附件超过按需取回大小上限（16 MiB），请在旧设备本地导出后传输", "error");
      return false;
    }

    const storageId = att.storageId ?? att.fileId;
    if (storage.isSlotBlocked(storageId)) {
      ui.toast("该附件正在删除或已进入删除队列，暂无法取回", "error");
      return false;
    }

    let targetType: "dm" | "group";
    let contactId: number | null = null;
    let contactFpr: string | null = null;
    let groupId: string | null = null;
    if (localMsg.groupId) {
      if (storage.isRoomBoundGroupId(localMsg.groupId)) {
        ui.toast("独立房间群组不支持跨设备按需取回附件", "error");
        return false;
      }
      targetType = "group";
      groupId = localMsg.groupId.trim().toLowerCase();
    } else if (localMsg.contactId !== null && localMsg.contactId !== undefined) {
      const contact = ui.getContacts().find((c) => c.id === localMsg.contactId);
      if (!contact || !contact.fingerprint) {
        ui.toast("未找到对应的联系人信息，无法取回附件", "error");
        return false;
      }
      const normPeer = normalizeFpr(contact.fingerprint);
      if (storage.isRoomBoundDmFpr(normPeer)) {
        ui.toast("独立房间会话不支持跨设备按需取回附件", "error");
        return false;
      }
      targetType = "dm";
      contactId = contact.id;
      contactFpr = normPeer;
    } else {
      ui.toast("消息缺少有效的会话归属，无法取回附件", "error");
      return false;
    }

    if (storage.isConversationBlocked({ contactId, contactFpr, groupId })) {
      ui.toast("所属会话正在删除，暂无法取回附件", "error");
      return false;
    }

    const reqConnGen = client.getConnectionGen();
    const delGenBefore = storage.getPhysicalDeleteGen(storageId);
    const expectedMeta = {
      size: att.size,
      sha256: att.sha256.toLowerCase(),
      totalChunks: att.totalChunks,
    };
    const isRequestStillCurrent = () => {
      const liveRelay = session.getRelay();
      const liveIdent = session.getIdentity();
      if (
        outgoingRuntime ||
        !session.isCryptoReady() ||
        liveRelay.client !== client ||
        client.status !== "online" ||
        client.getConnectionGen() !== reqConnGen ||
        !liveRelay.deviceSyncEnabled ||
        liveIdent.startEpoch !== ident.startEpoch ||
        liveIdent.writeToken !== ident.writeToken ||
        normalizeFpr(liveIdent.myFpr) !== myFpr ||
        liveIdent.myDeviceId !== ident.myDeviceId ||
        storage.isSlotBlocked(storageId) ||
        storage.isConversationBlocked({ contactId, contactFpr, groupId }) ||
        storage.getPhysicalDeleteGen(storageId) !== delGenBefore
      ) {
        return false;
      }
      const liveMsg = (ui.getMessages()[convKey] ?? []).find(
        (m) => m.id === localMsg.id && m.msgId === localMsg.msgId,
      );
      if (!liveMsg) return false;
      return Boolean(matchMessageAttachmentDescriptor(liveMsg, { ...expectedMeta, fileId: att.fileId, storageId }));
    };

    let existingInfo: AttachmentInfo | null = null;
    try {
      existingInfo = await storage.attachmentInfo(storageId);
    } catch {
      // 读取本机状态失败时仍需在下方核验会话、连接代次与删除状态后再继续
    }

    // 异步 attachmentInfo 后立即复核身份/会话/连接代次/删除/并发/原消息，防止切换身份或删除后误改 UI 或误弹提示
    if (!isRequestStillCurrent()) {
      return false;
    }

    if (existingInfo && isProtectedExistingOriginal(existingInfo)) {
      if (!isVerifiedMatchingOriginal(existingInfo, expectedMeta)) {
        ui.toast("本机附件存储槽位已存在其他或元数据不完整的原件，已拒绝覆盖取回", "error");
        return false;
      }
      ui.updateFileTransfer(storageId, {
        initial: {
          fileId: att.fileId,
          storageId,
          contactId,
          groupId,
          name: att.name,
          mime: att.mime,
          size: att.size,
          direction: "in",
          completedChunks: att.totalChunks,
          totalChunks: att.totalChunks,
          stage: "ready",
          status: "ready",
          canRetryDownload: false,
          error: null,
        },
        completedChunks: att.totalChunks,
        totalChunks: att.totalChunks,
        stage: "ready",
        status: "ready",
        canRetryDownload: false,
        error: null,
      });
      ui.toast("本机已保存并校验该附件原件", "info");
      return false;
    }

    const sessionId = generateHistorySessionId();
    const createdAt = now();
    const expiresAt = createdAt + sessionTtlMs;
    const pairCode = deriveAttachmentFetchPairCode(myFpr, sessionId, ident.myDeviceId, params.targetDeviceId);
    const targetName = sanitizeDeviceName(params.targetDeviceName ?? "") || params.targetDeviceId.slice(0, 8);

    const rt: OutgoingAttachmentFetchRuntime = {
      sessionId,
      targetDeviceId: params.targetDeviceId,
      targetDeviceName: targetName,
      pairCode,
      expiresAt,
      phase: "awaiting_approval",
      messageId: localMsg.id,
      conversationKey: convKey,
      targetType,
      contactId,
      contactFpr,
      groupId,
      msgId: localMsg.msgId,
      fileId: att.fileId,
      storageId,
      fileName: att.name,
      mime: att.mime,
      size: att.size,
      sha256: att.sha256.toLowerCase(),
      totalChunks: att.totalChunks,
      fileKey: null,
      receivedChunkIdxs: new Set(),
      donePayload: null,
      doneQueueId: null,
      finalizing: false,
      expiryTimer: null,
      chunkQueue: Promise.resolve(),
      cancelled: false,
      client,
      connGen: reqConnGen,
      startEpoch: ident.startEpoch,
      writeToken: ident.writeToken,
      wsEpoch: ident.wsEpoch,
    };
    outgoingRuntime = rt;

    rt.expiryTimer = setTimeout(() => {
      if (outgoingRuntime !== rt || rt.cancelled || rt.phase !== "awaiting_approval") return;
      failRequesterSession(rt.sessionId, "expired", rejectReasonToUserMessage("expired"));
    }, sessionTtlMs);

    ui.setOutgoingState(() => ({
      sessionId,
      targetDeviceId: params.targetDeviceId,
      targetDeviceName: targetName,
      pairCode,
      expiresAt,
      phase: "awaiting_approval",
      messageId: localMsg.id,
      conversationKey: convKey,
      msgId: localMsg.msgId,
      fileId: att.fileId,
      storageId,
      fileName: att.name,
      mime: att.mime,
      size: att.size,
      sha256: rt.sha256,
      totalChunks: att.totalChunks,
      receivedChunks: 0,
      error: null,
    }));

    const reqPayload: AttachmentFetchReqPayload = {
      v: 1,
      kind: "pigeon-att-fetch-req",
      sessionId,
      fromDeviceId: ident.myDeviceId,
      toDeviceId: params.targetDeviceId,
      requesterName: ident.myDeviceName || defaultDeviceName(),
      createdAt,
      expiresAt,
      targetType,
      ...(targetType === "dm" ? { peerFpr: contactFpr! } : { groupId: groupId! }),
      msgId: localMsg.msgId,
      fileId: att.fileId,
      name: att.name.slice(0, 255),
      mime: att.mime.slice(0, 128),
      size: att.size,
      sha256: rt.sha256,
      totalChunks: att.totalChunks,
    };

    const res = await emitPayload(params.targetDeviceId, sessionId, reqPayload, {
      client,
      connGen: reqConnGen,
      startEpoch: ident.startEpoch,
      writeToken: ident.writeToken,
      isStillValid: () => !rt.cancelled && outgoingRuntime === rt && !isOutgoingBlocked(rt, delGenBefore),
      awaitRelayAck: { role: "requester" },
    });
    if (!res.ok) {
      if (outgoingRuntime === rt) {
        const reason = res.reason ?? "error";
        failRequesterSession(rt.sessionId, reason, res.error || rejectReasonToUserMessage(reason));
      }
      return false;
    }
    if (res.delivered === 0 && res.queued === 0) {
      failRequesterSession(rt.sessionId, "offline", rejectReasonToUserMessage("offline"));
      return false;
    }
    return true;
  };

  const rejectFetch = async (
    reason: AttachmentFetchRejectReason = "denied",
    expectedSessionId?: string,
  ): Promise<void> => {
    const inc = incomingRuntime;
    if (!inc) return;
    if (expectedSessionId !== undefined && inc.sessionId !== expectedSessionId) return;
    const msg =
      reason === "denied"
        ? "你已拒绝发送该附件"
        : reason === "expired"
          ? "附件取回请求已超时自动拒绝"
          : rejectReasonToUserMessage(reason);
    const { sessionId, requesterDeviceId, client, connGen, startEpoch, writeToken } = inc;
    const myDeviceId = session.getIdentity().myDeviceId;
    clearPendingSends({ sessionId, role: "responder" }, msg);
    teardownIncoming(inc, msg);
    ui.setIncomingState((prev) =>
      prev && prev.sessionId === sessionId
        ? { ...prev, phase: "rejected", rejectReason: reason, error: msg }
        : prev,
    );
    await emitPayload(
      requesterDeviceId,
      sessionId,
      {
        v: 1,
        kind: "pigeon-att-fetch-reject",
        sessionId,
        fromDeviceId: myDeviceId,
        toDeviceId: requesterDeviceId,
        reason,
        message: reason === "denied" ? "旧设备拒绝发送该附件" : rejectReasonToUserMessage(reason),
      },
      { client, connGen, startEpoch, writeToken },
    );
  };

  const cancelFetch = async (
    role: "responder" | "requester",
    expectedSessionId?: string,
  ): Promise<void> => {
    const myDeviceId = session.getIdentity().myDeviceId;
    if (role === "responder") {
      const inc = incomingRuntime;
      if (!inc) return;
      if (expectedSessionId !== undefined && inc.sessionId !== expectedSessionId) return;
      const { sessionId, requesterDeviceId, client, connGen, startEpoch, writeToken } = inc;
      clearPendingSends({ sessionId, role: "responder" }, "已取消发送附件");
      teardownIncoming(inc, "已取消发送附件");
      ui.setIncomingState((prev) =>
        prev && prev.sessionId === sessionId
          ? { ...prev, phase: "cancelled", rejectReason: "cancelled", error: "已取消发送该附件" }
          : prev,
      );
      await emitPayload(
        requesterDeviceId,
        sessionId,
        {
          v: 1,
          kind: "pigeon-att-fetch-cancel",
          sessionId,
          fromDeviceId: myDeviceId,
          toDeviceId: requesterDeviceId,
          reason: "responder_cancelled",
        },
        { client, connGen, startEpoch, writeToken },
      );
      return;
    }

    const out = outgoingRuntime;
    if (!out) return;
    if (expectedSessionId !== undefined && out.sessionId !== expectedSessionId) return;
    const { sessionId, targetDeviceId, client, connGen, startEpoch, writeToken } = out;
    failRequesterSession(sessionId, "cancelled", "已取消取回附件，可随时重新发起", "cancelled");
    await emitPayload(
      targetDeviceId,
      sessionId,
      {
        v: 1,
        kind: "pigeon-att-fetch-cancel",
        sessionId,
        fromDeviceId: myDeviceId,
        toDeviceId: targetDeviceId,
        reason: "requester_cancelled",
      },
      { client, connGen, startEpoch, writeToken },
    );
  };

  const dismissModal = (role: "responder" | "requester", expectedSessionId?: string) => {
    if (role === "responder") {
      ui.setIncomingState((prev) => {
        if (!prev) return null;
        if (expectedSessionId !== undefined && prev.sessionId !== expectedSessionId) return prev;
        if (prev.phase === "awaiting_approval" || prev.phase === "sending") return prev;
        return null;
      });
    } else {
      ui.setOutgoingState((prev) => {
        if (!prev) return null;
        if (expectedSessionId !== undefined && prev.sessionId !== expectedSessionId) return prev;
        if (prev.phase === "awaiting_approval" || prev.phase === "receiving" || prev.phase === "verifying") {
          return prev;
        }
        return null;
      });
    }
  };

  const approveFetch = async (expectedSessionId?: string): Promise<void> => {
    const inc = incomingRuntime;
    if (!inc || inc.phase !== "awaiting_approval" || inc.cancelled || inc.approving) return;
    if (expectedSessionId !== undefined && inc.sessionId !== expectedSessionId) return;
    const ident = session.getIdentity();
    if (
      ident.startEpoch !== inc.startEpoch ||
      ident.writeToken !== inc.writeToken ||
      !session.isCryptoReady()
    ) {
      failResponderSession(inc.sessionId, "cancelled", "会话已锁定或已切换，发送已中止");
      return;
    }
    if (now() > inc.expiresAt) {
      await rejectFetch("expired");
      return;
    }

    inc.approving = true;
    if (inc.expiryTimer) {
      clearTimeout(inc.expiryTimer);
      inc.expiryTimer = null;
    }

    const encryptedChunks: Array<{ nonceB64: string; ctB64: string }> = [];
    let fileKey: Uint8Array | null = null;
    let delGenBefore = storage.getPhysicalDeleteGen(inc.localStorageId);

    const sendBinding = (awaitAck = false): HistorySyncSendBinding => ({
      client: inc.client,
      connGen: inc.connGen,
      startEpoch: inc.startEpoch,
      writeToken: inc.writeToken,
      isStillValid: () => isIncomingAliveAndSafe(inc, delGenBefore),
      ...(awaitAck ? { awaitRelayAck: { role: "responder" as const } } : {}),
    });

    try {
      // 阶段 1：仅在槽锁内读盘、完整性校验与临时会话密钥加密（绝不跨网络 await 持锁，绝不读取未经校验的坏文件）
      let readErrorReason: AttachmentFetchRejectReason | null = null;
      let readErrorText = "";
      fileKey = generateFileKey();
      inc.fileKey = fileKey;

      await storage.withFileSlotLock(inc.localStorageId, async () => {
        if (inc.cancelled || incomingRuntime !== inc) return;
        delGenBefore = storage.getPhysicalDeleteGen(inc.localStorageId);
        if (
          storage.isSlotBlocked(inc.localStorageId) ||
          storage.isConversationBlocked({
            contactId: inc.contactId,
            contactFpr: inc.contactFpr,
            groupId: inc.groupId,
          })
        ) {
          readErrorReason = "not_found";
          readErrorText = "本机附件原件或所属会话正在删除，无法发送";
          return;
        }
        const info = await storage.attachmentInfo(inc.localStorageId);
        if (inc.cancelled || incomingRuntime !== inc || !session.isCryptoReady()) return;
        if (
          storage.isSlotBlocked(inc.localStorageId) ||
          storage.isConversationBlocked({
            contactId: inc.contactId,
            contactFpr: inc.contactFpr,
            groupId: inc.groupId,
          }) ||
          storage.getPhysicalDeleteGen(inc.localStorageId) !== delGenBefore
        ) {
          readErrorReason = "not_found";
          readErrorText = "本机附件原件或所属会话正在删除，无法发送";
          return;
        }
        if (!isLocalFileMetaCompatible(info, inc)) {
          readErrorReason = "not_found";
          readErrorText = "本机未找到匹配的完整附件原件";
          return;
        }

        const abortCtrl = new AbortController();
        inc.readAbortCtrl = abortCtrl;
        const plainChunks: Uint8Array[] = [];
        let leftover = new Uint8Array(0);
        try {
          await streamDecryptLocalAttachment(
            inc.localStorageId,
            null,
            async (offset, length) => {
              const res = await storage.attachmentReadChunk(inc.localStorageId, offset, length);
              if (abortCtrl.signal.aborted) throw new Error("已取消读取附件");
              return {
                bytes: res.dataB64 ? unb64(res.dataB64) : new Uint8Array(0),
                totalSize: res.totalSize,
                eof: res.eof,
              };
            },
            async (plain) => {
              const combined = new Uint8Array(leftover.byteLength + plain.byteLength);
              combined.set(leftover, 0);
              combined.set(plain, leftover.byteLength);
              zeroizeBytes(leftover);
              let off = 0;
              while (combined.byteLength - off >= FILE_CHUNK_SIZE) {
                plainChunks.push(combined.slice(off, off + FILE_CHUNK_SIZE));
                off += FILE_CHUNK_SIZE;
              }
              leftover = combined.slice(off);
              zeroizeBytes(combined);
            },
            {
              requireEncrypted: true,
              expectedPlainSize: inc.size,
              expectedSha256: inc.sha256,
              signal: abortCtrl.signal,
              decryptFrame: (s, i, frameBytes, dOpts) =>
                storage.decryptLocalAttachmentChunk(s, i, frameBytes, dOpts),
            },
          );
          if (leftover.byteLength > 0 || plainChunks.length === 0) {
            plainChunks.push(leftover);
            leftover = new Uint8Array(0);
          } else {
            zeroizeBytes(leftover);
          }
          if (plainChunks.length !== inc.totalChunks) {
            readErrorReason = "not_found";
            readErrorText = "本机附件分片数量与记录不一致，无法发送";
            return;
          }
          for (let idx = 0; idx < plainChunks.length; idx += 1) {
            const plainSlice = plainChunks[idx];
            const enc = encryptFileChunk({
              fileKey: fileKey!,
              fileId: inc.fileId,
              idx,
              totalChunks: inc.totalChunks,
              fileSha256: inc.sha256,
              plaintext: plainSlice,
            });
            zeroizeBytes(plainSlice);
            encryptedChunks.push(enc);
          }
        } catch {
          readErrorReason = "not_found";
          readErrorText = "本机附件原件已损坏、不完整或无法解密";
        } finally {
          if (inc.readAbortCtrl === abortCtrl) inc.readAbortCtrl = null;
          zeroizeBytes(leftover);
          for (const p of plainChunks) zeroizeBytes(p);
        }
      });

      if (inc.cancelled || incomingRuntime !== inc || !session.isCryptoReady()) return;
      if (readErrorReason) {
        const reason = readErrorReason;
        const text = readErrorText;
        failResponderSession(inc.sessionId, reason, text);
        await emitPayload(
          inc.requesterDeviceId,
          inc.sessionId,
          {
            v: 1,
            kind: "pigeon-att-fetch-reject",
            sessionId: inc.sessionId,
            fromDeviceId: ident.myDeviceId,
            toDeviceId: inc.requesterDeviceId,
            reason,
            message: reason === "not_found" ? "旧设备上的附件原件已损坏或不存在" : text,
          },
          {
            client: inc.client,
            connGen: inc.connGen,
            startEpoch: inc.startEpoch,
            writeToken: inc.writeToken,
          },
        );
        return;
      }

      inc.phase = "sending";
      ui.setIncomingState((prev) =>
        prev && prev.sessionId === inc.sessionId
          ? { ...prev, phase: "sending", sentChunks: 0, error: null }
          : prev,
      );

      const acceptRes = await emitPayload(
        inc.requesterDeviceId,
        inc.sessionId,
        {
          v: 1,
          kind: "pigeon-att-fetch-accept",
          sessionId: inc.sessionId,
          fromDeviceId: ident.myDeviceId,
          toDeviceId: inc.requesterDeviceId,
          fileId: inc.fileId,
          size: inc.size,
          sha256: inc.sha256,
          totalChunks: inc.totalChunks,
          fileKeyB64: b64(fileKey),
        },
        sendBinding(true),
      );
      if (!acceptRes.ok) {
        if (incomingRuntime === inc && !inc.cancelled) {
          failResponderSession(inc.sessionId, acceptRes.reason ?? "error", acceptRes.error || "发送确认帧失败");
        }
        return;
      }
      if (acceptRes.delivered === 0 && acceptRes.queued === 0) {
        failResponderSession(inc.sessionId, "offline", rejectReasonToUserMessage("offline"));
        return;
      }

      // 阶段 2：逐片发送并等待接收端完成本地加密落盘后回传 chunk-ack（绝不盲发）
      for (let idx = 0; idx < encryptedChunks.length; idx += 1) {
        if (inc.cancelled || incomingRuntime !== inc) return;
        if (!isIncomingAliveAndSafe(inc, delGenBefore)) {
          await cancelFetch("responder");
          return;
        }
        const ackPromise = new Promise<void>((resolve, reject) => {
          const timer = setTimeout(() => {
            inc.ackWaiters.delete(idx);
            reject(new Error(`等待分片 ${idx + 1}/${inc.totalChunks} 确认超时`));
          }, chunkAckTimeoutMs);
          inc.ackWaiters.set(idx, { resolve, reject, timer });
        });
        // 预先挂载 rejection 兜底：若在 await emitPayload 尚未返回期间会话被取消/超时导致 ackPromise 被 reject，杜绝 unhandled rejection
        ackPromise.catch(() => {});

        const chunkPayload = encryptedChunks[idx];
        const sendRes = await emitPayload(
          inc.requesterDeviceId,
          inc.sessionId,
          {
            v: 1,
            kind: "pigeon-att-fetch-chunk",
            sessionId: inc.sessionId,
            fromDeviceId: ident.myDeviceId,
            toDeviceId: inc.requesterDeviceId,
            fileId: inc.fileId,
            idx,
            totalChunks: inc.totalChunks,
            fileSha256: inc.sha256,
            nonceB64: chunkPayload.nonceB64,
            ctB64: chunkPayload.ctB64,
          },
          sendBinding(true),
        );
        if (!sendRes.ok) {
          const w = inc.ackWaiters.get(idx);
          if (w) {
            clearTimeout(w.timer);
            inc.ackWaiters.delete(idx);
          }
          ackPromise.catch(() => {});
          if (incomingRuntime === inc && !inc.cancelled) {
            if (!isIncomingAliveAndSafe(inc, delGenBefore)) {
              await cancelFetch("responder");
            } else {
              failResponderSession(inc.sessionId, sendRes.reason ?? "error", sendRes.error || "发送分片失败");
            }
          }
          return;
        }
        if (sendRes.delivered === 0 && sendRes.queued === 0) {
          const w = inc.ackWaiters.get(idx);
          if (w) {
            clearTimeout(w.timer);
            inc.ackWaiters.delete(idx);
          }
          ackPromise.catch(() => {});
          if (incomingRuntime === inc && !inc.cancelled) {
            failResponderSession(inc.sessionId, "offline", rejectReasonToUserMessage("offline"));
          }
          return;
        }
        await ackPromise;
        // 释放已确认分片引用，降低内存驻留
        encryptedChunks[idx] = { nonceB64: "", ctB64: "" };
        if (inc.cancelled || incomingRuntime !== inc) return;
        inc.sentChunks = idx + 1;
        ui.setIncomingState((prev) =>
          prev && prev.sessionId === inc.sessionId ? { ...prev, sentChunks: idx + 1 } : prev,
        );
        if (sendPacingMs > 0 && idx + 1 < encryptedChunks.length) {
          await new Promise<void>((r) => setTimeout(r, sendPacingMs));
        }
      }

      if (inc.cancelled || incomingRuntime !== inc) return;
      if (!isIncomingAliveAndSafe(inc, delGenBefore)) {
        await cancelFetch("responder");
        return;
      }

      // P1-16: 预注册 done-ack 追踪器，允许 done-ack 早于中继 sync_ack 抵达
      const pendingDoneTracker: AwaitingDoneAckResponder = {
        sessionId: inc.sessionId,
        requesterDeviceId: inc.requesterDeviceId,
        fileId: inc.fileId,
        sha256: inc.sha256,
        totalChunks: inc.totalChunks,
        relayDoneAccepted: false,
        receiverDoneConfirmed: false,
        client: inc.client,
        connGen: inc.connGen,
        timer: setTimeout(() => {
          if (awaitingDoneAckResponder === pendingDoneTracker) {
            awaitingDoneAckResponder = null;
          }
        }, Math.max(chunkAckTimeoutMs, idleTimeoutMs)),
      };
      awaitingDoneAckResponder = pendingDoneTracker;

      const doneRes = await emitPayload(
        inc.requesterDeviceId,
        inc.sessionId,
        {
          v: 1,
          kind: "pigeon-att-fetch-done",
          sessionId: inc.sessionId,
          fromDeviceId: ident.myDeviceId,
          toDeviceId: inc.requesterDeviceId,
          fileId: inc.fileId,
          size: inc.size,
          sha256: inc.sha256,
          totalChunks: inc.totalChunks,
        },
        sendBinding(true),
      );
      if (!doneRes.ok) {
        clearAwaitingDoneAckResponder({
          sessionId: pendingDoneTracker.sessionId,
          client: pendingDoneTracker.client,
          connGen: pendingDoneTracker.connGen,
        });
        if (incomingRuntime === inc && !inc.cancelled) {
          failResponderSession(inc.sessionId, doneRes.reason ?? "error", doneRes.error || "发送完成帧失败");
        }
        return;
      }
      if (doneRes.delivered === 0 && doneRes.queued === 0) {
        clearAwaitingDoneAckResponder({
          sessionId: pendingDoneTracker.sessionId,
          client: pendingDoneTracker.client,
          connGen: pendingDoneTracker.connGen,
        });
        if (incomingRuntime === inc && !inc.cancelled) {
          failResponderSession(inc.sessionId, "offline", rejectReasonToUserMessage("offline"));
        }
        return;
      }

      pendingDoneTracker.relayDoneAccepted = true;
      const confirmed = pendingDoneTracker.receiverDoneConfirmed;
      if (confirmed) {
        clearAwaitingDoneAckResponder({
          sessionId: pendingDoneTracker.sessionId,
          client: pendingDoneTracker.client,
          connGen: pendingDoneTracker.connGen,
        });
      }

      teardownIncoming(inc);
      ui.setIncomingState((prev) =>
        prev && prev.sessionId === inc.sessionId
          ? {
              ...prev,
              phase: "done",
              sentChunks: inc.totalChunks,
              deliveryState: confirmed ? "receiver_confirmed" : "relay_accepted",
              error: null,
            }
          : prev,
      );
      ui.toast(`已发送附件原件：${inc.fileName}`, "success");
    } catch (err) {
      if (incomingRuntime === inc && !inc.cancelled) {
        const msg = err instanceof Error ? err.message : "发送附件失败";
        failResponderSession(inc.sessionId, "error", msg);
      }
    } finally {
      if (fileKey) {
        zeroizeBytes(fileKey);
        if (inc.fileKey === fileKey) inc.fileKey = null;
      }
      encryptedChunks.length = 0;
    }
  };

  const handleIncomingReq = async (
    req: AttachmentFetchReqPayload,
    fromDeviceId: string,
    queueId: number | undefined,
    ctx: HistorySyncIncomingContext,
  ) => {
    const ident = session.getIdentity();
    const myFpr = normalizeFpr(ident.myFpr);
    const requestKey = `${fromDeviceId}:${req.sessionId}`;
    if ((cancelledRequests.get(requestKey) ?? 0) > now()) {
      ackIfNeeded(ctx.boundClient, queueId);
      return;
    }
    cancelledRequests.delete(requestKey);
    const sendReject = async (reason: AttachmentFetchRejectReason, message: string) => {
      await emitPayload(
        fromDeviceId,
        req.sessionId,
        {
          v: 1,
          kind: "pigeon-att-fetch-reject",
          sessionId: req.sessionId,
          fromDeviceId: ident.myDeviceId,
          toDeviceId: fromDeviceId,
          reason,
          message,
        },
        {
          client: ctx.boundClient,
          connGen: ctx.startConnGen,
          startEpoch: ctx.startEpoch,
          writeToken: ctx.writeToken,
          isStillValid: () => ctx.isCurrent() && !cancelledRequests.has(requestKey),
        },
      );
    };

    const freshness = validateAttachmentFetchReqFreshness(req, now());
    if (!freshness.ok) {
      await sendReject(
        freshness.reason === "expired" ? "expired" : "error",
        freshness.reason === "expired" ? "附件取回请求已过期" : "附件取回请求时间无效",
      );
      if (ctx.isCurrent()) ackIfNeeded(ctx.boundClient, queueId);
      return;
    }

    // 幂等去重：相同 sessionId + requesterDeviceId 直接 ACK，不误报 busy（覆盖已就绪与查库预占两种状态）
    if (incomingRuntime) {
      if (
        incomingRuntime.sessionId === req.sessionId &&
        incomingRuntime.requesterDeviceId === fromDeviceId
      ) {
        ackIfNeeded(ctx.boundClient, queueId);
        return;
      }
      await sendReject("busy", "旧设备正在处理另一项附件取回请求，请稍后重试");
      if (ctx.isCurrent()) ackIfNeeded(ctx.boundClient, queueId);
      return;
    }
    if (pendingIncomingReq) {
      if (
        pendingIncomingReq.sessionId === req.sessionId &&
        pendingIncomingReq.requesterDeviceId === fromDeviceId
      ) {
        ackIfNeeded(ctx.boundClient, queueId);
        return;
      }
      await sendReject("busy", "旧设备正在处理另一项附件取回请求，请稍后重试");
      if (ctx.isCurrent()) ackIfNeeded(ctx.boundClient, queueId);
      return;
    }

    if (
      req.size > MAX_ATTACHMENT_FETCH_BYTES ||
      req.totalChunks > MAX_ATTACHMENT_FETCH_CHUNKS ||
      req.totalChunks !== totalChunksForSize(req.size)
    ) {
      await sendReject("too_large", "该附件超过按需取回大小上限（16 MiB），请在旧设备本地导出后传输");
      if (ctx.isCurrent()) ackIfNeeded(ctx.boundClient, queueId);
      return;
    }

    // 在首个 await 前同步预占查库请求槽：保证并发重复请求幂等、其他请求回 busy、查库期间 cancel 可精准终止
    const reservation = {
      sessionId: req.sessionId,
      requesterDeviceId: fromDeviceId,
      client: ctx.boundClient,
      connGen: ctx.startConnGen,
      queueId,
      startEpoch: ctx.startEpoch,
      writeToken: ctx.writeToken,
      cancelled: false,
    };
    pendingIncomingReq = reservation;
    const isReservationAlive = () =>
      ctx.isCurrent() && !reservation.cancelled && pendingIncomingReq === reservation;

    // 严格按本机已授权联系人/群组与消息表核验，绝不信任远端提供的 storageId/name/mime
    let contactId: number | null = null;
    let contactFpr: string | null = null;
    let groupId: string | null = null;
    let conversationLabel = "";
    let rawRows: Message[] = [];

    try {
      if (req.targetType === "dm") {
        const peerFpr = normalizeFpr(req.peerFpr ?? "");
        if (!peerFpr || storage.isRoomBoundDmFpr(peerFpr)) {
          await sendReject("not_found", "未找到可发送的对应会话");
          if (isReservationAlive()) ackIfNeeded(ctx.boundClient, queueId);
          return;
        }
        const contacts = await storage.contactsList();
        if (!isReservationAlive()) return;
        const contact = contacts.find((c) => normalizeFpr(c.fingerprint) === peerFpr);
        if (!contact) {
          await sendReject("not_found", "旧设备上未找到对应联系人或消息");
          if (isReservationAlive()) ackIfNeeded(ctx.boundClient, queueId);
          return;
        }
        contactId = contact.id;
        contactFpr = peerFpr;
        conversationLabel = `私聊：${contact.name || peerFpr.slice(0, 8)}`;
        rawRows = await storage.messagesList(contact.id);
      } else {
        const gid = (req.groupId ?? "").trim().toLowerCase();
        if (!gid || storage.isRoomBoundGroupId(gid)) {
          await sendReject("not_found", "未找到可发送的对应群组会话");
          if (isReservationAlive()) ackIfNeeded(ctx.boundClient, queueId);
          return;
        }
        const groups = await storage.groupsList();
        if (!isReservationAlive()) return;
        const group = groups.find((g) => g.id.trim().toLowerCase() === gid);
        if (!group) {
          await sendReject("not_found", "旧设备上未找到对应群组");
          if (isReservationAlive()) ackIfNeeded(ctx.boundClient, queueId);
          return;
        }
        groupId = gid;
        conversationLabel = `群聊：${group.name || gid}`;
        rawRows = await storage.messagesListByGroup(gid);
      }
      if (!isReservationAlive()) return;

      if (storage.isConversationBlocked({ contactId, contactFpr, groupId })) {
        await sendReject("not_found", "旧设备上的该会话正在删除");
        if (isReservationAlive()) ackIfNeeded(ctx.boundClient, queueId);
        return;
      }

      // 解密前先按 msgId 与非房间渠道过滤，避免解密整会话
      const rawCandidates = rawRows.filter((m) => m.msgId === req.msgId && m.channel !== "room");
      if (rawCandidates.length === 0) {
        await sendReject("not_found", "旧设备上未找到匹配附件描述的消息或已取消");
        if (isReservationAlive()) ackIfNeeded(ctx.boundClient, queueId);
        return;
      }

      const { rows, failedIds } = await session.decryptMessageRowsWithStatus(rawCandidates);
      if (!isReservationAlive()) return;
      if (storage.isConversationBlocked({ contactId, contactFpr, groupId })) {
        await sendReject("not_found", "旧设备上的该会话正在删除");
        if (isReservationAlive()) ackIfNeeded(ctx.boundClient, queueId);
        return;
      }

      // 群聊中可能存在多条同 msgId（不同发送者）消息：禁止仅取首条同 msgId，必须按完整附件描述符逐条核验
      const candidates: Array<{
        msg: Message;
        att: NonNullable<ReturnType<typeof parseAttachmentMessage>>;
        localStorageId: string;
      }> = [];
      const failed = new Set(failedIds);
      for (const m of rows) {
        if (failed.has(m.id) || m.msgId !== req.msgId) continue;
        const att = matchMessageAttachmentDescriptor(m, req);
        if (!att) continue;
        candidates.push({ msg: m, att, localStorageId: att.storageId ?? att.fileId });
      }
      if (candidates.length === 0) {
        if (failed.size) throw new Error("无法完整核验候选消息");
        await sendReject("not_found", "旧设备上未找到匹配附件描述的消息或已取消");
        if (isReservationAlive()) ackIfNeeded(ctx.boundClient, queueId);
        return;
      }

      // 核心安全不变量：仅使用响应端自己 DB 记录的 storageId/fileId，彻底杜绝任意文件读取
      let selected: {
        msg: Message;
        att: NonNullable<ReturnType<typeof parseAttachmentMessage>>;
        localStorageId: string;
        delGenBefore: number;
      } | null = null;
      for (const cand of candidates) {
        if (storage.isSlotBlocked(cand.localStorageId)) continue;
        const delGenBefore = storage.getPhysicalDeleteGen(cand.localStorageId);
        const info = await storage.attachmentInfo(cand.localStorageId);
        if (!isReservationAlive()) return;
        if (storage.isConversationBlocked({ contactId, contactFpr, groupId })) {
          await sendReject("not_found", "旧设备上的该会话正在删除");
          if (isReservationAlive()) ackIfNeeded(ctx.boundClient, queueId);
          return;
        }
        if (
          storage.isSlotBlocked(cand.localStorageId) ||
          storage.getPhysicalDeleteGen(cand.localStorageId) !== delGenBefore
        ) {
          continue;
        }
        if (
          isLocalFileMetaCompatible(info, {
            size: cand.att.size,
            sha256: cand.att.sha256.toLowerCase(),
            totalChunks: cand.att.totalChunks,
          })
        ) {
          selected = { ...cand, delGenBefore };
          break;
        }
      }
      if (!selected) {
        await sendReject("not_found", "旧设备上未找到该附件的完整原件");
        if (isReservationAlive()) ackIfNeeded(ctx.boundClient, queueId);
        return;
      }

      const { msg: localMsg, att, localStorageId, delGenBefore } = selected;
      if (!isReservationAlive()) return;
      if (
        storage.isConversationBlocked({ contactId, contactFpr, groupId }) ||
        storage.isSlotBlocked(localStorageId) ||
        storage.getPhysicalDeleteGen(localStorageId) !== delGenBefore
      ) {
        await sendReject("not_found", "旧设备上的附件原件正在删除或已失效");
        if (isReservationAlive()) ackIfNeeded(ctx.boundClient, queueId);
        return;
      }

      // 异步检查期间可能已插入另一请求
      if (incomingRuntime) {
        await sendReject("busy", "旧设备正在处理另一项附件取回请求，请稍后重试");
        if (isReservationAlive()) ackIfNeeded(ctx.boundClient, queueId);
        return;
      }

      const pairCode = deriveAttachmentFetchPairCode(myFpr, req.sessionId, fromDeviceId, ident.myDeviceId);
      const safeExpiresAt = Math.min(req.expiresAt, now() + sessionTtlMs);
      const remainMs = Math.max(1000, safeExpiresAt - now());
      const rt: IncomingAttachmentFetchRuntime = {
        sessionId: req.sessionId,
        requesterDeviceId: fromDeviceId,
        requesterName: sanitizeDeviceName(req.requesterName) || fromDeviceId.slice(0, 8),
        pairCode,
        expiresAt: safeExpiresAt,
        phase: "awaiting_approval",
        targetType: req.targetType,
        contactId,
        contactFpr,
        groupId,
        conversationLabel,
        msgId: localMsg.msgId,
        localStorageId,
        fileId: att.fileId,
        fileName: att.name,
        mime: att.mime,
        size: att.size,
        sha256: att.sha256.toLowerCase(),
        totalChunks: att.totalChunks,
        sentChunks: 0,
        fileKey: null,
        readAbortCtrl: null,
        expiryTimer: null,
        ackWaiters: new Map(),
        cancelled: false,
        approving: false,
        client: ctx.boundClient,
        connGen: ctx.startConnGen,
        startEpoch: ctx.startEpoch,
        writeToken: ctx.writeToken,
      };
      pendingIncomingReq = null;
      incomingRuntime = rt;
      rt.expiryTimer = setTimeout(() => {
        if (incomingRuntime === rt && rt.phase === "awaiting_approval") {
          void rejectFetch("expired");
        }
      }, remainMs);

      ui.setIncomingState(() => ({
        sessionId: rt.sessionId,
        requesterDeviceId: rt.requesterDeviceId,
        requesterName: rt.requesterName,
        pairCode: rt.pairCode,
        expiresAt: rt.expiresAt,
        phase: "awaiting_approval",
        targetType: rt.targetType,
        conversationLabel: rt.conversationLabel,
        msgId: rt.msgId,
        fileId: rt.fileId,
        fileName: rt.fileName,
        mime: rt.mime,
        size: rt.size,
        sha256: rt.sha256,
        totalChunks: rt.totalChunks,
        sentChunks: 0,
        deliveryState: "pending",
        error: null,
      }));
      ackIfNeeded(ctx.boundClient, queueId);
    } catch {
      if (isReservationAlive()) {
        await sendReject("error", "旧设备核验附件失败，请稍后重试");
        if (isReservationAlive()) ackIfNeeded(ctx.boundClient, queueId);
      }
    } finally {
      if (pendingIncomingReq === reservation) {
        pendingIncomingReq = null;
      }
    }
  };

  const handlePayload = async (
    payload: AttachmentFetchPayload,
    fromDeviceId: string,
    queueId: number | undefined,
    ctx: HistorySyncIncomingContext,
  ): Promise<void> => {
    if (!ctx.isCurrent()) return;

    switch (payload.kind) {
      case "pigeon-att-fetch-req":
        await handleIncomingReq(payload, fromDeviceId, queueId, ctx);
        return;

      case "pigeon-att-fetch-accept": {
        const out = outgoingRuntime;
        if (
          !out ||
          out.sessionId !== payload.sessionId ||
          out.targetDeviceId !== fromDeviceId ||
          out.phase !== "awaiting_approval" ||
          out.connGen !== ctx.startConnGen ||
          out.client !== ctx.boundClient
        ) {
          ackIfNeeded(ctx.boundClient, queueId);
          return;
        }
        if (
          payload.fileId !== out.fileId ||
          payload.size !== out.size ||
          payload.sha256 !== out.sha256 ||
          payload.totalChunks !== out.totalChunks
        ) {
          failRequesterSession(out.sessionId, "error", "旧设备返回的附件元信息与请求不一致，已中止取回");
          ackIfNeeded(ctx.boundClient, queueId);
          return;
        }
        let decodedKey: Uint8Array;
        try {
          decodedKey = unb64(payload.fileKeyB64);
          if (decodedKey.byteLength !== 32) {
            zeroizeBytes(decodedKey);
            throw new Error("bad_key_len");
          }
        } catch {
          failRequesterSession(out.sessionId, "error", "旧设备返回的临时解密密钥无效，已中止取回");
          ackIfNeeded(ctx.boundClient, queueId);
          return;
        }
        if (out.fileKey) zeroizeBytes(out.fileKey);
        out.fileKey = decodedKey;
        out.phase = "receiving";
        armRequesterIdleTimer(out);
        ui.setOutgoingState((prev) =>
          prev && prev.sessionId === out.sessionId
            ? { ...prev, phase: "receiving", receivedChunks: 0, error: null }
            : prev,
        );
        ui.updateFileTransfer(out.storageId, {
          initial: {
            fileId: out.fileId,
            storageId: out.storageId,
            contactId: out.contactId,
            groupId: out.groupId,
            name: out.fileName,
            mime: out.mime,
            size: out.size,
            direction: "in",
            completedChunks: 0,
            totalChunks: out.totalChunks,
            stage: "transferring",
            status: "receiving",
            canRetryDownload: false,
            error: null,
          },
          completedChunks: 0,
          totalChunks: out.totalChunks,
          stage: "transferring",
          status: "receiving",
          canRetryDownload: false,
          error: null,
        });
        ackIfNeeded(ctx.boundClient, queueId);
        return;
      }

      case "pigeon-att-fetch-reject": {
        const out = outgoingRuntime;
        if (
          !out ||
          out.sessionId !== payload.sessionId ||
          out.targetDeviceId !== fromDeviceId ||
          out.connGen !== ctx.startConnGen ||
          out.client !== ctx.boundClient
        ) {
          ackIfNeeded(ctx.boundClient, queueId);
          return;
        }
        const text = rejectReasonToUserMessage(payload.reason, payload.message);
        failRequesterSession(out.sessionId, payload.reason, text, "rejected");
        ackIfNeeded(ctx.boundClient, queueId);
        return;
      }

      case "pigeon-att-fetch-chunk": {
        const out = outgoingRuntime;
        if (
          !out ||
          out.sessionId !== payload.sessionId ||
          out.targetDeviceId !== fromDeviceId ||
          out.phase !== "receiving" ||
          out.connGen !== ctx.startConnGen ||
          out.client !== ctx.boundClient
        ) {
          ackIfNeeded(ctx.boundClient, queueId);
          return;
        }
        if (
          payload.fileId !== out.fileId ||
          payload.totalChunks !== out.totalChunks ||
          payload.fileSha256 !== out.sha256 ||
          payload.idx < 0 ||
          payload.idx >= out.totalChunks
        ) {
          failRequesterSession(out.sessionId, "error", "收到的附件分片元数据不匹配，已中止取回");
          ackIfNeeded(ctx.boundClient, queueId);
          return;
        }

        const task = out.chunkQueue.then(async () => {
          const isChunkAlive = () => isOutgoingAlive(out, ctx);
          if (!isChunkAlive()) return;
          const chunkDelGenBefore = storage.getPhysicalDeleteGen(out.storageId);
          const isChunkBlocked = () => isOutgoingBlocked(out, chunkDelGenBefore);
          if (out.receivedChunkIdxs.has(payload.idx)) {
            if (isChunkBlocked()) {
              failRequesterSession(out.sessionId, "cancelled", "附件或所属会话正在删除，已停止写入", "cancelled");
              return;
            }
            // 幂等重回 chunk-ack 与中继 ACK；isStillValid 绑定 runtime 与删除代次，防止 sealAndSplit 挂起期间取消/删除后仍发出 chunk-ack
            const dupAckRes = await emitPayload(
              out.targetDeviceId,
              out.sessionId,
              {
                v: 1,
                kind: "pigeon-att-fetch-chunk-ack",
                sessionId: out.sessionId,
                fromDeviceId: session.getIdentity().myDeviceId,
                toDeviceId: out.targetDeviceId,
                fileId: out.fileId,
                idx: payload.idx,
              },
              {
                client: ctx.boundClient,
                connGen: ctx.startConnGen,
                startEpoch: out.startEpoch,
                writeToken: out.writeToken,
                isStillValid: () => isChunkAlive() && !isChunkBlocked(),
              },
            );
            if (!isChunkAlive()) return;
            if (isChunkBlocked()) {
              failRequesterSession(out.sessionId, "cancelled", "附件或所属会话正在删除，已停止写入", "cancelled");
              return;
            }
            if (!dupAckRes.ok && dupAckRes.reason === "cancelled") return;
            ackIfNeeded(ctx.boundClient, queueId);
            return;
          }
          if (!out.fileKey) {
            failRequesterSession(out.sessionId, "error", "临时解密密钥缺失，已中止取回");
            return;
          }

          let plain: Uint8Array;
          try {
            plain = decryptFileChunk({
              fileKey: out.fileKey,
              fileId: out.fileId,
              idx: payload.idx,
              totalChunks: out.totalChunks,
              fileSha256: out.sha256,
              nonceB64: payload.nonceB64,
              ctB64: payload.ctB64,
            });
          } catch {
            failRequesterSession(out.sessionId, "error", "附件分片解密校验失败，可重试取回");
            return;
          }

          let writeSucceeded = false;
          let blockedDeleted = false;
          let slotCollisionText: string | null = null;
          let delGenAtWrite = chunkDelGenBefore;
          try {
            await storage.withFileSlotLock(out.storageId, async () => {
              if (!isChunkAlive()) return;
              delGenAtWrite = storage.getPhysicalDeleteGen(out.storageId);
              const isLockedBlocked = () => isOutgoingBlocked(out, delGenAtWrite);
              if (isLockedBlocked()) {
                blockedDeleted = true;
                return;
              }
              const stillExists = await isLocalMessageStillPresent(out);
              if (!isChunkAlive()) return;
              if (isLockedBlocked() || !stillExists) {
                blockedDeleted = true;
                return;
              }
              const slotInfo = await storage.attachmentInfo(out.storageId);
              if (!isChunkAlive()) return;
              if (isLockedBlocked()) {
                blockedDeleted = true;
                return;
              }
              // Web 的 putChunk 为直接覆盖：只要已存在 verified!==false 的本机原件，绝不写覆盖该槽
              if (isProtectedExistingOriginal(slotInfo)) {
                slotCollisionText = isVerifiedMatchingOriginal(slotInfo, out)
                  ? "本机已存在已验证的相同原件，已停止覆盖写入"
                  : "本机附件存储槽位已存在其他或元数据不完整的原件，已拒绝覆盖，未标记为已保存";
                return;
              }
              const encLocal = await storage.encryptLocalAttachmentChunk(
                out.storageId,
                payload.idx,
                plain,
                out.totalChunks,
              );
              if (!isChunkAlive()) return;
              if (isLockedBlocked()) {
                blockedDeleted = true;
                return;
              }
              // 使用 withSameSessionEpochRetry 防定时维护推进 wsEpoch 导致写失败；每次重试前复核会话、删除状态与槽位保护
              await storage.withSameSessionEpochRetry(
                out.startEpoch,
                out.writeToken,
                out.wsEpoch,
                async (ep) => {
                  if (!isChunkAlive()) throw new Error("attachment_fetch_aborted");
                  if (isLockedBlocked()) {
                    blockedDeleted = true;
                    throw new Error("attachment_fetch_deleted");
                  }
                  // 消除 encryptLocalAttachmentChunk 与 attachmentPutChunk 之间的异步窗口：每次尝试均再次核验避免覆盖并发落盘的已验证原件
                  const slotInfoBeforePut = await storage.attachmentInfo(out.storageId);
                  if (!isChunkAlive()) throw new Error("attachment_fetch_aborted");
                  if (isLockedBlocked()) {
                    blockedDeleted = true;
                    throw new Error("attachment_fetch_deleted");
                  }
                  if (isProtectedExistingOriginal(slotInfoBeforePut)) {
                    slotCollisionText = isVerifiedMatchingOriginal(slotInfoBeforePut, out)
                      ? "本机已存在已验证的相同原件，已停止覆盖写入"
                      : "本机附件存储槽位已存在其他或元数据不完整的原件，已拒绝覆盖，未标记为已保存";
                    throw new Error("attachment_fetch_collision");
                  }
                  return storage.attachmentPutChunk(
                    out.storageId,
                    payload.idx,
                    bytesToBase64(encLocal),
                    ep || undefined,
                    out.writeToken ?? undefined,
                  );
                },
              );
              if (!isChunkAlive()) return;
              if (isLockedBlocked()) {
                blockedDeleted = true;
                return;
              }
              writeSucceeded = true;
            });
          } catch (err) {
            if (!isChunkAlive()) return;
            if (!slotCollisionText && !blockedDeleted) {
              if (isOutgoingBlocked(out, delGenAtWrite)) {
                failRequesterSession(out.sessionId, "cancelled", "附件或所属会话正在删除，已停止写入", "cancelled");
                return;
              }
              const msg = err instanceof Error ? err.message : "附件分片落盘失败";
              // 写盘失败绝不回传 chunk-ack 或中继 ACK
              failRequesterSession(out.sessionId, "error", `${msg}，未标记为已保存，可重试取回`);
              return;
            }
          } finally {
            zeroizeBytes(plain);
          }

          if (!isChunkAlive()) return;

          if (slotCollisionText) {
            failRequesterSession(out.sessionId, "error", slotCollisionText);
            return;
          }

          if (blockedDeleted || isOutgoingBlocked(out, delGenAtWrite)) {
            const myDeviceId = session.getIdentity().myDeviceId;
            failRequesterSession(out.sessionId, "cancelled", "附件或原消息已删除，已停止写入", "cancelled");
            await emitPayload(
              out.targetDeviceId,
              out.sessionId,
              {
                v: 1,
                kind: "pigeon-att-fetch-cancel",
                sessionId: out.sessionId,
                fromDeviceId: myDeviceId,
                toDeviceId: out.targetDeviceId,
                reason: "target_deleted",
              },
              {
                client: ctx.boundClient,
                connGen: ctx.startConnGen,
                startEpoch: out.startEpoch,
                writeToken: out.writeToken,
                isStillValid: () => ctx.isCurrent(),
              },
            );
            return;
          }
          if (!writeSucceeded) {
            return;
          }

          out.receivedChunkIdxs.add(payload.idx);
          armRequesterIdleTimer(out);
          ui.updateFileTransfer(out.storageId, {
            completedChunks: out.receivedChunkIdxs.size,
            totalChunks: out.totalChunks,
            stage: "transferring",
            status: "receiving",
            canRetryDownload: false,
            error: null,
          });
          ui.setOutgoingState((prev) =>
            prev && prev.sessionId === out.sessionId
              ? { ...prev, receivedChunks: out.receivedChunkIdxs.size }
              : prev,
          );

          const chunkAckRes = await emitPayload(
            out.targetDeviceId,
            out.sessionId,
            {
              v: 1,
              kind: "pigeon-att-fetch-chunk-ack",
              sessionId: out.sessionId,
              fromDeviceId: session.getIdentity().myDeviceId,
              toDeviceId: out.targetDeviceId,
              fileId: out.fileId,
              idx: payload.idx,
            },
            {
              client: ctx.boundClient,
              connGen: ctx.startConnGen,
              startEpoch: out.startEpoch,
              writeToken: out.writeToken,
              isStillValid: () => isChunkAlive() && !isOutgoingBlocked(out, delGenAtWrite),
            },
          );
          if (!isChunkAlive()) return;
          if (isOutgoingBlocked(out, delGenAtWrite)) {
            failRequesterSession(out.sessionId, "cancelled", "附件或所属会话正在删除，已停止确认", "cancelled");
            return;
          }
          if (!chunkAckRes.ok && chunkAckRes.reason === "cancelled") {
            return;
          }
          ackIfNeeded(ctx.boundClient, queueId);
          await finalizeRequesterIfReady(out, ctx);
        });
        out.chunkQueue = task.then(
          () => {},
          () => {},
        );
        await out.chunkQueue;
        return;
      }

      case "pigeon-att-fetch-chunk-ack": {
        const inc = incomingRuntime;
        if (
          !inc ||
          inc.sessionId !== payload.sessionId ||
          inc.requesterDeviceId !== fromDeviceId ||
          inc.fileId !== payload.fileId ||
          inc.connGen !== ctx.startConnGen ||
          inc.client !== ctx.boundClient
        ) {
          ackIfNeeded(ctx.boundClient, queueId);
          return;
        }
        const w = inc.ackWaiters.get(payload.idx);
        if (w) {
          clearTimeout(w.timer);
          inc.ackWaiters.delete(payload.idx);
          w.resolve();
        }
        ackIfNeeded(ctx.boundClient, queueId);
        return;
      }

      case "pigeon-att-fetch-done": {
        const out = outgoingRuntime;
        if (
          !out ||
          out.sessionId !== payload.sessionId ||
          out.targetDeviceId !== fromDeviceId ||
          (out.phase !== "receiving" && out.phase !== "verifying") ||
          out.connGen !== ctx.startConnGen ||
          out.client !== ctx.boundClient
        ) {
          ackIfNeeded(ctx.boundClient, queueId);
          return;
        }
        if (
          payload.fileId !== out.fileId ||
          payload.size !== out.size ||
          payload.sha256 !== out.sha256 ||
          payload.totalChunks !== out.totalChunks
        ) {
          failRequesterSession(out.sessionId, "error", "旧设备完成帧元数据不匹配，未标记为已保存");
          ackIfNeeded(ctx.boundClient, queueId);
          return;
        }
        out.donePayload = payload;
        out.doneQueueId = typeof queueId === "number" ? queueId : null;
        await out.chunkQueue;
        await finalizeRequesterIfReady(out, ctx);
        return;
      }

      case "pigeon-att-fetch-done-ack": {
        const tracker = awaitingDoneAckResponder;
        if (
          tracker &&
          tracker.sessionId === payload.sessionId &&
          tracker.requesterDeviceId === fromDeviceId &&
          tracker.fileId === payload.fileId &&
          tracker.sha256 === payload.sha256 &&
          tracker.totalChunks === payload.totalChunks &&
          tracker.client === ctx.boundClient &&
          tracker.connGen === ctx.startConnGen
        ) {
          tracker.receiverDoneConfirmed = true;
          ui.setIncomingState((prev) =>
            prev && prev.sessionId === payload.sessionId
              ? { ...prev, deliveryState: "receiver_confirmed" }
              : prev,
          );
          if (tracker.relayDoneAccepted) {
            clearAwaitingDoneAckResponder({
              sessionId: tracker.sessionId,
              client: tracker.client,
              connGen: tracker.connGen,
            });
          }
        }
        ackIfNeeded(ctx.boundClient, queueId);
        return;
      }

      case "pigeon-att-fetch-cancel": {
        const time = now();
        for (const [key, until] of cancelledRequests) {
          if (until <= time || cancelledRequests.size >= 128) cancelledRequests.delete(key);
        }
        cancelledRequests.set(`${fromDeviceId}:${payload.sessionId}`, time + sessionTtlMs);
        if (
          pendingIncomingReq &&
          pendingIncomingReq.sessionId === payload.sessionId &&
          pendingIncomingReq.requesterDeviceId === fromDeviceId &&
          pendingIncomingReq.connGen === ctx.startConnGen &&
          pendingIncomingReq.client === ctx.boundClient
        ) {
          const liveIdent = session.getIdentity();
          const cancelledReq = pendingIncomingReq;
          pendingIncomingReq.cancelled = true;
          pendingIncomingReq = null;
          // 仅在当前有效连接且同一会话代次下幂等确认已取消的原请求 queueId，防止中继重投
          if (
            ctx.isCurrent() &&
            liveIdent.startEpoch === cancelledReq.startEpoch &&
            liveIdent.writeToken === cancelledReq.writeToken
          ) {
            ackIfNeeded(ctx.boundClient, cancelledReq.queueId);
          }
        }
        const inc = incomingRuntime;
        if (
          inc &&
          inc.sessionId === payload.sessionId &&
          inc.requesterDeviceId === fromDeviceId &&
          inc.connGen === ctx.startConnGen &&
          inc.client === ctx.boundClient
        ) {
          clearPendingSends({ sessionId: inc.sessionId, role: "responder" }, "对方已取消附件取回");
          teardownIncoming(inc, "对方已取消附件取回");
          ui.setIncomingState((prev) =>
            prev && prev.sessionId === payload.sessionId
              ? { ...prev, phase: "cancelled", rejectReason: "cancelled", error: "新设备已取消附件取回" }
              : prev,
          );
        }
        const out = outgoingRuntime;
        if (
          out &&
          out.sessionId === payload.sessionId &&
          out.targetDeviceId === fromDeviceId &&
          out.connGen === ctx.startConnGen &&
          out.client === ctx.boundClient
        ) {
          failRequesterSession(
            out.sessionId,
            "cancelled",
            "旧设备已取消或中断发送，可重新发起取回",
            "cancelled",
          );
        }
        ackIfNeeded(ctx.boundClient, queueId);
        return;
      }
    }
  };

  return {
    clearPendingSends,
    clearAwaitingDoneAckResponder,
    abortAll,
    handleSyncAck,
    handleSyncError,
    requestFetch,
    approveFetch,
    rejectFetch,
    cancelFetch,
    dismissModal,
    handlePayload,
  };
}
