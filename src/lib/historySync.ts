// 同身份设备间端到端加密历史记录转移协议（Phase B）
// - 全部帧严格通过 sync_send(..., targetDeviceId) 定向单播，零云端永久留存
// - 独立域名域隔离：relay-history-sync:<myFpr>:<sessionId>:<fromDeviceId>:<toDeviceId>
// - 6 位视觉验证码由双方独立从 SHA-256 派生，绝不经网络传输
import { sha256 } from "@noble/hashes/sha2.js";
import { normalizeFpr } from "./bundle";
import { isValidDeviceId, MAX_SYNC_TEXT_CHARS, sanitizeDeviceName } from "./deviceSync";
import { encodeAttachmentMessage, parseAttachmentMessage } from "./fileTransfer";
import { randomSeed } from "./pq";
import type { Direction, Message, MessageChannel } from "./types";

export const HISTORY_SYNC_ROOM_PREFIX = "relay-history-sync:";
export const HISTORY_SESSION_TTL_MS = 2 * 60 * 1000;
export const HISTORY_MAX_FUTURE_SKEW_MS = 30 * 1000;
export const HISTORY_MAX_TTL_MS = 5 * 60 * 1000;
export const HISTORY_BATCH_TARGET_BYTES = 48 * 1024;
export const HISTORY_BATCH_MAX_BYTES = 256 * 1024;
export const HISTORY_CONTROL_MAX_BYTES = 16 * 1024;
export const HISTORY_MAX_BATCHES = 5000;
export const HISTORY_MAX_ITEMS_PER_BATCH = 200;
export const HISTORY_BATCH_ACK_TIMEOUT_MS = 30 * 1000;
export const HISTORY_RECEIVE_IDLE_TIMEOUT_MS = HISTORY_BATCH_ACK_TIMEOUT_MS * 2;
export const HISTORY_SEND_PACING_MS = 55;

const SESSION_ID_RE = /^[0-9a-f]{32}$/;
const GROUP_ID_RE = /^g_[a-z0-9_-]{4,64}$/i;
const MSG_ID_RE = /^[^\u0000-\u001f\u007f]{1,128}$/;
const VALID_STATUS_SET = new Set<Message["status"]>(["local", "sending", "sent", "queued", "read", "partial", "failed"]);
const VALID_CHANNEL_SET = new Set<MessageChannel>(["relay", "room", "offline"]);
const VALID_REJECT_REASONS = new Set<HistoryRejectReason>(["denied", "busy", "expired", "cancelled", "error"]);
const utf8Encoder = new TextEncoder();

export type HistoryRejectReason = "denied" | "busy" | "expired" | "cancelled" | "error";

export function isValidHistorySessionId(raw: unknown): raw is string {
  return typeof raw === "string" && SESSION_ID_RE.test(raw);
}

export function generateHistorySessionId(): string {
  const bytes = randomSeed(16);
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function historySyncRoomId(
  myFpr: string,
  sessionId: string,
  fromDeviceId: string,
  toDeviceId: string,
): string {
  return `${HISTORY_SYNC_ROOM_PREFIX}${normalizeFpr(myFpr)}:${sessionId}:${fromDeviceId}:${toDeviceId}`;
}

export function deriveHistoryPairCode(
  myFpr: string,
  sessionId: string,
  requesterDeviceId: string,
  responderDeviceId: string,
): string {
  const input = `pigeon-history-pair-v1|${normalizeFpr(myFpr)}|${sessionId}|${requesterDeviceId}|${responderDeviceId}`;
  const digest = sha256(utf8Encoder.encode(input));
  const value =
    (((digest[0] << 24) >>> 0) | (digest[1] << 16) | (digest[2] << 8) | digest[3]) >>> 0;
  const code = String(value % 1_000_000).padStart(6, "0");
  return `${code.slice(0, 3)} ${code.slice(3)}`;
}

export interface HistorySyncContact {
  fingerprint: string;
  name: string;
  publicKey: string;
  verified: boolean;
  createdAt: number;
  /** 可选联系人编辑修订时间戳（P1-06）；缺失时表示旧版快照或尚无修订记录，绝不以 createdAt 充当编辑时间 */
  updatedAt?: number;
}

export interface HistorySyncGroup {
  id: string;
  name: string;
  creator: string;
  members: string[];
  createdAt: number;
}

export interface HistorySyncMessage {
  targetType: "dm" | "group";
  peerFpr?: string;
  groupId?: string;
  direction: Direction;
  msgId: string;
  body: string;
  signatureOk: boolean;
  status: Message["status"];
  senderFpr: string;
  createdAt: number;
  /** 可选传输来源标记（P1-02）；旧版未标记消息保持省略，绝不伪造 */
  channel?: MessageChannel;
}

export interface HistoryReqPayload {
  v: 1;
  kind: "pigeon-history-req";
  sessionId: string;
  fromDeviceId: string;
  toDeviceId: string;
  requesterName: string;
  createdAt: number;
  expiresAt: number;
}

export interface HistoryAcceptPayload {
  v: 1;
  kind: "pigeon-history-accept";
  sessionId: string;
  fromDeviceId: string;
  toDeviceId: string;
  totalBatches: number;
  totalContacts: number;
  totalGroups: number;
  totalMessages: number;
  omittedContacts?: number;
  omittedGroups?: number;
  omittedMessages?: number;
  truncatedByBatchCap?: boolean;
}

export interface HistoryRejectPayload {
  v: 1;
  kind: "pigeon-history-reject";
  sessionId: string;
  fromDeviceId: string;
  toDeviceId: string;
  reason: HistoryRejectReason;
  message?: string;
}

export interface HistoryBatchPayload {
  v: 1;
  kind: "pigeon-history-batch";
  sessionId: string;
  fromDeviceId: string;
  toDeviceId: string;
  batchIdx: number;
  totalBatches: number;
  contacts?: HistorySyncContact[];
  groups?: HistorySyncGroup[];
  messages?: HistorySyncMessage[];
}

export interface HistoryBatchAckPayload {
  v: 1;
  kind: "pigeon-history-batch-ack";
  sessionId: string;
  fromDeviceId: string;
  toDeviceId: string;
  batchIdx: number;
}

export interface HistoryDonePayload {
  v: 1;
  kind: "pigeon-history-done";
  sessionId: string;
  fromDeviceId: string;
  toDeviceId: string;
  totalBatches: number;
  totalContacts: number;
  totalGroups: number;
  totalMessages: number;
  omittedContacts?: number;
  omittedGroups?: number;
  omittedMessages?: number;
  truncatedByBatchCap?: boolean;
}

export interface HistoryDoneAckPayload {
  v: 1;
  kind: "pigeon-history-done-ack";
  sessionId: string;
  fromDeviceId: string;
  toDeviceId: string;
  totalBatches: number;
}

export interface HistoryCancelPayload {
  v: 1;
  kind: "pigeon-history-cancel";
  sessionId: string;
  fromDeviceId: string;
  toDeviceId: string;
  reason?: string;
}

export type HistorySyncPayload =
  | HistoryReqPayload
  | HistoryAcceptPayload
  | HistoryRejectPayload
  | HistoryBatchPayload
  | HistoryBatchAckPayload
  | HistoryDonePayload
  | HistoryDoneAckPayload
  | HistoryCancelPayload;

export interface IncomingHistorySyncState {
  sessionId: string;
  requesterDeviceId: string;
  requesterName: string;
  pairCode: string;
  expiresAt: number;
  phase: "awaiting_approval" | "sending" | "done" | "rejected" | "cancelled" | "error";
  totalBatches: number;
  sentBatches: number;
  totalContacts: number;
  totalGroups: number;
  totalMessages: number;
  omittedContacts?: number;
  omittedGroups?: number;
  omittedMessages?: number;
  truncatedByBatchCap?: boolean;
  /** 区分“中继已接收完成帧”与“新设备端到端确认完成”（P1-16） */
  deliveryState?: "pending" | "relay_accepted" | "receiver_confirmed";
  error?: string | null;
}

export interface OutgoingHistorySyncState {
  sessionId: string;
  targetDeviceId: string;
  targetDeviceName: string;
  pairCode: string;
  expiresAt: number;
  phase: "awaiting_approval" | "receiving" | "done" | "rejected" | "cancelled" | "error";
  totalBatches: number;
  receivedBatches: number;
  importedContacts: number;
  skippedContacts: number;
  importedGroups: number;
  importedMessages: number;
  skippedMessages: number;
  totalContacts: number;
  totalGroups: number;
  totalMessages: number;
  omittedContacts?: number;
  omittedGroups?: number;
  omittedMessages?: number;
  truncatedByBatchCap?: boolean;
  error?: string | null;
}

function isValidFprHex(raw: unknown): raw is string {
  if (typeof raw !== "string") return false;
  const norm = normalizeFpr(raw);
  return /^[0-9a-f]{40}$/.test(norm) || /^[0-9a-f]{64}$/.test(norm);
}

function isSafeNonNegInt(raw: unknown, max = Number.MAX_SAFE_INTEGER): raw is number {
  return typeof raw === "number" && Number.isSafeInteger(raw) && raw >= 0 && raw <= max;
}

function isSafeTimestamp(raw: unknown): raw is number {
  return typeof raw === "number" && Number.isSafeInteger(raw) && raw > 0;
}

export function stripAttachmentForHistory(body: string): string {
  const att = parseAttachmentMessage(body);
  if (!att) return body;
  return encodeAttachmentMessage({
    fileId: att.fileId,
    name: att.name,
    mime: att.mime,
    size: att.size,
    sha256: att.sha256,
    totalChunks: att.totalChunks,
    ...(att.caption ? { caption: att.caption } : {}),
    syncedFromOtherDevice: true,
  });
}

export function validateHistoryReqFreshness(
  req: HistoryReqPayload,
  nowMs = Date.now(),
): { ok: true } | { ok: false; reason: "expired" | "invalid" } {
  if (req.createdAt > nowMs + HISTORY_MAX_FUTURE_SKEW_MS) {
    return { ok: false, reason: "invalid" };
  }
  if (req.expiresAt <= req.createdAt || req.expiresAt - req.createdAt > HISTORY_MAX_TTL_MS) {
    return { ok: false, reason: "invalid" };
  }
  if (nowMs > req.expiresAt) {
    return { ok: false, reason: "expired" };
  }
  return { ok: true };
}

export function packHistoryBatches(
  snapshot: {
    contacts: HistorySyncContact[];
    groups: HistorySyncGroup[];
    messages: HistorySyncMessage[];
  },
  meta: {
    sessionId: string;
    fromDeviceId: string;
    toDeviceId: string;
  },
  targetBytes = HISTORY_BATCH_TARGET_BYTES,
  maxBatches = HISTORY_MAX_BATCHES,
): {
  batches: HistoryBatchPayload[];
  totalContacts: number;
  totalGroups: number;
  totalMessages: number;
  omittedContacts: number;
  omittedGroups: number;
  omittedMessages: number;
  truncatedByBatchCap: boolean;
} {
  const safeMaxBatches = Math.max(0, Math.min(HISTORY_MAX_BATCHES, Math.floor(maxBatches)));
  const safeTarget = Math.min(HISTORY_BATCH_MAX_BYTES - 512, Math.max(2048, targetBytes));
  const rawBatches: Array<{
    contacts: HistorySyncContact[];
    groups: HistorySyncGroup[];
    messages: HistorySyncMessage[];
  }> = [];

  let curContacts: HistorySyncContact[] = [];
  let curGroups: HistorySyncGroup[] = [];
  let curMessages: HistorySyncMessage[] = [];
  let curItems = 0;

  const currentBytes = () => {
    const probe: HistoryBatchPayload = {
      v: 1,
      kind: "pigeon-history-batch",
      sessionId: meta.sessionId,
      fromDeviceId: meta.fromDeviceId,
      toDeviceId: meta.toDeviceId,
      batchIdx: HISTORY_MAX_BATCHES,
      totalBatches: HISTORY_MAX_BATCHES,
      ...(curContacts.length > 0 ? { contacts: curContacts } : {}),
      ...(curGroups.length > 0 ? { groups: curGroups } : {}),
      ...(curMessages.length > 0 ? { messages: curMessages } : {}),
    };
    return utf8Encoder.encode(JSON.stringify(probe)).byteLength;
  };

  const flush = () => {
    if (curItems === 0) return;
    rawBatches.push({ contacts: curContacts, groups: curGroups, messages: curMessages });
    curContacts = [];
    curGroups = [];
    curMessages = [];
    curItems = 0;
  };

  let totalContacts = 0;
  let totalGroups = 0;
  let totalMessages = 0;
  let omittedContacts = 0;
  let omittedGroups = 0;
  let omittedMessages = 0;
  let truncatedByBatchCap = false;

  type PushOutcome = "added" | "oversized" | "cap_reached";

  const pushItem = (
    bucket: "contacts" | "groups" | "messages",
    item: HistorySyncContact | HistorySyncGroup | HistorySyncMessage,
  ): PushOutcome => {
    if (rawBatches.length >= safeMaxBatches) return "cap_reached";
    const addToCurrent = () => {
      if (bucket === "contacts") curContacts.push(item as HistorySyncContact);
      else if (bucket === "groups") curGroups.push(item as HistorySyncGroup);
      else curMessages.push(item as HistorySyncMessage);
      curItems += 1;
    };
    const popFromCurrent = () => {
      if (bucket === "contacts") curContacts.pop();
      else if (bucket === "groups") curGroups.pop();
      else curMessages.pop();
      curItems -= 1;
    };

    if (curItems >= HISTORY_MAX_ITEMS_PER_BATCH) {
      flush();
      if (rawBatches.length >= safeMaxBatches) return "cap_reached";
    }
    addToCurrent();
    if (currentBytes() > safeTarget) {
      popFromCurrent();
      if (curItems > 0) {
        flush();
        if (rawBatches.length >= safeMaxBatches) return "cap_reached";
        addToCurrent();
        if (currentBytes() > HISTORY_BATCH_MAX_BYTES - 256) {
          // 单条记录自身超过批上限，安全跳过并精确计入遗漏
          popFromCurrent();
          return "oversized";
        }
      } else {
        // 单条记录自身超过安全目标，仅在不超过硬上限时允许独立成批
        addToCurrent();
        if (currentBytes() > HISTORY_BATCH_MAX_BYTES - 256) {
          popFromCurrent();
          return "oversized";
        }
      }
    }
    return "added";
  };

  // P1-17: 打包前逐条使用与接收端完全等价的 parseHistory* 规则校验（含 MAX_SYNC_TEXT_CHARS），
  // 确保任何产出批次均必然被 parseHistorySyncPayload 接受，且所有跳过/截断均有精确计数。
  for (let i = 0; i < snapshot.contacts.length; i += 1) {
    const valid = parseHistoryContact(snapshot.contacts[i]);
    if (!valid) {
      omittedContacts += 1;
      continue;
    }
    const res = pushItem("contacts", valid);
    if (res === "added") {
      totalContacts += 1;
    } else if (res === "cap_reached") {
      truncatedByBatchCap = true;
      omittedContacts += snapshot.contacts.length - i;
      break;
    } else {
      omittedContacts += 1;
    }
  }

  for (let i = 0; i < snapshot.groups.length; i += 1) {
    if (truncatedByBatchCap) {
      omittedGroups += snapshot.groups.length - i;
      break;
    }
    const valid = parseHistoryGroup(snapshot.groups[i]);
    if (!valid) {
      omittedGroups += 1;
      continue;
    }
    const res = pushItem("groups", valid);
    if (res === "added") {
      totalGroups += 1;
    } else if (res === "cap_reached") {
      truncatedByBatchCap = true;
      omittedGroups += snapshot.groups.length - i;
      break;
    } else {
      omittedGroups += 1;
    }
  }

  const sortedMsgs = [...snapshot.messages].sort((a, b) => a.createdAt - b.createdAt);
  for (let i = 0; i < sortedMsgs.length; i += 1) {
    if (truncatedByBatchCap) {
      omittedMessages += sortedMsgs.length - i;
      break;
    }
    const valid = parseHistoryMessage(sortedMsgs[i]);
    if (!valid) {
      omittedMessages += 1;
      continue;
    }
    const res = pushItem("messages", valid);
    if (res === "added") {
      totalMessages += 1;
    } else if (res === "cap_reached") {
      truncatedByBatchCap = true;
      omittedMessages += sortedMsgs.length - i;
      break;
    } else {
      omittedMessages += 1;
    }
  }

  if (curItems > 0) {
    if (rawBatches.length < safeMaxBatches) {
      flush();
    } else {
      truncatedByBatchCap = true;
      omittedContacts += curContacts.length;
      omittedGroups += curGroups.length;
      omittedMessages += curMessages.length;
      totalContacts = Math.max(0, totalContacts - curContacts.length);
      totalGroups = Math.max(0, totalGroups - curGroups.length);
      totalMessages = Math.max(0, totalMessages - curMessages.length);
    }
  }

  const totalBatches = rawBatches.length;
  const batches: HistoryBatchPayload[] = rawBatches.map((b, idx) => ({
    v: 1,
    kind: "pigeon-history-batch",
    sessionId: meta.sessionId,
    fromDeviceId: meta.fromDeviceId,
    toDeviceId: meta.toDeviceId,
    batchIdx: idx,
    totalBatches,
    ...(b.contacts.length > 0 ? { contacts: b.contacts } : {}),
    ...(b.groups.length > 0 ? { groups: b.groups } : {}),
    ...(b.messages.length > 0 ? { messages: b.messages } : {}),
  }));

  return {
    batches,
    totalContacts,
    totalGroups,
    totalMessages,
    omittedContacts,
    omittedGroups,
    omittedMessages,
    truncatedByBatchCap,
  };
}

export function encodeHistorySyncPayload(payload: HistorySyncPayload): string {
  return JSON.stringify(payload);
}

function parseHistoryContact(raw: unknown): HistorySyncContact | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const c = raw as Record<string, unknown>;
  if (!isValidFprHex(c.fingerprint)) return null;
  if (typeof c.name !== "string") return null;
  if (typeof c.publicKey !== "string" || !c.publicKey.trim()) return null;
  if (typeof c.verified !== "boolean") return null;
  if (!isSafeTimestamp(c.createdAt)) return null;
  let updatedAt: number | undefined;
  if (c.updatedAt !== undefined) {
    if (!isSafeTimestamp(c.updatedAt)) return null;
    updatedAt = c.updatedAt;
  }
  const fingerprint = normalizeFpr(c.fingerprint);
  return {
    fingerprint,
    name: sanitizeDeviceName(c.name) || fingerprint.slice(0, 8),
    publicKey: c.publicKey.trim(),
    verified: c.verified,
    createdAt: c.createdAt,
    ...(updatedAt !== undefined ? { updatedAt } : {}),
  };
}

function parseHistoryGroup(raw: unknown): HistorySyncGroup | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const g = raw as Record<string, unknown>;
  if (typeof g.id !== "string" || !GROUP_ID_RE.test(g.id.trim())) return null;
  if (typeof g.name !== "string" || !g.name.trim()) return null;
  if (!isValidFprHex(g.creator)) return null;
  if (!Array.isArray(g.members) || g.members.length === 0 || g.members.length > 256) return null;
  if (!isSafeTimestamp(g.createdAt)) return null;
  const members: string[] = [];
  const seen = new Set<string>();
  for (const m of g.members) {
    if (!isValidFprHex(m)) return null;
    const norm = normalizeFpr(m);
    if (!seen.has(norm)) {
      seen.add(norm);
      members.push(norm);
    }
  }
  return {
    id: g.id.trim().toLowerCase(),
    name: sanitizeDeviceName(g.name) || g.id.trim().slice(0, 12),
    creator: normalizeFpr(g.creator),
    members,
    createdAt: g.createdAt,
  };
}

function parseHistoryMessage(raw: unknown): HistorySyncMessage | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const m = raw as Record<string, unknown>;
  if (m.targetType !== "dm" && m.targetType !== "group") return null;
  if (m.direction !== "in" && m.direction !== "out") return null;
  if (typeof m.msgId !== "string" || !MSG_ID_RE.test(m.msgId)) return null;
  if (typeof m.body !== "string" || m.body.length > MAX_SYNC_TEXT_CHARS) return null;
  if (typeof m.signatureOk !== "boolean") return null;
  if (typeof m.status !== "string" || !VALID_STATUS_SET.has(m.status as Message["status"])) return null;
  if (!isValidFprHex(m.senderFpr)) return null;
  if (!isSafeTimestamp(m.createdAt)) return null;
  let channel: MessageChannel | undefined;
  if (m.channel !== undefined) {
    if (typeof m.channel !== "string" || !VALID_CHANNEL_SET.has(m.channel as MessageChannel)) return null;
    channel = m.channel as MessageChannel;
  }
  if (m.targetType === "dm") {
    if (!isValidFprHex(m.peerFpr)) return null;
    return {
      targetType: "dm",
      peerFpr: normalizeFpr(m.peerFpr),
      direction: m.direction,
      msgId: m.msgId,
      body: m.body,
      signatureOk: m.signatureOk,
      status: m.status as Message["status"],
      senderFpr: normalizeFpr(m.senderFpr),
      createdAt: m.createdAt,
      ...(channel ? { channel } : {}),
    };
  }
  if (typeof m.groupId !== "string" || !GROUP_ID_RE.test(m.groupId.trim())) return null;
  return {
    targetType: "group",
    groupId: m.groupId.trim().toLowerCase(),
    direction: m.direction,
    msgId: m.msgId,
    body: m.body,
    signatureOk: m.signatureOk,
    status: m.status as Message["status"],
    senderFpr: normalizeFpr(m.senderFpr),
    createdAt: m.createdAt,
    ...(channel ? { channel } : {}),
  };
}

export function parseHistorySyncPayload(raw: string): HistorySyncPayload | null {
  const byteLen = utf8Encoder.encode(raw).byteLength;
  if (byteLen === 0 || byteLen > HISTORY_BATCH_MAX_BYTES) return null;

  let obj: Record<string, unknown>;
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    obj = parsed as Record<string, unknown>;
  } catch {
    return null;
  }

  if (obj.v !== 1) return null;
  if (!isValidHistorySessionId(obj.sessionId)) return null;
  if (!isValidDeviceId(obj.fromDeviceId) || !isValidDeviceId(obj.toDeviceId)) return null;
  if (obj.fromDeviceId === obj.toDeviceId) return null;

  const base = {
    v: 1 as const,
    sessionId: obj.sessionId,
    fromDeviceId: obj.fromDeviceId,
    toDeviceId: obj.toDeviceId,
  };

  if (obj.kind !== "pigeon-history-batch" && byteLen > HISTORY_CONTROL_MAX_BYTES) {
    return null;
  }

  switch (obj.kind) {
    case "pigeon-history-req": {
      if (typeof obj.requesterName !== "string") return null;
      if (!isSafeTimestamp(obj.createdAt) || !isSafeTimestamp(obj.expiresAt)) return null;
      return {
        ...base,
        kind: "pigeon-history-req",
        requesterName: sanitizeDeviceName(obj.requesterName) || obj.fromDeviceId.slice(0, 8),
        createdAt: obj.createdAt,
        expiresAt: obj.expiresAt,
      };
    }

    case "pigeon-history-accept": {
      if (!isSafeNonNegInt(obj.totalBatches, HISTORY_MAX_BATCHES)) return null;
      if (!isSafeNonNegInt(obj.totalContacts)) return null;
      if (!isSafeNonNegInt(obj.totalGroups)) return null;
      if (!isSafeNonNegInt(obj.totalMessages)) return null;
      const omittedContacts = isSafeNonNegInt(obj.omittedContacts) ? obj.omittedContacts : undefined;
      const omittedGroups = isSafeNonNegInt(obj.omittedGroups) ? obj.omittedGroups : undefined;
      const omittedMessages = isSafeNonNegInt(obj.omittedMessages) ? obj.omittedMessages : undefined;
      const truncatedByBatchCap = typeof obj.truncatedByBatchCap === "boolean" ? obj.truncatedByBatchCap : undefined;
      return {
        ...base,
        kind: "pigeon-history-accept",
        totalBatches: obj.totalBatches,
        totalContacts: obj.totalContacts,
        totalGroups: obj.totalGroups,
        totalMessages: obj.totalMessages,
        ...(omittedContacts !== undefined ? { omittedContacts } : {}),
        ...(omittedGroups !== undefined ? { omittedGroups } : {}),
        ...(omittedMessages !== undefined ? { omittedMessages } : {}),
        ...(truncatedByBatchCap !== undefined ? { truncatedByBatchCap } : {}),
      };
    }

    case "pigeon-history-reject": {
      if (typeof obj.reason !== "string" || !VALID_REJECT_REASONS.has(obj.reason as HistoryRejectReason)) {
        return null;
      }
      const message =
        typeof obj.message === "string" && obj.message.trim()
          ? obj.message.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim().slice(0, 200)
          : undefined;
      return {
        ...base,
        kind: "pigeon-history-reject",
        reason: obj.reason as HistoryRejectReason,
        ...(message ? { message } : {}),
      };
    }

    case "pigeon-history-batch": {
      if (!isSafeNonNegInt(obj.totalBatches, HISTORY_MAX_BATCHES) || obj.totalBatches < 1) return null;
      if (!isSafeNonNegInt(obj.batchIdx, obj.totalBatches - 1)) return null;
      let totalItems = 0;

      let contacts: HistorySyncContact[] | undefined;
      if (obj.contacts !== undefined) {
        if (!Array.isArray(obj.contacts)) return null;
        contacts = [];
        for (const item of obj.contacts) {
          const parsed = parseHistoryContact(item);
          if (!parsed) return null;
          contacts.push(parsed);
        }
        totalItems += contacts.length;
      }

      let groups: HistorySyncGroup[] | undefined;
      if (obj.groups !== undefined) {
        if (!Array.isArray(obj.groups)) return null;
        groups = [];
        for (const item of obj.groups) {
          const parsed = parseHistoryGroup(item);
          if (!parsed) return null;
          groups.push(parsed);
        }
        totalItems += groups.length;
      }

      let messages: HistorySyncMessage[] | undefined;
      if (obj.messages !== undefined) {
        if (!Array.isArray(obj.messages)) return null;
        messages = [];
        for (const item of obj.messages) {
          const parsed = parseHistoryMessage(item);
          if (!parsed) return null;
          messages.push(parsed);
        }
        totalItems += messages.length;
      }

      if (totalItems > HISTORY_MAX_ITEMS_PER_BATCH) return null;
      return {
        ...base,
        kind: "pigeon-history-batch",
        batchIdx: obj.batchIdx,
        totalBatches: obj.totalBatches,
        ...(contacts ? { contacts } : {}),
        ...(groups ? { groups } : {}),
        ...(messages ? { messages } : {}),
      };
    }

    case "pigeon-history-batch-ack": {
      if (!isSafeNonNegInt(obj.batchIdx, HISTORY_MAX_BATCHES - 1)) return null;
      return {
        ...base,
        kind: "pigeon-history-batch-ack",
        batchIdx: obj.batchIdx,
      };
    }

    case "pigeon-history-done": {
      if (!isSafeNonNegInt(obj.totalBatches, HISTORY_MAX_BATCHES)) return null;
      if (!isSafeNonNegInt(obj.totalContacts)) return null;
      if (!isSafeNonNegInt(obj.totalGroups)) return null;
      if (!isSafeNonNegInt(obj.totalMessages)) return null;
      const omittedContacts = isSafeNonNegInt(obj.omittedContacts) ? obj.omittedContacts : undefined;
      const omittedGroups = isSafeNonNegInt(obj.omittedGroups) ? obj.omittedGroups : undefined;
      const omittedMessages = isSafeNonNegInt(obj.omittedMessages) ? obj.omittedMessages : undefined;
      const truncatedByBatchCap = typeof obj.truncatedByBatchCap === "boolean" ? obj.truncatedByBatchCap : undefined;
      return {
        ...base,
        kind: "pigeon-history-done",
        totalBatches: obj.totalBatches,
        totalContacts: obj.totalContacts,
        totalGroups: obj.totalGroups,
        totalMessages: obj.totalMessages,
        ...(omittedContacts !== undefined ? { omittedContacts } : {}),
        ...(omittedGroups !== undefined ? { omittedGroups } : {}),
        ...(omittedMessages !== undefined ? { omittedMessages } : {}),
        ...(truncatedByBatchCap !== undefined ? { truncatedByBatchCap } : {}),
      };
    }

    case "pigeon-history-done-ack": {
      if (!isSafeNonNegInt(obj.totalBatches, HISTORY_MAX_BATCHES)) return null;
      return {
        ...base,
        kind: "pigeon-history-done-ack",
        totalBatches: obj.totalBatches,
      };
    }

    case "pigeon-history-cancel": {
      const reason =
        typeof obj.reason === "string" && obj.reason.trim()
          ? obj.reason.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim().slice(0, 200)
          : undefined;
      return {
        ...base,
        kind: "pigeon-history-cancel",
        ...(reason ? { reason } : {}),
      };
    }

    default:
      return null;
  }
}
