// 换机清单、迁移范围说明、内存态导入交接标记与附件原件统计（无敏感信息持久化）
import { parseAttachmentMessage, type AttachmentDescriptor } from "./fileTransfer";
import {
  MAX_ATTACHMENT_FETCH_BYTES,
  MAX_ATTACHMENT_FETCH_CHUNKS,
  type OutgoingHistorySyncState,
} from "./historySync";
import type { AttachmentInfo, FileTransferState, Message, RelayDeviceInfo } from "./types";

/** 兼容同步模块新增的可选统计字段（failed 为 skipped 的子集；syncedMessageIds 仅含本次实际导入的主键） */
export interface OutgoingHistorySyncWithStats extends OutgoingHistorySyncState {
  syncedMessageIds?: number[];
  skippedGroups?: number;
  failedContacts?: number;
  failedGroups?: number;
  failedMessages?: number;
  skippedIncompatibleMessages?: number;
}

export type MigrationImportKind = "full_backup" | "pgp_private_key";

export interface MigrationHandoff {
  kind: MigrationImportKind;
  importedAt: number;
}

export interface MigrationScopeItem {
  id: "identity" | "history" | "attachments";
  label: string;
  includedInFullBackup: string;
  includedInPgpKeyOnly: string;
  includedInHistorySync: string;
}

export const MIGRATION_EXPORT_SCOPE: readonly MigrationScopeItem[] = [
  {
    id: "identity",
    label: "身份",
    includedInFullBackup: "包含 OpenPGP 私钥、抗量子身份锚与组织证书/吊销链",
    includedInPgpKeyOnly: "仅包含经典 OpenPGP 私钥，不含抗量子密钥环；导入后会生成新的抗量子密钥，无法与原旧机同步历史记录",
    includedInHistorySync: "不包含身份私钥（私钥仅保存在本机）",
  },
  {
    id: "history",
    label: "聊天记录",
    includedInFullBackup: "不包含联系人、群组或聊天记录，需在新设备通过多端同步转移",
    includedInPgpKeyOnly: "不包含聊天记录，且因缺少原抗量子密钥环无法从原旧机同步历史；如需迁移记录请使用同一套完整加密身份备份",
    includedInHistorySync: "包含联系人、私人中继群与对应消息（不含独立房间 pigeon-room 消息）",
  },
  {
    id: "attachments",
    label: "附件原件",
    includedInFullBackup: "不包含附件原件",
    includedInPgpKeyOnly: "不包含附件原件",
    includedInHistorySync: "不包含附件原件（仅同步占位信息；≤ 16 MiB 的非房间占位可在聊天卡片向在线旧设备请求取回并经批准后传输，更大文件请在旧设备本地导出后传输）",
  },
] as const;

export type PlaceholderFetchEligibility =
  | "eligible"
  | "cancelled_original"
  | "not_placeholder"
  | "room_unsupported"
  | "over_limit"
  | "unknown";

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

/**
 * 保守判定占位附件是否支持从聊天卡片向同身份旧设备单独请求取回（≤ 16 MiB）。
 * - 原消息明确 att.cancelled === true 时一律返回 cancelled_original，绝不引导取回；
 * - 缺少或非法的关键字段（size / totalChunks / sha256 / 会话归属）保守返回 unknown，不承诺可取回。
 */
export function evaluatePlaceholderFetchEligibility(
  att: Partial<AttachmentDescriptor> | null | undefined,
  msg?: Pick<Message, "channel" | "contactId" | "groupId">,
): PlaceholderFetchEligibility {
  if (!att || att.syncedFromOtherDevice !== true) return "not_placeholder";
  if (att.cancelled === true) return "cancelled_original";
  if (msg?.channel === "room") return "room_unsupported";
  if (
    typeof att.size !== "number" ||
    !Number.isSafeInteger(att.size) ||
    att.size < 0 ||
    typeof att.totalChunks !== "number" ||
    !Number.isSafeInteger(att.totalChunks) ||
    att.totalChunks < 1 ||
    typeof att.sha256 !== "string" ||
    !SHA256_HEX_RE.test(att.sha256.trim())
  ) {
    return "unknown";
  }
  if (msg && !msg.groupId && (msg.contactId === null || msg.contactId === undefined)) {
    return "unknown";
  }
  if (att.size > MAX_ATTACHMENT_FETCH_BYTES || att.totalChunks > MAX_ATTACHMENT_FETCH_CHUNKS) {
    return "over_limit";
  }
  return "eligible";
}

/** 统一生成占位附件下一步指引，严格区分收取失败、取消取回重试与原消息已取消 */
export function describePlaceholderNextStep(opts: {
  eligibility: PlaceholderFetchEligibility;
  attemptState?: "none" | "failed" | "cancelled";
  unverified?: boolean;
}): string {
  const { eligibility, attemptState = "none", unverified = false } = opts;
  if (eligibility === "cancelled_original") {
    return "原消息附件已取消，不可向旧设备取回；如需该文件，请重新发送或导入离线 .pigeon-file 文件。";
  }
  const attemptPrefix =
    attemptState === "failed"
      ? "本次取回失败（原消息未取消）；"
      : attemptState === "cancelled"
        ? "已取消本次取回（原消息未取消）；"
        : unverified
          ? "本机文件未通过校验或摘要冲突；"
          : "";

  switch (eligibility) {
    case "eligible":
      return `${attemptPrefix}可打开会话聊天卡片向同身份旧设备${attemptState === "none" ? "单独请求取回" : "重试取回"}（≤ 16 MiB，需旧设备在线且明确批准），或导入离线 .pigeon-file 文件。`;
    case "over_limit":
      return `${attemptPrefix}该附件超过按需取回上限（16 MiB），请在旧设备本地导出后传输或导入离线 .pigeon-file 文件。`;
    case "room_unsupported":
      return `${attemptPrefix}独立房间消息不支持跨设备按需取回，请在旧设备本地导出后传输或让发送方重发。`;
    case "unknown":
      return `${attemptPrefix}当前记录缺少必要字段，无法判断是否支持向旧设备取回；请打开会话卡片确认可用操作，或在旧设备本地导出后传输。`;
    case "not_placeholder":
    default:
      return unverified
        ? "本机文件未通过校验或摘要冲突，请让发送方重发或重新导入离线 .pigeon-file 文件。"
        : "本机未保存原件；请等待完整分片到达，或在下方导入发送方提供的离线 .pigeon-file 文件。";
  }
}

// ---------- 纯内存态导入后交接标记（绝不写入 localStorage / sessionStorage，不含任何身份标识） ----------

let pendingMigrationHandoff: MigrationHandoff | null = null;
const handoffListeners = new Set<() => void>();

function notifyHandoffListeners() {
  for (const listener of handoffListeners) listener();
}

export function setMigrationHandoff(kind: MigrationImportKind, importedAt = Date.now()): MigrationHandoff {
  const safeTs = Number.isSafeInteger(importedAt) && importedAt > 0 ? importedAt : Date.now();
  pendingMigrationHandoff = { kind, importedAt: safeTs };
  notifyHandoffListeners();
  return pendingMigrationHandoff;
}

export function getMigrationHandoff(): MigrationHandoff | null {
  return pendingMigrationHandoff;
}

export function clearMigrationHandoff(): void {
  if (pendingMigrationHandoff === null) return;
  pendingMigrationHandoff = null;
  notifyHandoffListeners();
}

export function subscribeMigrationHandoff(listener: () => void): () => void {
  handoffListeners.add(listener);
  return () => {
    handoffListeners.delete(listener);
  };
}

// ---------- 旧机与私人中继就绪状态评估 ----------

export type OldDeviceSyncStatusKind =
  | "relay_offline"
  | "sync_unsupported"
  | "no_other_device"
  | "old_device_offline"
  | "ready";

export interface OldDeviceSyncStatus {
  kind: OldDeviceSyncStatusKind;
  tone: "ok" | "warn" | "muted";
  title: string;
  detail: string;
  onlineOtherCount: number;
  offlineOtherCount: number;
}

export function evaluateOldDeviceStatus(params: {
  relayStatus?: string;
  relayDeviceSyncEnabled?: boolean;
  relayDevices?: RelayDeviceInfo[];
  currentDeviceId?: string;
}): OldDeviceSyncStatus {
  if (params.relayStatus !== "online") {
    return {
      kind: "relay_offline",
      tone: "warn",
      title: "未连接私人中继（暂无法确认旧机是否在线）",
      detail: "请先在侧栏底部打开「私人中继」并连接同一中继地址；若旧机暂时离线，也可先正常使用，待旧机上线后再补同步聊天记录。",
      onlineOtherCount: 0,
      offlineOtherCount: 0,
    };
  }
  if (!params.relayDeviceSyncEnabled) {
    return {
      kind: "sync_unsupported",
      tone: "warn",
      title: "当前私人中继暂不支持多端同步",
      detail: "无法通过当前中继自动从旧设备拉取聊天记录，请升级或切换支持多端同步的私人中继。",
      onlineOtherCount: 0,
      offlineOtherCount: 0,
    };
  }
  const others = (params.relayDevices ?? []).filter(
    (d) => !d.isCurrent && (!params.currentDeviceId || d.deviceId !== params.currentDeviceId),
  );
  const onlineOthers = others.filter((d) => d.online);
  const offlineOthers = others.filter((d) => !d.online);

  if (others.length === 0) {
    return {
      kind: "no_other_device",
      tone: "warn",
      title: "暂未检测到旧设备",
      detail: "请在旧设备上打开密鸽并连接同一私人中继后，点击「刷新设备列表」重新检测。",
      onlineOtherCount: 0,
      offlineOtherCount: 0,
    };
  }
  if (onlineOthers.length === 0) {
    return {
      kind: "old_device_offline",
      tone: "warn",
      title: `旧设备当前离线（${offlineOthers.length} 台离线）`,
      detail: "旧机离线时暂时无法拉取聊天记录。请唤醒旧设备并保持密鸽在线，再点击「刷新设备列表」后发起同步。",
      onlineOtherCount: 0,
      offlineOtherCount: offlineOthers.length,
    };
  }
  return {
    kind: "ready",
    tone: "ok",
    title: `检测到 ${onlineOthers.length} 台其他设备在线`,
    detail: "可在下方在线设备卡片发起历史记录同步（仅转移联系人、私人中继群与聊天记录，不含附件原件）。",
    onlineOtherCount: onlineOthers.length,
    offlineOtherCount: offlineOthers.length,
  };
}

// ---------- 附件描述符提取与原件状态核对 ----------

export interface AttachmentProbeResult {
  ok: boolean;
  info?: AttachmentInfo;
}

export interface AttachmentRefItem {
  messageId: number;
  storageId: string;
  fileId: string;
  att: AttachmentDescriptor;
}

export type AttachmentIntegrityCheck =
  | { status: "missing" }
  | { status: "unverified" }
  | { status: "mismatch"; reason: "plain_size_mismatch" | "sha256_mismatch" | "total_chunks_invalid" | "total_chunks_mismatch" }
  | { status: "verified" };

export const DEFAULT_PROBE_CONCURRENCY = 8;

/**
 * 按显式 storageId 严格匹配传输状态：
 * - 若描述符显式携带 storageId，则仅允许匹配 fileTransfers[storageId]（且若条目带 storageId 须一致），绝不回退到其他 fileId；
 * - 仅当描述符未指定 storageId 时，才匹配 fileTransfers[fileId]（且若条目带 storageId 须等于 fileId）。
 */
export function findMatchingTransfer(
  fileTransfers: Record<string, FileTransferState>,
  att: Pick<AttachmentDescriptor, "fileId" | "storageId">,
): FileTransferState | undefined {
  if (att.storageId) {
    const tf = fileTransfers[att.storageId];
    if (!tf) return undefined;
    if (tf.storageId && tf.storageId !== att.storageId) return undefined;
    return tf;
  }
  const tf = fileTransfers[att.fileId];
  if (!tf) return undefined;
  if (tf.storageId && tf.storageId !== att.fileId) return undefined;
  return tf;
}

/**
 * 严格核验本地 AttachmentInfo 与消息附件描述符是否一致：
 * - 必须 exists === true 且 verified === true（undefined/false 一律不视为已保存）；
 * - 若 info 提供 plainSize / sha256，必须严格等于描述符；
 * - 若 info 提供 totalChunks：非正安全整数直接判冲突；与描述符不等时，仅在 plainSize 与 sha256 同时完整匹配
 *   （兼容旧版 WebDB 迁移保留本地分片计数的场景，见 store.tsx:15065 / webDb.ts:2632）时放行，否则判明确冲突。
 */
export function verifyAttachmentInfoMatchesDescriptor(
  info: AttachmentInfo | undefined,
  att: Pick<AttachmentDescriptor, "size" | "sha256" | "totalChunks">,
): AttachmentIntegrityCheck {
  if (!info || !info.exists) {
    return { status: "missing" };
  }
  if (info.verified !== true) {
    return { status: "unverified" };
  }
  const hasPlainSize = typeof info.plainSize === "number";
  const hasSha256 = typeof info.sha256 === "string" && info.sha256.trim().length > 0;
  let plainSizeMatched = false;
  let sha256Matched = false;

  if (hasPlainSize) {
    if (!Number.isSafeInteger(info.plainSize) || info.plainSize !== att.size) {
      return { status: "mismatch", reason: "plain_size_mismatch" };
    }
    plainSizeMatched = true;
  }
  if (hasSha256) {
    if (info.sha256!.trim().toLowerCase() !== att.sha256.toLowerCase()) {
      return { status: "mismatch", reason: "sha256_mismatch" };
    }
    sha256Matched = true;
  }
  if (typeof info.totalChunks === "number") {
    if (!Number.isSafeInteger(info.totalChunks) || info.totalChunks < 1) {
      return { status: "mismatch", reason: "total_chunks_invalid" };
    }
    if (info.totalChunks !== att.totalChunks && !(plainSizeMatched && sha256Matched)) {
      return { status: "mismatch", reason: "total_chunks_mismatch" };
    }
  }
  return { status: "verified" };
}

/** 计算相关槽位进入终态（ready/error/cancelled）的轻量签名，供组件在传输落定时及时重新探测 */
export function buildTerminalTransferKey(
  storageIds: readonly string[],
  fileTransfers: Record<string, FileTransferState>,
): string {
  const parts: string[] = [];
  for (const sid of storageIds) {
    const tf = fileTransfers[sid];
    if (!tf) continue;
    if (tf.storageId && tf.storageId !== sid) continue;
    if (tf.status === "ready" || tf.status === "error" || tf.status === "cancelled") {
      parts.push(`${sid}:${tf.status}`);
    }
  }
  return parts.join("|");
}

export type AttachmentClassification = "saved" | "placeholder_pending" | "failed" | "skipped";

export interface AttachmentInventoryStats {
  total: number;
  saved: number;
  placeholderPending: number;
  failed: number;
  skipped: number;
  uniqueStorageIds: string[];
  /** 请求的 syncedMessageIds 中未在当前内存 messages 命中的数量 */
  missingMessageCount: number;
  /** 是否无法核对（例如缺少本次同步的 syncedMessageIds） */
  unavailable: boolean;
}

export function extractAttachmentRefsFromMessages(
  messagesByConv: Record<string, Message[]>,
  opts?: { restrictToMessageIds?: readonly number[] },
): { items: AttachmentRefItem[]; uniqueStorageIds: string[]; missingMessageCount: number } {
  const seenMsgIds = new Set<number>();
  const idFilter = opts?.restrictToMessageIds ? new Set(opts.restrictToMessageIds) : null;
  const matchedFilterIds = new Set<number>();
  const items: AttachmentRefItem[] = [];
  const uniqueSlotSet = new Set<string>();

  for (const list of Object.values(messagesByConv)) {
    if (!Array.isArray(list)) continue;
    for (const msg of list) {
      if (!msg || typeof msg.id !== "number") continue;
      if (idFilter) {
        if (!idFilter.has(msg.id)) continue;
        matchedFilterIds.add(msg.id);
      }
      if (seenMsgIds.has(msg.id)) continue;
      seenMsgIds.add(msg.id);

      const att = parseAttachmentMessage(msg.body);
      if (!att) continue;
      const storageId = att.storageId ?? att.fileId;
      uniqueSlotSet.add(storageId);
      items.push({ messageId: msg.id, storageId, fileId: att.fileId, att });
    }
  }

  const missingMessageCount = idFilter
    ? [...idFilter].filter((id) => !matchedFilterIds.has(id)).length
    : 0;

  return {
    items,
    uniqueStorageIds: [...uniqueSlotSet].sort(),
    missingMessageCount,
  };
}

export function classifyAttachmentStatus(
  item: AttachmentRefItem,
  fileTransfers: Record<string, FileTransferState>,
  probeMap: Record<string, AttachmentProbeResult>,
): AttachmentClassification {
  const transfer = findMatchingTransfer(fileTransfers, item.att);
  const probe = probeMap[item.storageId];

  // 读取/查询失败一律不得虚报为已保存或静默当作占位
  if (probe && !probe.ok) {
    return "failed";
  }
  // 原消息明确 att.cancelled 一律计跳过；非原消息取消的占位仅取消了取回尝试，仍属待补
  if (item.att.cancelled === true) {
    return "skipped";
  }
  if (transfer?.status === "cancelled" && item.att.syncedFromOtherDevice !== true) {
    return "skipped";
  }
  if (transfer?.status === "error") {
    return "failed";
  }
  if (probe?.ok) {
    const check = verifyAttachmentInfoMatchesDescriptor(probe.info, item.att);
    if (check.status === "verified") {
      return "saved";
    }
    const inFlight = transfer?.status === "sending" || transfer?.status === "receiving";
    if ((check.status === "unverified" || check.status === "mismatch") && !inFlight) {
      return "failed";
    }
  }
  return "placeholder_pending";
}

export function computeAttachmentInventory(
  items: readonly AttachmentRefItem[],
  fileTransfers: Record<string, FileTransferState>,
  probeMap: Record<string, AttachmentProbeResult>,
  meta?: { missingMessageCount?: number; unavailable?: boolean },
): AttachmentInventoryStats {
  const stats: AttachmentInventoryStats = {
    total: 0,
    saved: 0,
    placeholderPending: 0,
    failed: 0,
    skipped: 0,
    uniqueStorageIds: [],
    missingMessageCount: Math.max(0, meta?.missingMessageCount ?? 0),
    unavailable: Boolean(meta?.unavailable),
  };
  if (stats.unavailable) return stats;

  const slotSet = new Set<string>();
  for (const item of items) {
    slotSet.add(item.storageId);
    stats.total += 1;
    const kind = classifyAttachmentStatus(item, fileTransfers, probeMap);
    if (kind === "saved") stats.saved += 1;
    else if (kind === "placeholder_pending") stats.placeholderPending += 1;
    else if (kind === "failed") stats.failed += 1;
    else stats.skipped += 1;
  }
  stats.uniqueStorageIds = [...slotSet].sort();
  return stats;
}

export async function probeAttachmentSlots(
  storageIds: readonly string[],
  fetchInfo: (storageId: string) => Promise<AttachmentInfo>,
  opts?: { concurrency?: number },
): Promise<Record<string, AttachmentProbeResult>> {
  const uniqueIds = [...new Set(storageIds.filter(Boolean))];
  const out: Record<string, AttachmentProbeResult> = {};
  if (uniqueIds.length === 0) return out;
  const rawLimit = opts?.concurrency ?? DEFAULT_PROBE_CONCURRENCY;
  const limit = Math.max(1, Math.min(32, Math.floor(Number.isFinite(rawLimit) ? rawLimit : DEFAULT_PROBE_CONCURRENCY)));
  const workerCount = Math.min(limit, uniqueIds.length);
  let nextIdx = 0;

  const workers = Array.from({ length: workerCount }, async () => {
    while (nextIdx < uniqueIds.length) {
      const idx = nextIdx;
      nextIdx += 1;
      const sid = uniqueIds[idx];
      try {
        const info = await fetchInfo(sid);
        out[sid] = { ok: true, info };
      } catch {
        out[sid] = { ok: false };
      }
    }
  });
  await Promise.all(workers);
  return out;
}

// ---------- 历史同步完成汇总（严格区分记录数 / 原件本地已保存 / 仅占位待补 / 失败 / 跳过） ----------

export interface HistorySyncSummaryStats {
  /** 本次实际导入的消息记录数（如「1 联系人 4 消息含 1 附件 => 4 记录」） */
  recordCount: number;
  importedContacts: number;
  importedGroups: number;
  importedMessages: number;
  /** 原始 skipped 计数（含 failed 子集） */
  rawSkippedContacts: number;
  rawSkippedGroups: number;
  rawSkippedMessages: number;
  /** 是否提供了 failed* 明细字段 */
  hasFailedBreakdown: boolean;
  /** 记录失败数（failed 为 skipped 的子集） */
  recordFailed: number;
  failedContacts: number;
  failedGroups: number;
  failedMessages: number;
  /** 扣除 failed 后的纯跳过/去重记录数，避免重复统计 */
  recordPureSkipped: number;
  pureSkippedContacts: number;
  pureSkippedGroups: number;
  pureSkippedMessages: number;
  /** R8-4: 因不符合严格写入契约（如旧机遗留 out+queued+channel=null）按条安全跳过的消息数 */
  skippedIncompatibleMessages: number;
  /** 本次同步附件原件统计 */
  attachments: AttachmentInventoryStats;
  /** 汇总后的失败数（记录失败 + 附件原件检查/传输/校验失败） */
  totalFailed: number;
  /** 汇总后的纯跳过数（记录去重跳过 + 附件原件跳过/取消） */
  totalPureSkipped: number;
  /** 发送端快照遗漏/截断提示 */
  omittedContacts: number;
  omittedGroups: number;
  omittedMessages: number;
  truncatedByBatchCap: boolean;
}

export function buildHistorySyncSummary(
  state: OutgoingHistorySyncWithStats,
  messagesByConv: Record<string, Message[]>,
  fileTransfers: Record<string, FileTransferState>,
  probeMap: Record<string, AttachmentProbeResult>,
): HistorySyncSummaryStats {
  const importedContacts = Math.max(0, state.importedContacts ?? 0);
  const importedGroups = Math.max(0, state.importedGroups ?? 0);
  const importedMessages = Math.max(0, state.importedMessages ?? 0);

  const rawSkippedContacts = Math.max(0, state.skippedContacts ?? 0);
  const rawSkippedGroups = Math.max(0, state.skippedGroups ?? 0);
  const rawSkippedMessages = Math.max(0, state.skippedMessages ?? 0);

  const hasFailedBreakdown =
    state.failedContacts !== undefined ||
    state.failedGroups !== undefined ||
    state.failedMessages !== undefined;

  const failedContacts = Math.max(0, state.failedContacts ?? 0);
  const failedGroups = Math.max(0, state.failedGroups ?? 0);
  const failedMessages = Math.max(0, state.failedMessages ?? 0);

  const pureSkippedContacts = Math.max(0, rawSkippedContacts - failedContacts);
  const pureSkippedGroups = Math.max(0, rawSkippedGroups - failedGroups);
  const pureSkippedMessages = Math.max(0, rawSkippedMessages - failedMessages);
  const skippedIncompatibleMessages = Math.max(0, state.skippedIncompatibleMessages ?? 0);

  const recordFailed = failedContacts + failedGroups + failedMessages;
  const recordPureSkipped = pureSkippedContacts + pureSkippedGroups + pureSkippedMessages;

  // 严格依赖本次同步返回的 syncedMessageIds，绝不使用跨会话累计历史 ID 估算
  const hasSyncedIds = Array.isArray(state.syncedMessageIds);
  let attachments: AttachmentInventoryStats;
  if (!hasSyncedIds) {
    attachments = computeAttachmentInventory([], fileTransfers, probeMap, { unavailable: true });
  } else {
    const extracted = extractAttachmentRefsFromMessages(messagesByConv, {
      restrictToMessageIds: state.syncedMessageIds,
    });
    attachments = computeAttachmentInventory(extracted.items, fileTransfers, probeMap, {
      missingMessageCount: extracted.missingMessageCount,
      unavailable: false,
    });
  }

  return {
    recordCount: importedMessages,
    importedContacts,
    importedGroups,
    importedMessages,
    rawSkippedContacts,
    rawSkippedGroups,
    rawSkippedMessages,
    hasFailedBreakdown,
    recordFailed,
    failedContacts,
    failedGroups,
    failedMessages,
    recordPureSkipped,
    pureSkippedContacts,
    pureSkippedGroups,
    pureSkippedMessages,
    skippedIncompatibleMessages,
    attachments,
    totalFailed: recordFailed + attachments.failed,
    totalPureSkipped: recordPureSkipped + attachments.skipped,
    omittedContacts: Math.max(0, state.omittedContacts ?? 0),
    omittedGroups: Math.max(0, state.omittedGroups ?? 0),
    omittedMessages: Math.max(0, state.omittedMessages ?? 0),
    truncatedByBatchCap: Boolean(state.truncatedByBatchCap),
  };
}
