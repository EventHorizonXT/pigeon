// 离线与传输中心领域模型：整合排队中、待导入、待补分片与可重试任务（严格去重、零伪造缺片、核对本机原件）
import { formatFileSize, parseAttachmentMessage, type AttachmentDescriptor } from "./fileTransfer";
import {
  describePlaceholderNextStep,
  evaluatePlaceholderFetchEligibility,
  findMatchingTransfer,
  verifyAttachmentInfoMatchesDescriptor,
  type AttachmentProbeResult,
} from "./migrationChecklist";
import type {
  Contact,
  FileTransferState,
  Group,
  Message,
  PartialMessage,
  RelayQueueStats,
} from "./types";

export type TransferCategory = "queued" | "pending_import" | "missing_chunks" | "retryable";
export type TransferFilter = "all" | TransferCategory;

export type OriginalAvailability =
  | "saved"
  | "missing"
  | "unverified"
  | "probe_error"
  | "checking"
  | "not_applicable";

export type TransferNavTarget =
  | { type: "chat"; contactId: number }
  | { type: "group"; groupId: string };

export interface ParsedPartialSummary {
  msgId: string;
  total: number;
  receivedCount: number;
  missingCount: number;
  missingIndices: number[];
  /** 是否因已收索引 JSON 损坏而无法精确计算缺片编号 */
  corruptReceivedJson: boolean;
  /** 总块数过大时已截断枚举，仍保留准确数量 */
  missingScanTruncated: boolean;
}

export interface TransferItem {
  id: string;
  category: TransferCategory;
  /** 细粒度状态标签（如「排队中」「待发送」「仅占位待补」「缺片待补」「发送失败」） */
  statusLabel: string;
  statusTone: "ok" | "warn" | "danger" | "muted";
  title: string;
  contextLabel: string;
  navTarget: TransferNavTarget | null;
  createdAt: number;
  /** 本机原件状态（仅附件相关条目为 saved/missing/unverified/probe_error/checking） */
  originalState: OriginalAvailability;
  originalLabel: string;
  /** 明确缺片说明（Envelope Partial 为精确 1-based 块号；FileTransferState 不伪造未知索引） */
  missingSummary: string | null;
  missingIndices: number[] | null;
  /** 明确可执行的下一步指引 */
  nextStep: string;
  /** 关联的可复用 store 操作数据 */
  message?: Message;
  partial?: PartialMessage;
  transfer?: FileTransferState;
  storageId?: string;
  fileId?: string;
  attachment?: AttachmentDescriptor;
  canRetryMessage?: boolean;
  canRetryDownload?: boolean;
  canCancelTransfer?: boolean;
  canClearPartial?: boolean;
  canOpenPasteForPartial?: boolean;
  /** 辅助展示的字节数或块进度 */
  detailMeta?: string;
}

export interface TransferCenterSummary {
  items: TransferItem[];
  counts: Record<TransferCategory, number> & { all: number };
  uniqueStorageIds: string[];
  checkingAttachmentCount: number;
}

const MAX_MISSING_ENUMERATION_TOTAL = 10_000;
const MAX_FORMATTED_RANGES = 24;
const POSITIVE_INT_RE = /^[1-9]\d*$/;

/** 将 1-based 升序缺片编号压缩为易读范围（如 [2,4,5,6,9] => "2、4–6、9"） */
export function formatMissingIndices(
  indices: readonly number[],
  totalMissingCount?: number,
  maxRanges = MAX_FORMATTED_RANGES,
): string {
  const sorted = [...new Set(indices.filter((n) => Number.isSafeInteger(n) && n >= 1))].sort(
    (a, b) => a - b,
  );
  const effectiveTotal = totalMissingCount ?? sorted.length;
  if (sorted.length === 0) {
    return effectiveTotal > 0 ? `共 ${effectiveTotal} 块（索引超出展示上限）` : "无";
  }

  const ranges: string[] = [];
  let start = sorted[0];
  let end = sorted[0];
  for (let i = 1; i < sorted.length; i += 1) {
    const n = sorted[i];
    if (n === end + 1) {
      end = n;
    } else {
      ranges.push(start === end ? `${start}` : `${start}–${end}`);
      start = n;
      end = n;
    }
  }
  ranges.push(start === end ? `${start}` : `${start}–${end}`);

  const truncatedByRanges = ranges.length > maxRanges;
  const shown = truncatedByRanges ? ranges.slice(0, maxRanges).join("、") : ranges.join("、");
  if (truncatedByRanges || effectiveTotal > sorted.length) {
    return `${shown} 等（共缺 ${effectiveTotal} 块）`;
  }
  return shown;
}

/** 严格解析 PartialMessage.received（1-based 索引表），损坏 JSON 如实标记，绝不虚报缺 0 块 */
export function parsePartialProgress(partial: PartialMessage): ParsedPartialSummary {
  const safeTotal = Number.isSafeInteger(partial.total) && partial.total >= 1 ? partial.total : 0;
  let parsed: unknown;
  try {
    parsed = JSON.parse(partial.received);
  } catch {
    return {
      msgId: partial.msgId,
      total: safeTotal,
      receivedCount: 0,
      missingCount: safeTotal,
      missingIndices: [],
      corruptReceivedJson: true,
      missingScanTruncated: false,
    };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      msgId: partial.msgId,
      total: safeTotal,
      receivedCount: 0,
      missingCount: safeTotal,
      missingIndices: [],
      corruptReceivedJson: true,
      missingScanTruncated: false,
    };
  }

  const rec = parsed as Record<string, unknown>;
  const receivedSet = new Set<number>();
  for (const [k, v] of Object.entries(rec)) {
    if (!POSITIVE_INT_RE.test(k)) continue;
    const idx = Number(k);
    if (!Number.isSafeInteger(idx) || idx < 1 || (safeTotal > 0 && idx > safeTotal)) continue;
    if (typeof v === "string" && v.length > 0) {
      receivedSet.add(idx);
    }
  }

  const receivedCount = receivedSet.size;
  const missingCount = safeTotal > 0 ? Math.max(0, safeTotal - receivedCount) : 0;
  const scanLimit = Math.min(safeTotal, MAX_MISSING_ENUMERATION_TOTAL);
  const missingIndices: number[] = [];
  for (let i = 1; i <= scanLimit; i += 1) {
    if (!receivedSet.has(i)) missingIndices.push(i);
  }

  return {
    msgId: partial.msgId,
    total: safeTotal,
    receivedCount,
    missingCount,
    missingIndices,
    corruptReceivedJson: false,
    missingScanTruncated: safeTotal > MAX_MISSING_ENUMERATION_TOTAL,
  };
}

export function resolveOriginalAvailability(
  storageId: string,
  probeMap: Record<string, AttachmentProbeResult>,
  probeReady: boolean,
  descriptor?: Pick<AttachmentDescriptor, "size" | "sha256" | "totalChunks">,
): { state: OriginalAvailability; label: string } {
  const probe = probeMap[storageId];
  if (!probe) {
    if (!probeReady) {
      return { state: "checking", label: "正在核对原件…" };
    }
    return { state: "missing", label: "本机无原件" };
  }
  if (!probe.ok) {
    return { state: "probe_error", label: "原件查询失败" };
  }
  if (descriptor) {
    const check = verifyAttachmentInfoMatchesDescriptor(probe.info, descriptor);
    if (check.status === "verified") {
      return { state: "saved", label: "本机有原件" };
    }
    if (check.status === "unverified") {
      return { state: "unverified", label: "原件未校验" };
    }
    if (check.status === "mismatch") {
      return { state: "unverified", label: "原件校验冲突" };
    }
    return { state: "missing", label: "本机无原件" };
  }
  if (probe.info?.exists && probe.info.verified === true) {
    return { state: "saved", label: "本机有原件" };
  }
  if (probe.info?.exists) {
    return { state: "unverified", label: "原件未校验" };
  }
  return { state: "missing", label: "本机无原件" };
}

function previewText(body: string, maxChars = 48): string {
  const clean = body.replace(/\s+/g, " ").trim();
  if (!clean) return "（空消息）";
  const chars = [...clean];
  return chars.length > maxChars ? `${chars.slice(0, maxChars).join("")}…` : clean;
}

function resolveMessageContext(
  msg: Message,
  contactById: Map<number, Contact>,
  groupById: Map<string, Group>,
): { label: string; navTarget: TransferNavTarget | null } {
  if (msg.groupId) {
    const grp = groupById.get(msg.groupId);
    return {
      label: grp ? `群组：${grp.name}` : `群组：${msg.groupId}`,
      navTarget: { type: "group", groupId: msg.groupId },
    };
  }
  if (msg.contactId !== null) {
    const c = contactById.get(msg.contactId);
    return {
      label: c ? c.name : `联系人 #${msg.contactId}`,
      navTarget: { type: "chat", contactId: msg.contactId },
    };
  }
  return { label: "未关联会话", navTarget: null };
}

function resolveTransferContext(
  transfer: FileTransferState,
  contactById: Map<number, Contact>,
  groupById: Map<string, Group>,
): { label: string; navTarget: TransferNavTarget | null } {
  if (transfer.groupId) {
    const grp = groupById.get(transfer.groupId);
    return {
      label: grp ? `群组：${grp.name}` : `群组：${transfer.groupId}`,
      navTarget: { type: "group", groupId: transfer.groupId },
    };
  }
  if (transfer.contactId !== null && transfer.contactId !== undefined) {
    const c = contactById.get(transfer.contactId);
    return {
      label: c ? c.name : `联系人 #${transfer.contactId}`,
      navTarget: { type: "chat", contactId: transfer.contactId },
    };
  }
  return { label: "未关联会话", navTarget: null };
}

/** 收集全部需要核对本机磁盘原件状态的唯一 storageId（去重排序） */
export function collectTransferStorageIds(
  messagesByConv: Record<string, Message[]>,
  fileTransfers: Record<string, FileTransferState>,
): string[] {
  const slots = new Set<string>();
  for (const list of Object.values(messagesByConv)) {
    if (!Array.isArray(list)) continue;
    for (const msg of list) {
      if (!msg || typeof msg.body !== "string") continue;
      const att = parseAttachmentMessage(msg.body);
      if (att) slots.add(att.storageId ?? att.fileId);
    }
  }
  for (const [key, tf] of Object.entries(fileTransfers)) {
    if (!tf) continue;
    slots.add(tf.storageId ?? key);
  }
  return [...slots].filter(Boolean).sort();
}

export function buildTransferCenterSummary(params: {
  messages: Record<string, Message[]>;
  partials: PartialMessage[];
  fileTransfers: Record<string, FileTransferState>;
  contacts: Contact[];
  groups: Group[];
  probeMap: Record<string, AttachmentProbeResult>;
  probeReady: boolean;
  relayStatus?: string;
}): TransferCenterSummary {
  const {
    messages,
    partials,
    fileTransfers,
    contacts,
    groups,
    probeMap,
    probeReady,
    relayStatus,
  } = params;
  const relayOnline = relayStatus === "online";

  const contactById = new Map<number, Contact>();
  for (const c of contacts) contactById.set(c.id, c);
  const groupById = new Map<string, Group>();
  for (const g of groups) groupById.set(g.id, g);

  const uniqueStorageIds = collectTransferStorageIds(messages, fileTransfers);

  // 去重所有消息行（按主键 id 去重）
  const allMessages: Message[] = [];
  const seenMsgIds = new Set<number>();
  for (const list of Object.values(messages)) {
    if (!Array.isArray(list)) continue;
    for (const msg of list) {
      if (!msg || typeof msg.id !== "number" || seenMsgIds.has(msg.id)) continue;
      seenMsgIds.add(msg.id);
      allMessages.push(msg);
    }
  }

  const claimedMsgIds = new Set<number>();
  const claimedSlots = new Set<string>();
  const items: TransferItem[] = [];
  let checkingAttachmentCount = 0;

  // ---------- 1. 可重试出站消息（严格对齐 MessageBubble canRetry 契约，含附件原件严格核对） ----------
  for (const msg of allMessages) {
    if (msg.direction !== "out") continue;
    if (msg.status !== "failed" && msg.status !== "partial") continue;
    const att = parseAttachmentMessage(msg.body);
    const sid = att ? att.storageId ?? att.fileId : undefined;
    const tf = att ? findMatchingTransfer(fileTransfers, att) : undefined;
    if (att && (att.cancelled || tf?.status === "cancelled")) continue;

    const ctx = resolveMessageContext(msg, contactById, groupById);
    const isPartial = msg.status === "partial";

    if (att && sid) {
      const orig = resolveOriginalAvailability(sid, probeMap, probeReady, att);
      const canRetryMessage = orig.state === "saved";
      const missingChunks =
        tf && tf.totalChunks > 0 && tf.completedChunks < tf.totalChunks
          ? `已传 ${tf.completedChunks}/${tf.totalChunks} 片，尚缺 ${tf.totalChunks - tf.completedChunks} 片（未记录具体缺片序号）`
          : null;
      const nextStep =
        orig.state === "checking"
          ? "正在核对本机原件状态，请稍候。"
          : orig.state === "saved"
            ? relayOnline
              ? "本机已保留完整加密副本，可直接点击「重试发送」。"
              : "本机已保留完整加密副本；建议先连接私人中继再点击「重试发送」。"
            : orig.state === "unverified"
              ? "本机副本未通过校验或与消息摘要冲突，不可直接重试；请打开会话重新选择原文件发送。"
              : orig.state === "probe_error"
                ? "无法读取本机原件状态，请点击「刷新状态」重试核对。"
                : "本机未保留该附件原件，不可直接重试；请打开会话重新选择原文件发送。";
      items.push({
        id: `msg-retry-${msg.id}`,
        category: "retryable",
        statusLabel: isPartial ? "部分送达" : "发送失败",
        statusTone: isPartial ? "warn" : "danger",
        title: att.name,
        contextLabel: ctx.label,
        navTarget: ctx.navTarget,
        createdAt: msg.createdAt,
        originalState: orig.state,
        originalLabel: orig.label,
        missingSummary: missingChunks,
        missingIndices: null,
        nextStep,
        message: msg,
        transfer: tf,
        storageId: sid,
        fileId: att.fileId,
        attachment: att,
        canRetryMessage,
        canCancelTransfer: tf?.status === "sending" || tf?.status === "receiving",
        detailMeta: `${formatFileSize(att.size)}${tf?.error ? ` · ${tf.error}` : ""}`,
      });
      claimedMsgIds.add(msg.id);
      claimedSlots.add(sid);
    } else {
      const hasBlocks = Array.isArray(msg.blocks) && msg.blocks.length > 0;
      const nextStep = hasBlocks
        ? relayOnline
          ? "可直接点击「重试发送」，或打开会话复制密文块离线发送。"
          : "当前中继未在线；可先连接私人中继后点击「重试发送」，或打开会话复制密文块离线发送。"
        : "消息缺少可用密文块，无法直接重试；请打开会话重新发送。";
      items.push({
        id: `msg-retry-${msg.id}`,
        category: "retryable",
        statusLabel: isPartial ? "部分送达" : "发送失败",
        statusTone: isPartial ? "warn" : "danger",
        title: previewText(msg.body),
        contextLabel: ctx.label,
        navTarget: ctx.navTarget,
        createdAt: msg.createdAt,
        originalState: "not_applicable",
        originalLabel: hasBlocks ? "密文块" : "文本消息",
        missingSummary: null,
        missingIndices: null,
        nextStep,
        message: msg,
        canRetryMessage: hasBlocks,
        detailMeta: hasBlocks ? `${msg.blocks.length} 个密文块` : undefined,
      });
      claimedMsgIds.add(msg.id);
    }
  }

  // 仅按消息实际绑定的槽位建立索引（显式 storageId 绝不兼索引 fileId，避免跨槽错配）
  const msgBySlot = new Map<string, { msg: Message; att: AttachmentDescriptor; sid: string }>();
  for (const msg of allMessages) {
    const att = parseAttachmentMessage(msg.body);
    if (!att) continue;
    const sid = att.storageId ?? att.fileId;
    if (!msgBySlot.has(sid)) msgBySlot.set(sid, { msg, att, sid });
  }

  // ---------- 2. 入站可重试大对象旁路下载（PGB1 blobBypass） ----------
  for (const [key, tf] of Object.entries(fileTransfers)) {
    if (!tf || tf.direction !== "in" || tf.status !== "error" || !tf.canRetryDownload) continue;
    const sid = tf.storageId ?? key;
    if (claimedSlots.has(sid)) continue;

    const linked = msgBySlot.get(sid);
    const orig = resolveOriginalAvailability(sid, probeMap, probeReady, linked?.att);
    const ctx = linked
      ? resolveMessageContext(linked.msg, contactById, groupById)
      : resolveTransferContext(tf, contactById, groupById);
    const remaining = Math.max(0, tf.totalChunks - tf.completedChunks);
    const missingSummary =
      remaining > 0
        ? `已收 ${tf.completedChunks}/${tf.totalChunks} 片，尚缺 ${remaining} 片（未记录具体缺片序号）`
        : null;
    items.push({
      id: `tf-retry-dl-${sid}`,
      category: "retryable",
      statusLabel: "下载失败",
      statusTone: "danger",
      title: tf.name,
      contextLabel: ctx.label,
      navTarget: ctx.navTarget,
      createdAt: linked?.msg.createdAt ?? 0,
      originalState: orig.state,
      originalLabel: orig.label,
      missingSummary,
      missingIndices: null,
      nextStep: relayOnline
        ? "可直接点击「重试下载」继续从私人中继拉取密文大对象。"
        : "私人中继未在线，请先连接私人中继后再点击「重试下载」。",
      message: linked?.msg,
      transfer: tf,
      storageId: sid,
      fileId: tf.fileId,
      attachment: linked?.att,
      canRetryDownload: true,
      detailMeta: `${formatFileSize(tf.size)}${tf.error ? ` · ${tf.error}` : ""}`,
    });
    claimedSlots.add(sid);
    if (linked) claimedMsgIds.add(linked.msg.id);
  }

  // ---------- 3. 入站进行中或未完成分片文件传输（不伪造未知缺片索引） ----------
  for (const [key, tf] of Object.entries(fileTransfers)) {
    if (!tf || tf.direction !== "in") continue;
    const sid = tf.storageId ?? key;
    if (claimedSlots.has(sid)) continue;
    if (tf.status === "cancelled" || tf.status === "ready") continue;
    const linked = msgBySlot.get(sid);
    if (linked && linked.att.cancelled) continue;
    const remaining = Math.max(0, tf.totalChunks - tf.completedChunks);
    if (remaining <= 0 && tf.status !== "receiving") continue;

    const orig = resolveOriginalAvailability(sid, probeMap, probeReady, linked?.att);
    const ctx = linked
      ? resolveMessageContext(linked.msg, contactById, groupById)
      : resolveTransferContext(tf, contactById, groupById);
    const isError = tf.status === "error";
    const isPlaceholder = linked?.att.syncedFromOtherDevice === true;
    const fetchEligibility =
      isError && isPlaceholder
        ? evaluatePlaceholderFetchEligibility(linked?.att, linked?.msg)
        : "not_placeholder";
    const missingStatusLabel = isError
      ? isPlaceholder
        ? "取回失败"
        : "接收中断"
      : "接收分片中";
    const missingNextStep = isError
      ? isPlaceholder
        ? describePlaceholderNextStep({ eligibility: fetchEligibility, attemptState: "failed" })
        : "当前文件不支持自动断点重拉，请让发送方重发或导入其提供的离线 .pigeon-file 文件。"
      : "保持当前连接等待剩余分片到达；如需中止可点击「取消传输」。";
    items.push({
      id: `tf-missing-${sid}`,
      category: "missing_chunks",
      statusLabel: missingStatusLabel,
      statusTone: isError ? "danger" : "warn",
      title: tf.name,
      contextLabel: ctx.label,
      navTarget: ctx.navTarget,
      createdAt: linked?.msg.createdAt ?? 0,
      originalState: orig.state,
      originalLabel: orig.label,
      missingSummary:
        remaining > 0
          ? `已收 ${tf.completedChunks}/${tf.totalChunks} 片，尚缺 ${remaining} 片（当前状态未记录具体缺片编号）`
          : `已收 ${tf.completedChunks}/${tf.totalChunks} 片，正在校验完整性`,
      missingIndices: null,
      nextStep: missingNextStep,
      message: linked?.msg,
      transfer: tf,
      storageId: sid,
      fileId: tf.fileId,
      attachment: linked?.att,
      canCancelTransfer: tf.status === "receiving",
      detailMeta: `${formatFileSize(tf.size)}${tf.error ? ` · ${tf.error}` : ""}`,
    });
    claimedSlots.add(sid);
    if (linked) claimedMsgIds.add(linked.msg.id);
  }

  // ---------- 4. 文本信封待补分片（PartialMessage：精确 1-based 缺片编号） ----------
  for (const p of partials) {
    const parsed = parsePartialProgress(p);
    const contact = p.contextContactId !== null ? contactById.get(p.contextContactId) : undefined;
    const contextLabel = contact
      ? contact.name
      : p.contextContactId !== null
        ? `联系人 #${p.contextContactId}`
        : "全局 / 未关联会话";
    const navTarget: TransferNavTarget | null =
      p.contextContactId !== null ? { type: "chat", contactId: p.contextContactId } : null;

    let missingSummary: string;
    let nextStep: string;
    if (parsed.corruptReceivedJson) {
      missingSummary = `分片索引损坏，无法计算缺片编号（总计 ${parsed.total} 块）`;
      nextStep = "无法可靠核对缺失块号；可重新粘贴完整密文，或放弃该未完成记录。";
    } else if (parsed.missingCount === 0) {
      missingSummary = `已收 ${parsed.receivedCount}/${parsed.total} 块，等待组装校验`;
      nextStep = "可重新粘贴任一密文块以触发重组，或放弃该记录。";
    } else {
      const formatted = formatMissingIndices(parsed.missingIndices, parsed.missingCount);
      missingSummary = `已收 ${parsed.receivedCount}/${parsed.total} 块，缺第 ${formatted} 块`;
      nextStep = `请让发送方补发缺第 ${formatted} 块的密文，并在下方粘贴补片。`;
    }

    items.push({
      id: `partial-${p.msgId}`,
      category: "missing_chunks",
      statusLabel: parsed.corruptReceivedJson ? "索引异常" : "待补分片",
      statusTone: parsed.corruptReceivedJson ? "danger" : "warn",
      title: `未完成密文 ${p.msgId}`,
      contextLabel,
      navTarget,
      createdAt: p.createdAt,
      originalState: "not_applicable",
      originalLabel: "密文分片",
      missingSummary,
      missingIndices: parsed.corruptReceivedJson ? null : parsed.missingIndices,
      nextStep,
      partial: p,
      canClearPartial: true,
      canOpenPasteForPartial: true,
      detailMeta: `共 ${parsed.total} 块`,
    });
  }

  // ---------- 5. 排队中 / 发送中 / 仅本地未发出的文本密文 ----------
  for (const msg of allMessages) {
    if (claimedMsgIds.has(msg.id)) continue;
    const att = parseAttachmentMessage(msg.body);
    const sid = att ? att.storageId ?? att.fileId : undefined;
    const tf = att ? findMatchingTransfer(fileTransfers, att) : undefined;
    if (att && (att.cancelled || tf?.status === "cancelled")) continue;

    const isQueuedOrSending = msg.status === "queued" || msg.status === "sending";
    const isLocalUnsentText = !att && msg.direction === "out" && msg.status === "local";
    if (!isQueuedOrSending && !isLocalUnsentText) continue;

    const ctx = resolveMessageContext(msg, contactById, groupById);
    const orig =
      att && sid
        ? resolveOriginalAvailability(sid, probeMap, probeReady, att)
        : { state: "not_applicable" as const, label: msg.blocks.length > 0 ? "密文块" : "文本消息" };
    const statusLabel =
      msg.status === "queued"
        ? "排队中"
        : msg.status === "sending"
          ? "发送中"
          : "仅本地未发送";
    const nextStep =
      msg.status === "queued"
        ? relayOnline
          ? "已在中继或节点排队等待对端上线接收，无需重复发送。"
          : "已标记为排队中；当前中继未在线，请连接私人中继等待投递确认。"
        : msg.status === "sending"
          ? tf?.status === "sending"
            ? "正在端到端加密上传，如需中止可点击「取消传输」。"
            : "正在等待中继或房间节点确认，请保持连接。"
          : "消息已加密但尚未网络发送，请打开会话复制密文块发给对方。";

    items.push({
      id: `msg-queued-${msg.id}`,
      category: "queued",
      statusLabel,
      statusTone: msg.status === "queued" ? "warn" : "muted",
      title: att ? att.name : previewText(msg.body),
      contextLabel: ctx.label,
      navTarget: ctx.navTarget,
      createdAt: msg.createdAt,
      originalState: orig.state,
      originalLabel: orig.label,
      missingSummary: null,
      missingIndices: null,
      nextStep,
      message: msg,
      transfer: tf,
      storageId: sid,
      fileId: att?.fileId,
      attachment: att ?? undefined,
      canCancelTransfer: tf?.status === "sending",
      detailMeta: att ? formatFileSize(att.size) : msg.blocks.length > 0 ? `${msg.blocks.length} 个密文块` : undefined,
    });
    claimedMsgIds.add(msg.id);
    if (att && sid) {
      claimedSlots.add(sid);
    }
  }

  // 尚无消息行的在途出站文件上传（哈希/上传前阶段）
  for (const [key, tf] of Object.entries(fileTransfers)) {
    if (!tf || tf.direction !== "out" || tf.status !== "sending") continue;
    const sid = tf.storageId ?? key;
    if (claimedSlots.has(sid)) continue;
    const ctx = resolveTransferContext(tf, contactById, groupById);
    const orig = resolveOriginalAvailability(sid, probeMap, probeReady);
    items.push({
      id: `tf-out-sending-${sid}`,
      category: "queued",
      statusLabel: tf.stage === "hashing" ? "校验原件中" : "上传中",
      statusTone: "muted",
      title: tf.name,
      contextLabel: ctx.label,
      navTarget: ctx.navTarget,
      createdAt: 0,
      originalState: orig.state,
      originalLabel: orig.label,
      missingSummary: null,
      missingIndices: null,
      nextStep: "正在加密并上传文件，如需中止可点击「取消传输」。",
      transfer: tf,
      storageId: sid,
      fileId: tf.fileId,
      canCancelTransfer: true,
      detailMeta: `${formatFileSize(tf.size)} · ${tf.completedChunks}/${tf.totalChunks} 片`,
    });
    claimedSlots.add(sid);
  }

  // ---------- 6. 待导入（缺少本机原件的入站附件及双向 syncedFromOtherDevice 占位 / 取回失败 / 已取消取回 / 校验失败） ----------
  for (const msg of allMessages) {
    if (claimedMsgIds.has(msg.id)) continue;
    const att = parseAttachmentMessage(msg.body);
    if (!att) continue;
    const isPlaceholder = att.syncedFromOtherDevice === true;
    // 纳入入站附件与双向跨设备同步占位（普通发出文件绝不误列）
    if (msg.direction !== "in" && !isPlaceholder) continue;
    const sid = att.storageId ?? att.fileId;
    const tf = findMatchingTransfer(fileTransfers, att);
    // 原消息明确 att.cancelled 时绝不展示或引导取回；非占位传输取消亦不重复提示
    if (att.cancelled === true) continue;
    if (tf?.status === "cancelled" && !isPlaceholder) continue;
    if (claimedSlots.has(sid)) continue;

    const orig = resolveOriginalAvailability(sid, probeMap, probeReady, att);
    if (orig.state === "saved") continue;
    if (orig.state === "checking") {
      // 尚未完成磁盘核对时不闪烁伪报待导入，仅计入 checkingAttachmentCount
      checkingAttachmentCount += 1;
      continue;
    }

    const ctx = resolveMessageContext(msg, contactById, groupById);
    const attemptState: "none" | "failed" | "cancelled" =
      isPlaceholder && tf?.status === "error"
        ? "failed"
        : isPlaceholder && tf?.status === "cancelled"
          ? "cancelled"
          : "none";
    const fetchEligibility = isPlaceholder
      ? evaluatePlaceholderFetchEligibility(att, msg)
      : "not_placeholder";
    const statusLabel =
      orig.state === "probe_error"
        ? "原件查询失败"
        : orig.state === "unverified"
          ? orig.label
          : attemptState === "failed"
            ? "取回失败"
            : attemptState === "cancelled"
              ? "已取消取回"
              : isPlaceholder
                ? "仅占位待补"
                : "待导入原件";
    const statusTone =
      orig.state === "probe_error" || orig.state === "unverified" || attemptState === "failed"
        ? "danger"
        : "warn";
    const nextStep =
      orig.state === "probe_error"
        ? "读取本机附件状态失败，请点击「刷新状态」重试核对。"
        : isPlaceholder
          ? describePlaceholderNextStep({
              eligibility: fetchEligibility,
              attemptState,
              unverified: orig.state === "unverified",
            })
          : orig.state === "unverified"
            ? "本机文件未通过校验或摘要冲突，请让发送方重发或重新导入离线 .pigeon-file 文件。"
            : "本机未保存原件；请等待完整分片到达，或在下方导入发送方提供的离线 .pigeon-file 文件。";

    items.push({
      id: `msg-pending-import-${msg.id}`,
      category: "pending_import",
      statusLabel,
      statusTone,
      title: att.name,
      contextLabel: ctx.label,
      navTarget: ctx.navTarget,
      createdAt: msg.createdAt,
      originalState: orig.state,
      originalLabel: orig.label,
      missingSummary: null,
      missingIndices: null,
      nextStep,
      message: msg,
      transfer: tf,
      storageId: sid,
      fileId: att.fileId,
      attachment: att,
      detailMeta: formatFileSize(att.size),
    });
    claimedMsgIds.add(msg.id);
    claimedSlots.add(sid);
  }

  // 独立入站非 retryable 错误传输（没有关联消息行）
  for (const [key, tf] of Object.entries(fileTransfers)) {
    if (!tf || tf.direction !== "in" || tf.status !== "error" || tf.canRetryDownload) continue;
    const sid = tf.storageId ?? key;
    if (claimedSlots.has(sid)) continue;
    const orig = resolveOriginalAvailability(sid, probeMap, probeReady);
    const ctx = resolveTransferContext(tf, contactById, groupById);
    items.push({
      id: `tf-in-err-${sid}`,
      category: "pending_import",
      statusLabel: "导入/接收失败",
      statusTone: "danger",
      title: tf.name,
      contextLabel: ctx.label,
      navTarget: ctx.navTarget,
      createdAt: 0,
      originalState: orig.state,
      originalLabel: orig.label,
      missingSummary:
        tf.completedChunks < tf.totalChunks
          ? `已收 ${tf.completedChunks}/${tf.totalChunks} 片，尚缺 ${tf.totalChunks - tf.completedChunks} 片（未记录具体缺片序号）`
          : null,
      missingIndices: null,
      nextStep: "请让发送方重发，或在下方重新导入完整的离线 .pigeon-file 文件。",
      transfer: tf,
      storageId: sid,
      fileId: tf.fileId,
      detailMeta: `${formatFileSize(tf.size)}${tf.error ? ` · ${tf.error}` : ""}`,
    });
    claimedSlots.add(sid);
  }

  // 按分类优先级 + 时间倒序稳定排序
  const order: Record<TransferCategory, number> = {
    retryable: 0,
    missing_chunks: 1,
    pending_import: 2,
    queued: 3,
  };
  items.sort((a, b) => {
    const catDiff = order[a.category] - order[b.category];
    if (catDiff !== 0) return catDiff;
    return b.createdAt - a.createdAt;
  });

  const counts: Record<TransferCategory, number> & { all: number } = {
    all: items.length,
    queued: 0,
    pending_import: 0,
    missing_chunks: 0,
    retryable: 0,
  };
  for (const item of items) {
    counts[item.category] += 1;
  }

  return {
    items,
    counts,
    uniqueStorageIds,
    checkingAttachmentCount,
  };
}

export function formatRelayQueueSummary(stats: RelayQueueStats | null | undefined): string | null {
  if (!stats) return null;
  return `中继离线队列：${stats.count} / ${stats.maxCount} 条 · ${formatFileSize(stats.bytes)} / ${formatFileSize(stats.maxBytes)}`;
}
