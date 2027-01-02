// 纯内存本机消息查找与跨会话跳转槽（零落盘、零明文索引、锁屏/切身份清空）
import { ATTACHMENT_MESSAGE_PREFIX, parseAttachmentMessage } from "../lib/fileTransfer";
import { isUndecryptedMessage } from "../lib/messageActions";
import type { View } from "../lib/store";
import type { Contact, Group, Message } from "../lib/types";

export type ChatSearchScope = "current" | "all";

export const MAX_SEARCH_RESULTS = 200;
const PENDING_JUMP_TTL_MS = 10_000;

export interface ChatSearchCriteria {
  scope: ChatSearchScope;
  query: string;
  dateFrom: string;
  dateTo: string;
  currentConvKey: string | null;
  identityName?: string;
}

export interface ChatSearchResult {
  key: string;
  convKey: string;
  convTitle: string;
  convKind: "dm" | "group";
  view: Exclude<View, null>;
  messageId: number;
  createdAt: number;
  senderLabel: string;
  /** 匹配的展示文本（附件消息使用文件名/说明，绝不暴露内部协议前缀） */
  snippet: string;
  matchStart: number;
  matchLength: number;
  isAttachment: boolean;
  attachmentName?: string;
}

export interface ChatSearchOutcome {
  results: ChatSearchResult[];
  truncated: boolean;
  invalidDateRange: boolean;
}

export interface PendingSearchJump {
  identityFpr: string;
  convKey: string;
  msgId: number;
  createdAt: number;
}

// 仅保存在当前运行期内存中的极短生命周期跳转目标（不含任何正文、关键词或附件名）
let pendingJumpSlot: PendingSearchJump | null = null;

export function normalizeIdentityFpr(fpr: string | null | undefined): string {
  return (fpr ?? "").replace(/[\s:-]+/g, "").toLowerCase();
}

export function setPendingSearchJump(params: {
  identityFpr: string;
  convKey: string;
  msgId: number;
}): void {
  const norm = normalizeIdentityFpr(params.identityFpr);
  if (!norm || !params.convKey || !Number.isSafeInteger(params.msgId)) {
    pendingJumpSlot = null;
    return;
  }
  pendingJumpSlot = {
    identityFpr: norm,
    convKey: params.convKey,
    msgId: params.msgId,
    createdAt: Date.now(),
  };
}

export function clearPendingSearchJump(): void {
  pendingJumpSlot = null;
}

export function peekPendingSearchJump(convKey: string | null, identityFpr: string): number | null {
  if (!pendingJumpSlot || !convKey) return null;
  const norm = normalizeIdentityFpr(identityFpr);
  if (!norm || pendingJumpSlot.identityFpr !== norm || Date.now() - pendingJumpSlot.createdAt > PENDING_JUMP_TTL_MS) {
    pendingJumpSlot = null;
    return null;
  }
  return pendingJumpSlot.convKey === convKey ? pendingJumpSlot.msgId : null;
}

export function consumePendingSearchJump(convKey: string | null, identityFpr: string): number | null {
  const msgId = peekPendingSearchJump(convKey, identityFpr);
  if (msgId !== null) {
    pendingJumpSlot = null;
  }
  return msgId;
}

/** 按本地时区解析 YYYY-MM-DD 起止毫秒范围（闭区间） */
export function parseLocalDateBounds(
  dateFrom: string,
  dateTo: string,
): { startMs: number | null; endMs: number | null; invalid: boolean } {
  const parsePart = (raw: string, endOfDay: boolean): number | null => {
    const trimmed = raw.trim();
    if (!trimmed) return null;
    const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(trimmed);
    if (!match) return Number.NaN;
    const year = Number(match[1]);
    const month = Number(match[2]);
    const day = Number(match[3]);
    const dt = endOfDay
      ? new Date(year, month - 1, day, 23, 59, 59, 999)
      : new Date(year, month - 1, day, 0, 0, 0, 0);
    if (
      dt.getFullYear() !== year ||
      dt.getMonth() !== month - 1 ||
      dt.getDate() !== day
    ) {
      return Number.NaN;
    }
    return dt.getTime();
  };

  const startMs = parsePart(dateFrom, false);
  const endMs = parsePart(dateTo, true);
  if (Number.isNaN(startMs) || Number.isNaN(endMs)) {
    return { startMs: null, endMs: null, invalid: true };
  }
  if (startMs !== null && endMs !== null && startMs > endMs) {
    return { startMs: null, endMs: null, invalid: true };
  }
  return { startMs, endMs, invalid: false };
}

function buildSnippet(
  text: string,
  needleLower: string,
  maxLen = 72,
): { snippet: string; matchStart: number; matchLength: number } {
  if (!needleLower) {
    const trimmed = text.trim();
    const snippet = trimmed.length > maxLen ? `${trimmed.slice(0, maxLen)}…` : trimmed;
    return { snippet, matchStart: -1, matchLength: 0 };
  }
  const lower = text.toLowerCase();
  const idx = lower.indexOf(needleLower);
  if (idx === -1) {
    const snippet = text.length > maxLen ? `${text.slice(0, maxLen)}…` : text;
    return { snippet, matchStart: -1, matchLength: 0 };
  }
  const pad = Math.max(8, Math.floor((maxLen - needleLower.length) / 2));
  const rawStart = Math.max(0, idx - pad);
  const rawEnd = Math.min(text.length, idx + needleLower.length + pad);
  const prefix = rawStart > 0 ? "…" : "";
  const suffix = rawEnd < text.length ? "…" : "";
  return {
    snippet: prefix + text.slice(rawStart, rawEnd) + suffix,
    matchStart: prefix.length + (idx - rawStart),
    matchLength: needleLower.length,
  };
}

function resolveSenderLabel(
  message: Message,
  convKind: "dm" | "group",
  convTitle: string,
  contactsByFpr: Map<string, string>,
  identityName?: string,
): string {
  if (message.direction === "out") return identityName?.trim() || "我";
  if (convKind === "group") {
    if (message.senderFpr) {
      const matched = contactsByFpr.get(message.senderFpr);
      if (matched) return matched;
      return `联系人 ${message.senderFpr.slice(0, 8)}`;
    }
    return "成员";
  }
  return convTitle;
}

export function formatSearchResultTimestamp(ms: number): string {
  const dt = new Date(ms);
  const pad2 = (n: number) => String(n).padStart(2, "0");
  return `${dt.getFullYear()}-${pad2(dt.getMonth() + 1)}-${pad2(dt.getDate())} ${pad2(dt.getHours())}:${pad2(dt.getMinutes())}`;
}

export function searchMessagesInMemory(params: {
  messages: Record<string, Message[]>;
  contacts: readonly Contact[];
  groups: readonly Group[];
  criteria: ChatSearchCriteria;
  maxResults?: number;
}): ChatSearchOutcome {
  const { messages, contacts, groups, criteria } = params;
  const requested = params.maxResults ?? MAX_SEARCH_RESULTS;
  const maxResults = Number.isFinite(requested)
    ? Math.min(MAX_SEARCH_RESULTS, Math.max(1, Math.floor(requested)))
    : MAX_SEARCH_RESULTS;
  const needle = criteria.query.trim();
  const needleLower = needle.toLowerCase();
  const bounds = parseLocalDateBounds(criteria.dateFrom, criteria.dateTo);

  if (bounds.invalid) {
    return { results: [], truncated: false, invalidDateRange: true };
  }
  if (!needleLower && bounds.startMs === null && bounds.endMs === null) {
    return { results: [], truncated: false, invalidDateRange: false };
  }

  const contactsByFpr = new Map<string, string>();
  for (const c of contacts) {
    if (c.fingerprint) contactsByFpr.set(c.fingerprint, c.name);
  }

  const targets: Array<{
    convKey: string;
    convTitle: string;
    convKind: "dm" | "group";
    view: Exclude<View, null>;
    list: Message[];
  }> = [];

  for (const c of contacts) {
    const convKey = `chat:${c.id}`;
    if (criteria.scope === "current" && convKey !== criteria.currentConvKey) continue;
    const list = messages[String(c.id)];
    if (list && list.length > 0) {
      targets.push({
        convKey,
        convTitle: c.name,
        convKind: "dm",
        view: { type: "chat", contactId: c.id },
        list,
      });
    }
  }

  for (const g of groups) {
    const convKey = `group:${g.id}`;
    if (criteria.scope === "current" && convKey !== criteria.currentConvKey) continue;
    const list = messages[g.id];
    if (list && list.length > 0) {
      targets.push({
        convKey,
        convTitle: g.name,
        convKind: "group",
        view: { type: "group", groupId: g.id },
        list,
      });
    }
  }

  const matches: ChatSearchResult[] = [];
  let truncated = false;
  for (const target of targets) {
    const { list, convKey, convTitle, convKind, view } = target;
    for (let i = list.length - 1; i >= 0; i--) {
      const m = list[i];
      if (bounds.startMs !== null && m.createdAt < bounds.startMs) continue;
      if (bounds.endMs !== null && m.createdAt > bounds.endMs) continue;

      // 只保留最新的 K 项。首次溢出前仍需确认多出的消息真的命中，之后可跳过排名靠后的正文。
      const last = matches[maxResults - 1];
      const outside = last && (m.createdAt < last.createdAt ||
        (m.createdAt === last.createdAt && m.id <= last.messageId));
      if (truncated && outside) continue;
      if (m.actions?.recalled || isUndecryptedMessage(m) || m.body.trimStart().startsWith("PIGEON_ACTION_")) continue;

      const isRawAttachment = m.body.startsWith(ATTACHMENT_MESSAGE_PREFIX);
      const att = isRawAttachment ? parseAttachmentMessage(m.body) : null;
      // 非法/损坏附件协议文本不直接暴露内部前缀
      if (isRawAttachment && !att) continue;

      let matchedText: string | null = null;
      let isAttachment = false;
      let attachmentName: string | undefined;

      if (att) {
        isAttachment = true;
        attachmentName = att.name;
        const caption = att.caption ?? "";
        if (!needleLower) {
          matchedText = caption ? `${att.name} · ${caption}` : att.name;
        } else if (att.name.toLowerCase().includes(needleLower)) {
          matchedText = att.name;
        } else if (caption && caption.toLowerCase().includes(needleLower)) {
          matchedText = caption;
        }
      } else {
        if (!needleLower || m.body.toLowerCase().includes(needleLower)) {
          matchedText = m.body;
        }
      }

      if (matchedText === null) continue;

      if (last) {
        truncated = true;
        if (outside) continue;
        matches.pop();
      }
      // 不能假设旧数据库或跨会话合并时输入有序。相同时间按消息主键倒序，完全相等时保持原顺序。
      let lo = 0;
      let hi = matches.length;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        const other = matches[mid];
        if (other.createdAt > m.createdAt || (other.createdAt === m.createdAt && other.messageId >= m.id)) {
          lo = mid + 1;
        } else {
          hi = mid;
        }
      }
      const { snippet, matchStart, matchLength } = buildSnippet(matchedText, needleLower);
      matches.splice(lo, 0, {
        key: `${convKey}:${m.id}`,
        convKey,
        convTitle,
        convKind,
        view,
        messageId: m.id,
        createdAt: m.createdAt,
        senderLabel: resolveSenderLabel(m, convKind, convTitle, contactsByFpr, criteria.identityName),
        snippet,
        matchStart,
        matchLength,
        isAttachment,
        attachmentName,
      });
    }
  }

  return { results: matches, truncated, invalidDateRange: false };
}
