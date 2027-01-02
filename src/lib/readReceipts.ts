// Signal 风格端到端加密已读回执控制帧（仅私聊、经 SealV2 / OpenPGP 签名加密传输，对中继与房间完全不可见）
import type { Message } from "./types";

export const READ_RECEIPT_KIND = "pigeon-read-receipt";
export const MAX_READ_RECEIPT_IDS = 64;

export interface ReadReceiptPayload {
  kind: typeof READ_RECEIPT_KIND;
  v: 1;
  msgIds: string[];
  readAt: number;
}

function isSafeMsgId(raw: unknown): raw is string {
  if (typeof raw !== "string") return false;
  if (raw.length === 0 || raw.length > 128) return false;
  return !/[\u0000-\u001f\u007f]/.test(raw);
}

export function looksLikeReadReceiptPayload(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") || !trimmed.includes(`"${READ_RECEIPT_KIND}"`)) {
    return false;
  }
  try {
    const obj = JSON.parse(trimmed) as Record<string, unknown>;
    return Boolean(obj && typeof obj === "object" && !Array.isArray(obj) && obj.kind === READ_RECEIPT_KIND);
  } catch {
    return false;
  }
}

export function parseReadReceiptPayload(raw: string): ReadReceiptPayload | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{")) return null;
  let obj: unknown;
  try {
    obj = JSON.parse(trimmed);
  } catch {
    return null;
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
  const rec = obj as Record<string, unknown>;
  if (rec.kind !== READ_RECEIPT_KIND || rec.v !== 1) return null;
  if (!Array.isArray(rec.msgIds) || rec.msgIds.length === 0 || rec.msgIds.length > MAX_READ_RECEIPT_IDS) {
    return null;
  }
  if (
    typeof rec.readAt !== "number" ||
    !Number.isSafeInteger(rec.readAt) ||
    rec.readAt <= 0
  ) {
    return null;
  }
  const seen = new Set<string>();
  const msgIds: string[] = [];
  for (const id of rec.msgIds) {
    if (!isSafeMsgId(id)) return null;
    if (!seen.has(id)) {
      seen.add(id);
      msgIds.push(id);
    }
  }
  if (msgIds.length === 0) return null;
  return {
    kind: READ_RECEIPT_KIND,
    v: 1,
    msgIds,
    readAt: rec.readAt,
  };
}

export function encodeReadReceiptPayload(msgIds: string[], readAt = Date.now()): string {
  const unique: string[] = [];
  const seen = new Set<string>();
  for (const id of msgIds) {
    if (!isSafeMsgId(id) || seen.has(id)) continue;
    seen.add(id);
    unique.push(id);
    if (unique.length >= MAX_READ_RECEIPT_IDS) break;
  }
  const payload: ReadReceiptPayload = {
    kind: READ_RECEIPT_KIND,
    v: 1,
    msgIds: unique,
    readAt: Number.isSafeInteger(readAt) && readAt > 0 ? readAt : Date.now(),
  };
  return JSON.stringify(payload);
}

export function canAdvanceToRead(status: Message["status"]): boolean {
  return status === "queued" || status === "sent";
}

/** R6-9 & R8-2 & R8-3: 严格连续行号前缀（nextId === current + 1）+ 无损合并闭区间集（CRDT，无 8192 段人为上限）；
 *  legacyCutoffRowId / legacyLastReadCreatedAt / legacyLastReadMsgId 精确限定旧版按时间水位仅作用于升级前既有行（id <= legacyCutoffRowId），
 *  绝不压制升级后新到的更高行号，也绝不把旧时间戳对应行号伪装为无缺口 contiguousRowId。 */
export type ReceiptWatermark = {
  contiguousRowId?: number;
  ackedAboveRanges?: Array<[number, number]>;
  legacyCutoffRowId?: number;
  legacyLastReadCreatedAt?: number;
  legacyLastReadMsgId?: number;
  lastReadCreatedAt: number;
  lastReadMsgId: number;
};
export type ReceiptWatermarkMap = Record<string, ReceiptWatermark>;

function isPureUnmigratedLegacyWatermark(wm: ReceiptWatermark): boolean {
  return (
    wm.contiguousRowId === undefined &&
    !(wm.ackedAboveRanges && wm.ackedAboveRanges.length > 0) &&
    wm.legacyCutoffRowId === undefined &&
    wm.legacyLastReadCreatedAt === undefined &&
    wm.legacyLastReadMsgId === undefined
  );
}

function hasRowIdTracking(wm: ReceiptWatermark): boolean {
  return typeof wm.contiguousRowId === "number" || Boolean(wm.ackedAboveRanges && wm.ackedAboveRanges.length > 0);
}

export function normalizeAndAbsorbReceiptRanges(
  baseContiguous: number,
  rawRanges: ReadonlyArray<readonly [number, number]>,
): { contiguousRowId: number; ackedAboveRanges: Array<[number, number]> } {
  let contiguous = Number.isSafeInteger(baseContiguous) && baseContiguous > 0 ? Math.floor(baseContiguous) : 0;
  const filtered: Array<[number, number]> = [];
  for (const r of rawRanges) {
    const lo = r[0];
    const hi = r[1];
    if (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi) || lo < 1 || hi < lo) continue;
    if (hi <= contiguous) continue;
    filtered.push([Math.max(lo, contiguous + 1), hi]);
  }
  filtered.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged: Array<[number, number]> = [];
  for (const [lo, hi] of filtered) {
    const last = merged[merged.length - 1];
    if (last && lo <= last[1] + 1) {
      if (hi > last[1]) last[1] = hi;
    } else {
      merged.push([lo, hi]);
    }
  }
  let headIdx = 0;
  while (headIdx < merged.length && merged[headIdx][0] <= contiguous + 1) {
    if (merged[headIdx][1] > contiguous) {
      contiguous = merged[headIdx][1];
    }
    headIdx += 1;
  }
  return {
    contiguousRowId: contiguous,
    ackedAboveRanges: headIdx > 0 ? merged.slice(headIdx) : merged,
  };
}

export function ackedRangesEqual(
  a: ReadonlyArray<readonly [number, number]> | undefined,
  b: ReadonlyArray<readonly [number, number]> | undefined,
): boolean {
  const la = a?.length ?? 0;
  const lb = b?.length ?? 0;
  if (la !== lb) return false;
  for (let i = 0; i < la; i += 1) {
    if (a![i][0] !== b![i][0] || a![i][1] !== b![i][1]) return false;
  }
  return true;
}

export function receiptWatermarksEqual(
  a: ReceiptWatermark | undefined,
  b: ReceiptWatermark | undefined,
): boolean {
  if (a === b) return true;
  if (!a || !b) return false;
  return (
    a.contiguousRowId === b.contiguousRowId &&
    ackedRangesEqual(a.ackedAboveRanges, b.ackedAboveRanges) &&
    a.legacyCutoffRowId === b.legacyCutoffRowId &&
    a.legacyLastReadCreatedAt === b.legacyLastReadCreatedAt &&
    a.legacyLastReadMsgId === b.legacyLastReadMsgId &&
    a.lastReadCreatedAt === b.lastReadCreatedAt &&
    a.lastReadMsgId === b.lastReadMsgId
  );
}

export function isRowIdAckedByWatermark(id: number, wm: ReceiptWatermark): boolean {
  const contiguous = typeof wm.contiguousRowId === "number" ? wm.contiguousRowId : 0;
  if (id <= contiguous) return true;
  const ranges = wm.ackedAboveRanges;
  if (!ranges || ranges.length === 0) return false;
  let lo = 0;
  let hi = ranges.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const [rLo, rHi] = ranges[mid];
    if (id < rLo) {
      hi = mid - 1;
    } else if (id > rHi) {
      lo = mid + 1;
    } else {
      return true;
    }
  }
  return false;
}

/** R6-9 & R8-3: 按 id 升序严格连续推进 contiguousRowId（仅当 nextId === current + 1），
 *  绝不把旧版按时间戳的 lastReadMsgId 伪装成无缺口 contiguousRowId；跨过间隙的已发 ID 记入 ackedAboveRanges 并自动头部吸收合并 */
export function advanceReceiptWatermarkWithSentRows(
  prev: ReceiptWatermark | undefined,
  sentMsgs: ReadonlyArray<Pick<Message, "id" | "createdAt">>,
): ReceiptWatermark {
  let contiguous = typeof prev?.contiguousRowId === "number" ? prev.contiguousRowId : 0;
  const ranges: Array<[number, number]> = prev?.ackedAboveRanges
    ? prev.ackedAboveRanges.map(([l, h]): [number, number] => [l, h])
    : [];
  let maxTs = prev?.lastReadCreatedAt ?? 0;
  let maxLegacyId = prev?.lastReadMsgId ?? 0;

  const sorted = [...sentMsgs].sort((a, b) => a.id - b.id);
  for (const m of sorted) {
    if (Number.isSafeInteger(m.id) && m.id > 0) {
      if (m.id === contiguous + 1) {
        contiguous = m.id;
      } else if (m.id > contiguous + 1) {
        ranges.push([m.id, m.id]);
      }
    }
    if (m.createdAt > maxTs || (m.createdAt === maxTs && m.id > maxLegacyId)) {
      maxTs = m.createdAt;
      maxLegacyId = m.id;
    }
  }
  const normalized = normalizeAndAbsorbReceiptRanges(contiguous, ranges);
  return {
    contiguousRowId: normalized.contiguousRowId,
    ...(normalized.ackedAboveRanges.length > 0 ? { ackedAboveRanges: normalized.ackedAboveRanges } : {}),
    ...(typeof prev?.legacyCutoffRowId === "number" ? { legacyCutoffRowId: prev.legacyCutoffRowId } : {}),
    ...(typeof prev?.legacyLastReadCreatedAt === "number"
      ? { legacyLastReadCreatedAt: prev.legacyLastReadCreatedAt }
      : {}),
    ...(typeof prev?.legacyLastReadMsgId === "number" ? { legacyLastReadMsgId: prev.legacyLastReadMsgId } : {}),
    lastReadCreatedAt: maxTs,
    lastReadMsgId: maxLegacyId,
  };
}

function extractLegacyBaseline(
  wm: ReceiptWatermark,
): { cutoff?: number; ts: number; msgId: number } | null {
  if (typeof wm.legacyCutoffRowId === "number") {
    return {
      cutoff: wm.legacyCutoffRowId,
      ts: wm.legacyLastReadCreatedAt ?? wm.lastReadCreatedAt,
      msgId: wm.legacyLastReadMsgId ?? wm.lastReadMsgId,
    };
  }
  if (typeof wm.legacyLastReadCreatedAt === "number" || typeof wm.legacyLastReadMsgId === "number") {
    return {
      ts: wm.legacyLastReadCreatedAt ?? wm.lastReadCreatedAt,
      msgId: wm.legacyLastReadMsgId ?? wm.lastReadMsgId,
    };
  }
  if (isPureUnmigratedLegacyWatermark(wm)) {
    return {
      ts: wm.lastReadCreatedAt,
      msgId: wm.lastReadMsgId,
    };
  }
  return null;
}

export function maxReceiptWatermark(
  a: ReceiptWatermark | undefined,
  b: ReceiptWatermark | undefined,
): ReceiptWatermark | undefined {
  if (!a) return b;
  if (!b) return a;
  const maxCreatedAt = b.lastReadCreatedAt > a.lastReadCreatedAt ? b.lastReadCreatedAt : a.lastReadCreatedAt;
  const maxLegacyMsgId =
    b.lastReadCreatedAt > a.lastReadCreatedAt
      ? b.lastReadMsgId
      : a.lastReadCreatedAt > b.lastReadCreatedAt
        ? a.lastReadMsgId
        : Math.max(a.lastReadMsgId, b.lastReadMsgId);

  if (isPureUnmigratedLegacyWatermark(a) && isPureUnmigratedLegacyWatermark(b)) {
    if (b.lastReadCreatedAt > a.lastReadCreatedAt) return b;
    if (b.lastReadCreatedAt === a.lastReadCreatedAt && b.lastReadMsgId > a.lastReadMsgId) return b;
    return a;
  }

  const la = extractLegacyBaseline(a);
  const lb = extractLegacyBaseline(b);
  let mergedLegacy: { cutoff?: number; ts: number; msgId: number } | null = null;
  if (la && lb) {
    const pickB = lb.ts > la.ts || (lb.ts === la.ts && lb.msgId > la.msgId);
    const cutoff =
      la.cutoff !== undefined && lb.cutoff !== undefined
        ? Math.max(la.cutoff, lb.cutoff)
        : la.cutoff ?? lb.cutoff;
    mergedLegacy = {
      ...(cutoff !== undefined ? { cutoff } : {}),
      ts: pickB ? lb.ts : la.ts,
      msgId: pickB ? lb.msgId : la.msgId,
    };
  } else {
    mergedLegacy = la ?? lb;
  }

  const anyRowId = hasRowIdTracking(a) || hasRowIdTracking(b);
  if (anyRowId) {
    const aRow = typeof a.contiguousRowId === "number" ? a.contiguousRowId : 0;
    const bRow = typeof b.contiguousRowId === "number" ? b.contiguousRowId : 0;
    const combinedRanges: Array<[number, number]> = [
      ...(a.ackedAboveRanges ?? []),
      ...(b.ackedAboveRanges ?? []),
    ];
    const normalized = normalizeAndAbsorbReceiptRanges(Math.max(aRow, bRow), combinedRanges);
    return {
      contiguousRowId: normalized.contiguousRowId,
      ...(normalized.ackedAboveRanges.length > 0 ? { ackedAboveRanges: normalized.ackedAboveRanges } : {}),
      ...(mergedLegacy?.cutoff !== undefined ? { legacyCutoffRowId: mergedLegacy.cutoff } : {}),
      ...(mergedLegacy ? { legacyLastReadCreatedAt: mergedLegacy.ts, legacyLastReadMsgId: mergedLegacy.msgId } : {}),
      lastReadCreatedAt: maxCreatedAt,
      lastReadMsgId: maxLegacyMsgId,
    };
  }

  return {
    ...(mergedLegacy?.cutoff !== undefined ? { legacyCutoffRowId: mergedLegacy.cutoff } : {}),
    ...(mergedLegacy ? { legacyLastReadCreatedAt: mergedLegacy.ts, legacyLastReadMsgId: mergedLegacy.msgId } : {}),
    lastReadCreatedAt: maxCreatedAt,
    lastReadMsgId: maxLegacyMsgId,
  };
}

export function isMessageAfterReceiptWatermark(
  msg: Pick<Message, "id" | "createdAt">,
  wm: ReceiptWatermark | undefined,
): boolean {
  if (!wm) return true;
  if (hasRowIdTracking(wm) && isRowIdAckedByWatermark(msg.id, wm)) {
    return false;
  }
  const legacy = extractLegacyBaseline(wm);
  if (legacy) {
    if (legacy.cutoff !== undefined) {
      // R8-3: 升级后新到的更高行号（msg.id > legacyCutoffRowId）绝不受旧版时间戳压制！
      if (msg.id > legacy.cutoff) {
        return true;
      }
      if (legacy.ts <= 0 && legacy.msgId <= 0) return true;
      if (msg.createdAt > legacy.ts) return true;
      if (msg.createdAt === legacy.ts && msg.id > legacy.msgId) return true;
      return false;
    }
    // 未迁移纯旧版基线（仅在未经过解锁迁移边界标定的独立单测或旧对象调用时生效）
    if (legacy.ts <= 0 && legacy.msgId <= 0) return true;
    if (msg.createdAt > legacy.ts) return true;
    if (msg.createdAt === legacy.ts && msg.id > legacy.msgId) return true;
    return false;
  }
  return true;
}

export function parseReceiptWatermarksStrict(raw: string): ReceiptWatermarkMap {
  const obj = JSON.parse(raw) as unknown;
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    throw new Error("read_receipt_watermarks_not_object");
  }
  const out: ReceiptWatermarkMap = {};
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    if (!/^\d+(?::relay|:room:[^\s:]+)?$/.test(k) || !v || typeof v !== "object" || Array.isArray(v)) {
      throw new Error("read_receipt_watermarks_invalid_entry");
    }
    const rec = v as Record<string, unknown>;
    if (
      typeof rec.lastReadCreatedAt !== "number" ||
      !Number.isFinite(rec.lastReadCreatedAt) ||
      rec.lastReadCreatedAt < 0 ||
      typeof rec.lastReadMsgId !== "number" ||
      !Number.isFinite(rec.lastReadMsgId) ||
      rec.lastReadMsgId < 0
    ) {
      throw new Error("read_receipt_watermarks_invalid_fields");
    }
    let contiguousRowId: number | undefined;
    if ("contiguousRowId" in rec && rec.contiguousRowId !== undefined) {
      if (
        typeof rec.contiguousRowId !== "number" ||
        !Number.isSafeInteger(rec.contiguousRowId) ||
        rec.contiguousRowId < 0
      ) {
        throw new Error("read_receipt_watermarks_invalid_row_id");
      }
      contiguousRowId = rec.contiguousRowId;
    }
    let legacyCutoffRowId: number | undefined;
    if ("legacyCutoffRowId" in rec && rec.legacyCutoffRowId !== undefined) {
      if (
        typeof rec.legacyCutoffRowId !== "number" ||
        !Number.isSafeInteger(rec.legacyCutoffRowId) ||
        rec.legacyCutoffRowId < 0
      ) {
        throw new Error("read_receipt_watermarks_invalid_fields");
      }
      legacyCutoffRowId = rec.legacyCutoffRowId;
    }
    let legacyLastReadCreatedAt: number | undefined;
    if ("legacyLastReadCreatedAt" in rec && rec.legacyLastReadCreatedAt !== undefined) {
      if (
        typeof rec.legacyLastReadCreatedAt !== "number" ||
        !Number.isFinite(rec.legacyLastReadCreatedAt) ||
        rec.legacyLastReadCreatedAt < 0
      ) {
        throw new Error("read_receipt_watermarks_invalid_fields");
      }
      legacyLastReadCreatedAt = Math.floor(rec.legacyLastReadCreatedAt);
    }
    let legacyLastReadMsgId: number | undefined;
    if ("legacyLastReadMsgId" in rec && rec.legacyLastReadMsgId !== undefined) {
      if (
        typeof rec.legacyLastReadMsgId !== "number" ||
        !Number.isSafeInteger(rec.legacyLastReadMsgId) ||
        rec.legacyLastReadMsgId < 0
      ) {
        throw new Error("read_receipt_watermarks_invalid_fields");
      }
      legacyLastReadMsgId = rec.legacyLastReadMsgId;
    }
    let rawRanges: Array<[number, number]> | undefined;
    if ("ackedAboveRanges" in rec && rec.ackedAboveRanges !== undefined) {
      // R8-2: 移除人为 8192 段读取硬拒绝上限，使任意合法稀疏区间可写必可读；继续严格校验正整数闭区间、严格有序且不重叠
      if (!Array.isArray(rec.ackedAboveRanges)) {
        throw new Error("read_receipt_watermarks_invalid_ranges");
      }
      rawRanges = [];
      let prevHi = 0;
      for (const item of rec.ackedAboveRanges) {
        if (
          !Array.isArray(item) ||
          item.length !== 2 ||
          typeof item[0] !== "number" ||
          typeof item[1] !== "number" ||
          !Number.isSafeInteger(item[0]) ||
          !Number.isSafeInteger(item[1]) ||
          item[0] < 1 ||
          item[1] < item[0] ||
          item[0] <= prevHi
        ) {
          throw new Error("read_receipt_watermarks_invalid_ranges");
        }
        prevHi = item[1];
        rawRanges.push([item[0], item[1]]);
      }
    }
    const legacyExtras = {
      ...(legacyCutoffRowId !== undefined ? { legacyCutoffRowId } : {}),
      ...(legacyLastReadCreatedAt !== undefined ? { legacyLastReadCreatedAt } : {}),
      ...(legacyLastReadMsgId !== undefined ? { legacyLastReadMsgId } : {}),
    };
    if (contiguousRowId !== undefined || rawRanges !== undefined) {
      const normalized = normalizeAndAbsorbReceiptRanges(contiguousRowId ?? 0, rawRanges ?? []);
      out[k] = {
        contiguousRowId: normalized.contiguousRowId,
        ...(normalized.ackedAboveRanges.length > 0 ? { ackedAboveRanges: normalized.ackedAboveRanges } : {}),
        ...legacyExtras,
        lastReadCreatedAt: Math.floor(rec.lastReadCreatedAt),
        lastReadMsgId: Math.floor(rec.lastReadMsgId),
      };
    } else {
      out[k] = {
        ...legacyExtras,
        lastReadCreatedAt: Math.floor(rec.lastReadCreatedAt),
        lastReadMsgId: Math.floor(rec.lastReadMsgId),
      };
    }
  }
  return out;
}
