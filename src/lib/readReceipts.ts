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
