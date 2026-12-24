// 同身份多设备消息同步核心协议与编码校验（Phase A）
// 所有同步载荷均通过 PigeonSeal v2 加密给自身，严格绑定 relay-self-sync:<myFpr> 域与 msgId
import { normalizeFpr } from "./bundle";
import {
  FILE_CHUNK_SIZE,
  isImageMime,
  isValidFileId,
  sanitizeFileName,
} from "./fileTransfer";
import { randomSeed } from "./pq";

export const DEVICE_ID_SETTING = "pigeon_device_id_v1";
export const DEVICE_NAME_SETTING = "pigeon_device_name_v1";
export const SYNC_SMALL_IMAGES_SETTING = "syncSmallImages";
export const CONTACT_SYNC_CLOCK_SETTING = "pigeon_contact_sync_clock_v1";
export const ROOM_BOUND_DM_FPRS_SETTING = "pigeon_room_bound_dm_fprs_v1";

export interface ContactSyncClockEntry {
  lastUpdatedAt: number;
  deletedAt?: number;
}

export function nextMonotonicTimestamp(prev = 0, now = Date.now()): number {
  return Math.max(now, prev + 1);
}

/** 实时同步图片体积上限：2 MiB（超过 2 MiB 的文件仅同步占位元数据） */
export const MAX_INLINE_SYNC_IMAGE_BYTES = 2 * 1024 * 1024;
export const MAX_SYNC_IMG_CHUNKS = Math.ceil(MAX_INLINE_SYNC_IMAGE_BYTES / FILE_CHUNK_SIZE) + 1;
export const MAX_SYNC_IMG_CHUNK_CT_B64_LEN = Math.ceil((FILE_CHUNK_SIZE + 64) / 3) * 4 + 16;
export const MAX_INFLIGHT_SYNC_IMAGES = 16;
export const MAX_SYNC_TEXT_CHARS = 64 * 1024;
export const MAX_SYNC_NAME_CHARS = 64;

const DEVICE_ID_RE = /^[a-zA-Z0-9_-]{8,64}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const STORAGE_KEY_RE = /^[0-9a-f]{16,64}$/;
const MSG_ID_RE = /^[^\u0000-\u001f\u007f]{1,128}$/;

export function isValidDeviceId(raw: unknown): raw is string {
  return typeof raw === "string" && DEVICE_ID_RE.test(raw);
}

export function generateDeviceId(): string {
  const bytes = randomSeed(16);
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function sanitizeDeviceName(raw: unknown): string {
  if (typeof raw !== "string") return "";
  const cleaned = raw.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim();
  return [...cleaned].slice(0, MAX_SYNC_NAME_CHARS).join("");
}

export function defaultDeviceName(): string {
  if (typeof navigator === "undefined") return "Web 客户端";
  const ua = `${navigator.userAgent ?? ""} ${navigator.platform ?? ""}`.toLowerCase();
  if (ua.includes("android")) return "Android 客户端";
  if (ua.includes("iphone") || ua.includes("ipad") || ua.includes("ipod")) return "iOS 客户端";
  if (ua.includes("mac")) return "macOS 客户端";
  if (ua.includes("win")) return "Windows 客户端";
  if (ua.includes("linux")) return "Linux 客户端";
  return "Web 客户端";
}

export function selfSyncRoomId(myFpr: string): string {
  return `relay-self-sync:${normalizeFpr(myFpr)}`;
}

export interface SyncOutMsgPayload {
  v: 1;
  kind: "pigeon-sync-out-msg";
  originDeviceId: string;
  targetType: "dm" | "group";
  peerFpr?: string;
  groupId?: string;
  msgId: string;
  text: string;
  createdAt: number;
  status: "sent" | "queued";
}

export interface SyncContactPayload {
  v: 1;
  kind: "pigeon-sync-contact";
  originDeviceId: string;
  action: "upsert" | "delete";
  fingerprint: string;
  name?: string;
  publicKey?: string;
  verified?: boolean;
  createdAt?: number;
  updatedAt: number;
}

export interface SyncAttachmentMeta {
  fileId: string;
  name: string;
  mime: string;
  size: number;
  sha256: string;
  totalChunks: number;
  caption?: string;
}

export interface SyncOutAttachmentPayload {
  v: 1;
  kind: "pigeon-sync-out-attachment";
  originDeviceId: string;
  targetType: "dm" | "group";
  peerFpr?: string;
  groupId?: string;
  msgId: string;
  attachment: SyncAttachmentMeta;
  createdAt: number;
  hasInlineImageSync: boolean;
  fileKeyB64?: string;
}

export interface SyncImgChunkPayload {
  v: 1;
  kind: "pigeon-sync-img-chunk";
  originDeviceId: string;
  fileId: string;
  storageKey: string;
  idx: number;
  totalChunks: number;
  fileSha256: string;
  nonceB64: string;
  ctB64: string;
}

export type SyncPayload =
  | SyncOutMsgPayload
  | SyncContactPayload
  | SyncOutAttachmentPayload
  | SyncImgChunkPayload;

function isValidFprHex(raw: unknown): raw is string {
  if (typeof raw !== "string") return false;
  const norm = normalizeFpr(raw);
  return /^[0-9a-f]{40}$/.test(norm) || /^[0-9a-f]{64}$/.test(norm);
}

function isValidGroupId(raw: unknown): raw is string {
  return typeof raw === "string" && /^g_[a-z0-9_-]{4,64}$/i.test(raw.trim());
}

function isSafeTimestamp(raw: unknown): raw is number {
  return typeof raw === "number" && Number.isSafeInteger(raw) && raw > 0;
}

function isValidBase64Len(raw: unknown, exactBytes?: number, maxLen?: number): raw is string {
  if (typeof raw !== "string" || !raw) return false;
  if (maxLen !== undefined && raw.length > maxLen) return false;
  if (raw.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(raw)) return false;
  if (exactBytes !== undefined) {
    const pad = raw.endsWith("==") ? 2 : raw.endsWith("=") ? 1 : 0;
    const byteLen = (raw.length / 4) * 3 - pad;
    return byteLen === exactBytes;
  }
  return true;
}

export function encodeSyncPayload(payload: SyncPayload): string {
  return JSON.stringify(payload);
}

export function parseSyncPayload(raw: string): SyncPayload | null {
  let obj: Record<string, unknown>;
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    obj = parsed as Record<string, unknown>;
  } catch {
    return null;
  }
  if (obj.v !== 1 || !isValidDeviceId(obj.originDeviceId)) return null;
  const originDeviceId = obj.originDeviceId;

  switch (obj.kind) {
    case "pigeon-sync-out-msg": {
      if (obj.targetType !== "dm" && obj.targetType !== "group") return null;
      if (typeof obj.msgId !== "string" || !MSG_ID_RE.test(obj.msgId)) return null;
      if (typeof obj.text !== "string" || obj.text.length > MAX_SYNC_TEXT_CHARS) return null;
      if (!isSafeTimestamp(obj.createdAt)) return null;
      if (obj.status !== "sent" && obj.status !== "queued") return null;
      if (obj.targetType === "dm") {
        if (!isValidFprHex(obj.peerFpr)) return null;
        return {
          v: 1,
          kind: "pigeon-sync-out-msg",
          originDeviceId,
          targetType: "dm",
          peerFpr: normalizeFpr(obj.peerFpr),
          msgId: obj.msgId,
          text: obj.text,
          createdAt: obj.createdAt,
          status: obj.status,
        };
      }
      if (!isValidGroupId(obj.groupId)) return null;
      return {
        v: 1,
        kind: "pigeon-sync-out-msg",
        originDeviceId,
        targetType: "group",
        groupId: obj.groupId.trim().toLowerCase(),
        msgId: obj.msgId,
        text: obj.text,
        createdAt: obj.createdAt,
        status: obj.status,
      };
    }

    case "pigeon-sync-contact": {
      if (obj.action !== "upsert" && obj.action !== "delete") return null;
      if (!isValidFprHex(obj.fingerprint)) return null;
      if (!isSafeTimestamp(obj.updatedAt)) return null;
      const fingerprint = normalizeFpr(obj.fingerprint);
      if (obj.action === "delete") {
        return {
          v: 1,
          kind: "pigeon-sync-contact",
          originDeviceId,
          action: "delete",
          fingerprint,
          updatedAt: obj.updatedAt,
        };
      }
      if (typeof obj.publicKey !== "string" || !obj.publicKey.trim()) return null;
      const name = typeof obj.name === "string" ? sanitizeDeviceName(obj.name) : undefined;
      const verified = typeof obj.verified === "boolean" ? obj.verified : undefined;
      const createdAt = isSafeTimestamp(obj.createdAt) ? obj.createdAt : undefined;
      return {
        v: 1,
        kind: "pigeon-sync-contact",
        originDeviceId,
        action: "upsert",
        fingerprint,
        ...(name !== undefined ? { name } : {}),
        publicKey: obj.publicKey.trim(),
        ...(verified !== undefined ? { verified } : {}),
        ...(createdAt !== undefined ? { createdAt } : {}),
        updatedAt: obj.updatedAt,
      };
    }

    case "pigeon-sync-out-attachment": {
      if (obj.targetType !== "dm" && obj.targetType !== "group") return null;
      if (typeof obj.msgId !== "string" || !MSG_ID_RE.test(obj.msgId)) return null;
      if (!isSafeTimestamp(obj.createdAt)) return null;
      if (typeof obj.hasInlineImageSync !== "boolean") return null;
      if (!obj.attachment || typeof obj.attachment !== "object" || Array.isArray(obj.attachment)) return null;
      const att = obj.attachment as Record<string, unknown>;
      if (typeof att.fileId !== "string" || !isValidFileId(att.fileId)) return null;
      if (typeof att.name !== "string" || !att.name.trim()) return null;
      if (typeof att.mime !== "string" || !att.mime.trim()) return null;
      if (typeof att.size !== "number" || !Number.isSafeInteger(att.size) || att.size < 0) return null;
      if (typeof att.sha256 !== "string" || !SHA256_HEX_RE.test(att.sha256.toLowerCase())) return null;
      if (typeof att.totalChunks !== "number" || !Number.isSafeInteger(att.totalChunks) || att.totalChunks < 1) return null;
      const caption = typeof att.caption === "string" ? att.caption.slice(0, 4096) : undefined;
      const safeAtt: SyncAttachmentMeta = {
        fileId: att.fileId,
        name: sanitizeFileName(att.name),
        mime: att.mime.trim().slice(0, 128),
        size: att.size,
        sha256: att.sha256.toLowerCase(),
        totalChunks: att.totalChunks,
        ...(caption ? { caption } : {}),
      };
      if (obj.hasInlineImageSync) {
        if (
          safeAtt.size > MAX_INLINE_SYNC_IMAGE_BYTES ||
          safeAtt.totalChunks > MAX_SYNC_IMG_CHUNKS ||
          !isImageMime(safeAtt.mime, safeAtt.name) ||
          !isValidBase64Len(obj.fileKeyB64, 32)
        ) {
          return null;
        }
      } else if (obj.fileKeyB64 !== undefined) {
        // 大文件或非图片严禁携带 inline fileKey
        return null;
      }

      if (obj.targetType === "dm") {
        if (!isValidFprHex(obj.peerFpr)) return null;
        return {
          v: 1,
          kind: "pigeon-sync-out-attachment",
          originDeviceId,
          targetType: "dm",
          peerFpr: normalizeFpr(obj.peerFpr),
          msgId: obj.msgId,
          attachment: safeAtt,
          createdAt: obj.createdAt,
          hasInlineImageSync: obj.hasInlineImageSync,
          ...(obj.hasInlineImageSync ? { fileKeyB64: obj.fileKeyB64 as string } : {}),
        };
      }
      if (!isValidGroupId(obj.groupId)) return null;
      return {
        v: 1,
        kind: "pigeon-sync-out-attachment",
        originDeviceId,
        targetType: "group",
        groupId: obj.groupId.trim().toLowerCase(),
        msgId: obj.msgId,
        attachment: safeAtt,
        createdAt: obj.createdAt,
        hasInlineImageSync: obj.hasInlineImageSync,
        ...(obj.hasInlineImageSync ? { fileKeyB64: obj.fileKeyB64 as string } : {}),
      };
    }

    case "pigeon-sync-img-chunk": {
      if (typeof obj.fileId !== "string" || !isValidFileId(obj.fileId)) return null;
      if (typeof obj.storageKey !== "string" || !STORAGE_KEY_RE.test(obj.storageKey)) return null;
      if (typeof obj.totalChunks !== "number" || !Number.isSafeInteger(obj.totalChunks)) return null;
      if (obj.totalChunks < 1 || obj.totalChunks > MAX_SYNC_IMG_CHUNKS) return null;
      if (typeof obj.idx !== "number" || !Number.isSafeInteger(obj.idx)) return null;
      if (obj.idx < 0 || obj.idx >= obj.totalChunks) return null;
      if (typeof obj.fileSha256 !== "string" || !SHA256_HEX_RE.test(obj.fileSha256.toLowerCase())) return null;
      if (!isValidBase64Len(obj.nonceB64, 24)) return null;
      if (!isValidBase64Len(obj.ctB64, undefined, MAX_SYNC_IMG_CHUNK_CT_B64_LEN)) return null;
      return {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId,
        fileId: obj.fileId,
        storageKey: obj.storageKey,
        idx: obj.idx,
        totalChunks: obj.totalChunks,
        fileSha256: obj.fileSha256.toLowerCase(),
        nonceB64: obj.nonceB64,
        ctB64: obj.ctB64,
      };
    }

    default:
      return null;
  }
}
